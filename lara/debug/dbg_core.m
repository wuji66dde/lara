//
//  dbg_core.m
//  LARA-DBG 调试器核心（M1）
//
//  依赖：darksword.h(ds_kread64/ds_kwrite 等) / utils.h(procbypid/taskbyproc) /
//        vm.h(vmmapiterateentries/vmmapremotepage) / offsets.h
//

#import <Foundation/Foundation.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <mach/mach.h>

#include "darksword.h"
#include "offsets.h"
#include "utils.h"
#include "vm.h"
#include "dbg_core.h"
#include "dbg_reader.h"

extern kern_return_t mach_vm_deallocate(task_t task, mach_vm_address_t addr, mach_vm_size_t size);

/* v46：dyld shared cache 在所有进程（包括 LARA 自己）映射于同一虚拟地址 → 直接本进程别名读 */
extern const void *_dyld_get_shared_cache_range(size_t *len);
static uintptr_t g_sc_base = 0;
static size_t    g_sc_len = 0;
__attribute__((constructor)) static void dbg_init_sc(void) {
    size_t l = 0;
    const void *b = _dyld_get_shared_cache_range(&l);
    if (b && l) { g_sc_base = (uintptr_t)b; g_sc_len = l; }
}

#define DBG_PAGE        0x4000u
#define DBG_MAX_READ    (1024u * 1024u)
#define DBG_MAX_THREADS 256
#define DBG_MAX_REGIONS 8192
#define DBG_MAX_BP      64

typedef struct {
    int      valid;
    pid_t    pid;
    uint64_t proc;
    uint64_t task;
    uint64_t vmMap;
} dbg_ctx_t;

typedef struct {
    int      used;
    uint64_t addr;
    uint32_t orig;
    int      enabled;
    int      hits;
} dbg_bp_t;

static dbg_ctx_t g_ctx;
static int g_attach_stage = 0;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t g_threads[DBG_MAX_THREADS];
static int      g_thread_count = 0;

static uint64_t g_rstart[DBG_MAX_REGIONS];
static uint64_t g_rend[DBG_MAX_REGIONS];
static uint64_t g_rmap[DBG_MAX_REGIONS];
static uint64_t g_rentry[DBG_MAX_REGIONS];
static int      g_rcount = 0;

static dbg_bp_t g_bps[DBG_MAX_BP];

static void dbg_bp_clear_locked(void);
static void dbg_scan_modules_locked(void);
static void dbg_expand_submaps(void);
static void dbg_watch_reset(void);

static uint64_t g_sres[DBG_SEARCH_MAX];
static int      g_sres_count = 0;
static uint8_t  g_sres_prev[DBG_SEARCH_MAX][8];

static uint64_t g_mod_base[256];
static uint64_t g_mod_size[256];
static _Atomic int g_mod_count = 0;

static _Atomic long g_lock_since_ms = 0;
static _Atomic int  g_lock_stolen = 0;

static long dbg_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}

void dbg_global_lock(void) {
    pthread_mutex_lock(&g_lock);
    atomic_store(&g_lock_since_ms, dbg_now_ms());
    atomic_store(&g_lock_stolen, 0);
}
void dbg_global_unlock(void) {
    if (atomic_exchange(&g_lock_stolen, 0)) {
        atomic_store(&g_lock_since_ms, 0);
        return; /* watchdog already forced unlock; avoid releasing someone else's lock */
    }
    atomic_store(&g_lock_since_ms, 0);
    pthread_mutex_unlock(&g_lock);
}

static void *dbg_watchdog_thread(void *arg) {
    (void)arg;
    for (;;) {
        sleep(3);
        long t = atomic_load(&g_lock_since_ms);
        if (t != 0 && dbg_now_ms() - t > 30000) {
            fprintf(stderr, "[DBG] lock held >30s (watchdog log-only, no force unlock)\n");
            atomic_store(&g_lock_since_ms, dbg_now_ms());   /* 重新计时，防刷屏；绝不跨线程 unlock */
        }
    }
    return NULL;
}

__attribute__((constructor))
static void dbg_init_watchdog(void) {
    pthread_t th;
    pthread_create(&th, NULL, dbg_watchdog_thread, NULL);
}

/* ---------- 页映射工具（调用者须持锁） ---------- */

static _Atomic int g_map_skip = 0;
static _Atomic int g_skip_submap = 0, g_skip_kobj = 0, g_skip_shared = 0, g_skip_other = 0;
static _Atomic int g_kobj_reads = 0;

int dbg_kobj_reads(void) { return (int)atomic_load(&g_kobj_reads); }

static void dbg_reset_skip_counters(void) {
    atomic_store(&g_map_skip, 0);
    atomic_store(&g_skip_submap, 0); atomic_store(&g_skip_kobj, 0);
    atomic_store(&g_skip_shared, 0); atomic_store(&g_skip_other, 0);
}

/* vme_kernel_object 直读（只读）：
 *   obj  = vmunpackptr(vme_object_or_delta, base=VM_MIN_KERNEL_ADDRESS, bits=31, shift=6)
 *   数据 = obj + (vme_offset << 12) + (addr - entry.start)
 * 一次最多读到对象页尾（16K）；返回 >=1 字节数，-1 = 非 kernel_object 或失败。调用者须持锁。 */
static int dbg_kobj_read_map_locked(uint64_t vmMap, uint64_t addr, uint8_t *out, uint32_t want) {
    @try {
        uint64_t ent = vmmapfindentry(vmMap, addr);
        if (!ent) return -1;
        struct vmmapentry e;
        memset(&e, 0, sizeof(e));
        ds_kreadbuf(ent, &e, sizeof(e));
        if (!e.vme_kernel_object || e.is_sub_map) return -1;   /* v49: 不做 submap 下钻（v44/v45 证明会崩） */
        /* v42：不再限 kernel_object —— 普通 entry / 共享缓存 entry 同样按
           obj=vmunpackptr(vme_object_or_delta), addr=obj+(vme_offset<<12)+(addr-entry.start) 内核直读（只读） */
        struct vmpackingparams pp;
        memset(&pp, 0, sizeof(pp));
        pp.vmpp_base = VM_MIN_KERNEL_ADDRESS;
        pp.vmpp_bits = 31;      /* VM_PAGE_PACKED_PTR_BITS  */
        pp.vmpp_shift = 6;      /* VM_PAGE_PACKED_PTR_SHIFT */
        pp.vmpp_base_relative = VM_PACKING_IS_BASE_RELATIVE(&pp) ? 1 : 0;
        uint64_t obj = vmunpackptr((uint64_t)e.vme_object_or_delta, &pp);
        if (!ds_isvalid(obj)) return -1;
        uint64_t objoffs = ((uint64_t)e.vme_offset) << 12;
        uint64_t eoff = (addr - e.links.start) + objoffs;
        if (!ds_isvalid(obj + eoff)) return -1;
        uint32_t maxc = (uint32_t)(DBG_PAGE - (eoff & (DBG_PAGE - 1)));
        if (want > maxc) want = maxc;
        if (want == 0) return -1;
        ds_kreadbuf(obj + eoff, out, want);
        return (int)want;
    } @catch (NSException *ex) {
        return -1;
    }
}

/* 找到包含 a 的快照区间索引；-1 = 不在任何区间 */
static int dbg_region_idx(uint64_t a) {
    /* v51：区间按 start 升序（vm_map entry 链表有序）→ 二分查找；未命中退回线性兜底 */
    int lo = 0, hi = g_rcount - 1, ans = -1;
    while (lo <= hi) {
        int mid = (lo + hi) >> 1;
        if (g_rstart[mid] <= a) { ans = mid; lo = mid + 1; } else hi = mid - 1;
    }
    if (ans >= 0 && a < g_rend[ans]) return ans;
    for (int i = 0; i < g_rcount; i++) if (a >= g_rstart[i] && a < g_rend[i]) return i;
    return -1;
}

static struct vmshmem dbg_map_page_safe(uint64_t vmMap, uint64_t addr) {
    struct vmshmem s;
    memset(&s, 0, sizeof(s));
    @try {
        /* 安全闸1：只对 attach 时快照区间内的地址做 vmmapremotepage（垃圾/越界地址直接跳过） */
        int ri = -1;
        if (vmMap == g_ctx.vmMap) {
            ri = dbg_region_idx(addr);
            if (ri < 0) { atomic_fetch_add(&g_map_skip, 1); return s; }
        }
        /* 安全闸2：该地址所属 entry 若是 submap / kernel_object，vmmapremotepage 会改写我们自己的 vm_map（崩溃源），直接跳过 */
        if (ri >= 0 && g_rentry[ri]) {
            struct vmmapentry e;
            memset(&e, 0, sizeof(e));
            ds_kreadbuf(g_rentry[ri], &e, sizeof(e));
            if (e.vme_kernel_object || e.is_sub_map) { atomic_fetch_add(&g_map_skip, 1); return s; }
        }
        s = vmmapremotepage((ri >= 0 && g_rmap[ri]) ? g_rmap[ri] : vmMap, addr);
    } @catch (NSException *e) { s.used = 0; s.localAddress = 0; s.port = 0; g_map_skip++; }
    return s;
}
int dbg_map_skipped(void) { return g_map_skip; }

void dbg_skip_stats(int *submap, int *kobj, int *shared, int *other) {
    if (submap) *submap = (int)g_skip_submap;
    if (kobj) *kobj = (int)g_skip_kobj;
    if (shared) *shared = (int)g_skip_shared;
    if (other) *other = (int)g_skip_other;
}
static void dbg_write_skip_log(void) {
    mkdir("/var/mobile/Media/lara-dbg", 0777);
    NSString *s = [NSString stringWithFormat:@"skipped=%d submap=%d kernel_object=%d shared=%d other=%d\n", (int)g_map_skip, (int)g_skip_submap, (int)g_skip_kobj, (int)g_skip_shared, (int)g_skip_other];
    [s writeToFile:@"/var/mobile/Media/lara-dbg/dbg-skipped.txt" atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static void dbg_page_unmap(struct vmshmem *s) {
    if (!s || !s->used) return;
    if (s->localAddress) mach_vm_deallocate(mach_task_self_, s->localAddress, DBG_PAGE);
    if (s->port) mach_port_deallocate(mach_task_self_, (mach_port_t)s->port);
    s->used = false;
}

/* 无锁版本：调用者已持锁 */
static int dbg_mem_read_locked(uint64_t addr, void *buf, uint32_t len) {
    if (!g_ctx.valid) return -1;
    if (len == 0) return 0;
    if (len > DBG_MAX_READ) return -2;

    uint8_t *out = (uint8_t *)buf;
    uint32_t done = 0;
    int pages = 0;
    int failed = 0;

    while (done < len) {
        if (++pages > 4096) return -4;
        uint64_t cur    = addr + done;
        uint64_t page   = cur & ~((uint64_t)DBG_PAGE - 1);
        uint32_t off    = (uint32_t)(cur & (DBG_PAGE - 1));
        uint32_t chunk  = DBG_PAGE - off;
        if (chunk > len - done) chunk = len - done;

        struct vmshmem s = dbg_map_page_safe(g_ctx.vmMap, page);
        if (!s.used) {
            /* v46：共享缓存页 → 本进程别名直读（同一虚拟地址、只读、字节相同） */
            if (g_sc_len && cur >= g_sc_base && (cur - g_sc_base) + chunk <= g_sc_len) {
                memcpy(out + done, (const void *)(uintptr_t)cur, chunk);
                done += chunk;
                continue;
            }
            /* 失败页：先试 vme_kernel_object 直读（只读），再退回填 0 */
            int kn = dbg_kobj_read_map_locked(g_ctx.vmMap, cur, out + done, chunk);
            if (kn > 0) {
                atomic_fetch_add(&g_kobj_reads, 1);
                done += (uint32_t)kn;
                continue;
            }
            memset(out + done, 0, chunk);   /* 不可映射页：填 0 并继续（部分读） */
            failed++;
            done += chunk;
            continue;
        }
        memcpy(out + done, (const void *)(uintptr_t)(s.localAddress + off), chunk);
        dbg_page_unmap(&s);
        done += chunk;
    }
    return failed ? -3 : 0;
}

/* 无锁版本 */
static int dbg_mem_write_locked(uint64_t addr, const void *buf, uint32_t len) {
    if (!g_ctx.valid) return -1;
    if (len == 0) return 0;
    if (len > DBG_MAX_READ) return -2;

    const uint8_t *in = (const uint8_t *)buf;
    uint32_t done = 0;
    int pages = 0;

    while (done < len) {
        if (++pages > (int)(DBG_MAX_READ / DBG_PAGE) + 2) return -4;
        uint64_t cur   = addr + done;
        uint64_t page  = cur & ~((uint64_t)DBG_PAGE - 1);
        uint32_t off   = (uint32_t)(cur & (DBG_PAGE - 1));
        uint32_t chunk = DBG_PAGE - off;
        if (chunk > len - done) chunk = len - done;

                @try {
            uint64_t ent = vmmapfindentry(g_ctx.vmMap, page);
            if (ent) { struct vmmapentry e; memset(&e, 0, sizeof(e)); ds_kreadbuf(ent, &e, sizeof(e)); if (e.is_shared) return -6; }
        } @catch (NSException *ex) {}struct vmshmem s = dbg_map_page_safe(g_ctx.vmMap, page);
        if (!s.used) return -3;
        memcpy((void *)(uintptr_t)(s.localAddress + off), in + done, chunk);
        dbg_page_unmap(&s);
        done += chunk;
    }

    /* 写后回读校验 */
    uint8_t *tmp = (uint8_t *)malloc(len);
    if (tmp) {
        int r = dbg_mem_read_locked(addr, tmp, len);
        int ok = (r == 0) && (memcmp(tmp, buf, len) == 0);
        free(tmp);
        if (!ok) return -5;
    }
    return 0;
}

/* v51：attach 快照回调（安全遍历，无 block） */
static int dbg_snap_cb(uint64_t start, uint64_t end, uint64_t entry, void *ctx) {
    (void)ctx;
    if (g_rcount >= DBG_MAX_REGIONS) return 1;
    if (start == 0 || start >= 0xffffff8000000000ULL) return 0;
    if (end <= start) return 0;
    g_rstart[g_rcount] = start;
    g_rend[g_rcount]   = end;
    g_rmap[g_rcount]   = g_ctx.vmMap;
    g_rentry[g_rcount] = entry;
    g_rcount++;
    return 0;
}

/* v51：区间列表回调（search 用） */
typedef struct { uint64_t *rss; uint64_t *ree; int n; } dbg_rlist_t;
static int dbg_rlist_cb(uint64_t s, uint64_t e, uint64_t entry, void *ctx) {
    (void)entry;
    dbg_rlist_t *rl = (dbg_rlist_t *)ctx;
    if (rl->n >= DBG_MAX_REGIONS) return 1;
    if (s == 0 || s >= 0xffffff8000000000ULL) return 0;
    if (e <= s) return 0;
    rl->rss[rl->n] = s; rl->ree[rl->n] = e; rl->n++;
    return 0;
}

/* ---------- 附加 / 分离 ---------- */

int dbg_attach_pid(pid_t pid) {
    int rc = 0;
    if (!ds_is_ready()) return -98;
    dbg_global_lock();
    dbg_reset_skip_counters();
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_thread_count = 0;
    g_rcount = 0;
    if (pid <= 0) rc = -10;
    else if (pid == getpid()) rc = -7;   /* 拒绝附加 LARA 自身：调试自身页表/写自身 __TEXT 会黑屏闪退 */
    else {
        @try {
            g_attach_stage = 2; uint64_t proc = procbypid(pid);
            if (!proc) rc = -11;
            else {
                g_attach_stage = 3; uint64_t task = taskbyproc(proc);
                if (!task || ((task & 0xffff000000000000ULL) != 0xffff000000000000ULL)) rc = -12;
                else {
                    g_attach_stage = 4; uint64_t vmMap = task_get_vm_map(task);
                    if (!vmMap || ((vmMap & 0xffff000000000000ULL) != 0xffff000000000000ULL)) rc = -13;
                    else {
                        g_ctx.valid = 1; g_ctx.pid = pid; g_ctx.proc = proc; g_ctx.task = task; g_ctx.vmMap = vmMap;
                        g_attach_stage = 5; uint64_t cur = ds_kread64(task + off_task_threads_next);
                        int guard = 0;
                        while (cur && ((cur & 0xffff000000000000ULL) == 0xffff000000000000ULL) && g_thread_count < DBG_MAX_THREADS && guard++ < 1024) {
                            g_threads[g_thread_count++] = cur;
                            cur = ds_kread64(cur + off_thread_task_threads_next);
                        }
                        g_attach_stage = 6; vmmapforeach_safe(vmMap, dbg_snap_cb, NULL, DBG_MAX_REGIONS);
                        /* v45: submap 不在 attach 展开（全量展开会让 attach 超过 30s 拿 watchdog）——改为读失败回退时按需下钻 */
                        g_attach_stage = 7; dbg_scan_modules_locked();
                        g_sres_count = 0;
                    }
                }
            }
        } @catch (NSException *e) {
            NSString *msg = [NSString stringWithFormat:@"stage: %d\nreason: %@\ncallStack:\n%@\n", g_attach_stage, e.reason, [[NSThread callStackSymbols] componentsJoinedByString:@"\n"]];
            fprintf(stderr, "[DBG] attach exception: %s\n", msg.UTF8String);
            mkdir("/var/mobile/Media/lara-dbg", 0777);
            [msg writeToFile:@"/var/mobile/Media/lara-dbg/dbg_exc.txt" atomically:YES encoding:NSUTF8StringEncoding error:nil];
            memset(&g_ctx, 0, sizeof(g_ctx));
            g_thread_count = 0; g_rcount = 0; g_mod_count = 0;
            rc = -99;
        }
    }
    dbg_global_unlock();
    if (rc == 0) dbg_write_skip_log();
    return rc;
}

void dbg_detach(void) {
    dbg_global_lock();
    dbg_bp_clear_locked();     /* 先把断点还原（持锁内联版，避免重入锁死） */
    dbg_watch_reset();
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_thread_count = 0;
    g_rcount = 0;
    g_mod_count = 0;
    g_sres_count = 0;
    dbg_global_unlock();
}

int dbg_is_attached(void) { return g_ctx.valid; }
pid_t dbg_attached_pid(void) { return g_ctx.valid ? g_ctx.pid : -1; }

int dbg_thread_list(void) {
    int n = 0;
    dbg_global_lock();
    if (g_ctx.valid) {
        @try {
            g_thread_count = 0;
            uint64_t cur = ds_kread64(g_ctx.task + off_task_threads_next);
            int guard = 0;
            while (cur && ((cur & 0xffff000000000000ULL) == 0xffff000000000000ULL) && g_thread_count < DBG_MAX_THREADS && guard++ < 1024) {
                g_threads[g_thread_count++] = cur;
                cur = ds_kread64(cur + off_thread_task_threads_next);
            }
        } @catch (NSException *e) { g_thread_count = 0; }
        n = g_thread_count;
    }
    dbg_global_unlock();
    return n;
}

int dbg_thread_count(void) { return g_thread_count; }
uint64_t dbg_thread_at(int idx) {
    if (idx < 0 || idx >= g_thread_count) return 0;
    return g_threads[idx];
}

/* ---------- 内存读写 ---------- */

int dbg_mem_read(uint64_t addr, void *buf, uint32_t len) {
    dbg_global_lock();
    int r = dbg_mem_read_locked(addr, buf, len);
    dbg_global_unlock();
    return r;
}

int dbg_mem_write(uint64_t addr, const void *buf, uint32_t len) {
    dbg_global_lock();
    int r = dbg_mem_write_locked(addr, buf, len);
    dbg_global_unlock();
    return r;
}

/* ---------- 区间列表 ---------- */

int dbg_region_count(void) { return g_rcount; }
int dbg_region_at(int idx, uint64_t *start, uint64_t *end) {
    if (idx < 0 || idx >= g_rcount) return -1;
    if (start) *start = g_rstart[idx];
    if (end)   *end   = g_rend[idx];
    return 0;
}

/* ---------- 软断点 ---------- */

static int dbg_bp_find(uint64_t addr) {
    for (int i = 0; i < DBG_MAX_BP; i++) {
        if (g_bps[i].used && g_bps[i].addr == addr) return i;
    }
    return -1;
}

static int dbg_bp_write_brk_locked(int i) {
    uint32_t brk = 0xD4200000u;    /* brk #0 */
    return dbg_mem_write_locked(g_bps[i].addr, &brk, 4);
}

static int dbg_bp_write_orig_locked(int i) {
    return dbg_mem_write_locked(g_bps[i].addr, &g_bps[i].orig, 4);
}

int dbg_bp_add(uint64_t addr) {
    dbg_global_lock();
    if (!g_ctx.valid) { dbg_global_unlock(); return -1; }

    int dup = dbg_bp_find(addr);
    if (dup >= 0) { dbg_global_unlock(); return dup; }

    /* 拒绝 dyld shared cache / 共享页（is_shared）：写 BRK 会改到所有进程共享的页 */
    {
        uint64_t ent = vmmapfindentry(g_ctx.vmMap, addr);
        if (ent) {
            struct vmmapentry e;
            memset(&e, 0, sizeof(e));
            ds_kreadbuf(ent, &e, sizeof(e));
            if (e.is_shared) { dbg_global_unlock(); return -6; }
        }
    }

    int idx = -1;
    for (int i = 0; i < DBG_MAX_BP; i++) { if (!g_bps[i].used) { idx = i; break; } }
    if (idx < 0) { dbg_global_unlock(); return -2; }

    uint32_t orig = 0;
    if (dbg_mem_read_locked(addr, &orig, 4) != 0) { dbg_global_unlock(); return -3; }

    g_bps[idx].used = 1;
    g_bps[idx].addr = addr;
    g_bps[idx].orig = orig;
    g_bps[idx].enabled = 1;
    g_bps[idx].hits = 0;

    int w = dbg_bp_write_brk_locked(idx);
    if (w != 0) { memset(&g_bps[idx], 0, sizeof(g_bps[idx])); dbg_global_unlock(); return w; }

    dbg_global_unlock();
    return idx;
}

int dbg_bp_del(int idx) {
    dbg_global_lock();
    if (idx < 0 || idx >= DBG_MAX_BP || !g_bps[idx].used) { dbg_global_unlock(); return -1; }
    int r = dbg_bp_write_orig_locked(idx);
    memset(&g_bps[idx], 0, sizeof(g_bps[idx]));
    dbg_global_unlock();
    return r;
}

int dbg_bp_enable(int idx, int on) {
    dbg_global_lock();
    if (idx < 0 || idx >= DBG_MAX_BP || !g_bps[idx].used) { dbg_global_unlock(); return -1; }
    int r = on ? dbg_bp_write_brk_locked(idx) : dbg_bp_write_orig_locked(idx);
    if (r == 0) g_bps[idx].enabled = on ? 1 : 0;
    dbg_global_unlock();
    return r;
}

int dbg_bp_count(void) {
    int n = 0;
    for (int i = 0; i < DBG_MAX_BP; i++) if (g_bps[i].used) n++;
    return n;
}

int dbg_bp_get(int idx, uint64_t *addr, uint32_t *orig, int *enabled, int *hits) {
    if (idx < 0 || idx >= DBG_MAX_BP || !g_bps[idx].used) return -1;
    if (addr) *addr = g_bps[idx].addr;
    if (orig) *orig = g_bps[idx].orig;
    if (enabled) *enabled = g_bps[idx].enabled;
    if (hits) *hits = g_bps[idx].hits;
    return 0;
}

/* 无锁清理（dbg_detach 持锁时调用） */
static void dbg_bp_clear_locked(void) {
    for (int i = 0; i < DBG_MAX_BP; i++) {
        if (g_bps[i].used && g_bps[i].enabled) dbg_bp_write_orig_locked(i);
        memset(&g_bps[i], 0, sizeof(g_bps[i]));
    }
}

void dbg_bp_clear(void) {
    dbg_global_lock();
    dbg_bp_clear_locked();
    dbg_global_unlock();
}

/* ---------- 模块（按区间扫 Mach-O magic） ---------- */


static void dbg_expand_submaps(void) {
    int orig = g_rcount;
    for (int i = 0; i < orig && g_rcount < DBG_MAX_REGIONS; i++) {
        @try {
            uint64_t ent = vmmapfindentry(g_rmap[i], g_rstart[i]);
            if (!ent) continue;
            struct vmmapentry e; memset(&e, 0, sizeof(e));
            ds_kreadbuf(ent, &e, sizeof(e));
            if (!e.is_sub_map) continue;
            uint64_t sub = ((uint64_t)e.vme_submap) << 2;   /* v44: 62-bit bitfield 起点 bit2，需左移 2 还原成指针 */
            if (!sub) continue;
            vmmapiterateentries(sub, ^(uint64_t s, uint64_t en, uint64_t ent2, BOOL *stop) {
                if (g_rcount >= DBG_MAX_REGIONS) { *stop = YES; return; }
                if (s == 0 || s >= 0xffffff8000000000ULL || en <= s) return;
                g_rstart[g_rcount] = s; g_rend[g_rcount] = en; g_rmap[g_rcount] = sub; g_rentry[g_rcount] = ent2; g_rcount++;
            });
        } @catch (NSException *ex) { g_skip_submap++; }
    }
}
static void dbg_scan_modules_locked(void) {
    g_mod_count = 0;
    long scan_t0 = dbg_now_ms();
    for (int i = 0; i < g_rcount && g_mod_count < 256; i++) {
        if (dbg_now_ms() - scan_t0 > 5000) break;   /* v45: 扫描时间预算 5s */
        @try {
            uint64_t rs = g_rstart[i], re = g_rend[i];
            if (re - rs < 0x1000) continue;
            uint64_t page = rs & ~((uint64_t)DBG_PAGE - 1);
            uint32_t magic = 0;
            struct vmshmem s = dbg_map_page_safe(g_rmap[i], rs);
            if (s.used) {
                magic = *(volatile uint32_t *)(uintptr_t)(s.localAddress + (uint32_t)(rs & (DBG_PAGE - 1)));
                dbg_page_unmap(&s);
            } else {
                struct vmshmem s2 = dbg_map_page_safe(g_rmap[i], page);
                if (!s2.used) {
                    uint32_t km = 0;
                    if (dbg_kobj_read_map_locked(g_rmap[i], rs, (uint8_t *)&km, 4) == 4) {
                        magic = km;
                        atomic_fetch_add(&g_kobj_reads, 1);
                    } else {
                        @try {
                            uint64_t ent = vmmapfindentry(g_rmap[i], rs);
                            if (ent) {
                                struct vmmapentry e; memset(&e, 0, sizeof(e));
                                ds_kreadbuf(ent, &e, sizeof(e));
                                if (e.is_sub_map) g_skip_submap++;
                                else if (e.vme_kernel_object) g_skip_kobj++;
                                else if (e.is_shared) g_skip_shared++;
                                else g_skip_other++;
                            } else g_skip_other++;
                        } @catch (NSException *e2) { g_skip_other++; }
                        continue;
                    }
                } else {
                    magic = *(volatile uint32_t *)(uintptr_t)(s2.localAddress + (rs - page));
                    dbg_page_unmap(&s2);
                }
            }
            if (magic == 0xfeedfacf || magic == 0xfeedface || magic == 0xcafebabe || magic == 0xbebafeca) {
                g_mod_base[g_mod_count] = rs;
                g_mod_size[g_mod_count] = re - rs;
                g_mod_count++;
            }
        } @catch (NSException *e) {
            /* skip problematic region (submap / kernel_object / invalid kaddr) */
            continue;
        }
    }
}

int dbg_module_count(void) { return g_mod_count; }

int dbg_module_at(int idx, uint64_t *base, uint64_t *size) {
    if (idx < 0 || idx >= g_mod_count) return -1;
    if (base) *base = g_mod_base[idx];
    if (size) *size = g_mod_size[idx];
    return 0;
}

/* ---------- 内存搜索（首次 + 再次筛选） ---------- */

static int dbg_val_size(int type) {
    switch (type) {
        case 0: return 1;   /* i8  */
        case 1: return 2;   /* i16 */
        case 2: return 4;   /* i32 */
        case 3: return 8;   /* i64 */
        case 4: return 4;   /* f32 */
        case 5: return 8;   /* f64 */
        default: return 0;
    }
}

int dbg_search_start(uint64_t start, uint64_t end, int type, const void *val, int vlen) {
    dbg_global_lock();
    if (!g_ctx.valid) { dbg_global_unlock(); return -1; }
    int sz = dbg_val_size(type);
    if (!sz || !val || vlen != sz) { dbg_global_unlock(); return -2; }

    g_sres_count = 0;
    for (int ri = 0; ri < g_rcount && g_sres_count < DBG_SEARCH_MAX; ri++) {
        uint64_t rs = g_rstart[ri], re = g_rend[ri];
        if (re <= start || rs >= end) continue;
        if (rs < start) rs = start;
        if (re > end)   re = end;

        uint64_t page = rs & ~((uint64_t)DBG_PAGE - 1);
        while (page < re && g_sres_count < DBG_SEARCH_MAX) {
            struct vmshmem s = dbg_map_page_safe(g_ctx.vmMap, page);
            if (s.used) {
                uint64_t ps = (rs > page) ? rs : page;
                uint64_t pe = (re < page + DBG_PAGE) ? re : page + DBG_PAGE;
                int off0 = (int)(ps - page);
                int offe = (int)(pe - page);
                const uint8_t *base = (const uint8_t *)(uintptr_t)s.localAddress;
                for (int o = off0; o + sz <= offe; o++) {
                    if (memcmp(base + o, val, (size_t)sz) == 0) {
                        g_sres[g_sres_count++] = page + (uint64_t)o;
                        if (g_sres_count >= DBG_SEARCH_MAX) break;
                    }
                }
                dbg_page_unmap(&s);
            }
            page += DBG_PAGE;
        }
    }

    int n = g_sres_count;
    dbg_global_unlock();
    return n;
}

int dbg_search_next(int type, const void *val, int vlen) {
    dbg_global_lock();
    if (!g_ctx.valid) { dbg_global_unlock(); return -1; }
    int sz = dbg_val_size(type);
    if (!sz || !val || vlen != sz) { dbg_global_unlock(); return -2; }

    int n = 0;
    uint8_t buf[8];
    for (int i = 0; i < g_sres_count; i++) {
        if (dbg_mem_read_locked(g_sres[i], buf, (uint32_t)sz) == 0 &&
            memcmp(buf, val, (size_t)sz) == 0) {
            g_sres[n++] = g_sres[i];
        }
    }
    g_sres_count = n;
    dbg_global_unlock();
    return n;
}

int dbg_search_count(void) { return g_sres_count; }

int dbg_search_get(int idx, uint64_t *addr) {
    dbg_global_lock();
    if (idx < 0 || idx >= g_sres_count) { dbg_global_unlock(); return -1; }
    if (addr) *addr = g_sres[idx];
    dbg_global_unlock();
    return 0;
}

void dbg_search_reset(void) { g_sres_count = 0; }

/* ---------- 扩展搜索：比较 / 模糊 / 对齐 ---------- */

static int64_t dbg_i(const uint8_t *p, int type) {
    switch (type) {
        case 0: return (int8_t)p[0];
        case 1: { int16_t v; memcpy(&v, p, 2); return v; }
        case 2: { int32_t v; memcpy(&v, p, 4); return v; }
        default: { int64_t v; memcpy(&v, p, 8); return v; }
    }
}

static double dbg_d(const uint8_t *p, int type) {
    if (type == 4) { float f; memcpy(&f, p, 4); return (double)f; }
    double d; memcpy(&d, p, 8); return d;
}

/* a=当前值 b=val c=val2(可 NULL)；返回 1 命中 */
static int dbg_cmp_eval(int type, int cmp, const uint8_t *a, const uint8_t *b, const uint8_t *c) {
    if (type <= 3) {
        int64_t x = dbg_i(a, type), y = dbg_i(b, type), z = c ? dbg_i(c, type) : 0;
        switch (cmp) {
            case 0: return x == y;
            case 1: return x != y;
            case 2: return x > y;
            case 3: return x < y;
            case 4: return x >= y;
            case 5: return x <= y;
            case 6: return x >= y && x <= z;
            case 7: { int64_t d = x - y; if (d < 0) d = -d; return d <= z; }
            default: return 0;
        }
    } else {
        double x = dbg_d(a, type), y = dbg_d(b, type), z = c ? dbg_d(c, type) : 0;
        switch (cmp) {
            case 0: return x == y;
            case 1: return x != y;
            case 2: return x > y;
            case 3: return x < y;
            case 4: return x >= y;
            case 5: return x <= y;
            case 6: return x >= y && x <= z;
            case 7: { double d = x - y; if (d < 0) d = -d; return d <= z; }
            default: return 0;
        }
    }
}

static volatile int g_search_cancel = 0;
static volatile int g_search_busy = 0;
static volatile int g_search_pct = 0;

int dbg_search_busy(void) { return g_search_busy; }
int dbg_search_progress(void) { return g_search_pct; }
void dbg_search_cancel(void) { g_search_cancel = 1; }

/* 扩展搜索：逐页解锁（不长时间占全局锁）+ 取消 + 进度 + 每次重新抓区间 */
int dbg_search_start_ex(uint64_t start, uint64_t end, int type, int cmp,
                        const void *val, const void *val2, int vlen, int align) {
    if (g_search_busy) return -5;
    int sz = dbg_val_size(type);
    if (!sz || !val || vlen != sz) return -2;
    if (cmp < 0 || cmp > 7) return -3;
    if (align <= 0) align = 1;
    if (align > 8) align = 8;

    uint8_t vb[8], v2b[8];
    memset(vb, 0, sizeof(vb)); memset(v2b, 0, sizeof(v2b));
    memcpy(vb, val, (size_t)sz);
    if (val2) memcpy(v2b, val2, (size_t)sz);

    dbg_reset_skip_counters();
    g_search_busy = 1; g_search_cancel = 0; g_search_pct = 0;

    uint64_t *rss = (uint64_t *)malloc(sizeof(uint64_t) * DBG_MAX_REGIONS);
    uint64_t *ree = (uint64_t *)malloc(sizeof(uint64_t) * DBG_MAX_REGIONS);
    if (!rss || !ree) { free(rss); free(ree); g_search_busy = 0; return -9; }
    int rcount = 0;
    uint64_t vmMap = 0;

    dbg_global_lock();
    if (!g_ctx.valid) { dbg_global_unlock(); g_search_busy = 0; return -1; }
    vmMap = g_ctx.vmMap;
    {
        dbg_rlist_t rl = { rss, ree, 0 };
        vmmapforeach_safe(vmMap, dbg_rlist_cb, &rl, DBG_MAX_REGIONS);
        rcount = rl.n;
    }
    g_sres_count = 0;
    dbg_global_unlock();

    uint8_t *buf = (uint8_t *)malloc(DBG_PAGE);
    if (!buf) { g_search_busy = 0; return -9; }

    for (int ri = 0; ri < rcount && g_sres_count < DBG_SEARCH_MAX && !g_search_cancel; ri++) {
        g_search_pct = (rcount > 1) ? (ri * 100 / rcount) : 0;
        uint64_t rs = rss[ri], re = ree[ri];
        if (re <= start || rs >= end) continue;
        if (rs < start) rs = start;
        if (re > end)   re = end;

        uint64_t page = rs & ~((uint64_t)DBG_PAGE - 1);
        while (page < re && g_sres_count < DBG_SEARCH_MAX && !g_search_cancel) {
            int okmap = 0;
            dbg_global_lock();
            struct vmshmem s = dbg_map_page_safe(vmMap, page);
            if (s.used) {
                memcpy(buf, (const void *)(uintptr_t)s.localAddress, DBG_PAGE);
                okmap = 1;
                dbg_page_unmap(&s);
            }
            dbg_global_unlock();

            if (okmap) {
                uint64_t ps = (rs > page) ? rs : page;
                uint64_t pe = (re < page + DBG_PAGE) ? re : page + DBG_PAGE;
                int off0 = (int)(ps - page), offe = (int)(pe - page);
                int rem = (int)((page + (uint64_t)off0) % (uint64_t)align);
                if (rem) off0 += align - rem;
                for (int o = off0; o + sz <= offe; o += align) {
                    if (dbg_cmp_eval(type, cmp, buf + o, vb, v2b)) {
                        dbg_global_lock();
                        g_sres[g_sres_count] = page + (uint64_t)o;
                        memcpy(g_sres_prev[g_sres_count], buf + o, (size_t)sz);
                        g_sres_count++;
                        dbg_global_unlock();
                        if (g_sres_count >= DBG_SEARCH_MAX) break;
                    }
                }
            }
            page += DBG_PAGE;
        }
    }
    free(buf);
    free(rss); free(ree);

    dbg_global_lock();
    int n = g_sres_count;
    dbg_global_unlock();
    g_search_pct = 100;
    g_search_busy = 0;
    return n;
}

int dbg_search_next_ex(int type, int cmp, const void *val, const void *val2,
                       int vlen, int align) {
    (void)align;
    if (g_search_busy) return -5;
    int sz = dbg_val_size(type);
    if (!sz) return -2;
    if (cmp < 8 && (!val || vlen != sz)) return -2;

    uint8_t vb[8], v2b[8];
    memset(vb, 0, sizeof(vb)); memset(v2b, 0, sizeof(v2b));
    if (val) memcpy(vb, val, (size_t)(vlen > 8 ? 8 : vlen));
    if (val2) memcpy(v2b, val2, (size_t)(vlen > 8 ? 8 : vlen));

    g_search_busy = 1; g_search_cancel = 0; g_search_pct = 0;

    dbg_global_lock();
    int total = g_sres_count;
    dbg_global_unlock();

    int n = 0;
    uint8_t buf[8];

    for (int i = 0; i < total && !g_search_cancel; i++) {
        g_search_pct = total ? (i * 100 / total) : 100;
        dbg_global_lock();
        uint64_t addr = g_sres[i];
        uint8_t prev[8];
        memcpy(prev, g_sres_prev[i], 8);
        int r = dbg_mem_read_locked(addr, buf, (uint32_t)sz);
        int hit = 0;
        if (r == 0) {
            if (cmp <= 7) {
                hit = dbg_cmp_eval(type, cmp, buf, vb, v2b);
            } else if (type <= 3) {
                int64_t cur = dbg_i(buf, type), pv = dbg_i(prev, type);
                if (cmp == 8) hit = (cur != pv);
                else if (cmp == 9) hit = (cur > pv);
                else if (cmp == 10) hit = (cur < pv);
                else if (cmp == 11) hit = (cur == pv);
            } else {
                double cur = dbg_d(buf, type), pv = dbg_d(prev, type);
                if (cmp == 8) hit = (cur != pv);
                else if (cmp == 9) hit = (cur > pv);
                else if (cmp == 10) hit = (cur < pv);
                else if (cmp == 11) hit = (cur == pv);
            }
            if (hit) {
                g_sres[n] = addr;
                memcpy(g_sres_prev[n], buf, (size_t)sz);
                n++;
            }
        }
        dbg_global_unlock();
    }

    dbg_global_lock();
    g_sres_count = n;
    dbg_global_unlock();
    g_search_pct = 100;
    g_search_busy = 0;
    return n;
}
/* ---------- bytes / AOB search ---------- */
int dbg_search_bytes(uint64_t start, uint64_t end, const uint8_t *pat, const uint8_t *mask, int plen, int align) {
    if (g_search_busy) return -5;
    if (!pat || plen <= 0 || plen > 4096) return -2;
    if (align <= 0) align = 1;
    if (align > 8) align = 8;

    uint8_t *pbuf = (uint8_t *)malloc((size_t)plen);
    uint8_t *mbuf = (uint8_t *)malloc((size_t)plen);
    if (!pbuf || !mbuf) { free(pbuf); free(mbuf); return -9; }
    memcpy(pbuf, pat, (size_t)plen);
    for (int i = 0; i < plen; i++) mbuf[i] = (mask ? mask[i] : 0xFF);

    dbg_reset_skip_counters();
    g_search_busy = 1; g_search_cancel = 0; g_search_pct = 0;

    uint64_t *rss = (uint64_t *)malloc(sizeof(uint64_t) * DBG_MAX_REGIONS);
    uint64_t *ree = (uint64_t *)malloc(sizeof(uint64_t) * DBG_MAX_REGIONS);
    if (!rss || !ree) { free(rss); free(ree); g_search_busy = 0; return -9; }
    int rcount = 0;
    uint64_t vmMap = 0;
    dbg_global_lock();
    if (!g_ctx.valid) { dbg_global_unlock(); g_search_busy = 0; free(pbuf); free(mbuf); return -1; }
    vmMap = g_ctx.vmMap;
    {
        dbg_rlist_t rl = { rss, ree, 0 };
        vmmapforeach_safe(vmMap, dbg_rlist_cb, &rl, DBG_MAX_REGIONS);
        rcount = rl.n;
    }
    g_sres_count = 0;
    dbg_global_unlock();

    uint8_t *buf = (uint8_t *)malloc(DBG_PAGE);
    if (!buf) { g_search_busy = 0; free(pbuf); free(mbuf); return -9; }

    for (int ri = 0; ri < rcount && g_sres_count < DBG_SEARCH_MAX && !g_search_cancel; ri++) {
        g_search_pct = (rcount > 1) ? (ri * 100 / rcount) : 0;
        uint64_t rs = rss[ri], re = ree[ri];
        if (re <= start || rs >= end) continue;
        if (rs < start) rs = start;
        if (re > end) re = end;

        uint64_t page = rs & ~((uint64_t)DBG_PAGE - 1);
        while (page < re && g_sres_count < DBG_SEARCH_MAX && !g_search_cancel) {
            int okmap = 0;
            dbg_global_lock();
            struct vmshmem s = dbg_map_page_safe(vmMap, page);
            if (s.used) {
                memcpy(buf, (const void *)(uintptr_t)s.localAddress, DBG_PAGE);
                okmap = 1;
                dbg_page_unmap(&s);
            }
            dbg_global_unlock();
            if (okmap) {
                uint64_t ps = (rs > page) ? rs : page;
                uint64_t pe = (re < page + DBG_PAGE) ? re : page + DBG_PAGE;
                int off0 = (int)(ps - page), offe = (int)(pe - page);
                for (int o = off0; o + plen <= offe; o += align) {
                    int ok = 1;
                    for (int k = 0; k < plen; k++) {
                        if (mbuf[k] && ((buf[o + k] ^ pbuf[k]) & mbuf[k])) { ok = 0; break; }
                    }
                    if (ok) {
                        dbg_global_lock();
                        g_sres[g_sres_count] = page + (uint64_t)o;
                        memset(g_sres_prev[g_sres_count], 0, 8);
                        g_sres_count++;
                        dbg_global_unlock();
                        if (g_sres_count >= DBG_SEARCH_MAX) break;
                    }
                }
            }
            page += DBG_PAGE;
        }
    }
    free(buf); free(pbuf); free(mbuf); free(rss); free(ree);
    dbg_global_lock();
    int n = g_sres_count;
    dbg_global_unlock();
    g_search_pct = 100;
    g_search_busy = 0;
    return n;
}

/* ---------- freeze list ---------- */
typedef struct { int used; uint64_t addr; int len; uint8_t data[16]; } dbg_freeze_t;
static dbg_freeze_t g_frz[64];

int dbg_freeze_add(uint64_t addr, const void *data, int len) {
    if (!data || len <= 0 || len > 16) return -2;
    dbg_global_lock();
    if (!g_ctx.valid) { dbg_global_unlock(); return -1; }
    int idx = -1;
    for (int i = 0; i < 64; i++) {
        if (g_frz[i].used && g_frz[i].addr == addr) { idx = i; break; }
        if (!g_frz[i].used && idx < 0) idx = i;
    }
    if (idx < 0) { dbg_global_unlock(); return -3; }
    g_frz[idx].used = 1; g_frz[idx].addr = addr; g_frz[idx].len = len;
    memset(g_frz[idx].data, 0, sizeof(g_frz[idx].data));
    memcpy(g_frz[idx].data, data, (size_t)len);
    dbg_global_unlock();
    return idx;
}

int dbg_freeze_del(int idx) {
    dbg_global_lock();
    if (idx < 0 || idx >= 64 || !g_frz[idx].used) { dbg_global_unlock(); return -1; }
    memset(&g_frz[idx], 0, sizeof(g_frz[idx]));
    dbg_global_unlock();
    return 0;
}

int dbg_freeze_count(void) {
    int n = 0;
    for (int i = 0; i < 64; i++) if (g_frz[i].used) n++;
    return n;
}

int dbg_freeze_get(int idx, uint64_t *addr, uint8_t *data, int *len) {
    if (idx < 0 || idx >= 64 || !g_frz[idx].used) return -1;
    if (addr) *addr = g_frz[idx].addr;
    if (len) *len = g_frz[idx].len;
    if (data) memcpy(data, g_frz[idx].data, (size_t)g_frz[idx].len);
    return 0;
}

int dbg_freeze_tick(void) {
    int n = 0;
    dbg_global_lock();
    if (!g_ctx.valid) { dbg_global_unlock(); return -1; }
    for (int i = 0; i < 64; i++) {
        if (!g_frz[i].used) continue;
        if (dbg_mem_write_locked(g_frz[i].addr, g_frz[i].data, (uint32_t)g_frz[i].len) == 0) n++;
    }
    dbg_global_unlock();
    return n;
}

void dbg_freeze_clear(void) { memset(g_frz, 0, sizeof(g_frz)); }

/* ---------- dump ---------- */
int dbg_dump(uint64_t addr, uint32_t len, const char *path) {
    if (!path || !g_ctx.valid) return -1;
    if (len == 0 || len > 256u * 1024u * 1024u) return -2;
    FILE *f = fopen(path, "wb");
    if (!f) return -3;
    uint8_t *buf = (uint8_t *)malloc(0x10000);
    if (!buf) { fclose(f); return -9; }
    uint32_t done = 0;
    while (done < len) {
        uint32_t n = (len - done > 0x10000) ? 0x10000 : (len - done);
        int r = dbg_mem_read(addr + done, buf, n);
        if (r != 0) memset(buf, 0, n);
        fwrite(buf, 1, n, f);
        done += n;
    }
    free(buf);
    fclose(f);
    return 0;
}

/* ---------- batch write ---------- */
int dbg_write_many(const uint64_t *addrs, const void *data, int size, int count) {
    if (!addrs || !data || size <= 0 || count <= 0) return -2;
    int ok = 0;
    for (int i = 0; i < count; i++) {
        if (dbg_mem_write(addrs[i], data, (uint32_t)size) == 0) ok++;
    }
    return ok;
}
/* ---------- 软件观察点（轮询监视，非硬件 debug 寄存器） ---------- */
#define DBG_MAX_WATCH 32
typedef struct { int used; uint64_t addr; int len; uint8_t val[8]; uint8_t oldv[8]; int hits; } dbg_watch_t;
static dbg_watch_t g_watch[DBG_MAX_WATCH];
static _Atomic int g_watch_run = 0;
static _Atomic int g_watch_interval = 200;
static pthread_t g_watch_thr;
static int g_watch_thr_started = 0;

static void *dbg_watch_thread(void *arg) {
    (void)arg;
    for (;;) {
        if (atomic_load(&g_watch_run)) {
            @try { if (g_ctx.valid) dbg_watch_poll(); }
            @catch (NSException *ex) {}   /* v52: 后台线程里绝不放过异常（未捕获异常 = 进程 abort/闪退） */
        }
        int ms = atomic_load(&g_watch_interval);
        if (ms < 50) ms = 50;
        usleep((useconds_t)ms * 1000);
    }
    return NULL;
}

static void dbg_watch_reset(void) {
    memset(g_watch, 0, sizeof(g_watch));
    atomic_store(&g_watch_run, 0);
}

int dbg_watch_add(uint64_t addr, int len) {
    if (len <= 0 || len > 8) return -2;
    dbg_global_lock();
    if (!g_ctx.valid) { dbg_global_unlock(); return -1; }
    int idx = -1;
    for (int i = 0; i < DBG_MAX_WATCH; i++) if (!g_watch[i].used) { idx = i; break; }
    if (idx < 0) { dbg_global_unlock(); return -3; }
    uint8_t v[8] = {0};
    if (dbg_mem_read_locked(addr, v, (uint32_t)len) != 0) { dbg_global_unlock(); return -4; }
    memset(&g_watch[idx], 0, sizeof(g_watch[idx]));
    g_watch[idx].used = 1; g_watch[idx].addr = addr; g_watch[idx].len = len;
    memcpy(g_watch[idx].val, v, (size_t)len);
    memcpy(g_watch[idx].oldv, v, (size_t)len);
    dbg_global_unlock();
    return idx;
}

int dbg_watch_del(int idx) {
    if (idx < 0 || idx >= DBG_MAX_WATCH) return -1;
    dbg_global_lock();
    if (!g_watch[idx].used) { dbg_global_unlock(); return -2; }
    memset(&g_watch[idx], 0, sizeof(g_watch[idx]));
    dbg_global_unlock();
    return 0;
}

int dbg_watch_count(void) {
    int n = 0;
    for (int i = 0; i < DBG_MAX_WATCH; i++) if (g_watch[i].used) n++;
    return n;
}

int dbg_watch_get(int idx, uint64_t *addr, int *len, int *hits, uint8_t *oldv, uint8_t *newv) {
    if (idx < 0 || idx >= DBG_MAX_WATCH || !g_watch[idx].used) return -1;
    if (addr) *addr = g_watch[idx].addr;
    if (len) *len = g_watch[idx].len;
    if (hits) *hits = g_watch[idx].hits;
    if (oldv) memcpy(oldv, g_watch[idx].oldv, (size_t)g_watch[idx].len);
    if (newv) memcpy(newv, g_watch[idx].val, (size_t)g_watch[idx].len);
    return 0;
}

int dbg_watch_poll(void) {
    int changed = 0;
    dbg_global_lock();
    if (g_ctx.valid) {
        for (int i = 0; i < DBG_MAX_WATCH; i++) {
            if (!g_watch[i].used) continue;
            uint8_t cur[8] = {0};
            if (dbg_mem_read_locked(g_watch[i].addr, cur, (uint32_t)g_watch[i].len) != 0) continue;
            if (memcmp(cur, g_watch[i].val, (size_t)g_watch[i].len) != 0) {
                memcpy(g_watch[i].oldv, g_watch[i].val, (size_t)g_watch[i].len);
                memcpy(g_watch[i].val, cur, (size_t)g_watch[i].len);
                g_watch[i].hits++;
                changed++;
            }
        }
    }
    dbg_global_unlock();
    return changed;
}

int dbg_watch_start(int interval_ms) {
    if (interval_ms < 50) interval_ms = 50;
    if (interval_ms > 60000) interval_ms = 60000;
    atomic_store(&g_watch_interval, interval_ms);
    if (!g_watch_thr_started) {
        if (pthread_create(&g_watch_thr, NULL, dbg_watch_thread, NULL) != 0) return -1;
        pthread_detach(g_watch_thr);
        g_watch_thr_started = 1;
    }
    atomic_store(&g_watch_run, 1);
    return 0;
}
void dbg_watch_stop(void) { atomic_store(&g_watch_run, 0); }
int dbg_watch_running(void) { return atomic_load(&g_watch_run); }
/* ---------- 命令局部页缓存读器（v35） ---------- */
static int dbg_fetch_page_into(uint64_t vmMap, uint64_t page, void *out) {
    int ri = -1;
    if (vmMap == g_ctx.vmMap) {
        ri = dbg_region_idx(page);
        if (ri < 0) { atomic_fetch_add(&g_map_skip, 1); return -3; }
    }
    if (ri >= 0 && g_rentry[ri]) {
        @try {
            struct vmmapentry e;
            memset(&e, 0, sizeof(e));
            ds_kreadbuf(g_rentry[ri], &e, sizeof(e));
            if (e.vme_kernel_object || e.is_sub_map) { atomic_fetch_add(&g_map_skip, 1); return -3; }
        } @catch (NSException *ex) { atomic_fetch_add(&g_map_skip, 1); return -3; }
    }
    dbg_global_lock();
    struct vmshmem s = dbg_map_page_safe(vmMap, page);
    if (!s.used) { dbg_global_unlock(); return -3; }
    memcpy(out, (const void *)(uintptr_t)s.localAddress, DBG_PAGE);
    dbg_page_unmap(&s);
    dbg_global_unlock();
    return 0;
}

int dbg_reader_init(dbg_reader_t *r, uint64_t vmMap, int max_pages) {
    if (!r) return -1;
    memset(r, 0, sizeof(*r));
    r->vmMap = vmMap ? vmMap : g_ctx.vmMap;
    if (max_pages <= 0 || max_pages > DBG_RD_MAXP) max_pages = DBG_RD_MAXP;
    r->max_pages = max_pages;
    r->max_reads = 65536;   /* v47: 4096 会被候选链探测耗尽 → 后续读全 -6 */
    return 0;
}

int dbg_reader_read(dbg_reader_t *r, uint64_t addr, void *dst, uint32_t len) {
    if (!r || !dst) return -1;
    if (len > 65536u) return -2;
    if (g_sc_len && addr >= g_sc_base && (addr - g_sc_base) + len <= g_sc_len) {
        memcpy(dst, (const void *)(uintptr_t)addr, len);   /* v46 共享缓存别名读 */
        return 0;
    }
    uint8_t *out = (uint8_t *)dst;
    uint32_t done = 0;
    while (done < len) {
        if (++r->reads > r->max_reads) return -6;
        uint64_t cur = addr + done;
        uint64_t page = cur & ~((uint64_t)DBG_PAGE - 1);
        uint32_t off = (uint32_t)(cur & (DBG_PAGE - 1));
        uint32_t chunk = DBG_PAGE - off;
        if (chunk > len - done) chunk = len - done;
        int idx = -1;
        for (int i = 0; i < r->n; i++) if (r->pg[i] == page) { idx = i; break; }
        if (idx < 0) {
            if (r->n >= r->max_pages) return -7;
            if (!r->buf[r->n]) {
                r->buf[r->n] = (uint8_t *)malloc(DBG_PAGE);
                if (!r->buf[r->n]) return -9;
            }
            idx = r->n;
            r->pg[idx] = page;
            r->st[idx] = 0;
            r->n++;
        }
        if (r->st[idx] == 0) {
            int fr = dbg_fetch_page_into(r->vmMap, page, r->buf[idx]);
            r->st[idx] = (fr == 0) ? 1 : 2;
            if (fr == 0) r->mapped++; else r->skipped++;
        }
        if (r->st[idx] != 1) return -3;
        memcpy(out + done, r->buf[idx] + off, chunk);
        done += chunk;
    }
    return 0;
}

void dbg_reader_free(dbg_reader_t *r) {
    if (!r) return;
    for (int i = 0; i < r->n && i < DBG_RD_MAXP; i++) {
        if (r->buf[i]) free(r->buf[i]);
        r->buf[i] = NULL;
    }
    r->n = 0;
}

/* ---------- v43 只读诊断（v51 全量异常兜底，锁必释放） ---------- */
int dbg_diag_read(uint64_t addr, char *out, size_t outsz) {
    if (!out || outsz == 0) return -2;
    out[0] = 0;
    size_t used = 0;
#define DIAG(...) do { int _n = snprintf(out + used, outsz - used, __VA_ARGS__); if (_n > 0 && used + (size_t)_n < outsz) used += (size_t)_n; } while (0)
    dbg_global_lock();
    @try {
        if (!g_ctx.valid) {
            DIAG("not attached\n");
        } else {
            uint64_t page = addr & ~((uint64_t)DBG_PAGE - 1);
            int ri = dbg_region_idx(page);
            DIAG("addr=%#llx page=%#llx ri=%d rcount=%d\n", (unsigned long long)addr, (unsigned long long)page, ri, g_rcount);
            if (ri >= 0) DIAG(" region=[%#llx,%#llx) rmap=%#llx rentry=%#llx\n",
                              (unsigned long long)g_rstart[ri], (unsigned long long)g_rend[ri],
                              (unsigned long long)g_rmap[ri], (unsigned long long)g_rentry[ri]);
            struct vmmapentry leaf;
            memset(&leaf, 0, sizeof(leaf));
            int have_leaf = 0;
            uint64_t ent = vmmapfindentry(g_ctx.vmMap, addr);
            DIAG(" findentry=%#llx\n", (unsigned long long)ent);
            if (ent) {
                struct vmmapentry e;
                memset(&e, 0, sizeof(e));
                ds_kreadbuf(ent, &e, sizeof(e));
                DIAG(" L0 ent=%#llx [%#llx,%#llx) submap=%d sub=%#llx kobj=%d shared=%d or_delta=%#x off=%#llx prot=%d\n",
                     (unsigned long long)ent, (unsigned long long)e.links.start, (unsigned long long)e.links.end,
                     (int)e.is_sub_map, (unsigned long long)((uint64_t)e.vme_submap << 2), (int)e.vme_kernel_object,
                     (int)e.is_shared, (unsigned)e.vme_object_or_delta, (unsigned long long)(uint64_t)e.vme_offset, (int)e.protection);
                leaf = e; have_leaf = 1;
            }
            if (have_leaf) {
                struct vmpackingparams pp;
                memset(&pp, 0, sizeof(pp));
                pp.vmpp_base = VM_MIN_KERNEL_ADDRESS; pp.vmpp_bits = 31; pp.vmpp_shift = 6;
                pp.vmpp_base_relative = VM_PACKING_IS_BASE_RELATIVE(&pp) ? 1 : 0;
                uint64_t obj = vmunpackptr((uint64_t)leaf.vme_object_or_delta, &pp);
                uint64_t eoff = (addr - leaf.links.start) + ((uint64_t)leaf.vme_offset << 12);
                DIAG(" unpack: obj=%#llx isvalid=%d eoff=%#llx base_rel=%d\n", (unsigned long long)obj, (int)ds_isvalid(obj), (unsigned long long)eoff, (int)pp.vmpp_base_relative);
                if (ds_isvalid(obj) && ds_isvalid(obj + eoff)) {
                    uint8_t tmp[8];
                    memset(tmp, 0, sizeof(tmp));
                    ds_kreadbuf(obj + eoff, tmp, 8);
                    DIAG(" kread8=%02x%02x%02x%02x%02x%02x%02x%02x\n", tmp[0], tmp[1], tmp[2], tmp[3], tmp[4], tmp[5], tmp[6], tmp[7]);
                }
            }
            struct vmshmem sm = dbg_map_page_safe(g_ctx.vmMap, page);
            DIAG(" map_page_safe used=%d local=%#llx port=%#llx\n", (int)sm.used, (unsigned long long)sm.localAddress, (unsigned long long)sm.port);
            if (sm.used) dbg_page_unmap(&sm);
            uint8_t kb[8] = {0};
            int kr = dbg_kobj_read_map_locked(g_ctx.vmMap, addr, kb, 8);
            DIAG(" kobj_read=%d\n", kr);
        }
    } @catch (NSException *ex) {
        DIAG(" exception:%s\n", ex.reason.UTF8String ?: "?");
    }
    dbg_global_unlock();
    return 0;
}


/* v50：只读内核地址诊断读（ds_kreadbuf，ds_isvalid 先挡，@try 兜底） */
int dbg_kread_dbg(uint64_t addr, uint8_t *buf, uint32_t len) {
    if (!buf || len == 0 || len > 4096) return -1;
    if (!ds_isvalid(addr)) return -2;
    dbg_global_lock();
    @try { ds_kreadbuf(addr, buf, len); }
    @catch (NSException *ex) { dbg_global_unlock(); return -3; }
    dbg_global_unlock();
    return 0;
}
