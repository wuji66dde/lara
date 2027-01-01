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
#include <mach/mach.h>

#include "darksword.h"
#include "offsets.h"
#include "utils.h"
#include "vm.h"
#include "dbg_core.h"

extern kern_return_t mach_vm_deallocate(task_t task, mach_vm_address_t addr, mach_vm_size_t size);

#define DBG_PAGE        0x4000u
#define DBG_MAX_READ    (1024u * 1024u)
#define DBG_MAX_THREADS 256
#define DBG_MAX_REGIONS 512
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
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t g_threads[DBG_MAX_THREADS];
static int      g_thread_count = 0;

static uint64_t g_rstart[DBG_MAX_REGIONS];
static uint64_t g_rend[DBG_MAX_REGIONS];
static int      g_rcount = 0;

static dbg_bp_t g_bps[DBG_MAX_BP];

static void dbg_bp_clear_locked(void);
static void dbg_scan_modules_locked(void);

static uint64_t g_sres[DBG_SEARCH_MAX];
static int      g_sres_count = 0;

static uint64_t g_mod_base[256];
static uint64_t g_mod_size[256];
static int      g_mod_count = 0;

void dbg_global_lock(void)   { pthread_mutex_lock(&g_lock); }
void dbg_global_unlock(void) { pthread_mutex_unlock(&g_lock); }

/* ---------- 页映射工具（调用者须持锁） ---------- */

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

    while (done < len) {
        if (++pages > (int)(DBG_MAX_READ / DBG_PAGE) + 2) return -4;
        uint64_t cur    = addr + done;
        uint64_t page   = cur & ~((uint64_t)DBG_PAGE - 1);
        uint32_t off    = (uint32_t)(cur & (DBG_PAGE - 1));
        uint32_t chunk  = DBG_PAGE - off;
        if (chunk > len - done) chunk = len - done;

        struct vmshmem s = vmmapremotepage(g_ctx.vmMap, page);
        if (!s.used) {
            return -3;                /* 页不可映射（sub_map / kernel_object / 无效） */
        }
        memcpy(out + done, (const void *)(uintptr_t)(s.localAddress + off), chunk);
        dbg_page_unmap(&s);
        done += chunk;
    }
    return 0;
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

        struct vmshmem s = vmmapremotepage(g_ctx.vmMap, page);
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

/* ---------- 附加 / 分离 ---------- */

int dbg_attach_pid(pid_t pid) {
    dbg_global_lock();

    memset(&g_ctx, 0, sizeof(g_ctx));
    g_thread_count = 0;
    g_rcount = 0;

    if (pid <= 0) { dbg_global_unlock(); return -10; }

    uint64_t proc = procbypid(pid);
    if (!proc) { dbg_global_unlock(); return -11; }
    uint64_t task = taskbyproc(proc);
    if (!task) { dbg_global_unlock(); return -12; }
    uint64_t vmMap = task_get_vm_map(task);
    if (!vmMap) { dbg_global_unlock(); return -13; }

    g_ctx.valid = 1;
    g_ctx.pid   = pid;
    g_ctx.proc  = proc;
    g_ctx.task  = task;
    g_ctx.vmMap = vmMap;

    /* 线程快照 */
    uint64_t cur = ds_kread64(task + off_task_threads_next);
    while (cur && g_thread_count < DBG_MAX_THREADS) {
        g_threads[g_thread_count++] = cur;
        cur = ds_kread64(cur + off_thread_task_threads_next);
    }

    /* 区间快照（只记用户态） */
    vmmapiterateentries(vmMap, ^(uint64_t start, uint64_t end, uint64_t entry, BOOL *stop) {
        if (g_rcount >= DBG_MAX_REGIONS) { *stop = YES; return; }
        if (start == 0 || start >= 0xffffff8000000000ULL) return;
        if (end <= start) return;
        g_rstart[g_rcount] = start;
        g_rend[g_rcount]   = end;
        g_rcount++;
    });

    dbg_scan_modules_locked();
    g_sres_count = 0;

    dbg_global_unlock();
    return 0;
}

void dbg_detach(void) {
    dbg_global_lock();
    dbg_bp_clear_locked();     /* 先把断点还原（持锁内联版，避免重入锁死） */
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_thread_count = 0;
    g_rcount = 0;
    g_mod_count = 0;
    g_sres_count = 0;
    dbg_global_unlock();
}

int dbg_is_attached(void) { return g_ctx.valid; }
pid_t dbg_attached_pid(void) { return g_ctx.valid ? g_ctx.pid : -1; }

int dbg_thread_list(void) { return g_thread_count; }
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

static void dbg_scan_modules_locked(void) {
    g_mod_count = 0;
    for (int i = 0; i < g_rcount && g_mod_count < 256; i++) {
        uint64_t rs = g_rstart[i], re = g_rend[i];
        if (re - rs < 0x1000) continue;
        uint64_t page = rs & ~((uint64_t)DBG_PAGE - 1);
        struct vmshmem s = vmmapremotepage(g_ctx.vmMap, page);
        if (!s.used) continue;
        uint32_t magic = *(volatile uint32_t *)(uintptr_t)(s.localAddress + (rs - page));
        dbg_page_unmap(&s);
        if (magic == 0xfeedfacf || magic == 0xfeedface || magic == 0xcafebabe || magic == 0xbebafeca) {
            g_mod_base[g_mod_count] = rs;
            g_mod_size[g_mod_count] = re - rs;
            g_mod_count++;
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
            struct vmshmem s = vmmapremotepage(g_ctx.vmMap, page);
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
    if (idx < 0 || idx >= g_sres_count) return -1;
    if (addr) *addr = g_sres[idx];
    return 0;
}

void dbg_search_reset(void) { g_sres_count = 0; }
