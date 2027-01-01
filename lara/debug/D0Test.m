//
//  D0Test.m  (v2 — 逻辑审查修复版)
//  LARA-DBG D0 验证：
//   1) vmmapremotepage 映射 → 写入 → 再映射读回（验证写回是否落到目标进程）
//   2) task->threads 链表遍历（线程枚举）
//
//  v2 修复（逻辑审查）：
//   - vmmapremotepage 返回的 port 之前没 dealloc（泄漏）→ 统一 d0_unmap
//   - 远程写候选页跳过 Mach-O 头（0xfeedfacf 等）
//   - 尝试次数上限（attempts <= 16），失败也计数，避免遍历整表 O(n^2)
//   - 全局互斥，防止两次测试并发（vmcreateshmemwithobj 会写自身 vm_map entry）
//

#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>
#include <mach/mach.h>

#include "darksword.h"
#include "offsets.h"
#include "utils.h"
#include "vm.h"

extern kern_return_t mach_vm_deallocate(task_t task, mach_vm_address_t addr, mach_vm_size_t size);

#define D0_PAGE 0x4000u
#define D0_LOG_CAP (64 * 1024)

static char g_d0log[D0_LOG_CAP];
static int  g_d0len = 0;
static pthread_mutex_t g_d0_lock = PTHREAD_MUTEX_INITIALIZER;

static void L(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    int n = (int)strlen(buf);
    if (g_d0len + n + 2 < D0_LOG_CAP) {
        memcpy(g_d0log + g_d0len, buf, n);
        g_d0len += n;
        g_d0log[g_d0len++] = '\n';
        g_d0log[g_d0len] = 0;
    }
    printf("[D0] %s\n", buf);
}

/* 释放一页映射：vm_deallocate + port deallocate（v2 新增） */
static void d0_unmap(struct vmshmem *s) {
    if (!s || !s->used) return;
    if (s->localAddress) {
        mach_vm_deallocate(mach_task_self_, s->localAddress, D0_PAGE);
    }
    if (s->port) {
        mach_port_deallocate(mach_task_self_, (mach_port_t)s->port);
    }
    s->used = false;
}

/* ---------- 1. 自进程：自映射写回 ---------- */

static void d0_self_write(void) {
    uint64_t proc = procbypid(getpid());
    uint64_t task = taskbyproc(proc);
    uint64_t vmMap = task ? task_get_vm_map(task) : 0;
    L("[self] proc=%#llx task=%#llx vmMap=%#llx", proc, task, vmMap);
    if (!vmMap) { L("[self] no vm_map, skip"); return; }

    void *p = malloc(D0_PAGE);
    if (!p) { L("[self] malloc failed"); return; }
    memset(p, 0x11, D0_PAGE);

    uint64_t addr = ((uint64_t)(uintptr_t)p) & ~((uint64_t)D0_PAGE - 1);
    uint32_t off  = (uint32_t)((uint64_t)(uintptr_t)p & (D0_PAGE - 1));

    struct vmshmem sh = vmmapremotepage(vmMap, addr);
    L("[self] page=%#llx mapped=%d local=%#llx", addr, sh.used, sh.localAddress);
    if (sh.used) {
        volatile uint32_t *slot = (volatile uint32_t *)((uintptr_t)sh.localAddress + off);
        uint32_t before = *slot;
        *slot = 0xDEADBEEFu;
        uint32_t after = *(volatile uint32_t *)p;
        L("[self] before=%#x after=%#x -> %s", before, after,
          (after == 0xDEADBEEFu) ? "ALIAS WRITE OK" : "alias write NOT visible");
        *slot = before;
        d0_unmap(&sh);
    }
    free(p);
}

/* ---------- 2. 线程枚举 ---------- */

static void d0_threads(pid_t pid) {
    uint64_t proc = procbypid(pid);
    if (!proc) { L("[threads] pid=%d proc not found", pid); return; }
    uint64_t task = taskbyproc(proc);
    if (!task) { L("[threads] pid=%d task is null", pid); return; }

    uint64_t cur = ds_kread64(task + off_task_threads_next);
    int n = 0;
    L("[threads] pid=%d task=%#llx first_thread=%#llx", pid, task, cur);
    while (cur && n < 512) {
        L("[threads]   #%d thread=%#llx", n, cur);
        cur = ds_kread64(cur + off_thread_task_threads_next);
        n++;
    }
    L("[threads] pid=%d total=%d", pid, n);
}

/* ---------- 3. 远程进程：vmmapremotepage 写入是否落回目标 ---------- */

static int is_macho_magic(uint32_t v) {
    return v == 0xfeedfacf || v == 0xfeedface || v == 0xcffaedfe ||
           v == 0xbebafeca || v == 0xcafebabe || v == 0xfecaedfe;
}

static void d0_remote_write(pid_t pid) {
    uint64_t proc = procbypid(pid);
    if (!proc) { L("[write] pid=%d proc not found", pid); return; }
    uint64_t task = taskbyproc(proc);
    uint64_t vmMap = task ? task_get_vm_map(task) : 0;
    if (!vmMap) { L("[write] pid=%d no vm_map", pid); return; }

    __block int attempts = 0;
    __block int ok = 0;
    __block uint64_t ok_addr = 0;

    vmmapiterateentries(vmMap, ^(uint64_t start, uint64_t end, uint64_t entry, BOOL *stop) {
        if (ok || attempts >= 16) { *stop = YES; return; }
        if (start == 0 || start >= 0xffffff8000000000ULL) return;
        if (end <= start || (end - start) < 0x10000ULL) return;

        uint64_t addr = start;
        struct vmshmem s = vmmapremotepage(vmMap, addr);
        attempts++;
        if (!s.used) return;

        volatile uint32_t *slot = (volatile uint32_t *)(uintptr_t)s.localAddress;
        uint32_t v0 = *slot;

        /* 跳过 Mach-O 头（避免改到代码文件头）；D0 曾经命中过 Settings 的 __TEXT 头 */
        if (is_macho_magic(v0)) {
            L("[write] skip macho-header page %#llx (magic %#x)", addr, v0);
            d0_unmap(&s);
            return;
        }

        *slot = v0 ^ 0xA5A5A5A5u;

        struct vmshmem s2 = vmmapremotepage(vmMap, addr);
        uint32_t v1 = s2.used ? *(volatile uint32_t *)(uintptr_t)s2.localAddress : 0;
        d0_unmap(&s2);

        *slot = v0;                 /* 还原 */
        d0_unmap(&s);

        int hit = (v1 == (v0 ^ 0xA5A5A5A5u));
        L("[write] addr=%#llx v0=%#x wrote=%#x re-read=%#x -> %s",
          addr, v0, v0 ^ 0xA5A5A5A5u, v1, hit ? "WRITE VISIBLE" : "write NOT visible");
        if (hit) { ok = 1; ok_addr = addr; }
    });

    L("[write] pid=%d result=%s addr=%#llx attempts=%d", pid, ok ? "PASS" : "FAIL/UNKNOWN", ok_addr, attempts);
}

/* ---------- 入口 ---------- */

void d0_run_all(pid_t target_pid) {
    pthread_mutex_lock(&g_d0_lock);

    g_d0len = 0;
    g_d0log[0] = 0;

    if (target_pid <= 0) target_pid = getpid();

    L("=== LARA-DBG D0 test (v2) ===");
    L("self pid=%d target pid=%d ds_is_ready=%d", getpid(), target_pid, (int)ds_is_ready());
    if (!ds_is_ready()) {
        L("exploit 未就绪：请先 Run Exploit -> Initialize System");
        pthread_mutex_unlock(&g_d0_lock);
        return;
    }

    d0_self_write();
    d0_threads(target_pid);
    if (target_pid != getpid()) d0_remote_write(target_pid);
    else L("[write] target == self, 跳过远程写测试（把 PID 填成别的进程再测）");

    L("=== D0 test end ===");

    mkdir("/var/mobile/Media/lara-dbg", 0777);
    NSString *path = @"/var/mobile/Media/lara-dbg/d0_result.txt";
    NSError *err = nil;
    BOOL wok = [[NSString stringWithUTF8String:g_d0log] writeToFile:path
                                                         atomically:YES
                                                           encoding:NSUTF8StringEncoding
                                                              error:&err];
    L("save %s -> %s", path.UTF8String, wok ? "ok" : (err ? err.localizedDescription.UTF8String : "failed"));

    pthread_mutex_unlock(&g_d0_lock);
}

const char *d0_result_log(void) {
    return g_d0log;
}
