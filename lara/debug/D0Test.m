//
//  D0Test.m
//  LARA-DBG D0 验证：
//   1) vmmapremotepage 映射 → 写入 → 再映射读回（验证写回是否落到目标进程）
//   2) task->threads 链表遍历（线程枚举）
//
// 依赖 LARA 既有符号：ds_kread64 / procbypid / taskbyproc / task_get_vm_map /
//                      vmmapiterateentries / vmmapremotepage / off_* 偏移
//

#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <mach/mach.h>

#include "darksword.h"
#include "offsets.h"
#include "utils.h"
#include "vm.h"

extern kern_return_t mach_vm_deallocate(task_t task, mach_vm_address_t addr, mach_vm_size_t size);

#define D0_PAGE 0x4000u          /* arm64 iOS 页大小 16KB */
#define D0_LOG_CAP (64 * 1024)

static char g_d0log[D0_LOG_CAP];
static int  g_d0len = 0;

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

/* ---------- 1. 自进程：自映射写回（先证明 vmmapremotepage 的别名映射可写） ---------- */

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
        uint32_t after = *(volatile uint32_t *)p;   /* 从原地址看 */
        L("[self] before=%#x after=%#x -> %s", before, after,
          (after == 0xDEADBEEFu) ? "ALIAS WRITE OK" : "alias write NOT visible");
        *slot = before;                              /* 还原 */
        mach_vm_deallocate(mach_task_self_, sh.localAddress, D0_PAGE);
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

static void d0_remote_write(pid_t pid) {
    uint64_t proc = procbypid(pid);
    if (!proc) { L("[write] pid=%d proc not found", pid); return; }
    uint64_t task = taskbyproc(proc);
    uint64_t vmMap = task ? task_get_vm_map(task) : 0;
    if (!vmMap) { L("[write] pid=%d no vm_map", pid); return; }

    __block int tried = 0;
    __block int ok = 0;
    __block uint64_t ok_addr = 0;

    vmmapiterateentries(vmMap, ^(uint64_t start, uint64_t end, uint64_t entry, BOOL *stop) {
        if (ok || tried >= 8) { *stop = YES; return; }
        if (start == 0 || start >= 0xffffff8000000000ULL) return;
        if (end <= start || (end - start) < 0x10000ULL) return;

        uint64_t addr = start;
        struct vmshmem s = vmmapremotepage(vmMap, addr);
        if (!s.used) return;
        tried++;

        volatile uint32_t *slot = (volatile uint32_t *)(uintptr_t)s.localAddress;
        uint32_t v0 = *slot;
        *slot = v0 ^ 0xA5A5A5A5u;

        struct vmshmem s2 = vmmapremotepage(vmMap, addr);   /* 二次映射，独立路径读回 */
        uint32_t v1 = s2.used ? *(volatile uint32_t *)(uintptr_t)s2.localAddress : 0;
        if (s2.used) mach_vm_deallocate(mach_task_self_, s2.localAddress, D0_PAGE);

        *slot = v0;                                         /* 还原 */
        mach_vm_deallocate(mach_task_self_, s.localAddress, D0_PAGE);

        int hit = (v1 == (v0 ^ 0xA5A5A5A5u));
        L("[write] addr=%#llx v0=%#x wrote=%#x re-read=%#x -> %s",
          addr, v0, v0 ^ 0xA5A5A5A5u, v1, hit ? "WRITE VISIBLE" : "write NOT visible");
        if (hit) { ok = 1; ok_addr = addr; }
    });

    L("[write] pid=%d result=%s addr=%#llx tried=%d", pid, ok ? "PASS" : "FAIL/UNKNOWN", ok_addr, tried);
}

/* ---------- 入口 ---------- */

void d0_run_all(pid_t target_pid) {
    g_d0len = 0;
    g_d0log[0] = 0;

    if (target_pid <= 0) target_pid = getpid();

    L("=== LARA-DBG D0 test ===");
    L("self pid=%d target pid=%d ds_is_ready=%d", getpid(), target_pid, (int)ds_is_ready());
    if (!ds_is_ready()) {
        L("exploit 未就绪：请先 Run Exploit -> Initialize System");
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
}

const char *d0_result_log(void) {
    return g_d0log;
}
