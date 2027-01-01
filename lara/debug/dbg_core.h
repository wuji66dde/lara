//
//  dbg_core.h
//  LARA-DBG 调试器核心（M1）
//
//  设计见 LARA-DBG-需求文档.md §14 / §15
//  - 所有 vmmapremotepage 调用串行（dbg_global_lock）
//  - 页映射必须配对 unmap（vm_deallocate + port_deallocate）
//  - 所有循环有上限；所有写操作回读验证
//

#ifndef dbg_core_h
#define dbg_core_h

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 全局串行锁（所有页映射/读写/断点 操作必须持有） */
void dbg_global_lock(void);
void dbg_global_unlock(void);

/* 附加 / 分离（单例上下文） */
int      dbg_attach_pid(pid_t pid);   /* 0 = ok；<0 错误码 */
void     dbg_detach(void);
int      dbg_is_attached(void);
pid_t    dbg_attached_pid(void);

/* 线程枚举 */
int      dbg_thread_list(void);            /* 填充内部缓存，返回线程数 */
int      dbg_thread_count(void);
uint64_t dbg_thread_at(int idx);

/* 内存读写（逐页映射；len 上限 1MB） */
int      dbg_mem_read(uint64_t addr, void *buf, uint32_t len);
int      dbg_mem_write(uint64_t addr, const void *buf, uint32_t len);

/* 内存区间列表（attach 时抓取快照，上限 512） */
int      dbg_region_count(void);
int      dbg_region_at(int idx, uint64_t *start, uint64_t *end);

/* 软断点（BRK #0） */
int      dbg_bp_add(uint64_t addr);         /* 0 ok；返回断点索引 >= 0 */
int      dbg_bp_del(int idx);
int      dbg_bp_enable(int idx, int on);
int      dbg_bp_count(void);
int      dbg_bp_get(int idx, uint64_t *addr, uint32_t *orig, int *enabled, int *hits);
void     dbg_bp_clear(void);

#ifdef __cplusplus
}
#endif

#endif /* dbg_core_h */
