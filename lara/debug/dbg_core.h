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

#define DBG_VERSION "v50"

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

int dbg_diag_read(uint64_t addr, char *out, size_t outsz);
int dbg_kread_dbg(uint64_t addr, uint8_t *buf, uint32_t len);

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

/* 模块（按 vm_map 区间扫 Mach-O magic 识别，最多 256） */
int      dbg_module_count(void);
int      dbg_module_at(int idx, uint64_t *base, uint64_t *size);

/* 内存搜索（GG 风格：首次搜索 + 再次筛选）
 * type: 0=i8 1=i16 2=i32 3=i64 4=f32 5=f64
 * val : 指向对应大小的值（小端）
 * 返回：>=0 结果数；<0 错误
 */
#define DBG_SEARCH_MAX 4096
int      dbg_search_start(uint64_t start, uint64_t end, int type, const void *val, int vlen);
int      dbg_search_next(int type, const void *val, int vlen);
int      dbg_search_count(void);
int      dbg_search_get(int idx, uint64_t *addr);
void     dbg_search_reset(void);

/* 扩展搜索（全面）
 * type : 0=i8 1=i16 2=i32 3=i64 4=f32 5=f64
 * cmp  : 0== 1!= 2> 3< 4>= 5<= 6 BETWEEN(val..val2) 7 RANGE(val±val2)
 *        8 CHANGED 9 INCREASED 10 DECREASED 11 UNCHANGED（仅再次筛选可用）
 * align: 0/1=1, 2/4/8
 */
int      dbg_search_start_ex(uint64_t start, uint64_t end, int type, int cmp,
                             const void *val, const void *val2, int vlen, int align);
int      dbg_search_next_ex(int type, int cmp, const void *val, const void *val2,
                            int vlen, int align);
int      dbg_search_busy(void);
int      dbg_search_progress(void);
void     dbg_search_cancel(void);
/* 软件观察点（轮询监视；非硬件 debug 寄存器）：值变化即记 hit */
int      dbg_watch_add(uint64_t addr, int len);        /* 0..31 索引；<0 错误 */
int      dbg_watch_del(int idx);
int      dbg_watch_count(void);
int      dbg_watch_get(int idx, uint64_t *addr, int *len, int *hits, uint8_t *oldv, uint8_t *newv);
int      dbg_watch_poll(void);                          /* 轮询一次，返回变化项数 */
int      dbg_watch_start(int interval_ms);              /* 启动后台轮询线程 */
void     dbg_watch_stop(void);
int      dbg_watch_running(void);

int      dbg_map_skipped(void);
int      dbg_kobj_reads(void);   /* vme_kernel_object 直读成功次数（只读） */
void     dbg_skip_stats(int *submap, int *kobj, int *shared, int *other);

#ifdef __cplusplus
}
#endif

#endif /* dbg_core_h */

/* bytes/string/AOB search: mask[i]=0xFF must match, 0 = wildcard (??) */
int      dbg_search_bytes(uint64_t start, uint64_t end, const uint8_t *pat, const uint8_t *mask, int plen, int align);
/* freeze list */
int      dbg_freeze_add(uint64_t addr, const void *data, int len);
int      dbg_freeze_del(int idx);
int      dbg_freeze_count(void);
int      dbg_freeze_get(int idx, uint64_t *addr, uint8_t *data, int *len);
int      dbg_freeze_tick(void);
void     dbg_freeze_clear(void);
/* dump memory to file */
int      dbg_dump(uint64_t addr, uint32_t len, const char *path);
/* batch write: same data to N addresses */
int      dbg_write_many(const uint64_t *addrs, const void *data, int size, int count);