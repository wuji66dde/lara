//
//  dbg_reader.h — 命令局部页缓存读器（v35）
//  实时性：对象活一条总线命令；跨命令绝不保留；写/搜索/轮询不走它。
//  稳定性：每页只做一次 vmmapremotepage，经三层闸（区间快照 / entry 类型 / 异常）。
//

#ifndef dbg_reader_h
#define dbg_reader_h

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DBG_RD_MAXP 256

typedef struct {
    uint64_t vmMap;
    int      n;
    int      max_pages;
    uint64_t pg[DBG_RD_MAXP];
    uint8_t  st[DBG_RD_MAXP];     /* 0 空 1 可读 2 不可读(命令内负缓存) */
    uint8_t *buf[DBG_RD_MAXP];    /* 每页 16KB 本地副本 */
    int      reads, max_reads;
    int      mapped, skipped;     /* 统计：真实映射页数 / 被闸挡页数 */
} dbg_reader_t;

int  dbg_reader_init(dbg_reader_t *r, uint64_t vmMap, int max_pages); /* vmMap=0 → 当前附加进程 */
int  dbg_reader_read(dbg_reader_t *r, uint64_t addr, void *dst, uint32_t len);
void dbg_reader_free(dbg_reader_t *r);

#ifdef __cplusplus
}
#endif

#endif /* dbg_reader_h */
