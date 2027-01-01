//
//  dbg_disasm.h — 反汇编（Capstone；未链接时为占位实现）
//

#ifndef dbg_disasm_h
#define dbg_disasm_h

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int dbg_disasm_ready(void);   /* 1 = Capstone 已链接 */
/* 反汇编远端内存 addr 起至多 max_insns 条（<=512）。
 * out 写入多行文本 "0xADDR:  xx xx xx xx  mnemonic operands\n"。
 * 返回指令条数（>=1）或负错误码（-1 未链接 Capstone / -4 读取失败）。 */
int dbg_disasm(uint64_t addr, int max_insns, char *out, size_t outsz);

#ifdef __cplusplus
}
#endif

#endif /* dbg_disasm_h */
