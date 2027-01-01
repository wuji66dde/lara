//
//  dbg_macho.h — 目标模块 Mach-O 符号表解析（仅非共享缓存镜像：主程序 / App 内 dylib）
//

#ifndef dbg_macho_h
#define dbg_macho_h

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 解析 base 处 Mach-O 的 LC_SYMTAB，输出 "0xADDR name\n" 多行文本。
 * filter 可 NULL/空（子串匹配）；limit 上限 <=4096。返回符号数或负错误码（-1 读失败 / -2 无 symtab）。 */
int dbg_macho_symbols(uint64_t base, const char *filter, int limit, char *out, size_t outsz);

#ifdef __cplusplus
}
#endif

#endif /* dbg_macho_h */
