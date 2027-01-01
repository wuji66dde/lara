//
//  dbg_lua.h — Lua 5.4 脚本引擎 + gg.*（GameGuardian 风格 API），走统一命令总线
//

#ifndef dbg_lua_h
#define dbg_lua_h

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int dbg_lua_ready(void);   /* 1 = Lua 已链接 */
/* 执行一段 Lua 代码；out 写入 print 输出/返回值/错误信息；返回 Lua 状态码（0 = OK，-1 未链接，-2 参数错） */
int dbg_lua_eval(const char *code, char *out, size_t outsz);

#ifdef __cplusplus
}
#endif

#endif /* dbg_lua_h */
