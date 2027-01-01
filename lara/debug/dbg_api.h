//
//  dbg_api.h — 统一命令总线头文件
//
//  UI(Swift) / MCP(TCP) / Lua(gg.*) 共享同一套命令实现：
//    请求：{"cmd":"read","args":{"addr":"0x1000","len":16}}
//    返回：{"id":..,"ok":true,"result":{...}}（JSON 字符串）或 NSDictionary
//

#ifndef dbg_api_h
#define dbg_api_h

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* C 入口：请求/返回均为 JSON 字符串；返回 malloc 字符串（调用者 free），NULL=解析失败 */
char *dbg_api_exec_c(const char *req_json);

#ifdef __cplusplus
}
#endif

#ifdef __OBJC__
#import <Foundation/Foundation.h>
/* MCP 层先做 token 校验，再调用这里；返回结果字典（错误为 result[@"err"]） */
NSDictionary *dbg_api_handle(NSDictionary *req);
/* 供 Swift / Lua 使用的 JSON 往返入口 */
NSString *dbg_api_exec_json(NSString *req_json);
#endif

#endif /* dbg_api_h */
