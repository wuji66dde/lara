//
//  dbg_rpc.h  — LARA-DBG MCP/TCP 服务（手机端）
//
//  换行分隔 JSON（NDJSON）：
//    {"id":1,"cmd":"attach","args":{"pid":699}}
//  → {"id":1,"ok":true,"result":{...}}
//

#ifndef dbg_rpc_h
#define dbg_rpc_h

#ifdef __cplusplus
extern "C" {
#endif

int  dbg_rpc_start(int port);   /* 0 = ok */
void dbg_rpc_stop(void);
int  dbg_rpc_running(void);
int  dbg_rpc_port(void);
void dbg_rpc_set_token(const char *t);   /* 设了 token 后每个请求须带 "token" 字段 */

#ifdef __cplusplus
}
#endif

#endif /* dbg_rpc_h */
