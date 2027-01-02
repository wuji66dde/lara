//
//  dbg_rpc.m  — LARA-DBG MCP/TCP 服务（手机端，NDJSON）
//

#import <Foundation/Foundation.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <signal.h>

#include "dbg_core.h"
#include "dbg_rpc.h"
#include "dbg_api.h"

static int g_srv = -1;
static volatile int g_run = 0;
static int g_port = 0;
static pthread_t g_thr;
static char g_tok[64] = {0};

void dbg_rpc_set_token(const char *t) {
    if (t) { strncpy(g_tok, t, sizeof(g_tok) - 1); g_tok[sizeof(g_tok) - 1] = 0; }
    else g_tok[0] = 0;
}

static void serveConn(int c) {
    char buf[65536];
    size_t used = 0;
    for (;;) {
        ssize_t n = recv(c, buf + used, sizeof(buf) - used - 1, 0);
        if (n <= 0) break;
        used += (size_t)n;
        buf[used] = 0;
        char *nl;
        while ((nl = strchr(buf, '\n')) != NULL) {
            *nl = 0;
            size_t lineLen = (size_t)(nl - buf);
            if (lineLen > 0) {
                NSData *d = [NSData dataWithBytes:buf length:lineLen];
                id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
                NSDictionary *resp;
                id rid = (obj && [obj isKindOfClass:[NSDictionary class]]) ? ((NSDictionary *)obj)[@"id"] : nil;
                if (obj && [obj isKindOfClass:[NSDictionary class]]) {
                    NSString *tok = ((NSDictionary *)obj)[@"token"];
                    NSDictionary *r;
                    if (g_tok[0] && (![tok isKindOfClass:[NSString class]] || strcmp(tok.UTF8String, g_tok) != 0)) r = @{@"err": @(-401)};
                    else r = dbg_api_handle((NSDictionary *)obj);
                    resp = @{@"id": rid ?: @0, @"ok": @1, @"result": r};
                } else {
                    resp = @{@"id": rid ?: @0, @"ok": @0, @"err": @"bad json"};
                }
                NSData *out = [NSJSONSerialization dataWithJSONObject:resp options:0 error:nil];
                if (out) {
                    NSMutableData *md = [out mutableCopy];
                    [md appendBytes:"\n" length:1];
                    send(c, md.bytes, md.length, 0);
                }
            }
            size_t rest = used - lineLen - 1;
            memmove(buf, nl + 1, rest);
            used = rest;
            buf[used] = 0;
        }
        if (used >= sizeof(buf) - 1) used = 0;
    }
    close(c);
}

static void *connThread(void *arg) {
    int c = (int)(intptr_t)arg;
    serveConn(c);
    return NULL;
}

static void *acceptLoop(void *arg) {
    (void)arg;
    while (g_run) {
        struct sockaddr_in sa;
        socklen_t sl = sizeof(sa);
        int c = accept(g_srv, (struct sockaddr *)&sa, &sl);
        if (c < 0) break;
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        { int one = 1; setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)); }   /* v52: 客户端超时断开后 send 不能触发 SIGPIPE（否则 LARA 被杀） */
        if (pthread_create(&th, &attr, connThread, (void *)(intptr_t)c) != 0) {
            close(c);
        }
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

int dbg_rpc_start(int port) {
    if (g_run) return 0;
    signal(SIGPIPE, SIG_IGN);   /* v52: 双保险 */
    if (port <= 0) port = 7777;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int on = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((uint16_t)port);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) { close(s); return -2; }
    if (listen(s, 4) != 0) { close(s); return -3; }
    g_srv = s; g_port = port; g_run = 1;
    pthread_create(&g_thr, NULL, acceptLoop, NULL);
    return 0;
}

void dbg_rpc_stop(void) {
    g_run = 0;
    if (g_srv >= 0) { shutdown(g_srv, SHUT_RDWR); close(g_srv); g_srv = -1; }
}

int dbg_rpc_running(void) { return g_run; }
int dbg_rpc_port(void) { return g_port; }
