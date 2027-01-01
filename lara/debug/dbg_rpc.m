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

#include "dbg_core.h"
#include "dbg_rpc.h"

static int g_srv = -1;
static volatile int g_run = 0;
static int g_port = 0;
static pthread_t g_thr;
static char g_tok[64] = {0};

void dbg_rpc_set_token(const char *t) {
    if (t) { strncpy(g_tok, t, sizeof(g_tok) - 1); g_tok[sizeof(g_tok) - 1] = 0; }
    else g_tok[0] = 0;
}

static int typeSize(int t) {
    switch (t) {
        case 0: return 1; case 1: return 2; case 2: return 4;
        case 3: return 8; case 4: return 4; case 5: return 8;
    }
    return 0;
}

static uint64_t numOf(id v) {
    if (!v) return 0;
    if ([v isKindOfClass:[NSNumber class]]) return [v unsignedLongLongValue];
    if ([v isKindOfClass:[NSString class]]) {
        const char *s = [(NSString *)v UTF8String];
        if (!s) return 0;
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) return strtoull(s + 2, NULL, 16);
        return strtoull(s, NULL, 0);
    }
    return 0;
}

static BOOL makeVal(int type, NSString *s, uint8_t *out) {
    if (!s) return NO;
    if (type <= 3) {
        long long i = strtoll(s.UTF8String, NULL, 0);
        if (type == 0) { int8_t v = (int8_t)i; memcpy(out, &v, 1); }
        else if (type == 1) { int16_t v = (int16_t)i; memcpy(out, &v, 2); }
        else if (type == 2) { int32_t v = (int32_t)i; memcpy(out, &v, 4); }
        else { int64_t v = (int64_t)i; memcpy(out, &v, 8); }
    } else if (type == 4) {
        float f = (float)strtod(s.UTF8String, NULL);
        memcpy(out, &f, 4);
    } else {
        double d = strtod(s.UTF8String, NULL);
        memcpy(out, &d, 8);
    }
    return YES;
}

static NSString *toHex(const uint8_t *p, int n) {
    NSMutableString *m = [NSMutableString stringWithCapacity:n * 2];
    for (int i = 0; i < n; i++) [m appendFormat:@"%02x", p[i]];
    return m;
}

static NSArray *searchListJSON(int maxN) {
    int n = dbg_search_count();
    if (n > maxN) n = maxN;
    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:n];
    for (int i = 0; i < n; i++) {
        uint64_t a = 0;
        if (dbg_search_get(i, &a) == 0) [arr addObject:[NSString stringWithFormat:@"%#llx", a]];
    }
    return arr;
}

static uint64_t default_end_for(uint64_t start) {
    int n = dbg_region_count();
    for (int i = 0; i < n; i++) {
        uint64_t s = 0, e = 0;
        if (dbg_region_at(i, &s, &e) == 0 && start >= s && start < e) return e;
    }
    return start + 0x1000000ULL;
}

static NSDictionary *handleReq(NSDictionary *req) {
    NSString *cmd = req[@"cmd"];
    NSDictionary *a = req[@"args"];
    if (![a isKindOfClass:[NSDictionary class]]) a = @{};
    NSMutableDictionary *res = [NSMutableDictionary dictionary];
    if (g_tok[0]) {
        NSString *tok = req[@"token"];
        if (![tok isKindOfClass:[NSString class]] || strcmp(tok.UTF8String, g_tok) != 0) {
            res[@"err"] = @(-401);
            return res;
        }
    }
    @try {
        if ([cmd isEqualToString:@"ping"]) {
            res[@"pong"] = @1;
        } else if ([cmd isEqualToString:@"status"]) {
            res[@"attached"] = @(dbg_is_attached());
            res[@"pid"] = @(dbg_attached_pid());
            res[@"threads"] = @(dbg_thread_count());
            res[@"search"] = @(dbg_search_count());
            res[@"bp"] = @(dbg_bp_count());
            res[@"modules"] = @(dbg_module_count()); res[@"skipped"] = @(dbg_map_skipped());
            int sk_sub = 0, sk_kobj = 0, sk_shared = 0, sk_other = 0;
            dbg_skip_stats(&sk_sub, &sk_kobj, &sk_shared, &sk_other);
            res[@"skip_submap"] = @(sk_sub); res[@"skip_kobj"] = @(sk_kobj);
            res[@"skip_shared"] = @(sk_shared); res[@"skip_other"] = @(sk_other);
            res[@"kobj_reads"] = @(dbg_kobj_reads());
        } else if ([cmd isEqualToString:@"attach"]) {
            int r = dbg_attach_pid((pid_t)numOf(a[@"pid"]));
            res[@"attached"] = @(r == 0 ? 1 : 0);
            res[@"err"] = @(r);
        } else if ([cmd isEqualToString:@"detach"]) {
            dbg_detach(); res[@"ok"] = @1;
        } else if ([cmd isEqualToString:@"threads"]) {
            (void)dbg_thread_list();
            int n = dbg_thread_count();
            NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
            for (int i = 0; i < n; i++) [arr addObject:[NSString stringWithFormat:@"%#llx", dbg_thread_at(i)]];
            res[@"count"] = @(n); res[@"list"] = arr;
        } else if ([cmd isEqualToString:@"modules"]) {
            int n = dbg_module_count();
            NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
            for (int i = 0; i < n; i++) {
                uint64_t b = 0, s = 0;
                if (dbg_module_at(i, &b, &s) == 0)
                    [arr addObject:@{@"base": [NSString stringWithFormat:@"%#llx", b], @"size": @(s)}];
            }
            res[@"count"] = @(n); res[@"list"] = arr;
        } else if ([cmd isEqualToString:@"regions"]) {
            int lim = (int)numOf(a[@"limit"]); if (lim <= 0 || lim > 512) lim = 64;
            int n = dbg_region_count(); if (n > lim) n = lim;
            NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
            for (int i = 0; i < n; i++) {
                uint64_t s = 0, e = 0;
                if (dbg_region_at(i, &s, &e) == 0)
                    [arr addObject:@{@"start": [NSString stringWithFormat:@"%#llx", s], @"end": [NSString stringWithFormat:@"%#llx", e]}];
            }
            res[@"count"] = @(dbg_region_count()); res[@"list"] = arr;
        } else if ([cmd isEqualToString:@"read"]) {
            uint64_t addr = numOf(a[@"addr"]);
            int len = (int)numOf(a[@"len"]); if (len <= 0) len = 16; if (len > 65536) len = 65536;
            uint8_t *buf = (uint8_t *)malloc((size_t)len);
            if (!buf) { res[@"err"] = @(-9); }
            else {
                int r = dbg_mem_read(addr, buf, (uint32_t)len);
                res[@"err"] = @(r);
                if (r == 0) res[@"hex"] = toHex(buf, len);
                free(buf);
            }
        } else if ([cmd isEqualToString:@"write"]) {
            uint64_t addr = numOf(a[@"addr"]);
            NSString *hs = a[@"hex"];
            if (![hs isKindOfClass:[NSString class]]) { res[@"err"] = @(-1); }
            else {
                const char *h = hs.UTF8String;
                size_t n = strlen(h) / 2;
                if (n > 65536) n = 65536;
                uint8_t *buf = (uint8_t *)malloc(n ? n : 1);
                for (size_t i = 0; i < n; i++) {
                    unsigned int v = 0;
                    sscanf(h + i * 2, "%2x", &v);
                    buf[i] = (uint8_t)v;
                }
                int r = dbg_mem_write(addr, buf, (uint32_t)n);
                free(buf);
                res[@"err"] = @(r); res[@"written"] = @(n);
            }
        } else if ([cmd isEqualToString:@"search"] || [cmd isEqualToString:@"search_next"]) {
            int type = (int)numOf(a[@"type"]);
            int cmp = (int)numOf(a[@"cmp"]);
            int align = (int)numOf(a[@"align"]);
            int sz = typeSize(type);
            if (sz == 0) { res[@"err"] = @(-2); }
            else {
                uint8_t v1[8] = {0}, v2[8] = {0};
                BOOL needVal = (cmp < 8) || [cmd isEqualToString:@"search"];
                if (needVal) {
                    makeVal(type, a[@"value"], v1);
                    if (cmp == 6 || cmp == 7) makeVal(type, a[@"value2"], v2);
                }
                int r;
                if ([cmd isEqualToString:@"search"]) {
                    uint64_t st = numOf(a[@"start"]);
                    uint64_t en = (a[@"end"] == nil) ? default_end_for(st) : numOf(a[@"end"]);
                    r = dbg_search_start_ex(st, en, type, cmp, v1, v2, sz, align);
                } else {
                    r = dbg_search_next_ex(type, cmp, v1, v2, sz, align);
                }
                res[@"count"] = @(r);
                res[@"list"] = searchListJSON(200);
            }
        } else if ([cmd isEqualToString:@"search_list"]) {
            int off = (int)numOf(a[@"offset"]); if (off < 0) off = 0;
            int cnt = (int)numOf(a[@"count"]); if (cnt <= 0) cnt = 50; if (cnt > 500) cnt = 500;
            int n = dbg_search_count();
            NSMutableArray *arr = [NSMutableArray array];
            for (int i = off; i < n && (int)arr.count < cnt; i++) {
                uint64_t ad = 0;
                if (dbg_search_get(i, &ad) == 0) [arr addObject:[NSString stringWithFormat:@"%#llx", ad]];
            }
            res[@"count"] = @(n); res[@"list"] = arr;
        } else if ([cmd isEqualToString:@"bp_add"]) {
            res[@"idx"] = @(dbg_bp_add(numOf(a[@"addr"])));
        } else if ([cmd isEqualToString:@"bp_del"]) {
            res[@"err"] = @(dbg_bp_del((int)numOf(a[@"idx"])));
        } else if ([cmd isEqualToString:@"bp_list"]) {
            int n = dbg_bp_count();
            NSMutableArray *arr = [NSMutableArray array];
            for (int i = 0; i < 64; i++) {
                uint64_t ad = 0; uint32_t orig = 0; int en = 0, hits = 0;
                if (dbg_bp_get(i, &ad, &orig, &en, &hits) == 0)
                    [arr addObject:@{@"idx": @(i), @"addr": [NSString stringWithFormat:@"%#llx", ad],
                                     @"orig": @(orig), @"enabled": @(en), @"hits": @(hits)}];
            }
            res[@"count"] = @(n); res[@"list"] = arr;
                } else if ([cmd isEqualToString:@"search_bytes"]) {
            NSString *hs = a[@"hex"];
            if (![hs isKindOfClass:[NSString class]]) { res[@"err"] = @(-2); }
            else {
                NSArray *toks = [hs componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                NSMutableData *pd = [NSMutableData data], *md = [NSMutableData data];
                for (NSString *tk in toks) {
                    if (tk.length == 0) continue;
                    if ([tk isEqualToString:@"??"] || [tk isEqualToString:@"?"]) {
                        uint8_t z = 0, m = 0;
                        [pd appendBytes:&z length:1]; [md appendBytes:&m length:1];
                    } else {
                        unsigned int v = 0;
                        if (sscanf(tk.UTF8String, "%2x", &v) != 1) continue;
                        uint8_t b = (uint8_t)v, m = 0xFF;
                        [pd appendBytes:&b length:1]; [md appendBytes:&m length:1];
                    }
                }
                uint64_t st = numOf(a[@"start"]);
                uint64_t en = (a[@"end"] == nil) ? default_end_for(st) : numOf(a[@"end"]);
                int r = dbg_search_bytes(st, en, (const uint8_t *)pd.bytes, (const uint8_t *)md.bytes, (int)pd.length, (int)numOf(a[@"align"]));
                res[@"count"] = @(r); res[@"list"] = searchListJSON(200);
            }
        } else if ([cmd isEqualToString:@"freeze_add"]) {
            uint64_t ad = numOf(a[@"addr"]); NSString *hs = a[@"hex"];
            if (![hs isKindOfClass:[NSString class]] || hs.length == 0 || hs.length > 32) { res[@"err"] = @(-2); }
            else {
                uint8_t bb[16]; int n = (int)hs.length / 2; if (n > 16) n = 16;
                for (int i = 0; i < n; i++) { unsigned int v = 0; sscanf(hs.UTF8String + i * 2, "%2x", &v); bb[i] = (uint8_t)v; }
                res[@"idx"] = @(dbg_freeze_add(ad, bb, n));
            }
        } else if ([cmd isEqualToString:@"freeze_del"]) {
            res[@"err"] = @(dbg_freeze_del((int)numOf(a[@"idx"])));
        } else if ([cmd isEqualToString:@"freeze_list"]) {
            int n = dbg_freeze_count();
            NSMutableArray *arr = [NSMutableArray array];
            for (int i = 0; i < 64; i++) {
                uint64_t ad = 0; uint8_t bb[16]; int len = 0;
                if (dbg_freeze_get(i, &ad, bb, &len) == 0)
                    [arr addObject:@{@"idx": @(i), @"addr": [NSString stringWithFormat:@"%#llx", ad], @"len": @(len), @"hex": toHex(bb, len)}];
            }
            res[@"count"] = @(n); res[@"list"] = arr;
        } else if ([cmd isEqualToString:@"freeze_tick"]) {
            res[@"written"] = @(dbg_freeze_tick());
        } else if ([cmd isEqualToString:@"dump"]) {
            uint64_t ad = numOf(a[@"addr"]);
            uint32_t ln = (uint32_t)numOf(a[@"len"]);
            NSString *path = [a[@"path"] isKindOfClass:[NSString class]] ? a[@"path"] : @"/var/mobile/Media/lara-dbg/dump.bin";
            res[@"err"] = @(dbg_dump(ad, ln, path.UTF8String));
        } else if ([cmd isEqualToString:@"write_many"]) {
            NSString *hs = a[@"hex"]; NSArray *arr = a[@"addrs"];
            if (![hs isKindOfClass:[NSString class]] || ![arr isKindOfClass:[NSArray class]] || arr.count == 0) { res[@"err"] = @(-2); }
            else {
                int n = (int)hs.length / 2; if (n > 16) n = 16;
                uint8_t bb[16]; for (int i = 0; i < n; i++) { unsigned int v = 0; sscanf(hs.UTF8String + i * 2, "%2x", &v); bb[i] = (uint8_t)v; }
                uint64_t ad[256]; int cnt = 0;
                for (id o in arr) { if (cnt >= 256) break; ad[cnt++] = numOf(o); }
                res[@"ok"] = @(dbg_write_many(ad, bb, n, cnt));
            }
} else {
            res[@"err"] = @(-404);
        }
    } @catch (NSException *e) {
        res[@"err"] = @(-500);
    }
    return res;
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
                    NSDictionary *r = handleReq((NSDictionary *)obj);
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
        if (pthread_create(&th, &attr, connThread, (void *)(intptr_t)c) != 0) {
            close(c);
        }
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

int dbg_rpc_start(int port) {
    if (g_run) return 0;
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
