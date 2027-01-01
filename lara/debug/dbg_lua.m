//
//  dbg_lua.m — Lua 5.4 + gg.*（统一命令总线 dbg_api_handle）
//
//  gg API（GameGuardian 风格，全部落到 dbg_api）：
//    gg.read(addr, len) -> hex | nil, err
//    gg.write(addr, hex) -> err
//    gg.searchNumber(value, type?, start?, end?, cmp?, align?) -> count
//    gg.nextSearch(value, type?, cmp?, align?) -> count
//    gg.searchBytes(pattern, start?, end?, align?) -> count    pattern: "48 8b ?? ?? 10"
//    gg.getResults(n?, offset?) -> {addr,...}   gg.getResultCount() -> n   gg.clearResults()
//    gg.getValues({addr,...}) -> {i64,...}      gg.setValues({addr,...}, value) 批量写 8 字节
//    gg.freeze(addr, hex) -> idx                gg.freezeTick() -> written        gg.freezeClear()
//    gg.disasm(addr, count?) -> text            gg.getRegions() / gg.getModules()
//    gg.attach(pid) -> err                      gg.detach() -> 0
//    gg.sleep(ms)  gg.toast(msg)  gg.print(...)  gg.version
//

#import <Foundation/Foundation.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <pthread.h>

#include "dbg_core.h"
#include "dbg_api.h"
#include "dbg_disasm.h"
#include "dbg_lua.h"

#if __has_include("lua.h")
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#define DBG_HAVE_LUA 1
#endif

int dbg_lua_ready(void) {
#ifdef DBG_HAVE_LUA
    return 1;
#else
    return 0;
#endif
}

#ifdef DBG_HAVE_LUA

static lua_State *g_L = NULL;
static pthread_mutex_t g_lua_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_lua_out[32768];
static size_t g_lua_out_n = 0;

static void lout(const char *s) {
    if (!s) return;
    size_t n = strlen(s);
    if (g_lua_out_n + n >= sizeof(g_lua_out)) n = sizeof(g_lua_out) - 1 - g_lua_out_n;
    if ((ssize_t)n <= 0) return;
    memcpy(g_lua_out + g_lua_out_n, s, n);
    g_lua_out_n += n;
    g_lua_out[g_lua_out_n] = 0;
}

static int l_print(lua_State *L) {
    int n = lua_gettop(L);
    for (int i = 1; i <= n; i++) {
        if (i > 1) lout("\t");
        size_t l = 0;
        const char *s = luaL_tolstring(L, i, &l);
        lout(s ? s : "");
        lua_pop(L, 1);
    }
    lout("\n");
    return 0;
}

static NSDictionary *gg_call(NSString *cmd, NSDictionary *args) {
    NSDictionary *r = dbg_api_handle(@{@"cmd": cmd, @"args": args ?: @{}});
    return [r isKindOfClass:[NSDictionary class]] ? r : @{};
}

static uint64_t l_addr(lua_State *L, int idx) {
    if (lua_type(L, idx) == LUA_TSTRING) {
        const char *s = lua_tostring(L, idx);
        return s ? strtoull(s, NULL, 0) : 0;
    }
    return (uint64_t)luaL_checkinteger(L, idx);
}

static NSString *l_hexstr(uint64_t a) {
    return [NSString stringWithFormat:@"0x%llx", (unsigned long long)a];
}

static int l_type(lua_State *L, int idx) {
    int t = lua_type(L, idx);
    if (t == LUA_TNONE || t == LUA_TNIL) return 2;
    if (t == LUA_TSTRING) {
        const char *s = lua_tostring(L, idx);
        if (s) {
            if (!strcmp(s, "i8") || !strcmp(s, "byte")) return 0;
            if (!strcmp(s, "i16") || !strcmp(s, "word")) return 1;
            if (!strcmp(s, "i32") || !strcmp(s, "dword") || !strcmp(s, "int")) return 2;
            if (!strcmp(s, "i64") || !strcmp(s, "qword")) return 3;
            if (!strcmp(s, "f32") || !strcmp(s, "float")) return 4;
            if (!strcmp(s, "f64") || !strcmp(s, "double")) return 5;
        }
        return 2;
    }
    int v = (int)lua_tointeger(L, idx);
    return (v >= 0 && v <= 5) ? v : 2;
}

static void l_valstr(lua_State *L, int idx, int type, char *out, size_t n) {
    out[0] = 0;
    if (lua_type(L, idx) == LUA_TSTRING) {
        snprintf(out, n, "%s", lua_tostring(L, idx));
    } else if (type >= 4) {
        snprintf(out, n, "%.17g", (double)lua_tonumber(L, idx));
    } else if (lua_type(L, idx) == LUA_TNUMBER) {
        if (lua_isinteger(L, idx)) snprintf(out, n, "%lld", (long long)lua_tointeger(L, idx));
        else snprintf(out, n, "%lld", (long long)lua_tonumber(L, idx));
    } else {
        const char *s = luaL_tolstring(L, idx, NULL);
        snprintf(out, n, "%s", s ? s : "0");
        lua_pop(L, 1);
    }
}

static void l_push_result_count(lua_State *L, NSDictionary *r) {
    id c = r[@"count"];
    if (c) lua_pushinteger(L, [c integerValue]);
    else lua_pushinteger(L, [r[@"err"] integerValue] ? [r[@"err"] integerValue] : -1);
}

static int gg_read(lua_State *L) {
    uint64_t a = l_addr(L, 1);
    int len = (int)luaL_optinteger(L, 2, 8);
    if (len <= 0 || len > 65536) len = 64;
    NSDictionary *r = gg_call(@"read", @{@"addr": l_hexstr(a), @"len": @(len)});
    if ([r[@"err"] integerValue] == 0 && r[@"hex"]) {
        lua_pushstring(L, [r[@"hex"] UTF8String]);
        return 1;
    }
    lua_pushnil(L);
    lua_pushinteger(L, [r[@"err"] integerValue]);
    return 2;
}

static int gg_write(lua_State *L) {
    uint64_t a = l_addr(L, 1);
    NSString *hx = [NSString stringWithUTF8String:luaL_checkstring(L, 2)];
    NSDictionary *r = gg_call(@"write", @{@"addr": l_hexstr(a), @"hex": hx});
    lua_pushinteger(L, [r[@"err"] integerValue]);
    return 1;
}

static int gg_search(lua_State *L) {
    int ty = l_type(L, 2);
    char vs[64];
    l_valstr(L, 1, ty, vs, sizeof(vs));
    int cmp = (int)luaL_optinteger(L, 5, 0);
    int align = (int)luaL_optinteger(L, 6, 4);
    NSMutableDictionary *a = [NSMutableDictionary dictionary];
    a[@"type"] = @(ty); a[@"cmp"] = @(cmp); a[@"align"] = @(align);
    a[@"value"] = [NSString stringWithUTF8String:vs];
    if (!lua_isnoneornil(L, 3)) a[@"start"] = l_hexstr(l_addr(L, 3));
    if (!lua_isnoneornil(L, 4)) a[@"end"] = l_hexstr(l_addr(L, 4));
    NSDictionary *r = gg_call(@"search", a);
    l_push_result_count(L, r);
    return 1;
}

static int gg_next_search(lua_State *L) {
    int ty = l_type(L, 2);
    char vs[64];
    l_valstr(L, 1, ty, vs, sizeof(vs));
    int cmp = (int)luaL_optinteger(L, 3, 0);
    int align = (int)luaL_optinteger(L, 4, 4);
    NSDictionary *r = gg_call(@"search_next", @{@"type": @(ty), @"cmp": @(cmp), @"align": @(align),
                                                  @"value": [NSString stringWithUTF8String:vs]});
    l_push_result_count(L, r);
    return 1;
}

static int gg_search_bytes(lua_State *L) {
    const char *pat = luaL_checkstring(L, 1);
    NSMutableDictionary *a = [NSMutableDictionary dictionary];
    a[@"hex"] = [NSString stringWithUTF8String:pat];
    a[@"align"] = @((int)luaL_optinteger(L, 4, 1));
    if (!lua_isnoneornil(L, 2)) a[@"start"] = l_hexstr(l_addr(L, 2));
    if (!lua_isnoneornil(L, 3)) a[@"end"] = l_hexstr(l_addr(L, 3));
    NSDictionary *r = gg_call(@"search_bytes", a);
    l_push_result_count(L, r);
    return 1;
}

static int gg_results(lua_State *L) {
    int cnt = (int)luaL_optinteger(L, 1, 100);
    int off = (int)luaL_optinteger(L, 2, 0);
    if (cnt < 0) cnt = 0;
    NSDictionary *r = gg_call(@"search_list", @{@"offset": @(off), @"count": @(cnt)});
    NSArray *list = r[@"list"];
    lua_newtable(L);
    if ([list isKindOfClass:[NSArray class]]) {
        int i = 1;
        for (NSString *s in list) {
            lua_pushinteger(L, (lua_Integer)strtoull(s.UTF8String, NULL, 0));
            lua_rawseti(L, -2, i++);
        }
    }
    return 1;
}

static int gg_result_count(lua_State *L) {
    NSDictionary *r = gg_call(@"status", nil);
    lua_pushinteger(L, [r[@"search"] integerValue]);
    return 1;
}

static int gg_clear_results(lua_State *L) {
    (void)L;
    dbg_search_reset();
    return 0;
}

static int gg_get_values(lua_State *L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    lua_newtable(L);
    lua_Integer n = (lua_Integer)lua_rawlen(L, 1);
    for (lua_Integer i = 1; i <= n; i++) {
        lua_rawgeti(L, 1, i);
        uint64_t a = l_addr(L, -1);
        lua_pop(L, 1);
        uint64_t v = 0;
        int r = dbg_mem_read(a, &v, 8);
        if (r == 0) lua_pushinteger(L, (lua_Integer)v);
        else lua_pushinteger(L, 0);
        lua_rawseti(L, -2, i);
    }
    return 1;
}

static int gg_set_values(lua_State *L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    int ty = l_type(L, 3);
    lua_Integer n = (lua_Integer)lua_rawlen(L, 1);
    int ok = 0;
    for (lua_Integer i = 1; i <= n; i++) {
        lua_rawgeti(L, 1, i);
        uint64_t a = l_addr(L, -1);
        lua_pop(L, 1);
        lua_rawgeti(L, 2, i);
        NSMutableDictionary *args = [NSMutableDictionary dictionary];
        args[@"addr"] = l_hexstr(a);
        if (ty <= 3) {
            long long v = (long long)lua_tointeger(L, -1);
            args[@"hex"] = [NSString stringWithFormat:@"%016llx", (unsigned long long)v];
            if (ty == 0) args[@"hex"] = [NSString stringWithFormat:@"%02llx", (unsigned long long)(v & 0xff)];
            else if (ty == 1) args[@"hex"] = [NSString stringWithFormat:@"%04llx", (unsigned long long)(v & 0xffff)];
            else if (ty == 2) args[@"hex"] = [NSString stringWithFormat:@"%08llx", (unsigned long long)(v & 0xffffffffULL)];
        } else if (ty == 4) {
            float f = (float)lua_tonumber(L, -1);
            uint32_t u; memcpy(&u, &f, 4);
            args[@"hex"] = [NSString stringWithFormat:@"%08x", u];
        } else {
            double d = (double)lua_tonumber(L, -1);
            uint64_t u; memcpy(&u, &d, 8);
            args[@"hex"] = [NSString stringWithFormat:@"%016llx", (unsigned long long)u];
        }
        lua_pop(L, 1);
        NSDictionary *r = gg_call(@"write", args);
        if ([r[@"err"] integerValue] == 0) ok++;
    }
    lua_pushinteger(L, ok);
    return 1;
}

static int gg_freeze(lua_State *L) {
    uint64_t a = l_addr(L, 1);
    NSString *hx = [NSString stringWithUTF8String:luaL_checkstring(L, 2)];
    NSDictionary *r = gg_call(@"freeze_add", @{@"addr": l_hexstr(a), @"hex": hx});
    lua_pushinteger(L, r[@"idx"] ? [r[@"idx"] integerValue] : -1);
    return 1;
}

static int gg_freeze_tick(lua_State *L) {
    NSDictionary *r = gg_call(@"freeze_tick", nil);
    lua_pushinteger(L, [r[@"written"] integerValue]);
    return 1;
}

static int gg_freeze_clear(lua_State *L) {
    (void)L;
    dbg_freeze_clear();
    return 0;
}

static int gg_disasm(lua_State *L) {
    uint64_t a = l_addr(L, 1);
    int cnt = (int)luaL_optinteger(L, 2, 16);
    if (cnt <= 0 || cnt > 256) cnt = 16;
    NSDictionary *r = gg_call(@"disasm", @{@"addr": l_hexstr(a), @"count": @(cnt)});
    lua_pushstring(L, r[@"text"] ? [r[@"text"] UTF8String] : "");
    return 1;
}

static int gg_symbols(lua_State *L) {
    uint64_t base = l_addr(L, 1);
    const char *f = luaL_optstring(L, 2, "");
    int lim = (int)luaL_optinteger(L, 3, 256);
    NSDictionary *r = gg_call(@"symbols", @{@"base": l_hexstr(base),
                                             @"filter": [NSString stringWithUTF8String:f],
                                             @"limit": @(lim)});
    lua_pushstring(L, r[@"text"] ? [r[@"text"] UTF8String] : "");
    return 1;
}

static int gg_objc(lua_State *L) {
    uint64_t base = l_addr(L, 1);
    const char *f = luaL_optstring(L, 2, "");
    int lim = (int)luaL_optinteger(L, 3, 64);
    NSDictionary *r = gg_call(@"objc", @{@"base": l_hexstr(base),
                                          @"filter": [NSString stringWithUTF8String:f],
                                          @"limit": @(lim)});
    lua_pushstring(L, r[@"text"] ? [r[@"text"] UTF8String] : "");
    return 1;
}

static int gg_watch_add(lua_State *L) {
    uint64_t a = l_addr(L, 1);
    int ln = (int)luaL_optinteger(L, 2, 4);
    NSDictionary *r = gg_call(@"watch_add", @{@"addr": l_hexstr(a), @"len": @(ln)});
    lua_pushinteger(L, r[@"idx"] ? [r[@"idx"] integerValue] : -1);
    return 1;
}

static int gg_watch_poll(lua_State *L) {
    NSDictionary *r = gg_call(@"watch_poll", nil);
    lua_pushinteger(L, [r[@"changed"] integerValue]);
    return 1;
}

static int gg_get_regions(lua_State *L) {
    NSDictionary *r = gg_call(@"regions", @{@"limit": @512});
    NSArray *list = r[@"list"];
    lua_newtable(L);
    int i = 1;
    for (NSDictionary *d in list) {
        lua_newtable(L);
        lua_pushinteger(L, (lua_Integer)strtoull([d[@"start"] UTF8String], NULL, 0));
        lua_setfield(L, -2, "start");
        lua_pushinteger(L, (lua_Integer)strtoull([d[@"end"] UTF8String], NULL, 0));
        lua_setfield(L, -2, "end");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

static int gg_get_modules(lua_State *L) {
    NSDictionary *r = gg_call(@"modules", nil);
    NSArray *list = r[@"list"];
    lua_newtable(L);
    int i = 1;
    for (NSDictionary *d in list) {
        lua_newtable(L);
        lua_pushinteger(L, (lua_Integer)strtoull([d[@"base"] UTF8String], NULL, 0));
        lua_setfield(L, -2, "base");
        lua_pushinteger(L, [d[@"size"] longLongValue]);
        lua_setfield(L, -2, "size");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

static int gg_attach(lua_State *L) {
    int pid = (int)luaL_checkinteger(L, 1);
    NSDictionary *r = gg_call(@"attach", @{@"pid": @(pid)});
    lua_pushinteger(L, [r[@"err"] integerValue]);
    return 1;
}

static int gg_detach(lua_State *L) {
    (void)L;
    dbg_detach();
    return 0;
}

static int gg_sleep(lua_State *L) {
    int ms = (int)luaL_optinteger(L, 1, 100);
    if (ms > 0) usleep((useconds_t)ms * 1000);
    return 0;
}

static void l_reg_fn(lua_State *L, const char *name, lua_CFunction fn) {
    lua_pushcfunction(L, fn);
    lua_setfield(L, -2, name);
}

static void l_hook(lua_State *L, lua_Debug *ar) {
    (void)ar;
    luaL_error(L, "script timeout (instruction limit)");
}

static void lua_setup(lua_State *L) {
    lua_sethook(L, l_hook, LUA_MASKCOUNT, 50000000);   /* 防死循环：5000 万条指令强制中断 */
    lua_pushcfunction(L, l_print);
    lua_setglobal(L, "print");
    lua_pushcfunction(L, l_print);
    lua_setglobal(L, "gg_toast");
    lua_newtable(L);
    l_reg_fn(L, "read", gg_read);
    l_reg_fn(L, "write", gg_write);
    l_reg_fn(L, "searchNumber", gg_search);
    l_reg_fn(L, "nextSearch", gg_next_search);
    l_reg_fn(L, "searchBytes", gg_search_bytes);
    l_reg_fn(L, "getResults", gg_results);
    l_reg_fn(L, "getResultCount", gg_result_count);
    l_reg_fn(L, "clearResults", gg_clear_results);
    l_reg_fn(L, "getValues", gg_get_values);
    l_reg_fn(L, "setValues", gg_set_values);
    l_reg_fn(L, "freeze", gg_freeze);
    l_reg_fn(L, "freezeTick", gg_freeze_tick);
    l_reg_fn(L, "freezeClear", gg_freeze_clear);
    l_reg_fn(L, "disasm", gg_disasm);
    l_reg_fn(L, "symbols", gg_symbols);
    l_reg_fn(L, "objc", gg_objc);
    l_reg_fn(L, "watchAdd", gg_watch_add);
    l_reg_fn(L, "watchPoll", gg_watch_poll);
    l_reg_fn(L, "getRegions", gg_get_regions);
    l_reg_fn(L, "getModules", gg_get_modules);
    l_reg_fn(L, "attach", gg_attach);
    l_reg_fn(L, "detach", gg_detach);
    l_reg_fn(L, "sleep", gg_sleep);
    l_reg_fn(L, "print", l_print);
    lua_pushstring(L, "lara-dbg lua5.4 gg");
    lua_setfield(L, -2, "version");
    lua_setglobal(L, "gg");
}

int dbg_lua_eval(const char *code, char *out, size_t outsz) {
    if (!out || outsz == 0 || !code) return -2;
    out[0] = 0;
    pthread_mutex_lock(&g_lua_mu);
    if (!g_L) {
        g_L = luaL_newstate();
        if (g_L) { luaL_openlibs(g_L); lua_setup(g_L); }
    }
    int rc = LUA_ERRRUN;
    g_lua_out_n = 0; g_lua_out[0] = 0;
    if (!g_L) {
        lout("lua: state alloc failed\n");
    } else {
        rc = luaL_loadbufferx(g_L, code, strlen(code), "=lua", "t");
        if (rc == LUA_OK) {
            rc = lua_pcall(g_L, 0, 1, 0);
            if (rc == LUA_OK) {
                if (lua_gettop(g_L) >= 1 && !lua_isnil(g_L, -1)) {
                    size_t l = 0;
                    const char *s = luaL_tolstring(g_L, -1, &l);
                    if (s) { lout(s); lout("\n"); }
                    lua_pop(g_L, 1);
                }
                if (lua_gettop(g_L) >= 1) lua_pop(g_L, 1);
            } else {
                const char *e = lua_tostring(g_L, -1);
                lout("error: "); lout(e ? e : "?"); lout("\n");
                lua_pop(g_L, 1);
            }
        } else {
            const char *e = lua_tostring(g_L, -1);
            lout("error: "); lout(e ? e : "?"); lout("\n");
            lua_pop(g_L, 1);
        }
    }
    if (g_lua_out_n < outsz) strcpy(out, g_lua_out);
    else { memcpy(out, g_lua_out, outsz - 1); out[outsz - 1] = 0; }
    pthread_mutex_unlock(&g_lua_mu);
    return rc;
}

#else /* !DBG_HAVE_LUA */

int dbg_lua_eval(const char *code, char *out, size_t outsz) {
    (void)code;
    if (out && outsz) snprintf(out, outsz, "lua not built\n");
    return -1;
}

#endif
