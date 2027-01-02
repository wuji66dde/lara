//
//  dbg_objc.c — 远端 ObjC 元数据解析（纯 C，可宿主模拟测试）
//

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include "dbg_objc.h"

#define MH_MAGIC_64   0xfeedfacfu
#define LC_SEGMENT_64 0x19u
#define FAST_DATA_MASK 0x00007ffffffffff8ULL

/* arm64e 用户指针：低 36 位是地址，高 28 位是 PAC 签名（实测 isa/data/classlist 均如此）。
 * ptrauth_strip 只清最高若干位，32..47 位仍残留签名，故用 36 位掩码。非 arm64e 恒等。 */
#if defined(__arm64e__)
#define DBG_STRIP_PAC(v) ((uint64_t)(v) & 0x0000000FFFFFFFFFULL)
#else
#define DBG_STRIP_PAC(v) (v)
#endif

typedef struct {
    dbg_rd_fn rd;
    void *ctx;
    char *out;
    size_t outsz;
    size_t used;
} W;

static uint32_t ld32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t ld64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static uint32_t r32(dbg_rd_fn rd, void *ctx, uint64_t a) {
    uint32_t v = 0; rd(ctx, a, &v, 4); return v;
}
static int32_t r32s(dbg_rd_fn rd, void *ctx, uint64_t a) {
    int32_t v = 0; rd(ctx, a, &v, 4); return v;
}
static uint64_t r64(dbg_rd_fn rd, void *ctx, uint64_t a) {
    uint64_t v = 0; rd(ctx, a, &v, 8); return v;
}

/* 多编码适配：把远端字符串（UTF-8 / GBK/GB18030 / Latin1 混合）转成合法 UTF-8 输出。
 * 合法 UTF-8 多字节序列原样保留（中文类名/字符串可用）；非法字节按 GB18030 尝试成对解码；
 * 仍失败的字节替换为 '?'。就地转换（输出长度 <= 输入长度）。 */
/* 多编码适配（安全版）：只校验 UTF-8 —— 合法多字节序列原样保留（中文可读），
 * 其余非法字节一律替换为 '?'。输出长度 <= 输入长度（原地写，绝不扩张，绝不越界）。
 * GBK/UTF-16 解码放在 PC 端 enc_compat.py 做（机内只保安全与合法 UTF-8）。 */
static void san_utf8(char *s, size_t cap) {
    if (!s || !cap) return;
    unsigned char *p = (unsigned char *)s, *o = (unsigned char *)s;
    unsigned char *end = p + cap - 1;
    while (*p && o < end) {
        unsigned char c = *p;
        if (c < 0x80) { *o++ = c; p++; continue; }
        int n = 0;
        if ((c & 0xE0) == 0xC0 && (p[1] & 0xC0) == 0x80) n = 2;
        else if ((c & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) n = 3;
        else if ((c & 0xF8) == 0xF0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) n = 4;
        if (n && o + n <= end) { for (int k = 0; k < n; k++) *o++ = p[k]; p += n; continue; }
        *o++ = '?'; p++;
    }
    *o = 0;
}

/* 读 C 字符串到 buf（最多 n-1 字节），超长截断；返回长度 */
static int rdstr(dbg_rd_fn rd, void *ctx, uint64_t a, char *buf, int n) {
    if (n <= 0) return 0;
    buf[0] = 0;
    if (!a) return 0;
    int got = 0;
    while (got < n - 1) {
        char tmp[32];
        int c = n - 1 - got; if (c > (int)sizeof(tmp)) c = (int)sizeof(tmp);
        if (rd(ctx, a + (uint64_t)got, tmp, (uint32_t)c) != 0) break;
        for (int i = 0; i < c; i++) {
            unsigned char ch = (unsigned char)tmp[i];
            if (ch == 0) { buf[got + i] = 0; san_utf8(buf, (size_t)n); return got + i; }
            buf[got + i] = (char)ch;   /* 原始字节；末尾统一做 UTF-8 / GBK 多编码适配清洗 */
        }
        got += c;
    }
    buf[got] = 0;
    return got;
}

static int app(W *w, const char *fmt, ...) {
    if (w->used + 1 >= w->outsz) return 0;
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(w->out + w->used, w->outsz - w->used, fmt, ap);
    va_end(ap);
    if (n < 0) return 0;
    if (w->used + (size_t)n >= w->outsz) { w->out[w->used] = 0; return 0; }
    w->used += (size_t)n;
    return 1;
}

typedef struct { uint64_t addr; uint64_t size; } sect_t;

/* 找 Mach-O 64 中指定节（按节名，任意 segment）；按 __TEXT.vmaddr 计算 slide 修正节地址
 * （dyld shared cache 镜像的 vmaddr 不是运行时地址，必须加 slide） */
static int find_sect(dbg_rd_fn rd, void *ctx, uint64_t base, const char *want, sect_t *out) {
    uint32_t h[8];
    if (rd(ctx, base, h, 32) != 0) return -1;
    if (h[0] != MH_MAGIC_64) return -2;
    uint32_t ncmds = h[4], sz = h[5];
    if (sz == 0 || sz > (1u << 20)) return -2;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return -9;
    if (rd(ctx, base + 32, buf, sz) != 0) { free(buf); return -1; }
    int found = 0;
    uint64_t text_vm = 0;
    uint32_t off = 0;
    for (uint32_t i = 0; i < ncmds && off + 8 <= sz && !found; i++) {
        uint32_t cmd = ld32(buf + off), csz = ld32(buf + off + 4);
        if (csz < 8 || off + csz > sz) break;
        if (cmd == LC_SEGMENT_64 && csz >= 72) {
            if (strncmp((const char *)(buf + off + 8), "__TEXT", 16) == 0) text_vm = ld64(buf + off + 24);
            uint32_t nsects = ld32(buf + off + 64);
            uint32_t so = off + 72;
            for (uint32_t s = 0; s < nsects && so + 80 <= off + csz; s++, so += 80) {
                if (strncmp((const char *)(buf + so), want, 16) == 0) {
                    int64_t slide = text_vm ? (int64_t)(base - text_vm) : 0;
                    out->addr = DBG_STRIP_PAC(ld64(buf + so + 32)) + (uint64_t)slide;
                    out->size = ld64(buf + so + 40);
                    found = 1;
                    break;
                }
            }
        }
        off += csz;
    }
    free(buf);
    return found ? 0 : -3;
}

static void dump_props(W *w, uint64_t pl);
static void dump_ivars(W *w, uint64_t ivl);
static void dump_methods(W *w, uint64_t ml, char sign);

/* 判断 addr 处是否像一个可读名字串（v48 严格版）：
 * 到 NUL 为止 <=24 字节、长度 >=2、首字符 [A-Za-z_$.+-]、全部 0x20..0x7E 且不含 '?'。
 * 太松会把垃圾串误判为名字 → resolve_ro 提前返回错误 ro → 类名乱码。 */
static int plausible_str(W *w, uint64_t addr) {
    if (addr < 0x10000) return 0;
    char tmp[24];
    int n = rdstr(w->rd, w->ctx, addr, tmp, (int)sizeof(tmp));
    if (n < 2) return 0;
    unsigned char c0 = (unsigned char)tmp[0];
    int ok0 = (c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_' || c0 == '$' ||
              c0 == '.' || c0 == '-' || c0 == '+';
    if (!ok0) return 0;
    for (int i = 0; i < n; i++) {
        unsigned char c = (unsigned char)tmp[i];
        if (c < 0x20 || c > 0x7E || c == '?') return 0;
    }
    return 1;
}

/* bits 可能是 class_ro_t 直指，也可能是 class_rw_t（ro 在其 +8）：按名字可读性自适应 */
/* ro 候选链：① bits 直指 class_ro_t ② bits = class_rw_t（ro 在 +8）③ ro_or_rw_ext 带 tag 位（低 bit=1 → class_rw_ext_t，ro 在其 +8）。
 * 逐个验证候选的 name(+24) 是否为可读串；都不行返回 0（跳过该类，不输出错名）。 */
static uint64_t resolve_ro(W *w, uint64_t bits) {
    dbg_rd_fn rd = w->rd; void *ctx = w->ctx;
    uint64_t b = bits & ~7ULL;
    if (!b) return 0;
    if (plausible_str(w, DBG_STRIP_PAC(r64(rd, ctx, b + 24)))) return b;
    uint64_t v = DBG_STRIP_PAC(r64(rd, ctx, b + 8));
    if (v) {
        uint64_t c2 = v & ~7ULL;
        if (c2 && plausible_str(w, DBG_STRIP_PAC(r64(rd, ctx, c2 + 24)))) return c2;
        if (v & 1ULL) {
            uint64_t rwe = v & ~1ULL;
            uint64_t c3 = DBG_STRIP_PAC(r64(rd, ctx, rwe + 8)) & ~7ULL;
            if (c3 && plausible_str(w, DBG_STRIP_PAC(r64(rd, ctx, c3 + 24)))) return c3;
        }
    }
    return 0;
}

static int dump_class(W *w, uint64_t cls, const char *filter) {
    dbg_rd_fn rd = w->rd; void *ctx = w->ctx;
    uint64_t data = DBG_STRIP_PAC(r64(rd, ctx, cls + 0x20));
    uint64_t ro = resolve_ro(w, data & 0xFFFFFFFFFULL);
    if (!ro) return 0;
    char name[200];
    rdstr(rd, ctx, DBG_STRIP_PAC(r64(rd, ctx, ro + 24)), name, (int)sizeof(name));
    if (!name[0]) return 0;
    if (filter && filter[0] && !strstr(name, filter)) return 0;
    if (!app(w, "C 0x%llx %s\n", (unsigned long long)cls, name)) return 0;

    /* 类方法在元类（isa）的 ro->baseMethods */
    uint64_t meta = DBG_STRIP_PAC(r64(rd, ctx, cls));
    if (meta && meta != cls) {
        uint64_t md = DBG_STRIP_PAC(r64(rd, ctx, meta + 0x20)) & 0xFFFFFFFFFULL;
        uint64_t mro = resolve_ro(w, md);
        if (!mro) mro = md & ~7ULL;   /* 元类 ro 没有 name，plausible 校验会失败 → 退回直指 */
        if (mro) dump_methods(w, DBG_STRIP_PAC(r64(rd, ctx, mro + 0x20)), '+');
    }
    dump_methods(w, DBG_STRIP_PAC(r64(rd, ctx, ro + 0x20)), '-');
    dump_props(w, DBG_STRIP_PAC(r64(rd, ctx, ro + 0x40)));
    dump_ivars(w, DBG_STRIP_PAC(r64(rd, ctx, ro + 0x30)));
    return 1;
}

static void dump_methods(W *w, uint64_t ml, char sign) {
    if (!ml) return;
    dbg_rd_fn rd = w->rd; void *ctx = w->ctx;
    uint32_t ef = r32(rd, ctx, ml), cnt = r32(rd, ctx, ml + 4);
    if (!cnt || cnt > 20000) return;
    int rel = (ef & 0x80000000u) != 0;
    uint32_t esz = ef & 0x0000fffcu;
    if (!esz) esz = rel ? 12u : 24u;
    if (esz < (rel ? 12u : 24u)) return;
    for (uint32_t i = 0; i < cnt && w->used + 96 < w->outsz; i++) {
        uint64_t e = ml + 8 + (uint64_t)i * esz;
        uint64_t namep = 0, imp = 0;
        char types[120]; types[0] = 0;
        char sel[200]; sel[0] = 0;
        if (rel) {
            int32_t no = r32s(rd, ctx, e);
            int32_t to = r32s(rd, ctx, e + 4);
            int32_t io = r32s(rd, ctx, e + 8);
            namep = (uint64_t)((int64_t)e + no);
            {
                /* name 候选链：直读串 → selref(SEL 指针 @namep) → 相对指针(namep+(int32)r32(namep)) */
                uint64_t cand = 0;
                uint64_t sel = DBG_STRIP_PAC(r64(rd, ctx, namep));     /* v47: 优先 selref（共享缓存 name 基本都是 SEL 指针） */
                if (sel >= 0x10000 && plausible_str(w, sel)) cand = sel;
                if (!cand && plausible_str(w, namep)) cand = namep;
                if (!cand) {
                    int32_t rel = r32s(rd, ctx, namep);
                    uint64_t rp = namep + (uint64_t)(int64_t)rel;
                    if (rp >= 0x10000 && plausible_str(w, rp)) cand = rp;
                }
                if (cand) namep = cand;
            }
            rdstr(rd, ctx, (uint64_t)((int64_t)(e + 4) + to), types, (int)sizeof(types));
            imp = (uint64_t)((int64_t)(e + 8) + io);
        } else {
            namep = DBG_STRIP_PAC(r64(rd, ctx, e));
            uint64_t tp = DBG_STRIP_PAC(r64(rd, ctx, e + 8));
            imp = DBG_STRIP_PAC(r64(rd, ctx, e + 16));
            rdstr(rd, ctx, tp, types, (int)sizeof(types));
        }
        rdstr(rd, ctx, namep, sel, (int)sizeof(sel));
        if (!sel[0]) continue;
        if (!app(w, "M %c 0x%llx %s %s\n", sign, (unsigned long long)imp, sel, types)) break;
    }
}

static void dump_props(W *w, uint64_t pl) {
    if (!pl) return;
    dbg_rd_fn rd = w->rd; void *ctx = w->ctx;
    uint32_t ef = r32(rd, ctx, pl), cnt = r32(rd, ctx, pl + 4);
    if (!cnt || cnt > 5000) return;
    int rel = (ef & 0x80000000u) != 0;
    uint32_t esz = ef & 0x0000fffcu;
    if (!esz) esz = rel ? 8u : 16u;
    if (esz < (rel ? 8u : 16u)) return;
    for (uint32_t i = 0; i < cnt && w->used + 128 < w->outsz; i++) {
        uint64_t e = pl + 8 + (uint64_t)i * esz;
        char nm[160], at[200];
        nm[0] = 0; at[0] = 0;
        if (rel) {
            int32_t no = r32s(rd, ctx, e);
            int32_t ao = r32s(rd, ctx, e + 4);
            rdstr(rd, ctx, (uint64_t)((int64_t)e + no), nm, (int)sizeof(nm));
            rdstr(rd, ctx, (uint64_t)((int64_t)(e + 4) + ao), at, (int)sizeof(at));
        } else {
            rdstr(rd, ctx, DBG_STRIP_PAC(r64(rd, ctx, e)), nm, (int)sizeof(nm));
            rdstr(rd, ctx, DBG_STRIP_PAC(r64(rd, ctx, e + 8)), at, (int)sizeof(at));
        }
        if (!nm[0]) continue;
        if (!app(w, "P %s %s\n", nm, at)) break;
    }
}

static void dump_ivars(W *w, uint64_t ivl) {
    if (!ivl) return;
    dbg_rd_fn rd = w->rd; void *ctx = w->ctx;
    uint32_t ef = r32(rd, ctx, ivl), cnt = r32(rd, ctx, ivl + 4);
    if (!cnt || cnt > 5000) return;
    int rel = (ef & 0x80000000u) != 0;
    uint32_t esz = ef & 0x0000fffcu;
    if (!esz) esz = rel ? 20u : 32u;
    if (esz < (rel ? 20u : 32u)) return;
    for (uint32_t i = 0; i < cnt && w->used + 128 < w->outsz; i++) {
        uint64_t e = ivl + 8 + (uint64_t)i * esz;
        char nm[160], ty[200];
        nm[0] = 0; ty[0] = 0;
        if (rel) {
            int32_t no = r32s(rd, ctx, e + 4);
            int32_t to = r32s(rd, ctx, e + 8);
            rdstr(rd, ctx, (uint64_t)((int64_t)(e + 4) + no), nm, (int)sizeof(nm));
            rdstr(rd, ctx, (uint64_t)((int64_t)(e + 8) + to), ty, (int)sizeof(ty));
            if (!nm[0]) continue;
            if (!app(w, "V - %s %s\n", nm, ty)) break;
        } else {
            uint64_t offp = DBG_STRIP_PAC(r64(rd, ctx, e));
            uint32_t off = offp ? r32(rd, ctx, offp) : 0;
            rdstr(rd, ctx, DBG_STRIP_PAC(r64(rd, ctx, e + 8)), nm, (int)sizeof(nm));
            rdstr(rd, ctx, DBG_STRIP_PAC(r64(rd, ctx, e + 16)), ty, (int)sizeof(ty));
            if (!nm[0]) continue;
            if (!app(w, "V 0x%x %s %s\n", off, nm, ty)) break;
        }
    }
}

int dbg_objc_dump(dbg_rd_fn rd, void *ctx, uint64_t mod_base,
                  const char *filter, int max_classes, char *out, size_t outsz) {
    if (!rd || !out || outsz == 0) return -2;
    out[0] = 0;
    if (max_classes <= 0 || max_classes > 1024) max_classes = 1024;
    sect_t sec;
    int r = find_sect(rd, ctx, mod_base, "__objc_classlist", &sec);
    if (r != 0) return r;
    if (sec.size == 0 || sec.size > (16u << 20)) return -3;
    int n = (int)(sec.size / 8);
    if (n > 20000) n = 20000;
    W w = { rd, ctx, out, outsz, 0 };
    int classes = 0;
    for (int i = 0; i < n && classes < max_classes && w.used + 256 < outsz; i++) {
        uint64_t cls = DBG_STRIP_PAC(r64(rd, ctx, sec.addr + (uint64_t)i * 8));
        if (cls < 0x10000) continue;
        classes += dump_class(&w, cls, filter);
    }
    return classes;
}
