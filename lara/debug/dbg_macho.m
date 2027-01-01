//
//  dbg_macho.m — Mach-O 符号表解析（通过 dbg_mem_read 读远端模块）
//

#import <Foundation/Foundation.h>
#include <string.h>
#include <stdio.h>
#include "dbg_core.h"
#include "dbg_macho.h"

#define MH_MAGIC_64   0xfeedfacfu
#define LC_SYMTAB     0x2u
#define N_STAB        0xe0u
#define N_TYPE        0x0eu
#define N_SECT        0x0eu
#define N_ABS         0x02u

typedef struct {
    uint32_t n_strx;
    uint8_t  n_type;
    uint8_t  n_sect;
    uint16_t n_desc;
    uint64_t n_value;
} nlist64_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
} load_cmd_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t symoff;
    uint32_t nsyms;
    uint32_t stroff;
    uint32_t strsize;
} symtab_cmd_t;

int dbg_macho_symbols(uint64_t base, const char *filter, int limit, char *out, size_t outsz) {
    if (!out || outsz == 0) return -2;
    out[0] = 0;
    if (limit <= 0 || limit > 4096) limit = 4096;

    uint32_t hdr[8];
    if (dbg_mem_read(base, hdr, sizeof(hdr)) != 0) return -1;
    if (hdr[0] != MH_MAGIC_64) return -2;
    uint32_t ncmds = hdr[4], sizeofcmds = hdr[5];
    if (sizeofcmds == 0 || sizeofcmds > (1u << 20)) return -2;

    uint8_t *cmds = (uint8_t *)malloc(sizeofcmds);
    if (!cmds) return -9;
    if (dbg_mem_read(base + 32, cmds, sizeofcmds) != 0) { free(cmds); return -1; }

    uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    uint32_t off = 0;
    for (uint32_t i = 0; i < ncmds && off + 8 <= sizeofcmds; i++) {
        load_cmd_t *lc = (load_cmd_t *)(cmds + off);
        if (lc->cmdsize < 8 || off + lc->cmdsize > sizeofcmds) break;
        if (lc->cmd == LC_SYMTAB && lc->cmdsize >= sizeof(symtab_cmd_t)) {
            symtab_cmd_t *st = (symtab_cmd_t *)(cmds + off);
            symoff = st->symoff; nsyms = st->nsyms; stroff = st->stroff; strsize = st->strsize;
            break;
        }
        off += lc->cmdsize;
    }
    free(cmds);
    if (!symoff || !nsyms || !stroff || !strsize) return -2;
    if (nsyms > 400000u) nsyms = 400000u;

    size_t used = 0;
    int n = 0;
    nlist64_t batch[32];
    for (uint32_t base_i = 0; base_i < nsyms && n < limit; base_i += 32) {
        uint32_t cnt = nsyms - base_i; if (cnt > 32) cnt = 32;
        int r = dbg_mem_read(base + symoff + (uint64_t)base_i * 16, batch, cnt * 16);
        if (r != 0) break;
        for (uint32_t k = 0; k < cnt && n < limit; k++) {
            nlist64_t *s = &batch[k];
            if (s->n_type & N_STAB) continue;
            if (!(s->n_type & N_TYPE)) continue;
            if (!s->n_value || !s->n_strx || s->n_strx >= strsize) continue;
            char name[160];
            if (dbg_mem_read(base + stroff + s->n_strx, name, sizeof(name) - 1) != 0) continue;
            name[sizeof(name) - 1] = 0;
            name[strnlen(name, sizeof(name) - 1)] = 0;
            for (char *p = name; *p; p++)
                if ((unsigned char)*p < 0x20 || (unsigned char)*p >= 0x7f) *p = '?';
            if (!name[0]) continue;
            if (filter && filter[0] && !strstr(name, filter)) continue;
            int len = snprintf(out + used, outsz - used, "0x%llx %s\n", (unsigned long long)(base + s->n_value), name);
            if (len < 0 || used + (size_t)len >= outsz) { n = limit; break; }
            used += (size_t)len;
            n++;
        }
    }
    return n;
}
