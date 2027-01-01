//
//  dbg_disasm.m — ARM64 反汇编（Capstone 5，CI 构建后启用）
//

#import <Foundation/Foundation.h>
#include <string.h>
#include <stdio.h>
#include "dbg_core.h"
#include "dbg_disasm.h"

#if __has_include(<capstone/capstone.h>)
#include <capstone/capstone.h>
#define DBG_HAVE_CAPSTONE 1
#endif

int dbg_disasm_ready(void) {
#ifdef DBG_HAVE_CAPSTONE
    return 1;
#else
    return 0;
#endif
}

#ifdef DBG_HAVE_CAPSTONE
int dbg_disasm(uint64_t addr, int max_insns, char *out, size_t outsz) {
    if (!out || outsz == 0 || max_insns <= 0) return -2;
    if (max_insns > 512) max_insns = 512;
    out[0] = 0;
    csh h;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, &h) != CS_ERR_OK) return -3;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_OFF);
    cs_option(h, CS_OPT_SKIPDATA, CS_OPT_ON);

    uint8_t buf[0x200];
    uint64_t cur = addr;
    int n = 0, lastErr = 0;
    size_t used = 0;
    while (n < max_insns) {
        uint32_t want = (uint32_t)((max_insns - n) * 4);
        if (want > sizeof(buf)) want = sizeof(buf);
        int r = dbg_mem_read(cur, buf, want);
        uint32_t got = want;
        if (r != 0) {
            /* 读取失败：已输出的指令保留并停止，避免把填 0 当指令输出 */
            lastErr = r;
            if (n == 0) { cs_close(&h); return -4; }
            break;
        }
        cs_insn *insn = NULL;
        size_t cnt = cs_disasm(h, buf, got, cur, (size_t)(max_insns - n), &insn);
        if (cnt == 0) { lastErr = -5; break; }
        uint64_t next = cur;
        for (size_t i = 0; i < cnt && n < max_insns; i++) {
            char line[160];
            int adv = snprintf(line, sizeof(line), "0x%llx:  ", (unsigned long long)insn[i].address);
            for (int b = 0; b < insn[i].size && adv < (int)sizeof(line) - 8; b++)
                adv += snprintf(line + adv, sizeof(line) - (size_t)adv, "%02x ", insn[i].bytes[b]);
            adv += snprintf(line + adv, sizeof(line) - (size_t)adv, " %s", insn[i].mnemonic);
            if (insn[i].op_str[0]) adv += snprintf(line + adv, sizeof(line) - (size_t)adv, " %s", insn[i].op_str);
            adv += snprintf(line + adv, sizeof(line) - (size_t)adv, "\n");
            if (used + (size_t)adv >= outsz) { n = max_insns; break; }
            memcpy(out + used, line, (size_t)adv);
            used += (size_t)adv;
            out[used] = 0;
            n++;
            next = insn[i].address + insn[i].size;
        }
        cur = next;
        cs_free(insn, cnt);
        if (used + 96 >= outsz) break;
    }
    cs_close(&h);
    if (n == 0) return lastErr ? lastErr : -5;
    return n;
}
#else
int dbg_disasm(uint64_t addr, int max_insns, char *out, size_t outsz) {
    (void)addr; (void)max_insns;
    if (out && outsz) out[0] = 0;
    return -1;
}
#endif
