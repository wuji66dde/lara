// tests/host/objc_sim.c — dbg_objc 宿主模拟测试（不依赖 iOS）
// 构造合成 Mach-O + ObjC 元数据镜像，用 rd 回调读本地内存，验证解析输出。
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "dbg_objc.h"

static uint8_t mem[0x6000];
static const uint64_t MB = 0x100000000ULL;

static int rd(void *ctx, uint64_t a, void *buf, uint32_t len) {
    (void)ctx;
    if (a < MB || a + len > MB + sizeof(mem) || a + len < a) return -1;
    memcpy(buf, mem + (a - MB), len);
    return 0;
}
static void w32(uint64_t a, uint32_t v) { memcpy(mem + (a - MB), &v, 4); }
static void w32s(uint64_t a, int32_t v) { memcpy(mem + (a - MB), &v, 4); }
static void w64(uint64_t a, uint64_t v) { memcpy(mem + (a - MB), &v, 8); }
static void wstr(uint64_t a, const char *s) { memcpy(mem + (a - MB), s, strlen(s) + 1); }

int main(void) {
    memset(mem, 0, sizeof(mem));
    /* Mach-O header：64 位、1 个 LC_SEGMENT_64 */
    w32(MB + 0, 0xfeedfacfu); w32(MB + 4, 0x0100000cu); w32(MB + 16, 1); w32(MB + 20, 72 + 80);
    uint64_t lc = MB + 32;
    w32(lc + 0, 0x19u); w32(lc + 4, 72 + 80);
    memcpy(mem + (lc + 8 - MB), "__DATA_CONST", 12);
    w64(lc + 24, 0x100002000); w64(lc + 32, 0x1000); w32(lc + 64, 1);
    uint64_t sec = lc + 72;
    memcpy(mem + (sec - MB), "__objc_classlist", 16);
    memcpy(mem + (sec + 16 - MB), "__DATA_CONST", 12);
    w64(sec + 32, 0x100002000); w64(sec + 40, 16);

    /* classlist */
    w64(0x100002000, 0x100002100);  /* class A */
    w64(0x100002008, 0x100002200);  /* class B */

    /* A: class_t -> roA；元类 -> roMetaA */
    w64(0x100002100, 0x100002180); w64(0x100002120, 0x100002300);
    w64(0x100002180, 0x100002180); w64(0x1000021a0, 0x100002380);
    w64(0x100002300 + 24, 0x100003000);           /* name = Foo */
    w64(0x100002300 + 0x20, 0x100002400);          /* baseMethods = mlInit */
    w64(0x100002300 + 0x30, 0x100002500);          /* ivars */
    w64(0x100002300 + 0x40, 0x100002600);          /* props */
    w64(0x100002380 + 0x20, 0x100002480);          /* meta baseMethods = mlAlloc */

    /* B: class_t -> roB，相对方法列表 */
    w64(0x100002200, 0x100002200); w64(0x100002220, 0x100002700);
    w64(0x100002700 + 24, 0x1000030e0);            /* name = Bar */
    w64(0x100002700 + 0x20, 0x100002680);          /* baseMethods = mlB_rel */

    /* mlInit（绝对，esize 24） */
    w32(0x100002400, 24); w32(0x100002404, 1);
    w64(0x100002408, 0x100003020); w64(0x100002410, 0x100003040); w64(0x100002418, 0x100001234);

    /* mlAlloc */
    w32(0x100002480, 24); w32(0x100002484, 1);
    w64(0x100002488, 0x100003060); w64(0x100002490, 0x100003040); w64(0x100002498, 0x100001000);

    /* mlB_rel（相对，esize 12）：entry @0x100002688 */
    w32(0x100002680, 0x80000000u | 12u); w32(0x100002684, 1);
    w32s(0x100002688, (int32_t)(0x1000030f0 - 0x100002688));
    w32s(0x10000268c, (int32_t)(0x100003100 - 0x10000268c));
    w32s(0x100002690, (int32_t)(0x100001500 - 0x100002690));

    /* ivars A（绝对，esize 32） */
    w32(0x100002500, 32); w32(0x100002504, 1);
    w64(0x100002508, 0x100002540); w64(0x100002510, 0x100003080); w64(0x100002518, 0x100003090);
    w32(0x100002540, 0x20);

    /* props A（绝对，esize 16） */
    w32(0x100002600, 16); w32(0x100002604, 1);
    w64(0x100002608, 0x1000030a0); w64(0x100002610, 0x1000030c0);

    wstr(0x100003000, "Foo"); wstr(0x100003020, "-init"); wstr(0x100003040, "v16@0:8");
    wstr(0x100003060, "+alloc"); wstr(0x100003080, "_x"); wstr(0x100003090, "i");
    wstr(0x1000030a0, "name"); wstr(0x1000030c0, "T@\"NSString\",C,N");
    wstr(0x1000030e0, "Bar"); wstr(0x1000030f0, "-bar"); wstr(0x100003100, "v@:");

    char out[8192];
    int n = dbg_objc_dump(rd, NULL, MB, NULL, 10, out, sizeof(out));
    printf("count=%d\n%s", n, out);

    int ok = 1;
    const char *need[] = {
        "C 0x100002100 Foo", "M + 0x100001000 +alloc", "M - 0x100001234 -init",
        "P name T@\"NSString\",C,N", "V 0x20 _x i",
        "C 0x100002200 Bar", "M - 0x100001500 -bar v@:"
    };
    for (unsigned i = 0; i < sizeof(need) / sizeof(need[0]); i++) {
        if (!strstr(out, need[i])) { printf("MISSING: %s\n", need[i]); ok = 0; }
    }
    char out2[2048];
    int n2 = dbg_objc_dump(rd, NULL, MB, "Bar", 10, out2, sizeof(out2));
    if (n2 != 1 || !strstr(out2, "Bar") || strstr(out2, "Foo")) { printf("FILTER FAIL n2=%d\n", n2); ok = 0; }
    if (dbg_objc_dump(rd, NULL, MB, NULL, 1, out2, sizeof(out2)) != 1) { printf("MAX FAIL\n"); ok = 0; }
    printf(ok ? "OBJC_SIM PASS\n" : "OBJC_SIM FAIL\n");
    return ok ? 0 : 1;
}
