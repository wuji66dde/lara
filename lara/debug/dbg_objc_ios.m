//
//  dbg_objc_ios.m — dbg_objc 的 iOS 端包装：走命令局部页缓存读器（v35）
//

#import <Foundation/Foundation.h>
#include "dbg_core.h"
#include "dbg_objc.h"
#include "dbg_reader.h"

static int dbg_objc_rd(void *ctx, uint64_t addr, void *buf, uint32_t len) {
    return dbg_reader_read((dbg_reader_t *)ctx, addr, buf, len);
}

int dbg_objc_classes(uint64_t base, const char *filter, int max_classes, char *out, size_t outsz) {
    dbg_reader_t r;
    if (dbg_reader_init(&r, 0, 128) != 0) return -9;
    int n = dbg_objc_dump(dbg_objc_rd, &r, base, filter, max_classes, out, outsz);
    dbg_reader_free(&r);
    return n;
}
