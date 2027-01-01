//
//  dbg_objc_ios.m — dbg_objc 的 iOS 端读回调包装（走 dbg_mem_read）
//

#import <Foundation/Foundation.h>
#include "dbg_core.h"
#include "dbg_objc.h"

static int dbg_objc_rd(void *ctx, uint64_t addr, void *buf, uint32_t len) {
    (void)ctx;
    return dbg_mem_read(addr, buf, len);
}

int dbg_objc_classes(uint64_t base, const char *filter, int max_classes, char *out, size_t outsz) {
    return dbg_objc_dump(dbg_objc_rd, NULL, base, filter, max_classes, out, outsz);
}
