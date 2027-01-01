//
//  dbg_objc.h — 远端 ObjC 运行时元数据解析（纯 C，可宿主模拟测试）
//
//  从模块 Mach-O 的 __objc_classlist 出发，读 class_t -> class_ro_t ->
//  方法列表 / 属性 / ivar，全部只读、有界、失败即停。
//

#ifndef dbg_objc_h
#define dbg_objc_h

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 读回调：0 = 成功 */
typedef int (*dbg_rd_fn)(void *ctx, uint64_t addr, void *buf, uint32_t len);

/* 输出文本行（每行以 \n 结尾）：
 *   C 0xADDR NAME                 类
 *   M + 0xIMP SEL TYPES           类方法
 *   M - 0xIMP SEL TYPES           实例方法
 *   V 0xOFF SETTER? NAME TYPES    ivar（NAME 前带偏移）
 *   P NAME ATTRS                  属性
 * filter 为类名子串（NULL/空=全部）；max_classes 上限（<=1024）。
 * 返回类数量（>=0）或负错误码（-1 头读取失败 / -2 非 64 位 Mach-O / -3 无 classlist）。 */
int dbg_objc_dump(dbg_rd_fn rd, void *ctx, uint64_t mod_base,
                  const char *filter, int max_classes, char *out, size_t outsz);

#ifdef __OBJC__
/* iOS 包装（dbg_objc_ios.m）：从已附加进程的模块读 */
int dbg_objc_classes(uint64_t base, const char *filter, int max_classes, char *out, size_t outsz);
#endif

#ifdef __cplusplus
}
#endif

#endif /* dbg_objc_h */
