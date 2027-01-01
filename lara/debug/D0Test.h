//
//  D0Test.h
//  LARA-DBG D0 验证（vmmapremotepage 写回 + 线程枚举）
//

#ifndef D0Test_h
#define D0Test_h

#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// target_pid 传 0 或 getpid() 表示测试本进程
void d0_run_all(pid_t target_pid);
const char *d0_result_log(void);

#ifdef __cplusplus
}
#endif

#endif /* D0Test_h */
