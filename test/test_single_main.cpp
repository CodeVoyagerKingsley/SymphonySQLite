//
// SymphonySQLite 单测试可执行通用入口 (test_single_main.cpp)
// 由 CMake 为每个 test_XX_xxx.cpp 编译一份，宏注入入口函数与测试名：
//   -DSYM_SINGLE_TEST_FUNC=run_test_XX_xxx -DSYM_SINGLE_TEST_NAME="test_XX_xxx"
// 供 ctest -jN 并行运行单个测试组，互不干扰（各测试使用独立 DB 文件名）。
//

#include <cstdio>
#include "test_common.h"

#ifndef SYM_SINGLE_TEST_FUNC
#error "SYM_SINGLE_TEST_FUNC must be defined by CMake"
#endif
#ifndef SYM_SINGLE_TEST_NAME
#error "SYM_SINGLE_TEST_NAME must be defined by CMake"
#endif

int SYM_SINGLE_TEST_FUNC(int *passed, int *failed);

int main() {
    test_setup_env();

    int passed = 0;
    int failed = 0;
    std::printf("--- %s ---\n", SYM_SINGLE_TEST_NAME);
    std::fflush(stdout);

    SYM_SINGLE_TEST_FUNC(&passed, &failed);

    std::printf("    -> %s: passed=%d, failed=%d\n",
                SYM_SINGLE_TEST_NAME, passed, failed);
    std::fflush(stdout);

    return failed > 0 ? 1 : 0;
}
