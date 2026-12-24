//
// SymphonySQLite 测试：test_17_version.cpp
// 源自 test_main.cpp Test 17：版本号
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_17_version(int *passed, int *failed) {
    const char *ver = sym_version();
    if (ver && std::strlen(ver) > 0) {
        std::printf("  Version: %s\n", ver);
        test_pass("17a: Version string returned");
        (*passed)++;
    } else {
        test_fail("17a: Version failed");
        (*failed)++;
    }
    return *failed;
}