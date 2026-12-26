//
// SymphonySQLite 测试：test_17_version.cpp
// 源自 test_main.cpp Test 17：版本号
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

#ifndef SYMPHONY_EXPECTED_VERSION
#define SYMPHONY_EXPECTED_VERSION ""
#endif

int run_test_17_version(int *passed, int *failed) {
    const char *ver = sym_version();
    if (ver && std::strlen(ver) > 0 &&
        std::strcmp(ver, SYMPHONY_EXPECTED_VERSION) == 0) {
        std::printf("  Version: %s\n", ver);
        test_pass("17a: Version string matches CMake PROJECT_VERSION");
        (*passed)++;
    } else {
        std::printf("  Version: '%s', expected '%s'\n",
                    ver ? ver : "(null)", SYMPHONY_EXPECTED_VERSION);
        test_fail("17a: Version mismatch or empty");
        (*failed)++;
    }
    return *failed;
}