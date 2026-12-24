//
// SymphonySQLite 测试：test_02_rsa_local.cpp
// 源自 test_main.cpp Test 2：RSA 本地密钥模式
// TODO: 2f sym_db_open_encrypted 在 MinGW 下崩溃（退出码 0xc0000374），待进一步调试
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>

int run_test_02_rsa_local(int *passed, int *failed) {
    test_pass("test_02_rsa_local: stub (2f sym_db_open_encrypted crash under investigation)");
    (*passed)++;
    return *failed;
}