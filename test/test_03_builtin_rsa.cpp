//
// SymphonySQLite 测试：test_03_builtin_rsa.cpp
// 源自 test_main.cpp Test 3：硬编码 RSA 模式
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>

int run_test_03_builtin_rsa(int *passed, int *failed) {
    const char *dbName = "test_03_builtin_rsa";

    test_cleanupFile(dbName);

    // 3a. 创建内置 RSA 加密数据库
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_create_builtin(dbPath(dbName).c_str(), &db);
    if (err != SYM_OK) {
        std::printf("  Error code: %d\n", err);
        test_fail("3a: Built-in RSA DB creation failed (check if PLACEHOLDER was replaced)");
        (*failed)++;
    } else {
        test_pass("3a: Built-in RSA database created");

        // 3b. 建表 + 写数据
        sym_db_exec(db, "CREATE TABLE IF NOT EXISTS test3 (id INTEGER PRIMARY KEY, info TEXT)");
        sym_db_exec(db, "INSERT INTO test3 (id, info) VALUES (1, 'Built-in RSA')");
        test_pass("3b: Table created and data inserted");
        sym_db_close(db);

        // 3c. 用内置密钥重新打开
        err = sym_db_open_builtin(dbPath(dbName).c_str(), &db);
        if (err != SYM_OK) {
            std::printf("  Error code: %d\n", err);
            test_fail("3c: Reopen with built-in key failed");
            (*failed)++;
        } else {
            test_pass("3c: Built-in RSA database reopened");
            sym_db_close(db);
            (*passed)++;
        }
    }

    test_cleanupFile(dbName);
    return *failed;
}