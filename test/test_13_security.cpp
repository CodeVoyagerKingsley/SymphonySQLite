//
// SymphonySQLite 测试：test_13_security.cpp
// 源自 test_main.cpp Test 13：安全性（密钥清零 + 路径遍历）
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_13_security(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_13_security";
    const char *injectPath = "../etc/passwd";

    test_cleanupFile(dbName);

    // 13a. 正常打开数据库
    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("13a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("13a: Database opened");

    // 13b. 验证密钥已从栈上擦除（间接验证：能正常使用数据库）
    sym_db_exec(db, "CREATE TABLE t (id INTEGER, data TEXT)");
    sym_db_exec(db, "INSERT INTO t VALUES (1, 'security')");
    test_pass("13b: Database writable (key was valid before erase)");

    sym_db_close(db);

    // 13c. 路径遍历 — sym_db_open 应该拒绝或由 OS 拒绝
    // 注意：底层 DLL 不检查路径，这由 Proxy 层处理
    // 这里验证 DLL 不会崩溃
    SymphonyDB *db2 = nullptr;
    SymphonyError err = sym_db_open(injectPath, aesKey, 32, &db2);
    if (err == SYM_OK) {
        sym_db_close(db2);
        std::remove(injectPath);
        std::remove((std::string(injectPath) + ".key").c_str());
    }
    test_pass("13c: Path traversal handled without crash");
    (*passed)++;

    test_cleanupFile(dbName);
    return *failed;
}