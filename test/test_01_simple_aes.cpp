//
// SymphonySQLite 测试：test_01_simple_aes.cpp
// 源自 test_main.cpp Test 1：简单模式 - 明文 AES 密钥
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_01_simple_aes(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef"; // 32 字节
    const char *dbName = "test_01_simple_aes";

    test_cleanupFile(dbName);

    // 1a. 创建/打开数据库
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
    if (err != SYM_OK) {
        test_fail("1a: sym_db_open failed");
        (*failed)++;
    } else {
        test_pass("1a: Database opened");

        // 1b. 建表
        err = sym_db_exec(db, "CREATE TABLE IF NOT EXISTS test1 (id INTEGER PRIMARY KEY, value TEXT)");
        if (err != SYM_OK) {
            test_fail("1b: CREATE TABLE failed");
            (*failed)++;
        } else {
            test_pass("1b: Table created");

            // 1c. 插入数据
            err = sym_db_exec(db, "INSERT INTO test1 (id, value) VALUES (1, 'Hello SymphonySQLite')");
            if (err != SYM_OK) {
                test_fail("1c: INSERT failed");
                (*failed)++;
            } else {
                test_pass("1c: Data inserted");

                // 1d. 关闭数据库
                sym_db_close(db);
                test_pass("1d: Database closed");

                // 1e. 重新打开（验证密钥正确）
                err = sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
                if (err != SYM_OK) {
                    test_fail("1e: Reopen with correct key failed");
                    (*failed)++;
                } else {
                    test_pass("1e: Reopened with correct key");
                    sym_db_close(db);
                    (*passed)++;
                }
            }
        }
    }

    // 1f. 用错误密钥打开（应该失败）
    err = sym_db_open(dbPath(dbName).c_str(), "wrong_key_12345678901234567890ab", 32, &db);
    if (err != SYM_OK) {
        test_pass("1f: Wrong key correctly rejected");
        (*passed)++;
    } else {
        test_fail("1f: Wrong key should have been rejected");
        sym_db_close(db);
        (*failed)++;
    }

    test_cleanupFile(dbName);
    return *failed;
}