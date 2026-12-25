//
// SymphonySQLite 测试：test_02_rsa_local.cpp
// 源自 test_main.cpp Test 2：RSA 本地密钥模式
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_02_rsa_local(int *passed, int *failed) {
    const char *dbName = "test_02_rsa_local";

    test_cleanupFile(dbName);

    // 2a. 生成 RSA 密钥对
    SymphonyError err = sym_rsa_generate_keypair(RSA_DIR.c_str(), nullptr);
    if (err != SYM_OK) {
        test_fail("2a: RSA key generation failed");
        (*failed)++;
        return *failed;
    }
    test_pass("2a: RSA key pair generated");

    // 2b. 确认密钥对存在
    if (sym_rsa_has_keypair(RSA_DIR.c_str())) {
        test_pass("2b: Key pair confirmed");
    } else {
        test_fail("2b: Key pair not found");
        (*failed)++;
    }

    // 2c. 导出公钥
    char *pubKey = sym_rsa_export_public_key(RSA_DIR.c_str());
    if (pubKey) {
        test_pass("2c: Public key exported");
        sym_free_string(pubKey);
    } else {
        test_fail("2c: Public key export failed");
        (*failed)++;
    }

    // 2d. 创建 RSA 加密数据库
    SymphonyDB *db = nullptr;
    err = sym_db_create_encrypted(dbPath(dbName).c_str(), RSA_DIR.c_str(), nullptr, &db);
    if (err != SYM_OK) {
        std::printf("  Error code: %d\n", err);
        test_fail("2d: RSA encrypted DB creation failed");
        (*failed)++;
        return *failed;
    }
    test_pass("2d: RSA encrypted database created");

    // 2e. 建表 + 写数据
    sym_db_exec(db, "CREATE TABLE IF NOT EXISTS test2 (id INTEGER PRIMARY KEY, data TEXT)");
    sym_db_exec(db, "INSERT INTO test2 (id, data) VALUES (1, 'RSA Protected')");
    test_pass("2e: Table created and data inserted");
    sym_db_close(db);

    // 2f. 用 RSA 私钥重新打开
    err = sym_db_open_encrypted(dbPath(dbName).c_str(), RSA_DIR.c_str(), nullptr, &db);
    if (err != SYM_OK) {
        std::printf("  Error code: %d\n", err);
        test_fail("2f: Reopen with RSA key failed");
        (*failed)++;
    } else {
        test_pass("2f: RSA encrypted database reopened");
        // 验证数据
        int count = 0;
        auto cb = [](void *d, int c, const char **v, const char **n) -> int {
            (*(int *) d)++;
            return 0;
        };
        sym_db_query(db, "SELECT * FROM test2", cb, &count, nullptr, nullptr, 0);
        if (count == 1) {
            test_pass("2g: Data round-trip verified");
            (*passed)++;
        } else {
            test_fail("2g: Data mismatch after round-trip");
            (*failed)++;
        }
        sym_db_close(db);
    }

    test_cleanupFile(dbName);
    return *failed;
}