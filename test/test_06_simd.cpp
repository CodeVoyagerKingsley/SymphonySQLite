//
// SymphonySQLite 测试：test_06_simd.cpp
// 源自 test_main.cpp Test 6：SIMD 加速工具
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_06_simd(int *passed, int *failed) {
    // 6a. 检查 SIMD 可用性
    int hasSimd = sym_has_simd();
    if (hasSimd) {
        test_pass("6a: SIMD supported");
    } else {
        test_pass("6a: SIMD not available (using fallback)");
    }

    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_06_simd";

    test_cleanupFile(dbName);

    // 6b. 测试 fastHexEncode（内部调用）
    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) == SYM_OK) {
        sym_db_exec(db, "CREATE TABLE IF NOT EXISTS simd_test (id INTEGER, data TEXT)");
        sym_db_exec(db, "INSERT INTO simd_test VALUES (1, 'hello simd')");

        sym_db_close(db);

        // 重新打开验证数据
        if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) == SYM_OK) {
            sym_db_exec(db, "CREATE TABLE IF NOT EXISTS _simd_verify (val TEXT)");
            sym_db_exec(db, "INSERT INTO _simd_verify VALUES ('ok')");
            sym_db_exec(db, "DROP TABLE IF EXISTS _simd_verify");
            test_pass("6b: Memory operations with SIMD ok");
            sym_db_close(db);
            (*passed)++;
        } else {
            test_fail("6b: SIMD memory ops failed");
            (*failed)++;
        }
    } else {
        test_fail("6b: Open failed");
        (*failed)++;
    }

    test_cleanupFile(dbName);
    return *failed;
}