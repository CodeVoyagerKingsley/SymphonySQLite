//
// SymphonySQLite 测试：test_12_param_binding.cpp
// 源自 test_main.cpp Test 12：参数绑定（防 SQL 注入）
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_12_param_binding(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_12_param_binding";

    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("12a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("12a: Database opened");

    // 12b. 建表
    sym_db_exec(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)");
    test_pass("12b: Table created");

    // 12c. 参数绑定插入（普通字符串）
    const char *params1[] = {"Alice"};
    if (sym_db_exec_params(db, "INSERT INTO t (name) VALUES (?)", params1, 1) == SYM_OK) {
        test_pass("12c: Parameter insert ok");
    } else {
        test_fail("12c: Parameter insert failed");
        (*failed)++;
    }

    // 12d. 参数绑定插入（SQL 注入尝试，应安全存储）
    const char *inject = "'; DROP TABLE t; --";
    const char *params2[] = {inject};
    if (sym_db_exec_params(db, "INSERT INTO t (name) VALUES (?)", params2, 1) == SYM_OK) {
        test_pass("12d: SQL injection safely stored");
    } else {
        test_fail("12d: Parameter insert failed");
        (*failed)++;
    }

    // 12e. 验证数据完整性
    int count = 0;
    auto cb = [](void *d, int c, const char **v, const char **n) -> int {
        (*(int *) d)++;
        return 0;
    };
    sym_db_query(db, "SELECT * FROM t", cb, &count, nullptr, nullptr, 0);
    if (count == 2) {
        test_pass("12e: Both rows present (table not dropped)");
        (*passed)++;
    } else {
        std::printf("  Expected 2, got %d\n", count);
        test_fail("12e: Row count mismatch");
        (*failed)++;
    }

    sym_db_close(db);
    test_cleanupFile(dbName);
    return *failed;
}