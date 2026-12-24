//
// SymphonySQLite 测试：test_14_query_param.cpp
// 源自 test_main.cpp Test 14：查询参数绑定
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_14_query_param(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_14_query_param";

    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("14a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("14a: Database opened");

    sym_db_exec(db, "CREATE TABLE t (id INTEGER, name TEXT)");
    sym_db_exec(db, "INSERT INTO t VALUES (1, 'Alice')");
    sym_db_exec(db, "INSERT INTO t VALUES (2, 'Bob')");
    sym_db_exec(db, "INSERT INTO t VALUES (3, 'Carol')");
    test_pass("14b: Data inserted");

    // 参数查询
    int count = 0;
    auto cb = [](void *d, int c, const char **v, const char **n) -> int {
        (*(int *) d)++;
        return 0;
    };
    const char *params[] = {"Bob"};
    sym_db_query_params(db, "SELECT * FROM t WHERE name = ?", params, 1, cb, &count, nullptr, nullptr, 0);
    if (count == 1) {
        test_pass("14c: Parameter query returned 1 row");
    } else {
        test_fail("14c: Parameter query failed");
        (*failed)++;
    }

    // SQL 注入测试
    count = 0;
    const char *injectParams[] = {"' OR 1=1 --"};
    sym_db_query_params(db, "SELECT * FROM t WHERE name = ?", injectParams, 1, cb, &count, nullptr, nullptr, 0);
    if (count == 0) {
        test_pass("14d: SQL injection blocked");
        (*passed)++;
    } else {
        test_fail("14d: SQL injection should return 0 rows");
        (*failed)++;
    }

    sym_db_close(db);
    test_cleanupFile(dbName);
    return *failed;
}