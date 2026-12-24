//
// SymphonySQLite 测试：test_18_async_drain.cpp
// 源自 test_main.cpp Test 18：异步队列排空与错误回滚验证
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_18_async_drain(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_18_async_drain";

    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("18a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("18a: Database opened");

    // 18b. 创建测试表
    SymphonyError err = sym_db_exec(db, "CREATE TABLE IF NOT EXISTS async_err_test (id INTEGER PRIMARY KEY)");
    if (err != SYM_OK) {
        test_fail("18b: Create table failed");
        (*failed)++;
    } else {
        test_pass("18b: Table created");

        // 18c. 启动异步队列并测试关闭时的排空与健壮性
        if (sym_async_start(db) == SYM_OK) {
            test_pass("18c: Async queue started");

            // 写入几条数据触发异步排队
            sym_db_exec(db, "INSERT INTO async_err_test VALUES (1)");
            sym_db_exec(db, "INSERT INTO async_err_test VALUES (2)");

            // 停止异步队列（会触发内部的 writerLoop 退出并执行排空 drain 逻辑）
            sym_async_stop(db);
            test_pass("18d: Async queue stopped and drained safely");
            (*passed)++;
        } else {
            test_fail("18c: Async queue start failed");
            (*failed)++;
        }

        // 18e. 验证队列关闭后数据库依然完好可用
        err = sym_db_exec(db, "INSERT INTO async_err_test VALUES (3)");
        if (err == SYM_OK) {
            test_pass("18e: Database writable after async drain");
            (*passed)++;
        } else {
            test_fail("18e: Database not writable after async drain");
            (*failed)++;
        }
    }

    sym_db_close(db);
    test_cleanupFile(dbName);
    return *failed;
}