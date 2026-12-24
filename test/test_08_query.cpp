//
// SymphonySQLite 测试：test_08_query.cpp
// 源自 test_main.cpp Test 8：查询接口（同步 + 异步逐条 + 异步批量）
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <thread>
#include <chrono>
#include <atomic>

int run_test_08_query(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_08_query";

    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("8a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("8a: Database opened");

    sym_db_exec(db, "CREATE TABLE IF NOT EXISTS query_test (id INTEGER, name TEXT)");
    sym_db_exec(db, "INSERT INTO query_test VALUES (1, 'Alice')");
    sym_db_exec(db, "INSERT INTO query_test VALUES (2, 'Bob')");
    sym_db_exec(db, "INSERT INTO query_test VALUES (3, 'Carol')");
    test_pass("8b: Test data inserted");

    // 8c. 同步查询
    int rowCount = 0;
    auto syncCb = [](void *data, int cols, const char **values, const char **names) -> int {
        (*(int *) data)++;
        return 0;
    };

    if (sym_db_query(db, "SELECT * FROM query_test", syncCb, &rowCount, nullptr, nullptr, 0) == SYM_OK &&
        rowCount == 3) {
        test_pass("8c: Sync query returned 3 rows");
    } else {
        test_fail("8c: Sync query failed");
        (*failed)++;
    }

    // 8d. 启动异步（创建 Reader）
    sym_async_start(db);

    // 8e. 异步逐条查询
    std::atomic<int> asyncCount{0};
    auto asyncCb = [](void *data, int cols, const char **values, const char **names) -> int {
        (*(std::atomic<int> *) data)++;
        return 0;
    };

    if (sym_async_query(db, "SELECT * FROM query_test", asyncCb, &asyncCount, nullptr, nullptr, 0) == SYM_OK) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        if (asyncCount.load() == 3) {
            test_pass("8e: Async query returned 3 rows");
        } else {
            std::printf("  Got: %d\n", asyncCount.load());
            test_fail("8e: Async query count mismatch");
            (*failed)++;
        }
    } else {
        test_fail("8e: Async query start failed");
        (*failed)++;
    }

    // 8f. 异步批量查询
    SymQueryHandle handle = nullptr;
    SymQueryProgress prog;
    if (sym_async_query_batch(db, "SELECT * FROM query_test", &handle, &prog) == SYM_OK) {
        bool done = false;
        for (int i = 0; i < 50 && !done; i++) {
            prog = sym_query_progress(db);
            if (prog.finished == 1) done = true;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        if (done) {
            test_pass("8f: Batch query completed");
        } else {
            test_fail("8f: Batch query timeout");
            (*failed)++;
        }
    } else {
        test_fail("8f: Batch query start failed");
        (*failed)++;
    }

    sym_async_stop(db);
    sym_db_close(db);
    (*passed)++;

    test_cleanupFile(dbName);
    return *failed;
}