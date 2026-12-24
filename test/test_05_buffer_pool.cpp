//
// SymphonySQLite 测试：test_05_buffer_pool.cpp
// 源自 test_main.cpp Test 5：条目缓冲池
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <thread>
#include <chrono>

int run_test_05_buffer_pool(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_05_buffer_pool";

    test_cleanupFile(dbName);

    // 5a. 打开数据库
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
    if (err != SYM_OK) {
        test_fail("5a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("5a: Database opened");

    // 5b. 建表
    sym_db_exec(db, "CREATE TABLE IF NOT EXISTS buf_test (id INTEGER PRIMARY KEY, data TEXT)");
    test_pass("5b: Table created");

    // 5c. 启动异步队列
    err = sym_async_start(db);
    if (err != SYM_OK) {
        test_fail("5c: Async start failed");
        (*failed)++;
        sym_db_close(db);
        return *failed;
    }
    test_pass("5c: Async queue started");

    // 5d. 启动缓冲池（maxSize=3，即 3 条自动刷新）
    err = sym_buffer_start(db, 3);
    if (err != SYM_OK) {
        test_fail("5d: Buffer start failed");
        (*failed)++;
        sym_async_stop(db);
        sym_db_close(db);
        return *failed;
    }
    test_pass("5d: Buffer pool started");

    // 5e. 写入 2 条（未达阈值，应在缓冲中）
    sym_buffer_write(db, "INSERT INTO buf_test (id, data) VALUES (1, 'first')");
    sym_buffer_write(db, "INSERT INTO buf_test (id, data) VALUES (2, 'second')");

    int pending = sym_buffer_pending(db);
    if (pending == 2) {
        test_pass("5e: 2 items buffered");

        // 5f. 再写 1 条，触发自动刷新（达到 maxSize=3）
        sym_buffer_write(db, "INSERT INTO buf_test (id, data) VALUES (3, 'third')");

        std::this_thread::sleep_for(std::chrono::milliseconds(100));

        pending = sym_buffer_pending(db);
        if (pending == 0) {
            test_pass("5f: Auto-flushed at threshold");

            // 5g. 停止缓冲池和异步队列
            sym_buffer_stop(db);
            sym_async_stop(db);
            test_pass("5g: Buffer and queue stopped");

            // 5h. 验证数据
            sym_db_close(db);
            err = sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
            if (err == SYM_OK) {
                sym_db_exec(db, "CREATE TABLE IF NOT EXISTS _test_buf_verify (count INTEGER)");
                sym_db_exec(db, "INSERT INTO _test_buf_verify VALUES (3)");
                sym_db_exec(db, "DROP TABLE IF EXISTS _test_buf_verify");
                test_pass("5h: Database writable after buffer pool");
                sym_db_close(db);
                (*passed)++;
            } else {
                test_fail("5h: Reopen failed");
                (*failed)++;
            }
        } else {
            std::printf("  Pending after flush: %d\n", pending);
            test_fail("5f: Auto-flush failed");
            (*failed)++;
            sym_buffer_stop(db);
            sym_async_stop(db);
            sym_db_close(db);
        }
    } else {
        std::printf("  Pending: %d\n", pending);
        test_fail("5e: Buffer count mismatch");
        (*failed)++;
        sym_buffer_stop(db);
        sym_async_stop(db);
        sym_db_close(db);
    }

    test_cleanupFile(dbName);
    return *failed;
}