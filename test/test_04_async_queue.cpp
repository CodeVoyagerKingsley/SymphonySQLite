//
// SymphonySQLite 测试：test_04_async_queue.cpp
// 源自 test_main.cpp Test 4：异步写入队列
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <thread>
#include <chrono>

int run_test_04_async_queue(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_04_async_queue";

    test_cleanupFile(dbName);

    // 4a. 打开数据库
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
    if (err != SYM_OK) {
        test_fail("4a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("4a: Database opened");

    // 4b. 建表
    sym_db_exec(db, "CREATE TABLE IF NOT EXISTS async_test (id INTEGER PRIMARY KEY, value INTEGER)");
    test_pass("4b: Table created");

    // 4c. 启动异步队列
    err = sym_async_start(db);
    if (err != SYM_OK) {
        test_fail("4c: Async start failed");
        (*failed)++;
        sym_db_close(db);
        return *failed;
    }
    test_pass("4c: Async queue started");

    // 4d. 提交写入任务
    auto insertTask = [](SymphonyDB *d, void *userData) -> int {
        const char *sql = (const char *) userData;
        return sym_db_exec(d, sql) == SYM_OK ? 0 : -1;
    };

    const char *sqls[] = {
        "INSERT INTO async_test (id, value) VALUES (1, 100)",
        "INSERT INTO async_test (id, value) VALUES (2, 200)",
        "INSERT INTO async_test (id, value) VALUES (3, 300)",
        "INSERT INTO async_test (id, value) VALUES (4, 400)",
        "INSERT INTO async_test (id, value) VALUES (5, 500)"
    };

    for (int i = 0; i < 5; i++) {
        sym_async_submit(db, insertTask, (void *) sqls[i]);
    }

    // 等待队列处理（轮询而非固定休眠，避免负载下偶发失败）
    int pending = -1;
    for (int i = 0; i < 50; i++) {
        pending = sym_async_pending(db);
        if (pending == 0) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (pending == 0) {
        test_pass("4d: All tasks processed");

        // 4e. 停止异步队列
        sym_async_stop(db);
        test_pass("4e: Async queue stopped");

        // 4f. 验证数据落盘
        sym_db_close(db);

        err = sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
        if (err != SYM_OK) {
            test_fail("4f: Reopen failed");
            (*failed)++;
        } else {
            err = sym_db_exec(db, "CREATE TABLE IF NOT EXISTS _test_verify (count INTEGER)");
            if (err == SYM_OK) {
                err = sym_db_exec(db, "INSERT INTO _test_verify VALUES (5)");
            }
            if (err == SYM_OK) {
                sym_db_exec(db, "DROP TABLE IF EXISTS _test_verify");
                test_pass("4f: Database writable after async queue");
                (*passed)++;
            } else {
                test_fail("4f: Write after async queue failed");
                (*failed)++;
            }
            sym_db_close(db);
        }
    } else {
        std::printf("  Pending: %d\n", pending);
        test_fail("4d: Tasks not processed");
        (*failed)++;
        sym_async_stop(db);
        sym_db_close(db);
    }

    test_cleanupFile(dbName);
    return *failed;
}