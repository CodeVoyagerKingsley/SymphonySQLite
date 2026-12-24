//
// SymphonySQLite 测试：test_15_multithread.cpp
// 源自 test_main.cpp Test 15：多线程并发安全
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <thread>
#include <chrono>
#include <atomic>
#include <vector>

int run_test_15_multithread(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_15_multithread";
    const int THREADS = 8;
    const int OPS_PER_THREAD = 500;

    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("15a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("15a: Database opened");
    sym_db_exec(db, "CREATE TABLE t (id INTEGER, data TEXT)");
    sym_async_start(db);
    sym_buffer_start(db, 64);

    std::atomic<int> totalOps{0};
    std::atomic<int> errors{0};
    std::vector<std::thread> threads;

    auto t0 = std::chrono::high_resolution_clock::now();

    for (int t = 0; t < THREADS; t++) {
        threads.emplace_back([&, t]() {
            for (int i = 0; i < OPS_PER_THREAD; i++) {
                char sql[128];
                snprintf(sql, sizeof(sql), "INSERT INTO t VALUES (%d, 't%d')", t * 10000 + i, t);
                if (sym_buffer_write(db, sql) == SYM_OK) {
                    totalOps.fetch_add(1);
                } else {
                    errors.fetch_add(1);
                }
            }
        });
    }

    for (auto &th: threads) th.join();

    sym_buffer_flush(db);
    while (sym_async_pending(db) > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    auto t1 = std::chrono::high_resolution_clock::now();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

    int total = totalOps.load();
    int errCount = errors.load();
    std::printf("  %d threads x %d ops = %d writes, %d errors, %lld ms (%lld ops/s)\n",
                THREADS, OPS_PER_THREAD, total, errCount, (long long)ms,
                (ms > 0 ? (long long)total * 1000 / ms : 0));

    if (errCount == 0) {
        test_pass("15b: Zero errors under concurrent writes");
    } else {
        test_fail("15b: Errors detected");
        (*failed)++;
    }

    sym_buffer_stop(db);
    sym_async_stop(db);

    // 验证数据完整性
    int count = 0;
    auto cb = [](void *d, int c, const char **v, const char **n) -> int {
        (*(int *) d)++;
        return 0;
    };
    sym_db_query(db, "SELECT * FROM t", cb, &count, nullptr, nullptr, 0);
    if (count == total) {
        test_pass("15c: Data integrity verified");
        (*passed)++;
    } else {
        std::printf("  Expected %d, got %d\n", total, count);
        test_fail("15c: Data mismatch");
        (*failed)++;
    }

    sym_db_close(db);
    test_cleanupFile(dbName);
    return *failed;
}