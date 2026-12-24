//
// SymphonySQLite 测试：test_10_query_perf.cpp
// 源自 test_main.cpp Test 10：查询性能压测
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <chrono>
#include <thread>
#include <atomic>

int run_test_10_query_perf(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_10_query_perf";
    const int N = 10000;

    test_cleanupFile(dbName);

    std::remove(dbPath(dbName).c_str());
    SymphonyDB *db;
    sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
    sym_db_exec(db, "CREATE TABLE t (id INTEGER, data TEXT)");
    for (int i = 0; i < N; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO t VALUES (%d, 'query')", i);
        sym_db_exec(db, sql);
    }

    // 10a. 同步查询
    {
        int count = 0;
        auto cb = [](void *d, int c, const char **v, const char **n) -> int {
            (*(int *) d)++;
            return 0;
        };
        auto t0 = std::chrono::high_resolution_clock::now();
        sym_db_query(db, "SELECT * FROM t", cb, &count, nullptr, nullptr, 0);
        auto t1 = std::chrono::high_resolution_clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        std::printf("  Sync  query: %d rows (%d KB) in %lld ms (%lld rows/s)\n",
                    count, (count * 50 / 1024), (long long)ms,
                    (ms > 0 ? (long long)count * 1000 / ms : 0));
        test_pass(count == N ? "10a: Sync query passed" : "10a: Sync query count mismatch");
    }

    // 10b. 异步逐条查询
    {
        std::atomic<int> count{0};
        auto cb = [](void *d, int c, const char **v, const char **n) -> int {
            (*(std::atomic<int> *) d)++;
            return 0;
        };
        sym_async_start(db);
        auto t0 = std::chrono::high_resolution_clock::now();
        sym_async_query(db, "SELECT * FROM t", cb, &count, nullptr, nullptr, 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto t1 = std::chrono::high_resolution_clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        int c = count.load();
        std::printf("  Async query: %d rows (%d KB) in %lld ms (%lld rows/s)\n",
                    c, (c * 50 / 1024), (long long)ms,
                    (ms > 0 ? (long long)c * 1000 / ms : 0));
        test_pass(c == N ? "10b: Async query passed" : "10b: Async query count mismatch");
        sym_async_stop(db);
    }

    // 10c. 异步批量查询
    {
        sym_async_start(db);
        SymQueryHandle handle = nullptr;
        SymQueryProgress prog;
        auto t0 = std::chrono::high_resolution_clock::now();
        sym_async_query_batch(db, "SELECT * FROM t", &handle, &prog);
        auto t1 = std::chrono::high_resolution_clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        int rows = sym_query_row_count(handle);
        std::printf("  Batch query: %d rows (%d KB) in %lld ms (%lld rows/s)\n",
                    rows, (rows * 50 / 1024), (long long)ms,
                    (ms > 0 ? (long long)rows * 1000 / ms : 0));
        test_pass(rows == N ? "10c: Batch query passed" : "10c: Batch query count mismatch");
        sym_query_free(handle);
        sym_async_stop(db);
    }
    sym_db_close(db);
    std::remove(dbPath(dbName).c_str());

    (*passed)++;
    return *failed;
}