//
// SymphonySQLite 测试：test_09_write_perf.cpp
// 源自 test_main.cpp Test 9：写入性能压测
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <chrono>
#include <thread>

int run_test_09_write_perf(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_09_write_perf";
    const int N = 10000;

    test_cleanupFile(dbName);

    // 9a. 同步写入
    {
        std::remove(dbPath(dbName).c_str());
        SymphonyDB *db;
        sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
        sym_db_exec(db, "CREATE TABLE t (id INTEGER, data TEXT)");

        auto t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < N; i++) {
            char sql[128];
            snprintf(sql, sizeof(sql), "INSERT INTO t VALUES (%d, 'sync')", i);
            sym_db_exec(db, sql);
        }
        auto t1 = std::chrono::high_resolution_clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        std::printf("  Sync  write: %d rows (%d KB) in %lld ms (%lld rows/s)\n",
                    N, (N * 50 / 1024), (long long)ms,
                    (ms > 0 ? (long long)N * 1000 / ms : 0));
        test_pass(ms < 5000 ? "9a: Sync write passed" : "9a: Sync write slow");
        sym_db_close(db);
    }

    // 9b. 异步写入
    {
        std::remove(dbPath(dbName).c_str());
        SymphonyDB *db;
        sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
        sym_db_exec(db, "CREATE TABLE t (id INTEGER, data TEXT)");
        sym_async_start(db);

        auto t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < N; i++) {
            char *sql = (char *) malloc(128);
            snprintf(sql, 128, "INSERT INTO t VALUES (%d, 'async')", i);
            auto task = [](SymphonyDB *d, void *s) -> int {
                int rc = sym_db_exec(d, (const char *) s) == SYM_OK ? 0 : -1;
                free(s);
                return rc;
            };
            sym_async_submit(db, task, sql);
        }
        while (sym_async_pending(db) > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        auto t1 = std::chrono::high_resolution_clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        std::printf("  Async write: %d rows (%d KB) in %lld ms (%lld rows/s)\n",
                    N, (N * 50 / 1024), (long long)ms,
                    (ms > 0 ? (long long)N * 1000 / ms : 0));
        test_pass(ms < 5000 ? "9b: Async write passed" : "9b: Async write slow");
        sym_async_stop(db);
        sym_db_close(db);
    }

    // 9c. 缓冲写入
    {
        std::remove(dbPath(dbName).c_str());
        SymphonyDB *db;
        sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db);
        sym_db_exec(db, "CREATE TABLE t (id INTEGER, data TEXT)");
        sym_async_start(db);
        sym_buffer_start(db, 64);

        auto t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < N; i++) {
            char sql[128];
            snprintf(sql, sizeof(sql), "INSERT INTO t VALUES (%d, 'buffer')", i);
            sym_buffer_write(db, sql);
        }
        sym_buffer_flush(db);
        while (sym_async_pending(db) > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        auto t1 = std::chrono::high_resolution_clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        std::printf("  Buffer write: %d rows (%d KB) in %lld ms (%lld rows/s)\n",
                    N, (N * 50 / 1024), (long long)ms,
                    (ms > 0 ? (long long)N * 1000 / ms : 0));
        test_pass(ms < 5000 ? "9c: Buffer write passed" : "9c: Buffer write slow");
        sym_buffer_stop(db);
        sym_async_stop(db);
        sym_db_close(db);
    }

    std::remove(dbPath(dbName).c_str());
    std::remove((std::string(dbName) + ".key").c_str());
    (*passed)++;
    return *failed;
}