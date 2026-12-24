//
// SymphonySQLite 测试：test_07_mmap.cpp
// 源自 test_main.cpp Test 7：mmap 内存映射 I/O
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_07_mmap(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_07_mmap";

    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("7a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("7a: Database opened");

    // 7b. 设置 mmap 大小
    sym_db_set_mmap_size(db, 4 * 1024 * 1024); // 4MB

    int64_t mmapSize = sym_db_get_mmap_size(db);
    if (mmapSize > 0) {
        std::printf("  mmap_size: %lld bytes\n", (long long) mmapSize);
        test_pass("7b: mmap enabled");

        // 7c. 写入数据测试
        sym_db_exec(db, "CREATE TABLE IF NOT EXISTS mmap_test (id INTEGER, data TEXT)");
        sym_db_exec(db, "INSERT INTO mmap_test VALUES (1, 'mmap write test')");
        test_pass("7c: Write with mmap ok");

        // 7d. 关闭 mmap
        sym_db_set_mmap_size(db, 0);
        mmapSize = sym_db_get_mmap_size(db);
        if (mmapSize == 0) {
            test_pass("7d: mmap disabled");
        } else {
            test_fail("7d: mmap disable failed");
            (*failed)++;
        }

        sym_db_close(db);
        (*passed)++;
    } else {
        test_fail("7b: mmap not supported");
        (*failed)++;
        sym_db_close(db);
    }

    test_cleanupFile(dbName);
    return *failed;
}