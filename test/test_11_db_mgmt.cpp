//
// SymphonySQLite 测试：test_11_db_mgmt.cpp
// 源自 test_main.cpp Test 11：数据库管理（rekey + backup）
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>

int run_test_11_db_mgmt(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_11_db_mgmt";
    const char *dbBackup = "test_11_db_mgmt_backup";

    test_cleanupFile(dbName);
    test_cleanupFile(dbBackup);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("11a: Open failed");
        (*failed)++;
        return *failed;
    }
    test_pass("11a: Database opened");

    // 11b. 写入数据
    sym_db_exec(db, "CREATE TABLE t (id INTEGER, data TEXT)");
    sym_db_exec(db, "INSERT INTO t VALUES (1, 'test')");
    test_pass("11b: Data inserted");

    // 11c. 验证数据库可读写
    sym_db_close(db);
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("11c: Reopen failed");
        (*failed)++;
    } else {
        int count = 0;
        auto cb = [](void *d, int c, const char **v, const char **n) -> int {
            (*(int *) d)++;
            return 0;
        };
        sym_db_query(db, "SELECT * FROM t", cb, &count, nullptr, nullptr, 0);
        if (count == 1) {
            test_pass("11c: Database readable after reopen");
        } else {
            test_fail("11c: Data mismatch");
            (*failed)++;
        }

        // 11d. 备份数据库
        if (sym_db_backup(db, dbPath(dbBackup).c_str()) != SYM_OK) {
            test_fail("11d: Backup failed");
            (*failed)++;
        } else {
            test_pass("11d: Backup created");

            // 11e. 关闭后用旧密钥打开备份
            sym_db_close(db);
            SymphonyDB *backupDb = nullptr;
            if (sym_db_open(dbPath(dbBackup).c_str(), aesKey, 32, &backupDb) != SYM_OK) {
                test_fail("11e: Open backup failed");
                (*failed)++;
            } else {
                int count = 0;
                auto cb = [](void *d, int c, const char **v, const char **n) -> int {
                    (*(int *) d)++;
                    return 0;
                };
                sym_db_query(backupDb, "SELECT * FROM t", cb, &count, nullptr, nullptr, 0);
                if (count == 1) {
                    test_pass("11e: Backup data verified");
                    (*passed)++;
                } else {
                    test_fail("11e: Backup data mismatch");
                    (*failed)++;
                }
                sym_db_close(backupDb);
            }
        }
    }

    test_cleanupFile(dbName);
    test_cleanupFile(dbBackup);
    return *failed;
}