//
// SymphonySQLite 测试：test_21_rekey_backup.cpp
// 覆盖 P0/P1 加固：rekey 同步 .key/.sym/内存密钥、backup 加密快照 + sidecar 跟随、
// 隐藏 .key 覆盖写（NEVER-028 根因类）、异步写入期间备份一致性
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <chrono>
#include <thread>

struct CaptureCtx {
    std::string first;
    int rows = 0;
};

static int captureCallback(void *userData, int cols, const char **values,
                           const char ** /*colNames*/) {
    CaptureCtx *c = (CaptureCtx *) userData;
    c->rows++;
    if (c->first.empty() && cols > 0 && values[0]) c->first = values[0];
    return 0;
}

static int insertTask(SymphonyDB *d, void *sql) {
    return sym_db_exec(d, (const char *) sql) == SYM_OK ? 0 : -1;
}

static std::string queryScalar(SymphonyDB *db, const char *sql) {
    CaptureCtx ctx;
    sym_db_query(db, sql, captureCallback, &ctx, nullptr, nullptr, 0);
    return ctx.first;
}

int run_test_21_rekey_backup(int *passed, int *failed) {
    const char *dbName = "test_21_rekey_backup";
    const char *K1 = "0123456789abcdef0123456789abcdef";
    const char *K2 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";

    // 21a: keyMode 0 基础 rekey：新钥可开、旧钥被拒、数据完整
    test_cleanupFile(dbName);
    SymphonyDB *db = nullptr;
    bool ok = sym_db_open(dbPath(dbName).c_str(), K1, 32, &db) == SYM_OK;
    if (ok) {
        sym_db_exec(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
        sym_db_exec(db, "INSERT INTO t VALUES (1, 'keep me')");
        ok = sym_db_rekey(db, K2, 32) == SYM_OK;
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError errNew = sym_db_open(dbPath(dbName).c_str(), K2, 32, &db);
    std::string val;
    if (errNew == SYM_OK && db) {
        val = queryScalar(db, "SELECT v FROM t WHERE id = 1");
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError errOld = sym_db_open(dbPath(dbName).c_str(), K1, 32, &db);
    if (db) { sym_db_close(db); db = nullptr; }
    if (ok && errNew == SYM_OK && val == "keep me" && errOld == SYM_ERR_KEY) {
        test_pass("21a: rekey keyMode 0: new key opens, old key rejected, data intact");
        (*passed)++;
    } else {
        std::printf("  ok=%d new=%d old=%d val='%s'\n", (int)ok, (int)errNew, (int)errOld, val.c_str());
        test_fail("21a: basic rekey failed");
        (*failed)++;
    }

    // 21b: keyMode 2（内置密钥）rekey 后必须重写 .key，否则重开失败
    test_cleanupFile(dbName);
    db = nullptr;
    ok = sym_db_create_builtin(dbPath(dbName).c_str(), &db) == SYM_OK;
    if (ok) {
        sym_db_exec(db, "CREATE TABLE t2 (id INTEGER, v TEXT)");
        sym_db_exec(db, "INSERT INTO t2 VALUES (7, 'builtin rekey')");
        ok = sym_db_rekey(db, K2, 32) == SYM_OK;
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError errReopen = sym_db_open_builtin(dbPath(dbName).c_str(), &db);
    std::string bval;
    if (errReopen == SYM_OK && db) {
        bval = queryScalar(db, "SELECT v FROM t2 WHERE id = 7");
        sym_db_close(db);
        db = nullptr;
    }
    if (ok && errReopen == SYM_OK && bval == "builtin rekey") {
        test_pass("21b: rekey keyMode 2 rewrites .key and reopens via builtin");
        (*passed)++;
    } else {
        std::printf("  ok=%d reopen=%d val='%s'\n", (int)ok, (int)errReopen, bval.c_str());
        test_fail("21b: builtin rekey reopen failed");
        (*failed)++;
    }

    // 21c: keyMode 0 + .sym：rekey 后 open_ex 必须用新主密钥校验成功
    test_cleanupFile(dbName);
    SymEncryptConfig cfg = {};
    cfg.mode = SYM_MODE_WHOLE_DB;
    cfg.master_key = K1;
    cfg.master_key_len = 32;
    db = nullptr;
    ok = sym_db_create_with_config(dbPath(dbName).c_str(), &cfg, 0, &db) == SYM_OK;
    if (ok) { sym_db_close(db); db = nullptr; }
    if (ok && sym_db_open(dbPath(dbName).c_str(), K1, 32, &db) == SYM_OK) {
        ok = sym_db_rekey(db, K2, 32) == SYM_OK;
        sym_db_close(db);
        db = nullptr;
    } else {
        ok = false;
    }
    SymEncryptConfig cfg2 = cfg;
    cfg2.master_key = K2;
    errReopen = sym_db_open_with_config(dbPath(dbName).c_str(), &cfg2, &db);
    if (db) { sym_db_close(db); db = nullptr; }
    SymphonyError errStale = sym_db_open_with_config(dbPath(dbName).c_str(), &cfg, &db);
    if (db) { sym_db_close(db); db = nullptr; }
    if (ok && errReopen == SYM_OK && errStale == SYM_ERR_KEY_MISMATCH) {
        test_pass("21c: rekey refreshes .sym master-key hash for open_ex");
        (*passed)++;
    } else {
        std::printf("  ok=%d reopen=%d stale=%d\n", (int)ok, (int)errReopen, (int)errStale);
        test_fail("21c: .sym not refreshed after rekey");
        (*failed)++;
    }

    // 21d: keyMode 2 备份：备份文件加密且 .key 跟随，备份可直接被 open_builtin 打开
    test_cleanupFile(dbName);
    std::string src = dbPath(dbName);
    std::string bak = dbPath("test_21_rekey_backup_bak");
    test_cleanupFile("test_21_rekey_backup_bak");
    db = nullptr;
    ok = sym_db_create_builtin(src.c_str(), &db) == SYM_OK;
    if (ok) {
        sym_db_exec(db, "CREATE TABLE tb (id INTEGER, v TEXT)");
        sym_db_exec(db, "INSERT INTO tb VALUES (1, 'a')");
        sym_db_exec(db, "INSERT INTO tb VALUES (2, 'b')");
        ok = sym_db_backup(db, bak.c_str()) == SYM_OK;
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError bakOpen = sym_db_open_builtin(bak.c_str(), &db);
    std::string cnt;
    if (bakOpen == SYM_OK && db) {
        cnt = queryScalar(db, "SELECT COUNT(*) FROM tb");
        sym_db_close(db);
        db = nullptr;
    }
    if (ok && bakOpen == SYM_OK && cnt == "2") {
        test_pass("21d: builtin backup encrypted snapshot + .key sidecar copied");
        (*passed)++;
    } else {
        std::printf("  ok=%d bakOpen=%d cnt='%s'\n", (int)ok, (int)bakOpen, cnt.c_str());
        test_fail("21d: builtin backup reopen failed");
        (*failed)++;
    }

    // 21e: keyMode 0 + .sym（HYBRID）备份：.sym 与 _sym_enc_meta 随备份可用
    test_cleanupFile(dbName);
    test_cleanupFile("test_21_rekey_backup_bak");
    SymEncryptConfig hcfg = {};
    hcfg.mode = SYM_MODE_HYBRID;
    hcfg.master_key = K1;
    hcfg.master_key_len = 32;
    db = nullptr;
    ok = sym_db_create_with_config(src.c_str(), &hcfg, 0, &db) == SYM_OK;
    if (ok) {
        sym_db_exec(db, "CREATE TABLE users (id INTEGER, password TEXT)");
        sym_db_set_encrypted_column(db, "users", "password", 1, 2, nullptr);
        ok = sym_db_backup(db, bak.c_str()) == SYM_OK;
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError hyOpen = sym_db_open_with_config(bak.c_str(), &hcfg, &db);
    bool hyOk = false;
    if (hyOpen == SYM_OK && db) {
        SymEncryptedColumnInfo *cols = nullptr;
        size_t count = 0;
        int n = sym_db_list_encrypted_columns(db, &cols, &count);
        hyOk = sym_db_get_encrypt_mode(db) == SYM_MODE_HYBRID && n == 1 && count == 1 &&
               cols && cols[0].column_name &&
               std::strcmp(cols[0].column_name, "password") == 0;
        sym_free_encrypted_columns(cols, count);
        sym_db_close(db);
        db = nullptr;
    }
    if (ok && hyOpen == SYM_OK && hyOk) {
        test_pass("21e: HYBRID backup carries .sym sidecar and _sym_enc_meta");
        (*passed)++;
    } else {
        std::printf("  ok=%d hyOpen=%d hyOk=%d\n", (int)ok, (int)hyOpen, (int)hyOk);
        test_fail("21e: HYBRID backup reopen failed");
        (*failed)++;
    }

    // 21f: 遗留隐藏 .key 覆盖写（NEVER-028 根因类）：删 .db 留隐藏 .key 后必须能成功重建
    test_cleanupFile(dbName);
    db = nullptr;
    bool create1 = sym_db_create_builtin(dbPath(dbName).c_str(), &db) == SYM_OK;
    if (db) { sym_db_close(db); db = nullptr; }
    std::remove(dbPath(dbName).c_str()); // 保留隐藏的 .db.key
    db = nullptr;
    bool create2 = sym_db_create_builtin(dbPath(dbName).c_str(), &db) == SYM_OK;
    SymphonyError reopenAfter = SYM_ERR_INTERNAL;
    if (db) { sym_db_close(db); db = nullptr; }
    if (create2) reopenAfter = sym_db_open_builtin(dbPath(dbName).c_str(), &db);
    if (db) { sym_db_close(db); db = nullptr; }
    if (create1 && create2 && reopenAfter == SYM_OK) {
        test_pass("21f: recreate over existing hidden .key succeeds and reopens");
        (*passed)++;
    } else {
        std::printf("  create1=%d create2=%d reopen=%d\n",
                    (int)create1, (int)create2, (int)reopenAfter);
        test_fail("21f: hidden .key overwrite failed");
        (*failed)++;
    }

    // 21g: 异步写入期间备份：快照一致（integrity_check=ok）、备份可开、.key 复制完整性
    test_cleanupFile(dbName);
    test_cleanupFile("test_21_rekey_backup_bak");
    db = nullptr;
    ok = sym_db_open(src.c_str(), K1, 32, &db) == SYM_OK;
    if (ok) {
        sym_db_exec(db, "CREATE TABLE async_bak (id INTEGER PRIMARY KEY, v TEXT)");
        sym_async_start(db);
        char sqls[50][64];
        for (int i = 0; i < 50; i++) {
            snprintf(sqls[i], sizeof(sqls[i]), "INSERT INTO async_bak VALUES (%d, 'x')", i);
            sym_async_submit(db, insertTask, sqls[i]);
        }
        ok = sym_db_backup(db, bak.c_str()) == SYM_OK;
        sym_async_stop(db);
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError abakOpen = sym_db_open(bak.c_str(), K1, 32, &db);
    std::string integrity;
    if (abakOpen == SYM_OK && db) {
        integrity = queryScalar(db, "PRAGMA integrity_check");
        sym_db_close(db);
        db = nullptr;
    }
    if (ok && abakOpen == SYM_OK && integrity == "ok") {
        test_pass("21g: backup during async writes is consistent and openable");
        (*passed)++;
    } else {
        std::printf("  ok=%d abakOpen=%d integrity='%s'\n",
                    (int)ok, (int)abakOpen, integrity.c_str());
        test_fail("21g: backup under async writes failed");
        (*failed)++;
    }

    test_cleanupFile(dbName);
    test_cleanupFile("test_21_rekey_backup_bak");
    return *failed;
}
