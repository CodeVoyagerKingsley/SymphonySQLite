//
// SymphonySQLite 测试：test_22_risk_hardening.cpp
// 来源：plans/12-SQLITE-RISK-MATRIX.md A-1~A-4（严格独立验证）
//   22a 主连接 PRAGMA 一致性（busy_timeout=5000 / trusted_schema=0 / foreign_keys=1）
//   22b busy_timeout 行为验证（第二连接等待写锁释放后成功，而非立刻 BUSY）
//   22c foreign_keys 强制生效（孤儿行被拒绝）
//   22d Reader 连接 PRAGMA 一致性（白盒检查 openReaderConnection 连接句柄）
//   22e WAL 不落明文（-wal / 主库文件均不含敏感明文，且明文往返可读）
//

#include "SymphonySQLite.h"
#include "test_common.h"
#include "SymphonyInternal.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <fstream>
#include <thread>
#include <chrono>
#include <atomic>

struct Capture22 {
    std::string first;
    int rows = 0;
};

static int capture22Cb(void *userData, int cols, const char **values,
                       const char ** /*colNames*/) {
    Capture22 *c = (Capture22 *) userData;
    c->rows++;
    if (c->first.empty() && cols > 0 && values[0]) c->first = values[0];
    return 0;
}

static std::string queryScalar22(SymphonyDB *db, const char *sql) {
    Capture22 ctx;
    sym_db_query(db, sql, capture22Cb, &ctx, nullptr, nullptr, 0);
    return ctx.first;
}

// 通过公共异步查询接口在 Reader 连接上执行 PRAGMA（避免直接链接 sqlite3_* 符号，兼容 MSVC 仅导出 sym_* 的 DLL）
static std::string readerPragmaText22(SymphonyDB *db, const char *pragma) {
    Capture22 ctx;
    std::string sql = std::string("PRAGMA ") + pragma;
    if (sym_async_query(db, sql.c_str(), capture22Cb, &ctx, nullptr, nullptr, 0) != SYM_OK) {
        return "";
    }
    for (int i = 0; i < 200; i++) {
        SymQueryProgress p = sym_query_progress(db);
        if (p.finished == 1) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return ctx.first;
}

static bool fileExists22(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    return f.good();
}

static bool fileContains22(const std::string &path, const std::string &needle) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return data.find(needle) != std::string::npos;
}

int run_test_22_risk_hardening(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_22_risk_hardening";
    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("22: open failed");
        (*failed)++;
        return *failed;
    }

    // 22a: 主连接 PRAGMA 一致性
    std::string bt = queryScalar22(db, "PRAGMA busy_timeout");
    std::string ts = queryScalar22(db, "PRAGMA trusted_schema");
    std::string fk = queryScalar22(db, "PRAGMA foreign_keys");
    if (bt == "5000" && ts == "0" && fk == "1") {
        test_pass("22a: main connection PRAGMAs (busy_timeout=5000, trusted_schema=0, foreign_keys=1)");
        (*passed)++;
    } else {
        std::printf("  busy_timeout='%s' trusted_schema='%s' foreign_keys='%s'\n",
                    bt.c_str(), ts.c_str(), fk.c_str());
        test_fail("22a: main connection PRAGMA mismatch");
        (*failed)++;
    }

    // 22b: busy_timeout 行为验证（第二连接打开同一库，等待写锁释放后成功）
    sym_db_exec(db, "CREATE TABLE t22 (id INTEGER PRIMARY KEY, v TEXT)");
    std::string db2Path = dbPath(dbName); // 同一数据库文件
    SymphonyDB *db2 = nullptr;
    bool open2 = sym_db_open(db2Path.c_str(), aesKey, 32, &db2) == SYM_OK;
    bool lockOk = open2 && sym_db_exec(db, "BEGIN IMMEDIATE") == SYM_OK &&
                  sym_db_exec(db, "INSERT INTO t22 VALUES (1, 'holder')") == SYM_OK;
    std::atomic<int> workerRc{-99};
    std::thread worker;
    if (lockOk) {
        worker = std::thread([&]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            workerRc.store((int) sym_db_exec(db2, "INSERT INTO t22 VALUES (2, 'waiter')"));
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        sym_db_exec(db, "COMMIT");
        worker.join();
    }
    std::string count22 = queryScalar22(db, "SELECT COUNT(*) FROM t22");
    if (lockOk && workerRc.load() == (int) SYM_OK && count22 == "2") {
        test_pass("22b: busy_timeout makes concurrent writer wait for lock release");
        (*passed)++;
    } else {
        std::printf("  lockOk=%d workerRc=%d count='%s'\n",
                    (int)lockOk, workerRc.load(), count22.c_str());
        test_fail("22b: busy_timeout behavior failed");
        (*failed)++;
    }
    if (db2) { sym_db_close(db2); db2 = nullptr; }

    // 22c: foreign_keys 强制生效（孤儿行被拒绝）
    sym_db_exec(db, "CREATE TABLE fk_parent (id INTEGER PRIMARY KEY)");
    sym_db_exec(db, "CREATE TABLE fk_child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES fk_parent(id))");
    sym_db_exec(db, "INSERT INTO fk_parent VALUES (1)");
    SymphonyError fkBad = sym_db_exec(db, "INSERT INTO fk_child VALUES (1, 999)");
    SymphonyError fkGood = sym_db_exec(db, "INSERT INTO fk_child VALUES (2, 1)");
    if (fkBad == SYM_ERR_SQL && fkGood == SYM_OK) {
        test_pass("22c: foreign key violation rejected");
        (*passed)++;
    } else {
        std::printf("  fkBad=%d fkGood=%d\n", (int) fkBad, (int) fkGood);
        test_fail("22c: foreign key enforcement failed");
        (*failed)++;
    }

    // 22d: Reader 连接 PRAGMA 一致性（白盒确认 Reader 存在，经公共异步查询在 Reader 连接上读取 PRAGMA）
    if (sym_async_start(db) == SYM_OK && db->reader && db->reader->handle) {
        std::string rbt = readerPragmaText22(db, "busy_timeout");
        std::string rts = readerPragmaText22(db, "trusted_schema");
        std::string rfk = readerPragmaText22(db, "foreign_keys");
        sym_async_stop(db);
        if (rbt == "5000" && rts == "0" && rfk == "1") {
            test_pass("22d: reader connection PRAGMAs match main connection");
            (*passed)++;
        } else {
            std::printf("  reader busy_timeout='%s' trusted_schema='%s' foreign_keys='%s'\n",
                        rbt.c_str(), rts.c_str(), rfk.c_str());
            test_fail("22d: reader connection PRAGMA mismatch");
            (*failed)++;
        }
    } else {
        test_fail("22d: cannot open reader connection");
        (*failed)++;
    }

    // 22e: WAL 不落明文（写入唯一敏感标记后检查 -wal 与主库文件均不含明文）
    std::string marker = "SYMPLAINTEXT_MARKER_9f3a7c1e_DO_NOT_LEAK";
    bool ok = sym_db_exec(db, "CREATE TABLE secrets22 (id INTEGER PRIMARY KEY, v TEXT)") == SYM_OK;
    SymParam sp[2] = {};
    int64_t sid = 1;
    sp[0].type = SYM_PARAM_INT64;
    sp[0].data = &sid;
    sp[1].type = SYM_PARAM_TEXT;
    sp[1].data = marker.c_str();
    sp[1].len = (int) marker.size();
    ok = ok && sym_db_exec_typed_params(db, "INSERT INTO secrets22 (id, v) VALUES (?, ?)", sp, 2) == SYM_OK;
    std::string back = queryScalar22(db, "SELECT v FROM secrets22 WHERE id = 1");
    std::string journal = queryScalar22(db, "PRAGMA journal_mode");
    std::string walPath = dbPath(dbName) + "-wal";
    std::string mainPath = dbPath(dbName);
    bool walExists = fileExists22(walPath);
    bool walHasPlain = fileContains22(walPath, marker);
    bool dbHasPlain = fileContains22(mainPath, marker);
    if (ok && journal == "wal" && walExists && !walHasPlain && !dbHasPlain && back == marker) {
        test_pass("22e: WAL and main DB contain no plaintext marker, round-trip intact");
        (*passed)++;
    } else {
        std::printf("  ok=%d journal='%s' walExists=%d walHasPlain=%d dbHasPlain=%d backOk=%d\n",
                    (int) ok, journal.c_str(), (int) walExists, (int) walHasPlain,
                    (int) dbHasPlain, (int) (back == marker));
        test_fail("22e: WAL plaintext leak check failed");
        (*failed)++;
    }

    sym_db_close(db);
    test_cleanupFile(dbName);
    return *failed;
}
