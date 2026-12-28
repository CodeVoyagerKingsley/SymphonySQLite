//
// SymphonySQLite 冒烟测试集 (test_smoke.cpp)
// plans/14 P-01: S-01 ~ S-04 最小主干验证
//   - 由 test_main.cpp 统一注册（--only smoke_*），单一 test_main 可执行
//   - 使用自建自清临时库（test_cleanupFile + SYMPHONY_TEST_DIR 隔离）
//   - 只覆盖最小主干：打开/关闭、建表、插入/查询、事务回滚
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

constexpr const char *SMOKE_AES_KEY = "0123456789abcdef0123456789abcdef"; // 32 字节

struct SmokeQueryState {
    int rows;
    bool matched;
    SmokeQueryState() : rows(0), matched(false) {}
};

int smokeCountCb(void *userData, int cols, const char **values, const char **names) {
    (void) cols;
    (void) names;
    SmokeQueryState *state = static_cast<SmokeQueryState *>(userData);
    state->rows++;
    if (cols > 0 && values && values[0] && std::strcmp(values[0], "1") == 0) {
        state->matched = true;
    }
    return 0;
}

struct SmokeNameCollector {
    int rows;
    bool sawAlpha;
    bool sawBeta;
    SmokeNameCollector() : rows(0), sawAlpha(false), sawBeta(false) {}
};

int smokeNameCb(void *userData, int cols, const char **values, const char **names) {
    (void) names;
    SmokeNameCollector *c = static_cast<SmokeNameCollector *>(userData);
    c->rows++;
    if (cols > 0 && values && values[0]) {
        if (std::strcmp(values[0], "alpha") == 0) c->sawAlpha = true;
        if (std::strcmp(values[0], "beta") == 0) c->sawBeta = true;
    }
    return 0;
}

int smokeScalarIntCb(void *userData, int cols, const char **values, const char **names) {
    (void) names;
    if (cols > 0 && values && values[0]) {
        *static_cast<int *>(userData) = std::atoi(values[0]);
    }
    return 0;
}

} // namespace

// ============================================================
// S-01: 打开 / 关闭 / 重开
// ============================================================
int run_smoke_01_open_close(int *passed, int *failed) {
    const char *dbName = "smoke_01_open_close";
    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(dbPath(dbName).c_str(), SMOKE_AES_KEY, 32, &db);
    if (err != SYM_OK || !db) {
        test_fail("S-01: sym_db_open failed");
        (*failed)++;
        test_cleanupFile(dbName);
        return *failed;
    }
    sym_db_close(db);
    test_pass("S-01: open and close succeeded");
    (*passed)++;

    db = nullptr;
    err = sym_db_open(dbPath(dbName).c_str(), SMOKE_AES_KEY, 32, &db);
    if (err != SYM_OK || !db) {
        test_fail("S-01: reopen failed");
        (*failed)++;
    } else {
        sym_db_close(db);
        test_pass("S-01: reopen with same key succeeded");
        (*passed)++;
    }

    test_cleanupFile(dbName);
    return *failed;
}

// ============================================================
// S-02: 建表并验证表存在
// ============================================================
int run_smoke_02_table_create(int *passed, int *failed) {
    const char *dbName = "smoke_02_table_create";
    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), SMOKE_AES_KEY, 32, &db) != SYM_OK || !db) {
        test_fail("S-02: open failed");
        (*failed)++;
        test_cleanupFile(dbName);
        return *failed;
    }

    if (sym_db_exec(db, "CREATE TABLE IF NOT EXISTS smoke_tbl (id INTEGER PRIMARY KEY, name TEXT)") != SYM_OK) {
        test_fail("S-02: CREATE TABLE failed");
        (*failed)++;
    } else {
        test_pass("S-02: table created");
        (*passed)++;
    }

    SmokeQueryState state;
    if (sym_db_query(db,
                     "SELECT 1 FROM sqlite_master WHERE type='table' AND name='smoke_tbl'",
                     smokeCountCb, &state, nullptr, nullptr, 0) == SYM_OK &&
        state.rows == 1 && state.matched) {
        test_pass("S-02: table visible in sqlite_master");
        (*passed)++;
    } else {
        test_fail("S-02: table not found in sqlite_master");
        (*failed)++;
    }

    sym_db_close(db);
    test_cleanupFile(dbName);
    return *failed;
}

// ============================================================
// S-03: 参数化插入 + 查询
// ============================================================
int run_smoke_03_insert_select(int *passed, int *failed) {
    const char *dbName = "smoke_03_insert_select";
    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), SMOKE_AES_KEY, 32, &db) != SYM_OK || !db) {
        test_fail("S-03: open failed");
        (*failed)++;
        test_cleanupFile(dbName);
        return *failed;
    }

    const char *pAlpha[1] = {"alpha"};
    const char *pBeta[1] = {"beta"};
    bool ok = sym_db_exec(db, "CREATE TABLE IF NOT EXISTS smoke_items (id INTEGER PRIMARY KEY, name TEXT)") == SYM_OK &&
              sym_db_exec_params(db, "INSERT INTO smoke_items (id, name) VALUES (1, ?)", pAlpha, 1) == SYM_OK &&
              sym_db_exec_params(db, "INSERT INTO smoke_items (id, name) VALUES (2, ?)", pBeta, 1) == SYM_OK;
    if (ok) {
        test_pass("S-03: insert succeeded");
        (*passed)++;
    } else {
        test_fail("S-03: insert failed");
        (*failed)++;
    }

    SmokeNameCollector collector;
    ok = sym_db_query(db, "SELECT name FROM smoke_items ORDER BY id",
                      smokeNameCb, &collector, nullptr, nullptr, 0) == SYM_OK &&
         collector.rows == 2 && collector.sawAlpha && collector.sawBeta;
    if (ok) {
        test_pass("S-03: select returned expected rows");
        (*passed)++;
    } else {
        test_fail("S-03: select returned unexpected rows");
        (*failed)++;
    }

    sym_db_close(db);
    test_cleanupFile(dbName);
    return *failed;
}

// ============================================================
// S-04: 事务回滚 / 提交
// ============================================================
int run_smoke_04_transaction_rollback(int *passed, int *failed) {
    const char *dbName = "smoke_04_transaction_rollback";
    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), SMOKE_AES_KEY, 32, &db) != SYM_OK || !db) {
        test_fail("S-04: open failed");
        (*failed)++;
        test_cleanupFile(dbName);
        return *failed;
    }

    bool setupOk = sym_db_exec(db, "CREATE TABLE IF NOT EXISTS smoke_tx (id INTEGER PRIMARY KEY, value TEXT)") == SYM_OK;
    bool rollbackOk = setupOk &&
                      sym_db_exec(db, "BEGIN") == SYM_OK &&
                      sym_db_exec(db, "INSERT INTO smoke_tx (id, value) VALUES (1, 'rolled-back')") == SYM_OK &&
                      sym_db_exec(db, "ROLLBACK") == SYM_OK;

    int count = -1;
    if (rollbackOk &&
        sym_db_query(db, "SELECT COUNT(*) FROM smoke_tx", smokeScalarIntCb, &count, nullptr, nullptr, 0) == SYM_OK &&
        count == 0) {
        test_pass("S-04: rolled-back row not committed");
        (*passed)++;
    } else {
        test_fail("S-04: rollback check failed");
        (*failed)++;
    }

    bool commitOk = setupOk &&
                    sym_db_exec(db, "BEGIN") == SYM_OK &&
                    sym_db_exec(db, "INSERT INTO smoke_tx (id, value) VALUES (2, 'committed')") == SYM_OK &&
                    sym_db_exec(db, "COMMIT") == SYM_OK;

    count = -1;
    if (commitOk &&
        sym_db_query(db, "SELECT COUNT(*) FROM smoke_tx", smokeScalarIntCb, &count, nullptr, nullptr, 0) == SYM_OK &&
        count == 1) {
        test_pass("S-04: committed row persisted");
        (*passed)++;
    } else {
        test_fail("S-04: commit check failed");
        (*failed)++;
    }

    sym_db_close(db);
    test_cleanupFile(dbName);
    return *failed;
}
