//
// SymphonySQLite 测试：test_20_sql_injection.cpp
// 来源：SymphonySpec/Audit/SQL 注入审计2026-11-02.md（SQLite 适用部分）
// 覆盖 LIKE 转义、堆叠查询门禁、重言式/二阶/时间盲注、NULL 绑定、超长列、错误脱敏
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <chrono>

static int countRowCallback(void *userData, int /*cols*/, const char ** /*values*/,
                            const char ** /*colNames*/) {
    (*(int *)userData)++;
    return 0;
}

static int captureFirstCallback(void *userData, int cols, const char **values,
                                const char ** /*colNames*/) {
    if (cols > 0 && values[0]) {
        *(std::string *)userData = values[0];
    }
    return 0;
}

int run_test_20_sql_injection(int *passed, int *failed) {
    const char *aesKey = "0123456789abcdef0123456789abcdef";
    const char *dbName = "test_20_sql_injection";
    test_cleanupFile(dbName);

    SymphonyDB *db = nullptr;
    if (sym_db_open(dbPath(dbName).c_str(), aesKey, 32, &db) != SYM_OK) {
        test_fail("20: Open failed");
        (*failed)++;
        return *failed;
    }
    sym_db_exec(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, data TEXT)");
    sym_db_exec(db, "INSERT INTO t VALUES (1, 'Alice', '100%')");
    sym_db_exec(db, "INSERT INTO t VALUES (2, 'Bob', '100X')");
    sym_db_exec(db, "INSERT INTO t VALUES (3, 'Carol', 'normal')");

    // 20a: sym_sql_escape_like 转义 % / _ / 转义符本身 + 功能验证
    char *escaped = sym_sql_escape_like("100%_a\\b", '\\');
    bool escapeOk = escaped && std::strcmp(escaped, "100\\%\\_a\\\\b") == 0;
    sym_free_string(escaped);

    char *pat = sym_sql_escape_like("100%", '\\');
    std::string sqlLike = std::string("SELECT name FROM t WHERE data LIKE ? ESCAPE '\\'");
    const char *likeParams[] = {pat};
    int rows = 0;
    sym_db_query_params(db, sqlLike.c_str(), likeParams, 1,
                        countRowCallback, &rows, nullptr, nullptr, 0);
    sym_free_string(pat);
    if (escapeOk && rows == 1) {
        test_pass("20a: LIKE wildcard escaped and matches exactly");
        (*passed)++;
    } else {
        std::printf("  escapeOk=%d rows=%d\n", (int)escapeOk, rows);
        test_fail("20a: LIKE escape failed");
        (*failed)++;
    }

    // 20b: 堆叠查询在 sym_db_exec 被拒绝且 DROP 未执行
    SymphonyError err = sym_db_exec(db, "INSERT INTO t VALUES (4, 'Dave', 'x'); DROP TABLE t");
    rows = 0;
    sym_db_query(db, "SELECT name FROM t", countRowCallback, &rows, nullptr, nullptr, 0);
    if (err == SYM_ERR_SQL && rows == 3) {
        test_pass("20b: stacked query rejected by sym_db_exec");
        (*passed)++;
    } else {
        std::printf("  err=%d rows=%d\n", (int)err, rows);
        test_fail("20b: stacked query not blocked");
        (*failed)++;
    }

    // 20c: 堆叠查询在参数化入口被拒绝
    const char *p1[] = {"Eve"};
    SymParam tp = {};
    tp.type = SYM_PARAM_TEXT;
    tp.data = "Eve";
    err = sym_db_exec_params(db, "INSERT INTO t (name) VALUES (?); DROP TABLE t", p1, 1);
    SymphonyError err2 = sym_db_exec_typed_params(db, "INSERT INTO t (name) VALUES (?); DROP TABLE t", &tp, 1);
    rows = 0;
    sym_db_query(db, "SELECT name FROM t", countRowCallback, &rows, nullptr, nullptr, 0);
    if (err == SYM_ERR_SQL && err2 == SYM_ERR_SQL && rows == 3) {
        test_pass("20c: stacked query rejected by exec_params/bind_params");
        (*passed)++;
    } else {
        std::printf("  err=%d err2=%d rows=%d\n", (int)err, (int)err2, rows);
        test_fail("20c: stacked query not blocked in param APIs");
        (*failed)++;
    }

    // 20d: 重言式作为绑定参数为字面量
    const char *taut[] = {"' OR 1=1 --"};
    rows = 0;
    sym_db_query_params(db, "SELECT name FROM t WHERE name = ?", taut, 1,
                        countRowCallback, &rows, nullptr, nullptr, 0);
    if (rows == 0) {
        test_pass("20d: tautology payload bound as literal");
        (*passed)++;
    } else {
        test_fail("20d: tautology bypass detected");
        (*failed)++;
    }

    // 20e: 二阶注入（先存后取仍参数化）
    const char *payload = "' OR 1=1 --";
    sym_db_exec_params(db, "INSERT INTO t (name, data) VALUES (?, 'stored')", &payload, 1);
    rows = 0;
    const char *otherTaut[] = {"1' OR '1'='1"};
    sym_db_query_params(db, "SELECT name FROM t WHERE name = ?", otherTaut, 1,
                        countRowCallback, &rows, nullptr, nullptr, 0);
    std::string exact;
    const char *exactParams[] = {payload};
    int exactRows = 0;
    sym_db_query_params(db, "SELECT name FROM t WHERE name = ?", exactParams, 1,
                        captureFirstCallback, &exact, nullptr, nullptr, 0);
    sym_db_query_params(db, "SELECT name FROM t WHERE name = ?", exactParams, 1,
                        countRowCallback, &exactRows, nullptr, nullptr, 0);
    if (rows == 0 && exactRows == 1 && exact == payload) {
        test_pass("20e: second-order injection neutralized on retrieval");
        (*passed)++;
    } else {
        std::printf("  rows=%d exact='%s'\n", rows, exact.c_str());
        test_fail("20e: second-order injection issue");
        (*failed)++;
    }

    // 20f: 时间盲注载荷作为绑定参数不触发延时
    const char *timePayload[] = {"' OR SLEEP(1) --"};
    auto t0 = std::chrono::steady_clock::now();
    rows = 0;
    sym_db_query_params(db, "SELECT name FROM t WHERE name = ?", timePayload, 1,
                        countRowCallback, &rows, nullptr, nullptr, 0);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - t0).count();
    if (rows == 0 && ms < 500) {
        test_pass("20f: time-based blind payload bound safely");
        (*passed)++;
    } else {
        std::printf("  rows=%d ms=%lld\n", rows, (long long)ms);
        test_fail("20f: time-based blind payload issue");
        (*failed)++;
    }

    // 20g: NULL 绑定
    SymParam nullP = {};
    nullP.type = SYM_PARAM_NULL;
    SymParam idP = {};
    int64_t idVal = 99;
    idP.type = SYM_PARAM_INT64;
    idP.data = &idVal;
    SymParam nullParams[] = {idP, nullP};
    err = sym_db_exec_typed_params(db, "INSERT INTO t (id, name) VALUES (?, ?)", nullParams, 2);
    std::string nullVal;
    if (err == SYM_OK) {
        sym_db_query(db, "SELECT name FROM t WHERE id = 99",
                     captureFirstCallback, &nullVal, nullptr, nullptr, 0);
    }
    if (err == SYM_OK && nullVal.empty()) {
        test_pass("20g: NULL parameter binding works");
        (*passed)++;
    } else {
        test_fail("20g: NULL parameter binding failed");
        (*failed)++;
    }

    // 20h: 超长列（20KB TEXT）无静默截断
    std::string big(20480, 'Z');
    SymParam bigParams[2];
    int64_t bigId = 100;
    idP.data = &bigId;
    bigParams[0] = idP;
    bigParams[1].type = SYM_PARAM_TEXT;
    bigParams[1].data = big.c_str();
    bigParams[1].len = (int)big.size();
    err = sym_db_exec_typed_params(db, "INSERT INTO t (id, data) VALUES (?, ?)", bigParams, 2);
    std::string got;
    if (err == SYM_OK) {
        sym_db_query(db, "SELECT data FROM t WHERE id = 100",
                     captureFirstCallback, &got, nullptr, nullptr, 0);
    }
    if (err == SYM_OK && got.size() == big.size() && got == big) {
        test_pass("20h: 20KB TEXT column round-trip without truncation");
        (*passed)++;
    } else {
        std::printf("  got.size=%zu\n", got.size());
        test_fail("20h: long column truncated or failed");
        (*failed)++;
    }

    // 20i: 错误信息脱敏开关 + 错误码查询
    sym_db_exec(db, "SELECT * FROM nonexistent_secret_table");
    const char *verbose = sym_db_last_error(db);
    int code = sym_db_last_error_code(db);
    sym_db_set_error_detail(1);
    const char *masked = sym_db_last_error(db);
    bool maskedOk = verbose && std::strstr(verbose, "nonexistent_secret_table") != nullptr &&
                    masked && std::strstr(masked, "nonexistent_secret_table") == nullptr &&
                    std::strstr(masked, "code 4") != nullptr && code == SYM_ERR_SQL;
    sym_db_set_error_detail(0);
    if (maskedOk) {
        test_pass("20i: error detail sanitization + last_error_code");
        (*passed)++;
    } else {
        test_fail("20i: error sanitization failed");
        (*failed)++;
    }

    sym_db_close(db);
    test_cleanupFile(dbName);
    return *failed;
}
