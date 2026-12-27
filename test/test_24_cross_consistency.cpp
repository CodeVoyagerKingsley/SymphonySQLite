//
// SymphonySQLite 测试：test_24_cross_consistency.cpp
// plans/14 P-03（X-01 / X-02 修正版）：
//   - 固定 AES 密钥 + 固定 SQL + ORDER BY 确定性查询
//   - X-02：查询结果序列化 Hex 硬编码向量比对（跨工具链一致性）
//   - X-01：逻辑转储 SHA-256 硬编码向量比对（不比较加密数据库文件字节：
//           sqlite3mc 每库随机 salt/页 IV、.sym 随机 salt/nonce/HMAC，字节必不相同）
//   - 同一 DB 重开 / DB + .sym sidecar 重开逻辑结果一致（跨平台可读性基线）
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <openssl/sha.h>

namespace {

const char *CROSS_AES_KEY = "0123456789abcdef0123456789abcdef"; // 32 字节固定密钥

// 固定数据集的查询结果序列化：每行 "id|name|score\n"
const char *EXPECTED_QUERY_HEX =
    "317c616c7068617c31300a327c626574617c32300a337c67616d6d617c33300a";

// 固定数据集的逻辑转储 SHA-256（214 字节 ASCII 文本）
const char *EXPECTED_DUMP_SHA256 =
    "472c80a4fef734819812d2ebe96ebb401cca808b31d7931197def435feab9095";

std::string toHex(const unsigned char *data, size_t len) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

std::string sha256Hex(const std::string &data) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(data.data()), data.size(), digest);
    return toHex(digest, SHA256_DIGEST_LENGTH);
}

int queryRowCb(void *userData, int cols, const char **values, const char **names) {
    (void) names;
    std::string *out = static_cast<std::string *>(userData);
    for (int i = 0; i < cols; ++i) {
        if (i > 0) out->push_back('|');
        if (values && values[i]) out->append(values[i]);
    }
    out->push_back('\n');
    return 0;
}

int dumpRowCb(void *userData, int cols, const char **values, const char **names) {
    (void) names;
    if (cols != 3 || !values) return 0;
    std::string *dump = static_cast<std::string *>(userData);
    dump->append("INSERT INTO cross_items VALUES(");
    dump->append(values[0] ? values[0] : "");
    dump->append(",'");
    dump->append(values[1] ? values[1] : "");
    dump->append("',");
    dump->append(values[2] ? values[2] : "");
    dump->append(");\n");
    return 0;
}

bool seedCrossData(SymphonyDB *db) {
    if (sym_db_exec(db, "CREATE TABLE cross_items (id INTEGER PRIMARY KEY, name TEXT, score INTEGER)") != SYM_OK) {
        return false;
    }
    const char *inserts[] = {
        "INSERT INTO cross_items (id, name, score) VALUES (1, 'alpha', 10)",
        "INSERT INTO cross_items (id, name, score) VALUES (2, 'beta', 20)",
        "INSERT INTO cross_items (id, name, score) VALUES (3, 'gamma', 30)",
    };
    for (const char *sql : inserts) {
        if (sym_db_exec(db, sql) != SYM_OK) return false;
    }
    return true;
}

std::string queryResultText(SymphonyDB *db, bool *ok) {
    std::string out;
    SymphonyError err = sym_db_query(db, "SELECT id, name, score FROM cross_items ORDER BY id",
                                     queryRowCb, &out, nullptr, nullptr, 0);
    *ok = (err == SYM_OK);
    return out;
}

std::string buildLogicalDump(SymphonyDB *db, bool *ok) {
    std::string dump = "CREATE TABLE cross_items (id INTEGER PRIMARY KEY, name TEXT, score INTEGER);\n";
    SymphonyError err = sym_db_query(db, "SELECT id, name, score FROM cross_items ORDER BY id",
                                     dumpRowCb, &dump, nullptr, nullptr, 0);
    *ok = (err == SYM_OK);
    return dump;
}

} // namespace

int run_test_24_cross_consistency(int *passed, int *failed) {
    const char *dbName = "test_24_cross_consistency";
    test_cleanupFile(dbName);

    // 24a: 固定密钥、固定 SQL 建立数据集
    SymphonyDB *db = nullptr;
    bool ok = sym_db_open(dbPath(dbName).c_str(), CROSS_AES_KEY, 32, &db) == SYM_OK &&
              db != nullptr && seedCrossData(db);
    if (ok) {
        test_pass("24a: fixed dataset seeded with deterministic ORDER BY");
        (*passed)++;
    } else {
        test_fail("24a: failed to seed fixed dataset");
        (*failed)++;
        if (db) sym_db_close(db);
        test_cleanupFile(dbName);
        return *failed;
    }

    // 24b: X-02 查询结果 Hex 向量比对
    bool qok = false;
    std::string result = queryResultText(db, &qok);
    std::string resultHex = toHex(reinterpret_cast<const unsigned char *>(result.data()), result.size());
    if (qok && resultHex == EXPECTED_QUERY_HEX) {
        test_pass("24b: query result hex vector matches hardcoded expectation");
        (*passed)++;
    } else {
        std::printf("  Actual query hex: %s\n", resultHex.c_str());
        test_fail("24b: query result hex vector mismatch");
        (*failed)++;
    }

    // 24c: X-01 逻辑转储 SHA-256 向量比对
    bool dok = false;
    std::string dump = buildLogicalDump(db, &dok);
    std::string dumpHash = sha256Hex(dump);
    if (dok && dumpHash == EXPECTED_DUMP_SHA256) {
        test_pass("24c: logical dump SHA-256 matches hardcoded expectation");
        (*passed)++;
    } else {
        std::printf("  Actual dump SHA-256: %s\n", dumpHash.c_str());
        test_fail("24c: logical dump SHA-256 mismatch");
        (*failed)++;
    }

    // 24d: 同一 DB 关闭后重开，逻辑转储保持一致
    sym_db_close(db);
    db = nullptr;
    bool reopenOk = sym_db_open(dbPath(dbName).c_str(), CROSS_AES_KEY, 32, &db) == SYM_OK && db != nullptr;
    bool reopenDumpOk = false;
    std::string reopenHash = reopenOk ? sha256Hex(buildLogicalDump(db, &reopenDumpOk)) : std::string();
    if (reopenOk && reopenDumpOk && reopenHash == dumpHash) {
        test_pass("24d: reopened DB produces identical logical dump hash");
        (*passed)++;
    } else {
        std::printf("  Reopen dump SHA-256: %s\n", reopenHash.c_str());
        test_fail("24d: reopened DB logical dump mismatch");
        (*failed)++;
    }
    if (db) {
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(dbName);

    // 24e: DB + .sym sidecar 自描述重开，逻辑转储保持一致
    const char *symDbName = "test_24_cross_consistency_sym";
    test_cleanupFile(symDbName);
    SymEncryptConfig cfg = {};
    cfg.mode = SYM_MODE_WHOLE_DB;
    cfg.master_key = CROSS_AES_KEY;
    cfg.master_key_len = 32;

    SymphonyDB *symDb = nullptr;
    bool sidecarOk = sym_db_create_with_config(dbPath(symDbName).c_str(), &cfg, 0, &symDb) == SYM_OK &&
                     symDb != nullptr && seedCrossData(symDb);
    if (symDb) {
        sym_db_close(symDb);
        symDb = nullptr;
    }
    if (sidecarOk) {
        sidecarOk = sym_db_open_with_config(dbPath(symDbName).c_str(), &cfg, &symDb) == SYM_OK && symDb != nullptr;
    }
    bool sidecarDumpOk = false;
    std::string sidecarHash = sidecarOk ? sha256Hex(buildLogicalDump(symDb, &sidecarDumpOk)) : std::string();
    if (sidecarOk && sidecarDumpOk && sidecarHash == EXPECTED_DUMP_SHA256) {
        test_pass("24e: DB + .sym sidecar reopen yields expected logical dump hash");
        (*passed)++;
    } else {
        std::printf("  Sidecar dump SHA-256: %s\n", sidecarHash.c_str());
        test_fail("24e: DB + .sym sidecar logical dump mismatch");
        (*failed)++;
    }
    if (symDb) sym_db_close(symDb);
    test_cleanupFile(symDbName);

    return *failed;
}
