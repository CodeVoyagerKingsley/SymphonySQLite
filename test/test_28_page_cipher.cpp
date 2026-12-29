//
// SymphonySQLite 测试：test_28_page_cipher.cpp
// plans/24-SQLITE3MC-2.8-AES256GCM-UPGRADE：
//   - 新库默认 AES-256-GCM-SIV (aes256gcm，28B reserved)
//   - 旧 ChaCha20-Poly1305 fixture 透明读取、备份/rekey/Reader/lock-unlock 保持旧 cipher
//   - 显式 sym_db_migrate_encryption 将旧 ChaCha20 迁移到 AES-256-GCM-SIV
//   - .sym v1/v2 版本布局不变
//

#include "SymphonySQLite.h"
#include "builtin_keys_loader.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#ifndef SYMPHONY_TEST_FIXTURE_DIR
#define SYMPHONY_TEST_FIXTURE_DIR "test/fixtures"
#endif

namespace {

constexpr const char *K28A = "0123456789abcdef0123456789abcdef";
constexpr const char *K28B = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
constexpr const char *PW28 = "LegacyFixturePass#2026";
constexpr const char *PW28B = "NewLegacyFixturePass#2026";

struct QueryRows28 {
    std::vector<std::string> values;
};

int rowCb28(void *userData, int cols, const char **values, const char ** /*names*/) {
    if (!userData || cols <= 0 || !values)
        return 0;
    auto *r = static_cast<QueryRows28 *>(userData);
    r->values.push_back(values[0] ? values[0] : "");
    return 0;
}

bool queryLegacy28(SymphonyDB *db, std::vector<std::string> *out) {
    if (!db || !out)
        return false;
    QueryRows28 r;
    if (sym_db_query(db, "SELECT label FROM legacy_items ORDER BY id", rowCb28, &r, nullptr, nullptr, 0) != SYM_OK) {
        return false;
    }
    *out = std::move(r.values);
    return true;
}

bool readFile28(const std::string &path, std::string *out) {
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f)
        return false;
    f.seekg(0, std::ios::end);
    std::streamoff size = f.tellg();
    if (size < 0)
        return false;
    f.seekg(0, std::ios::beg);
    out->resize((size_t)size);
    if (!out->empty() && !f.read(&(*out)[0], size))
        return false;
    return true;
}

bool writeFile28(const std::string &path, const std::string &data) {
    std::ofstream f(path.c_str(), std::ios::binary | std::ios::trunc);
    if (!f)
        return false;
    f.write(data.data(), (std::streamsize)data.size());
    return f.good();
}

bool copyFile28(const std::string &src, const std::string &dst) {
    std::string data;
    if (!readFile28(src, &data))
        return false;
    std::remove(dst.c_str());
    return writeFile28(dst, data);
}

bool copyFixture28(const char *fixtureDbName, const std::string &dstDbPath) {
    std::string src = std::string(SYMPHONY_TEST_FIXTURE_DIR) + "/" + fixtureDbName;
    if (!copyFile28(src, dstDbPath))
        return false;
    std::ifstream symProbe((src + ".sym").c_str(), std::ios::binary);
    bool hasSym = symProbe.good();
    symProbe.close();
    if (hasSym) {
        return copyFile28(src + ".sym", dstDbPath + ".sym");
    }
    std::remove((dstDbPath + ".sym").c_str());
    return true;
}

int byteAt28(const std::string &path, size_t offset) {
    std::string data;
    if (!readFile28(path, &data) || offset >= data.size())
        return -1;
    return (unsigned char)data[offset];
}

int sidecarVersion28(const std::string &dbPath) {
    std::string data;
    if (!readFile28(dbPath + ".sym", &data) || data.size() < 10)
        return -1;
    return static_cast<int>((static_cast<unsigned int>(static_cast<unsigned char>(data[8])) |
                             (static_cast<unsigned int>(static_cast<unsigned char>(data[9])) << 8u)));
}

void expect28(bool cond, const char *msg, int *passed, int *failed) {
    if (cond) {
        test_pass(msg);
        (*passed)++;
    } else {
        test_fail(msg);
        (*failed)++;
    }
}

bool legacyRowsMatch(const std::vector<std::string> &rows) {
    return rows.size() == 2 && rows[0] == "legacy-alpha" && rows[1] == "legacy-beta";
}

bool createAndSeed28(const std::string &path, const char *key, int keyLen, const char *label, SymphonyDB **outDb) {
    SymphonyDB *db = nullptr;
    if (sym_db_open(path.c_str(), key, keyLen, &db) != SYM_OK || !db)
        return false;
    bool ok = sym_db_exec(db, "CREATE TABLE t28 (id INTEGER PRIMARY KEY, v TEXT)") == SYM_OK &&
              sym_db_exec(db, "INSERT INTO t28 VALUES (1, 'aes-gcm-siv')") == SYM_OK;
    if (label) {
        ok = ok && sym_db_exec(db, "CREATE TABLE legacy_items (id INTEGER PRIMARY KEY, label TEXT)") == SYM_OK &&
             sym_db_exec(db, "INSERT INTO legacy_items VALUES (1, 'legacy-alpha')") == SYM_OK &&
             sym_db_exec(db, "INSERT INTO legacy_items VALUES (2, 'legacy-beta')") == SYM_OK;
    }
    if (outDb) {
        *outDb = db;
    } else {
        sym_db_close(db);
    }
    return ok;
}

bool readScalar28(SymphonyDB *db, const char *sql, std::string *out) {
    QueryRows28 r;
    if (sym_db_query(db, sql, rowCb28, &r, nullptr, nullptr, 0) != SYM_OK || r.values.empty()) {
        return false;
    }
    *out = r.values[0];
    return true;
}

} // namespace

int run_test_28_page_cipher(int *passed, int *failed) {
    // ---------- 28a: 新库默认 AES-256-GCM-SIV（page1 header byte20 == 28） ----------
    {
        bool ok = true;
        std::string m0 = dbPath("test_28_aes_m0");
        test_cleanupFile("test_28_aes_m0");
        SymphonyDB *db = nullptr;
        ok = ok && createAndSeed28(m0, K28A, 32, nullptr, &db);
        if (db)
            sym_db_close(db);
        ok = ok && byteAt28(m0, 20) == 28;
        db = nullptr;
        ok = ok && sym_db_open(m0.c_str(), K28A, 32, &db) == SYM_OK && db != nullptr;
        if (db) {
            std::string v;
            ok = ok && readScalar28(db, "SELECT v FROM t28 WHERE id=1", &v) && v == "aes-gcm-siv";
            sym_db_close(db);
        }
        SymphonyDB *bad = nullptr;
        ok = ok && sym_db_open(m0.c_str(), "wrong_key_12345678901234567890ab", 32, &bad) != SYM_OK;
        if (bad)
            sym_db_close(bad);
        test_cleanupFile("test_28_aes_m0");
        expect28(ok, "28a1: keyMode 0 new DB uses AES-256-GCM-SIV (reserved=28) and reopens", passed, failed);
    }
    {
        bool ok = true;
        std::string builtinPath = dbPath("test_28_aes_builtin");
        test_cleanupFile("test_28_aes_builtin");
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_create_builtin(builtinPath.c_str(), &db) == SYM_OK && db != nullptr;
        if (db) {
            ok = ok && sym_db_exec(db, "CREATE TABLE t28 (id INTEGER, v TEXT)") == SYM_OK &&
                 sym_db_exec(db, "INSERT INTO t28 VALUES (1, 'b')") == SYM_OK;
            sym_db_close(db);
        }
        ok = ok && byteAt28(builtinPath, 20) == 28;
        db = nullptr;
        ok = ok && sym_db_open_builtin(builtinPath.c_str(), &db) == SYM_OK && db != nullptr;
        if (db) {
            std::string v;
            ok = ok && readScalar28(db, "SELECT v FROM t28 WHERE id=1", &v) && v == "b";
            sym_db_close(db);
        }
        test_cleanupFile("test_28_aes_builtin");
        expect28(ok, "28a2: keyMode 2 builtin new DB uses AES-256-GCM-SIV and reopens", passed, failed);
    }
    {
        bool ok = true;
        std::string pemPath = dbPath("test_28_aes_pem");
        test_cleanupFile("test_28_aes_pem");
        std::string pub = loadBuiltinPublicKey();
        std::string priv = loadBuiltinPrivateKey();
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_create_with_pem(pemPath.c_str(), pub.c_str(), priv.c_str(), &db) == SYM_OK && db != nullptr;
        if (db) {
            ok = ok && sym_db_exec(db, "CREATE TABLE t28 (id INTEGER, v TEXT)") == SYM_OK &&
                 sym_db_exec(db, "INSERT INTO t28 VALUES (1, 'p')") == SYM_OK;
            sym_db_close(db);
        }
        ok = ok && byteAt28(pemPath, 20) == 28;
        db = nullptr;
        ok = ok && sym_db_open_with_pem(pemPath.c_str(), priv.c_str(), &db) == SYM_OK && db != nullptr;
        if (db) {
            std::string v;
            ok = ok && readScalar28(db, "SELECT v FROM t28 WHERE id=1", &v) && v == "p";
            sym_db_close(db);
        }
        test_cleanupFile("test_28_aes_pem");
        expect28(ok, "28a3: keyMode 3 PEM new DB uses AES-256-GCM-SIV and reopens", passed, failed);
    }
    {
        bool ok = true;
        std::string rsaDir = TEST_DIR + "/rsa_fixture_28";
        test_makeDir(rsaDir.c_str());
        ok = ok && writeFile28(rsaDir + "/public.pem", loadBuiltinPublicKey()) &&
             writeFile28(rsaDir + "/private.pem", loadBuiltinPrivateKey());
        std::string rsaPath = dbPath("test_28_aes_rsa");
        test_cleanupFile("test_28_aes_rsa");
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_create_encrypted(rsaPath.c_str(), rsaDir.c_str(), nullptr, &db) == SYM_OK && db != nullptr;
        if (db) {
            ok = ok && sym_db_exec(db, "CREATE TABLE t28 (id INTEGER, v TEXT)") == SYM_OK &&
                 sym_db_exec(db, "INSERT INTO t28 VALUES (1, 'r')") == SYM_OK;
            sym_db_close(db);
        }
        ok = ok && byteAt28(rsaPath, 20) == 28;
        db = nullptr;
        ok = ok && sym_db_open_encrypted(rsaPath.c_str(), rsaDir.c_str(), nullptr, &db) == SYM_OK && db != nullptr;
        if (db) {
            std::string v;
            ok = ok && readScalar28(db, "SELECT v FROM t28 WHERE id=1", &v) && v == "r";
            sym_db_close(db);
        }
        test_cleanupFile("test_28_aes_rsa");
        expect28(ok, "28a4: keyMode 1 RSA new DB uses AES-256-GCM-SIV and reopens", passed, failed);
    }
    {
        bool ok = true;
        std::string pwPath = dbPath("test_28_aes_pw");
        test_cleanupFile("test_28_aes_pw");
        SymEncryptConfig cfg{};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = PW28;
        cfg.master_key_len = (int)std::strlen(PW28);
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_create_with_config(pwPath.c_str(), &cfg, 4, &db) == SYM_OK && db != nullptr;
        if (db) {
            ok = ok && sym_db_exec(db, "CREATE TABLE t28 (id INTEGER, v TEXT)") == SYM_OK &&
                 sym_db_exec(db, "INSERT INTO t28 VALUES (1, 'pw')") == SYM_OK;
            sym_db_close(db);
        }
        ok = ok && byteAt28(pwPath, 20) == 28;
        ok = ok && sidecarVersion28(pwPath) == 2; // .sym v2 布局不变
        db = nullptr;
        ok = ok && sym_db_open_with_config(pwPath.c_str(), &cfg, &db) == SYM_OK && db != nullptr;
        if (db) {
            std::string v;
            ok = ok && readScalar28(db, "SELECT v FROM t28 WHERE id=1", &v) && v == "pw";
            sym_db_close(db);
        }
        test_cleanupFile("test_28_aes_pw");
        expect28(ok, "28a5: keyMode 4 password new DB uses AES-256-GCM-SIV with unchanged .sym v2", passed, failed);
    }
    {
        bool ok = true;
        std::string passPath = dbPath("test_28_aes_passphrase");
        test_cleanupFile("test_28_aes_passphrase");
        SymphonyDB *db = nullptr;
        ok = ok && createAndSeed28(passPath, "short-passphrase", 16, nullptr, &db);
        if (db)
            sym_db_close(db);
        ok = ok && byteAt28(passPath, 20) == 28;
        db = nullptr;
        ok = ok && sym_db_open(passPath.c_str(), "short-passphrase", 16, &db) == SYM_OK && db != nullptr;
        if (db) {
            std::string v;
            ok = ok && readScalar28(db, "SELECT v FROM t28 WHERE id=1", &v) && v == "aes-gcm-siv";
            sym_db_close(db);
        }
        test_cleanupFile("test_28_aes_passphrase");
        expect28(ok, "28a6: non-32-byte legacy passphrase path also uses AES-256-GCM-SIV", passed, failed);
    }

    // ---------- 28b: 旧 ChaCha20 fixture 透明读取、备份、rekey、Reader/lock ----------
    {
        bool ok = true;
        std::string path = dbPath("test_28_legacy_nosym");
        test_cleanupFile("test_28_legacy_nosym");
        ok = ok && copyFixture28("legacy_chacha20_nosym.db", path);
        ok = ok && byteAt28(path, 20) == 32; // 旧 ChaCha20 32B reserved
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_open(path.c_str(), K28A, 32, &db) == SYM_OK && db != nullptr;
        std::vector<std::string> rows;
        if (db)
            ok = ok && queryLegacy28(db, &rows) && legacyRowsMatch(rows);
        SymphonyDB *bad = nullptr;
        ok = ok && sym_db_open(path.c_str(), K28B, 32, &bad) != SYM_OK;
        if (bad)
            sym_db_close(bad);

        // Reader + lock/unlock 保持旧 cipher
        if (db) {
            bool rdr = sym_async_start(db) == SYM_OK;
            if (rdr)
                sym_async_stop(db);
            bool locked = rdr && sym_db_lock(db) == SYM_OK && sym_db_is_locked(db) == 1;
            bool unlocked = locked && sym_db_unlock(db, K28A, 32) == SYM_OK && sym_db_is_locked(db) == 0;
            ok = ok && rdr && locked && unlocked;
            if (unlocked) {
                rows.clear();
                ok = ok && queryLegacy28(db, &rows) && legacyRowsMatch(rows);
            }
        }

        // backup 保持旧 cipher
        std::string bak = dbPath("test_28_legacy_bak");
        test_cleanupFile("test_28_legacy_bak");
        if (db) {
            ok = ok && sym_db_backup(db, bak.c_str()) == SYM_OK;
            sym_db_close(db);
            db = nullptr;
            ok = ok && byteAt28(bak, 20) == 32;
            SymphonyDB *bakDb = nullptr;
            ok = ok && sym_db_open(bak.c_str(), K28A, 32, &bakDb) == SYM_OK && bakDb != nullptr;
            if (bakDb) {
                rows.clear();
                ok = ok && queryLegacy28(bakDb, &rows) && legacyRowsMatch(rows);
                sym_db_close(bakDb);
            }
        } else {
            ok = false;
        }

        // rekey 保持旧 cipher 且仍可打开
        db = nullptr;
        ok = ok && sym_db_open(path.c_str(), K28A, 32, &db) == SYM_OK && db != nullptr;
        if (db) {
            ok = ok && sym_db_rekey(db, K28B, 32) == SYM_OK;
            sym_db_close(db);
            db = nullptr;
            ok = ok && byteAt28(path, 20) == 32;
            SymphonyDB *newDb = nullptr;
            ok = ok && sym_db_open(path.c_str(), K28B, 32, &newDb) == SYM_OK && newDb != nullptr;
            if (newDb) {
                rows.clear();
                ok = ok && queryLegacy28(newDb, &rows) && legacyRowsMatch(rows);
                sym_db_close(newDb);
            }
            SymphonyDB *oldDb = nullptr;
            ok = ok && sym_db_open(path.c_str(), K28A, 32, &oldDb) != SYM_OK;
            if (oldDb)
                sym_db_close(oldDb);
        }
        test_cleanupFile("test_28_legacy_nosym");
        test_cleanupFile("test_28_legacy_bak");
        expect28(ok, "28b1: legacy ChaCha20 no-sym fixture reads/backup/rekey keeps legacy cipher", passed, failed);
    }
    {
        bool ok = true;
        std::string path = dbPath("test_28_legacy_v1");
        test_cleanupFile("test_28_legacy_v1");
        ok = ok && copyFixture28("legacy_chacha20_v1sym.db", path);
        ok = ok && byteAt28(path, 20) == 32 && sidecarVersion28(path) == 1;
        SymEncryptConfig cfg{};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = K28A;
        cfg.master_key_len = 32;
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_open_with_config(path.c_str(), &cfg, &db) == SYM_OK && db != nullptr;
        if (db) {
            std::vector<std::string> rows;
            ok = ok && queryLegacy28(db, &rows) && legacyRowsMatch(rows);
            sym_db_close(db);
        }
        test_cleanupFile("test_28_legacy_v1");
        expect28(ok, "28b2: legacy ChaCha20 .sym v1 fixture opens transparently and remains v1", passed, failed);
    }
    {
        bool ok = true;
        std::string path = dbPath("test_28_legacy_v2pw");
        test_cleanupFile("test_28_legacy_v2pw");
        ok = ok && copyFixture28("legacy_chacha20_v2pw.db", path);
        ok = ok && byteAt28(path, 20) == 32 && sidecarVersion28(path) == 2;
        SymEncryptConfig cfg{};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = PW28;
        cfg.master_key_len = (int)std::strlen(PW28);
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_open_with_config(path.c_str(), &cfg, &db) == SYM_OK && db != nullptr;
        if (db) {
            std::vector<std::string> rows;
            ok = ok && queryLegacy28(db, &rows) && legacyRowsMatch(rows);
            sym_db_close(db);
        }
        SymEncryptConfig badCfg = cfg;
        badCfg.master_key = "WrongLegacyFixturePass#2026";
        badCfg.master_key_len = (int)std::strlen(badCfg.master_key);
        SymphonyDB *bad = nullptr;
        ok = ok && sym_db_open_with_config(path.c_str(), &badCfg, &bad) != SYM_OK;
        if (bad)
            sym_db_close(bad);
        test_cleanupFile("test_28_legacy_v2pw");
        expect28(ok, "28b3: legacy ChaCha20 .sym v2 password fixture opens transparently and rejects wrong password",
                 passed, failed);
    }

    // ---------- 28c: 新 AES 库 backup/rekey/Reader/lock 保持 AES ----------
    {
        bool ok = true;
        std::string path = dbPath("test_28_aes_mgmt");
        std::string bak = dbPath("test_28_aes_mgmt_bak");
        test_cleanupFile("test_28_aes_mgmt");
        test_cleanupFile("test_28_aes_mgmt_bak");
        SymphonyDB *db = nullptr;
        ok = ok && createAndSeed28(path, K28A, 32, nullptr, &db);
        if (db) {
            bool rdr = sym_async_start(db) == SYM_OK;
            if (rdr)
                sym_async_stop(db);
            bool locked = rdr && sym_db_lock(db) == SYM_OK && sym_db_is_locked(db) == 1;
            bool unlocked = locked && sym_db_unlock(db, K28A, 32) == SYM_OK && sym_db_is_locked(db) == 0;
            bool bakOk = sym_db_backup(db, bak.c_str()) == SYM_OK;
            bool rekeyOk = sym_db_rekey(db, K28B, 32) == SYM_OK;
            ok = ok && rdr && locked && unlocked && bakOk && rekeyOk;
            sym_db_close(db);
            db = nullptr;
        }
        ok = ok && byteAt28(path, 20) == 28 && byteAt28(bak, 20) == 28;
        SymphonyDB *bakDb = nullptr;
        ok = ok && sym_db_open(bak.c_str(), K28A, 32, &bakDb) == SYM_OK && bakDb != nullptr;
        if (bakDb) {
            std::string v;
            ok = ok && readScalar28(bakDb, "SELECT v FROM t28 WHERE id=1", &v) && v == "aes-gcm-siv";
            sym_db_close(bakDb);
        }
        SymphonyDB *newDb = nullptr;
        ok = ok && sym_db_open(path.c_str(), K28B, 32, &newDb) == SYM_OK && newDb != nullptr;
        if (newDb) {
            std::string v;
            ok = ok && readScalar28(newDb, "SELECT v FROM t28 WHERE id=1", &v) && v == "aes-gcm-siv";
            sym_db_close(newDb);
        }
        SymphonyDB *oldDb = nullptr;
        ok = ok && sym_db_open(path.c_str(), K28A, 32, &oldDb) != SYM_OK;
        if (oldDb)
            sym_db_close(oldDb);
        test_cleanupFile("test_28_aes_mgmt");
        test_cleanupFile("test_28_aes_mgmt_bak");
        expect28(ok, "28c1: AES new DB backup/rekey/Reader/lock keep AES-256-GCM-SIV and data", passed, failed);
    }

    // ---------- 28d: 显式迁移旧 ChaCha20 -> AES-256-GCM-SIV ----------
    {
        bool ok = true;
        std::string path = dbPath("test_28_migrate_nosym");
        test_cleanupFile("test_28_migrate_nosym");
        ok = ok && copyFixture28("legacy_chacha20_nosym.db", path);
        SymEncryptConfig srcCfg{};
        srcCfg.mode = SYM_MODE_WHOLE_DB;
        srcCfg.master_key = K28A;
        srcCfg.master_key_len = 32;
        SymEncryptConfig dstCfg = srcCfg;
        dstCfg.master_key = K28B;
        SymMigrationConfig m{};
        m.struct_size = (uint32_t)sizeof(SymMigrationConfig);
        m.version = SYM_MIGRATION_VERSION;
        m.db_path = path.c_str();
        m.source_config = &srcCfg;
        m.source_key_mode = 0;
        m.target_mode = SYM_MODE_WHOLE_DB;
        m.target_config = &dstCfg;
        m.target_key_mode = 0;
        ok = ok && sym_db_migrate_encryption(&m) == SYM_OK;
        ok = ok && byteAt28(path, 20) == 28 && sidecarVersion28(path) == 1;
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_open_with_config(path.c_str(), &dstCfg, &db) == SYM_OK && db != nullptr;
        if (db) {
            std::vector<std::string> rows;
            ok = ok && queryLegacy28(db, &rows) && legacyRowsMatch(rows);
            sym_db_close(db);
        }
        test_cleanupFile("test_28_migrate_nosym");
        expect28(ok, "28d1: explicit migration ChaCha20 (no .sym, keyMode0) -> AES-256-GCM-SIV", passed, failed);
    }
    {
        bool ok = true;
        std::string path = dbPath("test_28_migrate_v1");
        test_cleanupFile("test_28_migrate_v1");
        ok = ok && copyFixture28("legacy_chacha20_v1sym.db", path);
        SymEncryptConfig srcCfg{};
        srcCfg.mode = SYM_MODE_WHOLE_DB;
        srcCfg.master_key = K28A;
        srcCfg.master_key_len = 32;
        SymEncryptConfig dstCfg = srcCfg;
        dstCfg.master_key = K28B;
        SymMigrationConfig m{};
        m.struct_size = (uint32_t)sizeof(SymMigrationConfig);
        m.version = SYM_MIGRATION_VERSION;
        m.db_path = path.c_str();
        m.source_config = &srcCfg;
        m.source_key_mode = 0;
        m.target_mode = SYM_MODE_WHOLE_DB;
        m.target_config = &dstCfg;
        m.target_key_mode = 0;
        ok = ok && sym_db_migrate_encryption(&m) == SYM_OK;
        ok = ok && byteAt28(path, 20) == 28 && sidecarVersion28(path) == 1;
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_open_with_config(path.c_str(), &dstCfg, &db) == SYM_OK && db != nullptr;
        if (db) {
            std::vector<std::string> rows;
            ok = ok && queryLegacy28(db, &rows) && legacyRowsMatch(rows);
            sym_db_close(db);
        }
        test_cleanupFile("test_28_migrate_v1");
        expect28(ok, "28d2: explicit migration ChaCha20 (.sym v1, keyMode0) -> AES-256-GCM-SIV", passed, failed);
    }
    {
        bool ok = true;
        std::string path = dbPath("test_28_migrate_v2pw");
        test_cleanupFile("test_28_migrate_v2pw");
        ok = ok && copyFixture28("legacy_chacha20_v2pw.db", path);
        SymEncryptConfig srcCfg{};
        srcCfg.mode = SYM_MODE_WHOLE_DB;
        srcCfg.master_key = PW28;
        srcCfg.master_key_len = (int)std::strlen(PW28);
        SymEncryptConfig dstCfg = srcCfg;
        dstCfg.master_key = PW28B;
        dstCfg.master_key_len = (int)std::strlen(PW28B);
        SymMigrationConfig m{};
        m.struct_size = (uint32_t)sizeof(SymMigrationConfig);
        m.version = SYM_MIGRATION_VERSION;
        m.db_path = path.c_str();
        m.source_config = &srcCfg;
        m.source_key_mode = 4;
        m.target_mode = SYM_MODE_WHOLE_DB;
        m.target_config = &dstCfg;
        m.target_key_mode = 4;
        ok = ok && sym_db_migrate_encryption(&m) == SYM_OK;
        ok = ok && byteAt28(path, 20) == 28 && sidecarVersion28(path) == 2;
        SymphonyDB *db = nullptr;
        ok = ok && sym_db_open_with_config(path.c_str(), &dstCfg, &db) == SYM_OK && db != nullptr;
        if (db) {
            std::vector<std::string> rows;
            ok = ok && queryLegacy28(db, &rows) && legacyRowsMatch(rows);
            sym_db_close(db);
        }
        SymphonyDB *oldDb = nullptr;
        ok = ok && sym_db_open_with_config(path.c_str(), &srcCfg, &oldDb) != SYM_OK;
        if (oldDb)
            sym_db_close(oldDb);
        test_cleanupFile("test_28_migrate_v2pw");
        expect28(ok, "28d3: explicit migration ChaCha20 (.sym v2, keyMode4) -> AES-256-GCM-SIV", passed, failed);
    }

    return *failed;
}
