//
// SymphonySQLite 测试：test_27_encryption_migration.cpp
// 来源：plans/18-ENCRYPTION-MIGRATION.md / ADR-020
//   27a NONE 显式模式：create/open/inspect/backup/lock/unlock/rekey 边界，不加载 SymphonyCrypto
//   27b .sym v3 KEK 信封：错误密码/篡改/版本拒绝、列密文与逻辑解密
//   27c COLUMN -> NONE：全降级、备份保留、旧配置负面验证、临时文件清理
//   27d NONE -> WHOLE -> COLUMN -> HYBRID(keyMode4) -> WHOLE/HYBRID -> NONE 主矩阵与密钥重包装
//   27e TABLE 全列展开、触发器/视图/user_version/sqlite_sequence 保真、不支持列/虚拟表预检拒绝
//   27f TABLE -> COLUMN 收缩 + 新列根密钥轮换 -> NONE
//   27g 旧 .sym v1 + 旧列元数据、旧无 .sym 整库（keyMode0/2）、旧明文库兼容迁移
//   27h 页层 keyMode 1/2/3 迁移往返（本地 PEM / 内置 RSA / 外部 PEM）
//   27i 参数/模式/密钥错误与预检零改动
//   27j 进度/取消/离线独占/残留锁
//   27k journal/备份文件组崩溃恢复模拟
//

#include "SymphonySQLite.h"
#include "test_common.h"
#include "SymphonyInternal.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <fstream>
#include <algorithm>
#include <filesystem>

namespace {

struct QueryResult27 {
    std::vector<std::vector<std::string>> rows;
    std::vector<std::string> columns;
};

int queryCb27(void *userData, int cols, const char **values, const char **names) {
    auto *res = (QueryResult27 *)userData;
    if (res->columns.empty() && names) {
        for (int i = 0; i < cols; i++) {
            res->columns.push_back(names[i] ? names[i] : "");
        }
    }
    std::vector<std::string> row;
    row.reserve((size_t)cols);
    for (int i = 0; i < cols; i++) {
        row.push_back(values && values[i] ? values[i] : "");
    }
    res->rows.push_back(std::move(row));
    return 0;
}

QueryResult27 query27(SymphonyDB *db, const std::string &sql) {
    QueryResult27 out;
    if (db)
        sym_db_query(db, sql.c_str(), queryCb27, &out, nullptr, nullptr, 0);
    return out;
}

std::string scalar27(SymphonyDB *db, const std::string &sql) {
    QueryResult27 r = query27(db, sql);
    if (r.rows.empty() || r.rows[0].empty())
        return "";
    return r.rows[0][0];
}

bool exec27(SymphonyDB *db, const std::string &sql) {
    return db && sym_db_exec(db, sql.c_str()) == SYM_OK;
}

bool fileExists27(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    return f.good();
}

std::string readFile27(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return "";
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

bool writeFile27(const std::string &path, const std::string &data) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f)
        return false;
    f.write(data.data(), (std::streamsize)data.size());
    return f.good();
}

bool patchByte27(const std::string &path, size_t offset, unsigned char value) {
    FILE *f = fopen(path.c_str(), "r+b");
    if (!f)
        return false;
    if (fseek(f, (long)offset, SEEK_SET) != 0) {
        fclose(f);
        return false;
    }
    int rc = fputc(value, f);
    fclose(f);
    return rc != EOF;
}

bool flipByte27(const std::string &path, size_t offset) {
    FILE *f = fopen(path.c_str(), "r+b");
    if (!f)
        return false;
    if (fseek(f, (long)offset, SEEK_SET) != 0) {
        fclose(f);
        return false;
    }
    int b = fgetc(f);
    if (b == EOF) {
        fclose(f);
        return false;
    }
    fseek(f, (long)offset, SEEK_SET);
    unsigned char ub = (unsigned char)b;
    int rc = fputc(ub ^ 0x5Au, f);
    fclose(f);
    return rc != EOF;
}

bool containsBytes27(const std::string &haystack, const void *needle, size_t len) {
    if (!needle || len == 0 || haystack.size() < len)
        return false;
    const char *n = (const char *)needle;
    return std::search(haystack.begin(), haystack.end(), n, n + len) != haystack.end();
}

bool containsBytes27(const std::string &haystack, const std::vector<unsigned char> &needle) {
    if (needle.empty())
        return false;
    return containsBytes27(haystack, needle.data(), needle.size());
}

bool containsText27(const std::string &haystack, const std::string &needle) {
    return haystack.find(needle) != std::string::npos;
}

bool isHex27(const std::string &s) {
    if (s.empty())
        return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

const char *const MIG27_SUFFIXES[6] = {"", ".key", ".sym", "-wal", "-shm", "-journal"};

void removeGroup27(const std::string &base) {
    for (const char *s : MIG27_SUFFIXES)
        std::remove((base + s).c_str());
}

void cleanupDb27(const std::string &db) {
    removeGroup27(db);
    removeGroup27(db + ".sym-migrate.tmp");
    removeGroup27(db + ".sym-migrate.bak");
    std::remove((db + ".sym-migrate.journal").c_str());
    std::remove((db + ".sym-migrate.lock").c_str());
}

void cleanup27(const char *name) {
    test_cleanupFile(name);
    cleanupDb27(dbPath(name));
}

bool tempGroupExists27(const std::string &db) {
    for (const char *s : MIG27_SUFFIXES) {
        if (fileExists27(db + ".sym-migrate.tmp" + s))
            return true;
    }
    return false;
}

bool backupGroupExists27(const std::string &db) {
    for (const char *s : MIG27_SUFFIXES) {
        if (fileExists27(db + ".sym-migrate.bak" + s))
            return true;
    }
    return false;
}

bool migrationArtifacts27(const std::string &db) {
    return tempGroupExists27(db) || backupGroupExists27(db) || fileExists27(db + ".sym-migrate.journal") ||
           fileExists27(db + ".sym-migrate.lock");
}

SymEncryptionInfo inspect27(const std::string &path, SymphonyError *outErr = nullptr) {
    SymEncryptionInfo info;
    memset(&info, 0, sizeof(info));
    info.struct_size = (uint32_t)sizeof(info);
    SymphonyError err = sym_db_inspect_encryption(path.c_str(), &info);
    if (outErr)
        *outErr = err;
    return info;
}

SymMigrationConfig baseMig27(const std::string &path) {
    SymMigrationConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.version = SYM_MIGRATION_VERSION;
    cfg.db_path = path.c_str();
    cfg.source_key_mode = -1;
    cfg.target_key_mode = -1;
    return cfg;
}

SymColCryptoConfig plainCol27(const char *table, const char *column, const unsigned char *key = nullptr,
                              int keyLen = 32, int encodeType = 0, int keyVersion = 1) {
    SymColCryptoConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.table = table;
    cfg.column = column;
    cfg.keyMode = 0;
    cfg.aesKey = (const char *)key;
    cfg.aesKeyLen = key ? keyLen : 0;
    cfg.mode = 0;
    cfg.encodeType = encodeType;
    cfg.keyVersion = keyVersion;
    return cfg;
}

SymColCrypto *makeColCtx27(const char *table, const char *column, const unsigned char *key, int keyLen = 32,
                           int keyVersion = 1, int mode = 0, int encodeType = 0) {
    SymColCryptoConfig cfg = plainCol27(table, column, key, keyLen, encodeType, keyVersion);
    cfg.mode = mode;
    return sym_col_create_with_config(&cfg);
}

bool readColKey27(const char *table, const char *column, const std::string &cipher, const unsigned char *key,
                  const std::string &expect, int keyVersion = 1, int mode = 0, int encodeType = 0) {
    SymColCrypto *ctx = makeColCtx27(table, column, key, 32, keyVersion, mode, encodeType);
    if (!ctx)
        return false;
    char *plain = sym_col_decrypt(ctx, cipher.c_str());
    bool ok = plain && expect == plain;
    if (plain)
        sym_free_string(plain);
    sym_col_destroy(ctx);
    return ok;
}

bool getColKey27(const std::string &path, const char *password, std::vector<unsigned char> &out) {
    out.assign(32, 0);
    return sym_db_get_column_root_key(path.c_str(), password, (int)strlen(password), out.data(), 32) == SYM_OK;
}

struct Progress27 {
    std::vector<int> stages;
    int cancelStage = -1;
    int cancelled = 0;
};

int progressCb27(int stage, int /*current*/, int /*total*/, void *userData) {
    auto *p = (Progress27 *)userData;
    p->stages.push_back(stage);
    if (p->cancelStage >= 0 && stage == p->cancelStage) {
        p->cancelled++;
        return 1;
    }
    return 0;
}

bool hasStage27(const Progress27 &p, int stage) {
    return std::find(p.stages.begin(), p.stages.end(), stage) != p.stages.end();
}

bool orderedStages27(const Progress27 &p) {
    for (size_t i = 1; i < p.stages.size(); i++) {
        if (p.stages[i] < p.stages[i - 1])
            return false;
    }
    return hasStage27(p, SYM_MIGRATION_STAGE_PREFLIGHT) && hasStage27(p, SYM_MIGRATION_STAGE_SCHEMA) &&
           hasStage27(p, SYM_MIGRATION_STAGE_DATA) && hasStage27(p, SYM_MIGRATION_STAGE_VALIDATE) &&
           hasStage27(p, SYM_MIGRATION_STAGE_SWAP);
}

SymphonyError migErr27(const SymMigrationConfig *cfg) {
    return sym_db_migrate_encryption(cfg);
}

} // namespace

int run_test_27_encryption_migration(int *passed, int *failed) {
    const char *names[] = {"test_27_a",  "test_27_a_bak", "test_27_b",  "test_27_d",  "test_27_e",  "test_27_e2",
                           "test_27_e3", "test_27_g1",    "test_27_g2", "test_27_g3", "test_27_h1", "test_27_h2",
                           "test_27_i",  "test_27_j1",    "test_27_j2", "test_27_j3", "test_27_k",  "test_27_l"};
    for (const char *n : names)
        cleanup27(n);
    std::filesystem::remove_all(TEST_DIR + "/rsa_mig27");

    const char *PAGE_KEY = "0123456789abcdef0123456789abcdef";
    const char *V3_PW = "V3EnvelopePass#2026";
    const char *COL_PW = "ColumnPassOne#2026";
    const char *COL2_PW = "ColumnPassTwo#2026";
    const char *TABLE_PW = "TablePass#2026";
    const char *MP1 = "MasterPassOne#2026";
    const char *MP2 = "MasterPassTwo#2026";
    const char *MP3 = "MasterPassThree#2026";

    // ---------- 27a: NONE 显式模式 + 基础行为回归 ----------
    {
        std::string db = dbPath("test_27_a");
        std::string bak = dbPath("test_27_a_bak");
        bool loadedBefore = (sym_col_loaded() == 0);
        SymphonyDB *h = nullptr;
        bool ok = sym_db_create_unencrypted(db.c_str(), &h) == SYM_OK && h != nullptr;
        bool aBase = false, aLock = false, aBackup = false, aSidecar = false, aBakOpen = false;
        if (ok) {
            aBase = h->keyMode == SYM_KEY_MODE_NONE && h->encryptMode == SYM_MODE_NONE &&
                    exec27(h, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)") &&
                    exec27(h, "INSERT INTO t VALUES (1,'NONE_PLAIN_27'),(2,'NONE_ROW2')") &&
                    scalar27(h, "SELECT v FROM t WHERE id=1") == "NONE_PLAIN_27" &&
                    sym_db_get_encrypt_mode(h) == SYM_MODE_NONE;
            aLock = sym_db_lock(h) == SYM_OK && h->handle == nullptr && h->aesKeyPlain.empty() &&
                    sym_db_is_locked(h) == 1 && sym_db_exec(h, "SELECT 1") == SYM_ERR_LOCKED &&
                    sym_db_unlock(h, nullptr, 0) == SYM_OK && !sym_db_is_locked(h) &&
                    scalar27(h, "SELECT v FROM t WHERE id=2") == "NONE_ROW2" &&
                    sym_db_rekey(h, "ignored-raw-key", 14) == SYM_ERR_UNSUPPORTED;
            aBackup = sym_db_backup(h, bak.c_str()) == SYM_OK;
            sym_db_close(h);
            h = nullptr;
        }
        std::string symBytes = readFile27(db + ".sym");
        std::string raw = readFile27(db);
        aSidecar = symBytes.size() >= 72 && (unsigned char)symBytes[8] == 3 && (unsigned char)symBytes[9] == 0 &&
                   (unsigned char)symBytes[10] == 4 && (unsigned char)symBytes[11] == 0xFF &&
                   containsText27(raw, "NONE_PLAIN_27");
        aBakOpen = fileExists27(bak + ".sym") && !fileExists27(bak + ".key") &&
                   sym_db_open_unencrypted(bak.c_str(), &h) == SYM_OK && h != nullptr &&
                   scalar27(h, "SELECT v FROM t WHERE id=1") == "NONE_PLAIN_27";
        sym_db_close(h);
        h = nullptr;
        ok = ok && aBase && aLock && aBackup && aSidecar && aBakOpen;

        SymEncryptionInfo info = inspect27(db);
        ok = ok && info.exists == 1 && info.page_encrypted == 0 && info.encrypt_mode == (int)SYM_MODE_NONE &&
             info.key_mode == SYM_KEY_MODE_NONE && info.key_version == 0 && info.column_count == 0 &&
             info.sidecar_version == 3;
        SymEncryptionInfo missing;
        memset(&missing, 0, sizeof(missing));
        missing.struct_size = (uint32_t)sizeof(missing);
        SymphonyError missErr = sym_db_inspect_encryption((db + "_missing").c_str(), &missing);
        SymEncryptionInfo badSize = info;
        badSize.struct_size = (uint32_t)sizeof(info) - 1;
        SymphonyError sizeErr = sym_db_inspect_encryption(db.c_str(), &badSize);
        ok = ok && missErr == SYM_ERR_NOT_FOUND && missing.exists == 0 && sizeErr == SYM_ERR_INTERNAL;
        unsigned char root[32] = {0};
        ok = ok && sym_db_get_column_root_key(db.c_str(), V3_PW, (int)strlen(V3_PW), root, 32) == SYM_ERR_KEY;
        ok = ok && sym_db_open_unencrypted((db + "_missing").c_str(), &h) == SYM_ERR_NOT_FOUND;
        SymEncryptConfig autoCfg = {};
        autoCfg.mode = SYM_MODE_WHOLE_DB; // 0 = 自动识别
        ok = ok && sym_db_open_with_config(db.c_str(), &autoCfg, &h) == SYM_OK && h != nullptr &&
             sym_db_get_encrypt_mode(h) == SYM_MODE_NONE;
        sym_db_close(h);
        h = nullptr;
        SymEncryptConfig mismatchCfg = {};
        mismatchCfg.mode = SYM_MODE_COLUMN;
        ok = ok && sym_db_open_with_config(db.c_str(), &mismatchCfg, &h) == SYM_ERR_MODE_MISMATCH;
        ok = ok && sym_col_loaded() == 0 && loadedBefore;

        if (ok) {
            test_pass("27a: NONE create/open/inspect/backup/lock/unlock/rekey; no SymphonyCrypto load");
            (*passed)++;
        } else {
            test_fail("27a: NONE explicit mode failed");
            (*failed)++;
        }
        cleanupDb27(bak);
    }

    // ---------- 27b: .sym v3 KEK 信封 + 列加密/篡改拒绝 ----------
    {
        std::string db = dbPath("test_27_b");
        SymphonyDB *h = nullptr;
        bool ok = sym_db_create_unencrypted(db.c_str(), &h) == SYM_OK &&
                  exec27(h, "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT, body TEXT)") &&
                  exec27(h, "INSERT INTO notes VALUES (1,'t1','COL_SECRET_ONE'),"
                            "(2,'t2','COL_SECRET_TWO')");
        sym_db_close(h);
        h = nullptr;

        SymColCryptoConfig col = plainCol27("notes", "body", nullptr, 0, 1);
        SymMigrationConfig m = baseMig27(db);
        m.target_mode = SYM_MODE_COLUMN;
        m.target_columns = &col;
        m.target_column_count = 1;
        m.target_column_password = V3_PW;
        m.target_column_password_len = (int)strlen(V3_PW);
        m.target_kdf_iterations = 1000;
        ok = ok && migErr27(&m) == SYM_OK;

        SymEncryptionInfo info = inspect27(db);
        ok = ok && info.page_encrypted == 0 && info.encrypt_mode == (int)SYM_MODE_COLUMN && info.column_count == 1 &&
             info.key_version == 1 && info.sidecar_version == 3 && info.key_mode == SYM_KEY_MODE_NONE;
        std::string raw = readFile27(db);
        std::string symBytes = readFile27(db + ".sym");
        ok = ok && !containsText27(raw, "COL_SECRET_ONE") && !containsText27(raw, "COL_SECRET_TWO") &&
             !containsText27(symBytes, V3_PW);

        std::vector<unsigned char> root;
        ok = ok && getColKey27(db, V3_PW, root) && !containsBytes27(symBytes, root) && !containsBytes27(raw, root);
        unsigned char shortBuf[16] = {0};
        ok = ok && sym_db_get_column_root_key(db.c_str(), "Wrong#2026", 10, shortBuf, 16) == SYM_ERR_INTERNAL;
        ok = ok && sym_db_get_column_root_key(db.c_str(), "Wrong#2026", 10, root.data(), 32) == SYM_ERR_KEY_MISMATCH;
        SymEncryptConfig cfgCol = {};
        cfgCol.mode = SYM_MODE_COLUMN;
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgCol, &h) == SYM_OK && h != nullptr &&
             sym_db_get_encrypt_mode(h) == SYM_MODE_COLUMN;
        std::string ct1 = scalar27(h, "SELECT body FROM notes WHERE id=1");
        ok = ok && ct1.size() > 4 && ct1.compare(0, 3, "v1:") == 0 && isHex27(ct1.substr(3)) &&
             readColKey27("notes", "body", ct1, root.data(), "COL_SECRET_ONE", 1, 0, 1) &&
             scalar27(h, "SELECT title FROM notes WHERE id=1") == "t1" &&
             scalar27(h, "SELECT algo_mode FROM _sym_enc_meta "
                         "WHERE table_name='notes' AND column_name='body'") == "0" &&
             scalar27(h, "SELECT encode_type FROM _sym_enc_meta "
                         "WHERE table_name='notes' AND column_name='body'") == "1";
        sym_db_close(h);
        h = nullptr;

        ok = ok && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK && h != nullptr;
        std::string ct2 = h ? scalar27(h, "SELECT body FROM notes WHERE id=2") : "";
        sym_db_close(h);
        h = nullptr;
        ok = ok && !ct2.empty() && ct2 != ct1 &&
             readColKey27("notes", "body", ct2, root.data(), "COL_SECRET_TWO", 1, 0, 1);
        SymEncryptConfig cfgNone = {};
        cfgNone.mode = SYM_MODE_NONE;
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgNone, &h) == SYM_ERR_MODE_MISMATCH;
        SymEncryptConfig cfgAuto = {};
        cfgAuto.mode = SYM_MODE_WHOLE_DB; // 0 = 自动识别
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgAuto, &h) == SYM_OK && h != nullptr &&
             sym_db_get_encrypt_mode(h) == SYM_MODE_COLUMN;
        sym_db_close(h);
        h = nullptr;

        // 尾部 MAC 篡改（信封认证拒绝）
        bool tampered = flipByte27(db + ".sym", symBytes.size() - 1);
        ok = ok && tampered &&
             sym_db_get_column_root_key(db.c_str(), V3_PW, (int)strlen(V3_PW), root.data(), 32) != SYM_OK;
        flipByte27(db + ".sym", symBytes.size() - 1);
        // 版本过高 / 魔数损坏
        {
            SymEncryptionInfo badVer;
            memset(&badVer, 0, sizeof(badVer));
            badVer.struct_size = (uint32_t)sizeof(badVer);
            ok = ok && patchByte27(db + ".sym", 8, 99) && patchByte27(db + ".sym", 9, 0) &&
                 sym_db_inspect_encryption(db.c_str(), &badVer) == SYM_ERR_VERSION_TOO_NEW &&
                 sym_db_open_with_config(db.c_str(), &cfgCol, &h) == SYM_ERR_VERSION_TOO_NEW;
        }
        patchByte27(db + ".sym", 8, 3);
        patchByte27(db + ".sym", 9, 0);
        ok = ok && patchByte27(db + ".sym", 0, 'X') &&
             sym_db_inspect_encryption(db.c_str(), nullptr) == SYM_ERR_INTERNAL;
        {
            SymEncryptionInfo bad;
            memset(&bad, 0, sizeof(bad));
            bad.struct_size = (uint32_t)sizeof(bad);
            ok = ok && sym_db_inspect_encryption(db.c_str(), &bad) == SYM_ERR_NOT_SYMPHONY_DB;
        }
        patchByte27(db + ".sym", 0, 'S');

        if (ok) {
            test_pass("27b: .sym v3 KEK envelope, wrong key/tamper/version reject, hex column crypto");
            (*passed)++;
        } else {
            test_fail("27b: v3 envelope / column crypto failed");
            (*failed)++;
        }
    }

    // ---------- 27c: COLUMN -> NONE 全降级 + KEEP_BACKUP + 旧配置负面验证 ----------
    {
        std::string db = dbPath("test_27_b");
        std::vector<unsigned char> oldRoot;
        bool ok = getColKey27(db, V3_PW, oldRoot);
        SymMigrationConfig m = baseMig27(db);
        m.source_column_password = V3_PW;
        m.source_column_password_len = (int)strlen(V3_PW);
        m.target_mode = SYM_MODE_NONE;
        m.options = SYM_MIGRATION_OPTION_KEEP_BACKUP;
        ok = ok && migErr27(&m) == SYM_OK;

        SymEncryptionInfo info = inspect27(db);
        std::string raw = readFile27(db);
        ok = ok && info.page_encrypted == 0 && info.encrypt_mode == (int)SYM_MODE_NONE && info.column_count == 0 &&
             info.sidecar_version == 3 && containsText27(raw, "COL_SECRET_ONE") &&
             containsText27(raw, "COL_SECRET_TWO");
        ok = ok && fileExists27(db + ".sym-migrate.bak") && fileExists27(db + ".sym-migrate.bak.sym") &&
             !fileExists27(db + ".sym-migrate.journal") && !fileExists27(db + ".sym-migrate.lock") &&
             !tempGroupExists27(db);
        std::string bakRaw = readFile27(db + ".sym-migrate.bak");
        ok = ok && !containsText27(bakRaw, "COL_SECRET_ONE");

        SymphonyDB *h = nullptr;
        ok = ok && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK &&
             scalar27(h, "SELECT body FROM notes WHERE id=1") == "COL_SECRET_ONE" &&
             scalar27(h, "SELECT body FROM notes WHERE id=2") == "COL_SECRET_TWO";
        sym_db_close(h);
        h = nullptr;
        SymEncryptConfig oldCfg = {};
        oldCfg.mode = SYM_MODE_COLUMN;
        ok = ok && sym_db_open_with_config(db.c_str(), &oldCfg, &h) == SYM_ERR_MODE_MISMATCH;
        ok = ok && sym_db_get_column_root_key(db.c_str(), V3_PW, (int)strlen(V3_PW), oldRoot.data(), 32) == SYM_ERR_KEY;
        SymColCrypto *oldCtx = makeColCtx27("notes", "body", oldRoot.data());
        char *badPlain = oldCtx ? sym_col_decrypt(oldCtx, "COL_SECRET_ONE") : nullptr;
        ok = ok && badPlain == nullptr;
        if (badPlain)
            sym_free_string(badPlain);
        if (oldCtx)
            sym_col_destroy(oldCtx);

        if (ok) {
            test_pass("27c: COLUMN->NONE full downgrade, KEEP_BACKUP, old config negative check");
            (*passed)++;
        } else {
            test_fail("27c: COLUMN->NONE downgrade failed");
            (*failed)++;
        }
        cleanupDb27(db);
    }

    // ---------- 27d: 主转换矩阵 + keyMode4 KEK/DEK_sym 重包装 ----------
    {
        std::string db = dbPath("test_27_d");
        SymphonyDB *h = nullptr;
        bool ok = sym_db_create_unencrypted(db.c_str(), &h) == SYM_OK &&
                  exec27(h, "CREATE TABLE accounts (id INTEGER PRIMARY KEY, label TEXT, secret TEXT)") &&
                  exec27(h, "INSERT INTO accounts VALUES (1,'alice','SECRET_ALPHA'),"
                            "(2,'bob','SECRET_BETA')");
        sym_db_close(h);
        h = nullptr;

        SymEncryptConfig cfgKey0 = {};
        cfgKey0.mode = SYM_MODE_WHOLE_DB;
        cfgKey0.master_key = PAGE_KEY;
        cfgKey0.master_key_len = 32;
        SymMigrationConfig m = baseMig27(db);
        m.target_mode = SYM_MODE_WHOLE_DB;
        m.target_config = &cfgKey0;
        m.target_key_mode = 0;
        ok = ok && migErr27(&m) == SYM_OK;
        SymEncryptionInfo info = inspect27(db);
        std::string raw = readFile27(db);
        ok = ok && info.page_encrypted == 1 && info.encrypt_mode == (int)SYM_MODE_WHOLE_DB && info.key_mode == 0 &&
             info.sidecar_version == 1 && !containsText27(raw, "SECRET_ALPHA") && !containsText27(raw, "alice");
        ok = ok && sym_db_open_unencrypted(db.c_str(), &h) == SYM_ERR_MODE_MISMATCH;
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgKey0, &h) == SYM_OK &&
             scalar27(h, "SELECT secret FROM accounts WHERE id=1") == "SECRET_ALPHA";
        sym_db_close(h);
        h = nullptr;

        // WHOLE(key0) -> COLUMN(v3 KEK)
        SymColCryptoConfig col = plainCol27("accounts", "secret");
        m = baseMig27(db);
        m.source_config = &cfgKey0;
        m.source_key_mode = 0;
        m.target_mode = SYM_MODE_COLUMN;
        m.target_columns = &col;
        m.target_column_count = 1;
        m.target_column_password = COL_PW;
        m.target_column_password_len = (int)strlen(COL_PW);
        m.target_kdf_iterations = 1000;
        ok = ok && migErr27(&m) == SYM_OK;
        info = inspect27(db);
        raw = readFile27(db);
        ok = ok && info.page_encrypted == 0 && info.encrypt_mode == (int)SYM_MODE_COLUMN && info.column_count == 1 &&
             info.sidecar_version == 3 && !containsText27(raw, "SECRET_ALPHA") && containsText27(raw, "alice");
        SymEncryptConfig cfgAuto2 = {};
        cfgAuto2.mode = SYM_MODE_WHOLE_DB; // 0 = 自动识别
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgAuto2, &h) == SYM_OK && h != nullptr &&
             sym_db_get_encrypt_mode(h) == SYM_MODE_COLUMN;
        sym_db_close(h);
        h = nullptr;
        SymEncryptConfig cfgNone2 = {};
        cfgNone2.mode = SYM_MODE_NONE;
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgNone2, &h) == SYM_ERR_MODE_MISMATCH;
        std::vector<unsigned char> colRoot;
        ok = ok && getColKey27(db, COL_PW, colRoot);
        ok = ok && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK && h != nullptr;
        std::string ct = scalar27(h, "SELECT secret FROM accounts WHERE id=1");
        ok = ok && readColKey27("accounts", "secret", ct, colRoot.data(), "SECRET_ALPHA");
        sym_db_close(h);
        h = nullptr;

        // COLUMN -> HYBRID(keyMode4，默认保留源列策略，改用 DEK_sym)
        SymEncryptConfig cfgMp1 = {};
        cfgMp1.mode = SYM_MODE_HYBRID;
        cfgMp1.master_key = MP1;
        cfgMp1.master_key_len = (int)strlen(MP1);
        cfgMp1.kdf_iterations = 1000;
        m = baseMig27(db);
        m.source_column_password = COL_PW;
        m.source_column_password_len = (int)strlen(COL_PW);
        m.target_mode = SYM_MODE_HYBRID;
        m.target_config = &cfgMp1;
        m.target_key_mode = 4;
        ok = ok && migErr27(&m) == SYM_OK;
        info = inspect27(db);
        ok = ok && info.page_encrypted == 1 && info.encrypt_mode == (int)SYM_MODE_HYBRID && info.key_mode == 4 &&
             info.sidecar_version == 2;
        unsigned char dekSym1[32] = {0};
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgMp1, &h) == SYM_OK &&
             sym_db_get_sym_key(h, 1, dekSym1, 32) == 32 && scalar27(h, "SELECT COUNT(*) FROM _sym_enc_meta") == "1";
        std::string hybridCt = scalar27(h, "SELECT secret FROM accounts WHERE id=1");
        ok = ok && readColKey27("accounts", "secret", hybridCt, dekSym1, "SECRET_ALPHA") &&
             !readColKey27("accounts", "secret", hybridCt, colRoot.data(), "SECRET_ALPHA") &&
             scalar27(h, "SELECT label FROM accounts WHERE id=1") == "alice";
        sym_db_close(h);
        h = nullptr;

        // HYBRID(MP1) -> WHOLE_DB + 默认保留列层(实际 HYBRID) + 新 KEK(MP2)
        SymEncryptConfig cfgMp2 = {};
        cfgMp2.mode = SYM_MODE_HYBRID;
        cfgMp2.master_key = MP2;
        cfgMp2.master_key_len = (int)strlen(MP2);
        cfgMp2.kdf_iterations = 1000;
        m = baseMig27(db);
        m.source_config = &cfgMp1;
        m.source_key_mode = 4;
        m.target_mode = SYM_MODE_WHOLE_DB;
        m.target_config = &cfgMp2;
        m.target_key_mode = 4;
        ok = ok && migErr27(&m) == SYM_OK;
        info = inspect27(db);
        unsigned char dekSym2[32] = {0};
        ok = ok && info.encrypt_mode == (int)SYM_MODE_HYBRID;
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgMp1, &h) == SYM_ERR_KEY_MISMATCH;
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgMp2, &h) == SYM_OK &&
             sym_db_get_sym_key(h, 1, dekSym2, 32) == 32 && memcmp(dekSym1, dekSym2, 32) != 0 &&
             scalar27(h, "SELECT COUNT(*) FROM _sym_enc_meta") == "1";
        std::string ct2 = scalar27(h, "SELECT secret FROM accounts WHERE id=1");
        ok = ok && readColKey27("accounts", "secret", ct2, dekSym2, "SECRET_ALPHA") &&
             !readColKey27("accounts", "secret", ct2, dekSym1, "SECRET_ALPHA");
        sym_db_close(h);
        h = nullptr;

        // HYBRID(MP2) -> WHOLE_DB + DROP_SOURCE_COLUMNS + 新 KEK(MP3)
        SymEncryptConfig cfgMp3 = {};
        cfgMp3.mode = SYM_MODE_WHOLE_DB;
        cfgMp3.master_key = MP3;
        cfgMp3.master_key_len = (int)strlen(MP3);
        cfgMp3.kdf_iterations = 1000;
        m = baseMig27(db);
        m.source_config = &cfgMp2;
        m.source_key_mode = 4;
        m.target_mode = SYM_MODE_WHOLE_DB;
        m.target_config = &cfgMp3;
        m.target_key_mode = 4;
        m.options = SYM_MIGRATION_OPTION_DROP_SOURCE_COLUMNS;
        ok = ok && migErr27(&m) == SYM_OK;
        info = inspect27(db);
        ok = ok && info.page_encrypted == 1 && info.encrypt_mode == (int)SYM_MODE_WHOLE_DB && info.key_mode == 4 &&
             info.column_count == 0 && info.sidecar_version == 2;
        SymEncryptConfig cfgMp2Auto = cfgMp2;
        cfgMp2Auto.mode = SYM_MODE_WHOLE_DB; // 0 = 自动识别，避免先命中模式不匹配
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgMp2Auto, &h) == SYM_ERR_KEY_MISMATCH;
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgMp3, &h) == SYM_OK &&
             scalar27(h, "SELECT secret FROM accounts WHERE id=1") == "SECRET_ALPHA" &&
             scalar27(h, "SELECT COUNT(*) FROM sqlite_master WHERE name='_sym_enc_meta'") == "0";
        sym_db_close(h);
        h = nullptr;

        // WHOLE(MP3) -> NONE
        m = baseMig27(db);
        m.source_config = &cfgMp3;
        m.source_key_mode = 4;
        m.target_mode = SYM_MODE_NONE;
        ok = ok && migErr27(&m) == SYM_OK;
        info = inspect27(db);
        raw = readFile27(db);
        ok = ok && info.page_encrypted == 0 && info.encrypt_mode == (int)SYM_MODE_NONE && info.column_count == 0 &&
             info.sidecar_version == 3 && containsText27(raw, "SECRET_ALPHA");
        ok = ok && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK &&
             scalar27(h, "SELECT secret FROM accounts WHERE id=2") == "SECRET_BETA";
        sym_db_close(h);
        h = nullptr;
        SymEncryptConfig cfgHybridMismatch = {};
        cfgHybridMismatch.mode = SYM_MODE_HYBRID;
        ok = ok && sym_db_open_with_config(db.c_str(), &cfgHybridMismatch, &h) == SYM_ERR_MODE_MISMATCH;

        if (ok) {
            test_pass("27d: NONE/WHOLE/COLUMN/HYBRID matrix, DEK_mc/DEK_sym rewrap, DROP_SOURCE_COLUMNS");
            (*passed)++;
        } else {
            test_fail("27d: main conversion matrix failed");
            (*failed)++;
        }
    }

    // ---------- 27e: TABLE 全列展开 + schema 保真 + 不支持列预检拒绝 ----------
    std::vector<unsigned char> tableRoot27(32);
    {
        std::string db = dbPath("test_27_e");
        SymphonyDB *h = nullptr;
        bool ok = sym_db_create_unencrypted(db.c_str(), &h) == SYM_OK && exec27(h, "PRAGMA user_version=7") &&
                  exec27(h, "PRAGMA application_id=42") && exec27(h, "CREATE TABLE notes (title TEXT, body TEXT)") &&
                  exec27(h, "CREATE TABLE seq (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)") &&
                  exec27(h, "CREATE TABLE audit (msg TEXT)") && exec27(h, "CREATE TABLE indexed_t (a TEXT, b TEXT)") &&
                  exec27(h, "CREATE INDEX idx_indexed_a ON indexed_t(a)") &&
                  exec27(h, "CREATE VIEW notes_view AS SELECT title FROM notes") &&
                  exec27(h, "CREATE TRIGGER trg_notes AFTER INSERT ON notes BEGIN "
                            "INSERT INTO audit VALUES ('ins'); END") &&
                  exec27(h, "INSERT INTO notes VALUES ('TITLE_A','BODY_ALPHA'),"
                            "('TITLE_B','BODY_BETA')") &&
                  exec27(h, "INSERT INTO seq(v) VALUES ('s1'),('s2'),('s3')") &&
                  exec27(h, "INSERT INTO indexed_t VALUES ('IA','IB')");
        sym_db_close(h);
        h = nullptr;

        SymColCryptoConfig col = plainCol27("notes", nullptr);
        SymMigrationConfig m = baseMig27(db);
        m.target_mode = SYM_MODE_TABLE;
        m.target_columns = &col;
        m.target_column_count = 1;
        m.target_column_password = TABLE_PW;
        m.target_column_password_len = (int)strlen(TABLE_PW);
        m.target_kdf_iterations = 1000;
        ok = ok && migErr27(&m) == SYM_OK;

        SymEncryptionInfo info = inspect27(db);
        std::string raw = readFile27(db);
        ok = ok && info.encrypt_mode == (int)SYM_MODE_TABLE && info.page_encrypted == 0 && info.column_count == 2 &&
             info.sidecar_version == 3 && !containsText27(raw, "TITLE_A") && !containsText27(raw, "BODY_ALPHA") &&
             !containsText27(raw, "TITLE_B") && !containsText27(raw, "BODY_BETA") && containsText27(raw, "IA");
        ok = ok && getColKey27(db, TABLE_PW, tableRoot27) && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK &&
             h != nullptr;
        QueryResult27 rows = query27(h, "SELECT title, body FROM notes ORDER BY rowid");
        ok = ok && rows.rows.size() == 2 && rows.rows[0].size() == 2;
        std::string tCt = rows.rows.size() == 2 ? rows.rows[0][0] : "";
        std::string bCt = rows.rows.size() == 2 ? rows.rows[0][1] : "";
        std::string titleCt = scalar27(h, "SELECT title FROM notes ORDER BY rowid LIMIT 1");
        ok = ok && !titleCt.empty() && readColKey27("notes", "title", tCt, tableRoot27.data(), "TITLE_A") &&
             readColKey27("notes", "body", bCt, tableRoot27.data(), "BODY_ALPHA") &&
             !readColKey27("notes", "body", tCt, tableRoot27.data(), "TITLE_A");
        ok = ok && scalar27(h, "PRAGMA user_version") == "7" && scalar27(h, "PRAGMA application_id") == "42" &&
             scalar27(h, "SELECT seq FROM sqlite_sequence WHERE name='seq'") == "3" &&
             scalar27(h, "SELECT COUNT(*) FROM _sym_schema_version") == "1" &&
             scalar27(h, "SELECT COUNT(*) FROM sqlite_master WHERE type='view' "
                         "AND name='notes_view'") == "1" &&
             scalar27(h, "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' "
                         "AND name='trg_notes'") == "1" &&
             scalar27(h, "SELECT COUNT(*) FROM sqlite_master WHERE type='index' "
                         "AND name='idx_indexed_a'") == "1" &&
             scalar27(h, "SELECT COUNT(*) FROM _sym_enc_meta") == "2";
        sym_db_close(h);
        h = nullptr;

        // 不支持列/表预检拒绝（源库零改动）
        std::string db2 = dbPath("test_27_e2");
        ok = ok && sym_db_create_unencrypted(db2.c_str(), &h) == SYM_OK &&
             exec27(h, "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, secret TEXT)") &&
             exec27(h, "CREATE TABLE wr (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID") &&
             exec27(h, "CREATE TABLE gen_t (a TEXT, b TEXT GENERATED ALWAYS AS (a || 'x') STORED)") &&
             exec27(h, "CREATE TABLE num_t (a INTEGER, b TEXT)") && exec27(h, "CREATE TABLE idx_t (a TEXT, b TEXT)") &&
             exec27(h, "CREATE INDEX idx_a ON idx_t(a)") && exec27(h, "CREATE TABLE fk_parent (code TEXT UNIQUE)") &&
             exec27(h, "CREATE TABLE fk_child (id INTEGER, parent_code TEXT REFERENCES fk_parent(code))") &&
             exec27(h, "INSERT INTO users VALUES (1,'a@b.c','u_secret')") &&
             exec27(h, "INSERT INTO wr VALUES ('k','v')") && exec27(h, "INSERT INTO gen_t(a) VALUES ('g')") &&
             exec27(h, "INSERT INTO num_t VALUES (1,'n')") && exec27(h, "INSERT INTO idx_t VALUES ('ia','ib')") &&
             exec27(h, "INSERT INTO fk_parent VALUES ('p1')") && exec27(h, "INSERT INTO fk_child VALUES (1,'p1')");
        sym_db_close(h);
        h = nullptr;
        std::string origMain = readFile27(db2);
        std::string origSym = readFile27(db2 + ".sym");
        auto unchanged2 = [&]() {
            return readFile27(db2) == origMain && readFile27(db2 + ".sym") == origSym && !migrationArtifacts27(db2);
        };
        const char *badTables[] = {"users", "wr", "gen_t", "num_t", "idx_t", "fk_parent", "fk_child"};
        const char *badCols[] = {"id", "v", "b", "a", "a", "code", "parent_code"};
        for (int i = 0; i < 7; i++) {
            SymColCryptoConfig bad = plainCol27(badTables[i], badCols[i]);
            SymMigrationConfig bm = baseMig27(db2);
            bm.target_mode = SYM_MODE_COLUMN;
            bm.target_columns = &bad;
            bm.target_column_count = 1;
            bm.target_column_password = COL_PW;
            bm.target_column_password_len = (int)strlen(COL_PW);
            bm.target_kdf_iterations = 1000;
            ok = ok && sym_db_migrate_encryption(&bm) == SYM_ERR_UNSUPPORTED && unchanged2();
        }
        {
            SymColCryptoConfig badTable = plainCol27("users", nullptr);
            SymMigrationConfig bm = baseMig27(db2);
            bm.target_mode = SYM_MODE_TABLE;
            bm.target_columns = &badTable;
            bm.target_column_count = 1;
            bm.target_column_password = COL_PW;
            bm.target_column_password_len = (int)strlen(COL_PW);
            bm.target_kdf_iterations = 1000;
            ok = ok && sym_db_migrate_encryption(&bm) == SYM_ERR_UNSUPPORTED && unchanged2();
        }
        {
            SymColCryptoConfig badMissing = plainCol27("users", "no_such_col");
            SymMigrationConfig bm = baseMig27(db2);
            bm.target_mode = SYM_MODE_COLUMN;
            bm.target_columns = &badMissing;
            bm.target_column_count = 1;
            bm.target_column_password = COL_PW;
            bm.target_column_password_len = (int)strlen(COL_PW);
            ok = ok && sym_db_migrate_encryption(&bm) == SYM_ERR_UNSUPPORTED && unchanged2();
        }

        // 虚拟表（FTS5）预检拒绝并清理临时库
        std::string db3 = dbPath("test_27_e3");
        ok = ok && sym_db_create_unencrypted(db3.c_str(), &h) == SYM_OK &&
             exec27(h, "CREATE VIRTUAL TABLE vdocs USING fts5(content)") &&
             exec27(h, "INSERT INTO vdocs(content) VALUES ('vtext')");
        sym_db_close(h);
        h = nullptr;
        std::string orig3 = readFile27(db3), orig3Sym = readFile27(db3 + ".sym");
        SymEncryptConfig cfgKey0 = {};
        cfgKey0.mode = SYM_MODE_WHOLE_DB;
        cfgKey0.master_key = PAGE_KEY;
        cfgKey0.master_key_len = 32;
        SymMigrationConfig vm = baseMig27(db3);
        vm.target_mode = SYM_MODE_WHOLE_DB;
        vm.target_config = &cfgKey0;
        vm.target_key_mode = 0;
        ok = ok && sym_db_migrate_encryption(&vm) == SYM_ERR_UNSUPPORTED && readFile27(db3) == orig3 &&
             readFile27(db3 + ".sym") == orig3Sym && !migrationArtifacts27(db3);

        if (ok) {
            test_pass("27e: TABLE all-column expansion, schema/pragmas preserved, unsupported preflight");
            (*passed)++;
        } else {
            test_fail("27e: TABLE expansion / preflight failed");
            (*failed)++;
        }
    }

    // ---------- 27f: TABLE -> COLUMN 收缩 + 列根密钥轮换 -> NONE ----------
    {
        std::string db = dbPath("test_27_e");
        SymColCryptoConfig col = plainCol27("notes", "body");
        SymMigrationConfig m = baseMig27(db);
        m.source_column_password = TABLE_PW;
        m.source_column_password_len = (int)strlen(TABLE_PW);
        m.target_mode = SYM_MODE_COLUMN;
        m.target_columns = &col;
        m.target_column_count = 1;
        m.target_column_password = COL2_PW;
        m.target_column_password_len = (int)strlen(COL2_PW);
        m.target_kdf_iterations = 1000;
        bool ok = migErr27(&m) == SYM_OK;
        SymEncryptionInfo info = inspect27(db);
        std::string raw = readFile27(db);
        std::vector<unsigned char> newRoot;
        ok = ok && info.encrypt_mode == (int)SYM_MODE_COLUMN && info.column_count == 1 &&
             containsText27(raw, "TITLE_A") && !containsText27(raw, "BODY_ALPHA") &&
             getColKey27(db, COL2_PW, newRoot) && newRoot != tableRoot27 &&
             sym_db_get_column_root_key(db.c_str(), TABLE_PW, (int)strlen(TABLE_PW), newRoot.data(), 32) ==
                 SYM_ERR_KEY_MISMATCH;
        SymphonyDB *h = nullptr;
        ok = ok && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK;
        std::string bodyCt = scalar27(h, "SELECT body FROM notes ORDER BY rowid LIMIT 1");
        ok = ok && readColKey27("notes", "body", bodyCt, newRoot.data(), "BODY_ALPHA") &&
             !readColKey27("notes", "body", bodyCt, tableRoot27.data(), "BODY_ALPHA") &&
             scalar27(h, "SELECT title FROM notes ORDER BY rowid LIMIT 1") == "TITLE_A";
        sym_db_close(h);
        h = nullptr;

        m = baseMig27(db);
        m.source_column_password = COL2_PW;
        m.source_column_password_len = (int)strlen(COL2_PW);
        m.target_mode = SYM_MODE_NONE;
        ok = ok && migErr27(&m) == SYM_OK && containsText27(readFile27(db), "BODY_ALPHA");
        ok = ok && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK &&
             scalar27(h, "SELECT body FROM notes ORDER BY rowid LIMIT 1") == "BODY_ALPHA";
        sym_db_close(h);
        h = nullptr;

        if (ok) {
            test_pass("27f: TABLE->COLUMN shrink, DEK_sym rotation, COLUMN->NONE");
            (*passed)++;
        } else {
            test_fail("27f: TABLE->COLUMN shrink / rotation failed");
            (*failed)++;
        }
    }

    // ---------- 27g: 旧 .sym v1 / 旧无 .sym / 旧明文兼容 ----------
    {
        // g1: v1 sidecar + _sym_enc_meta 旧列元数据（显式 source_columns）
        std::string db = dbPath("test_27_g1");
        SymEncryptConfig cfg = {};
        cfg.mode = SYM_MODE_HYBRID;
        cfg.master_key = PAGE_KEY;
        cfg.master_key_len = 32;
        SymphonyDB *h = nullptr;
        bool ok = sym_db_create_with_config(db.c_str(), &cfg, 0, &h) == SYM_OK &&
                  exec27(h, "CREATE TABLE legacy (id INTEGER PRIMARY KEY, label TEXT, secret TEXT)");
        std::vector<unsigned char> keyBuf(PAGE_KEY, PAGE_KEY + 32);
        SymColCrypto *ctx = makeColCtx27("legacy", "secret", keyBuf.data());
        char *ct = ctx ? sym_col_encrypt(ctx, "LEGACY_V1_SECRET") : nullptr;
        if (ct) {
            std::string sql = "INSERT INTO legacy VALUES (1,'lbl','";
            sql += ct;
            sql += "')";
            ok = ok && exec27(h, sql);
        }
        if (ct)
            sym_free_string(ct);
        if (ctx)
            sym_col_destroy(ctx);
        ok = ok && sym_db_set_encrypted_column(h, "legacy", "secret", 1, 0, nullptr) == SYM_OK;
        sym_db_close(h);
        h = nullptr;
        std::string symBytes = readFile27(db + ".sym");
        ok = ok && symBytes.size() > 12 && (unsigned char)symBytes[8] == 1 && (unsigned char)symBytes[10] == 3 &&
             (unsigned char)symBytes[11] == 0;

        SymColCryptoConfig srcCol = plainCol27("legacy", "secret", keyBuf.data());
        SymMigrationConfig m = baseMig27(db);
        m.source_config = &cfg;
        m.source_key_mode = -1;
        m.target_mode = SYM_MODE_NONE;
        ok = ok && sym_db_migrate_encryption(&m) == SYM_ERR_KEY;
        m.source_columns = &srcCol;
        m.source_column_count = 1;
        ok = ok && migErr27(&m) == SYM_OK && containsText27(readFile27(db), "LEGACY_V1_SECRET");
        ok = ok && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK &&
             scalar27(h, "SELECT secret FROM legacy WHERE id=1") == "LEGACY_V1_SECRET";
        sym_db_close(h);
        h = nullptr;

        // g2: legacy 无 .sym 整库（keyMode0）
        std::string db2 = dbPath("test_27_g2");
        ok = ok && sym_db_open(db2.c_str(), PAGE_KEY, 32, &h) == SYM_OK &&
             exec27(h, "CREATE TABLE legacy_plain (v TEXT)") &&
             exec27(h, "INSERT INTO legacy_plain VALUES ('LEGACY_NO_SYM')");
        sym_db_close(h);
        h = nullptr;
        ok = ok && !fileExists27(db2 + ".sym") && !fileExists27(db2 + ".key");
        SymEncryptionInfo li = inspect27(db2);
        ok = ok && li.page_encrypted == 1 && li.encrypt_mode == (int)SYM_MODE_WHOLE_DB && li.sidecar_version == 0;
        SymEncryptConfig cfgWhole = {};
        cfgWhole.mode = SYM_MODE_WHOLE_DB;
        cfgWhole.master_key = PAGE_KEY;
        cfgWhole.master_key_len = 32;
        SymMigrationConfig m2 = baseMig27(db2);
        m2.source_config = &cfgWhole;
        m2.target_mode = SYM_MODE_NONE;
        ok = ok && sym_db_migrate_encryption(&m2) == SYM_OK && containsText27(readFile27(db2), "LEGACY_NO_SYM");
        ok = ok && sym_db_open_unencrypted(db2.c_str(), &h) == SYM_OK &&
             scalar27(h, "SELECT v FROM legacy_plain") == "LEGACY_NO_SYM";
        sym_db_close(h);
        h = nullptr;

        // g3: 旧明文 SQLite 无 .sym -> NONE/WHOLE 迁移
        std::string db3 = dbPath("test_27_g3");
        ok = ok && sym_db_create_unencrypted(db3.c_str(), &h) == SYM_OK &&
             exec27(h, "CREATE TABLE plain_old (v TEXT)") && exec27(h, "INSERT INTO plain_old VALUES ('LEGACY_PLAIN')");
        sym_db_close(h);
        h = nullptr;
        std::remove((db3 + ".sym").c_str());
        SymEncryptionInfo pi = inspect27(db3);
        ok = ok && pi.page_encrypted == 0 && pi.encrypt_mode == (int)SYM_MODE_NONE && pi.sidecar_version == 0 &&
             sym_db_open_unencrypted(db3.c_str(), &h) == SYM_OK &&
             scalar27(h, "SELECT v FROM plain_old") == "LEGACY_PLAIN";
        sym_db_close(h);
        h = nullptr;
        SymMigrationConfig m3 = baseMig27(db3);
        m3.target_mode = SYM_MODE_WHOLE_DB;
        m3.target_config = &cfgWhole;
        m3.target_key_mode = 0;
        ok = ok && sym_db_migrate_encryption(&m3) == SYM_OK && inspect27(db3).sidecar_version == 1 &&
             sym_db_open_with_config(db3.c_str(), &cfgWhole, &h) == SYM_OK &&
             scalar27(h, "SELECT v FROM plain_old") == "LEGACY_PLAIN";
        sym_db_close(h);
        h = nullptr;

        if (ok) {
            test_pass("27g: legacy .sym v1 + meta, legacy no-sym whole, legacy plain compatibility");
            (*passed)++;
        } else {
            test_fail("27g: legacy compatibility failed");
            (*failed)++;
        }
    }

    // ---------- 27h: 页层 keyMode 1/2/3 迁移往返 ----------
    {
        std::string rsaDir = TEST_DIR + "/rsa_mig27";
        bool keygenOk = sym_rsa_generate_keypair(rsaDir.c_str(), nullptr) == SYM_OK;
        std::string privPem = readFile27(rsaDir + "/private.pem");
        bool ok = keygenOk && !privPem.empty();

        // keyMode 2（内置 RSA）往返 + KEEP_BACKUP .key 隔离
        std::string db2 = dbPath("test_27_h2");
        if (ok) {
            SymphonyDB *h = nullptr;
            ok = sym_db_create_unencrypted(db2.c_str(), &h) == SYM_OK && exec27(h, "CREATE TABLE t (v TEXT)") &&
                 exec27(h, "INSERT INTO t VALUES ('BUILTIN_MIG')");
            sym_db_close(h);
            h = nullptr;
            SymEncryptConfig cfgBuiltin = {};
            cfgBuiltin.mode = SYM_MODE_WHOLE_DB;
            SymMigrationConfig m = baseMig27(db2);
            m.target_mode = SYM_MODE_WHOLE_DB;
            m.target_config = &cfgBuiltin;
            m.target_key_mode = 2;
            ok = ok && migErr27(&m) == SYM_OK && inspect27(db2).key_mode == 2 && fileExists27(db2 + ".key") &&
                 !containsText27(readFile27(db2), "BUILTIN_MIG");
            ok = ok && sym_db_open_with_config(db2.c_str(), &cfgBuiltin, &h) == SYM_OK &&
                 scalar27(h, "SELECT v FROM t") == "BUILTIN_MIG";
            sym_db_close(h);
            h = nullptr;
            m = baseMig27(db2);
            m.source_config = &cfgBuiltin;
            m.source_key_mode = -1;
            m.target_mode = SYM_MODE_NONE;
            m.options = SYM_MIGRATION_OPTION_KEEP_BACKUP;
            ok = ok && migErr27(&m) == SYM_OK && containsText27(readFile27(db2), "BUILTIN_MIG") &&
                 !fileExists27(db2 + ".key") && fileExists27(db2 + ".sym-migrate.bak.key") &&
                 fileExists27(db2 + ".sym-migrate.bak.sym");
            cleanupDb27(db2);
        }

        // keyMode 1（本地 PEM）-> keyMode 3（外部 PEM）-> NONE
        std::string db1 = dbPath("test_27_h1");
        if (ok) {
            SymphonyDB *h = nullptr;
            ok = sym_db_create_unencrypted(db1.c_str(), &h) == SYM_OK && exec27(h, "CREATE TABLE t (v TEXT)") &&
                 exec27(h, "INSERT INTO t VALUES ('RSA_PAGE_MIG')");
            sym_db_close(h);
            h = nullptr;
            SymEncryptConfig cfg1 = {};
            cfg1.mode = SYM_MODE_WHOLE_DB;
            cfg1.storage_dir = rsaDir.c_str();
            SymMigrationConfig m = baseMig27(db1);
            m.target_mode = SYM_MODE_WHOLE_DB;
            m.target_config = &cfg1;
            m.target_key_mode = 1;
            ok = ok && migErr27(&m) == SYM_OK && inspect27(db1).key_mode == 1 && fileExists27(db1 + ".key");
            ok = ok && sym_db_open_with_config(db1.c_str(), &cfg1, &h) == SYM_OK &&
                 scalar27(h, "SELECT v FROM t") == "RSA_PAGE_MIG";
            sym_db_close(h);
            h = nullptr;

            SymEncryptConfig cfg3 = {};
            cfg3.mode = SYM_MODE_WHOLE_DB;
            cfg3.private_key_pem = privPem.c_str();
            m = baseMig27(db1);
            m.source_config = &cfg1;
            m.source_key_mode = 1;
            m.target_mode = SYM_MODE_WHOLE_DB;
            m.target_config = &cfg3;
            m.target_key_mode = 3;
            ok = ok && migErr27(&m) == SYM_OK && inspect27(db1).key_mode == 3;
            ok = ok && sym_db_open_with_config(db1.c_str(), &cfg1, &h) != SYM_OK;
            ok = ok && sym_db_open_with_config(db1.c_str(), &cfg3, &h) == SYM_OK &&
                 scalar27(h, "SELECT v FROM t") == "RSA_PAGE_MIG";
            sym_db_close(h);
            h = nullptr;

            m = baseMig27(db1);
            m.source_config = &cfg3;
            m.source_key_mode = 3;
            m.target_mode = SYM_MODE_NONE;
            m.options = SYM_MIGRATION_OPTION_KEEP_BACKUP;
            ok = ok && migErr27(&m) == SYM_OK && containsText27(readFile27(db1), "RSA_PAGE_MIG") &&
                 !fileExists27(db1 + ".key") && fileExists27(db1 + ".sym-migrate.bak.key");
            cleanupDb27(db1);
        }

        std::error_code ec;
        std::filesystem::remove_all(rsaDir, ec);
        if (ok) {
            test_pass("27h: page keyMode 1/2/3 migrations, .key group cleanup and backup");
            (*passed)++;
        } else {
            test_fail("27h: keyMode 1/2/3 migration failed");
            (*failed)++;
        }
    }

    // ---------- 27i: 参数/模式/密钥错误与预检零改动 ----------
    {
        std::string db = dbPath("test_27_i");
        SymphonyDB *h = nullptr;
        bool ok = sym_db_create_unencrypted(db.c_str(), &h) == SYM_OK &&
                  exec27(h, "CREATE TABLE docs (id INTEGER PRIMARY KEY, a TEXT)") &&
                  exec27(h, "INSERT INTO docs VALUES (1,'zero-change')");
        sym_db_close(h);
        h = nullptr;
        std::string origMain = readFile27(db), origSym = readFile27(db + ".sym");
        auto unchanged = [&]() {
            return readFile27(db) == origMain && readFile27(db + ".sym") == origSym && !migrationArtifacts27(db);
        };
        SymEncryptConfig cfgWhole = {};
        cfgWhole.mode = SYM_MODE_WHOLE_DB;
        cfgWhole.master_key = PAGE_KEY;
        cfgWhole.master_key_len = 32;
        SymColCryptoConfig col = plainCol27("docs", "a");
        SymColCryptoConfig badKeyMode = col;
        badKeyMode.keyMode = 9;

        ok = ok && sym_db_migrate_encryption(nullptr) == SYM_ERR_INTERNAL;
        SymMigrationConfig badSize = baseMig27(db);
        badSize.struct_size = 4;
        ok = ok && sym_db_migrate_encryption(&badSize) == SYM_ERR_INTERNAL;
        SymMigrationConfig badVer = baseMig27(db);
        badVer.version = 99;
        ok = ok && sym_db_migrate_encryption(&badVer) == SYM_ERR_INTERNAL;
        std::string missingDb = db + "_missing";
        SymMigrationConfig badPath = baseMig27(missingDb);
        ok = ok && sym_db_migrate_encryption(&badPath) == SYM_ERR_NOT_FOUND;
        SymMigrationConfig hybridNoCols = baseMig27(db);
        hybridNoCols.target_mode = SYM_MODE_HYBRID;
        hybridNoCols.target_config = &cfgWhole;
        hybridNoCols.target_key_mode = 0;
        ok = ok && sym_db_migrate_encryption(&hybridNoCols) == SYM_ERR_MODE_MISMATCH;
        SymMigrationConfig badSrcKm = baseMig27(db);
        badSrcKm.source_key_mode = -2;
        ok = ok && sym_db_migrate_encryption(&badSrcKm) == SYM_ERR_INTERNAL;
        SymMigrationConfig nullCols = baseMig27(db);
        nullCols.target_column_count = 1;
        ok = ok && sym_db_migrate_encryption(&nullCols) == SYM_ERR_INTERNAL;
        SymMigrationConfig missCfg = baseMig27(db);
        missCfg.target_mode = SYM_MODE_WHOLE_DB;
        ok = ok && sym_db_migrate_encryption(&missCfg) == SYM_ERR_KEY;
        SymMigrationConfig badKm = baseMig27(db);
        badKm.target_mode = SYM_MODE_WHOLE_DB;
        badKm.target_config = &cfgWhole;
        badKm.target_key_mode = 5;
        ok = ok && sym_db_migrate_encryption(&badKm) == SYM_ERR_KEY;
        SymMigrationConfig noCols = baseMig27(db);
        noCols.target_mode = SYM_MODE_COLUMN;
        ok = ok && sym_db_migrate_encryption(&noCols) == SYM_ERR_MODE_MISMATCH;
        SymMigrationConfig noneWithCols = baseMig27(db);
        noneWithCols.target_mode = SYM_MODE_NONE;
        noneWithCols.target_columns = &col;
        noneWithCols.target_column_count = 1;
        ok = ok && sym_db_migrate_encryption(&noneWithCols) == SYM_ERR_MODE_MISMATCH;
        SymMigrationConfig badColMode = baseMig27(db);
        badColMode.target_mode = SYM_MODE_COLUMN;
        badColMode.target_columns = &badKeyMode;
        badColMode.target_column_count = 1;
        ok = ok && sym_db_migrate_encryption(&badColMode) == SYM_ERR_INTERNAL;
        SymMigrationConfig noPwd = baseMig27(db);
        noPwd.target_mode = SYM_MODE_COLUMN;
        noPwd.target_columns = &col;
        noPwd.target_column_count = 1;
        ok = ok && sym_db_migrate_encryption(&noPwd) == SYM_ERR_KEY;
        ok = ok && unchanged();

        unsigned char root[32] = {0};
        ok = ok && sym_db_get_column_root_key(nullptr, V3_PW, 7, root, 32) == SYM_ERR_INTERNAL;
        ok = ok && sym_db_get_column_root_key((db + "_missing").c_str(), V3_PW, 7, root, 32) == SYM_ERR_NOT_FOUND;

        // 创建 v3 信封后：缺源密码 / 错源密码 / 源模式不匹配，旧库零改动
        SymMigrationConfig makeCol = baseMig27(db);
        makeCol.target_mode = SYM_MODE_COLUMN;
        makeCol.target_columns = &col;
        makeCol.target_column_count = 1;
        makeCol.target_column_password = COL_PW;
        makeCol.target_column_password_len = (int)strlen(COL_PW);
        makeCol.target_kdf_iterations = 1000;
        ok = ok && sym_db_migrate_encryption(&makeCol) == SYM_OK;
        origMain = readFile27(db);
        origSym = readFile27(db + ".sym");
        SymMigrationConfig noSrcPwd = baseMig27(db);
        noSrcPwd.target_mode = SYM_MODE_NONE;
        ok = ok && sym_db_migrate_encryption(&noSrcPwd) == SYM_ERR_KEY && unchanged();
        SymMigrationConfig wrongSrcPwd = baseMig27(db);
        wrongSrcPwd.source_column_password = "Wrong#Password";
        wrongSrcPwd.source_column_password_len = (int)strlen("Wrong#Password");
        wrongSrcPwd.target_mode = SYM_MODE_NONE;
        ok = ok && sym_db_migrate_encryption(&wrongSrcPwd) == SYM_ERR_KEY_MISMATCH && unchanged();
        SymEncryptConfig wrongMode = {};
        wrongMode.mode = SYM_MODE_TABLE;
        SymMigrationConfig modeMismatch = baseMig27(db);
        modeMismatch.source_config = &wrongMode;
        modeMismatch.target_mode = SYM_MODE_NONE;
        ok = ok && sym_db_migrate_encryption(&modeMismatch) == SYM_ERR_MODE_MISMATCH && unchanged();
        SymEncryptConfig noneCfg = {};
        noneCfg.mode = SYM_MODE_NONE;
        SymphonyDB *dbNone = nullptr;
        ok = ok && sym_db_create_with_config((dbPath("test_27_i") + ".extra").c_str(), &noneCfg, SYM_KEY_MODE_NONE,
                                             &dbNone) == SYM_OK;
        if (dbNone)
            sym_db_close(dbNone);
        std::remove((dbPath("test_27_i") + ".extra").c_str());
        std::remove((dbPath("test_27_i") + ".extra.sym").c_str());
        ok = ok && sym_db_create_with_config((dbPath("test_27_i") + ".extra").c_str(), &cfgWhole, SYM_KEY_MODE_NONE,
                                             &dbNone) == SYM_ERR_MODE_MISMATCH;

        if (ok) {
            test_pass("27i: invalid config/key/mode errors, preflight zero-change");
            (*passed)++;
        } else {
            test_fail("27i: error handling / zero-change failed");
            (*failed)++;
        }
    }

    // ---------- 27j: 进度/取消/离线独占/残留锁 ----------
    {
        // 完整进度阶段
        std::string db = dbPath("test_27_j1");
        SymphonyDB *h = nullptr;
        bool ok = sym_db_create_unencrypted(db.c_str(), &h) == SYM_OK &&
                  exec27(h, "CREATE TABLE t (id INTEGER, v TEXT)") && exec27(h, "INSERT INTO t VALUES (1,'a'),(2,'b')");
        sym_db_close(h);
        h = nullptr;
        SymEncryptConfig cfgWhole = {};
        cfgWhole.mode = SYM_MODE_WHOLE_DB;
        cfgWhole.master_key = PAGE_KEY;
        cfgWhole.master_key_len = 32;
        Progress27 prog;
        SymMigrationConfig m = baseMig27(db);
        m.target_mode = SYM_MODE_WHOLE_DB;
        m.target_config = &cfgWhole;
        m.target_key_mode = 0;
        m.progress_callback = progressCb27;
        m.progress_user_data = &prog;
        ok = ok && migErr27(&m) == SYM_OK && orderedStages27(prog);

        // 各阶段取消：旧库字节不变、无临时/备份/锁残留
        const int cancelStages[] = {SYM_MIGRATION_STAGE_PREFLIGHT, SYM_MIGRATION_STAGE_SCHEMA, SYM_MIGRATION_STAGE_DATA,
                                    SYM_MIGRATION_STAGE_VALIDATE, SYM_MIGRATION_STAGE_SWAP};
        for (int stage : cancelStages) {
            std::string cdb = dbPath("test_27_j2");
            cleanup27("test_27_j2");
            ok = ok && sym_db_create_unencrypted(cdb.c_str(), &h) == SYM_OK &&
                 exec27(h, "CREATE TABLE t (id INTEGER, v TEXT)") &&
                 exec27(h, "INSERT INTO t VALUES (1,'cancel-me'),(2,'cancel-me-2')");
            sym_db_close(h);
            h = nullptr;
            std::string origMain = readFile27(cdb), origSym = readFile27(cdb + ".sym");
            Progress27 cp;
            cp.cancelStage = stage;
            SymMigrationConfig cm = baseMig27(cdb);
            cm.target_mode = SYM_MODE_WHOLE_DB;
            cm.target_config = &cfgWhole;
            cm.target_key_mode = 0;
            cm.progress_callback = progressCb27;
            cm.progress_user_data = &cp;
            ok = ok && sym_db_migrate_encryption(&cm) == SYM_ERR_MIGRATION && cp.cancelled == 1 &&
                 hasStage27(cp, stage) && readFile27(cdb) == origMain && readFile27(cdb + ".sym") == origSym &&
                 !migrationArtifacts27(cdb);
        }
        cleanup27("test_27_j2");

        // 同进程仍有打开句柄 -> BUSY
        std::string busyDb = dbPath("test_27_j3");
        ok = ok && sym_db_create_unencrypted(busyDb.c_str(), &h) == SYM_OK && exec27(h, "CREATE TABLE t (v TEXT)") &&
             exec27(h, "INSERT INTO t VALUES ('active-handle')");
        SymMigrationConfig bm = baseMig27(busyDb);
        bm.target_mode = SYM_MODE_WHOLE_DB;
        bm.target_config = &cfgWhole;
        bm.target_key_mode = 0;
        ok = ok && sym_db_migrate_encryption(&bm) == SYM_ERR_BUSY;
        sym_db_close(h);
        h = nullptr;
        // 残留锁文件 -> BUSY
        std::string lockPath = busyDb + ".sym-migrate.lock";
        ok = ok && writeFile27(lockPath, "stale") && sym_db_migrate_encryption(&bm) == SYM_ERR_BUSY;
        std::remove(lockPath.c_str());
        ok = ok && sym_db_migrate_encryption(&bm) == SYM_OK && !migrationArtifacts27(busyDb);

        if (ok) {
            test_pass("27j: progress stages, cancel at each stage, active handle/lock busy");
            (*passed)++;
        } else {
            test_fail("27j: progress/cancel/busy failed");
            (*failed)++;
        }
    }

    // ---------- 27k: journal/备份文件组崩溃恢复模拟 ----------
    {
        std::string db = dbPath("test_27_k");
        SymphonyDB *h = nullptr;
        bool ok = sym_db_create_unencrypted(db.c_str(), &h) == SYM_OK && exec27(h, "CREATE TABLE t (v TEXT)") &&
                  exec27(h, "INSERT INTO t VALUES ('RECOVER_ME')");
        sym_db_close(h);
        h = nullptr;
        std::string origMain = readFile27(db), origSym = readFile27(db + ".sym");
        std::string journal = db + ".sym-migrate.journal";
        std::string bak = db + ".sym-migrate.bak";
        std::string tmp = db + ".sym-migrate.tmp";
        const char *journalInstalled = "SYM_MIGRATE_JOURNAL_V1\nstate=installed\norig=1 0 1 0 0 0\n";

        // 无日志直接恢复：清理残留锁/临时文件，返回 SYM_OK
        ok = ok && writeFile27(db + ".sym-migrate.lock", "x") && writeFile27(tmp + "-wal", "junk") &&
             sym_db_recover_migration(db.c_str()) == SYM_OK && !fileExists27(db + ".sym-migrate.lock") &&
             !tempGroupExists27(db) && readFile27(db) == origMain;

        // installed 状态半替换：旧文件组在备份中，主库为半写入新库，恢复后旧库完整
        ok = ok && writeFile27(bak, origMain) && writeFile27(bak + ".sym", origSym) &&
             writeFile27(db, "HALF_WRITTEN_NEW_DB") && writeFile27(db + ".sym", "HALF_WRITTEN_NEW_SYM") &&
             writeFile27(journal, journalInstalled) && sym_db_recover_migration(db.c_str()) == SYM_OK &&
             readFile27(db) == origMain && readFile27(db + ".sym") == origSym && !fileExists27(journal) &&
             !backupGroupExists27(db) && !tempGroupExists27(db);

        // prepared 状态部分备份：主库已移走，.sym 仍在原位，恢复后旧库完整
        ok = ok && writeFile27(bak, origMain) && std::remove(db.c_str()) == 0 &&
             writeFile27(journal, "SYM_MIGRATE_JOURNAL_V1\nstate=prepared\norig=1 0 1 0 0 0\n") &&
             sym_db_recover_migration(db.c_str()) == SYM_OK && readFile27(db) == origMain &&
             readFile27(db + ".sym") == origSym && !fileExists27(journal) && !backupGroupExists27(db);

        // installing 状态：新主库已安装、新 .key 残留（orig=0），恢复旧组并清理新残留
        ok = ok && writeFile27(bak, origMain) && writeFile27(bak + ".sym", origSym) && writeFile27(db, "NEW_MAIN") &&
             writeFile27(db + ".sym", "NEW_SYM") && writeFile27(db + ".key", "NEW_KEY_RESIDUE") &&
             writeFile27(journal, "SYM_MIGRATE_JOURNAL_V1\nstate=installing\norig=1 0 1 0 0 0\n") &&
             sym_db_recover_migration(db.c_str()) == SYM_OK && readFile27(db) == origMain &&
             readFile27(db + ".sym") == origSym && !fileExists27(db + ".key") && !fileExists27(journal) &&
             !backupGroupExists27(db);

        // 损坏日志 -> SYM_ERR_MIGRATION，不误删旧库
        ok = ok && writeFile27(journal, "BROKEN_JOURNAL_DATA") &&
             sym_db_recover_migration(db.c_str()) == SYM_ERR_MIGRATION && readFile27(db) == origMain;
        std::remove(journal.c_str());

        ok = ok && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK && scalar27(h, "SELECT v FROM t") == "RECOVER_ME";
        sym_db_close(h);
        h = nullptr;

        if (ok) {
            test_pass("27k: journal/backup recovery for prepared/installed/installed states");
            (*passed)++;
        } else {
            test_fail("27k: migration recovery failed");
            (*failed)++;
        }
    }

    // ---------- 27l: 大字段多行迁移 + 明文内存清理路径 ----------
    {
        std::string db = dbPath("test_27_l");
        SymphonyDB *h = nullptr;
        bool ok = sym_db_create_unencrypted(db.c_str(), &h) == SYM_OK && h != nullptr &&
                  exec27(h, "CREATE TABLE large_t (id INTEGER PRIMARY KEY, label TEXT, secret TEXT)");
        std::vector<std::string> expected;
        if (ok) {
            for (int i = 0; i < 4 && ok; ++i) {
                std::string val = "LARGE_SECRET_27_" + std::to_string(i) + "_";
                val.append(2048, (char)('A' + i));
                expected.push_back(val);
                std::string idStr = std::to_string(i + 1);
                std::string label = "lbl_" + std::to_string(i);
                const char *params[3] = {idStr.c_str(), label.c_str(), val.c_str()};
                ok = sym_db_exec_params(h, "INSERT INTO large_t VALUES (?,?,?)", params, 3) == SYM_OK;
            }
            sym_db_close(h);
            h = nullptr;
        }
        SymColCryptoConfig col = plainCol27("large_t", "secret");
        SymMigrationConfig m = baseMig27(db);
        m.target_mode = SYM_MODE_COLUMN;
        m.target_columns = &col;
        m.target_column_count = 1;
        m.target_column_password = COL_PW;
        m.target_column_password_len = (int)strlen(COL_PW);
        m.target_kdf_iterations = 1000;
        ok = ok && migErr27(&m) == SYM_OK;
        std::string raw = readFile27(db);
        ok = ok && !containsText27(raw, "LARGE_SECRET_27_");
        std::vector<unsigned char> root;
        ok = ok && getColKey27(db, COL_PW, root);
        SymEncryptConfig autoCfg = {};
        autoCfg.mode = SYM_MODE_WHOLE_DB;
        ok = ok && sym_db_open_with_config(db.c_str(), &autoCfg, &h) == SYM_OK && h != nullptr;
        for (int i = 0; i < 4 && ok; ++i) {
            std::string ct = scalar27(h, "SELECT secret FROM large_t WHERE id=" + std::to_string(i + 1));
            ok = ok && !ct.empty() && readColKey27("large_t", "secret", ct, root.data(), expected[(size_t)i]);
        }
        sym_db_close(h);
        h = nullptr;
        m = baseMig27(db);
        m.source_column_password = COL_PW;
        m.source_column_password_len = (int)strlen(COL_PW);
        m.target_mode = SYM_MODE_NONE;
        ok = ok && migErr27(&m) == SYM_OK && sym_db_open_unencrypted(db.c_str(), &h) == SYM_OK && h != nullptr;
        for (int i = 0; i < 4 && ok; ++i) {
            ok = ok &&
                 scalar27(h, "SELECT secret FROM large_t WHERE id=" + std::to_string(i + 1)) == expected[(size_t)i];
        }
        sym_db_close(h);
        h = nullptr;
        if (ok) {
            test_pass("27l: large multi-row column migration + plaintext buffer cleanup paths");
            (*passed)++;
        } else {
            test_fail("27l: large-field migration / cleanup regression failed");
            (*failed)++;
        }
        cleanupDb27(db);
    }

    for (const char *n : names)
        cleanup27(n);
    std::error_code ec;
    std::filesystem::remove_all(TEST_DIR + "/rsa_mig27", ec);
    return *failed;
}
