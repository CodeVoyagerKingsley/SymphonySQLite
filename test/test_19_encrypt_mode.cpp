//
// SymphonySQLite 测试：test_19_encrypt_mode.cpp
// 来源：ADR-013 / plans/09-ENCRYPT-MODE-REVISED.md
// 覆盖 .sym sidecar、sym_db_create_with_config/open_ex、_sym_enc_meta 与错误码 8~12
//

#include "SymphonySQLite.h"
#include "test_common.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <fstream>

static bool symFileExists(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    return f.good();
}

static bool patchSymByte(const std::string &path, size_t offset, unsigned char value) {
    FILE *f = fopen(path.c_str(), "r+b");
    if (!f) return false;
    if (fseek(f, (long)offset, SEEK_SET) != 0) { fclose(f); return false; }
    int rc = fputc(value, f);
    fclose(f);
    return rc != EOF;
}

static bool flipSymByte(const std::string &path, size_t offset) {
    FILE *f = fopen(path.c_str(), "r+b");
    if (!f) return false;
    if (fseek(f, (long)offset, SEEK_SET) != 0) { fclose(f); return false; }
    int b = fgetc(f);
    if (b == EOF) { fclose(f); return false; }
    fseek(f, (long)offset, SEEK_SET);
    int rc = fputc((b ^ 0xFF), f);
    fclose(f);
    return rc != EOF;
}

int run_test_19_encrypt_mode(int *passed, int *failed) {
    const char *dbName = "test_19_encrypt_mode";
    const char *masterKey = "0123456789abcdef0123456789abcdef";
    const char *wrongKey = "fedcba9876543210fedcba9876543210";
    test_cleanupFile(dbName);

    std::string db = dbPath(dbName);
    std::string symPath = db + ".sym";
    SymEncryptConfig cfg = {};
    cfg.mode = SYM_MODE_WHOLE_DB;
    cfg.master_key = masterKey;
    cfg.master_key_len = 32;

    // 19a: create_ex + .sym + get_encrypt_mode + open_ex
    SymphonyDB *handle = nullptr;
    SymphonyError err = sym_db_create_with_config(db.c_str(), &cfg, 0, &handle);
    if (err == SYM_OK && symFileExists(symPath) &&
        sym_db_get_encrypt_mode(handle) == SYM_MODE_WHOLE_DB) {
        sym_db_close(handle);
        handle = nullptr;
        err = sym_db_open_with_config(db.c_str(), &cfg, &handle);
        if (err == SYM_OK && handle) {
            test_pass("19a: create_ex/open_ex WHOLE_DB with .sym sidecar");
            (*passed)++;
            sym_db_close(handle);
            handle = nullptr;
        } else {
            std::printf("  Error code: %d\n", (int)err);
            test_fail("19a: open_ex failed");
            (*failed)++;
        }
    } else {
        std::printf("  Error code: %d\n", (int)err);
        test_fail("19a: create_ex failed or .sym missing");
        (*failed)++;
        if (handle) sym_db_close(handle);
    }

    // 19b: 错误主密钥 -> SYM_ERR_KEY_MISMATCH (10)
    SymEncryptConfig badCfg = cfg;
    badCfg.master_key = wrongKey;
    err = sym_db_open_with_config(db.c_str(), &badCfg, &handle);
    if (err == SYM_ERR_KEY_MISMATCH) {
        test_pass("19b: wrong master key rejected with SYM_ERR_KEY_MISMATCH");
        (*passed)++;
    } else {
        std::printf("  Error code: %d\n", (int)err);
        test_fail("19b: wrong key not rejected correctly");
        (*failed)++;
        if (handle) sym_db_close(handle);
    }

    // 19c: 模式不匹配 -> SYM_ERR_MODE_MISMATCH (11)
    SymEncryptConfig mismatchCfg = cfg;
    mismatchCfg.mode = SYM_MODE_COLUMN;
    err = sym_db_open_with_config(db.c_str(), &mismatchCfg, &handle);
    if (err == SYM_ERR_MODE_MISMATCH) {
        test_pass("19c: mode mismatch rejected with SYM_ERR_MODE_MISMATCH");
        (*passed)++;
    } else {
        std::printf("  Error code: %d\n", (int)err);
        test_fail("19c: mode mismatch not rejected");
        (*failed)++;
        if (handle) sym_db_close(handle);
    }

    // 19d: 版本过高 -> SYM_ERR_VERSION_TOO_NEW (9)
    if (patchSymByte(symPath, 8, 99)) {
        err = sym_db_open_with_config(db.c_str(), &cfg, &handle);
        if (err == SYM_ERR_VERSION_TOO_NEW) {
            test_pass("19d: future .sym version rejected");
            (*passed)++;
        } else {
            std::printf("  Error code: %d\n", (int)err);
            test_fail("19d: future version not rejected");
            (*failed)++;
        }
        patchSymByte(symPath, 8, 1);
    } else {
        test_fail("19d: cannot patch .sym version");
        (*failed)++;
    }

    // 19e: 魔数损坏 -> SYM_ERR_NOT_SYMPHONY_DB (8)
    if (patchSymByte(symPath, 0, 'X')) {
        err = sym_db_open_with_config(db.c_str(), &cfg, &handle);
        if (err == SYM_ERR_NOT_SYMPHONY_DB) {
            test_pass("19e: invalid .sym magic rejected");
            (*passed)++;
        } else {
            std::printf("  Error code: %d\n", (int)err);
            test_fail("19e: invalid magic not rejected");
            (*failed)++;
        }
        patchSymByte(symPath, 0, 'S');
    } else {
        test_fail("19e: cannot patch .sym magic");
        (*failed)++;
    }

    // 19f: HMAC 损坏 -> SYM_ERR_METADATA (12)
    {
        std::ifstream in(symPath, std::ios::binary | std::ios::ate);
        std::streamsize sz = in.tellg();
        in.close();
        if (sz > 32 && flipSymByte(symPath, (size_t)sz - 1)) {
            err = sym_db_open_with_config(db.c_str(), &cfg, &handle);
            if (err == SYM_ERR_METADATA) {
                test_pass("19f: tampered .sym HMAC rejected");
                (*passed)++;
            } else {
                std::printf("  Error code: %d\n", (int)err);
                test_fail("19f: tampered HMAC not rejected");
                (*failed)++;
            }
        } else {
            test_fail("19f: cannot patch .sym HMAC");
            (*failed)++;
        }
    }

    // 19g: HYBRID 模式 + _sym_enc_meta 列/表元数据 + 多版本轮换
    test_cleanupFile(dbName);
    SymEncryptConfig hybridCfg = cfg;
    hybridCfg.mode = SYM_MODE_HYBRID;
    err = sym_db_create_with_config(db.c_str(), &hybridCfg, 0, &handle);
    if (err == SYM_OK && sym_db_get_encrypt_mode(handle) == SYM_MODE_HYBRID) {
        sym_db_set_encrypted_column(handle, "users", "password", 1, 2, nullptr);
        sym_db_set_encrypted_column(handle, "users", "password", 2, 2, nullptr);
        sym_db_set_encrypted_column(handle, "audit_log", nullptr, 1, 1, nullptr);
        SymEncryptedColumnInfo *cols = nullptr;
        size_t count = 0;
        int n = sym_db_list_encrypted_columns(handle, &cols, &count);
        int tableEntries = 0, passwordVersions = 0;
        if (cols) {
            for (size_t i = 0; i < count; i++) {
                if (cols[i].column_name == nullptr) tableEntries++;
                else if (std::strcmp(cols[i].column_name, "password") == 0 &&
                         (cols[i].key_version == 1 || cols[i].key_version == 2)) {
                    passwordVersions++;
                }
            }
        }
        if (n == 3 && count == 3 && tableEntries == 1 && passwordVersions == 2) {
            test_pass("19g: _sym_enc_meta column/table metadata + key rotation");
            (*passed)++;
        } else {
            std::printf("  List count=%d, tableEntries=%d, passwordVersions=%d\n",
                        n, tableEntries, passwordVersions);
            test_fail("19g: _sym_enc_meta enumeration incorrect");
            (*failed)++;
        }
        sym_free_encrypted_columns(cols, count);
        sym_db_close(handle);
        handle = nullptr;
    } else {
        std::printf("  Error code: %d\n", (int)err);
        test_fail("19g: HYBRID create_ex failed");
        (*failed)++;
        if (handle) sym_db_close(handle);
    }

    // 19h: 旧库无 .sym，按 MODE_WHOLE_DB 兼容打开
    test_cleanupFile(dbName);
    err = sym_db_open(db.c_str(), masterKey, 32, &handle);
    if (err == SYM_OK && handle) {
        sym_db_close(handle);
        handle = nullptr;
        err = sym_db_open_with_config(db.c_str(), &cfg, &handle);
        if (err == SYM_OK && handle && sym_db_get_encrypt_mode(handle) == SYM_MODE_WHOLE_DB) {
            test_pass("19h: legacy DB without .sym falls back to MODE_WHOLE_DB");
            (*passed)++;
        } else {
            std::printf("  Error code: %d\n", (int)err);
            test_fail("19h: legacy DB fallback failed");
            (*failed)++;
        }
        if (handle) sym_db_close(handle);
    } else {
        test_fail("19h: cannot create legacy DB");
        (*failed)++;
    }

    // 19i: key_mode=2 (内置 RSA) 的 .sym 打开，不传 master_key
    test_cleanupFile(dbName);
    SymEncryptConfig builtinCfg = {};
    builtinCfg.mode = SYM_MODE_WHOLE_DB;
    err = sym_db_create_with_config(db.c_str(), &builtinCfg, 2, &handle);
    if (err == SYM_OK && handle) {
        sym_db_close(handle);
        handle = nullptr;
        err = sym_db_open_with_config(db.c_str(), &builtinCfg, &handle);
        if (err == SYM_OK && handle) {
            test_pass("19i: builtin RSA keyMode sidecar open");
            (*passed)++;
        } else {
            std::printf("  Error code: %d\n", (int)err);
            test_fail("19i: builtin keyMode open_ex failed");
            (*failed)++;
        }
        if (handle) sym_db_close(handle);
    } else {
        std::printf("  Error code: %d\n", (int)err);
        test_fail("19i: builtin keyMode create_ex failed");
        (*failed)++;
        if (handle) sym_db_close(handle);
    }

    test_cleanupFile(dbName);
    return *failed;
}
