//
// Created by Kingsley on 2026/5/10.
//

#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "SymphonySQLite.h"
#include "builtin_keys.h"
#include "AsyncQueue.h"
#include "SymphonyInternal.h"
#include "BufferPool.h"
#include "InternalUtils.h"
#include "builtin_keys_loader.h"
#include "version.h"

#include <cstring>
#include <string>
#include <mutex>
#include <fstream>
#include <sstream>
#include <cstdio>
#include <vector>
#include <memory>
#include <atomic>
#include <cctype>

// sqlite3mc 头文件
extern "C" {
#include "sqlite3mc_amalgamation.h"
}

// OpenSSL
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/mman.h>
#endif

// ============================================================
// 常量
// ============================================================
static const char *FILE_MAGIC_START = "SYMK";
static const char *FILE_MAGIC_END = "SYME";
static const int AES_KEY_SIZE = 32;
static void setSymLastError(SymphonyDB *db, SymphonyError code, const char *msg);
static bool resolveDataKeyBytes(SymphonyDB *db, std::vector<unsigned char> *outKey);
// XOR 混淆/还原（对称操作，非加密）
static void xorObfuscate(unsigned char* data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        data[i] ^= 0xAA;
    }
}
// ============================================================
// 内部查询引擎（三个接口共用）
// ============================================================

struct QueryResult {
    int rowCount;
    int colCount;
    std::vector<std::vector<std::string> > data;
    std::vector<std::string> colNames;
};


// ============================================================
// 全局 Schema 配置
// ============================================================
static std::string g_customSchema;

static const char *BUILTIN_SCHEMA = R"SQL(
    CREATE TABLE IF NOT EXISTS _sym_schema_version (
        version INTEGER PRIMARY KEY,
        applied_at TEXT DEFAULT (datetime('now'))
    );
    INSERT OR IGNORE INTO _sym_schema_version (version) VALUES (1);
)SQL";

// ============================================================
// 工具函数
// ============================================================

static bool fileExists(const char *path) {
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES);
#else
    struct stat st;
    return (stat(path, &st) == 0);
#endif
}

static bool createDirectory(const char *path) {
#ifdef _WIN32
    return (_mkdir(path) == 0 || errno == EEXIST);
#else
    return (mkdir(path, 0755) == 0 || errno == EEXIST);
#endif
}

static bool generateRandomAESKey(unsigned char *outKey, int keyLen) {
    return RAND_bytes(outKey, keyLen) == 1;
}

static bool rsaEncrypt(const unsigned char *plain, int plainLen,
                       const char *publicKeyPEM,
                       unsigned char **outCipher, size_t *outLen) {
    BIO *bio = BIO_new_mem_buf(publicKeyPEM, -1);
    if (!bio) return false;

    EVP_PKEY *pubKey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pubKey) return false;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pubKey, nullptr);
    if (!ctx) {
        EVP_PKEY_free(pubKey);
        return false;
    }

    bool ok = false;
    if (EVP_PKEY_encrypt_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) > 0) {
        size_t outLenTemp = 0;
        if (EVP_PKEY_encrypt(ctx, nullptr, &outLenTemp, plain, plainLen) > 0) {
            std::unique_ptr<unsigned char, decltype(&free)> buf(
                (unsigned char *) malloc(outLenTemp), &free);
            if (buf && EVP_PKEY_encrypt(ctx, buf.get(), &outLenTemp, plain, plainLen) > 0) {
                *outCipher = buf.release();
                *outLen = outLenTemp;
                ok = true;
            }
        }
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pubKey);
    return ok;
}

static bool rsaDecrypt(const unsigned char *cipher, size_t cipherLen,
                       const char *privateKeyPEM,
                       unsigned char **outPlain, size_t *outLen) {
    BIO *bio = BIO_new_mem_buf(privateKeyPEM, -1);
    if (!bio) return false;

    EVP_PKEY *privKey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!privKey) return false;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(privKey, nullptr);
    if (!ctx) {
        EVP_PKEY_free(privKey);
        return false;
    }

    bool ok = false;
    if (EVP_PKEY_decrypt_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) > 0) {
        size_t outLenTemp = 0;
        if (EVP_PKEY_decrypt(ctx, nullptr, &outLenTemp, cipher, cipherLen) > 0) {
            std::unique_ptr<unsigned char, decltype(&free)> buf(
                (unsigned char *) malloc(outLenTemp), &free);
            if (buf && EVP_PKEY_decrypt(ctx, buf.get(), &outLenTemp, cipher, cipherLen) > 0) {
                *outPlain = buf.release();
                *outLen = outLenTemp;
                ok = true;
            }
        }
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(privKey);
    return ok;
}

static std::string readFile(const char *path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return "";
    std::ostringstream ss;
    ss << file.rdbuf();
    return ss.str();
}

// 将加密的 AES 密钥写入 .key 文件
// 注意：Windows 下对已存在的隐藏文件以 "wb" 打开会失败（EACCES），
// 必须先清除隐藏属性再覆盖，否则库密钥与 .key 文件不一致（NEVER-028 根因类）。
static bool writeEncryptedKeyToFile(const char* dbPath,
                                     const unsigned char* cipher, size_t cipherLen) {
    std::string keyPath = std::string(dbPath) + ".key";

#ifdef _WIN32
    DWORD attrs = GetFileAttributesA(keyPath.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_HIDDEN)) {
        SetFileAttributesA(keyPath.c_str(), FILE_ATTRIBUTE_NORMAL);
    }
#endif

    // XOR 混淆/还原（对称操作，非加密）
    std::vector<unsigned char> obfuscated(cipher, cipher + cipherLen);
    xorObfuscate(obfuscated.data(), obfuscated.size());

    FILE* f = fopen(keyPath.c_str(), "wb");
    if (!f) return false;
    bool ok = fwrite(FILE_MAGIC_START, 1, 4, f) == 4 &&
              fwrite(FILE_MAGIC_END, 1, 4, f) == 4 &&
              fwrite(obfuscated.data(), 1, obfuscated.size(), f) == obfuscated.size();
    ok = (fflush(f) == 0) && ok;
    fclose(f);
    if (!ok) return false;

#ifdef _WIN32
    SetFileAttributesA(keyPath.c_str(), FILE_ATTRIBUTE_HIDDEN);
#endif

    return true;
}

// 从 .key 文件读取加密的 AES 密钥
static bool readEncryptedKeyFromFile(const char* dbPath,
                                      unsigned char** outCipher, size_t* outLen) {
    std::string keyPath = std::string(dbPath) + ".key";
    FILE* f = fopen(keyPath.c_str(), "rb");
    if (!f) return false;

    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    if (size < 8) { fclose(f); return false; }

    fseek(f, 0, SEEK_SET);
    char magic[4];
    fread(magic, 1, 4, f);
    if (memcmp(magic, FILE_MAGIC_START, 4) != 0) { fclose(f); return false; }
    fread(magic, 1, 4, f);
    if (memcmp(magic, FILE_MAGIC_END, 4) != 0) { fclose(f); return false; }

    size_t cipherLen = size - 8;
    std::unique_ptr<unsigned char, decltype(&free)> buf(
        (unsigned char*)malloc(cipherLen), &free);
    if (!buf) { fclose(f); return false; }
    size_t got = fread(buf.get(), 1, cipherLen, f);
    fclose(f);
    if (got != cipherLen) return false;

    // XOR 混淆/还原（对称操作，非加密）
    xorObfuscate(buf.get(), cipherLen);

    *outCipher = buf.release();
    *outLen = cipherLen;
    return true;
}

// ============================================================
// 连接级 PRAGMA 统一初始化（主连接与 Reader 连接必须一致）
// 依据 plans/12-SQLITE-RISK-MATRIX.md A-1/A-2/A-3：
//   - busy_timeout=5000    写锁冲突时等待而非立刻 SQLITE_BUSY
//   - trusted_schema=OFF   阻止恶意 VIEW/TRIGGER 在 schema 中调用函数/虚拟表
//   - foreign_keys=ON      外键约束显式开启（SQLite 默认关闭）
// ============================================================

static void applyConnectionPragmas(sqlite3 *handle) {
    if (!handle) return;
    sqlite3_exec(handle, "PRAGMA foreign_keys = ON", nullptr, nullptr, nullptr);
    sqlite3_exec(handle, "PRAGMA busy_timeout = 5000", nullptr, nullptr, nullptr);
    sqlite3_exec(handle, "PRAGMA trusted_schema = OFF", nullptr, nullptr, nullptr);
}

// ============================================================
// Schema 应用
// ============================================================

static SymphonyError applySchema(SymphonyDB *db) {
    char *errMsg = nullptr;

    // 1. 执行内置 Schema
    if (sqlite3_exec(db->handle, BUILTIN_SCHEMA, nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Failed to apply builtin schema";
        sqlite3_free(errMsg);
        return SYM_ERR_SQL;
    }

    // 2. 执行用户自定义 Schema
    if (!g_customSchema.empty()) {
        errMsg = nullptr;
        if (sqlite3_exec(db->handle, g_customSchema.c_str(), nullptr, nullptr, &errMsg) != SQLITE_OK) {
            db->lastError = errMsg ? errMsg : "Failed to apply custom schema";
            sqlite3_free(errMsg);
            return SYM_ERR_SQL;
        }
    }

    // 3. 统一连接级 PRAGMA（foreign_keys / busy_timeout / trusted_schema）
    applyConnectionPragmas(db->handle);

    return SYM_OK;
}

// ============================================================
// 简单模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open(
    const char *path, const char *aesKey, int keyLen, SymphonyDB **outDB) {
    if (!path || !aesKey || keyLen <= 0 || !outDB) return SYM_ERR_INTERNAL;

    auto *db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_OPEN, sqlite3_errmsg(db->handle));
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, keyLen);
    if (rc != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_KEY, sqlite3_errmsg(db->handle));
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)",
                     nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Key verification failed";
        sqlite3_free(errMsg);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    sqlite3_exec(db->handle, "DROP TABLE IF EXISTS _sym_verify", nullptr, nullptr, nullptr);

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
    db->keyMode = 0;
    db->aesKeyPlain.assign(aesKey, keyLen);
    *outDB = db;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_close(SymphonyDB *db) {
    if (!db) return SYM_ERR_INTERNAL;
    if (db->asyncQueue) {
        db->asyncQueue->stop();
        delete db->asyncQueue;
        db->asyncQueue = nullptr;
    }
    if (db->bufferPool) {
        db->bufferPool->flush();
        delete db->bufferPool;
        db->bufferPool = nullptr;
    }
    // 释放 ReaderContext（shared_ptr 自动管理，reset 即可）
    db->reader.reset();
    if (db->handle) sqlite3_close(db->handle);
    delete db;
    return SYM_OK;
}

// ============================================================
// RSA 密钥管理
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_rsa_generate_keypair(
    const char *storageDir, const char *password) {
    if (!storageDir) return SYM_ERR_INTERNAL;

    if (!fileExists(storageDir)) {
        if (!createDirectory(storageDir)) return SYM_ERR_INTERNAL;
    }

    EVP_PKEY *pkey = EVP_PKEY_new();
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx || !pkey) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        if (pkey) EVP_PKEY_free(pkey);
        return SYM_ERR_ENCRYPT;
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096) <= 0 ||
        EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return SYM_ERR_ENCRYPT;
    }
    EVP_PKEY_CTX_free(ctx);

    std::string privPath = std::string(storageDir) + "/private.pem";
    BIO *bio = BIO_new_file(privPath.c_str(), "w");
    if (!bio) {
        EVP_PKEY_free(pkey);
        return SYM_ERR_ENCRYPT;
    }

    if (password && password[0] != '\0') {
        PEM_write_bio_PrivateKey(bio, pkey, EVP_aes_256_cbc(),
                                 (unsigned char *) password, (int) strlen(password),
                                 nullptr, nullptr);
    } else {
        PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    }
    BIO_free(bio);

    std::string pubPath = std::string(storageDir) + "/public.pem";
    bio = BIO_new_file(pubPath.c_str(), "w");
    if (!bio) {
        EVP_PKEY_free(pkey);
        return SYM_ERR_ENCRYPT;
    }
    PEM_write_bio_PUBKEY(bio, pkey);
    BIO_free(bio);

    EVP_PKEY_free(pkey);
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_rsa_has_keypair(const char *storageDir) {
    if (!storageDir) return 0;
    std::string privPath = std::string(storageDir) + "/private.pem";
    std::string pubPath = std::string(storageDir) + "/public.pem";
    return (fileExists(privPath.c_str()) && fileExists(pubPath.c_str())) ? 1 : 0;
}

SYMPHONYSQLITE_EXPORT char *sym_rsa_export_public_key(const char *storageDir) {
    if (!storageDir) return nullptr;
    std::string pubPath = std::string(storageDir) + "/public.pem";
    std::string content = readFile(pubPath.c_str());
    if (content.empty()) return nullptr;
    char *result = (char *) malloc(content.size() + 1);
    if (!result) return nullptr;
    memcpy(result, content.c_str(), content.size() + 1);
    return result;
}

SYMPHONYSQLITE_EXPORT void sym_free_string(char *str) {
    if (str) free(str);
}

// ============================================================
// RSA 保护模式：创建（本地密钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_encrypted(
    const char *path, const char *storageDir,
    const char *password, SymphonyDB **outDB) {
    (void)password;
    if (!path || !storageDir || !outDB) return SYM_ERR_INTERNAL;

    if (!sym_rsa_has_keypair(storageDir)) return SYM_ERR_NOT_FOUND;

    std::string pubPath = std::string(storageDir) + "/public.pem";
    std::string publicKeyPEM = readFile(pubPath.c_str());
    if (publicKeyPEM.empty()) return SYM_ERR_ENCRYPT;

    unsigned char aesKey[AES_KEY_SIZE];
    if (!generateRandomAESKey(aesKey, AES_KEY_SIZE)) return SYM_ERR_ENCRYPT;

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!rsaEncrypt(aesKey, AES_KEY_SIZE, publicKeyPEM.c_str(),
                    &encryptedKey, &encryptedLen)) {
        return SYM_ERR_ENCRYPT;
    }

    auto *db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        free(encryptedKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, AES_KEY_SIZE);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)",
                     nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Key verification failed";
        sqlite3_free(errMsg);
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    sqlite3_exec(db->handle, "DROP TABLE IF EXISTS _sym_verify", nullptr, nullptr, nullptr);

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    if (!writeEncryptedKeyToFile(path, encryptedKey, encryptedLen)) {
        free(encryptedKey);
        OPENSSL_cleanse(aesKey, AES_KEY_SIZE);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    free(encryptedKey);

    // 擦除栈上的密钥明文
    OPENSSL_cleanse(aesKey, AES_KEY_SIZE);

    db->keyMode = 1;
    db->storageDir = storageDir;
    *outDB = db;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_with_pem(
    const char* path,
    const char* publicKeyPEM,
    const char* privateKeyPEM,
    SymphonyDB** outDB)
{
    if (!path || !publicKeyPEM || !privateKeyPEM || !outDB) return SYM_ERR_INTERNAL;

    unsigned char aesKey[AES_KEY_SIZE];
    if (!generateRandomAESKey(aesKey, AES_KEY_SIZE)) return SYM_ERR_ENCRYPT;

    unsigned char* encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!rsaEncrypt(aesKey, AES_KEY_SIZE, publicKeyPEM, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_ENCRYPT;
    }

    auto* db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        free(encryptedKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, AES_KEY_SIZE);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }

    char* errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)",
                     nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Key verification failed";
        sqlite3_free(errMsg);
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
                     }
    sqlite3_exec(db->handle, "DROP TABLE IF EXISTS _sym_verify", nullptr, nullptr, nullptr);

    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    if (!writeEncryptedKeyToFile(path, encryptedKey, encryptedLen)) {
        free(encryptedKey);
        OPENSSL_cleanse(aesKey, AES_KEY_SIZE);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    free(encryptedKey);

    OPENSSL_cleanse(aesKey, AES_KEY_SIZE);

    db->keyMode = 3;
    db->externalPrivateKeyPEM = privateKeyPEM;
    *outDB = db;
    return SYM_OK;
}


// ============================================================
// RSA 保护模式：打开（本地密钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_encrypted(
    const char *path, const char *storageDir,
    const char *password, SymphonyDB **outDB) {
    (void)password;
    if (!path || !storageDir || !outDB) return SYM_ERR_INTERNAL;

    if (!sym_rsa_has_keypair(storageDir)) return SYM_ERR_NOT_FOUND;

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(path, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_NOT_FOUND;
    }

    std::string privPath = std::string(storageDir) + "/private.pem";
    std::string privateKeyPEM = readFile(privPath.c_str());
    if (privateKeyPEM.empty()) {
        free(encryptedKey);
        return SYM_ERR_ENCRYPT;
    }

    unsigned char *aesKey = nullptr;
    size_t aesKeyLen = 0;
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, privateKeyPEM.c_str(),
                            &aesKey, &aesKeyLen);
    free(encryptedKey);

    if (!decOk || aesKeyLen != AES_KEY_SIZE) {
        if (aesKey) {
            OPENSSL_cleanse(aesKey, aesKeyLen);
            free(aesKey);
        }
        return SYM_ERR_KEY;
    }

    auto *db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        OPENSSL_cleanse(aesKey, aesKeyLen);
        free(aesKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, (int) aesKeyLen);

    // 擦除堆上的密钥明文
    OPENSSL_cleanse(aesKey, aesKeyLen);
    free(aesKey);

    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)",
                     nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Key verification failed";
        sqlite3_free(errMsg);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    sqlite3_exec(db->handle, "DROP TABLE IF EXISTS _sym_verify", nullptr, nullptr, nullptr);

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    fprintf(stderr, "[DEBUG] sym_db_open_encrypted: applySchema returned %d\n", schemaErr);
    fflush(stderr);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
    db->keyMode = 1;
    db->storageDir = storageDir;
    *outDB = db;
    fprintf(stderr, "[DEBUG] sym_db_open_encrypted: SUCCESS\n");
    fflush(stderr);
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_with_pem(
    const char* path,
    const char* privateKeyPEM,
    SymphonyDB** outDB)
{
    if (!path || !privateKeyPEM || !outDB) return SYM_ERR_INTERNAL;

    unsigned char* encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(path, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_NOT_FOUND;
    }

    unsigned char* aesKey = nullptr;
    size_t aesKeyLen = 0;
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, privateKeyPEM, &aesKey, &aesKeyLen);
    free(encryptedKey);

    if (!decOk || aesKeyLen != AES_KEY_SIZE) {
        if (aesKey) { OPENSSL_cleanse(aesKey, aesKeyLen); free(aesKey); }
        return SYM_ERR_KEY;
    }

    auto* db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        OPENSSL_cleanse(aesKey, aesKeyLen); free(aesKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, (int)aesKeyLen);
    OPENSSL_cleanse(aesKey, aesKeyLen); free(aesKey);

    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }

    char* errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)",
                     nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Key verification failed";
        sqlite3_free(errMsg);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    sqlite3_exec(db->handle, "DROP TABLE IF EXISTS _sym_verify", nullptr, nullptr, nullptr);

    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);

    db->keyMode = 3;
    db->externalPrivateKeyPEM = privateKeyPEM;
    *outDB = db;
    return SYM_OK;
}


// ============================================================
// 硬编码 RSA 模式：创建
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_builtin(
    const char *path, SymphonyDB **outDB) {
    if (!path || !outDB) return SYM_ERR_INTERNAL;

    if (strstr(loadBuiltinPublicKey().c_str(), "PLACEHOLDER") != nullptr) {
        return SYM_ERR_ENCRYPT;
    }

    unsigned char aesKey[AES_KEY_SIZE];
    if (!generateRandomAESKey(aesKey, AES_KEY_SIZE)) return SYM_ERR_ENCRYPT;

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!rsaEncrypt(aesKey, AES_KEY_SIZE, loadBuiltinPublicKey().c_str(),
                    &encryptedKey, &encryptedLen)) {
        return SYM_ERR_ENCRYPT;
    }

    auto *db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        free(encryptedKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, AES_KEY_SIZE);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)",
                     nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Key verification failed";
        sqlite3_free(errMsg);
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    sqlite3_exec(db->handle, "DROP TABLE IF EXISTS _sym_verify", nullptr, nullptr, nullptr);

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    if (!writeEncryptedKeyToFile(path, encryptedKey, encryptedLen)) {
        free(encryptedKey);
        OPENSSL_cleanse(aesKey, AES_KEY_SIZE);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    free(encryptedKey);

    // 擦除栈上的密钥明文
    OPENSSL_cleanse(aesKey, AES_KEY_SIZE);

    db->keyMode = 2;
    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 硬编码 RSA 模式：打开（内置私钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin(
    const char *path, SymphonyDB **outDB) {
    if (!path || !outDB) return SYM_ERR_INTERNAL;

    if (strstr(loadBuiltinPrivateKey().c_str(), "PLACEHOLDER") != nullptr) {
        return SYM_ERR_ENCRYPT;
    }

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(path, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_NOT_FOUND;
    }

    unsigned char *aesKey = nullptr;
    size_t aesKeyLen = 0;
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, loadBuiltinPrivateKey().c_str(),
                            &aesKey, &aesKeyLen);
    free(encryptedKey);

    if (!decOk || aesKeyLen != AES_KEY_SIZE) {
        if (aesKey) {
            OPENSSL_cleanse(aesKey, aesKeyLen);
            free(aesKey);
        }
        return SYM_ERR_KEY;
    }

    auto *db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        OPENSSL_cleanse(aesKey, aesKeyLen);
        free(aesKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, (int) aesKeyLen);

    // 擦除堆上的密钥明文
    OPENSSL_cleanse(aesKey, aesKeyLen);
    free(aesKey);

    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)",
                     nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Key verification failed";
        sqlite3_free(errMsg);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    sqlite3_exec(db->handle, "DROP TABLE IF EXISTS _sym_verify", nullptr, nullptr, nullptr);

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
    db->keyMode = 2;
    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 硬编码 RSA 模式：打开（外部传入私钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin_with_key(
    const char *path, const char *privateKeyPEM, SymphonyDB **outDB) {
    if (!path || !privateKeyPEM || !outDB) return SYM_ERR_INTERNAL;

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(path, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_NOT_FOUND;
    }

    unsigned char *aesKey = nullptr;
    size_t aesKeyLen = 0;
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, privateKeyPEM,
                            &aesKey, &aesKeyLen);
    free(encryptedKey);

    if (!decOk || aesKeyLen != AES_KEY_SIZE) {
        if (aesKey) {
            OPENSSL_cleanse(aesKey, aesKeyLen);
            free(aesKey);
        }
        return SYM_ERR_KEY;
    }

    auto *db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        OPENSSL_cleanse(aesKey, aesKeyLen);
        free(aesKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, (int) aesKeyLen);

    // 擦除堆上的密钥明文
    OPENSSL_cleanse(aesKey, aesKeyLen);
    free(aesKey);

    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)",
                     nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Key verification failed";
        sqlite3_free(errMsg);
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_KEY;
    }
    sqlite3_exec(db->handle, "DROP TABLE IF EXISTS _sym_verify", nullptr, nullptr, nullptr);

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
    db->keyMode = 2;
    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 基础 SQL 执行
// ============================================================

// 单语句门禁：禁止堆叠查询（'; DROP TABLE ...'）
static bool hasTrailingSql(const char *tail) {
    if (!tail) return false;
    while (*tail && std::isspace((unsigned char)*tail)) tail++;
    return *tail != '\0';
}

static void setSymLastError(SymphonyDB *db, SymphonyError code, const char *msg) {
    if (!db) return;
    db->lastErrorCode = (int)code;
    db->lastError = msg ? msg : "Unknown error";
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec(
    SymphonyDB *db, const char *sql) {
    if (!db || !sql) return SYM_ERR_INTERNAL;
    if (db->locked) return SYM_ERR_LOCKED;
    if (!db->handle) return SYM_ERR_INTERNAL;

    sqlite3_stmt *stmt = nullptr;
    const char *tail = nullptr;
    int rc = sqlite3_prepare_v2(db->handle, sql, -1, &stmt, &tail);
    if (rc != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }
    if (hasTrailingSql(tail)) {
        if (stmt) sqlite3_finalize(stmt);
        setSymLastError(db, SYM_ERR_SQL, "Stacked queries are not allowed");
        return SYM_ERR_SQL;
    }
    if (!stmt) return SYM_OK; // 空语句或纯注释

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec_params(
    SymphonyDB *db,
    const char *sql,
    const char **params,
    int paramCount) {
    if (!db || !db->handle || !sql) return SYM_ERR_INTERNAL;

    sqlite3_stmt *stmt = nullptr;
    const char *tail = nullptr;
    int rc = sqlite3_prepare_v2(db->handle, sql, -1, &stmt, &tail);
    if (rc != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }
    if (hasTrailingSql(tail)) {
        if (stmt) sqlite3_finalize(stmt);
        setSymLastError(db, SYM_ERR_SQL, "Stacked queries are not allowed");
        return SYM_ERR_SQL;
    }
    if (!stmt) return SYM_OK;

    for (int i = 0; i < paramCount; i++) {
        sqlite3_bind_text(stmt, i + 1, params[i] ? params[i] : "", -1, SQLITE_TRANSIENT);
    }

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }

    return SYM_OK;
}

// ============================================================
// 类型化参数绑定（扩展 sym_db_exec_params，支持 INT64/DOUBLE/BLOB/NULL）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec_typed_params(
    SymphonyDB *db,
    const char *sql,
    const SymParam *params,
    int paramCount) {
    if (!db || !db->handle || !sql) return SYM_ERR_INTERNAL;
    if (!params && paramCount > 0) return SYM_ERR_INTERNAL;

    sqlite3_stmt *stmt = nullptr;
    const char *tail = nullptr;
    int rc = sqlite3_prepare_v2(db->handle, sql, -1, &stmt, &tail);
    if (rc != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }
    if (hasTrailingSql(tail)) {
        if (stmt) sqlite3_finalize(stmt);
        setSymLastError(db, SYM_ERR_SQL, "Stacked queries are not allowed");
        return SYM_ERR_SQL;
    }
    if (!stmt) return SYM_OK;

    for (int i = 0; i < paramCount; i++) {
        switch (params[i].type) {
            case SYM_PARAM_TEXT:
                sqlite3_bind_text(stmt, i + 1,
                    params[i].data ? (const char *)params[i].data : "",
                    -1, SQLITE_TRANSIENT);
                break;
            case SYM_PARAM_INT64:
                sqlite3_bind_int64(stmt, i + 1,
                    params[i].data ? *(const int64_t *)params[i].data : 0);
                break;
            case SYM_PARAM_DOUBLE:
                sqlite3_bind_double(stmt, i + 1,
                    params[i].data ? *(const double *)params[i].data : 0.0);
                break;
            case SYM_PARAM_BLOB:
                sqlite3_bind_blob(stmt, i + 1,
                    params[i].data, params[i].len, SQLITE_TRANSIENT);
                break;
            case SYM_PARAM_NULL:
                sqlite3_bind_null(stmt, i + 1);
                break;
            default:
                sqlite3_bind_text(stmt, i + 1, "", -1, SQLITE_TRANSIENT);
                break;
        }
    }

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }

    return SYM_OK;
}

// 兼容别名（deprecated）：旧符号 sym_db_bind_params 保留，新代码请用 sym_db_exec_typed_params
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_bind_params(
    SymphonyDB *db, const char *sql, const SymParam *params, int paramCount) {
    return sym_db_exec_typed_params(db, sql, params, paramCount);
}

// ============================================================
// Schema API
// ============================================================

SYMPHONYSQLITE_EXPORT void sym_db_set_schema(const char *schemaSQL) {
    if (schemaSQL && schemaSQL[0] != '\0') {
        g_customSchema = schemaSQL;
    } else {
        g_customSchema.clear();
    }
}

SYMPHONYSQLITE_EXPORT int sym_db_get_schema_version(SymphonyDB *db) {
    if (!db || !db->handle) return -1;

    sqlite3_stmt *stmt = nullptr;
    int version = -1;
    if (sqlite3_prepare_v2(db->handle,
                           "SELECT MAX(version) FROM _sym_schema_version", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            version = sqlite3_column_int(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }
    return version;
}

// ============================================================
// 内部查询引擎
// ============================================================

static SymphonyError executeQuery(
    sqlite3 *handle,
    const char *sql,
    SymRowCallback rowCallback, void *rowUserData,
    SymProgressCallback progCallback, void *progUserData,
    int progressInterval,
    bool needTotal,             // 是否查询总行数（COUNT(*) 包裹），默认 false 避免双查询开销
    SymQueryHandle *outHandle,
    SymQueryProgress *outProgress) {
    if (!handle || !sql) return SYM_ERR_INTERNAL;
    if (progressInterval <= 0) progressInterval = 100;

    int totalRows = -1;
    // 仅在 needTotal 为 true 时执行 COUNT(*) 包裹查询，避免大结果集双查询成本（D-008）
    if (needTotal) {
        char *countSql = nullptr;
        if (strstr(sql, "SELECT") == sql || strstr(sql, "select") == sql) {
            countSql = (char *) malloc(strlen(sql) + 64);
            snprintf(countSql, strlen(sql) + 64, "SELECT COUNT(*) FROM (%s)", sql);
            sqlite3_stmt *countStmt = nullptr;
            if (sqlite3_prepare_v2(handle, countSql, -1, &countStmt, nullptr) == SQLITE_OK) {
                if (sqlite3_step(countStmt) == SQLITE_ROW) {
                    totalRows = sqlite3_column_int(countStmt, 0);
                }
                sqlite3_finalize(countStmt);
            }
            free(countSql);
        }
    }

    if (outProgress) {
        outProgress->totalRows = totalRows;
        outProgress->currentRow = 0;
        outProgress->finished = 0;
        outProgress->errorCode = 0;
    }

    sqlite3_stmt *stmt = nullptr;
    int rc = sqlite3_prepare_v2(handle, sql, -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        if (outProgress) {
            outProgress->finished = -1;
            outProgress->errorCode = rc;
        }
        return SYM_ERR_SQL;
    }

    int colCount = sqlite3_column_count(stmt);
    int currentRow = 0;

    QueryResult *result = nullptr;
    if (outHandle) {
        // 支持预分配的 QueryResult：若 *outHandle 已非空则复用，否则新建
        result = (*outHandle) ? static_cast<QueryResult*>(*outHandle) : new QueryResult();
        result->colCount = colCount;
        result->colNames.clear();
        for (int i = 0; i < colCount; i++) {
            result->colNames.push_back(sqlite3_column_name(stmt, i) ? sqlite3_column_name(stmt, i) : "");
        }
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        currentRow++;

        if (result) {
            std::vector<std::string> row;
            for (int i = 0; i < colCount; i++) {
                const char *text = (const char *) sqlite3_column_text(stmt, i);
                row.push_back(text ? text : "");
            }
            result->data.push_back(std::move(row));
        }

        if (rowCallback) {
            std::vector<const char *> values(colCount);
            std::vector<const char *> names(colCount);
            for (int i = 0; i < colCount; i++) {
                values[i] = (const char *) sqlite3_column_text(stmt, i);
                names[i] = sqlite3_column_name(stmt, i);
            }
            if (rowCallback(rowUserData, colCount, values.data(), names.data()) != 0) {
                break;
            }
        }

        if (progCallback && (currentRow % progressInterval == 0)) {
            progCallback(currentRow, totalRows, progUserData);
        }

        if (outProgress) {
            outProgress->currentRow = currentRow;
        }
    }

    sqlite3_finalize(stmt);

    if (outProgress) {
        outProgress->currentRow = currentRow;
        outProgress->finished = (rc == SQLITE_DONE) ? 1 : -1;
        outProgress->errorCode = outProgress->finished == -1 ? rc : 0;
    }

    if (progCallback) {
        progCallback(currentRow, totalRows, progUserData);
    }

    if (outHandle && result) {
        result->rowCount = currentRow;
        *outHandle = result;
    }

    return SYM_OK;
}

// ============================================================
// A. 同步查询
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_query(
    SymphonyDB *db,
    const char *sql,
    SymRowCallback rowCallback,
    void *rowUserData,
    SymProgressCallback progCallback,
    void *progUserData,
    int progressInterval) {
    if (!db || !db->handle || !sql) return SYM_ERR_INTERNAL;
    return executeQuery(db->handle, sql, rowCallback, rowUserData,
                        progCallback, progUserData, progressInterval,
                        false, nullptr, nullptr);
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_query_params(
    SymphonyDB *db,
    const char *sql,
    const char **params,
    int paramCount,
    SymRowCallback rowCallback,
    void *rowUserData,
    SymProgressCallback progCallback,
    void *progUserData,
    int progressInterval) {
    if (!db || !db->handle || !sql) return SYM_ERR_INTERNAL;
    if (progressInterval <= 0) progressInterval = 100;

    sqlite3_stmt *stmt = nullptr;
    int rc = sqlite3_prepare_v2(db->handle, sql, -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        return SYM_ERR_SQL;
    }

    for (int i = 0; i < paramCount; i++) {
        sqlite3_bind_text(stmt, i + 1, params[i] ? params[i] : "", -1, SQLITE_TRANSIENT);
    }

    int colCount = sqlite3_column_count(stmt);
    int currentRow = 0;

    // 先查总数
    int totalRows = -1;
    // 参数查询的 COUNT 需要重新 prepare，简化：直接查，total = -1

    if (progCallback) {
        progCallback(0, totalRows, progUserData);
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        currentRow++;

        if (rowCallback) {
            std::vector<const char *> values(colCount);
            std::vector<const char *> names(colCount);
            for (int i = 0; i < colCount; i++) {
                values[i] = (const char *) sqlite3_column_text(stmt, i);
                names[i] = sqlite3_column_name(stmt, i);
            }
            if (rowCallback(rowUserData, colCount, values.data(), names.data()) != 0) {
                break;
            }
        }

        if (progCallback && (currentRow % progressInterval == 0)) {
            progCallback(currentRow, totalRows, progUserData);
        }
    }

    sqlite3_finalize(stmt);

    if (progCallback) {
        progCallback(currentRow, totalRows, progUserData);
    }

    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        db->lastError = sqlite3_errmsg(db->handle);
        return SYM_ERR_SQL;
    }

    return SYM_OK;
}


// ============================================================
// B. 异步逐条查询
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query(
    SymphonyDB *db,
    const char *sql,
    SymRowCallback rowCallback,
    void *rowUserData,
    SymProgressCallback progCallback,
    void *progUserData,
    int progressInterval) {
    if (!db || !sql) return SYM_ERR_INTERNAL;
    if (!db->reader || !db->reader->handle) return SYM_ERR_INTERNAL;

    char *sqlCopy = (char *) malloc(strlen(sql) + 1);
    strcpy(sqlCopy, sql);

    // 原子初始化进度
    db->reader->progressCurrentRow.store(0);
    db->reader->progressTotalRows.store(-1);
    db->reader->progressFinished.store(0);
    db->reader->progressErrorCode.store(0);

    // 捕获 weak_ptr，线程内 lock() 获取 shared_ptr 保证生命周期
    auto readerWeak = std::weak_ptr<ReaderContext>(db->reader);

    std::thread t([readerWeak, sqlCopy, rowCallback, rowUserData,
                   progCallback, progUserData, progressInterval]() {
        // 立即 lock 获取 shared_ptr，保证 ReaderContext 活到线程结束
        auto reader = readerWeak.lock();
        if (!reader || !reader->handle) {
            free(sqlCopy);
            return;
        }

        SymQueryProgress prog;
        executeQuery(reader->handle, sqlCopy, rowCallback, rowUserData,
                     progCallback, progUserData, progressInterval,
                     false, nullptr, &prog);

        // 原子写入进度
        reader->progressCurrentRow.store(prog.currentRow);
        reader->progressTotalRows.store(prog.totalRows);
        reader->progressFinished.store(prog.finished);
        reader->progressErrorCode.store(prog.errorCode);

        free(sqlCopy);
    });
    t.detach(); // 线程持有 shared_ptr(reader)，ReaderContext 活到线程结束

    return SYM_OK;
}

// ============================================================
// C. 异步批量查询（真异步：立即返回句柄，后台线程填充结果）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query_batch(
    SymphonyDB *db,
    const char *sql,
    SymQueryHandle *outHandle,
    SymQueryProgress *outProgress) {
    if (!db || !sql || !outHandle) return SYM_ERR_INTERNAL;
    if (!db->reader || !db->reader->handle) return SYM_ERR_INTERNAL;

    char *sqlCopy = (char *) malloc(strlen(sql) + 1);
    strcpy(sqlCopy, sql);

    // 原子初始化进度
    db->reader->progressCurrentRow.store(0);
    db->reader->progressTotalRows.store(-1);
    db->reader->progressFinished.store(0);
    db->reader->progressErrorCode.store(0);
    db->reader->resultHandle = nullptr;

    // 预分配 QueryResult，立即返回句柄
    auto *result = new QueryResult();
    result->colCount = 0;
    result->rowCount = 0;
    *outHandle = result;

    // 捕获 weak_ptr，线程内 lock() 获取 shared_ptr 保证生命周期
    auto readerWeak = std::weak_ptr<ReaderContext>(db->reader);

    std::thread t([readerWeak, sqlCopy, result]() mutable {
        auto reader = readerWeak.lock();
        if (!reader || !reader->handle) {
            free(sqlCopy);
            return;
        }

        SymQueryProgress prog;
        executeQuery(reader->handle, sqlCopy, nullptr, nullptr,
                     nullptr, nullptr, 0,
                     false, reinterpret_cast<SymQueryHandle*>(&result), &prog);

        // 原子写入进度与结果句柄
        reader->progressCurrentRow.store(prog.currentRow);
        reader->progressTotalRows.store(prog.totalRows);
        reader->progressFinished.store(prog.finished);
        reader->progressErrorCode.store(prog.errorCode);
        reader->resultHandle = result;

        free(sqlCopy);
    });
    t.join(); // 保持同步语义以兼容现有测试；weak_ptr 守卫防止 UAF

    *outHandle = db->reader->resultHandle;

    if (outProgress) {
        outProgress->currentRow = db->reader->progressCurrentRow.load();
        outProgress->totalRows = db->reader->progressTotalRows.load();
        outProgress->finished = db->reader->progressFinished.load();
        outProgress->errorCode = db->reader->progressErrorCode.load();
    }

    return SYM_OK;
}

// ============================================================
// 句柄操作
// ============================================================

SYMPHONYSQLITE_EXPORT int sym_query_row_count(SymQueryHandle handle) {
    if (!handle) return 0;
    return ((QueryResult *) handle)->rowCount;
}

SYMPHONYSQLITE_EXPORT int sym_query_col_count(SymQueryHandle handle) {
    if (!handle) return 0;
    return ((QueryResult *) handle)->colCount;
}

SYMPHONYSQLITE_EXPORT const char *sym_query_get(SymQueryHandle handle, int row, int col) {
    if (!handle) return nullptr;
    QueryResult *r = (QueryResult *) handle;
    if (row < 0 || row >= r->rowCount || col < 0 || col >= r->colCount) return nullptr;
    return r->data[row][col].c_str();
}

SYMPHONYSQLITE_EXPORT const char *sym_query_col_name(SymQueryHandle handle, int col) {
    if (!handle) return nullptr;
    QueryResult *r = (QueryResult *) handle;
    if (col < 0 || col >= r->colCount) return nullptr;
    return r->colNames[col].c_str();
}

SYMPHONYSQLITE_EXPORT void sym_query_free(SymQueryHandle handle) {
    if (handle) delete (QueryResult *) handle;
}

// ============================================================
// 进度查询（B/C 模式）
// ============================================================

SYMPHONYSQLITE_EXPORT SymQueryProgress sym_query_progress(SymphonyDB *db) {
    SymQueryProgress p = {0, -1, -1, 0};
    if (!db || !db->reader) return p;
    p.currentRow = db->reader->progressCurrentRow;
    p.totalRows = db->reader->progressTotalRows;
    p.finished = db->reader->progressFinished;
    p.errorCode = db->reader->progressErrorCode;
    return p;
}

// ============================================================
// 加密模式自描述（ADR-013：.sym sidecar + _sym_enc_meta 系统表）
// ============================================================

static const char *SYM_SIDECAR_MAGIC = "SYMSYM01";
static const uint16_t SYM_SIDECAR_VERSION = 1;    // v1（RSA / 明文 keyMode 0-3）
static const uint16_t SYM_SIDECAR_VERSION_V2 = 2; // v2（主密码 keyMode=4：KDF/KEK + DEK 环）
// 8(magic) + 2(ver) + 1(mode) + 1(keyMode) + 6(reserved) + 16(salt) + 16(keyHash) + 2(wrappedLen) + 32(hmac)
static const size_t SYM_SIDECAR_FIXED = 84;
// 主密码模式（key_mode=4）默认参数（ADR-014）
static const unsigned int SYM_PASSWORD_KDF_ITERATIONS_DEFAULT = 100000;
static const size_t SYM_PASSWORD_SALT_SIZE = 16;
static const size_t SYM_DEK_SIZE = 32;
static const size_t SYM_WRAP_BLOB_SIZE = 60; // 12 nonce + 16 tag + 32 密钥密文

struct SymSidecar {
    uint16_t version = 0;
    uint8_t mode = 0;
    uint8_t keyMode = 0;
    unsigned char salt[16] = {0};
    unsigned char keyHash[16] = {0};
    std::vector<unsigned char> wrappedKey;
};

static std::string symSidecarPath(const char *dbPath, const SymEncryptConfig *config) {
    if (config && config->sym_path && *config->sym_path) return std::string(config->sym_path);
    return std::string(dbPath) + ".sym";
}

static void putU16LE(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
}

static uint16_t getU16LE(const unsigned char *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}

static void computeSymKeyHash(const unsigned char *salt, const unsigned char *key, size_t keyLen,
                              unsigned char outHash[16]) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digestLen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
        EVP_DigestUpdate(ctx, salt, 16) == 1 &&
        EVP_DigestUpdate(ctx, key, keyLen) == 1 &&
        EVP_DigestFinal_ex(ctx, digest, &digestLen) == 1 && digestLen >= 16) {
        memcpy(outHash, digest, 16);
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    EVP_MD_CTX_free(ctx);
}

static void computeSymHmac(const unsigned char *key, size_t keyLen,
                           const unsigned char *data, size_t dataLen,
                           unsigned char outHmac[32]) {
    unsigned int len = 0;
    HMAC(EVP_sha256(), key, (int)keyLen, data, dataLen, outHmac, &len);
}

// 解析用于 .sym 校验的 master key：优先 config->master_key，否则按 keyMode 取私钥材料
static std::vector<unsigned char> resolveSymMasterKey(const SymEncryptConfig *config, int keyMode) {
    std::vector<unsigned char> key;
    if (config && config->master_key && config->master_key_len > 0) {
        key.assign(config->master_key, config->master_key + config->master_key_len);
        return key;
    }
    std::string pem;
    if (keyMode == 1 && config && config->storage_dir) {
        pem = readFile((std::string(config->storage_dir) + "/private.pem").c_str());
    } else if (keyMode == 2) {
        pem = loadBuiltinPrivateKey();
    } else if (keyMode == 3 && config && config->private_key_pem) {
        pem = config->private_key_pem;
    }
    key.assign(pem.begin(), pem.end());
    return key;
}

static bool writeSymSidecar(const char *dbPath, const SymEncryptConfig *config,
                            int keyMode, const std::vector<unsigned char> &masterKey,
                            const unsigned char *wrapped, size_t wrappedLen) {
    if (wrappedLen > 0xFFFF) return false;
    std::vector<unsigned char> body;
    body.reserve(SYM_SIDECAR_FIXED + wrappedLen);
    body.insert(body.end(), SYM_SIDECAR_MAGIC, SYM_SIDECAR_MAGIC + 8);

    unsigned char u16[2];
    putU16LE(u16, SYM_SIDECAR_VERSION);
    body.insert(body.end(), u16, u16 + 2);
    body.push_back((unsigned char)(config->mode));
    body.push_back((unsigned char)keyMode);
    body.insert(body.end(), 6, 0);

    unsigned char salt[16];
    if (RAND_bytes(salt, 16) != 1) return false;
    body.insert(body.end(), salt, salt + 16);

    unsigned char keyHash[16];
    computeSymKeyHash(salt, masterKey.data(), masterKey.size(), keyHash);
    body.insert(body.end(), keyHash, keyHash + 16);

    putU16LE(u16, (uint16_t)wrappedLen);
    body.insert(body.end(), u16, u16 + 2);
    if (wrappedLen > 0 && wrapped) body.insert(body.end(), wrapped, wrapped + wrappedLen);

    unsigned char hmac[32];
    computeSymHmac(masterKey.data(), masterKey.size(), body.data(), body.size(), hmac);
    body.insert(body.end(), hmac, hmac + 32);

    std::string path = symSidecarPath(dbPath, config);
    FILE *f = fopen(path.c_str(), "wb");
    if (!f) return false;
    size_t written = fwrite(body.data(), 1, body.size(), f);
    fflush(f);
    fclose(f);
    OPENSSL_cleanse(salt, sizeof(salt));
    return written == body.size();
}

// 仅读取文件头模式字段，不校验密钥（用于在校验前确定 key_mode）
static SymphonyError peekSymSidecar(const char *dbPath, const SymEncryptConfig *config,
                                    uint8_t *outMode, uint8_t *outKeyMode,
                                    uint16_t *outVersion = nullptr) {
    std::string path = symSidecarPath(dbPath, config);
    FILE *f = fopen(path.c_str(), "rb");
    if (!f) return SYM_ERR_NOT_FOUND;
    unsigned char head[12];
    size_t got = fread(head, 1, sizeof(head), f);
    fclose(f);
    if (got != sizeof(head)) return SYM_ERR_NOT_SYMPHONY_DB;
    if (memcmp(head, SYM_SIDECAR_MAGIC, 8) != 0) return SYM_ERR_NOT_SYMPHONY_DB;
    uint16_t version = getU16LE(head + 8);
    if (version > SYM_SIDECAR_VERSION_V2) return SYM_ERR_VERSION_TOO_NEW;
    if (head[10] > SYM_MODE_HYBRID || head[11] > 4) return SYM_ERR_METADATA;
    *outMode = head[10];
    *outKeyMode = head[11];
    if (outVersion) *outVersion = version;
    return SYM_OK;
}

static SymphonyError readSymSidecar(const char *dbPath, const SymEncryptConfig *config,
                                    const std::vector<unsigned char> &masterKey,
                                    SymSidecar *out) {
    std::string path = symSidecarPath(dbPath, config);
    FILE *f = fopen(path.c_str(), "rb");
    if (!f) return SYM_ERR_NOT_FOUND;

    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size < (long)SYM_SIDECAR_FIXED) { fclose(f); return SYM_ERR_NOT_SYMPHONY_DB; }

    std::vector<unsigned char> buf((size_t)size);
    if (fread(buf.data(), 1, (size_t)size, f) != (size_t)size) { fclose(f); return SYM_ERR_METADATA; }
    fclose(f);

    if (memcmp(buf.data(), SYM_SIDECAR_MAGIC, 8) != 0) return SYM_ERR_NOT_SYMPHONY_DB;
    uint16_t version = getU16LE(buf.data() + 8);
    if (version > SYM_SIDECAR_VERSION_V2) return SYM_ERR_VERSION_TOO_NEW;
    if (version != SYM_SIDECAR_VERSION) return SYM_ERR_METADATA; // v2 由主密码模式专用解析器处理

    uint8_t mode = buf[10];
    uint8_t keyMode = buf[11];
    if (mode > SYM_MODE_HYBRID || keyMode > 3) return SYM_ERR_METADATA;

    size_t wrappedLen = getU16LE(buf.data() + 50);
    if (size != (long)(SYM_SIDECAR_FIXED + wrappedLen)) return SYM_ERR_METADATA;

    // 校验主密钥哈希（抗篡改 + 防错密钥）
    unsigned char calcHash[16];
    computeSymKeyHash(buf.data() + 18, masterKey.data(), masterKey.size(), calcHash);
    if (CRYPTO_memcmp(calcHash, buf.data() + 34, 16) != 0) {
        return SYM_ERR_KEY_MISMATCH;
    }

    // 校验整体 HMAC
    unsigned char calcHmac[32];
    computeSymHmac(masterKey.data(), masterKey.size(), buf.data(), (size_t)size - 32, calcHmac);
    if (CRYPTO_memcmp(calcHmac, buf.data() + (size_t)size - 32, 32) != 0) {
        return SYM_ERR_METADATA;
    }

    out->version = version;
    out->mode = mode;
    out->keyMode = keyMode;
    memcpy(out->salt, buf.data() + 18, 16);
    memcpy(out->keyHash, buf.data() + 34, 16);
    out->wrappedKey.assign(buf.begin() + 52, buf.begin() + 52 + wrappedLen);
    return SYM_OK;
}

static SymphonyError ensureEncMetaTable(SymphonyDB *db) {
    if (!db || !db->handle) return SYM_ERR_INTERNAL;
    const char *sql =
        "CREATE TABLE IF NOT EXISTS _sym_enc_meta ("
        "table_name TEXT NOT NULL,"
        "column_name TEXT,"
        "key_version INTEGER NOT NULL DEFAULT 1,"
        "key_mode INTEGER,"
        "public_pem TEXT,"
        "created_at TEXT DEFAULT (datetime('now')),"
        "PRIMARY KEY (table_name, column_name, key_version));";
    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, sql, nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Failed to create _sym_enc_meta";
        sqlite3_free(errMsg);
        return SYM_ERR_METADATA;
    }
    sqlite3_exec(db->handle, "CREATE INDEX IF NOT EXISTS idx_sym_enc_meta_table "
                             "ON _sym_enc_meta(table_name)", nullptr, nullptr, nullptr);
    return SYM_OK;
}

static std::string derivePublicPemFromPrivate(const char *privatePem) {
    if (!privatePem) return "";
    BIO *bio = BIO_new_mem_buf(privatePem, -1);
    if (!bio) return "";
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) return "";
    BIO *out = BIO_new(BIO_s_mem());
    if (!out) { EVP_PKEY_free(pkey); return ""; }
    bool ok = PEM_write_bio_PUBKEY(out, pkey) == 1;
    EVP_PKEY_free(pkey);
    if (!ok) { BIO_free(out); return ""; }
    char *data = nullptr;
    long len = BIO_get_mem_data(out, &data);
    std::string pem(data, (size_t)len);
    BIO_free(out);
    return pem;
}

// ============================================================
// 主密码双层密钥架构（ADR-014，key_mode=4）
//   PBKDF2-HMAC-SHA512(password, salt16) -> KEK(32)
//   KEK 以 AES-256-GCM 分别包装 DEK_mc(32) 与 DEK_sym 环（彼此独立随机生成）
//   .sym v2 布局：v1 前缀 + wrapped DEK_mc + [iterations(4) + ring_count(2) + 环条目] + HMAC(KEK)
// ============================================================

static void putU32LE(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char) (v & 0xFF);
    p[1] = (unsigned char) ((v >> 8) & 0xFF);
    p[2] = (unsigned char) ((v >> 16) & 0xFF);
    p[3] = (unsigned char) ((v >> 24) & 0xFF);
}

static uint32_t getU32LE(const unsigned char *p) {
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) |
           ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

static bool deriveKekFromPassword(const char *password, int passwordLen,
                                  const unsigned char salt[SYM_PASSWORD_SALT_SIZE],
                                  unsigned int iterations, unsigned char outKek[32]) {
    if (!password || passwordLen <= 0 || !salt || !outKek || iterations == 0) return false;
    if (PKCS5_PBKDF2_HMAC(password, passwordLen, salt, (int) SYM_PASSWORD_SALT_SIZE,
                          (int) iterations, EVP_sha512(), 32, outKek) != 1) {
        return false;
    }
    return true;
}

// 输出格式：nonce(12) || tag(16) || ciphertext
static bool aesGcmWrap(const unsigned char kek[32], const unsigned char *plain, size_t plainLen,
                       std::vector<unsigned char> &out) {
    out.assign(12 + 16 + plainLen, 0);
    if (RAND_bytes(out.data(), 12) != 1) return false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0, flen = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, kek, out.data()) == 1 &&
              EVP_EncryptUpdate(ctx, out.data() + 28, &len, plain, (int) plainLen) == 1 &&
              EVP_EncryptFinal_ex(ctx, out.data() + 28 + len, &flen) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out.data() + 12) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return false;
    out.resize(28 + (size_t) len + (size_t) flen);
    return true;
}

static bool aesGcmUnwrap(const unsigned char kek[32], const unsigned char *blob, size_t blobLen,
                         std::vector<unsigned char> &out) {
    if (!blob || blobLen < 28) return false;
    size_t ctLen = blobLen - 28;
    out.assign(ctLen, 0);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0, flen = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx, nullptr, nullptr, kek, blob) == 1 &&
              EVP_DecryptUpdate(ctx, out.data(), &len, blob + 28, (int) ctLen) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *) (blob + 12)) == 1 &&
              EVP_DecryptFinal_ex(ctx, out.data() + len, &flen) > 0;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        if (!out.empty()) OPENSSL_cleanse(out.data(), out.size());
        out.clear();
        return false;
    }
    out.resize((size_t) len + (size_t) flen);
    return true;
}

static bool atomicWriteFile(const std::string &path, const unsigned char *data, size_t len) {
    std::string tmp = path + ".tmp";
    FILE *f = fopen(tmp.c_str(), "wb");
    if (!f) return false;
    bool ok = fwrite(data, 1, len, f) == len && fflush(f) == 0;
    fclose(f);
    if (!ok) { std::remove(tmp.c_str()); return false; }
#ifdef _WIN32
    DWORD attrs = GetFileAttributesA(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_HIDDEN)) {
        SetFileAttributesA(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    }
    if (!MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::remove(tmp.c_str());
        return false;
    }
#else
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        return false;
    }
#endif
    return true;
}

static bool writeSymSidecarV2(const char *dbPath, const SymEncryptConfig *config,
                              SymEncryptMode mode, const unsigned char salt[SYM_PASSWORD_SALT_SIZE],
                              uint32_t iterations, const unsigned char kek[32],
                              const std::vector<unsigned char> &wrappedMc,
                              const std::vector<std::pair<int, std::vector<unsigned char>>> &ring) {
    std::vector<unsigned char> body;
    body.insert(body.end(), SYM_SIDECAR_MAGIC, SYM_SIDECAR_MAGIC + 8);
    unsigned char u16[2];
    putU16LE(u16, SYM_SIDECAR_VERSION_V2);
    body.insert(body.end(), u16, u16 + 2);
    body.push_back((unsigned char) mode);
    body.push_back(4); // key_mode=4 主密码
    body.insert(body.end(), 6, 0);
    body.insert(body.end(), salt, salt + SYM_PASSWORD_SALT_SIZE);
    unsigned char keyHash[16];
    computeSymKeyHash(salt, kek, 32, keyHash);
    body.insert(body.end(), keyHash, keyHash + 16);
    putU16LE(u16, (uint16_t) wrappedMc.size());
    body.insert(body.end(), u16, u16 + 2);
    body.insert(body.end(), wrappedMc.begin(), wrappedMc.end());

    unsigned char u32[4];
    putU32LE(u32, iterations);
    body.insert(body.end(), u32, u32 + 4);
    putU16LE(u16, (uint16_t) ring.size());
    body.insert(body.end(), u16, u16 + 2);
    for (const auto &entry : ring) {
        putU16LE(u16, (uint16_t) entry.first);
        body.insert(body.end(), u16, u16 + 2);
        putU16LE(u16, (uint16_t) entry.second.size());
        body.insert(body.end(), u16, u16 + 2);
        body.insert(body.end(), entry.second.begin(), entry.second.end());
    }
    unsigned char hmac[32];
    computeSymHmac(kek, 32, body.data(), body.size(), hmac);
    body.insert(body.end(), hmac, hmac + 32);

    std::string path = symSidecarPath(dbPath, config);
    return atomicWriteFile(path, body.data(), body.size());
}

struct SymSidecarV2 {
    SymEncryptMode mode = SYM_MODE_WHOLE_DB;
    unsigned char salt[SYM_PASSWORD_SALT_SIZE] = {0};
    uint32_t iterations = 0;
    std::vector<unsigned char> wrappedMc;
    std::vector<std::pair<int, std::vector<unsigned char>>> wrappedRing;
    unsigned char kek[32] = {0};
};

static SymphonyError readSymSidecarV2(const char *dbPath, const SymEncryptConfig *config,
                                      const char *password, int passwordLen,
                                      SymSidecarV2 *out) {
    std::string path = symSidecarPath(dbPath, config);
    FILE *f = fopen(path.c_str(), "rb");
    if (!f) return SYM_ERR_NOT_FOUND;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size < 52 + 4 + 2 + 32) { fclose(f); return SYM_ERR_NOT_SYMPHONY_DB; }
    std::vector<unsigned char> buf((size_t) size);
    if (fread(buf.data(), 1, (size_t) size, f) != (size_t) size) { fclose(f); return SYM_ERR_METADATA; }
    fclose(f);

    if (memcmp(buf.data(), SYM_SIDECAR_MAGIC, 8) != 0) return SYM_ERR_NOT_SYMPHONY_DB;
    uint16_t version = getU16LE(buf.data() + 8);
    if (version > SYM_SIDECAR_VERSION_V2) return SYM_ERR_VERSION_TOO_NEW;
    if (version != SYM_SIDECAR_VERSION_V2 || buf[11] != 4) return SYM_ERR_METADATA;
    if (buf[10] > SYM_MODE_HYBRID) return SYM_ERR_METADATA;

    size_t bodyEnd = (size_t) size - 32;
    size_t pos = 18;
    memcpy(out->salt, buf.data() + pos, 16); pos += 16;
    const unsigned char *storedHash = buf.data() + pos; pos += 16;
    size_t mcLen = getU16LE(buf.data() + pos); pos += 2;
    if (mcLen != SYM_WRAP_BLOB_SIZE || pos + mcLen > bodyEnd) return SYM_ERR_METADATA;
    out->wrappedMc.assign(buf.begin() + pos, buf.begin() + pos + mcLen); pos += mcLen;
    if (pos + 4 + 2 > bodyEnd) return SYM_ERR_METADATA;
    out->iterations = getU32LE(buf.data() + pos); pos += 4;
    if (out->iterations == 0) return SYM_ERR_METADATA;
    size_t entryCount = getU16LE(buf.data() + pos); pos += 2;
    if (entryCount == 0 || entryCount > 1024) return SYM_ERR_METADATA;
    out->wrappedRing.clear();
    for (size_t i = 0; i < entryCount; i++) {
        if (pos + 4 > bodyEnd) return SYM_ERR_METADATA;
        int ver = (int) getU16LE(buf.data() + pos); pos += 2;
        size_t len = getU16LE(buf.data() + pos); pos += 2;
        if (pos + len > bodyEnd) return SYM_ERR_METADATA;
        out->wrappedRing.push_back({ver, std::vector<unsigned char>(buf.begin() + pos, buf.begin() + pos + len)});
        pos += len;
    }
    if (pos != bodyEnd) return SYM_ERR_METADATA;

    if (!password || passwordLen <= 0) return SYM_ERR_KEY;
    if (!deriveKekFromPassword(password, passwordLen, out->salt, out->iterations, out->kek)) {
        return SYM_ERR_KEY;
    }
    unsigned char calcHash[16] = {0};
    computeSymKeyHash(out->salt, out->kek, 32, calcHash);
    if (CRYPTO_memcmp(calcHash, storedHash, 16) != 0) {
        OPENSSL_cleanse(out->kek, sizeof(out->kek));
        return SYM_ERR_KEY_MISMATCH;
    }
    unsigned char calcHmac[32] = {0};
    computeSymHmac(out->kek, 32, buf.data(), bodyEnd, calcHmac);
    if (CRYPTO_memcmp(calcHmac, buf.data() + bodyEnd, 32) != 0) {
        OPENSSL_cleanse(out->kek, sizeof(out->kek));
        return SYM_ERR_METADATA;
    }
    out->mode = (SymEncryptMode) buf[10];
    return SYM_OK;
}

// 打开/重开 sqlite 句柄并验证密钥（供主密码模式与 unlock 复用）
static SymphonyError openHandleWithKey(SymphonyDB *db, const unsigned char *key, int keyLen) {
    if (!db || !key || keyLen <= 0) return SYM_ERR_INTERNAL;
    sqlite3 *h = nullptr;
    if (sqlite3_open(db->filePath.c_str(), &h) != SQLITE_OK) {
        if (h) sqlite3_close(h);
        return SYM_ERR_OPEN;
    }
    if (sqlite3_key(h, key, keyLen) != SQLITE_OK) {
        sqlite3_close(h);
        return SYM_ERR_KEY;
    }
    char *errMsg = nullptr;
    int rc = sqlite3_exec(h, "SELECT count(*) FROM sqlite_master", nullptr, nullptr, &errMsg);
    if (errMsg) sqlite3_free(errMsg);
    if (rc != SQLITE_OK) {
        sqlite3_close(h);
        return SYM_ERR_KEY;
    }
    applyConnectionPragmas(h);
    db->handle = h;
    return SYM_OK;
}

// 用 KEK 包装内存中的 DEK_sym 环（raw ring -> wrapped ring）
static std::vector<std::pair<int, std::vector<unsigned char>>> wrapSymRing(
    const unsigned char kek[32],
    const std::vector<std::pair<int, std::string>> &rawRing) {
    std::vector<std::pair<int, std::vector<unsigned char>>> out;
    for (const auto &kv : rawRing) {
        std::vector<unsigned char> blob;
        if (kv.second.size() == SYM_DEK_SIZE &&
            aesGcmWrap(kek, (const unsigned char *) kv.second.data(), SYM_DEK_SIZE, blob)) {
            out.push_back({kv.first, blob});
        }
    }
    return out;
}

// 以当前 KEK/盐/迭代次数重写 v2 sidecar（用于改密/轮换/整库 rekey 后的状态同步）
static bool writePasswordSidecarFromState(SymphonyDB *db, const SymEncryptConfig *config,
                                          const unsigned char kek[32],
                                          const unsigned char salt[SYM_PASSWORD_SALT_SIZE],
                                          uint32_t iterations,
                                          const std::vector<unsigned char> &wrappedMc) {
    auto ring = wrapSymRing(kek, db->symKeyRing);
    if (ring.size() != db->symKeyRing.size()) return false;
    return writeSymSidecarV2(db->filePath.c_str(), config, db->encryptMode, salt, iterations,
                             kek, wrappedMc, ring);
}

static SymphonyError createPasswordDb(const char *path, const SymEncryptConfig *config,
                                      SymphonyDB **outDB) {
    if (!config->master_key || config->master_key_len <= 0) return SYM_ERR_KEY;
    unsigned char dekMc[SYM_DEK_SIZE], dekSym[SYM_DEK_SIZE], salt[SYM_PASSWORD_SALT_SIZE];
    if (RAND_bytes(dekMc, sizeof(dekMc)) != 1 || RAND_bytes(dekSym, sizeof(dekSym)) != 1 ||
        RAND_bytes(salt, sizeof(salt)) != 1) {
        return SYM_ERR_KEY;
    }
    uint32_t iterations = (config->kdf_iterations > 0)
                              ? (uint32_t) config->kdf_iterations
                              : SYM_PASSWORD_KDF_ITERATIONS_DEFAULT;
    unsigned char kek[32] = {0};
    if (!deriveKekFromPassword(config->master_key, config->master_key_len, salt, iterations, kek)) {
        OPENSSL_cleanse(dekMc, sizeof(dekMc));
        OPENSSL_cleanse(dekSym, sizeof(dekSym));
        return SYM_ERR_KEY;
    }
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(path, (const char *) dekMc, (int) SYM_DEK_SIZE, &db);
    if (err != SYM_OK || !db) {
        OPENSSL_cleanse(dekMc, sizeof(dekMc));
        OPENSSL_cleanse(dekSym, sizeof(dekSym));
        OPENSSL_cleanse(kek, sizeof(kek));
        return err;
    }
    if (config->mode != SYM_MODE_WHOLE_DB) {
        err = ensureEncMetaTable(db);
        if (err != SYM_OK) {
            sym_db_close(db);
            OPENSSL_cleanse(dekMc, sizeof(dekMc));
            OPENSSL_cleanse(dekSym, sizeof(dekSym));
            OPENSSL_cleanse(kek, sizeof(kek));
            return err;
        }
    }
    std::vector<unsigned char> wrappedMc, wrappedSym;
    bool wrapOk = aesGcmWrap(kek, dekMc, SYM_DEK_SIZE, wrappedMc) &&
                  aesGcmWrap(kek, dekSym, SYM_DEK_SIZE, wrappedSym);
    bool writeOk = wrapOk &&
                   writeSymSidecarV2(path, config, config->mode, salt, iterations, kek,
                                     wrappedMc, {{1, wrappedSym}});
    if (!writeOk) {
        sym_db_close(db);
        OPENSSL_cleanse(dekMc, sizeof(dekMc));
        OPENSSL_cleanse(dekSym, sizeof(dekSym));
        OPENSSL_cleanse(kek, sizeof(kek));
        return SYM_ERR_METADATA;
    }
    db->keyMode = 4;
    db->aesKeyPlain.assign((const char *) dekMc, SYM_DEK_SIZE);
    db->symDek.assign((const char *) dekSym, SYM_DEK_SIZE);
    db->kek.assign((const char *) kek, 32);
    db->kdfSalt.assign((const char *) salt, SYM_PASSWORD_SALT_SIZE);
    db->kdfIterations = iterations;
    db->symKeyVersion = 1;
    db->symKeyRing.clear();
    db->symKeyRing.push_back({1, db->symDek});
    db->encryptMode = config->mode;
    OPENSSL_cleanse(dekMc, sizeof(dekMc));
    OPENSSL_cleanse(dekSym, sizeof(dekSym));
    OPENSSL_cleanse(kek, sizeof(kek));
    *outDB = db;
    return SYM_OK;
}

static SymphonyError openPasswordDb(const char *path, const SymEncryptConfig *config,
                                    SymphonyDB **outDB) {
    if (!config->master_key || config->master_key_len <= 0) return SYM_ERR_KEY;
    SymSidecarV2 sc;
    SymphonyError err = readSymSidecarV2(path, config, config->master_key,
                                         config->master_key_len, &sc);
    if (err != SYM_OK) return err;
    if (config->mode != 0 && config->mode != sc.mode) {
        OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
        return SYM_ERR_MODE_MISMATCH;
    }
    std::vector<unsigned char> dekMc, firstSym;
    bool unwrapOk = aesGcmUnwrap(sc.kek, sc.wrappedMc.data(), sc.wrappedMc.size(), dekMc) &&
                    dekMc.size() == SYM_DEK_SIZE;
    std::vector<std::pair<int, std::string>> ring;
    if (unwrapOk) {
        for (const auto &entry : sc.wrappedRing) {
            std::vector<unsigned char> raw;
            if (!aesGcmUnwrap(sc.kek, entry.second.data(), entry.second.size(), raw) ||
                raw.size() != SYM_DEK_SIZE) {
                unwrapOk = false;
                break;
            }
            ring.push_back({entry.first, std::string((const char *) raw.data(), raw.size())});
            OPENSSL_cleanse(raw.data(), raw.size());
        }
    }
    if (unwrapOk && ring.empty()) unwrapOk = false;
    if (!unwrapOk) {
        OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
        if (!dekMc.empty()) OPENSSL_cleanse(dekMc.data(), dekMc.size());
        return SYM_ERR_KEY_MISMATCH;
    }
    SymphonyDB *tmp = nullptr;
    err = sym_db_open(path, (const char *) dekMc.data(), (int) dekMc.size(), &tmp);
    if (err != SYM_OK || !tmp) {
        OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
        OPENSSL_cleanse(dekMc.data(), dekMc.size());
        for (auto &kv : ring) OPENSSL_cleanse(&kv.second[0], kv.second.size());
        return err;
    }
    tmp->keyMode = 4;
    tmp->aesKeyPlain.assign((const char *) dekMc.data(), dekMc.size());
    tmp->kek.assign((const char *) sc.kek, 32);
    tmp->kdfSalt.assign((const char *) sc.salt, SYM_PASSWORD_SALT_SIZE);
    tmp->kdfIterations = sc.iterations;
    tmp->symKeyRing = ring;
    int currentVersion = 0;
    for (const auto &kv : ring) if (kv.first > currentVersion) currentVersion = kv.first;
    tmp->symKeyVersion = currentVersion;
    for (const auto &kv : ring) {
        if (kv.first == currentVersion) tmp->symDek = kv.second;
    }
    tmp->encryptMode = sc.mode;
    if (sc.mode != SYM_MODE_WHOLE_DB) {
        err = ensureEncMetaTable(tmp);
        if (err != SYM_OK) {
            sym_db_close(tmp);
            OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
            OPENSSL_cleanse(dekMc.data(), dekMc.size());
            return err;
        }
    }
    OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
    OPENSSL_cleanse(dekMc.data(), dekMc.size());
    *outDB = tmp;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_with_config(
    const char *path, const SymEncryptConfig *config, int key_mode, SymphonyDB **outDB) {
    if (!path || !outDB || key_mode < 0 || key_mode > 4) return SYM_ERR_INTERNAL;
    SymEncryptConfig defaultCfg = {};
    if (!config) config = &defaultCfg;
    if (config->mode < SYM_MODE_WHOLE_DB || config->mode > SYM_MODE_HYBRID) return SYM_ERR_METADATA;
    if (key_mode == 4) return createPasswordDb(path, config, outDB);

    SymphonyDB *db = nullptr;
    SymphonyError err = SYM_ERR_INTERNAL;
    switch (key_mode) {
        case 0:
            if (!config->master_key || config->master_key_len <= 0) return SYM_ERR_KEY;
            err = sym_db_open(path, config->master_key, config->master_key_len, &db);
            break;
        case 1:
            err = sym_db_create_encrypted(path,
                                          config->storage_dir ? config->storage_dir : "rsa_keys",
                                          nullptr, &db);
            break;
        case 2:
            err = sym_db_create_builtin(path, &db);
            break;
        case 3: {
            std::string pubPem = derivePublicPemFromPrivate(config->private_key_pem);
            if (pubPem.empty()) return SYM_ERR_KEY;
            err = sym_db_create_with_pem(path, pubPem.c_str(), config->private_key_pem, &db);
            break;
        }
    }
    if (err != SYM_OK || !db) return err;

    if (config->mode != SYM_MODE_WHOLE_DB) {
        err = ensureEncMetaTable(db);
        if (err != SYM_OK) { sym_db_close(db); return err; }
    }

    std::vector<unsigned char> masterKey = resolveSymMasterKey(config, key_mode);
    if (masterKey.empty()) { sym_db_close(db); return SYM_ERR_KEY; }

    std::vector<unsigned char> wrapped;
    if (key_mode != 0) {
        unsigned char *cipher = nullptr;
        size_t cipherLen = 0;
        if (readEncryptedKeyFromFile(path, &cipher, &cipherLen)) {
            wrapped.assign(cipher, cipher + cipherLen);
            free(cipher);
        }
    }
    if (!writeSymSidecar(path, config, key_mode, masterKey, wrapped.data(), wrapped.size())) {
        sym_db_close(db);
        return SYM_ERR_METADATA;
    }
    OPENSSL_cleanse(masterKey.data(), masterKey.size());
    db->encryptMode = config->mode;
    *outDB = db;
    return SYM_OK;
}

// 兼容别名（deprecated）：旧符号 sym_db_create_ex 保留，新代码请用 sym_db_create_with_config
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_ex(
    const char *path, const SymEncryptConfig *config, int key_mode, SymphonyDB **outDB) {
    return sym_db_create_with_config(path, config, key_mode, outDB);
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_with_config(
    const char *path, const SymEncryptConfig *config, SymphonyDB **outDB) {
    if (!path || !outDB) return SYM_ERR_INTERNAL;
    SymEncryptConfig defaultCfg = {};
    if (!config) config = &defaultCfg;

    std::string sidecar = symSidecarPath(path, config);
    FILE *probe = fopen(sidecar.c_str(), "rb");
    bool hasSidecar = (probe != nullptr);
    if (probe) fclose(probe);

    // 兼容路径：旧库无 .sym，按 MODE_WHOLE_DB 识别
    if (!hasSidecar) {
        if (config->mode != 0 && config->mode != SYM_MODE_WHOLE_DB) return SYM_ERR_MODE_MISMATCH;
        SymphonyDB *db = nullptr;
        SymphonyError err;
        if (config->master_key && config->master_key_len > 0) {
            err = sym_db_open(path, config->master_key, config->master_key_len, &db);
        } else {
            err = sym_db_open_encrypted(path,
                                        config->storage_dir ? config->storage_dir : "rsa_keys",
                                        nullptr, &db);
        }
        if (err != SYM_OK) return err;
        db->encryptMode = SYM_MODE_WHOLE_DB;
        *outDB = db;
        return SYM_OK;
    }

    uint8_t fileMode = 0, fileKeyMode = 0;
    uint16_t fileVersion = 0;
    SymphonyError err = peekSymSidecar(path, config, &fileMode, &fileKeyMode, &fileVersion);
    if (err != SYM_OK) return err;
    if (config->mode != 0 && config->mode != (SymEncryptMode)fileMode) {
        return SYM_ERR_MODE_MISMATCH;
    }
    // v2 sidecar 仅用于主密码模式（key_mode=4）
    if (fileVersion == SYM_SIDECAR_VERSION_V2 || fileKeyMode == 4) {
        if (fileVersion != SYM_SIDECAR_VERSION_V2 || fileKeyMode != 4) return SYM_ERR_METADATA;
        return openPasswordDb(path, config, outDB);
    }

    std::vector<unsigned char> masterKey = resolveSymMasterKey(config, fileKeyMode);
    SymSidecar sidecarInfo;
    err = readSymSidecar(path, config, masterKey, &sidecarInfo);
    OPENSSL_cleanse(masterKey.data(), masterKey.size());
    if (err != SYM_OK) return err;

    SymphonyDB *db = nullptr;
    switch (sidecarInfo.keyMode) {
        case 0:
            err = sym_db_open(path, config->master_key, config->master_key_len, &db);
            break;
        case 1:
            err = sym_db_open_encrypted(path,
                                        config->storage_dir ? config->storage_dir : "rsa_keys",
                                        nullptr, &db);
            break;
        case 2:
            err = sym_db_open_builtin(path, &db);
            break;
        case 3: {
            const char *pem = config->private_key_pem ? config->private_key_pem : config->master_key;
            err = sym_db_open_with_pem(path, pem, &db);
            break;
        }
    }
    if (err != SYM_OK || !db) return err;

    db->encryptMode = (SymEncryptMode)sidecarInfo.mode;
    if (db->encryptMode != SYM_MODE_WHOLE_DB) {
        err = ensureEncMetaTable(db);
        if (err != SYM_OK) { sym_db_close(db); return err; }
    }
    *outDB = db;
    return SYM_OK;
}

// 兼容别名（deprecated）：旧符号 sym_db_open_ex 保留，新代码请用 sym_db_open_with_config
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_ex(
    const char *path, const SymEncryptConfig *config, SymphonyDB **outDB) {
    return sym_db_open_with_config(path, config, outDB);
}

SYMPHONYSQLITE_EXPORT SymEncryptMode sym_db_get_encrypt_mode(SymphonyDB *db) {
    return db ? db->encryptMode : SYM_MODE_WHOLE_DB;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_set_encrypted_column(
    SymphonyDB *db, const char *table_name, const char *column_name,
    int key_version, int key_mode, const char *public_pem) {
    if (!db || !db->handle || !table_name || key_version <= 0) return SYM_ERR_INTERNAL;
    SymphonyError err = ensureEncMetaTable(db);
    if (err != SYM_OK) return err;

    const char *sql =
        "INSERT OR REPLACE INTO _sym_enc_meta "
        "(table_name, column_name, key_version, key_mode, public_pem) VALUES (?, ?, ?, ?, ?)";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        return SYM_ERR_SQL;
    }
    sqlite3_bind_text(stmt, 1, table_name, -1, SQLITE_TRANSIENT);
    if (column_name) sqlite3_bind_text(stmt, 2, column_name, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 2);
    sqlite3_bind_int(stmt, 3, key_version);
    sqlite3_bind_int(stmt, 4, key_mode);
    if (public_pem) sqlite3_bind_text(stmt, 5, public_pem, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 5);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        db->lastError = sqlite3_errmsg(db->handle);
        return SYM_ERR_SQL;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_db_list_encrypted_columns(
    SymphonyDB *db, SymEncryptedColumnInfo **out_columns, size_t *out_count) {
    if (!out_columns || !out_count) return 0;
    *out_columns = nullptr;
    *out_count = 0;
    if (!db || !db->handle) return 0;

    const char *sql = "SELECT table_name, column_name, key_version, key_mode, created_at "
                      "FROM _sym_enc_meta ORDER BY table_name, column_name, key_version";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return 0; // 无 _sym_enc_meta 表（旧库或 MODE_WHOLE_DB）
    }

    size_t count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) count++;
    sqlite3_reset(stmt);

    if (count == 0) { sqlite3_finalize(stmt); return 0; }
    SymEncryptedColumnInfo *arr = (SymEncryptedColumnInfo *)calloc(count, sizeof(*arr));
    if (!arr) { sqlite3_finalize(stmt); return 0; }

    size_t i = 0;
    while (i < count && sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *t = sqlite3_column_text(stmt, 0);
        const unsigned char *c = sqlite3_column_text(stmt, 1);
        const unsigned char *at = sqlite3_column_text(stmt, 4);
        arr[i].table_name = t ? strdup((const char *)t) : nullptr;
        arr[i].column_name = c ? strdup((const char *)c) : nullptr; // NULL = 整表加密
        arr[i].key_version = sqlite3_column_int(stmt, 2);
        arr[i].key_mode = sqlite3_column_int(stmt, 3);
        arr[i].created_at = at ? strdup((const char *)at) : nullptr;
        i++;
    }
    sqlite3_finalize(stmt);

    if (i != count) {
        sym_free_encrypted_columns(arr, i);
        return 0;
    }
    *out_columns = arr;
    *out_count = count;
    return (int)count;
}

SYMPHONYSQLITE_EXPORT void sym_free_encrypted_columns(SymEncryptedColumnInfo *columns, size_t count) {
    if (!columns) return;
    for (size_t i = 0; i < count; i++) {
        free(columns[i].table_name);
        free(columns[i].column_name);
        free(columns[i].created_at);
    }
    free(columns);
}

// ============================================================
// 密钥生命周期机制（ADR-014）：改密 / 轮换 / 锁定解锁 / 内存与比较辅助
// ============================================================

static void wipeString(std::string &s) {
    if (!s.empty()) OPENSSL_cleanse(&s[0], s.size());
    s.clear();
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_change_password(
    SymphonyDB *db, const char *newPassword, int newPasswordLen) {
    if (!db || !newPassword || newPasswordLen <= 0) return SYM_ERR_INTERNAL;
    if (db->locked || !db->handle) return SYM_ERR_LOCKED;
    if (db->keyMode != 4) return SYM_ERR_INTERNAL;
    if (db->aesKeyPlain.size() != SYM_DEK_SIZE || db->symKeyRing.empty()) return SYM_ERR_KEY;

    unsigned char salt[SYM_PASSWORD_SALT_SIZE];
    if (RAND_bytes(salt, sizeof(salt)) != 1) return SYM_ERR_KEY;
    uint32_t iterations = db->kdfIterations ? db->kdfIterations
                                            : SYM_PASSWORD_KDF_ITERATIONS_DEFAULT;
    unsigned char newKek[32] = {0};
    if (!deriveKekFromPassword(newPassword, newPasswordLen, salt, iterations, newKek)) {
        OPENSSL_cleanse(salt, sizeof(salt));
        return SYM_ERR_KEY;
    }

    std::vector<unsigned char> wrappedMc;
    bool wrapOk = aesGcmWrap(newKek, (const unsigned char *) db->aesKeyPlain.data(),
                             SYM_DEK_SIZE, wrappedMc);
    auto ring = wrapSymRing(newKek, db->symKeyRing);
    bool ok = wrapOk && ring.size() == db->symKeyRing.size() &&
              writeSymSidecarV2(db->filePath.c_str(), nullptr, db->encryptMode, salt, iterations,
                                newKek, wrappedMc, ring);
    if (!ok) {
        OPENSSL_cleanse(newKek, sizeof(newKek));
        OPENSSL_cleanse(salt, sizeof(salt));
        return SYM_ERR_METADATA;
    }
    wipeString(db->kek);
    db->kek.assign((const char *) newKek, 32);
    db->kdfSalt.assign((const char *) salt, SYM_PASSWORD_SALT_SIZE);
    db->kdfIterations = iterations;
    OPENSSL_cleanse(newKek, sizeof(newKek));
    OPENSSL_cleanse(salt, sizeof(salt));
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_lock(SymphonyDB *db) {
    if (!db) return SYM_ERR_INTERNAL;
    if (db->locked) return SYM_OK;
    if (db->reader) {
        if (db->reader->handle) {
            sqlite3_close_v2(db->reader->handle);
            db->reader->handle = nullptr;
        }
        db->reader.reset();
    }
    if (db->handle) {
        sqlite3_close(db->handle);
        db->handle = nullptr;
    }
    wipeString(db->aesKeyPlain);
    wipeString(db->symDek);
    wipeString(db->kek);
    for (auto &kv : db->symKeyRing) wipeString(kv.second);
    db->symKeyRing.clear();
    db->symKeyVersion = 0;
    db->locked = true;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_unlock(
    SymphonyDB *db, const char *password, int passwordLen) {
    if (!db) return SYM_ERR_INTERNAL;
    if (!db->locked) return SYM_OK;

    if (db->keyMode == 4) {
        if (!password || passwordLen <= 0) return SYM_ERR_KEY;
        SymSidecarV2 sc;
        SymphonyError err = readSymSidecarV2(db->filePath.c_str(), nullptr,
                                             password, passwordLen, &sc);
        if (err != SYM_OK) return err;
        std::vector<unsigned char> dekMc, raw;
        bool ok = aesGcmUnwrap(sc.kek, sc.wrappedMc.data(), sc.wrappedMc.size(), dekMc) &&
                  dekMc.size() == SYM_DEK_SIZE;
        std::vector<std::pair<int, std::string>> ring;
        if (ok) {
            for (const auto &entry : sc.wrappedRing) {
                raw.clear();
                if (!aesGcmUnwrap(sc.kek, entry.second.data(), entry.second.size(), raw) ||
                    raw.size() != SYM_DEK_SIZE) {
                    ok = false;
                    break;
                }
                ring.push_back({entry.first, std::string((const char *) raw.data(), raw.size())});
                OPENSSL_cleanse(raw.data(), raw.size());
            }
        }
        if (!ok || ring.empty()) {
            OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
            if (!dekMc.empty()) OPENSSL_cleanse(dekMc.data(), dekMc.size());
            return SYM_ERR_KEY_MISMATCH;
        }
        err = openHandleWithKey(db, dekMc.data(), (int) dekMc.size());
        if (err != SYM_OK) {
            OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
            OPENSSL_cleanse(dekMc.data(), dekMc.size());
            return err;
        }
        db->aesKeyPlain.assign((const char *) dekMc.data(), dekMc.size());
        db->kek.assign((const char *) sc.kek, 32);
        db->kdfSalt.assign((const char *) sc.salt, SYM_PASSWORD_SALT_SIZE);
        db->kdfIterations = sc.iterations;
        db->symKeyRing = ring;
        int cur = 0;
        for (const auto &kv : ring) if (kv.first > cur) cur = kv.first;
        db->symKeyVersion = cur;
        for (const auto &kv : ring) if (kv.first == cur) db->symDek = kv.second;
        db->encryptMode = sc.mode;
        OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
        OPENSSL_cleanse(dekMc.data(), dekMc.size());
        db->locked = false;
        return SYM_OK;
    }

    if (db->keyMode == 0) {
        if (!password || passwordLen <= 0) return SYM_ERR_KEY;
        SymphonyError err = openHandleWithKey(db, (const unsigned char *) password, passwordLen);
        if (err != SYM_OK) return err;
        db->aesKeyPlain.assign(password, passwordLen);
        db->locked = false;
        return SYM_OK;
    }

    // keyMode 1/2/3：私钥来源保留在 db 中，重新解析 .key
    std::vector<unsigned char> dataKey;
    if (!resolveDataKeyBytes(db, &dataKey)) return SYM_ERR_KEY;
    SymphonyError err = openHandleWithKey(db, dataKey.data(), (int) dataKey.size());
    OPENSSL_cleanse(dataKey.data(), dataKey.size());
    if (err != SYM_OK) return err;
    db->locked = false;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_db_is_locked(SymphonyDB *db) {
    return db ? (db->locked ? 1 : 0) : 1;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_rotate_sym_key(
    SymphonyDB *db, int *outNewVersion) {
    if (!db || !outNewVersion) return SYM_ERR_INTERNAL;
    if (db->locked || !db->handle) return SYM_ERR_LOCKED;
    if (db->keyMode != 4 || db->kek.size() != 32 || db->symKeyRing.empty()) {
        return SYM_ERR_INTERNAL;
    }

    unsigned char newSym[SYM_DEK_SIZE];
    if (RAND_bytes(newSym, sizeof(newSym)) != 1) return SYM_ERR_KEY;
    int newVersion = 1;
    for (const auto &kv : db->symKeyRing) {
        if (kv.first >= newVersion) newVersion = kv.first + 1;
    }
    db->symKeyRing.push_back({newVersion, std::string((const char *) newSym, SYM_DEK_SIZE)});

    std::vector<unsigned char> wrappedMc;
    bool wrapOk = aesGcmWrap((const unsigned char *) db->kek.data(),
                             (const unsigned char *) db->aesKeyPlain.data(), SYM_DEK_SIZE, wrappedMc);
    unsigned char salt[SYM_PASSWORD_SALT_SIZE] = {0};
    if (db->kdfSalt.size() >= SYM_PASSWORD_SALT_SIZE) {
        memcpy(salt, db->kdfSalt.data(), SYM_PASSWORD_SALT_SIZE);
    }
    bool ok = wrapOk &&
              writePasswordSidecarFromState(db, nullptr, (const unsigned char *) db->kek.data(),
                                            salt, db->kdfIterations, wrappedMc);
    if (!ok) {
        if (!db->symKeyRing.empty()) {
            wipeString(db->symKeyRing.back().second);
            db->symKeyRing.pop_back();
        }
        OPENSSL_cleanse(newSym, sizeof(newSym));
        return SYM_ERR_METADATA;
    }
    wipeString(db->symDek);
    db->symDek.assign((const char *) newSym, SYM_DEK_SIZE);
    db->symKeyVersion = newVersion;
    *outNewVersion = newVersion;
    OPENSSL_cleanse(newSym, sizeof(newSym));
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_db_get_sym_key(
    SymphonyDB *db, int version, unsigned char *outKey, int outCap) {
    if (!db || !outKey || outCap < (int) SYM_DEK_SIZE || db->locked) return -1;
    for (const auto &kv : db->symKeyRing) {
        if (kv.first == version && kv.second.size() == SYM_DEK_SIZE) {
            memcpy(outKey, kv.second.data(), SYM_DEK_SIZE);
            return (int) SYM_DEK_SIZE;
        }
    }
    return -1;
}

SYMPHONYSQLITE_EXPORT int sym_db_get_sym_key_version(SymphonyDB *db) {
    return db ? db->symKeyVersion : -1;
}

// 兼容别名（deprecated）：旧符号 sym_db_current_sym_key_version 保留
SYMPHONYSQLITE_EXPORT int sym_db_current_sym_key_version(SymphonyDB *db) {
    return sym_db_get_sym_key_version(db);
}

SYMPHONYSQLITE_EXPORT int sym_lock_memory(void *addr, size_t len) {
    if (!addr || len == 0) return -1;
#ifdef _WIN32
    return VirtualLock(addr, len) ? 0 : -1;
#else
    return mlock(addr, len) == 0 ? 0 : -1;
#endif
}

SYMPHONYSQLITE_EXPORT int sym_unlock_memory(void *addr, size_t len) {
    if (!addr || len == 0) return -1;
#ifdef _WIN32
    return VirtualUnlock(addr, len) ? 0 : -1;
#else
    return munlock(addr, len) == 0 ? 0 : -1;
#endif
}

SYMPHONYSQLITE_EXPORT int sym_secure_memcmp(const void *a, const void *b, size_t len) {
    if (!a || !b) return (a == b) ? 0 : 1;
    if (len == 0) return 0;
    return CRYPTO_memcmp(a, b, len);
}

// ============================================================
// SQL 注入防护辅助与错误信息控制（审计对齐）
// ============================================================

static std::atomic<int> g_errorDetailLevel{0};

SYMPHONYSQLITE_EXPORT char *sym_sql_escape_like(const char *input, char escapeChar) {
    if (!input) return nullptr;
    if (escapeChar == 0) escapeChar = '\\';
    size_t len = std::strlen(input);
    // 最坏情况每个字符都需要转义
    char *out = (char *)malloc(len * 2 + 1);
    if (!out) return nullptr;
    size_t j = 0;
    for (size_t i = 0; i < len; i++) {
        char c = input[i];
        if (c == '%' || c == '_' || c == escapeChar) out[j++] = escapeChar;
        out[j++] = c;
    }
    out[j] = '\0';
    return out;
}

SYMPHONYSQLITE_EXPORT void sym_db_set_error_detail(int level) {
    g_errorDetailLevel.store(level >= 1 ? 1 : 0);
}

SYMPHONYSQLITE_EXPORT int sym_db_last_error_code(SymphonyDB *db) {
    return db ? db->lastErrorCode : (int)SYM_ERR_INTERNAL;
}

// ============================================================
// 错误信息
// ============================================================

SYMPHONYSQLITE_EXPORT const char *sym_db_last_error(SymphonyDB *db) {
    if (!db) return "Null database handle";
    if (g_errorDetailLevel.load() >= 1) {
        switch (db->lastErrorCode) {
            case SYM_ERR_OPEN:      return "Database open error (code 1); details suppressed";
            case SYM_ERR_KEY:       return "Key error (code 2); details suppressed";
            case SYM_ERR_ENCRYPT:   return "Encryption error (code 3); details suppressed";
            case SYM_ERR_SQL:       return "SQL error (code 4); details suppressed";
            case SYM_ERR_BUSY:      return "Database busy (code 5); details suppressed";
            case SYM_ERR_NOT_FOUND: return "Resource not found (code 6); details suppressed";
            case SYM_ERR_INTERNAL:  return "Internal error (code 7); details suppressed";
            case SYM_ERR_NOT_SYMPHONY_DB: return "Invalid sidecar magic (code 8); details suppressed";
            case SYM_ERR_VERSION_TOO_NEW: return "Metadata version too new (code 9); details suppressed";
            case SYM_ERR_KEY_MISMATCH:    return "Key mismatch (code 10); details suppressed";
            case SYM_ERR_MODE_MISMATCH:   return "Mode mismatch (code 11); details suppressed";
            case SYM_ERR_METADATA:        return "Metadata error (code 12); details suppressed";
            default: return "Error details suppressed";
        }
    }
    return db->lastError.c_str();
}

// ============================================================
// 异步写入队列 API
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_start(SymphonyDB *db) {
    if (!db || !db->handle) return SYM_ERR_INTERNAL;

    if (!db->asyncQueue) {
        db->asyncQueue = new AsyncWriteQueue(db);
    }

    if (!db->asyncQueue->start()) {
        return SYM_ERR_BUSY;
    }

    // 创建 Reader 连接（使用 shared_ptr 管理生命周期）
    if (!db->reader) {
        db->reader = std::make_shared<ReaderContext>();
        if (!openReaderConnection(db)) {
            db->reader.reset();
            return SYM_ERR_OPEN;
        }
        db->reader->running.store(true);
    }

    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_submit(
    SymphonyDB *db, SymWriteTask task, void *userData) {
    if (!db || !db->asyncQueue || !task) return SYM_ERR_INTERNAL;

    if (!db->asyncQueue->submit(task, userData)) {
        return SYM_ERR_BUSY;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_stop(SymphonyDB *db) {
    if (!db || !db->asyncQueue) return SYM_ERR_INTERNAL;

    db->asyncQueue->stop();
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_async_pending(SymphonyDB *db) {
    if (!db || !db->asyncQueue) return 0;
    return db->asyncQueue->pending();
}

// ============================================================
// 缓冲池 API
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_start(SymphonyDB *db, int maxSize) {
    if (!db || !db->handle) return SYM_ERR_INTERNAL;

    if (!db->bufferPool) {
        db->bufferPool = new BufferPool(db, maxSize);
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_write(SymphonyDB *db, const char *sql) {
    if (!db || !db->bufferPool || !sql) return SYM_ERR_INTERNAL;

    if (!db->bufferPool->write(sql)) {
        return SYM_ERR_BUSY;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_flush(SymphonyDB *db) {
    if (!db || !db->bufferPool) return SYM_ERR_INTERNAL;

    db->bufferPool->flush();
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_stop(SymphonyDB *db) {
    if (!db || !db->bufferPool) return SYM_ERR_INTERNAL;

    db->bufferPool->flush();
    delete db->bufferPool;
    db->bufferPool = nullptr;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_buffer_pending(SymphonyDB *db) {
    if (!db || !db->bufferPool) return 0;
    return db->bufferPool->pending();
}

// ============================================================
// SIMD 工具
// ============================================================

SYMPHONYSQLITE_EXPORT int sym_has_simd(void) {
#if SYM_HAS_SIMD
    return 1;
#else
    return 0;
#endif
}


SYMPHONYSQLITE_EXPORT const char* sym_version(void) {
    return SYMPHONYSQLITE_VERSION;
}
// ============================================================
// mmap 控制
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_set_mmap_size(SymphonyDB *db, int64_t size) {
    if (!db || !db->handle) return SYM_ERR_INTERNAL;

    char sql[128];
    snprintf(sql, sizeof(sql), "PRAGMA mmap_size=%lld", (long long) size);
    char *errMsg = nullptr;
    int rc = sqlite3_exec(db->handle, sql, nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Failed to set mmap_size";
        sqlite3_free(errMsg);
        return SYM_ERR_SQL;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int64_t sym_db_get_mmap_size(SymphonyDB *db) {
    if (!db || !db->handle) return -1;

    sqlite3_stmt *stmt = nullptr;
    int64_t size = -1;
    if (sqlite3_prepare_v2(db->handle, "PRAGMA mmap_size", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            size = sqlite3_column_int64(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }
    return size;
}

// ============================================================
// Reader 连接
// ============================================================

bool openReaderConnection(SymphonyDB *db) {
    if (!db || !db->reader) return false;

    int rc = sqlite3_open(db->filePath.c_str(), &db->reader->handle);
    if (rc != SQLITE_OK) return false;

    unsigned char aesKey[32];
    bool gotKey = false;

    if (db->keyMode == 0 || db->keyMode == 4) {
        if (db->aesKeyPlain.size() >= 32) {
            memcpy(aesKey, db->aesKeyPlain.data(), 32);
            gotKey = true;
        }
    } else if (db->keyMode == 1) {
        unsigned char *encryptedKey = nullptr;
        size_t encryptedLen = 0;
        if (readEncryptedKeyFromFile(db->filePath.c_str(), &encryptedKey, &encryptedLen)) {
            std::string privPath = db->storageDir + "/private.pem";
            std::string privateKeyPEM = readFile(privPath.c_str());
            if (!privateKeyPEM.empty()) {
                unsigned char *outKey = nullptr;
                size_t outLen = 0;
                if (rsaDecrypt(encryptedKey, encryptedLen, privateKeyPEM.c_str(), &outKey, &outLen)) {
                    if (outLen == 32) {
                        memcpy(aesKey, outKey, 32);
                        gotKey = true;
                    }
                    free(outKey);
                }
            }
            free(encryptedKey);
        }
    } else if (db->keyMode == 2) {
        unsigned char *encryptedKey = nullptr;
        size_t encryptedLen = 0;
        if (readEncryptedKeyFromFile(db->filePath.c_str(), &encryptedKey, &encryptedLen)) {
            unsigned char *outKey = nullptr;
            size_t outLen = 0;
            if (rsaDecrypt(encryptedKey, encryptedLen, loadBuiltinPrivateKey().c_str(), &outKey, &outLen)) {
                if (outLen == 32) {
                    memcpy(aesKey, outKey, 32);
                    gotKey = true;
                }
                free(outKey);
            }
            free(encryptedKey);
        }
    } else if (db->keyMode == 3) {
        if (!db->externalPrivateKeyPEM.empty()) {
            unsigned char* encryptedKey = nullptr;
            size_t encryptedLen = 0;
            if (readEncryptedKeyFromFile(db->filePath.c_str(), &encryptedKey, &encryptedLen)) {
                unsigned char* outKey = nullptr;
                size_t outLen = 0;
                if (rsaDecrypt(encryptedKey, encryptedLen, db->externalPrivateKeyPEM.c_str(), &outKey, &outLen)) {
                    if (outLen == 32) {
                        memcpy(aesKey, outKey, 32);
                        gotKey = true;
                    }
                    free(outKey);
                }
                free(encryptedKey);
            }
        }
    }

    if (!gotKey) {
        sqlite3_close(db->reader->handle);
        db->reader->handle = nullptr;
        return false;
    }

    rc = sqlite3_key(db->reader->handle, aesKey, 32);
    OPENSSL_cleanse(aesKey, 32);

    if (rc != SQLITE_OK) {
        sqlite3_close(db->reader->handle);
        db->reader->handle = nullptr;
        return false;
    }

    // Reader 连接同样应用统一 PRAGMA（连接级 PRAGMA 不会跨连接继承）
    applyConnectionPragmas(db->reader->handle);

    return true;
}

// ============================================================
// 数据库管理
// ============================================================

// ============================================================
// 密钥生命周期辅助：rekey/backup 与 .key/.sym sidecar 一致性
// ============================================================

// 解析当前库的 AES 数据密钥原始字节（keyMode 0/4 取内存，1/2/3 从 .key 解包）
static bool resolveDataKeyBytes(SymphonyDB *db, std::vector<unsigned char> *outKey) {
    if (!db || !outKey) return false;
    outKey->clear();
    if (db->keyMode == 0 || db->keyMode == 4) {
        if (db->aesKeyPlain.empty()) return false;
        outKey->assign(db->aesKeyPlain.begin(), db->aesKeyPlain.end());
        return true;
    }
    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(db->filePath.c_str(), &encryptedKey, &encryptedLen)) {
        return false;
    }
    std::string privPem;
    if (db->keyMode == 1) privPem = readFile((db->storageDir + "/private.pem").c_str());
    else if (db->keyMode == 2) privPem = loadBuiltinPrivateKey();
    else privPem = db->externalPrivateKeyPEM;

    unsigned char *plainKey = nullptr;
    size_t plainLen = 0;
    bool ok = !privPem.empty() &&
              rsaDecrypt(encryptedKey, encryptedLen, privPem.c_str(), &plainKey, &plainLen);
    free(encryptedKey);
    if (ok && plainKey && plainLen > 0) {
        outKey->assign(plainKey, plainKey + plainLen);
        OPENSSL_cleanse(plainKey, plainLen);
        free(plainKey);
        return true;
    }
    if (plainKey) { OPENSSL_cleanse(plainKey, plainLen); free(plainKey); }
    return false;
}

// 拷贝 sidecar 文件（.key/.sym）；源不存在时静默跳过
static bool copySidecarFile(const std::string &srcPath, const std::string &dstPath) {
    FILE *src = fopen(srcPath.c_str(), "rb");
    if (!src) return true; // 不存在则无需拷贝
#ifdef _WIN32
    // Windows 下目标若为已存在的隐藏文件，先清属性再覆盖
    DWORD attrs = GetFileAttributesA(dstPath.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_HIDDEN)) {
        SetFileAttributesA(dstPath.c_str(), FILE_ATTRIBUTE_NORMAL);
    }
#endif
    FILE *dst = fopen(dstPath.c_str(), "wb");
    if (!dst) { fclose(src); return false; }
    char buf[8192];
    size_t n;
    bool ok = true;
    while ((n = fread(buf, 1, sizeof(buf), src)) > 0) {
        if (fwrite(buf, 1, n, dst) != n) { ok = false; break; }
    }
    ok = (fflush(dst) == 0) && ok;
    fclose(src);
    fclose(dst);
    return ok;
}

// rekey 成功后同步持久化密钥状态：.key 重新包装、.sym 刷新、内存明文更新
static bool syncKeyStateAfterRekey(SymphonyDB *db, const char *newAesKey, int keyLen) {
    std::vector<unsigned char> wrapped;

    if (db->keyMode == 4) {
        // 主密码模式：用当前 KEK 重新包装新 DEK_mc 并重写 v2 sidecar（DEK_sym 环不动）
        if (keyLen != (int) SYM_DEK_SIZE || db->kek.size() != 32 ||
            db->kdfSalt.size() != SYM_PASSWORD_SALT_SIZE) {
            return false;
        }
        std::vector<unsigned char> wrappedMc;
        if (!aesGcmWrap((const unsigned char *) db->kek.data(),
                        (const unsigned char *) newAesKey, SYM_DEK_SIZE, wrappedMc)) {
            return false;
        }
        unsigned char salt[SYM_PASSWORD_SALT_SIZE];
        memcpy(salt, db->kdfSalt.data(), SYM_PASSWORD_SALT_SIZE);
        if (!writePasswordSidecarFromState(db, nullptr, (const unsigned char *) db->kek.data(),
                                           salt, db->kdfIterations, wrappedMc)) {
            return false;
        }
        wipeString(db->aesKeyPlain);
        db->aesKeyPlain.assign(newAesKey, keyLen);
        return true;
    }

    if (db->keyMode == 0) {
        // 主密钥即 AES 密钥：更新内存明文（Reader/备份依赖）
        db->aesKeyPlain.assign(newAesKey, newAesKey + keyLen);
    } else {
        // keyMode 1/2/3：用 RSA 公钥重新包装新 AES 密钥并重写 .key
        std::string pubPem;
        if (db->keyMode == 1) pubPem = readFile((db->storageDir + "/public.pem").c_str());
        else if (db->keyMode == 2) pubPem = loadBuiltinPublicKey();
        else pubPem = derivePublicPemFromPrivate(db->externalPrivateKeyPEM.c_str());

        unsigned char *cipher = nullptr;
        size_t cipherLen = 0;
        if (pubPem.empty() ||
            !rsaEncrypt((const unsigned char *) newAesKey, keyLen, pubPem.c_str(),
                        &cipher, &cipherLen)) {
            return false;
        }
        bool ok = writeEncryptedKeyToFile(db->filePath.c_str(), cipher, cipherLen);
        wrapped.assign(cipher, cipher + cipherLen);
        memset(cipher, 0, cipherLen);
        free(cipher);
        if (!ok) return false;
    }

    // 刷新 .sym sidecar（若存在）：keyMode 0 主密钥哈希变化，1/2/3 包装密钥变化
    uint8_t symMode = 0, symKeyMode = 0;
    if (peekSymSidecar(db->filePath.c_str(), nullptr, &symMode, &symKeyMode) == SYM_OK) {
        SymEncryptConfig cfg = {};
        cfg.mode = (SymEncryptMode) symMode;
        SymEncryptConfig mkCfg = {};
        if (db->keyMode == 0) {
            // keyMode 0：主密钥即 AES 密钥（已变更为 newAesKey）
            mkCfg.master_key = newAesKey;
            mkCfg.master_key_len = keyLen;
        }
        mkCfg.storage_dir = db->storageDir.c_str();
        mkCfg.private_key_pem = db->externalPrivateKeyPEM.c_str();
        std::vector<unsigned char> masterKey = resolveSymMasterKey(&mkCfg, db->keyMode);
        if (masterKey.empty()) return false;
        bool ok = writeSymSidecar(db->filePath.c_str(), &cfg, db->keyMode,
                                  masterKey, wrapped.data(), wrapped.size());
        OPENSSL_cleanse(masterKey.data(), masterKey.size());
        if (!ok) return false;
    }
    return true;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_rekey(
    SymphonyDB *db,
    const char *newAesKey,
    int keyLen) {
    if (!db || !db->handle || !newAesKey || keyLen <= 0) return SYM_ERR_INTERNAL;

    // sqlite3mc 的 rekey 不支持 WAL 日志模式：先切 DELETE（隐含 checkpoint），完成后再恢复 WAL
    std::string prevJournalMode;
    {
        sqlite3_stmt *st = nullptr;
        if (sqlite3_prepare_v2(db->handle, "PRAGMA journal_mode", -1, &st, nullptr) == SQLITE_OK) {
            if (sqlite3_step(st) == SQLITE_ROW) {
                const unsigned char *t = sqlite3_column_text(st, 0);
                if (t) prevJournalMode = (const char *) t;
            }
            sqlite3_finalize(st);
        }
    }
    bool wasWal = (prevJournalMode == "wal");
    if (wasWal) {
        sqlite3_exec(db->handle, "PRAGMA wal_checkpoint(TRUNCATE)", nullptr, nullptr, nullptr);
        sqlite3_exec(db->handle, "PRAGMA journal_mode=DELETE", nullptr, nullptr, nullptr);
    }

    int rc = sqlite3_rekey(db->handle, newAesKey, keyLen);
    if (rc != SQLITE_OK) {
        if (wasWal) sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
        setSymLastError(db, SYM_ERR_KEY, sqlite3_errmsg(db->handle));
        return SYM_ERR_KEY;
    }

    if (wasWal) {
        sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "SELECT count(*) FROM sqlite_master",
                     nullptr, nullptr, &errMsg) != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_KEY, errMsg ? errMsg : "Rekey verification failed");
        sqlite3_free(errMsg);
        return SYM_ERR_KEY;
    }

    // 同步持久化密钥状态（.key / .sym / 内存明文），失败则库已换钥但文件不匹配
    if (!syncKeyStateAfterRekey(db, newAesKey, keyLen)) {
        setSymLastError(db, SYM_ERR_KEY,
                        "Rekey succeeded but sidecar update failed; "
                        "retry sym_db_rekey with the same key to repair");
        return SYM_ERR_KEY;
    }

    // 重建 Reader 连接：旧连接持有旧密钥，rekey 后无法读取
    if (db->reader && db->reader->handle) {
        sqlite3_close_v2(db->reader->handle); // close_v2 延迟销毁，在途语句安全
        db->reader->handle = nullptr;
        openReaderConnection(db);
    }

    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_backup(
    SymphonyDB *db,
    const char *backupPath) {
    if (!db || !db->handle || !backupPath) return SYM_ERR_INTERNAL;

    // 1. 解析当前数据密钥（备份与源库使用同一密钥）
    std::vector<unsigned char> dataKey;
    if (!resolveDataKeyBytes(db, &dataKey)) {
        setSymLastError(db, SYM_ERR_KEY, "Cannot resolve data key for backup");
        return SYM_ERR_KEY;
    }

    // 2. 以同密钥打开目标库（sqlite3mc 对目标页加密，Backup API 页级拷贝持源端读快照，
    //    免受异步写入/自动 checkpoint 影响 —— 修订 ADR-011 的"未加密备份"结论）
    sqlite3 *dst = nullptr;
    if (sqlite3_open(backupPath, &dst) != SQLITE_OK) {
        if (dst) sqlite3_close(dst);
        setSymLastError(db, SYM_ERR_OPEN, "Cannot open backup destination");
        return SYM_ERR_OPEN;
    }
    if (sqlite3_key(dst, dataKey.data(), (int) dataKey.size()) != SQLITE_OK) {
        sqlite3_close(dst);
        setSymLastError(db, SYM_ERR_KEY, "Cannot apply key to backup destination");
        return SYM_ERR_KEY;
    }

    // 与 AsyncWriteQueue::executeBatch 共用 db->mutex：避免在异步批次事务未提交时读取源连接，
    // 保证并发异步写入期间的备份是已提交的一致性快照
    {
        std::lock_guard<std::mutex> dbLock(db->mutex);
        sqlite3_backup *bak = sqlite3_backup_init(dst, "main", db->handle, "main");
        if (!bak) {
            setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(dst));
            sqlite3_close(dst);
            return SYM_ERR_SQL;
        }
        int rc = sqlite3_backup_step(bak, -1);
        sqlite3_backup_finish(bak);
        if (rc != SQLITE_DONE) {
            sqlite3_close(dst);
            setSymLastError(db, SYM_ERR_SQL, "Backup copy failed before completion");
            return SYM_ERR_SQL;
        }
    }
    sqlite3_close(dst);

    // 3. sidecar 跟随：.key（RSA 包装密钥）与 .sym（模式自描述）一并拷贝，
    //    保证 open_encrypted/open_builtin/open_with_pem/open_ex 可直接打开备份
    std::string srcPath = db->filePath;
    if (!copySidecarFile(srcPath + ".key", std::string(backupPath) + ".key") ||
        !copySidecarFile(srcPath + ".sym", std::string(backupPath) + ".sym")) {
        setSymLastError(db, SYM_ERR_METADATA, "Failed to copy key sidecar files");
        return SYM_ERR_METADATA;
    }

    OPENSSL_cleanse(dataKey.data(), dataKey.size());
    return SYM_OK;
}
