//
// Created by Kingsley on 2026/5/10.
//

#include "SymphonySQLite.h"
#include "builtin_keys.h"
#include "AsyncQueue.h"
#include "SymphonyInternal.h"
#include "BufferPool.h"
#include "InternalUtils.h"

#include <cstring>
#include <string>
#include <mutex>
#include <fstream>
#include <sstream>
#include <cstdio>
#include <vector>

// sqlite3mc 头文件
extern "C" {
#include "sqlite3mc_amalgamation.h"
}

// OpenSSL
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

// ============================================================
// 常量
// ============================================================
static const char* FILE_MAGIC_START = "SYMK";
static const char* FILE_MAGIC_END   = "SYME";
static const int   AES_KEY_SIZE     = 32;

// ============================================================
// 全局 Schema 配置
// ============================================================
static std::string g_customSchema;

// 默认内置 Schema（鼠标键盘宏场景）
static const char* BUILTIN_SCHEMA = R"SQL(
    CREATE TABLE IF NOT EXISTS macro_config (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        device_type TEXT DEFAULT 'keyboard',
        created_at TEXT DEFAULT (datetime('now')),
        updated_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS macro_event (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        config_id INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        key_code INTEGER DEFAULT 0,
        x INTEGER DEFAULT 0,
        y INTEGER DEFAULT 0,
        delay_ms INTEGER DEFAULT 0,
        FOREIGN KEY(config_id) REFERENCES macro_config(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS _sym_schema_version (
        version INTEGER PRIMARY KEY,
        applied_at TEXT DEFAULT (datetime('now'))
    );

    INSERT OR IGNORE INTO _sym_schema_version (version) VALUES (1);
)SQL";

// ============================================================
// 内部结构
// ============================================================
// struct SymphonyDB {
//     sqlite3* handle;
//     std::string lastError;
//     std::mutex mutex;
//     std::string filePath;
//     AsyncWriteQueue* asyncQueue;
//
//     SymphonyDB() : handle(nullptr), asyncQueue(nullptr) {}
// };

// ============================================================
// 工具函数
// ============================================================

static bool fileExists(const char* path) {
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES);
#else
    struct stat st;
    return (stat(path, &st) == 0);
#endif
}

static bool createDirectory(const char* path) {
#ifdef _WIN32
    return (_mkdir(path) == 0 || errno == EEXIST);
#else
    return (mkdir(path, 0755) == 0 || errno == EEXIST);
#endif
}

static bool generateRandomAESKey(unsigned char* outKey, int keyLen) {
    return RAND_bytes(outKey, keyLen) == 1;
}

static bool rsaEncrypt(const unsigned char* plain, int plainLen,
                       const char* publicKeyPEM,
                       unsigned char** outCipher, size_t* outLen) {
    BIO* bio = BIO_new_mem_buf(publicKeyPEM, -1);
    if (!bio) return false;

    EVP_PKEY* pubKey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pubKey) return false;

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pubKey, nullptr);
    if (!ctx) { EVP_PKEY_free(pubKey); return false; }

    bool ok = false;
    if (EVP_PKEY_encrypt_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) > 0) {

        size_t outLenTemp = 0;
        if (EVP_PKEY_encrypt(ctx, nullptr, &outLenTemp, plain, plainLen) > 0) {
            *outCipher = (unsigned char*)malloc(outLenTemp);
            if (EVP_PKEY_encrypt(ctx, *outCipher, &outLenTemp, plain, plainLen) > 0) {
                *outLen = outLenTemp;
                ok = true;
            } else {
                free(*outCipher);
            }
        }
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pubKey);
    return ok;
}

static bool rsaDecrypt(const unsigned char* cipher, size_t cipherLen,
                       const char* privateKeyPEM,
                       unsigned char** outPlain, size_t* outLen) {
    BIO* bio = BIO_new_mem_buf(privateKeyPEM, -1);
    if (!bio) return false;

    EVP_PKEY* privKey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!privKey) return false;

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(privKey, nullptr);
    if (!ctx) { EVP_PKEY_free(privKey); return false; }

    bool ok = false;
    if (EVP_PKEY_decrypt_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) > 0) {

        size_t outLenTemp = 0;
        if (EVP_PKEY_decrypt(ctx, nullptr, &outLenTemp, cipher, cipherLen) > 0) {
            *outPlain = (unsigned char*)malloc(outLenTemp);
            if (EVP_PKEY_decrypt(ctx, *outPlain, &outLenTemp, cipher, cipherLen) > 0) {
                *outLen = outLenTemp;
                ok = true;
            } else {
                free(*outPlain);
            }
        }
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(privKey);
    return ok;
}

static std::string readFile(const char* path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return "";
    std::ostringstream ss;
    ss << file.rdbuf();
    return ss.str();
}

// 将加密的 AES 密钥写入 .key 文件
static bool writeEncryptedKeyToFile(const char* dbPath,
                                     const unsigned char* cipher, size_t cipherLen) {
    std::string keyPath = std::string(dbPath) + ".key";
    FILE* f = fopen(keyPath.c_str(), "wb");
    if (!f) return false;
    fwrite(FILE_MAGIC_START, 1, 4, f);
    fwrite(FILE_MAGIC_END, 1, 4, f);
    fwrite(cipher, 1, cipherLen, f);
    fclose(f);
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
    *outCipher = (unsigned char*)malloc(cipherLen);
    if (!*outCipher) { fclose(f); return false; }
    fread(*outCipher, 1, cipherLen, f);
    *outLen = cipherLen;
    fclose(f);
    return true;
}

// ============================================================
// Schema 应用
// ============================================================

static SymphonyError applySchema(SymphonyDB* db) {
    char* errMsg = nullptr;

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

    // 3. 启用外键约束
    sqlite3_exec(db->handle, "PRAGMA foreign_keys = ON", nullptr, nullptr, nullptr);

    return SYM_OK;
}

// ============================================================
// 简单模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open(
    const char* path, const char* aesKey, int keyLen, SymphonyDB** outDB)
{
    if (!path || !aesKey || keyLen <= 0 || !outDB) return SYM_ERR_INTERNAL;

    auto* db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, keyLen);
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

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);

    *outDB = db;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_close(SymphonyDB* db) {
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
    if (db->handle) sqlite3_close(db->handle);
    delete db;
    return SYM_OK;
}

// ============================================================
// RSA 密钥管理
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_rsa_generate_keypair(
    const char* storageDir, const char* password)
{
    if (!storageDir) return SYM_ERR_INTERNAL;

    if (!fileExists(storageDir)) {
        if (!createDirectory(storageDir)) return SYM_ERR_INTERNAL;
    }

    EVP_PKEY* pkey = EVP_PKEY_new();
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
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
    BIO* bio = BIO_new_file(privPath.c_str(), "w");
    if (!bio) { EVP_PKEY_free(pkey); return SYM_ERR_ENCRYPT; }

    if (password && password[0] != '\0') {
        PEM_write_bio_PrivateKey(bio, pkey, EVP_aes_256_cbc(),
                                  (unsigned char*)password, (int)strlen(password),
                                  nullptr, nullptr);
    } else {
        PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    }
    BIO_free(bio);

    std::string pubPath = std::string(storageDir) + "/public.pem";
    bio = BIO_new_file(pubPath.c_str(), "w");
    if (!bio) { EVP_PKEY_free(pkey); return SYM_ERR_ENCRYPT; }
    PEM_write_bio_PUBKEY(bio, pkey);
    BIO_free(bio);

    EVP_PKEY_free(pkey);
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_rsa_has_keypair(const char* storageDir) {
    if (!storageDir) return 0;
    std::string privPath = std::string(storageDir) + "/private.pem";
    std::string pubPath = std::string(storageDir) + "/public.pem";
    return (fileExists(privPath.c_str()) && fileExists(pubPath.c_str())) ? 1 : 0;
}

SYMPHONYSQLITE_EXPORT char* sym_rsa_export_public_key(const char* storageDir) {
    if (!storageDir) return nullptr;
    std::string pubPath = std::string(storageDir) + "/public.pem";
    std::string content = readFile(pubPath.c_str());
    if (content.empty()) return nullptr;
    char* result = (char*)malloc(content.size() + 1);
    if (!result) return nullptr;
    memcpy(result, content.c_str(), content.size() + 1);
    return result;
}

SYMPHONYSQLITE_EXPORT void sym_free_string(char* str) {
    if (str) free(str);
}

// ============================================================
// RSA 保护模式：创建（本地密钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_encrypted(
    const char* path, const char* storageDir,
    const char* password, SymphonyDB** outDB)
{
    if (!path || !storageDir || !outDB) return SYM_ERR_INTERNAL;

    if (!sym_rsa_has_keypair(storageDir)) return SYM_ERR_NOT_FOUND;

    std::string pubPath = std::string(storageDir) + "/public.pem";
    std::string publicKeyPEM = readFile(pubPath.c_str());
    if (publicKeyPEM.empty()) return SYM_ERR_ENCRYPT;

    unsigned char aesKey[AES_KEY_SIZE];
    if (!generateRandomAESKey(aesKey, AES_KEY_SIZE)) return SYM_ERR_ENCRYPT;

    unsigned char* encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!rsaEncrypt(aesKey, AES_KEY_SIZE, publicKeyPEM.c_str(),
                    &encryptedKey, &encryptedLen)) {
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

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    writeEncryptedKeyToFile(path, encryptedKey, encryptedLen);
    free(encryptedKey);

    *outDB = db;
    return SYM_OK;
}

// ============================================================
// RSA 保护模式：打开（本地密钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_encrypted(
    const char* path, const char* storageDir,
    const char* password, SymphonyDB** outDB)
{
    if (!path || !storageDir || !outDB) return SYM_ERR_INTERNAL;

    if (!sym_rsa_has_keypair(storageDir)) return SYM_ERR_NOT_FOUND;

    unsigned char* encryptedKey = nullptr;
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

    unsigned char* aesKey = nullptr;
    size_t aesKeyLen = 0;
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, privateKeyPEM.c_str(),
                            &aesKey, &aesKeyLen);
    free(encryptedKey);

    if (!decOk || aesKeyLen != AES_KEY_SIZE) {
        if (aesKey) free(aesKey);
        return SYM_ERR_KEY;
    }

    auto* db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        free(aesKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, (int)aesKeyLen);
    free(aesKey);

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

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);

    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 硬编码 RSA 模式：创建
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_builtin(
    const char* path, SymphonyDB** outDB)
{
    if (!path || !outDB) return SYM_ERR_INTERNAL;

    if (strstr(BUILTIN_PUBLIC_KEY, "PLACEHOLDER") != nullptr) {
        return SYM_ERR_ENCRYPT;
    }

    unsigned char aesKey[AES_KEY_SIZE];
    if (!generateRandomAESKey(aesKey, AES_KEY_SIZE)) return SYM_ERR_ENCRYPT;

    unsigned char* encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!rsaEncrypt(aesKey, AES_KEY_SIZE, BUILTIN_PUBLIC_KEY,
                    &encryptedKey, &encryptedLen)) {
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

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        free(encryptedKey);
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    writeEncryptedKeyToFile(path, encryptedKey, encryptedLen);
    free(encryptedKey);

    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 硬编码 RSA 模式：打开（内置私钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin(
    const char* path, SymphonyDB** outDB)
{
    if (!path || !outDB) return SYM_ERR_INTERNAL;

    if (strstr(BUILTIN_PRIVATE_KEY, "PLACEHOLDER") != nullptr) {
        return SYM_ERR_ENCRYPT;
    }

    unsigned char* encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(path, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_NOT_FOUND;
    }

    unsigned char* aesKey = nullptr;
    size_t aesKeyLen = 0;
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, BUILTIN_PRIVATE_KEY,
                            &aesKey, &aesKeyLen);
    free(encryptedKey);

    if (!decOk || aesKeyLen != AES_KEY_SIZE) {
        if (aesKey) free(aesKey);
        return SYM_ERR_KEY;
    }

    auto* db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        free(aesKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, (int)aesKeyLen);
    free(aesKey);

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

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);

    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 硬编码 RSA 模式：打开（外部传入私钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin_with_key(
    const char* path, const char* privateKeyPEM, SymphonyDB** outDB)
{
    if (!path || !privateKeyPEM || !outDB) return SYM_ERR_INTERNAL;

    unsigned char* encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(path, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_NOT_FOUND;
    }

    unsigned char* aesKey = nullptr;
    size_t aesKeyLen = 0;
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, privateKeyPEM,
                            &aesKey, &aesKeyLen);
    free(encryptedKey);

    if (!decOk || aesKeyLen != AES_KEY_SIZE) {
        if (aesKey) free(aesKey);
        return SYM_ERR_KEY;
    }

    auto* db = new SymphonyDB();
    db->filePath = path;

    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        free(aesKey);
        delete db;
        return SYM_ERR_OPEN;
    }

    rc = sqlite3_key(db->handle, aesKey, (int)aesKeyLen);
    free(aesKey);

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

    // 自动应用 Schema
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }

    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);

    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 基础 SQL 执行
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec(
    SymphonyDB* db, const char* sql) {
    if (!db || !db->handle || !sql) return SYM_ERR_INTERNAL;

    char* errMsg = nullptr;
    int rc = sqlite3_exec(db->handle, sql, nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Unknown SQL error";
        sqlite3_free(errMsg);
        return SYM_ERR_SQL;
    }
    return SYM_OK;
}

// ============================================================
// Schema API
// ============================================================

SYMPHONYSQLITE_EXPORT void sym_db_set_schema(const char* schemaSQL) {
    if (schemaSQL && schemaSQL[0] != '\0') {
        g_customSchema = schemaSQL;
    } else {
        g_customSchema.clear();
    }
}

SYMPHONYSQLITE_EXPORT int sym_db_get_schema_version(SymphonyDB* db) {
    if (!db || !db->handle) return -1;

    sqlite3_stmt* stmt = nullptr;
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
// 错误信息
// ============================================================

SYMPHONYSQLITE_EXPORT const char* sym_db_last_error(SymphonyDB* db) {
    if (!db) return "Null database handle";
    return db->lastError.c_str();
}

// ============================================================
// 异步写入队列 API
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_start(SymphonyDB* db) {
    if (!db || !db->handle) return SYM_ERR_INTERNAL;

    if (!db->asyncQueue) {
        db->asyncQueue = new AsyncWriteQueue(db);
    }

    if (!db->asyncQueue->start()) {
        return SYM_ERR_BUSY;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_submit(
    SymphonyDB* db, SymWriteTask task, void* userData) {
    if (!db || !db->asyncQueue || !task) return SYM_ERR_INTERNAL;

    if (!db->asyncQueue->submit(task, userData)) {
        return SYM_ERR_BUSY;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_stop(SymphonyDB* db) {
    if (!db || !db->asyncQueue) return SYM_ERR_INTERNAL;

    db->asyncQueue->stop();
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_async_pending(SymphonyDB* db) {
    if (!db || !db->asyncQueue) return 0;
    return db->asyncQueue->pending();
}

// ============================================================
// 缓冲池 API
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_start(SymphonyDB* db, int maxSize) {
    if (!db || !db->handle) return SYM_ERR_INTERNAL;

    if (!db->bufferPool) {
        db->bufferPool = new BufferPool(db, maxSize);
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_write(SymphonyDB* db, const char* sql) {
    if (!db || !db->bufferPool || !sql) return SYM_ERR_INTERNAL;

    if (!db->bufferPool->write(sql)) {
        return SYM_ERR_BUSY;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_flush(SymphonyDB* db) {
    if (!db || !db->bufferPool) return SYM_ERR_INTERNAL;

    db->bufferPool->flush();
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_stop(SymphonyDB* db) {
    if (!db || !db->bufferPool) return SYM_ERR_INTERNAL;

    db->bufferPool->flush();
    delete db->bufferPool;
    db->bufferPool = nullptr;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_buffer_pending(SymphonyDB* db) {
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


// ============================================================
// mmap 控制
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_set_mmap_size(SymphonyDB* db, int64_t size) {
    if (!db || !db->handle) return SYM_ERR_INTERNAL;

    char sql[128];
    snprintf(sql, sizeof(sql), "PRAGMA mmap_size=%lld", (long long)size);
    char* errMsg = nullptr;
    int rc = sqlite3_exec(db->handle, sql, nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Failed to set mmap_size";
        sqlite3_free(errMsg);
        return SYM_ERR_SQL;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int64_t sym_db_get_mmap_size(SymphonyDB* db) {
    if (!db || !db->handle) return -1;

    sqlite3_stmt* stmt = nullptr;
    int64_t size = -1;
    if (sqlite3_prepare_v2(db->handle, "PRAGMA mmap_size", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            size = sqlite3_column_int64(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }
    return size;
}