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
#include <cstdlib>
#include <vector>
#include <map>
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
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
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
static void xorObfuscate(unsigned char *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        data[i] ^= 0xAA;
    }
}
// ============================================================
// 内部查询引擎（三个接口共用）
// ============================================================

struct QueryResult {
    int rowCount = 0;
    int colCount = 0;
    std::vector<std::vector<std::string>> data;
    std::vector<std::string> colNames;
    void clear() {
        for (auto &row : data) {
            for (auto &cell : row)
                symSecureClearString(cell);
            row.clear();
        }
        data.clear();
        for (auto &name : colNames)
            symSecureClearString(name);
        colNames.clear();
        rowCount = 0;
        colCount = 0;
    }
    ~QueryResult() {
        clear();
    }
};

// ============================================================
// 全局 Schema 配置
// ============================================================
static std::string g_customSchema;

// 进程内打开句柄登记：离线迁移必须拒绝同进程仍存活的源库句柄（含 Reader/异步队列/缓冲池）
static std::mutex g_openDbMutex;
static std::map<std::string, int> g_openDbPaths;

static std::string openDbPathKey(const std::string &path) {
#ifdef _WIN32
    char full[4096];
    DWORD n = GetFullPathNameA(path.c_str(), (DWORD)sizeof(full), full, nullptr);
    if (n > 0 && n < sizeof(full)) {
        std::string key(full, n);
        for (char &c : key) {
            if (c == '\\')
                c = '/';
            else
                c = (char)std::tolower((unsigned char)c);
        }
        return key;
    }
#else
    char buf[4096];
    if (realpath(path.c_str(), buf) != nullptr)
        return std::string(buf);
#endif
    return path;
}

static void registerOpenDbPath(const std::string &path) {
    std::lock_guard<std::mutex> lk(g_openDbMutex);
    g_openDbPaths[openDbPathKey(path)]++;
}

static void unregisterOpenDbPath(const std::string &path) {
    std::lock_guard<std::mutex> lk(g_openDbMutex);
    auto it = g_openDbPaths.find(openDbPathKey(path));
    if (it == g_openDbPaths.end())
        return;
    if (--it->second <= 0)
        g_openDbPaths.erase(it);
}

static bool hasOpenDbPath(const std::string &path) {
    std::lock_guard<std::mutex> lk(g_openDbMutex);
    auto it = g_openDbPaths.find(openDbPathKey(path));
    return it != g_openDbPaths.end() && it->second > 0;
}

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

static bool rsaEncrypt(const unsigned char *plain, int plainLen, const char *publicKeyPEM, unsigned char **outCipher,
                       size_t *outLen) {
    BIO *bio = BIO_new_mem_buf(publicKeyPEM, -1);
    if (!bio)
        return false;

    EVP_PKEY *pubKey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pubKey)
        return false;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pubKey, nullptr);
    if (!ctx) {
        EVP_PKEY_free(pubKey);
        return false;
    }

    bool ok = false;
    if (EVP_PKEY_encrypt_init(ctx) > 0 && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) > 0) {
        size_t outLenTemp = 0;
        if (EVP_PKEY_encrypt(ctx, nullptr, &outLenTemp, plain, plainLen) > 0) {
            std::unique_ptr<unsigned char, decltype(&free)> buf((unsigned char *)malloc(outLenTemp), &free);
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

static bool rsaDecrypt(const unsigned char *cipher, size_t cipherLen, const char *privateKeyPEM,
                       unsigned char **outPlain, size_t *outLen) {
    BIO *bio = BIO_new_mem_buf(privateKeyPEM, -1);
    if (!bio)
        return false;

    EVP_PKEY *privKey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!privKey)
        return false;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(privKey, nullptr);
    if (!ctx) {
        EVP_PKEY_free(privKey);
        return false;
    }

    bool ok = false;
    if (EVP_PKEY_decrypt_init(ctx) > 0 && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) > 0) {
        size_t outLenTemp = 0;
        if (EVP_PKEY_decrypt(ctx, nullptr, &outLenTemp, cipher, cipherLen) > 0) {
            std::unique_ptr<unsigned char, decltype(&free)> buf((unsigned char *)malloc(outLenTemp), &free);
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
    if (!file)
        return "";
    std::ostringstream ss;
    ss << file.rdbuf();
    return ss.str();
}

// 将加密的 AES 密钥写入 .key 文件
// 注意：Windows 下对已存在的隐藏文件以 "wb" 打开会失败（EACCES），
// 必须先清除隐藏属性再覆盖，否则库密钥与 .key 文件不一致（NEVER-028 根因类）。
static bool writeEncryptedKeyToFile(const char *dbPath, const unsigned char *cipher, size_t cipherLen) {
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

    FILE *f = fopen(keyPath.c_str(), "wb");
    if (!f)
        return false;
    bool ok = fwrite(FILE_MAGIC_START, 1, 4, f) == 4 && fwrite(FILE_MAGIC_END, 1, 4, f) == 4 &&
              fwrite(obfuscated.data(), 1, obfuscated.size(), f) == obfuscated.size();
    ok = (fflush(f) == 0) && ok;
    fclose(f);
    if (!ok)
        return false;

#ifdef _WIN32
    SetFileAttributesA(keyPath.c_str(), FILE_ATTRIBUTE_HIDDEN);
#endif

    return true;
}

// 从 .key 文件读取加密的 AES 密钥
static bool readEncryptedKeyFromFile(const char *dbPath, unsigned char **outCipher, size_t *outLen) {
    std::string keyPath = std::string(dbPath) + ".key";
    FILE *f = fopen(keyPath.c_str(), "rb");
    if (!f)
        return false;

    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    if (size < 8) {
        fclose(f);
        return false;
    }

    fseek(f, 0, SEEK_SET);
    char magic[4];
    fread(magic, 1, 4, f);
    if (memcmp(magic, FILE_MAGIC_START, 4) != 0) {
        fclose(f);
        return false;
    }
    fread(magic, 1, 4, f);
    if (memcmp(magic, FILE_MAGIC_END, 4) != 0) {
        fclose(f);
        return false;
    }

    size_t cipherLen = size - 8;
    std::unique_ptr<unsigned char, decltype(&free)> buf((unsigned char *)malloc(cipherLen), &free);
    if (!buf) {
        fclose(f);
        return false;
    }
    size_t got = fread(buf.get(), 1, cipherLen, f);
    fclose(f);
    if (got != cipherLen)
        return false;

    // XOR 混淆/还原（对称操作，非加密）
    xorObfuscate(buf.get(), cipherLen);

    *outCipher = buf.release();
    *outLen = cipherLen;
    return true;
}

// ============================================================
// 连接级 PRAGMA 统一初始化（主连接与 Reader 连接必须一致）
// 依据 plans/12-SQLITE-RISK-MATRIX.md A-1/A-2/A-3 与 plans/23：
//   - busy_timeout=5000    写锁冲突时等待而非立刻 SQLITE_BUSY
//   - trusted_schema=OFF   阻止恶意 VIEW/TRIGGER 在 schema 中调用函数/虚拟表
//   - foreign_keys=ON      外键约束显式开启（SQLite 默认关闭）
//   - synchronous=FULL     保持默认耐久性（不静默降级为 NORMAL/OFF）
// ============================================================

static void applyConnectionPragmas(sqlite3 *handle) {
    if (!handle)
        return;
    sqlite3_exec(handle, "PRAGMA foreign_keys = ON", nullptr, nullptr, nullptr);
    sqlite3_exec(handle, "PRAGMA busy_timeout = 5000", nullptr, nullptr, nullptr);
    sqlite3_exec(handle, "PRAGMA trusted_schema = OFF", nullptr, nullptr, nullptr);
    sqlite3_exec(handle, "PRAGMA synchronous = FULL", nullptr, nullptr, nullptr);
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
// 页级 cipher 选择与密钥应用（plans/24）
//   - 新库默认 aes256gcm + aes-256-gcm-siv（RFC 8452，28B reserved）
//   - 旧库保留 chacha20（ChaCha20-Poly1305）透明回退读取
//   - 32 字节新 AEAD 密钥使用 raw:bin: 旁路 KDF；旧 ChaCha 保持原 passphrase 语义
// ============================================================

static bool configurePageCipher(sqlite3 *handle, int cipher, int keyLen) {
    if (!handle || keyLen <= 0)
        return false;
    if (cipher == SYM_PAGE_CIPHER_AES256_GCM_SIV) {
        const int aesIdx = sqlite3mc_cipher_index("aes256gcm");
        if (aesIdx <= 0)
            return false;
        if (sqlite3mc_config(handle, "cipher", aesIdx) != aesIdx)
            return false;
        if (sqlite3mc_config_cipher(handle, "aes256gcm", "algorithm", 1) != 1)
            return false;
        if (keyLen != AES_KEY_SIZE) {
            // 非 32 字节兼容 passphrase 路径：显式固定 PBKDF2-HMAC-SHA512 参数，不依赖上游默认值
            if (sqlite3mc_config_cipher(handle, "aes256gcm", "kdf", 2) != 2)
                return false;
            if (sqlite3mc_config_cipher(handle, "aes256gcm", "kdf_iter", 210000) != 210000)
                return false;
        }
        return true;
    }
    if (cipher == SYM_PAGE_CIPHER_LEGACY_CHACHA20) {
        const int chachaIdx = sqlite3mc_cipher_index("chacha20");
        if (chachaIdx <= 0)
            return false;
        if (sqlite3mc_config(handle, "cipher", chachaIdx) != chachaIdx)
            return false;
        if (sqlite3mc_config_cipher(handle, "chacha20", "legacy", 0) != 0)
            return false;
        if (sqlite3mc_config_cipher(handle, "chacha20", "kdf_iter", 64007) != 64007)
            return false;
        if (sqlite3mc_config_cipher(handle, "chacha20", "plaintext_header_size", 0) != 0)
            return false;
        return true;
    }
    return false;
}

static bool applyPageKey(sqlite3 *handle, int cipher, const char *key, int keyLen) {
    if (!handle || !key || keyLen <= 0)
        return false;
    if (!configurePageCipher(handle, cipher, keyLen))
        return false;
    if (cipher == SYM_PAGE_CIPHER_AES256_GCM_SIV && keyLen == AES_KEY_SIZE) {
        std::string rawKey = "raw:bin:";
        rawKey.append(key, (size_t)AES_KEY_SIZE);
        const int rc = sqlite3_key(handle, rawKey.data(), (int)rawKey.size());
        OPENSSL_cleanse(rawKey.data(), rawKey.size());
        return rc == SQLITE_OK;
    }
    return sqlite3_key(handle, key, keyLen) == SQLITE_OK;
}

static bool applyPageRekey(sqlite3 *handle, int cipher, const char *newKey, int keyLen) {
    if (!handle || !newKey || keyLen <= 0)
        return false;
    if (!configurePageCipher(handle, cipher, keyLen))
        return false;
    if (cipher == SYM_PAGE_CIPHER_AES256_GCM_SIV && keyLen == AES_KEY_SIZE) {
        std::string rawKey = "raw:bin:";
        rawKey.append(newKey, (size_t)AES_KEY_SIZE);
        const int rc = sqlite3_rekey(handle, rawKey.data(), (int)rawKey.size());
        OPENSSL_cleanse(rawKey.data(), rawKey.size());
        return rc == SQLITE_OK;
    }
    return sqlite3_rekey(handle, newKey, keyLen) == SQLITE_OK;
}

static SymphonyError openKnownPageHandle(const char *path, int cipher, const char *key, int keyLen, sqlite3 **outHandle,
                                         std::string *outError) {
    if (!path || !key || keyLen <= 0 || !outHandle)
        return SYM_ERR_INTERNAL;
    *outHandle = nullptr;
    sqlite3 *h = nullptr;
    int rc = sqlite3_open(path, &h);
    if (rc != SQLITE_OK) {
        if (outError)
            *outError = h ? sqlite3_errmsg(h) : "sqlite3_open failed";
        if (h)
            sqlite3_close(h);
        return SYM_ERR_OPEN;
    }
    if (!applyPageKey(h, cipher, key, keyLen)) {
        if (outError)
            *outError = sqlite3_errmsg(h);
        sqlite3_close(h);
        return SYM_ERR_KEY;
    }
    char *errMsg = nullptr;
    rc = sqlite3_exec(h, "SELECT count(*) FROM sqlite_master", nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        if (outError) {
            *outError = (errMsg && *errMsg) ? errMsg : sqlite3_errmsg(h);
        }
        if (errMsg)
            sqlite3_free(errMsg);
        sqlite3_close(h);
        return SYM_ERR_KEY;
    }
    if (errMsg)
        sqlite3_free(errMsg);
    *outHandle = h;
    return SYM_OK;
}

static SymphonyError openEncryptedPageHandle(const char *path, const char *key, int keyLen, sqlite3 **outHandle,
                                             int *outCipher, std::string *outError) {
    if (!path || !key || keyLen <= 0 || !outHandle || !outCipher)
        return SYM_ERR_INTERNAL;
    *outHandle = nullptr;
    *outCipher = SYM_PAGE_CIPHER_UNKNOWN;
    static const int kCandidates[] = {SYM_PAGE_CIPHER_AES256_GCM_SIV, SYM_PAGE_CIPHER_LEGACY_CHACHA20};
    std::string lastErr;
    for (int cipher : kCandidates) {
        sqlite3 *h = nullptr;
        int rc = sqlite3_open(path, &h);
        if (rc != SQLITE_OK) {
            lastErr = h ? sqlite3_errmsg(h) : "sqlite3_open failed";
            if (h)
                sqlite3_close(h);
            if (outError)
                *outError = lastErr;
            return SYM_ERR_OPEN;
        }
        if (!applyPageKey(h, cipher, key, keyLen)) {
            lastErr = sqlite3_errmsg(h);
            sqlite3_close(h);
            if (outError)
                *outError = lastErr;
            return SYM_ERR_KEY;
        }
        sqlite3_stmt *stmt = nullptr;
        rc = sqlite3_prepare_v2(h, "SELECT count(*) FROM sqlite_master", -1, &stmt, nullptr);
        if (rc == SQLITE_OK) {
            const int stepRc = sqlite3_step(stmt);
            if (stepRc == SQLITE_ROW || stepRc == SQLITE_DONE) {
                sqlite3_finalize(stmt);
                *outHandle = h;
                *outCipher = cipher;
                return SYM_OK;
            }
            rc = sqlite3_errcode(h);
            if (rc == SQLITE_OK)
                rc = stepRc;
            sqlite3_finalize(stmt);
        } else {
            rc = sqlite3_errcode(h);
            if (rc == SQLITE_OK)
                rc = sqlite3_extended_errcode(h);
        }
        lastErr = sqlite3_errmsg(h);
        sqlite3_close(h);
        if (outError)
            *outError = lastErr;
        if (rc == SQLITE_NOTADB || rc == SQLITE_CORRUPT)
            continue;
        return SYM_ERR_OPEN;
    }
    if (outError && outError->empty())
        *outError = "Key verification failed";
    return SYM_ERR_KEY;
}

static SymphonyError openKeyedHandleForDb(SymphonyDB *db, const char *key, int keyLen) {
    if (!db)
        return SYM_ERR_INTERNAL;
    std::string err;
    int cipher = SYM_PAGE_CIPHER_UNKNOWN;
    SymphonyError e = openEncryptedPageHandle(db->filePath.c_str(), key, keyLen, &db->handle, &cipher, &err);
    if (e != SYM_OK) {
        setSymLastError(db, e, err.empty() ? "Failed to open encrypted database" : err.c_str());
        if (db->handle) {
            sqlite3_close(db->handle);
            db->handle = nullptr;
        }
        return e;
    }
    db->pageCipher = cipher;
    return SYM_OK;
}

// ============================================================
// 简单模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open(const char *path, const char *aesKey, int keyLen, SymphonyDB **outDB) {
    if (!path || !aesKey || keyLen <= 0 || !outDB)
        return SYM_ERR_INTERNAL;

    auto *db = new SymphonyDB();
    db->filePath = path;

    SymphonyError openErr = openKeyedHandleForDb(db, aesKey, keyLen);
    if (openErr != SYM_OK) {
        delete db;
        return openErr;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)", nullptr, nullptr, &errMsg) !=
        SQLITE_OK) {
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
    registerOpenDbPath(db->filePath);
    *outDB = db;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_close(SymphonyDB *db) {
    if (!db)
        return SYM_ERR_INTERNAL;
    unregisterOpenDbPath(db->filePath);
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
    // 释放 ReaderContext（先关闭独立只读连接，避免 sqlite3 句柄/WAL 读锁泄漏）
    if (db->reader) {
        if (db->reader->handle) {
            sqlite3_close_v2(db->reader->handle);
            db->reader->handle = nullptr;
        }
        db->reader.reset();
    }
    if (db->handle)
        sqlite3_close(db->handle);
    delete db;
    return SYM_OK;
}

// ============================================================
// RSA 密钥管理
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_rsa_generate_keypair(const char *storageDir, const char *password) {
    if (!storageDir)
        return SYM_ERR_INTERNAL;

    if (!fileExists(storageDir)) {
        if (!createDirectory(storageDir))
            return SYM_ERR_INTERNAL;
    }

    EVP_PKEY *pkey = EVP_PKEY_new();
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx || !pkey) {
        if (ctx)
            EVP_PKEY_CTX_free(ctx);
        if (pkey)
            EVP_PKEY_free(pkey);
        return SYM_ERR_ENCRYPT;
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096) <= 0 ||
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
        PEM_write_bio_PrivateKey(bio, pkey, EVP_aes_256_cbc(), (unsigned char *)password, (int)strlen(password),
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
    if (!storageDir)
        return 0;
    std::string privPath = std::string(storageDir) + "/private.pem";
    std::string pubPath = std::string(storageDir) + "/public.pem";
    return (fileExists(privPath.c_str()) && fileExists(pubPath.c_str())) ? 1 : 0;
}

SYMPHONYSQLITE_EXPORT char *sym_rsa_export_public_key(const char *storageDir) {
    if (!storageDir)
        return nullptr;
    std::string pubPath = std::string(storageDir) + "/public.pem";
    std::string content = readFile(pubPath.c_str());
    if (content.empty())
        return nullptr;
    char *result = (char *)malloc(content.size() + 1);
    if (!result)
        return nullptr;
    memcpy(result, content.c_str(), content.size() + 1);
    return result;
}

SYMPHONYSQLITE_EXPORT void sym_free_string(char *str) {
    if (str) {
        OPENSSL_cleanse(str, strlen(str) + 1);
        free(str);
    }
}

// ============================================================
// RSA 保护模式：创建（本地密钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_encrypted(const char *path, const char *storageDir,
                                                            const char *password, SymphonyDB **outDB) {
    (void)password;
    if (!path || !storageDir || !outDB)
        return SYM_ERR_INTERNAL;

    if (!sym_rsa_has_keypair(storageDir))
        return SYM_ERR_NOT_FOUND;

    std::string pubPath = std::string(storageDir) + "/public.pem";
    std::string publicKeyPEM = readFile(pubPath.c_str());
    if (publicKeyPEM.empty())
        return SYM_ERR_ENCRYPT;

    unsigned char aesKey[AES_KEY_SIZE];
    if (!generateRandomAESKey(aesKey, AES_KEY_SIZE))
        return SYM_ERR_ENCRYPT;

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!rsaEncrypt(aesKey, AES_KEY_SIZE, publicKeyPEM.c_str(), &encryptedKey, &encryptedLen)) {
        return SYM_ERR_ENCRYPT;
    }

    auto *db = new SymphonyDB();
    db->filePath = path;

    SymphonyError openErr = openKeyedHandleForDb(db, (const char *)aesKey, AES_KEY_SIZE);
    if (openErr != SYM_OK) {
        free(encryptedKey);
        OPENSSL_cleanse(aesKey, AES_KEY_SIZE);
        delete db;
        return openErr;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)", nullptr, nullptr, &errMsg) !=
        SQLITE_OK) {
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
    registerOpenDbPath(db->filePath);
    *outDB = db;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_with_pem(const char *path, const char *publicKeyPEM,
                                                           const char *privateKeyPEM, SymphonyDB **outDB) {
    if (!path || !publicKeyPEM || !privateKeyPEM || !outDB)
        return SYM_ERR_INTERNAL;

    unsigned char aesKey[AES_KEY_SIZE];
    if (!generateRandomAESKey(aesKey, AES_KEY_SIZE))
        return SYM_ERR_ENCRYPT;

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!rsaEncrypt(aesKey, AES_KEY_SIZE, publicKeyPEM, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_ENCRYPT;
    }

    auto *db = new SymphonyDB();
    db->filePath = path;

    SymphonyError openErr = openKeyedHandleForDb(db, (const char *)aesKey, AES_KEY_SIZE);
    if (openErr != SYM_OK) {
        free(encryptedKey);
        OPENSSL_cleanse(aesKey, AES_KEY_SIZE);
        delete db;
        return openErr;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)", nullptr, nullptr, &errMsg) !=
        SQLITE_OK) {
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
    registerOpenDbPath(db->filePath);
    *outDB = db;
    return SYM_OK;
}

// ============================================================
// RSA 保护模式：打开（本地密钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_encrypted(const char *path, const char *storageDir,
                                                          const char *password, SymphonyDB **outDB) {
    (void)password;
    if (!path || !storageDir || !outDB)
        return SYM_ERR_INTERNAL;

    if (!sym_rsa_has_keypair(storageDir))
        return SYM_ERR_NOT_FOUND;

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
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, privateKeyPEM.c_str(), &aesKey, &aesKeyLen);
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

    SymphonyError openErr = openKeyedHandleForDb(db, (const char *)aesKey, (int)aesKeyLen);

    // 擦除堆上的密钥明文
    OPENSSL_cleanse(aesKey, aesKeyLen);
    free(aesKey);

    if (openErr != SYM_OK) {
        delete db;
        return openErr;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)", nullptr, nullptr, &errMsg) !=
        SQLITE_OK) {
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
    registerOpenDbPath(db->filePath);
    *outDB = db;
    fprintf(stderr, "[DEBUG] sym_db_open_encrypted: SUCCESS\n");
    fflush(stderr);
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_with_pem(const char *path, const char *privateKeyPEM,
                                                         SymphonyDB **outDB) {
    if (!path || !privateKeyPEM || !outDB)
        return SYM_ERR_INTERNAL;

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(path, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_NOT_FOUND;
    }

    unsigned char *aesKey = nullptr;
    size_t aesKeyLen = 0;
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, privateKeyPEM, &aesKey, &aesKeyLen);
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

    SymphonyError openErr = openKeyedHandleForDb(db, (const char *)aesKey, (int)aesKeyLen);
    OPENSSL_cleanse(aesKey, aesKeyLen);
    free(aesKey);
    if (openErr != SYM_OK) {
        delete db;
        return openErr;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)", nullptr, nullptr, &errMsg) !=
        SQLITE_OK) {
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
    registerOpenDbPath(db->filePath);
    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 硬编码 RSA 模式：创建
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_builtin(const char *path, SymphonyDB **outDB) {
    if (!path || !outDB)
        return SYM_ERR_INTERNAL;

    if (strstr(loadBuiltinPublicKey().c_str(), "PLACEHOLDER") != nullptr) {
        return SYM_ERR_ENCRYPT;
    }

    unsigned char aesKey[AES_KEY_SIZE];
    if (!generateRandomAESKey(aesKey, AES_KEY_SIZE))
        return SYM_ERR_ENCRYPT;

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!rsaEncrypt(aesKey, AES_KEY_SIZE, loadBuiltinPublicKey().c_str(), &encryptedKey, &encryptedLen)) {
        return SYM_ERR_ENCRYPT;
    }

    auto *db = new SymphonyDB();
    db->filePath = path;

    SymphonyError openErr = openKeyedHandleForDb(db, (const char *)aesKey, AES_KEY_SIZE);
    if (openErr != SYM_OK) {
        free(encryptedKey);
        OPENSSL_cleanse(aesKey, AES_KEY_SIZE);
        delete db;
        return openErr;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)", nullptr, nullptr, &errMsg) !=
        SQLITE_OK) {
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
    registerOpenDbPath(db->filePath);
    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 硬编码 RSA 模式：打开（内置私钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin(const char *path, SymphonyDB **outDB) {
    if (!path || !outDB)
        return SYM_ERR_INTERNAL;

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
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, loadBuiltinPrivateKey().c_str(), &aesKey, &aesKeyLen);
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

    SymphonyError openErr = openKeyedHandleForDb(db, (const char *)aesKey, (int)aesKeyLen);

    // 擦除堆上的密钥明文
    OPENSSL_cleanse(aesKey, aesKeyLen);
    free(aesKey);

    if (openErr != SYM_OK) {
        delete db;
        return openErr;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)", nullptr, nullptr, &errMsg) !=
        SQLITE_OK) {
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
    registerOpenDbPath(db->filePath);
    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 硬编码 RSA 模式：打开（外部传入私钥）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin_with_key(const char *path, const char *privateKeyPEM,
                                                                 SymphonyDB **outDB) {
    if (!path || !privateKeyPEM || !outDB)
        return SYM_ERR_INTERNAL;

    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(path, &encryptedKey, &encryptedLen)) {
        return SYM_ERR_NOT_FOUND;
    }

    unsigned char *aesKey = nullptr;
    size_t aesKeyLen = 0;
    bool decOk = rsaDecrypt(encryptedKey, encryptedLen, privateKeyPEM, &aesKey, &aesKeyLen);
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

    SymphonyError openErr = openKeyedHandleForDb(db, (const char *)aesKey, (int)aesKeyLen);

    // 擦除堆上的密钥明文
    OPENSSL_cleanse(aesKey, aesKeyLen);
    free(aesKey);

    if (openErr != SYM_OK) {
        delete db;
        return openErr;
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "CREATE TABLE IF NOT EXISTS _sym_verify (id INTEGER)", nullptr, nullptr, &errMsg) !=
        SQLITE_OK) {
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
    registerOpenDbPath(db->filePath);
    *outDB = db;
    return SYM_OK;
}

// ============================================================
// 基础 SQL 执行
// ============================================================

// 单语句门禁：禁止堆叠查询（'; DROP TABLE ...'）
static bool hasTrailingSql(const char *tail) {
    if (!tail)
        return false;
    while (*tail && std::isspace((unsigned char)*tail))
        tail++;
    return *tail != '\0';
}

static void setSymLastError(SymphonyDB *db, SymphonyError code, const char *msg) {
    if (!db)
        return;
    db->lastErrorCode = (int)code;
    db->lastError = msg ? msg : "Unknown error";
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec(SymphonyDB *db, const char *sql) {
    if (!db || !sql)
        return SYM_ERR_INTERNAL;
    if (db->locked)
        return SYM_ERR_LOCKED;
    if (!db->handle)
        return SYM_ERR_INTERNAL;

    sqlite3_stmt *stmt = nullptr;
    const char *tail = nullptr;
    int rc = sqlite3_prepare_v2(db->handle, sql, -1, &stmt, &tail);
    if (rc != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }
    if (hasTrailingSql(tail)) {
        if (stmt)
            sqlite3_finalize(stmt);
        setSymLastError(db, SYM_ERR_SQL, "Stacked queries are not allowed");
        return SYM_ERR_SQL;
    }
    if (!stmt)
        return SYM_OK; // 空语句或纯注释

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec_params(SymphonyDB *db, const char *sql, const char **params,
                                                       int paramCount) {
    if (!db || !db->handle || !sql)
        return SYM_ERR_INTERNAL;

    sqlite3_stmt *stmt = nullptr;
    const char *tail = nullptr;
    int rc = sqlite3_prepare_v2(db->handle, sql, -1, &stmt, &tail);
    if (rc != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }
    if (hasTrailingSql(tail)) {
        if (stmt)
            sqlite3_finalize(stmt);
        setSymLastError(db, SYM_ERR_SQL, "Stacked queries are not allowed");
        return SYM_ERR_SQL;
    }
    if (!stmt)
        return SYM_OK;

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

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec_typed_params(SymphonyDB *db, const char *sql, const SymParam *params,
                                                             int paramCount) {
    if (!db || !db->handle || !sql)
        return SYM_ERR_INTERNAL;
    if (!params && paramCount > 0)
        return SYM_ERR_INTERNAL;

    sqlite3_stmt *stmt = nullptr;
    const char *tail = nullptr;
    int rc = sqlite3_prepare_v2(db->handle, sql, -1, &stmt, &tail);
    if (rc != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_SQL, sqlite3_errmsg(db->handle));
        return SYM_ERR_SQL;
    }
    if (hasTrailingSql(tail)) {
        if (stmt)
            sqlite3_finalize(stmt);
        setSymLastError(db, SYM_ERR_SQL, "Stacked queries are not allowed");
        return SYM_ERR_SQL;
    }
    if (!stmt)
        return SYM_OK;

    for (int i = 0; i < paramCount; i++) {
        switch (params[i].type) {
        case SYM_PARAM_TEXT:
            sqlite3_bind_text(stmt, i + 1, params[i].data ? (const char *)params[i].data : "", -1, SQLITE_TRANSIENT);
            break;
        case SYM_PARAM_INT64:
            sqlite3_bind_int64(stmt, i + 1, params[i].data ? *(const int64_t *)params[i].data : 0);
            break;
        case SYM_PARAM_DOUBLE:
            sqlite3_bind_double(stmt, i + 1, params[i].data ? *(const double *)params[i].data : 0.0);
            break;
        case SYM_PARAM_BLOB:
            sqlite3_bind_blob(stmt, i + 1, params[i].data, params[i].len, SQLITE_TRANSIENT);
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
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_bind_params(SymphonyDB *db, const char *sql, const SymParam *params,
                                                       int paramCount) {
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
    if (!db || !db->handle)
        return -1;

    sqlite3_stmt *stmt = nullptr;
    int version = -1;
    if (sqlite3_prepare_v2(db->handle, "SELECT MAX(version) FROM _sym_schema_version", -1, &stmt, nullptr) ==
        SQLITE_OK) {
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

static SymphonyError executeQuery(sqlite3 *handle, const char *sql, SymRowCallback rowCallback, void *rowUserData,
                                  SymProgressCallback progCallback, void *progUserData, int progressInterval,
                                  bool needTotal, // 是否查询总行数（COUNT(*) 包裹），默认 false 避免双查询开销
                                  SymQueryHandle *outHandle, SymQueryProgress *outProgress) {
    if (!handle || !sql)
        return SYM_ERR_INTERNAL;
    if (progressInterval <= 0)
        progressInterval = 100;

    int totalRows = -1;
    // 仅在 needTotal 为 true 时执行 COUNT(*) 包裹查询，避免大结果集双查询成本（D-008）
    if (needTotal) {
        char *countSql = nullptr;
        if (strstr(sql, "SELECT") == sql || strstr(sql, "select") == sql) {
            countSql = (char *)malloc(strlen(sql) + 64);
            snprintf(countSql, strlen(sql) + 64, "SELECT COUNT(*) FROM (%s)", sql);
            sqlite3_stmt *countStmt = nullptr;
            if (sqlite3_prepare_v2(handle, countSql, -1, &countStmt, nullptr) == SQLITE_OK) {
                if (sqlite3_step(countStmt) == SQLITE_ROW) {
                    totalRows = sqlite3_column_int(countStmt, 0);
                }
                sqlite3_finalize(countStmt);
            }
            OPENSSL_cleanse(countSql, strlen(countSql) + 1);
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
        result = (*outHandle) ? static_cast<QueryResult *>(*outHandle) : new QueryResult();
        result->clear();
        result->colCount = colCount;
        for (int i = 0; i < colCount; i++) {
            result->colNames.push_back(sqlite3_column_name(stmt, i) ? sqlite3_column_name(stmt, i) : "");
        }
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        currentRow++;

        if (result) {
            std::vector<std::string> row;
            for (int i = 0; i < colCount; i++) {
                const char *text = (const char *)sqlite3_column_text(stmt, i);
                row.push_back(text ? text : "");
            }
            result->data.push_back(std::move(row));
        }

        if (rowCallback) {
            std::vector<const char *> values(colCount);
            std::vector<const char *> names(colCount);
            for (int i = 0; i < colCount; i++) {
                values[i] = (const char *)sqlite3_column_text(stmt, i);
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

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_query(SymphonyDB *db, const char *sql, SymRowCallback rowCallback,
                                                 void *rowUserData, SymProgressCallback progCallback,
                                                 void *progUserData, int progressInterval) {
    if (!db || !db->handle || !sql)
        return SYM_ERR_INTERNAL;
    return executeQuery(db->handle, sql, rowCallback, rowUserData, progCallback, progUserData, progressInterval, false,
                        nullptr, nullptr);
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_query_params(SymphonyDB *db, const char *sql, const char **params,
                                                        int paramCount, SymRowCallback rowCallback, void *rowUserData,
                                                        SymProgressCallback progCallback, void *progUserData,
                                                        int progressInterval) {
    if (!db || !db->handle || !sql)
        return SYM_ERR_INTERNAL;
    if (progressInterval <= 0)
        progressInterval = 100;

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
                values[i] = (const char *)sqlite3_column_text(stmt, i);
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

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query(SymphonyDB *db, const char *sql, SymRowCallback rowCallback,
                                                    void *rowUserData, SymProgressCallback progCallback,
                                                    void *progUserData, int progressInterval) {
    if (!db || !sql)
        return SYM_ERR_INTERNAL;
    if (!db->reader || !db->reader->handle)
        return SYM_ERR_INTERNAL;

    char *sqlCopy = (char *)malloc(strlen(sql) + 1);
    strcpy(sqlCopy, sql);

    // 原子初始化进度
    db->reader->progressCurrentRow.store(0);
    db->reader->progressTotalRows.store(-1);
    db->reader->progressFinished.store(0);
    db->reader->progressErrorCode.store(0);

    // 捕获 weak_ptr，线程内 lock() 获取 shared_ptr 保证生命周期
    auto readerWeak = std::weak_ptr<ReaderContext>(db->reader);

    std::thread t([readerWeak, sqlCopy, rowCallback, rowUserData, progCallback, progUserData, progressInterval]() {
        // 立即 lock 获取 shared_ptr，保证 ReaderContext 活到线程结束
        auto reader = readerWeak.lock();
        if (!reader || !reader->handle) {
            OPENSSL_cleanse(sqlCopy, strlen(sqlCopy) + 1);
            free(sqlCopy);
            return;
        }

        SymQueryProgress prog;
        executeQuery(reader->handle, sqlCopy, rowCallback, rowUserData, progCallback, progUserData, progressInterval,
                     false, nullptr, &prog);

        // 原子写入进度
        reader->progressCurrentRow.store(prog.currentRow);
        reader->progressTotalRows.store(prog.totalRows);
        reader->progressFinished.store(prog.finished);
        reader->progressErrorCode.store(prog.errorCode);

        OPENSSL_cleanse(sqlCopy, strlen(sqlCopy) + 1);
        free(sqlCopy);
    });
    t.detach(); // 线程持有 shared_ptr(reader)，ReaderContext 活到线程结束

    return SYM_OK;
}

// ============================================================
// C. 异步批量查询（真异步：立即返回句柄，后台线程填充结果）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query_batch(SymphonyDB *db, const char *sql, SymQueryHandle *outHandle,
                                                          SymQueryProgress *outProgress) {
    if (!db || !sql || !outHandle)
        return SYM_ERR_INTERNAL;
    if (!db->reader || !db->reader->handle)
        return SYM_ERR_INTERNAL;

    char *sqlCopy = (char *)malloc(strlen(sql) + 1);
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
            OPENSSL_cleanse(sqlCopy, strlen(sqlCopy) + 1);
            free(sqlCopy);
            return;
        }

        SymQueryProgress prog;
        executeQuery(reader->handle, sqlCopy, nullptr, nullptr, nullptr, nullptr, 0, false,
                     reinterpret_cast<SymQueryHandle *>(&result), &prog);

        // 原子写入进度与结果句柄
        reader->progressCurrentRow.store(prog.currentRow);
        reader->progressTotalRows.store(prog.totalRows);
        reader->progressFinished.store(prog.finished);
        reader->progressErrorCode.store(prog.errorCode);
        reader->resultHandle = result;

        OPENSSL_cleanse(sqlCopy, strlen(sqlCopy) + 1);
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
    if (!handle)
        return 0;
    return ((QueryResult *)handle)->rowCount;
}

SYMPHONYSQLITE_EXPORT int sym_query_col_count(SymQueryHandle handle) {
    if (!handle)
        return 0;
    return ((QueryResult *)handle)->colCount;
}

SYMPHONYSQLITE_EXPORT const char *sym_query_get(SymQueryHandle handle, int row, int col) {
    if (!handle)
        return nullptr;
    QueryResult *r = (QueryResult *)handle;
    if (row < 0 || row >= r->rowCount || col < 0 || col >= r->colCount)
        return nullptr;
    return r->data[row][col].c_str();
}

SYMPHONYSQLITE_EXPORT const char *sym_query_col_name(SymQueryHandle handle, int col) {
    if (!handle)
        return nullptr;
    QueryResult *r = (QueryResult *)handle;
    if (col < 0 || col >= r->colCount)
        return nullptr;
    return r->colNames[col].c_str();
}

SYMPHONYSQLITE_EXPORT void sym_query_free(SymQueryHandle handle) {
    if (handle)
        delete (QueryResult *)handle;
}

// ============================================================
// 进度查询（B/C 模式）
// ============================================================

SYMPHONYSQLITE_EXPORT SymQueryProgress sym_query_progress(SymphonyDB *db) {
    SymQueryProgress p = {0, -1, -1, 0};
    if (!db || !db->reader)
        return p;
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
static const uint16_t SYM_SIDECAR_VERSION_V3 = 3; // v3（无页加密/列策略/KEK 列密钥信封）
static const uint8_t SYM_SIDECAR_KEYMODE_NONE = 0xFF;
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
    if (config && config->sym_path && *config->sym_path)
        return std::string(config->sym_path);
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
    if (!ctx)
        return;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 && EVP_DigestUpdate(ctx, salt, 16) == 1 &&
        EVP_DigestUpdate(ctx, key, keyLen) == 1 && EVP_DigestFinal_ex(ctx, digest, &digestLen) == 1 &&
        digestLen >= 16) {
        memcpy(outHash, digest, 16);
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    EVP_MD_CTX_free(ctx);
}

static void computeSymHmac(const unsigned char *key, size_t keyLen, const unsigned char *data, size_t dataLen,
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
    SymSecureStringGuard pemGuard(pem);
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

static bool writeSymSidecar(const char *dbPath, const SymEncryptConfig *config, int keyMode,
                            const std::vector<unsigned char> &masterKey, const unsigned char *wrapped,
                            size_t wrappedLen) {
    if (wrappedLen > 0xFFFF)
        return false;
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
    if (RAND_bytes(salt, 16) != 1)
        return false;
    body.insert(body.end(), salt, salt + 16);

    unsigned char keyHash[16];
    computeSymKeyHash(salt, masterKey.data(), masterKey.size(), keyHash);
    body.insert(body.end(), keyHash, keyHash + 16);

    putU16LE(u16, (uint16_t)wrappedLen);
    body.insert(body.end(), u16, u16 + 2);
    if (wrappedLen > 0 && wrapped)
        body.insert(body.end(), wrapped, wrapped + wrappedLen);

    unsigned char hmac[32];
    computeSymHmac(masterKey.data(), masterKey.size(), body.data(), body.size(), hmac);
    body.insert(body.end(), hmac, hmac + 32);

    std::string path = symSidecarPath(dbPath, config);
    FILE *f = fopen(path.c_str(), "wb");
    if (!f)
        return false;
    size_t written = fwrite(body.data(), 1, body.size(), f);
    fflush(f);
    fclose(f);
    OPENSSL_cleanse(salt, sizeof(salt));
    return written == body.size();
}

// 仅读取文件头模式字段，不校验密钥（用于在校验前确定 key_mode）
static SymphonyError peekSymSidecar(const char *dbPath, const SymEncryptConfig *config, uint8_t *outMode,
                                    uint8_t *outKeyMode, uint16_t *outVersion = nullptr) {
    std::string path = symSidecarPath(dbPath, config);
    FILE *f = fopen(path.c_str(), "rb");
    if (!f)
        return SYM_ERR_NOT_FOUND;
    unsigned char head[12];
    size_t got = fread(head, 1, sizeof(head), f);
    fclose(f);
    if (got != sizeof(head))
        return SYM_ERR_NOT_SYMPHONY_DB;
    if (memcmp(head, SYM_SIDECAR_MAGIC, 8) != 0)
        return SYM_ERR_NOT_SYMPHONY_DB;
    uint16_t version = getU16LE(head + 8);
    if (version > SYM_SIDECAR_VERSION_V3)
        return SYM_ERR_VERSION_TOO_NEW;
    if (version == SYM_SIDECAR_VERSION_V3) {
        if (head[10] > SYM_MODE_NONE || head[11] != SYM_SIDECAR_KEYMODE_NONE) {
            return SYM_ERR_METADATA;
        }
    } else if (head[10] > SYM_MODE_HYBRID || head[11] > 4) {
        return SYM_ERR_METADATA;
    }
    *outMode = head[10];
    *outKeyMode = head[11];
    if (outVersion)
        *outVersion = version;
    return SYM_OK;
}

static SymphonyError readSymSidecar(const char *dbPath, const SymEncryptConfig *config,
                                    const std::vector<unsigned char> &masterKey, SymSidecar *out) {
    std::string path = symSidecarPath(dbPath, config);
    FILE *f = fopen(path.c_str(), "rb");
    if (!f)
        return SYM_ERR_NOT_FOUND;

    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size < (long)SYM_SIDECAR_FIXED) {
        fclose(f);
        return SYM_ERR_NOT_SYMPHONY_DB;
    }

    std::vector<unsigned char> buf((size_t)size);
    if (fread(buf.data(), 1, (size_t)size, f) != (size_t)size) {
        fclose(f);
        return SYM_ERR_METADATA;
    }
    fclose(f);

    if (memcmp(buf.data(), SYM_SIDECAR_MAGIC, 8) != 0)
        return SYM_ERR_NOT_SYMPHONY_DB;
    uint16_t version = getU16LE(buf.data() + 8);
    if (version > SYM_SIDECAR_VERSION_V2)
        return SYM_ERR_VERSION_TOO_NEW;
    if (version != SYM_SIDECAR_VERSION)
        return SYM_ERR_METADATA; // v2 由主密码模式专用解析器处理

    uint8_t mode = buf[10];
    uint8_t keyMode = buf[11];
    if (mode > SYM_MODE_HYBRID || keyMode > 3)
        return SYM_ERR_METADATA;

    size_t wrappedLen = getU16LE(buf.data() + 50);
    if (size != (long)(SYM_SIDECAR_FIXED + wrappedLen))
        return SYM_ERR_METADATA;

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
    if (!db || !db->handle)
        return SYM_ERR_INTERNAL;
    const char *sql = "CREATE TABLE IF NOT EXISTS _sym_enc_meta ("
                      "table_name TEXT NOT NULL,"
                      "column_name TEXT,"
                      "key_version INTEGER NOT NULL DEFAULT 1,"
                      "key_mode INTEGER,"
                      "public_pem TEXT,"
                      "created_at TEXT DEFAULT (datetime('now')),"
                      "algo_mode INTEGER NOT NULL DEFAULT 0,"
                      "encode_type INTEGER NOT NULL DEFAULT 0,"
                      "PRIMARY KEY (table_name, column_name, key_version));";
    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, sql, nullptr, nullptr, &errMsg) != SQLITE_OK) {
        db->lastError = errMsg ? errMsg : "Failed to create _sym_enc_meta";
        sqlite3_free(errMsg);
        return SYM_ERR_METADATA;
    }
    sqlite3_exec(db->handle,
                 "CREATE INDEX IF NOT EXISTS idx_sym_enc_meta_table "
                 "ON _sym_enc_meta(table_name)",
                 nullptr, nullptr, nullptr);
    // 旧库 _sym_enc_meta 可能缺少扩展列：按需 ALTER，保持向后兼容
    bool hasAlgo = false, hasEncode = false;
    sqlite3_stmt *infoStmt = nullptr;
    if (sqlite3_prepare_v2(db->handle, "PRAGMA table_info(_sym_enc_meta)", -1, &infoStmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(infoStmt) == SQLITE_ROW) {
            const char *name = (const char *)sqlite3_column_text(infoStmt, 1);
            if (name && strcmp(name, "algo_mode") == 0)
                hasAlgo = true;
            if (name && strcmp(name, "encode_type") == 0)
                hasEncode = true;
        }
        sqlite3_finalize(infoStmt);
    }
    if (!hasAlgo) {
        sqlite3_exec(db->handle, "ALTER TABLE _sym_enc_meta ADD COLUMN algo_mode INTEGER NOT NULL DEFAULT 0", nullptr,
                     nullptr, nullptr);
    }
    if (!hasEncode) {
        sqlite3_exec(db->handle, "ALTER TABLE _sym_enc_meta ADD COLUMN encode_type INTEGER NOT NULL DEFAULT 0", nullptr,
                     nullptr, nullptr);
    }
    return SYM_OK;
}

static std::string derivePublicPemFromPrivate(const char *privatePem) {
    if (!privatePem)
        return "";
    BIO *bio = BIO_new_mem_buf(privatePem, -1);
    if (!bio)
        return "";
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey)
        return "";
    BIO *out = BIO_new(BIO_s_mem());
    if (!out) {
        EVP_PKEY_free(pkey);
        return "";
    }
    bool ok = PEM_write_bio_PUBKEY(out, pkey) == 1;
    EVP_PKEY_free(pkey);
    if (!ok) {
        BIO_free(out);
        return "";
    }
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
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
    p[2] = (unsigned char)((v >> 16) & 0xFF);
    p[3] = (unsigned char)((v >> 24) & 0xFF);
}

static uint32_t getU32LE(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static bool deriveKekFromPassword(const char *password, int passwordLen,
                                  const unsigned char salt[SYM_PASSWORD_SALT_SIZE], unsigned int iterations,
                                  unsigned char outKek[32]) {
    if (!password || passwordLen <= 0 || !salt || !outKek || iterations == 0)
        return false;
    if (PKCS5_PBKDF2_HMAC(password, passwordLen, salt, (int)SYM_PASSWORD_SALT_SIZE, (int)iterations, EVP_sha512(), 32,
                          outKek) != 1) {
        return false;
    }
    return true;
}

// 输出格式：nonce(12) || tag(16) || ciphertext
static bool aesGcmWrap(const unsigned char kek[32], const unsigned char *plain, size_t plainLen,
                       std::vector<unsigned char> &out) {
    out.assign(12 + 16 + plainLen, 0);
    if (RAND_bytes(out.data(), 12) != 1)
        return false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return false;
    int len = 0, flen = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, kek, out.data()) == 1 &&
              EVP_EncryptUpdate(ctx, out.data() + 28, &len, plain, (int)plainLen) == 1 &&
              EVP_EncryptFinal_ex(ctx, out.data() + 28 + len, &flen) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out.data() + 12) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok)
        return false;
    out.resize(28 + (size_t)len + (size_t)flen);
    return true;
}

static bool aesGcmUnwrap(const unsigned char kek[32], const unsigned char *blob, size_t blobLen,
                         std::vector<unsigned char> &out) {
    if (!blob || blobLen < 28)
        return false;
    size_t ctLen = blobLen - 28;
    out.assign(ctLen, 0);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return false;
    int len = 0, flen = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx, nullptr, nullptr, kek, blob) == 1 &&
              EVP_DecryptUpdate(ctx, out.data(), &len, blob + 28, (int)ctLen) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(blob + 12)) == 1 &&
              EVP_DecryptFinal_ex(ctx, out.data() + len, &flen) > 0;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        if (!out.empty())
            OPENSSL_cleanse(out.data(), out.size());
        out.clear();
        return false;
    }
    out.resize((size_t)len + (size_t)flen);
    return true;
}

static bool atomicWriteFile(const std::string &path, const unsigned char *data, size_t len) {
    std::string tmp = path + ".tmp";
    FILE *f = fopen(tmp.c_str(), "wb");
    if (!f)
        return false;
    bool ok = fwrite(data, 1, len, f) == len && fflush(f) == 0;
    fclose(f);
    if (!ok) {
        std::remove(tmp.c_str());
        return false;
    }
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

static bool writeSymSidecarV2(const char *dbPath, const SymEncryptConfig *config, SymEncryptMode mode,
                              const unsigned char salt[SYM_PASSWORD_SALT_SIZE], uint32_t iterations,
                              const unsigned char kek[32], const std::vector<unsigned char> &wrappedMc,
                              const std::vector<std::pair<int, std::vector<unsigned char>>> &ring) {
    std::vector<unsigned char> body;
    body.insert(body.end(), SYM_SIDECAR_MAGIC, SYM_SIDECAR_MAGIC + 8);
    unsigned char u16[2];
    putU16LE(u16, SYM_SIDECAR_VERSION_V2);
    body.insert(body.end(), u16, u16 + 2);
    body.push_back((unsigned char)mode);
    body.push_back(4); // key_mode=4 主密码
    body.insert(body.end(), 6, 0);
    body.insert(body.end(), salt, salt + SYM_PASSWORD_SALT_SIZE);
    unsigned char keyHash[16];
    computeSymKeyHash(salt, kek, 32, keyHash);
    body.insert(body.end(), keyHash, keyHash + 16);
    putU16LE(u16, (uint16_t)wrappedMc.size());
    body.insert(body.end(), u16, u16 + 2);
    body.insert(body.end(), wrappedMc.begin(), wrappedMc.end());

    unsigned char u32[4];
    putU32LE(u32, iterations);
    body.insert(body.end(), u32, u32 + 4);
    putU16LE(u16, (uint16_t)ring.size());
    body.insert(body.end(), u16, u16 + 2);
    for (const auto &entry : ring) {
        putU16LE(u16, (uint16_t)entry.first);
        body.insert(body.end(), u16, u16 + 2);
        putU16LE(u16, (uint16_t)entry.second.size());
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

static SymphonyError readSymSidecarV2(const char *dbPath, const SymEncryptConfig *config, const char *password,
                                      int passwordLen, SymSidecarV2 *out) {
    std::string path = symSidecarPath(dbPath, config);
    FILE *f = fopen(path.c_str(), "rb");
    if (!f)
        return SYM_ERR_NOT_FOUND;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size < 52 + 4 + 2 + 32) {
        fclose(f);
        return SYM_ERR_NOT_SYMPHONY_DB;
    }
    std::vector<unsigned char> buf((size_t)size);
    if (fread(buf.data(), 1, (size_t)size, f) != (size_t)size) {
        fclose(f);
        return SYM_ERR_METADATA;
    }
    fclose(f);

    if (memcmp(buf.data(), SYM_SIDECAR_MAGIC, 8) != 0)
        return SYM_ERR_NOT_SYMPHONY_DB;
    uint16_t version = getU16LE(buf.data() + 8);
    if (version > SYM_SIDECAR_VERSION_V2)
        return SYM_ERR_VERSION_TOO_NEW;
    if (version != SYM_SIDECAR_VERSION_V2 || buf[11] != 4)
        return SYM_ERR_METADATA;
    if (buf[10] > SYM_MODE_HYBRID)
        return SYM_ERR_METADATA;

    size_t bodyEnd = (size_t)size - 32;
    size_t pos = 18;
    memcpy(out->salt, buf.data() + pos, 16);
    pos += 16;
    const unsigned char *storedHash = buf.data() + pos;
    pos += 16;
    size_t mcLen = getU16LE(buf.data() + pos);
    pos += 2;
    if (mcLen != SYM_WRAP_BLOB_SIZE || pos + mcLen > bodyEnd)
        return SYM_ERR_METADATA;
    out->wrappedMc.assign(buf.begin() + pos, buf.begin() + pos + mcLen);
    pos += mcLen;
    if (pos + 4 + 2 > bodyEnd)
        return SYM_ERR_METADATA;
    out->iterations = getU32LE(buf.data() + pos);
    pos += 4;
    if (out->iterations == 0)
        return SYM_ERR_METADATA;
    size_t entryCount = getU16LE(buf.data() + pos);
    pos += 2;
    if (entryCount == 0 || entryCount > 1024)
        return SYM_ERR_METADATA;
    out->wrappedRing.clear();
    for (size_t i = 0; i < entryCount; i++) {
        if (pos + 4 > bodyEnd)
            return SYM_ERR_METADATA;
        int ver = (int)getU16LE(buf.data() + pos);
        pos += 2;
        size_t len = getU16LE(buf.data() + pos);
        pos += 2;
        if (pos + len > bodyEnd)
            return SYM_ERR_METADATA;
        out->wrappedRing.push_back({ver, std::vector<unsigned char>(buf.begin() + pos, buf.begin() + pos + len)});
        pos += len;
    }
    if (pos != bodyEnd)
        return SYM_ERR_METADATA;

    if (!password || passwordLen <= 0)
        return SYM_ERR_KEY;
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
    out->mode = (SymEncryptMode)buf[10];
    return SYM_OK;
}

struct SymV3ColumnPolicy {
    std::string table;
    std::string column;
    int key_version = 1;
    int key_mode = 0;
    int algo_mode = 0;
    int encode_type = 0;
};

struct SymV3Info {
    uint8_t mode = 0;
    uint8_t key_mode = SYM_SIDECAR_KEYMODE_NONE;
    uint8_t flags = 0;
    unsigned char salt[16] = {0};
    uint32_t iterations = 0;
    std::vector<unsigned char> wrappedKey;
    std::vector<SymV3ColumnPolicy> policies;
    bool hasRootKey = false;
    unsigned char rootKey[32] = {0};
    ~SymV3Info() {
        OPENSSL_cleanse(rootKey, sizeof(rootKey));
    }
};

static bool deriveV3Subkey(const unsigned char kek[32], const char *label, unsigned char out[32]) {
    unsigned int len = 0;
    if (!kek || !label || !out)
        return false;
    return HMAC(EVP_sha256(), kek, 32, (const unsigned char *)label, strlen(label), out, &len) != nullptr && len == 32;
}

static bool writeSymSidecarV3(const std::string &path, SymEncryptMode mode,
                              const std::vector<SymV3ColumnPolicy> &policies, const char *password, int passwordLen,
                              int iterations, const unsigned char *rootKey) {
    if (mode != SYM_MODE_NONE && mode != SYM_MODE_COLUMN && mode != SYM_MODE_TABLE) {
        return false;
    }
    if (policies.size() > 4096)
        return false;
    for (const auto &p : policies) {
        if (p.table.empty() || p.column.empty() || p.table.size() > 0xFFFF || p.column.size() > 0xFFFF ||
            p.key_version <= 0 || p.key_mode < 0 || p.key_mode > 3 || p.algo_mode < 0 || p.algo_mode > 3 ||
            p.encode_type < 0 || p.encode_type > 1) {
            return false;
        }
    }

    bool useEnvelope = (rootKey != nullptr);
    if (useEnvelope && (!password || passwordLen <= 0))
        return false;
    if (rootKey == nullptr && password != nullptr && passwordLen > 0)
        return false;
    unsigned int kdfIters = (iterations > 0) ? (unsigned int)iterations : SYM_PASSWORD_KDF_ITERATIONS_DEFAULT;
    unsigned char salt[16] = {0};
    unsigned char kek[32] = {0}, wrapKey[32] = {0}, macKey[32] = {0};
    std::vector<unsigned char> wrapped;
    uint8_t flags = 0;
    if (useEnvelope) {
        if (RAND_bytes(salt, sizeof(salt)) != 1)
            return false;
        if (!deriveKekFromPassword(password, passwordLen, salt, kdfIters, kek)) {
            OPENSSL_cleanse(kek, sizeof(kek));
            return false;
        }
        if (!deriveV3Subkey(kek, "sym-v3-wrap-key", wrapKey) || !deriveV3Subkey(kek, "sym-v3-mac-key", macKey) ||
            !aesGcmWrap(wrapKey, rootKey, SYM_DEK_SIZE, wrapped)) {
            OPENSSL_cleanse(kek, sizeof(kek));
            OPENSSL_cleanse(wrapKey, sizeof(wrapKey));
            OPENSSL_cleanse(macKey, sizeof(macKey));
            return false;
        }
        flags |= 0x01u;
    }

    std::vector<unsigned char> body;
    body.insert(body.end(), SYM_SIDECAR_MAGIC, SYM_SIDECAR_MAGIC + 8);
    unsigned char u16[2];
    unsigned char u32[4];
    putU16LE(u16, SYM_SIDECAR_VERSION_V3);
    body.insert(body.end(), u16, u16 + 2);
    body.push_back((unsigned char)mode);
    body.push_back(SYM_SIDECAR_KEYMODE_NONE);
    body.push_back(flags);
    body.push_back(0); // reserved
    body.insert(body.end(), salt, salt + 16);
    putU32LE(u32, useEnvelope ? kdfIters : 0);
    body.insert(body.end(), u32, u32 + 4);
    putU16LE(u16, (uint16_t)wrapped.size());
    body.insert(body.end(), u16, u16 + 2);
    putU32LE(u32, (uint32_t)policies.size());
    body.insert(body.end(), u32, u32 + 4);
    if (!wrapped.empty())
        body.insert(body.end(), wrapped.begin(), wrapped.end());

    for (const auto &p : policies) {
        putU16LE(u16, (uint16_t)p.table.size());
        body.insert(body.end(), u16, u16 + 2);
        body.insert(body.end(), p.table.begin(), p.table.end());
        putU16LE(u16, (uint16_t)p.column.size());
        body.insert(body.end(), u16, u16 + 2);
        body.insert(body.end(), p.column.begin(), p.column.end());
        putU32LE(u32, (uint32_t)p.key_version);
        body.insert(body.end(), u32, u32 + 4);
        body.push_back((unsigned char)p.key_mode);
        body.push_back((unsigned char)p.algo_mode);
        body.push_back((unsigned char)p.encode_type);
        body.push_back(0);
    }

    unsigned char digest[32] = {0};
    if (useEnvelope) {
        computeSymHmac(macKey, 32, body.data(), body.size(), digest);
    } else {
        unsigned int digestLen = 0;
        if (EVP_Digest(body.data(), body.size(), digest, &digestLen, EVP_sha256(), nullptr) != 1 || digestLen != 32) {
            OPENSSL_cleanse(kek, sizeof(kek));
            OPENSSL_cleanse(wrapKey, sizeof(wrapKey));
            OPENSSL_cleanse(macKey, sizeof(macKey));
            return false;
        }
    }
    body.insert(body.end(), digest, digest + 32);

    FILE *f = fopen(path.c_str(), "wb");
    bool ok = false;
    if (f) {
        ok = fwrite(body.data(), 1, body.size(), f) == body.size();
        ok = (fflush(f) == 0) && ok;
        if (fclose(f) != 0)
            ok = false;
    }
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(kek, sizeof(kek));
    OPENSSL_cleanse(wrapKey, sizeof(wrapKey));
    OPENSSL_cleanse(macKey, sizeof(macKey));
    OPENSSL_cleanse(digest, sizeof(digest));
    return ok;
}

static SymphonyError readSymSidecarV3(const std::string &path, const char *password, int passwordLen, SymV3Info *out,
                                      bool *outVerified) {
    if (!out)
        return SYM_ERR_INTERNAL;
    if (outVerified)
        *outVerified = false;
    FILE *f = fopen(path.c_str(), "rb");
    if (!f)
        return SYM_ERR_NOT_FOUND;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size < 72 || size > 16 * 1024 * 1024) {
        fclose(f);
        return (size < 0) ? SYM_ERR_METADATA : SYM_ERR_NOT_SYMPHONY_DB;
    }
    std::vector<unsigned char> buf((size_t)size);
    bool readOk = fread(buf.data(), 1, (size_t)size, f) == (size_t)size;
    fclose(f);
    if (!readOk)
        return SYM_ERR_METADATA;
    if (memcmp(buf.data(), SYM_SIDECAR_MAGIC, 8) != 0)
        return SYM_ERR_NOT_SYMPHONY_DB;
    uint16_t version = getU16LE(buf.data() + 8);
    if (version > SYM_SIDECAR_VERSION_V3)
        return SYM_ERR_VERSION_TOO_NEW;
    if (version != SYM_SIDECAR_VERSION_V3)
        return SYM_ERR_METADATA;

    size_t bodyEnd = (size_t)size - 32;
    size_t pos = 10;
    uint8_t mode = buf[pos++];
    uint8_t keyMode = buf[pos++];
    uint8_t flags = buf[pos++];
    uint8_t reserved = buf[pos++];
    if (keyMode != SYM_SIDECAR_KEYMODE_NONE || (flags & 0xFEu) != 0 || reserved != 0) {
        return SYM_ERR_METADATA;
    }
    if (mode != SYM_MODE_NONE && mode != SYM_MODE_COLUMN && mode != SYM_MODE_TABLE) {
        return SYM_ERR_METADATA;
    }
    unsigned char salt[16];
    memcpy(salt, buf.data() + pos, 16);
    pos += 16;
    if (pos + 4 + 2 + 4 > bodyEnd)
        return SYM_ERR_METADATA;
    uint32_t iterations = getU32LE(buf.data() + pos);
    pos += 4;
    size_t wrappedLen = getU16LE(buf.data() + pos);
    pos += 2;
    uint32_t columnCount = getU32LE(buf.data() + pos);
    pos += 4;
    if (columnCount > 4096 || pos > bodyEnd || wrappedLen > bodyEnd - pos) {
        return SYM_ERR_METADATA;
    }
    std::vector<unsigned char> wrapped(buf.begin() + (long)pos, buf.begin() + (long)(pos + wrappedLen));
    pos += wrappedLen;

    std::vector<SymV3ColumnPolicy> policies;
    policies.reserve(columnCount);
    for (uint32_t i = 0; i < columnCount; i++) {
        if (pos + 2 > bodyEnd)
            return SYM_ERR_METADATA;
        size_t tlen = getU16LE(buf.data() + pos);
        pos += 2;
        if (tlen == 0 || tlen > 1024 || pos + tlen + 2 > bodyEnd)
            return SYM_ERR_METADATA;
        SymV3ColumnPolicy p;
        p.table.assign((const char *)buf.data() + pos, tlen);
        pos += tlen;
        size_t clen = getU16LE(buf.data() + pos);
        pos += 2;
        if (clen == 0 || clen > 1024 || pos + clen + 8 > bodyEnd)
            return SYM_ERR_METADATA;
        p.column.assign((const char *)buf.data() + pos, clen);
        pos += clen;
        p.key_version = (int)getU32LE(buf.data() + pos);
        pos += 4;
        p.key_mode = buf[pos++];
        p.algo_mode = buf[pos++];
        p.encode_type = buf[pos++];
        pos++; // reserved
        if (p.key_version <= 0 || p.key_mode > 3 || p.algo_mode > 3 || p.encode_type > 1) {
            return SYM_ERR_METADATA;
        }
        policies.push_back(p);
    }
    if (pos != bodyEnd)
        return SYM_ERR_METADATA;

    const unsigned char *trailer = buf.data() + bodyEnd;
    bool hasEnvelope = (flags & 0x01u) != 0;
    bool hasRoot = false;
    unsigned char rootKey[32] = {0};
    bool verified = false;
    if (hasEnvelope) {
        if (wrappedLen != SYM_WRAP_BLOB_SIZE || iterations == 0)
            return SYM_ERR_METADATA;
        if (password && passwordLen > 0) {
            unsigned char kek[32] = {0}, wrapKey[32] = {0}, macKey[32] = {0};
            if (!deriveKekFromPassword(password, passwordLen, salt, iterations, kek)) {
                OPENSSL_cleanse(kek, sizeof(kek));
                return SYM_ERR_KEY;
            }
            if (!deriveV3Subkey(kek, "sym-v3-wrap-key", wrapKey) || !deriveV3Subkey(kek, "sym-v3-mac-key", macKey)) {
                OPENSSL_cleanse(kek, sizeof(kek));
                OPENSSL_cleanse(wrapKey, sizeof(wrapKey));
                OPENSSL_cleanse(macKey, sizeof(macKey));
                return SYM_ERR_KEY;
            }
            unsigned char calcMac[32] = {0};
            computeSymHmac(macKey, 32, buf.data(), bodyEnd, calcMac);
            bool macOk = CRYPTO_memcmp(calcMac, trailer, 32) == 0;
            OPENSSL_cleanse(calcMac, sizeof(calcMac));
            if (!macOk) {
                OPENSSL_cleanse(kek, sizeof(kek));
                OPENSSL_cleanse(wrapKey, sizeof(wrapKey));
                OPENSSL_cleanse(macKey, sizeof(macKey));
                return SYM_ERR_KEY_MISMATCH;
            }
            std::vector<unsigned char> unwrapped;
            bool unwrapOk =
                aesGcmUnwrap(wrapKey, wrapped.data(), wrapped.size(), unwrapped) && unwrapped.size() == SYM_DEK_SIZE;
            if (unwrapOk) {
                memcpy(rootKey, unwrapped.data(), SYM_DEK_SIZE);
                hasRoot = true;
                verified = true;
            }
            if (!unwrapped.empty())
                OPENSSL_cleanse(unwrapped.data(), unwrapped.size());
            OPENSSL_cleanse(kek, sizeof(kek));
            OPENSSL_cleanse(wrapKey, sizeof(wrapKey));
            OPENSSL_cleanse(macKey, sizeof(macKey));
            if (!unwrapOk) {
                OPENSSL_cleanse(rootKey, sizeof(rootKey));
                return SYM_ERR_METADATA;
            }
        }
    } else {
        if (wrappedLen != 0)
            return SYM_ERR_METADATA;
        unsigned char digest[32] = {0};
        unsigned int digestLen = 0;
        if (EVP_Digest(buf.data(), bodyEnd, digest, &digestLen, EVP_sha256(), nullptr) != 1 || digestLen != 32 ||
            CRYPTO_memcmp(digest, trailer, 32) != 0) {
            OPENSSL_cleanse(digest, sizeof(digest));
            return SYM_ERR_METADATA;
        }
        verified = true;
        OPENSSL_cleanse(digest, sizeof(digest));
    }

    out->mode = mode;
    out->key_mode = keyMode;
    out->flags = flags;
    memcpy(out->salt, salt, 16);
    out->iterations = iterations;
    out->wrappedKey = std::move(wrapped);
    out->policies = std::move(policies);
    out->hasRootKey = hasRoot;
    if (hasRoot)
        memcpy(out->rootKey, rootKey, 32);
    OPENSSL_cleanse(rootKey, sizeof(rootKey));
    if (outVerified)
        *outVerified = verified;
    return SYM_OK;
}

// 打开/重开 sqlite 句柄并验证密钥（供主密码模式与 unlock 复用）
static bool isPlainSqliteFile(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    char head[16];
    size_t got = fread(head, 1, sizeof(head), f);
    fclose(f);
    return got == sizeof(head) && memcmp(head, "SQLite format 3", 16) == 0;
}

static SymphonyError openUnencryptedInternal(const char *path, const SymEncryptConfig *config, SymphonyDB **outDB) {
    if (!path || !outDB)
        return SYM_ERR_INTERNAL;
    if (!fileExists(path))
        return SYM_ERR_NOT_FOUND;
    std::string sidecar = symSidecarPath(path, config);
    bool hasSidecar = fileExists(sidecar.c_str());
    SymEncryptMode mode = SYM_MODE_NONE;
    if (hasSidecar) {
        uint8_t fileMode = 0, fileKeyMode = 0;
        uint16_t version = 0;
        SymphonyError err = peekSymSidecar(path, config, &fileMode, &fileKeyMode, &version);
        if (err != SYM_OK)
            return err;
        if (version != SYM_SIDECAR_VERSION_V3)
            return SYM_ERR_MODE_MISMATCH;
        SymV3Info info;
        err = readSymSidecarV3(sidecar, nullptr, 0, &info, nullptr);
        if (err != SYM_OK)
            return err;
        if (info.mode != SYM_MODE_NONE && info.mode != SYM_MODE_COLUMN && info.mode != SYM_MODE_TABLE) {
            return SYM_ERR_METADATA;
        }
        if (config && config->mode != 0 && config->mode != (SymEncryptMode)info.mode) {
            return SYM_ERR_MODE_MISMATCH;
        }
        mode = (SymEncryptMode)info.mode;
    } else {
        if (!isPlainSqliteFile(path))
            return SYM_ERR_MODE_MISMATCH;
        if (config && config->mode != 0 && config->mode != SYM_MODE_NONE) {
            return SYM_ERR_MODE_MISMATCH;
        }
        mode = SYM_MODE_NONE;
    }
    sqlite3 *handle = nullptr;
    int rc = sqlite3_open(path, &handle);
    if (rc != SQLITE_OK) {
        if (handle)
            sqlite3_close(handle);
        return SYM_ERR_OPEN;
    }
    auto *db = new SymphonyDB();
    db->handle = handle;
    db->filePath = path;
    db->keyMode = SYM_KEY_MODE_NONE;
    db->encryptMode = mode;
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }
    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
    registerOpenDbPath(db->filePath);
    *outDB = db;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_unencrypted(const char *path, SymphonyDB **outDB) {
    if (!path || !outDB)
        return SYM_ERR_INTERNAL;
    auto *db = new SymphonyDB();
    db->filePath = path;
    db->keyMode = SYM_KEY_MODE_NONE;
    db->encryptMode = SYM_MODE_NONE;
    int rc = sqlite3_open(path, &db->handle);
    if (rc != SQLITE_OK) {
        setSymLastError(db, SYM_ERR_OPEN, sqlite3_errmsg(db->handle));
        if (db->handle)
            sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_OPEN;
    }
    SymphonyError schemaErr = applySchema(db);
    if (schemaErr != SYM_OK) {
        sqlite3_close(db->handle);
        delete db;
        return schemaErr;
    }
    sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
    std::vector<SymV3ColumnPolicy> policies;
    if (!writeSymSidecarV3(std::string(path) + ".sym", SYM_MODE_NONE, policies, nullptr, 0, 0, nullptr)) {
        sqlite3_close(db->handle);
        delete db;
        return SYM_ERR_METADATA;
    }
    registerOpenDbPath(db->filePath);
    *outDB = db;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_unencrypted(const char *path, SymphonyDB **outDB) {
    return openUnencryptedInternal(path, nullptr, outDB);
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_inspect_encryption(const char *path, SymEncryptionInfo *outInfo) {
    if (!path || !outInfo)
        return SYM_ERR_INTERNAL;
    if (outInfo->struct_size != sizeof(SymEncryptionInfo) && outInfo->struct_size != 0) {
        return SYM_ERR_INTERNAL;
    }
    memset(outInfo, 0, sizeof(SymEncryptionInfo));
    outInfo->struct_size = (uint32_t)sizeof(SymEncryptionInfo);
    outInfo->version = 1;
    outInfo->exists = fileExists(path) ? 1 : 0;
    outInfo->key_mode = SYM_KEY_MODE_NONE;
    if (!outInfo->exists)
        return SYM_ERR_NOT_FOUND;

    std::string sidecar = std::string(path) + ".sym";
    if (fileExists(sidecar.c_str())) {
        uint8_t fileMode = 0, fileKeyMode = 0;
        uint16_t version = 0;
        SymphonyError err = peekSymSidecar(path, nullptr, &fileMode, &fileKeyMode, &version);
        if (err != SYM_OK)
            return err;
        outInfo->sidecar_version = (int)version;
        if (version == SYM_SIDECAR_VERSION_V3) {
            SymV3Info info;
            err = readSymSidecarV3(sidecar, nullptr, 0, &info, nullptr);
            if (err != SYM_OK)
                return err;
            outInfo->page_encrypted = 0;
            outInfo->encrypt_mode = (int)info.mode;
            outInfo->column_count = (int)info.policies.size();
            int maxVer = 0;
            for (const auto &p : info.policies) {
                if (p.key_version > maxVer)
                    maxVer = p.key_version;
            }
            outInfo->key_version = maxVer;
            outInfo->key_mode = SYM_KEY_MODE_NONE;
        } else {
            outInfo->page_encrypted = 1;
            outInfo->encrypt_mode = (int)fileMode;
            outInfo->key_mode = (int)fileKeyMode;
            outInfo->key_version = 1;
        }
        return SYM_OK;
    }
    if (isPlainSqliteFile(path)) {
        outInfo->page_encrypted = 0;
        outInfo->encrypt_mode = (int)SYM_MODE_NONE;
        outInfo->column_count = 0;
        outInfo->key_version = 0;
        return SYM_OK;
    }
    // 旧库无 .sym 但非明文 SQLite 头：兼容 legacy 整库加密（无密钥无法确认 keyMode）
    outInfo->page_encrypted = 1;
    outInfo->encrypt_mode = (int)SYM_MODE_WHOLE_DB;
    outInfo->key_mode = SYM_KEY_MODE_NONE;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_get_column_root_key(const char *path, const char *password, int passwordLen,
                                                               unsigned char *outKey, int outCap) {
    if (!path || !password || passwordLen <= 0 || !outKey || outCap < (int)SYM_DEK_SIZE) {
        return SYM_ERR_INTERNAL;
    }
    std::string sidecar = std::string(path) + ".sym";
    if (!fileExists(sidecar.c_str()))
        return SYM_ERR_NOT_FOUND;
    SymV3Info info;
    SymphonyError err = readSymSidecarV3(sidecar, password, passwordLen, &info, nullptr);
    if (err != SYM_OK)
        return err;
    if (!info.hasRootKey)
        return SYM_ERR_KEY;
    memcpy(outKey, info.rootKey, SYM_DEK_SIZE);
    return SYM_OK;
}

static SymphonyError openHandleWithKey(SymphonyDB *db, const unsigned char *key, int keyLen) {
    if (!db || !key || keyLen <= 0)
        return SYM_ERR_INTERNAL;
    sqlite3 *h = nullptr;
    SymphonyError err = SYM_OK;
    if (db->pageCipher == SYM_PAGE_CIPHER_UNKNOWN) {
        int detected = SYM_PAGE_CIPHER_UNKNOWN;
        err = openEncryptedPageHandle(db->filePath.c_str(), (const char *)key, keyLen, &h, &detected, nullptr);
        if (err == SYM_OK)
            db->pageCipher = detected;
    } else {
        err = openKnownPageHandle(db->filePath.c_str(), db->pageCipher, (const char *)key, keyLen, &h, nullptr);
    }
    if (err != SYM_OK)
        return err;
    applyConnectionPragmas(h);
    db->handle = h;
    return SYM_OK;
}

// 用 KEK 包装内存中的 DEK_sym 环（raw ring -> wrapped ring）
static std::vector<std::pair<int, std::vector<unsigned char>>>
wrapSymRing(const unsigned char kek[32], const std::vector<std::pair<int, std::string>> &rawRing) {
    std::vector<std::pair<int, std::vector<unsigned char>>> out;
    for (const auto &kv : rawRing) {
        std::vector<unsigned char> blob;
        if (kv.second.size() == SYM_DEK_SIZE &&
            aesGcmWrap(kek, (const unsigned char *)kv.second.data(), SYM_DEK_SIZE, blob)) {
            out.push_back({kv.first, blob});
        }
    }
    return out;
}

// 以当前 KEK/盐/迭代次数重写 v2 sidecar（用于改密/轮换/整库 rekey 后的状态同步）
static bool writePasswordSidecarFromState(SymphonyDB *db, const SymEncryptConfig *config, const unsigned char kek[32],
                                          const unsigned char salt[SYM_PASSWORD_SALT_SIZE], uint32_t iterations,
                                          const std::vector<unsigned char> &wrappedMc) {
    auto ring = wrapSymRing(kek, db->symKeyRing);
    if (ring.size() != db->symKeyRing.size())
        return false;
    return writeSymSidecarV2(db->filePath.c_str(), config, db->encryptMode, salt, iterations, kek, wrappedMc, ring);
}

static SymphonyError createPasswordDb(const char *path, const SymEncryptConfig *config, SymphonyDB **outDB) {
    if (!config->master_key || config->master_key_len <= 0)
        return SYM_ERR_KEY;
    unsigned char dekMc[SYM_DEK_SIZE], dekSym[SYM_DEK_SIZE], salt[SYM_PASSWORD_SALT_SIZE];
    if (RAND_bytes(dekMc, sizeof(dekMc)) != 1 || RAND_bytes(dekSym, sizeof(dekSym)) != 1 ||
        RAND_bytes(salt, sizeof(salt)) != 1) {
        return SYM_ERR_KEY;
    }
    uint32_t iterations =
        (config->kdf_iterations > 0) ? (uint32_t)config->kdf_iterations : SYM_PASSWORD_KDF_ITERATIONS_DEFAULT;
    unsigned char kek[32] = {0};
    if (!deriveKekFromPassword(config->master_key, config->master_key_len, salt, iterations, kek)) {
        OPENSSL_cleanse(dekMc, sizeof(dekMc));
        OPENSSL_cleanse(dekSym, sizeof(dekSym));
        return SYM_ERR_KEY;
    }
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(path, (const char *)dekMc, (int)SYM_DEK_SIZE, &db);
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
    bool wrapOk = aesGcmWrap(kek, dekMc, SYM_DEK_SIZE, wrappedMc) && aesGcmWrap(kek, dekSym, SYM_DEK_SIZE, wrappedSym);
    bool writeOk =
        wrapOk && writeSymSidecarV2(path, config, config->mode, salt, iterations, kek, wrappedMc, {{1, wrappedSym}});
    if (!writeOk) {
        sym_db_close(db);
        OPENSSL_cleanse(dekMc, sizeof(dekMc));
        OPENSSL_cleanse(dekSym, sizeof(dekSym));
        OPENSSL_cleanse(kek, sizeof(kek));
        return SYM_ERR_METADATA;
    }
    db->keyMode = 4;
    db->aesKeyPlain.assign((const char *)dekMc, SYM_DEK_SIZE);
    db->symDek.assign((const char *)dekSym, SYM_DEK_SIZE);
    db->kek.assign((const char *)kek, 32);
    db->kdfSalt.assign((const char *)salt, SYM_PASSWORD_SALT_SIZE);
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

static SymphonyError openPasswordDb(const char *path, const SymEncryptConfig *config, SymphonyDB **outDB) {
    if (!config->master_key || config->master_key_len <= 0)
        return SYM_ERR_KEY;
    SymSidecarV2 sc;
    SymphonyError err = readSymSidecarV2(path, config, config->master_key, config->master_key_len, &sc);
    if (err != SYM_OK)
        return err;
    if (config->mode != 0 && config->mode != sc.mode) {
        OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
        return SYM_ERR_MODE_MISMATCH;
    }
    std::vector<unsigned char> dekMc, firstSym;
    bool unwrapOk =
        aesGcmUnwrap(sc.kek, sc.wrappedMc.data(), sc.wrappedMc.size(), dekMc) && dekMc.size() == SYM_DEK_SIZE;
    std::vector<std::pair<int, std::string>> ring;
    if (unwrapOk) {
        for (const auto &entry : sc.wrappedRing) {
            std::vector<unsigned char> raw;
            if (!aesGcmUnwrap(sc.kek, entry.second.data(), entry.second.size(), raw) || raw.size() != SYM_DEK_SIZE) {
                unwrapOk = false;
                break;
            }
            ring.push_back({entry.first, std::string((const char *)raw.data(), raw.size())});
            OPENSSL_cleanse(raw.data(), raw.size());
        }
    }
    if (unwrapOk && ring.empty())
        unwrapOk = false;
    if (!unwrapOk) {
        OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
        if (!dekMc.empty())
            OPENSSL_cleanse(dekMc.data(), dekMc.size());
        return SYM_ERR_KEY_MISMATCH;
    }
    SymphonyDB *tmp = nullptr;
    err = sym_db_open(path, (const char *)dekMc.data(), (int)dekMc.size(), &tmp);
    if (err != SYM_OK || !tmp) {
        OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
        OPENSSL_cleanse(dekMc.data(), dekMc.size());
        for (auto &kv : ring)
            OPENSSL_cleanse(&kv.second[0], kv.second.size());
        return err;
    }
    tmp->keyMode = 4;
    tmp->aesKeyPlain.assign((const char *)dekMc.data(), dekMc.size());
    tmp->kek.assign((const char *)sc.kek, 32);
    tmp->kdfSalt.assign((const char *)sc.salt, SYM_PASSWORD_SALT_SIZE);
    tmp->kdfIterations = sc.iterations;
    tmp->symKeyRing = ring;
    int currentVersion = 0;
    for (const auto &kv : ring)
        if (kv.first > currentVersion)
            currentVersion = kv.first;
    tmp->symKeyVersion = currentVersion;
    for (const auto &kv : ring) {
        if (kv.first == currentVersion)
            tmp->symDek = kv.second;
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

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_with_config(const char *path, const SymEncryptConfig *config,
                                                              int key_mode, SymphonyDB **outDB) {
    if (!path || !outDB)
        return SYM_ERR_INTERNAL;
    if (key_mode == SYM_KEY_MODE_NONE) {
        if (config && config->mode != SYM_MODE_NONE)
            return SYM_ERR_MODE_MISMATCH;
        return sym_db_create_unencrypted(path, outDB);
    }
    if (key_mode < 0 || key_mode > 4)
        return SYM_ERR_INTERNAL;
    if (config && config->mode == SYM_MODE_NONE)
        return SYM_ERR_MODE_MISMATCH;
    SymEncryptConfig defaultCfg = {};
    if (!config)
        config = &defaultCfg;
    if (config->mode < SYM_MODE_WHOLE_DB || config->mode > SYM_MODE_HYBRID)
        return SYM_ERR_METADATA;
    if (key_mode == 4)
        return createPasswordDb(path, config, outDB);

    SymphonyDB *db = nullptr;
    SymphonyError err = SYM_ERR_INTERNAL;
    switch (key_mode) {
    case 0:
        if (!config->master_key || config->master_key_len <= 0)
            return SYM_ERR_KEY;
        err = sym_db_open(path, config->master_key, config->master_key_len, &db);
        break;
    case 1:
        err = sym_db_create_encrypted(path, config->storage_dir ? config->storage_dir : "rsa_keys", nullptr, &db);
        break;
    case 2:
        err = sym_db_create_builtin(path, &db);
        break;
    case 3: {
        std::string pubPem = derivePublicPemFromPrivate(config->private_key_pem);
        if (pubPem.empty())
            return SYM_ERR_KEY;
        err = sym_db_create_with_pem(path, pubPem.c_str(), config->private_key_pem, &db);
        break;
    }
    }
    if (err != SYM_OK || !db)
        return err;

    if (config->mode != SYM_MODE_WHOLE_DB) {
        err = ensureEncMetaTable(db);
        if (err != SYM_OK) {
            sym_db_close(db);
            return err;
        }
    }

    std::vector<unsigned char> masterKey = resolveSymMasterKey(config, key_mode);
    if (masterKey.empty()) {
        sym_db_close(db);
        return SYM_ERR_KEY;
    }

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
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_ex(const char *path, const SymEncryptConfig *config, int key_mode,
                                                     SymphonyDB **outDB) {
    return sym_db_create_with_config(path, config, key_mode, outDB);
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_with_config(const char *path, const SymEncryptConfig *config,
                                                            SymphonyDB **outDB) {
    if (!path || !outDB)
        return SYM_ERR_INTERNAL;
    SymEncryptConfig defaultCfg = {};
    if (!config)
        config = &defaultCfg;

    std::string sidecar = symSidecarPath(path, config);
    FILE *probe = fopen(sidecar.c_str(), "rb");
    bool hasSidecar = (probe != nullptr);
    if (probe)
        fclose(probe);

    // 兼容路径：旧库无 .sym，按 MODE_WHOLE_DB 识别
    if (!hasSidecar) {
        if (config->mode == SYM_MODE_NONE) {
            return openUnencryptedInternal(path, config, outDB);
        }
        if (config->mode != 0 && config->mode != SYM_MODE_WHOLE_DB)
            return SYM_ERR_MODE_MISMATCH;
        SymphonyDB *db = nullptr;
        SymphonyError err;
        if (config->master_key && config->master_key_len > 0) {
            err = sym_db_open(path, config->master_key, config->master_key_len, &db);
        } else {
            err = sym_db_open_encrypted(path, config->storage_dir ? config->storage_dir : "rsa_keys", nullptr, &db);
        }
        if (err != SYM_OK)
            return err;
        db->encryptMode = SYM_MODE_WHOLE_DB;
        *outDB = db;
        return SYM_OK;
    }

    uint8_t fileMode = 0, fileKeyMode = 0;
    uint16_t fileVersion = 0;
    SymphonyError err = peekSymSidecar(path, config, &fileMode, &fileKeyMode, &fileVersion);
    if (err != SYM_OK)
        return err;
    if (config->mode != 0 && config->mode != (SymEncryptMode)fileMode) {
        return SYM_ERR_MODE_MISMATCH;
    }
    // v3 sidecar：无页加密模式（NONE/COLUMN/TABLE）与列策略/KEK 信封
    if (fileVersion == SYM_SIDECAR_VERSION_V3) {
        if (fileMode != SYM_MODE_NONE && fileMode != SYM_MODE_COLUMN && fileMode != SYM_MODE_TABLE) {
            return SYM_ERR_METADATA;
        }
        return openUnencryptedInternal(path, config, outDB);
    }
    // v2 sidecar 仅用于主密码模式（key_mode=4）
    if (fileVersion == SYM_SIDECAR_VERSION_V2 || fileKeyMode == 4) {
        if (fileVersion != SYM_SIDECAR_VERSION_V2 || fileKeyMode != 4)
            return SYM_ERR_METADATA;
        return openPasswordDb(path, config, outDB);
    }

    std::vector<unsigned char> masterKey = resolveSymMasterKey(config, fileKeyMode);
    SymSidecar sidecarInfo;
    err = readSymSidecar(path, config, masterKey, &sidecarInfo);
    OPENSSL_cleanse(masterKey.data(), masterKey.size());
    if (err != SYM_OK)
        return err;

    SymphonyDB *db = nullptr;
    switch (sidecarInfo.keyMode) {
    case 0:
        err = sym_db_open(path, config->master_key, config->master_key_len, &db);
        break;
    case 1:
        err = sym_db_open_encrypted(path, config->storage_dir ? config->storage_dir : "rsa_keys", nullptr, &db);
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
    if (err != SYM_OK || !db)
        return err;

    db->encryptMode = (SymEncryptMode)sidecarInfo.mode;
    if (db->encryptMode != SYM_MODE_WHOLE_DB) {
        err = ensureEncMetaTable(db);
        if (err != SYM_OK) {
            sym_db_close(db);
            return err;
        }
    }
    *outDB = db;
    return SYM_OK;
}

// 兼容别名（deprecated）：旧符号 sym_db_open_ex 保留，新代码请用 sym_db_open_with_config
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_ex(const char *path, const SymEncryptConfig *config,
                                                   SymphonyDB **outDB) {
    return sym_db_open_with_config(path, config, outDB);
}

SYMPHONYSQLITE_EXPORT SymEncryptMode sym_db_get_encrypt_mode(SymphonyDB *db) {
    return db ? db->encryptMode : SYM_MODE_WHOLE_DB;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_set_encrypted_column(SymphonyDB *db, const char *table_name,
                                                                const char *column_name, int key_version, int key_mode,
                                                                const char *public_pem) {
    if (!db || !db->handle || !table_name || key_version <= 0)
        return SYM_ERR_INTERNAL;
    SymphonyError err = ensureEncMetaTable(db);
    if (err != SYM_OK)
        return err;

    const char *sql = "INSERT OR REPLACE INTO _sym_enc_meta "
                      "(table_name, column_name, key_version, key_mode, public_pem) VALUES (?, ?, ?, ?, ?)";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        db->lastError = sqlite3_errmsg(db->handle);
        return SYM_ERR_SQL;
    }
    sqlite3_bind_text(stmt, 1, table_name, -1, SQLITE_TRANSIENT);
    if (column_name)
        sqlite3_bind_text(stmt, 2, column_name, -1, SQLITE_TRANSIENT);
    else
        sqlite3_bind_null(stmt, 2);
    sqlite3_bind_int(stmt, 3, key_version);
    sqlite3_bind_int(stmt, 4, key_mode);
    if (public_pem)
        sqlite3_bind_text(stmt, 5, public_pem, -1, SQLITE_TRANSIENT);
    else
        sqlite3_bind_null(stmt, 5);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        db->lastError = sqlite3_errmsg(db->handle);
        return SYM_ERR_SQL;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_db_list_encrypted_columns(SymphonyDB *db, SymEncryptedColumnInfo **out_columns,
                                                        size_t *out_count) {
    if (!out_columns || !out_count)
        return 0;
    *out_columns = nullptr;
    *out_count = 0;
    if (!db || !db->handle)
        return 0;

    const char *sql = "SELECT table_name, column_name, key_version, key_mode, created_at "
                      "FROM _sym_enc_meta ORDER BY table_name, column_name, key_version";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return 0; // 无 _sym_enc_meta 表（旧库或 MODE_WHOLE_DB）
    }

    size_t count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW)
        count++;
    sqlite3_reset(stmt);

    if (count == 0) {
        sqlite3_finalize(stmt);
        return 0;
    }
    SymEncryptedColumnInfo *arr = (SymEncryptedColumnInfo *)calloc(count, sizeof(*arr));
    if (!arr) {
        sqlite3_finalize(stmt);
        return 0;
    }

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
    if (!columns)
        return;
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
    symSecureClearString(s);
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_change_password(SymphonyDB *db, const char *newPassword,
                                                           int newPasswordLen) {
    if (!db || !newPassword || newPasswordLen <= 0)
        return SYM_ERR_INTERNAL;
    if (db->locked || !db->handle)
        return SYM_ERR_LOCKED;
    if (db->keyMode != 4)
        return SYM_ERR_INTERNAL;
    if (db->aesKeyPlain.size() != SYM_DEK_SIZE || db->symKeyRing.empty())
        return SYM_ERR_KEY;

    unsigned char salt[SYM_PASSWORD_SALT_SIZE];
    if (RAND_bytes(salt, sizeof(salt)) != 1)
        return SYM_ERR_KEY;
    uint32_t iterations = db->kdfIterations ? db->kdfIterations : SYM_PASSWORD_KDF_ITERATIONS_DEFAULT;
    unsigned char newKek[32] = {0};
    if (!deriveKekFromPassword(newPassword, newPasswordLen, salt, iterations, newKek)) {
        OPENSSL_cleanse(salt, sizeof(salt));
        return SYM_ERR_KEY;
    }

    std::vector<unsigned char> wrappedMc;
    bool wrapOk = aesGcmWrap(newKek, (const unsigned char *)db->aesKeyPlain.data(), SYM_DEK_SIZE, wrappedMc);
    auto ring = wrapSymRing(newKek, db->symKeyRing);
    bool ok =
        wrapOk && ring.size() == db->symKeyRing.size() &&
        writeSymSidecarV2(db->filePath.c_str(), nullptr, db->encryptMode, salt, iterations, newKek, wrappedMc, ring);
    if (!ok) {
        OPENSSL_cleanse(newKek, sizeof(newKek));
        OPENSSL_cleanse(salt, sizeof(salt));
        return SYM_ERR_METADATA;
    }
    wipeString(db->kek);
    db->kek.assign((const char *)newKek, 32);
    db->kdfSalt.assign((const char *)salt, SYM_PASSWORD_SALT_SIZE);
    db->kdfIterations = iterations;
    OPENSSL_cleanse(newKek, sizeof(newKek));
    OPENSSL_cleanse(salt, sizeof(salt));
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_lock(SymphonyDB *db) {
    if (!db)
        return SYM_ERR_INTERNAL;
    if (db->locked)
        return SYM_OK;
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
    for (auto &kv : db->symKeyRing)
        wipeString(kv.second);
    db->symKeyRing.clear();
    db->symKeyVersion = 0;
    db->locked = true;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_unlock(SymphonyDB *db, const char *password, int passwordLen) {
    if (!db)
        return SYM_ERR_INTERNAL;
    if (!db->locked)
        return SYM_OK;

    if (db->keyMode == SYM_KEY_MODE_NONE) {
        sqlite3 *h = nullptr;
        if (sqlite3_open(db->filePath.c_str(), &h) != SQLITE_OK) {
            if (h)
                sqlite3_close(h);
            return SYM_ERR_OPEN;
        }
        applyConnectionPragmas(h);
        db->handle = h;
        db->locked = false;
        return SYM_OK;
    }

    if (db->keyMode == 4) {
        if (!password || passwordLen <= 0)
            return SYM_ERR_KEY;
        SymSidecarV2 sc;
        SymphonyError err = readSymSidecarV2(db->filePath.c_str(), nullptr, password, passwordLen, &sc);
        if (err != SYM_OK)
            return err;
        std::vector<unsigned char> dekMc, raw;
        bool ok = aesGcmUnwrap(sc.kek, sc.wrappedMc.data(), sc.wrappedMc.size(), dekMc) && dekMc.size() == SYM_DEK_SIZE;
        std::vector<std::pair<int, std::string>> ring;
        if (ok) {
            for (const auto &entry : sc.wrappedRing) {
                raw.clear();
                if (!aesGcmUnwrap(sc.kek, entry.second.data(), entry.second.size(), raw) ||
                    raw.size() != SYM_DEK_SIZE) {
                    ok = false;
                    break;
                }
                ring.push_back({entry.first, std::string((const char *)raw.data(), raw.size())});
                OPENSSL_cleanse(raw.data(), raw.size());
            }
        }
        if (!ok || ring.empty()) {
            OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
            if (!dekMc.empty())
                OPENSSL_cleanse(dekMc.data(), dekMc.size());
            return SYM_ERR_KEY_MISMATCH;
        }
        err = openHandleWithKey(db, dekMc.data(), (int)dekMc.size());
        if (err != SYM_OK) {
            OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
            OPENSSL_cleanse(dekMc.data(), dekMc.size());
            return err;
        }
        db->aesKeyPlain.assign((const char *)dekMc.data(), dekMc.size());
        db->kek.assign((const char *)sc.kek, 32);
        db->kdfSalt.assign((const char *)sc.salt, SYM_PASSWORD_SALT_SIZE);
        db->kdfIterations = sc.iterations;
        db->symKeyRing = ring;
        int cur = 0;
        for (const auto &kv : ring)
            if (kv.first > cur)
                cur = kv.first;
        db->symKeyVersion = cur;
        for (const auto &kv : ring)
            if (kv.first == cur)
                db->symDek = kv.second;
        db->encryptMode = sc.mode;
        OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
        OPENSSL_cleanse(dekMc.data(), dekMc.size());
        db->locked = false;
        return SYM_OK;
    }

    if (db->keyMode == 0) {
        if (!password || passwordLen <= 0)
            return SYM_ERR_KEY;
        SymphonyError err = openHandleWithKey(db, (const unsigned char *)password, passwordLen);
        if (err != SYM_OK)
            return err;
        db->aesKeyPlain.assign(password, passwordLen);
        db->locked = false;
        return SYM_OK;
    }

    // keyMode 1/2/3：私钥来源保留在 db 中，重新解析 .key
    std::vector<unsigned char> dataKey;
    if (!resolveDataKeyBytes(db, &dataKey))
        return SYM_ERR_KEY;
    SymphonyError err = openHandleWithKey(db, dataKey.data(), (int)dataKey.size());
    OPENSSL_cleanse(dataKey.data(), dataKey.size());
    if (err != SYM_OK)
        return err;
    db->locked = false;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_db_is_locked(SymphonyDB *db) {
    return db ? (db->locked ? 1 : 0) : 1;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_rotate_sym_key(SymphonyDB *db, int *outNewVersion) {
    if (!db || !outNewVersion)
        return SYM_ERR_INTERNAL;
    if (db->locked || !db->handle)
        return SYM_ERR_LOCKED;
    if (db->keyMode != 4 || db->kek.size() != 32 || db->symKeyRing.empty()) {
        return SYM_ERR_INTERNAL;
    }

    unsigned char newSym[SYM_DEK_SIZE];
    if (RAND_bytes(newSym, sizeof(newSym)) != 1)
        return SYM_ERR_KEY;
    int newVersion = 1;
    for (const auto &kv : db->symKeyRing) {
        if (kv.first >= newVersion)
            newVersion = kv.first + 1;
    }
    db->symKeyRing.push_back({newVersion, std::string((const char *)newSym, SYM_DEK_SIZE)});

    std::vector<unsigned char> wrappedMc;
    bool wrapOk = aesGcmWrap((const unsigned char *)db->kek.data(), (const unsigned char *)db->aesKeyPlain.data(),
                             SYM_DEK_SIZE, wrappedMc);
    unsigned char salt[SYM_PASSWORD_SALT_SIZE] = {0};
    if (db->kdfSalt.size() >= SYM_PASSWORD_SALT_SIZE) {
        memcpy(salt, db->kdfSalt.data(), SYM_PASSWORD_SALT_SIZE);
    }
    bool ok = wrapOk && writePasswordSidecarFromState(db, nullptr, (const unsigned char *)db->kek.data(), salt,
                                                      db->kdfIterations, wrappedMc);
    if (!ok) {
        if (!db->symKeyRing.empty()) {
            wipeString(db->symKeyRing.back().second);
            db->symKeyRing.pop_back();
        }
        OPENSSL_cleanse(newSym, sizeof(newSym));
        return SYM_ERR_METADATA;
    }
    wipeString(db->symDek);
    db->symDek.assign((const char *)newSym, SYM_DEK_SIZE);
    db->symKeyVersion = newVersion;
    *outNewVersion = newVersion;
    OPENSSL_cleanse(newSym, sizeof(newSym));
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_db_get_sym_key(SymphonyDB *db, int version, unsigned char *outKey, int outCap) {
    if (!db || !outKey || outCap < (int)SYM_DEK_SIZE || db->locked)
        return -1;
    for (const auto &kv : db->symKeyRing) {
        if (kv.first == version && kv.second.size() == SYM_DEK_SIZE) {
            memcpy(outKey, kv.second.data(), SYM_DEK_SIZE);
            return (int)SYM_DEK_SIZE;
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
    if (!addr || len == 0)
        return -1;
#ifdef _WIN32
    return VirtualLock(addr, len) ? 0 : -1;
#else
    return mlock(addr, len) == 0 ? 0 : -1;
#endif
}

SYMPHONYSQLITE_EXPORT int sym_unlock_memory(void *addr, size_t len) {
    if (!addr || len == 0)
        return -1;
#ifdef _WIN32
    return VirtualUnlock(addr, len) ? 0 : -1;
#else
    return munlock(addr, len) == 0 ? 0 : -1;
#endif
}

SYMPHONYSQLITE_EXPORT int sym_secure_memcmp(const void *a, const void *b, size_t len) {
    if (!a || !b)
        return (a == b) ? 0 : 1;
    if (len == 0)
        return 0;
    return CRYPTO_memcmp(a, b, len);
}

// ============================================================
// SQL 注入防护辅助与错误信息控制（审计对齐）
// ============================================================

static std::atomic<int> g_errorDetailLevel{0};

SYMPHONYSQLITE_EXPORT char *sym_sql_escape_like(const char *input, char escapeChar) {
    if (!input)
        return nullptr;
    if (escapeChar == 0)
        escapeChar = '\\';
    size_t len = std::strlen(input);
    // 最坏情况每个字符都需要转义
    char *out = (char *)malloc(len * 2 + 1);
    if (!out)
        return nullptr;
    size_t j = 0;
    for (size_t i = 0; i < len; i++) {
        char c = input[i];
        if (c == '%' || c == '_' || c == escapeChar)
            out[j++] = escapeChar;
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
    if (!db)
        return "Null database handle";
    if (g_errorDetailLevel.load() >= 1) {
        switch (db->lastErrorCode) {
        case SYM_ERR_OPEN:
            return "Database open error (code 1); details suppressed";
        case SYM_ERR_KEY:
            return "Key error (code 2); details suppressed";
        case SYM_ERR_ENCRYPT:
            return "Encryption error (code 3); details suppressed";
        case SYM_ERR_SQL:
            return "SQL error (code 4); details suppressed";
        case SYM_ERR_BUSY:
            return "Database busy (code 5); details suppressed";
        case SYM_ERR_NOT_FOUND:
            return "Resource not found (code 6); details suppressed";
        case SYM_ERR_INTERNAL:
            return "Internal error (code 7); details suppressed";
        case SYM_ERR_NOT_SYMPHONY_DB:
            return "Invalid sidecar magic (code 8); details suppressed";
        case SYM_ERR_VERSION_TOO_NEW:
            return "Metadata version too new (code 9); details suppressed";
        case SYM_ERR_KEY_MISMATCH:
            return "Key mismatch (code 10); details suppressed";
        case SYM_ERR_MODE_MISMATCH:
            return "Mode mismatch (code 11); details suppressed";
        case SYM_ERR_METADATA:
            return "Metadata error (code 12); details suppressed";
        case SYM_ERR_UNSUPPORTED:
            return "Unsupported operation (code 14); details suppressed";
        case SYM_ERR_MIGRATION:
            return "Migration error (code 15); details suppressed";
        default:
            return "Error details suppressed";
        }
    }
    return db->lastError.c_str();
}

// ============================================================
// 异步写入队列 API
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_start(SymphonyDB *db) {
    if (!db || !db->handle)
        return SYM_ERR_INTERNAL;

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

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_submit(SymphonyDB *db, SymWriteTask task, void *userData) {
    if (!db || !db->asyncQueue || !task)
        return SYM_ERR_INTERNAL;

    if (!db->asyncQueue->submit(task, userData)) {
        return SYM_ERR_BUSY;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_stop(SymphonyDB *db) {
    if (!db || !db->asyncQueue)
        return SYM_ERR_INTERNAL;

    db->asyncQueue->stop();
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_async_pending(SymphonyDB *db) {
    if (!db || !db->asyncQueue)
        return 0;
    return db->asyncQueue->pending();
}

// ============================================================
// 缓冲池 API
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_start(SymphonyDB *db, int maxSize) {
    if (!db || !db->handle)
        return SYM_ERR_INTERNAL;

    if (!db->bufferPool) {
        db->bufferPool = new BufferPool(db, maxSize);
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_write(SymphonyDB *db, const char *sql) {
    if (!db || !db->bufferPool || !sql)
        return SYM_ERR_INTERNAL;

    if (!db->bufferPool->write(sql)) {
        return SYM_ERR_BUSY;
    }
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_flush(SymphonyDB *db) {
    if (!db || !db->bufferPool)
        return SYM_ERR_INTERNAL;

    db->bufferPool->flush();
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_stop(SymphonyDB *db) {
    if (!db || !db->bufferPool)
        return SYM_ERR_INTERNAL;

    db->bufferPool->flush();
    delete db->bufferPool;
    db->bufferPool = nullptr;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT int sym_buffer_pending(SymphonyDB *db) {
    if (!db || !db->bufferPool)
        return 0;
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

SYMPHONYSQLITE_EXPORT const char *sym_version(void) {
    return SYMPHONYSQLITE_VERSION;
}
// ============================================================
// mmap 控制
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_set_mmap_size(SymphonyDB *db, int64_t size) {
    if (!db || !db->handle)
        return SYM_ERR_INTERNAL;

    char sql[128];
    snprintf(sql, sizeof(sql), "PRAGMA mmap_size=%lld", (long long)size);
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
    if (!db || !db->handle)
        return -1;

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
    if (!db || !db->reader)
        return false;

    int rc = sqlite3_open(db->filePath.c_str(), &db->reader->handle);
    if (rc != SQLITE_OK)
        return false;

    if (db->keyMode == SYM_KEY_MODE_NONE) {
        applyConnectionPragmas(db->reader->handle);
        return true;
    }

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
            unsigned char *encryptedKey = nullptr;
            size_t encryptedLen = 0;
            if (readEncryptedKeyFromFile(db->filePath.c_str(), &encryptedKey, &encryptedLen)) {
                unsigned char *outKey = nullptr;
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

    const int readerCipher =
        db->pageCipher != SYM_PAGE_CIPHER_UNKNOWN ? db->pageCipher : SYM_PAGE_CIPHER_AES256_GCM_SIV;
    const bool readerKeyOk = applyPageKey(db->reader->handle, readerCipher, (const char *)aesKey, 32);
    OPENSSL_cleanse(aesKey, 32);

    if (!readerKeyOk) {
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
    if (!db || !outKey)
        return false;
    outKey->clear();
    if (db->keyMode == SYM_KEY_MODE_NONE)
        return false;
    if (db->keyMode == 0 || db->keyMode == 4) {
        if (db->aesKeyPlain.empty())
            return false;
        outKey->assign(db->aesKeyPlain.begin(), db->aesKeyPlain.end());
        return true;
    }
    unsigned char *encryptedKey = nullptr;
    size_t encryptedLen = 0;
    if (!readEncryptedKeyFromFile(db->filePath.c_str(), &encryptedKey, &encryptedLen)) {
        return false;
    }
    std::string privPem;
    if (db->keyMode == 1)
        privPem = readFile((db->storageDir + "/private.pem").c_str());
    else if (db->keyMode == 2)
        privPem = loadBuiltinPrivateKey();
    else
        privPem = db->externalPrivateKeyPEM;

    unsigned char *plainKey = nullptr;
    size_t plainLen = 0;
    bool ok = !privPem.empty() && rsaDecrypt(encryptedKey, encryptedLen, privPem.c_str(), &plainKey, &plainLen);
    free(encryptedKey);
    if (ok && plainKey && plainLen > 0) {
        outKey->assign(plainKey, plainKey + plainLen);
        OPENSSL_cleanse(plainKey, plainLen);
        free(plainKey);
        return true;
    }
    if (plainKey) {
        OPENSSL_cleanse(plainKey, plainLen);
        free(plainKey);
    }
    return false;
}

// 拷贝 sidecar 文件（.key/.sym）；源不存在时静默跳过
static bool copySidecarFile(const std::string &srcPath, const std::string &dstPath) {
    FILE *src = fopen(srcPath.c_str(), "rb");
    if (!src)
        return true; // 不存在则无需拷贝
#ifdef _WIN32
    // Windows 下目标若为已存在的隐藏文件，先清属性再覆盖
    DWORD attrs = GetFileAttributesA(dstPath.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_HIDDEN)) {
        SetFileAttributesA(dstPath.c_str(), FILE_ATTRIBUTE_NORMAL);
    }
#endif
    FILE *dst = fopen(dstPath.c_str(), "wb");
    if (!dst) {
        fclose(src);
        return false;
    }
    char buf[8192];
    size_t n;
    bool ok = true;
    while ((n = fread(buf, 1, sizeof(buf), src)) > 0) {
        if (fwrite(buf, 1, n, dst) != n) {
            ok = false;
            break;
        }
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
        if (keyLen != (int)SYM_DEK_SIZE || db->kek.size() != 32 || db->kdfSalt.size() != SYM_PASSWORD_SALT_SIZE) {
            return false;
        }
        std::vector<unsigned char> wrappedMc;
        if (!aesGcmWrap((const unsigned char *)db->kek.data(), (const unsigned char *)newAesKey, SYM_DEK_SIZE,
                        wrappedMc)) {
            return false;
        }
        unsigned char salt[SYM_PASSWORD_SALT_SIZE];
        memcpy(salt, db->kdfSalt.data(), SYM_PASSWORD_SALT_SIZE);
        if (!writePasswordSidecarFromState(db, nullptr, (const unsigned char *)db->kek.data(), salt, db->kdfIterations,
                                           wrappedMc)) {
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
        if (db->keyMode == 1)
            pubPem = readFile((db->storageDir + "/public.pem").c_str());
        else if (db->keyMode == 2)
            pubPem = loadBuiltinPublicKey();
        else
            pubPem = derivePublicPemFromPrivate(db->externalPrivateKeyPEM.c_str());

        unsigned char *cipher = nullptr;
        size_t cipherLen = 0;
        if (pubPem.empty() ||
            !rsaEncrypt((const unsigned char *)newAesKey, keyLen, pubPem.c_str(), &cipher, &cipherLen)) {
            return false;
        }
        bool ok = writeEncryptedKeyToFile(db->filePath.c_str(), cipher, cipherLen);
        wrapped.assign(cipher, cipher + cipherLen);
        memset(cipher, 0, cipherLen);
        free(cipher);
        if (!ok)
            return false;
    }

    // 刷新 .sym sidecar（若存在）：keyMode 0 主密钥哈希变化，1/2/3 包装密钥变化
    uint8_t symMode = 0, symKeyMode = 0;
    if (peekSymSidecar(db->filePath.c_str(), nullptr, &symMode, &symKeyMode) == SYM_OK) {
        SymEncryptConfig cfg = {};
        cfg.mode = (SymEncryptMode)symMode;
        SymEncryptConfig mkCfg = {};
        if (db->keyMode == 0) {
            // keyMode 0：主密钥即 AES 密钥（已变更为 newAesKey）
            mkCfg.master_key = newAesKey;
            mkCfg.master_key_len = keyLen;
        }
        mkCfg.storage_dir = db->storageDir.c_str();
        mkCfg.private_key_pem = db->externalPrivateKeyPEM.c_str();
        std::vector<unsigned char> masterKey = resolveSymMasterKey(&mkCfg, db->keyMode);
        if (masterKey.empty())
            return false;
        bool ok = writeSymSidecar(db->filePath.c_str(), &cfg, db->keyMode, masterKey, wrapped.data(), wrapped.size());
        OPENSSL_cleanse(masterKey.data(), masterKey.size());
        if (!ok)
            return false;
    }
    return true;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_rekey(SymphonyDB *db, const char *newAesKey, int keyLen) {
    if (!db || !db->handle || !newAesKey || keyLen <= 0)
        return SYM_ERR_INTERNAL;
    if (db->keyMode == SYM_KEY_MODE_NONE)
        return SYM_ERR_UNSUPPORTED;

    // sqlite3mc 的 rekey 不支持 WAL 日志模式：先切 DELETE（隐含 checkpoint），完成后再恢复 WAL
    std::string prevJournalMode;
    {
        sqlite3_stmt *st = nullptr;
        if (sqlite3_prepare_v2(db->handle, "PRAGMA journal_mode", -1, &st, nullptr) == SQLITE_OK) {
            if (sqlite3_step(st) == SQLITE_ROW) {
                const unsigned char *t = sqlite3_column_text(st, 0);
                if (t)
                    prevJournalMode = (const char *)t;
            }
            sqlite3_finalize(st);
        }
    }
    bool wasWal = (prevJournalMode == "wal");
    if (wasWal) {
        sqlite3_exec(db->handle, "PRAGMA wal_checkpoint(TRUNCATE)", nullptr, nullptr, nullptr);
        sqlite3_exec(db->handle, "PRAGMA journal_mode=DELETE", nullptr, nullptr, nullptr);
    }

    if (!applyPageRekey(db->handle, db->pageCipher, newAesKey, keyLen)) {
        if (wasWal)
            sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
        setSymLastError(db, SYM_ERR_KEY, sqlite3_errmsg(db->handle));
        return SYM_ERR_KEY;
    }

    if (wasWal) {
        sqlite3_exec(db->handle, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
    }

    char *errMsg = nullptr;
    if (sqlite3_exec(db->handle, "SELECT count(*) FROM sqlite_master", nullptr, nullptr, &errMsg) != SQLITE_OK) {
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

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_backup(SymphonyDB *db, const char *backupPath) {
    if (!db || !db->handle || !backupPath)
        return SYM_ERR_INTERNAL;

    // 无页加密库（NONE/明文，可能含 v3 列信封）：使用无密钥 Backup API 并仅复制 .sym
    if (db->keyMode == SYM_KEY_MODE_NONE) {
        sqlite3 *dst = nullptr;
        if (sqlite3_open(backupPath, &dst) != SQLITE_OK) {
            if (dst)
                sqlite3_close(dst);
            setSymLastError(db, SYM_ERR_OPEN, "Cannot open backup destination");
            return SYM_ERR_OPEN;
        }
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
        std::string srcPath = db->filePath;
        if (!copySidecarFile(srcPath + ".sym", std::string(backupPath) + ".sym")) {
            setSymLastError(db, SYM_ERR_METADATA, "Failed to copy mode sidecar file");
            return SYM_ERR_METADATA;
        }
        std::remove((std::string(backupPath) + ".key").c_str());
        return SYM_OK;
    }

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
        if (dst)
            sqlite3_close(dst);
        setSymLastError(db, SYM_ERR_OPEN, "Cannot open backup destination");
        return SYM_ERR_OPEN;
    }
    const int backupCipher =
        db->pageCipher != SYM_PAGE_CIPHER_UNKNOWN ? db->pageCipher : SYM_PAGE_CIPHER_AES256_GCM_SIV;
    if (!applyPageKey(dst, backupCipher, (const char *)dataKey.data(), (int)dataKey.size())) {
        sqlite3_close(dst);
        OPENSSL_cleanse(dataKey.data(), dataKey.size());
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

// ============================================================
// ADR-020：选择性加密迁移（无页 NONE / 列 / 表 / 整库 / HYBRID）
// ============================================================

static const char *const MIGRATE_SUFFIXES[6] = {"", ".key", ".sym", "-wal", "-shm", "-journal"};

static std::string migrateTempBase(const std::string &dbPath) {
    return dbPath + ".sym-migrate.tmp";
}
static std::string migrateBackupBase(const std::string &dbPath) {
    return dbPath + ".sym-migrate.bak";
}
static std::string migrateJournalPath(const std::string &dbPath) {
    return dbPath + ".sym-migrate.journal";
}
static std::string migrateLockPath(const std::string &dbPath) {
    return dbPath + ".sym-migrate.lock";
}
static std::string migrateSidecarPath(const std::string &dbPath) {
    return dbPath + ".sym";
}

static void syncFileToDisk(FILE *f) {
    if (!f)
        return;
    fflush(f);
#ifdef _WIN32
    _commit(_fileno(f));
#else
    fsync(fileno(f));
#endif
}

static void removePathIfExists(const std::string &path) {
    if (!path.empty())
        std::remove(path.c_str());
}

static void wipeByteVector(std::vector<unsigned char> &v) {
    symSecureClearByteVector(v);
}

static bool writeMigrationJournal(const std::string &path, const char *state, const bool orig[6]) {
    FILE *f = fopen(path.c_str(), "wb");
    if (!f)
        return false;
    fprintf(f, "SYM_MIGRATE_JOURNAL_V1\nstate=%s\norig=%d %d %d %d %d %d\n", state, orig[0] ? 1 : 0, orig[1] ? 1 : 0,
            orig[2] ? 1 : 0, orig[3] ? 1 : 0, orig[4] ? 1 : 0, orig[5] ? 1 : 0);
    syncFileToDisk(f);
    return fclose(f) == 0;
}

static bool readMigrationJournal(const std::string &path, std::string &state, bool orig[6]) {
    std::string text = readFile(path.c_str());
    if (text.empty())
        return false;
    size_t p = text.find("SYM_MIGRATE_JOURNAL_V1");
    if (p == std::string::npos)
        return false;
    size_t sp = text.find("state=");
    if (sp == std::string::npos)
        return false;
    sp += 6;
    size_t se = text.find('\n', sp);
    state = text.substr(sp, se == std::string::npos ? std::string::npos : se - sp);
    if (!state.empty() && state.back() == '\r')
        state.pop_back();
    size_t op = text.find("orig=");
    if (op == std::string::npos)
        return false;
    op += 5;
    size_t oe = text.find('\n', op);
    std::string origLine = text.substr(op, oe == std::string::npos ? std::string::npos : oe - op);
    std::istringstream iss(origLine);
    int vals[6] = {0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 6; i++) {
        if (!(iss >> vals[i]))
            return false;
        orig[i] = (vals[i] != 0);
    }
    return state == "prepared" || state == "backed_up" || state == "installing" || state == "installed";
}

static void cleanupTempGroup(const std::string &dbPath) {
    std::string base = migrateTempBase(dbPath);
    for (const char *suffix : MIGRATE_SUFFIXES) {
        removePathIfExists(base + suffix);
    }
}

static void cleanupBackupGroup(const std::string &dbPath) {
    std::string base = migrateBackupBase(dbPath);
    for (const char *suffix : MIGRATE_SUFFIXES) {
        removePathIfExists(base + suffix);
    }
}

static SymphonyError recoverMigrationInternal(const std::string &dbPath) {
    std::string journal = migrateJournalPath(dbPath);
    if (!fileExists(journal.c_str())) {
        removePathIfExists(migrateLockPath(dbPath));
        cleanupTempGroup(dbPath);
        return SYM_OK;
    }
    std::string state;
    bool orig[6] = {false, false, false, false, false, false};
    if (!readMigrationJournal(journal, state, orig))
        return SYM_ERR_MIGRATION;
    bool installing = (state == "installing" || state == "installed");
    std::string backupBase = migrateBackupBase(dbPath);
    for (int i = 0; i < 6; i++) {
        std::string oldPath = dbPath + MIGRATE_SUFFIXES[i];
        std::string bakPath = backupBase + MIGRATE_SUFFIXES[i];
        if (fileExists(bakPath.c_str())) {
            removePathIfExists(oldPath);
            if (std::rename(bakPath.c_str(), oldPath.c_str()) != 0) {
                return SYM_ERR_MIGRATION;
            }
        } else if (installing && !orig[i]) {
            removePathIfExists(oldPath);
        }
    }
    cleanupTempGroup(dbPath);
    removePathIfExists(journal);
    removePathIfExists(migrateLockPath(dbPath));
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_recover_migration(const char *db_path) {
    if (!db_path || !*db_path)
        return SYM_ERR_INTERNAL;
    return recoverMigrationInternal(db_path);
}

static bool acquireMigrationLock(const std::string &dbPath) {
    std::string path = migrateLockPath(dbPath);
    if (fileExists(path.c_str()))
        return false;
#ifdef _WIN32
    int fd = _open(path.c_str(), _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0)
        return false;
    _close(fd);
#else
    int fd = ::open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0)
        return false;
    ::close(fd);
#endif
    return true;
}

struct MigrationLockGuard {
    std::string dbPath;
    bool owned = false;
    explicit MigrationLockGuard(const std::string &p) : dbPath(p) {}
    ~MigrationLockGuard() {
        if (owned)
            removePathIfExists(migrateLockPath(dbPath));
    }
};

struct MigColSpec {
    std::string table;
    std::string column;
    int key_mode = 0;
    int key_version = 1;
    int algo_mode = 0;
    int encode_type = 0;
    std::vector<unsigned char> key_bytes;
    bool auto_key = false;
    std::string public_pem;
    std::string private_pem;
    std::string storage_dir;
    std::string password;
    ~MigColSpec() {
        symSecureClearByteVector(key_bytes);
        symSecureClearString(password);
        symSecureClearString(private_pem);
    }
};

static std::string migColId(const std::string &table, const std::string &column) {
    return table + std::string(1, '\x1F') + column;
}

static SymColCryptoConfig makeColCryptoConfig(const MigColSpec &s) {
    SymColCryptoConfig c;
    memset(&c, 0, sizeof(c));
    c.table = s.table.c_str();
    c.column = s.column.c_str();
    c.keyMode = s.key_mode;
    c.aesKey = s.key_bytes.empty() ? nullptr : (const char *)s.key_bytes.data();
    c.aesKeyLen = (int)s.key_bytes.size();
    c.mode = s.algo_mode;
    c.encodeType = s.encode_type;
    c.keyVersion = s.key_version;
    c.publicKeyPEM = s.public_pem.empty() ? nullptr : s.public_pem.c_str();
    c.privateKeyPEM = s.private_pem.empty() ? nullptr : s.private_pem.c_str();
    c.storageDir = s.storage_dir.empty() ? nullptr : s.storage_dir.c_str();
    c.password = s.password.empty() ? nullptr : s.password.c_str();
    return c;
}

static void wipeColSpecs(std::map<std::string, MigColSpec> &specs) {
    for (auto &kv : specs) {
        symSecureClearByteVector(kv.second.key_bytes);
        symSecureClearString(kv.second.password);
        symSecureClearString(kv.second.private_pem);
    }
}

static std::string quoteIdent(const std::string &name) {
    std::string out = "\"";
    for (char ch : name) {
        if (ch == '"')
            out += "\"\"";
        else
            out += ch;
    }
    out += "\"";
    return out;
}

struct MigTableCol {
    std::string name;
    std::string type;
    int pk = 0;
    int hidden = 0;
};

static bool getTableColumns(sqlite3 *handle, const std::string &table, std::vector<MigTableCol> &cols) {
    cols.clear();
    std::string sql = "PRAGMA table_xinfo(" + quoteIdent(table) + ")";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(handle, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
        return false;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        MigTableCol c;
        const unsigned char *nm = sqlite3_column_text(stmt, 1);
        const unsigned char *tp = sqlite3_column_text(stmt, 2);
        c.name = nm ? (const char *)nm : "";
        c.type = tp ? (const char *)tp : "";
        c.pk = sqlite3_column_int(stmt, 5);
        c.hidden = sqlite3_column_int(stmt, 6);
        cols.push_back(c);
    }
    sqlite3_finalize(stmt);
    return !cols.empty();
}

static bool isTextDeclaredType(const std::string &type) {
    std::string upper;
    upper.reserve(type.size());
    for (char ch : type)
        upper += (char)std::toupper((unsigned char)ch);
    return upper.find("TEXT") != std::string::npos;
}

static bool tableIsWithoutRowid(sqlite3 *handle, const std::string &table) {
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(handle, "PRAGMA table_list", -1, &stmt, nullptr) != SQLITE_OK) {
        return false;
    }
    bool wr = false;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *nm = sqlite3_column_text(stmt, 1);
        if (nm && table == (const char *)nm) {
            wr = sqlite3_column_int(stmt, 4) != 0;
            break;
        }
    }
    sqlite3_finalize(stmt);
    return wr;
}

static bool columnIsIndexedOrForeignKey(sqlite3 *handle, const std::string &table, const std::string &column) {
    std::string idxSql = "PRAGMA index_list(" + quoteIdent(table) + ")";
    sqlite3_stmt *stmt = nullptr;
    bool found = false;
    if (sqlite3_prepare_v2(handle, idxSql.c_str(), -1, &stmt, nullptr) == SQLITE_OK) {
        std::vector<std::string> idxNames;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char *nm = sqlite3_column_text(stmt, 1);
            if (nm)
                idxNames.push_back((const char *)nm);
        }
        sqlite3_finalize(stmt);
        for (const auto &idx : idxNames) {
            std::string infoSql = "PRAGMA index_info(" + quoteIdent(idx) + ")";
            sqlite3_stmt *is = nullptr;
            if (sqlite3_prepare_v2(handle, infoSql.c_str(), -1, &is, nullptr) == SQLITE_OK) {
                while (sqlite3_step(is) == SQLITE_ROW) {
                    const unsigned char *nm = sqlite3_column_text(is, 2);
                    if (nm && column == (const char *)nm) {
                        found = true;
                        break;
                    }
                }
                sqlite3_finalize(is);
            }
            if (found)
                break;
        }
    }
    if (found)
        return true;
    std::string fkSql = "PRAGMA foreign_key_list(" + quoteIdent(table) + ")";
    stmt = nullptr;
    if (sqlite3_prepare_v2(handle, fkSql.c_str(), -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char *from = sqlite3_column_text(stmt, 3);
            if (from && column == (const char *)from) {
                found = true;
                break;
            }
        }
        sqlite3_finalize(stmt);
    }
    if (found)
        return true;
    // 检查是否有其它表的外键引用同一张表/列（主键/唯一/普通列被引用时也不允许列加密）
    stmt = nullptr;
    if (sqlite3_prepare_v2(handle, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE '_sym_%'", -1,
                           &stmt, nullptr) == SQLITE_OK) {
        std::vector<std::string> tables;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char *nm = sqlite3_column_text(stmt, 0);
            if (nm)
                tables.push_back((const char *)nm);
        }
        sqlite3_finalize(stmt);
        for (const auto &t : tables) {
            std::string fk = "PRAGMA foreign_key_list(" + quoteIdent(t) + ")";
            sqlite3_stmt *fs = nullptr;
            if (sqlite3_prepare_v2(handle, fk.c_str(), -1, &fs, nullptr) == SQLITE_OK) {
                while (sqlite3_step(fs) == SQLITE_ROW) {
                    const unsigned char *refTable = sqlite3_column_text(fs, 2);
                    const unsigned char *to = sqlite3_column_text(fs, 4);
                    if (refTable && to && table == (const char *)refTable && column == (const char *)to) {
                        found = true;
                        break;
                    }
                }
                sqlite3_finalize(fs);
            }
            if (found)
                break;
        }
    }
    return found;
}

static SymphonyError validateSupportedColumn(sqlite3 *handle, const std::string &table, const std::string &column) {
    if (table.empty() || column.empty())
        return SYM_ERR_UNSUPPORTED;
    if (tableIsWithoutRowid(handle, table))
        return SYM_ERR_UNSUPPORTED;
    std::vector<MigTableCol> cols;
    if (!getTableColumns(handle, table, cols))
        return SYM_ERR_UNSUPPORTED;
    const MigTableCol *found = nullptr;
    for (const auto &c : cols) {
        if (c.name == column) {
            found = &c;
            break;
        }
    }
    if (!found)
        return SYM_ERR_UNSUPPORTED;
    if (found->pk != 0 || found->hidden != 0)
        return SYM_ERR_UNSUPPORTED;
    if (!isTextDeclaredType(found->type))
        return SYM_ERR_UNSUPPORTED;
    if (columnIsIndexedOrForeignKey(handle, table, column))
        return SYM_ERR_UNSUPPORTED;
    return SYM_OK;
}

static SymphonyError expandTableSpec(sqlite3 *handle, const std::string &table, const SymColCryptoConfig *srcConfig,
                                     MigColSpec *outTemplate, std::map<std::string, MigColSpec> &out) {
    if (tableIsWithoutRowid(handle, table))
        return SYM_ERR_UNSUPPORTED;
    std::vector<MigTableCol> cols;
    if (!getTableColumns(handle, table, cols) || cols.empty())
        return SYM_ERR_UNSUPPORTED;
    // 表=所有受支持列逐列策略：任一列不受支持则预检拒绝，禁止静默跳过
    for (const auto &c : cols) {
        if (validateSupportedColumn(handle, table, c.name) != SYM_OK) {
            return SYM_ERR_UNSUPPORTED;
        }
    }
    for (const auto &c : cols) {
        MigColSpec spec = *outTemplate;
        spec.table = table;
        spec.column = c.name;
        if (srcConfig && srcConfig->keyMode == 0 && srcConfig->aesKey && srcConfig->aesKeyLen > 0) {
            spec.key_bytes.assign((const unsigned char *)srcConfig->aesKey,
                                  (const unsigned char *)srcConfig->aesKey + srcConfig->aesKeyLen);
        }
        std::string id = migColId(spec.table, spec.column);
        if (out.find(id) != out.end())
            return SYM_ERR_METADATA;
        out.emplace(id, std::move(spec));
    }
    return SYM_OK;
}

static SymphonyError expandColumnConfigs(sqlite3 *handle, const SymColCryptoConfig *arr, size_t count,
                                         std::map<std::string, MigColSpec> &out) {
    out.clear();
    if (!arr || count == 0)
        return SYM_OK;
    for (size_t i = 0; i < count; i++) {
        const SymColCryptoConfig &c = arr[i];
        if (!c.table || !*c.table)
            return SYM_ERR_INTERNAL;
        if (c.keyMode < 0 || c.keyMode > 3)
            return SYM_ERR_INTERNAL;
        int keyVersion = c.keyVersion > 0 ? c.keyVersion : 1;
        int algoMode = (c.mode >= 0 && c.mode <= 3) ? c.mode : 0;
        int encodeType = (c.encodeType >= 0 && c.encodeType <= 1) ? c.encodeType : 0;
        MigColSpec spec;
        spec.table = c.table;
        spec.key_mode = c.keyMode;
        spec.key_version = keyVersion;
        spec.algo_mode = algoMode;
        spec.encode_type = encodeType;
        spec.public_pem = c.publicKeyPEM ? c.publicKeyPEM : "";
        spec.private_pem = c.privateKeyPEM ? c.privateKeyPEM : "";
        spec.storage_dir = c.storageDir ? c.storageDir : "";
        spec.password = c.password ? c.password : "";
        if (c.keyMode == 0 && c.aesKey) {
            size_t len = c.aesKeyLen > 0 ? (size_t)c.aesKeyLen : strlen(c.aesKey);
            if (len == 0)
                return SYM_ERR_KEY;
            spec.key_bytes.assign((const unsigned char *)c.aesKey, (const unsigned char *)c.aesKey + len);
        }
        if (!c.column || !*c.column) {
            SymphonyError err = expandTableSpec(handle, spec.table, &c, &spec, out);
            if (err != SYM_OK)
                return err;
        } else {
            spec.column = c.column;
            SymphonyError err = validateSupportedColumn(handle, spec.table, spec.column);
            if (err != SYM_OK)
                return err;
            std::string id = migColId(spec.table, spec.column);
            if (out.find(id) != out.end())
                return SYM_ERR_METADATA;
            out.emplace(id, std::move(spec));
        }
    }
    return SYM_OK;
}

struct MigrationSourceProfile {
    SymEncryptMode mode = SYM_MODE_NONE;
    bool pageOn = false;
    int pageKeyMode = SYM_KEY_MODE_NONE;
    int pageCipher = SYM_PAGE_CIPHER_UNKNOWN;
    uint16_t sidecarVersion = 0;
    std::vector<unsigned char> pageKey;
    std::map<int, std::vector<unsigned char>> symRing;
    std::vector<unsigned char> rootKey;
    bool hasRootKey = false;
    std::vector<SymV3ColumnPolicy> v3Policies;

    MigrationSourceProfile() = default;
    MigrationSourceProfile(const MigrationSourceProfile &) = delete;
    MigrationSourceProfile &operator=(const MigrationSourceProfile &) = delete;
    ~MigrationSourceProfile() {
        wipeByteVector(pageKey);
        wipeByteVector(rootKey);
        for (auto &kv : symRing)
            wipeByteVector(kv.second);
    }
};

static SymphonyError deriveMigrationSourceProfile(const SymMigrationConfig *cfg, MigrationSourceProfile *sp) {
    if (!cfg || !sp || !cfg->db_path || !*cfg->db_path)
        return SYM_ERR_INTERNAL;
    std::string dbPath = cfg->db_path;
    if (!fileExists(dbPath.c_str()))
        return SYM_ERR_NOT_FOUND;
    if (cfg->source_config && cfg->source_config->sym_path && *cfg->source_config->sym_path) {
        if (migrateSidecarPath(dbPath) != cfg->source_config->sym_path) {
            return SYM_ERR_UNSUPPORTED;
        }
    }
    std::string sidecar = migrateSidecarPath(dbPath);
    if (fileExists(sidecar.c_str())) {
        uint8_t fileMode = 0, fileKeyMode = 0;
        uint16_t version = 0;
        SymphonyError err = peekSymSidecar(dbPath.c_str(), nullptr, &fileMode, &fileKeyMode, &version);
        if (err != SYM_OK)
            return err;
        sp->sidecarVersion = version;
        if (version == SYM_SIDECAR_VERSION_V3) {
            SymV3Info info;
            err =
                readSymSidecarV3(sidecar, cfg->source_column_password, cfg->source_column_password_len, &info, nullptr);
            if (err != SYM_OK)
                return err;
            if (info.mode != SYM_MODE_NONE && info.mode != SYM_MODE_COLUMN && info.mode != SYM_MODE_TABLE) {
                return SYM_ERR_METADATA;
            }
            sp->mode = (SymEncryptMode)info.mode;
            sp->pageOn = false;
            sp->pageKeyMode = SYM_KEY_MODE_NONE;
            sp->v3Policies = info.policies;
            sp->hasRootKey = info.hasRootKey;
            if (info.hasRootKey) {
                sp->rootKey.assign(info.rootKey, info.rootKey + SYM_DEK_SIZE);
            }
            return SYM_OK;
        }
        if (version == SYM_SIDECAR_VERSION_V2) {
            if (fileKeyMode != 4)
                return SYM_ERR_METADATA;
            if (cfg->source_key_mode >= 0 && cfg->source_key_mode != 4) {
                return SYM_ERR_MODE_MISMATCH;
            }
            if (!cfg->source_config || !cfg->source_config->master_key || cfg->source_config->master_key_len <= 0) {
                return SYM_ERR_KEY;
            }
            SymEncryptConfig scfg = *cfg->source_config;
            scfg.sym_path = sidecar.c_str();
            SymSidecarV2 sc;
            err = readSymSidecarV2(dbPath.c_str(), &scfg, cfg->source_config->master_key,
                                   cfg->source_config->master_key_len, &sc);
            if (err != SYM_OK)
                return err;
            std::vector<unsigned char> dekMc;
            if (!aesGcmUnwrap(sc.kek, sc.wrappedMc.data(), sc.wrappedMc.size(), dekMc) ||
                dekMc.size() != SYM_DEK_SIZE) {
                OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
                return SYM_ERR_KEY_MISMATCH;
            }
            sp->pageKey = std::move(dekMc);
            for (const auto &entry : sc.wrappedRing) {
                std::vector<unsigned char> raw;
                if (!aesGcmUnwrap(sc.kek, entry.second.data(), entry.second.size(), raw) ||
                    raw.size() != SYM_DEK_SIZE) {
                    wipeByteVector(raw);
                    OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
                    return SYM_ERR_KEY_MISMATCH;
                }
                sp->symRing.emplace(entry.first, std::move(raw));
            }
            OPENSSL_cleanse(sc.kek, sizeof(sc.kek));
            sp->mode = (SymEncryptMode)sc.mode;
            sp->pageOn = true;
            sp->pageKeyMode = 4;
            return SYM_OK;
        }
        if (version == SYM_SIDECAR_VERSION) {
            if (fileKeyMode > 3)
                return SYM_ERR_METADATA;
            if (cfg->source_key_mode >= 0 && cfg->source_key_mode != (int)fileKeyMode) {
                return SYM_ERR_MODE_MISMATCH;
            }
            int keyMode = fileKeyMode;
            std::vector<unsigned char> masterKey = resolveSymMasterKey(cfg->source_config, keyMode);
            if (masterKey.empty())
                return SYM_ERR_KEY;
            SymSidecar info;
            err = readSymSidecar(dbPath.c_str(), cfg->source_config, masterKey, &info);
            if (err != SYM_OK) {
                OPENSSL_cleanse(masterKey.data(), masterKey.size());
                return err;
            }
            if (keyMode == 0) {
                sp->pageKey = masterKey;
                OPENSSL_cleanse(masterKey.data(), masterKey.size());
            } else {
                unsigned char *cipher = nullptr;
                size_t cipherLen = 0;
                if (!readEncryptedKeyFromFile(dbPath.c_str(), &cipher, &cipherLen)) {
                    OPENSSL_cleanse(masterKey.data(), masterKey.size());
                    return SYM_ERR_KEY;
                }
                std::string privatePem;
                SymSecureStringGuard privatePemGuard(privatePem);
                if (keyMode == 1) {
                    std::string dir = (cfg->source_config && cfg->source_config->storage_dir)
                                          ? cfg->source_config->storage_dir
                                          : "rsa_keys";
                    privatePem = readFile((dir + "/private.pem").c_str());
                } else if (keyMode == 2) {
                    privatePem = loadBuiltinPrivateKey();
                } else {
                    if (cfg->source_config && cfg->source_config->private_key_pem) {
                        privatePem = cfg->source_config->private_key_pem;
                    } else if (cfg->source_config && cfg->source_config->master_key) {
                        privatePem = cfg->source_config->master_key;
                    }
                }
                unsigned char *plain = nullptr;
                size_t plainLen = 0;
                bool ok = !privatePem.empty() && rsaDecrypt(cipher, cipherLen, privatePem.c_str(), &plain, &plainLen);
                free(cipher);
                OPENSSL_cleanse(masterKey.data(), masterKey.size());
                if (!ok || !plain || plainLen == 0) {
                    if (plain) {
                        OPENSSL_cleanse(plain, plainLen);
                        free(plain);
                    }
                    return SYM_ERR_KEY;
                }
                sp->pageKey.assign(plain, plain + plainLen);
                OPENSSL_cleanse(plain, plainLen);
                free(plain);
            }
            sp->mode = (SymEncryptMode)info.mode;
            sp->pageOn = true;
            sp->pageKeyMode = keyMode;
            return SYM_OK;
        }
        return SYM_ERR_VERSION_TOO_NEW;
    }

    if (isPlainSqliteFile(dbPath.c_str())) {
        sp->mode = SYM_MODE_NONE;
        sp->pageOn = false;
        sp->pageKeyMode = SYM_KEY_MODE_NONE;
        sp->sidecarVersion = 0;
        return SYM_OK;
    }
    // 旧库无 .sym（legacy 整库加密）
    int km = cfg->source_key_mode;
    if (km < 0) {
        if (cfg->source_config && cfg->source_config->master_key && cfg->source_config->master_key_len > 0) {
            km = 0;
        } else {
            km = 1;
        }
    }
    if (km < 0 || km > 3)
        return SYM_ERR_KEY;
    if (km == 0) {
        if (!cfg->source_config || !cfg->source_config->master_key || cfg->source_config->master_key_len <= 0) {
            return SYM_ERR_KEY;
        }
        sp->pageKey.assign((const unsigned char *)cfg->source_config->master_key,
                           (const unsigned char *)cfg->source_config->master_key + cfg->source_config->master_key_len);
    } else {
        SymphonyDB tmp;
        tmp.filePath = dbPath;
        tmp.keyMode = km;
        if (km == 1) {
            tmp.storageDir =
                (cfg->source_config && cfg->source_config->storage_dir) ? cfg->source_config->storage_dir : "rsa_keys";
        } else if (km == 3) {
            if (cfg->source_config && cfg->source_config->private_key_pem) {
                tmp.externalPrivateKeyPEM = cfg->source_config->private_key_pem;
            }
        }
        if (!resolveDataKeyBytes(&tmp, &sp->pageKey))
            return SYM_ERR_KEY;
    }
    sp->mode = SYM_MODE_WHOLE_DB;
    sp->pageOn = true;
    sp->pageKeyMode = km;
    sp->sidecarVersion = 0;
    return SYM_OK;
}

static sqlite3 *openMigrationSourceRaw(const SymMigrationConfig *cfg, MigrationSourceProfile &sp,
                                       SymphonyError *outErr) {
    if (outErr)
        *outErr = SYM_OK;
    sqlite3 *h = nullptr;
    if (sp.pageOn) {
        if (sp.pageKey.empty()) {
            if (outErr)
                *outErr = SYM_ERR_KEY;
            return nullptr;
        }
        int detected = SYM_PAGE_CIPHER_UNKNOWN;
        std::string openErr;
        SymphonyError e = openEncryptedPageHandle(cfg->db_path, (const char *)sp.pageKey.data(), (int)sp.pageKey.size(),
                                                  &h, &detected, &openErr);
        if (e != SYM_OK) {
            if (outErr)
                *outErr = (e == SYM_ERR_OPEN) ? SYM_ERR_OPEN : SYM_ERR_KEY_MISMATCH;
            return nullptr;
        }
        sp.pageCipher = detected;
        sqlite3_busy_timeout(h, 0);
    } else {
        int rc = sqlite3_open_v2(cfg->db_path, &h, SQLITE_OPEN_READWRITE, nullptr);
        if (rc != SQLITE_OK) {
            if (h)
                sqlite3_close(h);
            if (outErr)
                *outErr = SYM_ERR_OPEN;
            return nullptr;
        }
        sqlite3_busy_timeout(h, 0);
        char *errMsg = nullptr;
        rc = sqlite3_exec(h, "SELECT count(*) FROM sqlite_master", nullptr, nullptr, &errMsg);
        if (errMsg)
            sqlite3_free(errMsg);
        if (rc != SQLITE_OK) {
            sqlite3_close(h);
            if (outErr)
                *outErr = SYM_ERR_OPEN;
            return nullptr;
        }
    }
    // 离线独占：显式独占锁并保持到源句柄关闭（替换前必须释放）
    sqlite3_exec(h, "PRAGMA locking_mode=EXCLUSIVE", nullptr, nullptr, nullptr);
    char *errMsg = nullptr;
    int rc = sqlite3_exec(h, "BEGIN EXCLUSIVE", nullptr, nullptr, &errMsg);
    if (errMsg)
        sqlite3_free(errMsg);
    if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
        sqlite3_close(h);
        if (outErr)
            *outErr = SYM_ERR_BUSY;
        return nullptr;
    }
    if (rc != SQLITE_OK) {
        sqlite3_close(h);
        if (outErr)
            *outErr = SYM_ERR_BUSY;
        return nullptr;
    }
    sqlite3_exec(h, "PRAGMA query_only=ON", nullptr, nullptr, nullptr);
    return h;
}

static SymphonyError createColContexts(const std::map<std::string, MigColSpec> &specs,
                                       std::map<std::string, SymColCrypto *> &outCtx) {
    outCtx.clear();
    for (const auto &kv : specs) {
        SymColCryptoConfig c = makeColCryptoConfig(kv.second);
        SymColCrypto *ctx = sym_col_create_with_config(&c);
        if (!ctx) {
            for (auto &ckv : outCtx)
                sym_col_destroy(ckv.second);
            outCtx.clear();
            return SYM_ERR_ENCRYPT;
        }
        outCtx[kv.first] = ctx;
    }
    return SYM_OK;
}

static void destroyColContexts(std::map<std::string, SymColCrypto *> &ctxs) {
    for (auto &kv : ctxs) {
        if (kv.second)
            sym_col_destroy(kv.second);
    }
    ctxs.clear();
}

static SymphonyError resolveSourceColumnSpecs(sqlite3 *srcHandle, const SymMigrationConfig *cfg,
                                              MigrationSourceProfile &sp, std::map<std::string, MigColSpec> &specs) {
    specs.clear();
    if (cfg->source_columns && cfg->source_column_count > 0) {
        SymphonyError err = expandColumnConfigs(srcHandle, cfg->source_columns, cfg->source_column_count, specs);
        if (err != SYM_OK)
            return err;
        for (auto &kv : specs) {
            MigColSpec &spec = kv.second;
            if (spec.key_mode == 0 && spec.key_bytes.empty()) {
                if (sp.sidecarVersion == 3 && sp.hasRootKey) {
                    spec.key_bytes = sp.rootKey;
                    spec.auto_key = true;
                } else if (sp.pageOn && sp.pageKeyMode == 4 && !sp.symRing.empty()) {
                    auto it = sp.symRing.find(spec.key_version);
                    if (it == sp.symRing.end())
                        return SYM_ERR_KEY;
                    spec.key_bytes = it->second;
                    spec.auto_key = true;
                } else {
                    return SYM_ERR_KEY;
                }
            }
        }
        return SYM_OK;
    }
    if (sp.sidecarVersion == 3) {
        if (sp.v3Policies.empty())
            return SYM_OK;
        if (!sp.hasRootKey)
            return SYM_ERR_KEY;
        for (const auto &p : sp.v3Policies) {
            if (p.key_mode != 0)
                return SYM_ERR_KEY;
            SymphonyError err = validateSupportedColumn(srcHandle, p.table, p.column);
            if (err != SYM_OK)
                return err;
            MigColSpec spec;
            spec.table = p.table;
            spec.column = p.column;
            spec.key_mode = 0;
            spec.key_version = p.key_version;
            spec.algo_mode = p.algo_mode;
            spec.encode_type = p.encode_type;
            spec.key_bytes = sp.rootKey;
            spec.auto_key = true;
            std::string id = migColId(spec.table, spec.column);
            if (specs.find(id) != specs.end())
                return SYM_ERR_UNSUPPORTED;
            specs.emplace(id, std::move(spec));
        }
        return SYM_OK;
    }
    // v1/v2 sidecar 或 legacy：检查 _sym_enc_meta 是否有列策略
    sqlite3_stmt *stmt = nullptr;
    bool hasExt = false;
    if (sqlite3_prepare_v2(srcHandle, "PRAGMA table_info(_sym_enc_meta)", -1, &stmt, nullptr) == SQLITE_OK) {
        bool hasTable = false;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char *nm = sqlite3_column_text(stmt, 1);
            if (!nm)
                continue;
            if (strcmp((const char *)nm, "algo_mode") == 0)
                hasExt = true;
            hasTable = true;
        }
        sqlite3_finalize(stmt);
        if (!hasTable)
            return SYM_OK;
    } else {
        return SYM_OK;
    }
    std::string sql = hasExt ? "SELECT table_name,column_name,key_version,key_mode,algo_mode,encode_type "
                               "FROM _sym_enc_meta WHERE column_name IS NOT NULL"
                             : "SELECT table_name,column_name,key_version,key_mode,0,0 "
                               "FROM _sym_enc_meta WHERE column_name IS NOT NULL";
    stmt = nullptr;
    if (sqlite3_prepare_v2(srcHandle, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return SYM_ERR_METADATA;
    }
    bool any = false;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        any = true;
        const unsigned char *tn = sqlite3_column_text(stmt, 0);
        const unsigned char *cn = sqlite3_column_text(stmt, 1);
        if (!tn || !cn) {
            sqlite3_finalize(stmt);
            return SYM_ERR_METADATA;
        }
        int keyVer = sqlite3_column_int(stmt, 2);
        int km = sqlite3_column_int(stmt, 3);
        int algo = sqlite3_column_int(stmt, 4);
        int enc = sqlite3_column_int(stmt, 5);
        if (keyVer <= 0)
            keyVer = 1;
        if (km != 0 || !sp.pageOn || sp.pageKeyMode != 4 || sp.symRing.empty()) {
            sqlite3_finalize(stmt);
            return SYM_ERR_KEY;
        }
        auto it = sp.symRing.find(keyVer);
        if (it == sp.symRing.end()) {
            sqlite3_finalize(stmt);
            return SYM_ERR_KEY;
        }
        MigColSpec spec;
        spec.table = (const char *)tn;
        spec.column = (const char *)cn;
        spec.key_mode = 0;
        spec.key_version = keyVer;
        spec.algo_mode = (algo >= 0 && algo <= 3) ? algo : 0;
        spec.encode_type = (enc >= 0 && enc <= 1) ? enc : 0;
        spec.key_bytes = it->second;
        spec.auto_key = true;
        SymphonyError verr = validateSupportedColumn(srcHandle, spec.table, spec.column);
        if (verr != SYM_OK) {
            sqlite3_finalize(stmt);
            return verr;
        }
        std::string id = migColId(spec.table, spec.column);
        if (specs.find(id) != specs.end()) {
            sqlite3_finalize(stmt);
            return SYM_ERR_UNSUPPORTED;
        }
        specs.emplace(id, std::move(spec));
    }
    sqlite3_finalize(stmt);
    (void)any;
    return SYM_OK;
}

struct MigObject {
    std::string type;
    std::string name;
    std::string table;
    std::string sql;
};

static SymphonyError listMigrationObjects(sqlite3 *handle, std::vector<MigObject> &out) {
    out.clear();
    const char *sql = "SELECT type,name,tbl_name,sql FROM sqlite_master "
                      "WHERE sql IS NOT NULL AND substr(name,1,5) <> '_sym_' "
                      "AND substr(tbl_name,1,5) <> '_sym_' "
                      "AND substr(name,1,7) <> 'sqlite_' "
                      "ORDER BY CASE type WHEN 'table' THEN 1 WHEN 'index' THEN 2 "
                      "WHEN 'view' THEN 3 WHEN 'trigger' THEN 4 ELSE 5 END, name";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(handle, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return SYM_ERR_METADATA;
    }
    std::string upper;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        MigObject o;
        const unsigned char *a = sqlite3_column_text(stmt, 0);
        const unsigned char *b = sqlite3_column_text(stmt, 1);
        const unsigned char *c = sqlite3_column_text(stmt, 2);
        const unsigned char *d = sqlite3_column_text(stmt, 3);
        o.type = a ? (const char *)a : "";
        o.name = b ? (const char *)b : "";
        o.table = c ? (const char *)c : "";
        o.sql = d ? (const char *)d : "";
        if (o.type == "table") {
            upper.clear();
            for (size_t i = 0; i < o.sql.size() && i < 64; i++) {
                upper += (char)std::toupper((unsigned char)o.sql[i]);
            }
            if (upper.find("CREATE VIRTUAL TABLE") != std::string::npos) {
                sqlite3_finalize(stmt);
                return SYM_ERR_UNSUPPORTED;
            }
        }
        out.push_back(std::move(o));
    }
    sqlite3_finalize(stmt);
    return SYM_OK;
}

struct MigValue {
    int type = SQLITE_NULL;
    int64_t i = 0;
    double d = 0.0;
    std::string text;
    std::vector<unsigned char> blob;

    MigValue() = default;
    MigValue(const MigValue &) = delete;
    MigValue &operator=(const MigValue &) = delete;
    MigValue(MigValue &&other) noexcept {
        moveFrom(std::move(other));
    }
    MigValue &operator=(MigValue &&other) noexcept {
        if (this != &other) {
            clear();
            moveFrom(std::move(other));
        }
        return *this;
    }
    ~MigValue() {
        clear();
    }

    void clear() {
        symSecureClearString(text);
        symSecureClearByteVector(blob);
        type = SQLITE_NULL;
        i = 0;
        d = 0.0;
    }

  private:
    void moveFrom(MigValue &&other) noexcept {
        type = other.type;
        i = other.i;
        d = other.d;
        text = std::move(other.text);
        blob = std::move(other.blob);
        other.type = SQLITE_NULL;
        other.i = 0;
        other.d = 0.0;
        symSecureClearString(other.text);
        symSecureClearByteVector(other.blob);
    }
};

static void appendU32(std::string &out, uint32_t v) {
    unsigned char b[4];
    putU32LE(b, v);
    out.append((const char *)b, 4);
}

static void appendCanonicalValue(std::string &row, const MigValue &v) {
    unsigned char tag = (unsigned char)(v.type + 1);
    row.push_back((char)tag);
    if (v.type == SQLITE_INTEGER) {
        unsigned char b[8];
        for (int i = 0; i < 8; i++) {
            unsigned int shift = (unsigned int)i * 8u;
            b[i] = (unsigned char)((uint64_t)v.i >> shift);
        }
        row.append((const char *)b, 8);
    } else if (v.type == SQLITE_FLOAT) {
        unsigned char b[8];
        memcpy(b, &v.d, 8);
        row.append((const char *)b, 8);
    } else if (v.type == SQLITE_TEXT) {
        if (v.text.size() > 0x7FFFFFFFu)
            return;
        appendU32(row, (uint32_t)v.text.size());
        row.append(v.text);
    } else if (v.type == SQLITE_BLOB) {
        if (v.blob.size() > 0x7FFFFFFFu)
            return;
        appendU32(row, (uint32_t)v.blob.size());
        row.append((const char *)v.blob.data(), v.blob.size());
    }
}

static SymphonyError readMigValue(sqlite3_stmt *stmt, int col, bool encrypted, SymColCrypto *ctx, MigValue &v) {
    v = MigValue();
    int type = sqlite3_column_type(stmt, col);
    if (type == SQLITE_NULL) {
        v.type = SQLITE_NULL;
        return SYM_OK;
    }
    if (!encrypted) {
        v.type = type;
        if (type == SQLITE_INTEGER) {
            v.i = sqlite3_column_int64(stmt, col);
        } else if (type == SQLITE_FLOAT) {
            v.d = sqlite3_column_double(stmt, col);
        } else if (type == SQLITE_TEXT) {
            const unsigned char *p = sqlite3_column_text(stmt, col);
            int len = sqlite3_column_bytes(stmt, col);
            if (p && len > 0)
                v.text.assign((const char *)p, (size_t)len);
        } else if (type == SQLITE_BLOB) {
            const void *p = sqlite3_column_blob(stmt, col);
            int len = sqlite3_column_bytes(stmt, col);
            if (p && len > 0) {
                v.blob.assign((const unsigned char *)p, (const unsigned char *)p + len);
            }
        }
        return SYM_OK;
    }
    if (type != SQLITE_TEXT)
        return SYM_ERR_UNSUPPORTED;
    if (!ctx)
        return SYM_ERR_INTERNAL;
    const unsigned char *p = sqlite3_column_text(stmt, col);
    if (!p)
        return SYM_ERR_MIGRATION;
    char *plain = sym_col_decrypt(ctx, (const char *)p);
    if (!plain)
        return SYM_ERR_MIGRATION;
    v.type = SQLITE_TEXT;
    v.text = plain;
    sym_free_string(plain);
    return SYM_OK;
}

struct MigDigest {
    unsigned char hash[32] = {0};
    int64_t rows = 0;
    MigDigest() = default;
    MigDigest(const MigDigest &) = delete;
    MigDigest &operator=(const MigDigest &) = delete;
    ~MigDigest() {
        OPENSSL_cleanse(hash, sizeof(hash));
        rows = 0;
    }
};

static SymphonyError computeTableDigest(sqlite3 *handle, const std::string &table, const std::vector<MigTableCol> &cols,
                                        const std::map<std::string, MigColSpec> &specs,
                                        const std::map<std::string, SymColCrypto *> &ctxs, MigDigest *out) {
    if (!handle || !out || cols.empty())
        return SYM_ERR_INTERNAL;
    memset(out->hash, 0, sizeof(out->hash));
    out->rows = 0;
    std::string selectSql = "SELECT ";
    for (size_t i = 0; i < cols.size(); i++) {
        if (i)
            selectSql += ",";
        selectSql += quoteIdent(cols[i].name);
    }
    selectSql += " FROM " + quoteIdent(table);
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(handle, selectSql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return SYM_ERR_MIGRATION;
    }
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        std::string row;
        SymSecureStringGuard rowGuard(row);
        for (size_t i = 0; i < cols.size(); i++) {
            std::string id = migColId(table, cols[i].name);
            auto sit = specs.find(id);
            bool encrypted = (sit != specs.end());
            SymColCrypto *ctx = nullptr;
            if (encrypted) {
                auto cit = ctxs.find(id);
                if (cit == ctxs.end() || !cit->second) {
                    sqlite3_finalize(stmt);
                    return SYM_ERR_INTERNAL;
                }
                ctx = cit->second;
            }
            MigValue val;
            SymphonyError err = readMigValue(stmt, (int)i, encrypted, ctx, val);
            if (err != SYM_OK) {
                sqlite3_finalize(stmt);
                return err;
            }
            appendCanonicalValue(row, val);
        }
        unsigned char digest[32] = {0};
        unsigned int len = 0;
        bool digestOk = EVP_Digest(row.data(), row.size(), digest, &len, EVP_sha256(), nullptr) == 1 && len == 32;
        if (digestOk) {
            for (int i = 0; i < 32; i++)
                out->hash[i] ^= digest[i];
            out->rows++;
        }
        OPENSSL_cleanse(digest, sizeof(digest));
        if (!digestOk) {
            sqlite3_finalize(stmt);
            return SYM_ERR_MIGRATION;
        }
    }
    sqlite3_finalize(stmt);
    return SYM_OK;
}

static SymphonyError resolveTargetColumnSpecs(sqlite3 *srcHandle, const SymMigrationConfig *cfg,
                                              const std::map<std::string, MigColSpec> &sourceSpecs, bool pageOn,
                                              int targetKeyMode, SymphonyDB *targetDb, bool preserveUsed,
                                              std::map<std::string, MigColSpec> &targetSpecs) {
    targetSpecs.clear();
    bool explicitCols = cfg->target_columns && cfg->target_column_count > 0;
    if (cfg->target_mode == SYM_MODE_NONE) {
        if (explicitCols)
            return SYM_ERR_MODE_MISMATCH;
        return SYM_OK;
    }
    if (!explicitCols) {
        if (preserveUsed) {
            targetSpecs = sourceSpecs;
        } else {
            if (cfg->target_mode == SYM_MODE_COLUMN || cfg->target_mode == SYM_MODE_TABLE ||
                cfg->target_mode == SYM_MODE_HYBRID) {
                return SYM_ERR_MODE_MISMATCH;
            }
            return SYM_OK;
        }
    } else {
        SymphonyError err = expandColumnConfigs(srcHandle, cfg->target_columns, cfg->target_column_count, targetSpecs);
        if (err != SYM_OK)
            return err;
    }

    bool passwordGiven = cfg->target_column_password && cfg->target_column_password_len > 0;
    std::vector<unsigned char> generatedRoot;
    bool haveGenerated = false;
    for (auto &kv : targetSpecs) {
        MigColSpec &s = kv.second;
        bool needAuto = (s.key_mode == 0 && s.key_bytes.empty());
        if (pageOn && targetKeyMode == 4 && (needAuto || (preserveUsed && s.auto_key))) {
            if (!targetDb || targetDb->symDek.size() != SYM_DEK_SIZE) {
                wipeByteVector(generatedRoot);
                return SYM_ERR_KEY;
            }
            s.key_bytes.assign(targetDb->symDek.begin(), targetDb->symDek.end());
            s.key_version = targetDb->symKeyVersion > 0 ? targetDb->symKeyVersion : 1;
            s.auto_key = true;
        } else if (needAuto) {
            if (!pageOn && passwordGiven) {
                if (!haveGenerated) {
                    generatedRoot.resize(SYM_DEK_SIZE);
                    if (RAND_bytes(generatedRoot.data(), (int)generatedRoot.size()) != 1) {
                        wipeByteVector(generatedRoot);
                        return SYM_ERR_KEY;
                    }
                    haveGenerated = true;
                }
                s.key_bytes = generatedRoot;
                s.key_version = 1;
                s.auto_key = true;
            } else {
                wipeByteVector(generatedRoot);
                return SYM_ERR_KEY;
            }
        } else if (!pageOn && s.auto_key && s.key_mode == 0) {
            if (!passwordGiven) {
                wipeByteVector(generatedRoot);
                return SYM_ERR_KEY;
            }
            if (!haveGenerated) {
                generatedRoot.resize(SYM_DEK_SIZE);
                if (RAND_bytes(generatedRoot.data(), (int)generatedRoot.size()) != 1) {
                    wipeByteVector(generatedRoot);
                    return SYM_ERR_KEY;
                }
                haveGenerated = true;
            }
            s.key_bytes = generatedRoot;
            s.key_version = 1;
            s.auto_key = true;
        }
    }
    wipeByteVector(generatedRoot);
    return SYM_OK;
}

static SymphonyError selectEnvelopeRootKey(const std::map<std::string, MigColSpec> &specs,
                                           std::vector<unsigned char> &root) {
    root.clear();
    bool have = false;
    for (const auto &kv : specs) {
        const MigColSpec &s = kv.second;
        if (s.key_mode != 0)
            continue;
        if (s.key_bytes.size() != SYM_DEK_SIZE)
            return SYM_ERR_KEY;
        if (!have) {
            root = s.key_bytes;
            have = true;
        } else if (memcmp(root.data(), s.key_bytes.data(), SYM_DEK_SIZE) != 0) {
            wipeByteVector(root);
            return SYM_ERR_UNSUPPORTED;
        }
    }
    return SYM_OK;
}

template <typename F> struct MigScopeExit {
    F fn;
    explicit MigScopeExit(F f) : fn(f) {}
    ~MigScopeExit() {
        fn();
    }
};

struct SqliteCloser {
    void operator()(sqlite3 *h) const {
        if (h)
            sqlite3_close(h);
    }
};

struct SymphonyDbCloser {
    void operator()(SymphonyDB *db) const {
        if (db)
            sym_db_close(db);
    }
};

struct CustomSchemaGuard {
    std::string saved;
    CustomSchemaGuard() : saved(g_customSchema) {
        g_customSchema.clear();
    }
    ~CustomSchemaGuard() {
        g_customSchema = saved;
    }
};

static bool execMigSql(sqlite3 *handle, const std::string &sql) {
    char *errMsg = nullptr;
    int rc = sqlite3_exec(handle, sql.c_str(), nullptr, nullptr, &errMsg);
    if (errMsg)
        sqlite3_free(errMsg);
    return rc == SQLITE_OK;
}

static SymphonyError createMigrationTargetDb(const SymMigrationConfig *cfg, const std::string &tempPath,
                                             SymEncryptMode effectiveMode, SymphonyDB **outDb) {
    if (!cfg || !outDb)
        return SYM_ERR_INTERNAL;
    *outDb = nullptr;
    bool pageOn = (effectiveMode == SYM_MODE_WHOLE_DB || effectiveMode == SYM_MODE_HYBRID);
    if (!pageOn) {
        SymphonyError err = sym_db_create_unencrypted(tempPath.c_str(), outDb);
        if (err != SYM_OK)
            return err;
        (*outDb)->encryptMode = effectiveMode;
        return SYM_OK;
    }
    if (!cfg->target_config)
        return SYM_ERR_KEY;
    if (cfg->target_key_mode < 0 || cfg->target_key_mode > 4)
        return SYM_ERR_KEY;
    SymEncryptConfig tcfg = *cfg->target_config;
    tcfg.mode = effectiveMode;
    std::string symPath = tempPath + ".sym";
    tcfg.sym_path = symPath.c_str();
    SymphonyError err = sym_db_create_with_config(tempPath.c_str(), &tcfg, cfg->target_key_mode, outDb);
    if (err != SYM_OK)
        return err;
    if (!*outDb)
        return SYM_ERR_MIGRATION;
    (*outDb)->encryptMode = effectiveMode;
    return SYM_OK;
}

static SymphonyError copyMigrationTables(sqlite3 *src, sqlite3 *dst, std::vector<MigObject> &objs) {
    SymphonyError err = listMigrationObjects(src, objs);
    if (err != SYM_OK)
        return err;
    if (!execMigSql(dst, "PRAGMA foreign_keys=OFF"))
        return SYM_ERR_SQL;
    for (const auto &o : objs) {
        if (o.type != "table")
            continue;
        if (!execMigSql(dst, o.sql))
            return SYM_ERR_MIGRATION;
    }
    return SYM_OK;
}

static bool bindRawMigValue(sqlite3_stmt *stmt, int idx, const MigValue &val) {
    int rc = SQLITE_OK;
    switch (val.type) {
    case SQLITE_NULL:
        rc = sqlite3_bind_null(stmt, idx);
        break;
    case SQLITE_INTEGER:
        rc = sqlite3_bind_int64(stmt, idx, val.i);
        break;
    case SQLITE_FLOAT:
        rc = sqlite3_bind_double(stmt, idx, val.d);
        break;
    case SQLITE_TEXT:
        rc = sqlite3_bind_text(stmt, idx, val.text.empty() ? "" : val.text.c_str(), (int)val.text.size(),
                               SQLITE_TRANSIENT);
        break;
    case SQLITE_BLOB:
        if (val.blob.empty())
            rc = sqlite3_bind_zeroblob(stmt, idx, 0);
        else
            rc = sqlite3_bind_blob(stmt, idx, val.blob.data(), (int)val.blob.size(), SQLITE_TRANSIENT);
        break;
    default:
        rc = SQLITE_MISUSE;
        break;
    }
    return rc == SQLITE_OK;
}

static SymphonyError copySqliteSequenceRows(sqlite3 *src, sqlite3 *dst) {
    sqlite3_stmt *sel = nullptr;
    if (sqlite3_prepare_v2(src, "SELECT name,seq FROM sqlite_sequence", -1, &sel, nullptr) != SQLITE_OK) {
        return SYM_OK;
    }
    sqlite3_stmt *ins = nullptr;
    if (sqlite3_prepare_v2(dst, "INSERT OR REPLACE INTO sqlite_sequence(name,seq) VALUES (?,?)", -1, &ins, nullptr) !=
        SQLITE_OK) {
        sqlite3_finalize(sel);
        return SYM_OK;
    }
    while (sqlite3_step(sel) == SQLITE_ROW) {
        const unsigned char *nm = sqlite3_column_text(sel, 0);
        sqlite3_bind_text(ins, 1, nm ? (const char *)nm : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(ins, 2, sqlite3_column_int64(sel, 1));
        int rc = sqlite3_step(ins);
        sqlite3_reset(ins);
        sqlite3_clear_bindings(ins);
        if (rc != SQLITE_DONE) {
            sqlite3_finalize(sel);
            sqlite3_finalize(ins);
            return SYM_ERR_MIGRATION;
        }
    }
    sqlite3_finalize(sel);
    sqlite3_finalize(ins);
    return SYM_OK;
}

static SymphonyError copySchemaVersionRows(sqlite3 *src, sqlite3 *dst) {
    sqlite3_stmt *sel = nullptr;
    if (sqlite3_prepare_v2(src, "SELECT version,applied_at FROM _sym_schema_version", -1, &sel, nullptr) != SQLITE_OK) {
        return SYM_OK;
    }
    sqlite3_exec(dst, "DELETE FROM _sym_schema_version", nullptr, nullptr, nullptr);
    sqlite3_stmt *ins = nullptr;
    if (sqlite3_prepare_v2(dst, "INSERT OR REPLACE INTO _sym_schema_version(version,applied_at) VALUES (?,?)", -1, &ins,
                           nullptr) != SQLITE_OK) {
        sqlite3_finalize(sel);
        return SYM_OK;
    }
    while (sqlite3_step(sel) == SQLITE_ROW) {
        sqlite3_bind_int(ins, 1, sqlite3_column_int(sel, 0));
        if (sqlite3_column_type(sel, 1) == SQLITE_NULL)
            sqlite3_bind_null(ins, 2);
        else
            sqlite3_bind_text(ins, 2, (const char *)sqlite3_column_text(sel, 1), -1, SQLITE_TRANSIENT);
        int rc = sqlite3_step(ins);
        sqlite3_reset(ins);
        sqlite3_clear_bindings(ins);
        if (rc != SQLITE_DONE) {
            sqlite3_finalize(sel);
            sqlite3_finalize(ins);
            return SYM_ERR_MIGRATION;
        }
    }
    sqlite3_finalize(sel);
    sqlite3_finalize(ins);
    return SYM_OK;
}

static SymphonyError copyMigrationData(sqlite3 *src, sqlite3 *dst, const std::vector<MigObject> &objs,
                                       const std::map<std::string, MigColSpec> &srcSpecs,
                                       const std::map<std::string, SymColCrypto *> &srcCtxs,
                                       const std::map<std::string, MigColSpec> &dstSpecs,
                                       const std::map<std::string, SymColCrypto *> &dstCtxs,
                                       const SymMigrationConfig *cfg) {
    if (!execMigSql(dst, "BEGIN IMMEDIATE"))
        return SYM_ERR_SQL;
    int64_t copiedRows = 0;
    for (const auto &o : objs) {
        if (o.type != "table")
            continue;
        std::vector<MigTableCol> cols;
        if (!getTableColumns(src, o.name, cols) || cols.empty()) {
            execMigSql(dst, "ROLLBACK");
            return SYM_ERR_UNSUPPORTED;
        }
        std::string selectSql = "SELECT ";
        std::vector<size_t> insertSrcIdx;
        std::vector<std::string> insertCols;
        for (size_t i = 0; i < cols.size(); i++) {
            if (i)
                selectSql += ",";
            selectSql += quoteIdent(cols[i].name);
            if (cols[i].hidden == 0) {
                insertCols.push_back(cols[i].name);
                insertSrcIdx.push_back(i);
            }
        }
        selectSql += " FROM " + quoteIdent(o.name);
        if (insertCols.empty())
            continue;
        std::string insertSql = "INSERT INTO " + quoteIdent(o.name) + " (";
        for (size_t i = 0; i < insertCols.size(); i++) {
            if (i)
                insertSql += ",";
            insertSql += quoteIdent(insertCols[i]);
        }
        insertSql += ") VALUES (";
        for (size_t i = 0; i < insertCols.size(); i++) {
            if (i)
                insertSql += ",";
            insertSql += "?";
        }
        insertSql += ")";

        sqlite3_stmt *sel = nullptr;
        sqlite3_stmt *ins = nullptr;
        if (sqlite3_prepare_v2(src, selectSql.c_str(), -1, &sel, nullptr) != SQLITE_OK ||
            sqlite3_prepare_v2(dst, insertSql.c_str(), -1, &ins, nullptr) != SQLITE_OK) {
            if (sel)
                sqlite3_finalize(sel);
            if (ins)
                sqlite3_finalize(ins);
            execMigSql(dst, "ROLLBACK");
            return SYM_ERR_SQL;
        }
        SymphonyError rowErr = SYM_OK;
        while (sqlite3_step(sel) == SQLITE_ROW) {
            std::vector<MigValue> vals(cols.size());
            for (size_t i = 0; i < cols.size(); i++) {
                std::string id = migColId(o.name, cols[i].name);
                auto sit = srcSpecs.find(id);
                bool encrypted = (sit != srcSpecs.end());
                SymColCrypto *ctx = nullptr;
                if (encrypted) {
                    auto cit = srcCtxs.find(id);
                    if (cit == srcCtxs.end() || !cit->second) {
                        rowErr = SYM_ERR_INTERNAL;
                        break;
                    }
                    ctx = cit->second;
                }
                rowErr = readMigValue(sel, (int)i, encrypted, ctx, vals[i]);
                if (rowErr != SYM_OK)
                    break;
            }
            if (rowErr != SYM_OK)
                break;
            sqlite3_reset(ins);
            sqlite3_clear_bindings(ins);
            for (size_t j = 0; j < insertCols.size(); j++) {
                const MigValue &val = vals[insertSrcIdx[j]];
                std::string tid = migColId(o.name, insertCols[j]);
                auto dit = dstSpecs.find(tid);
                if (dit != dstSpecs.end()) {
                    if (val.type == SQLITE_NULL) {
                        if (sqlite3_bind_null(ins, (int)j + 1) != SQLITE_OK) {
                            rowErr = SYM_ERR_MIGRATION;
                            break;
                        }
                    } else {
                        if (val.type != SQLITE_TEXT || val.text.find('\0') != std::string::npos) {
                            rowErr = SYM_ERR_UNSUPPORTED;
                            break;
                        }
                        auto cit = dstCtxs.find(tid);
                        if (cit == dstCtxs.end() || !cit->second) {
                            rowErr = SYM_ERR_INTERNAL;
                            break;
                        }
                        char *ct = sym_col_encrypt(cit->second, val.text.c_str());
                        if (!ct) {
                            rowErr = SYM_ERR_ENCRYPT;
                            break;
                        }
                        int brc = sqlite3_bind_text(ins, (int)j + 1, ct, (int)strlen(ct), SQLITE_TRANSIENT);
                        sym_free_string(ct);
                        if (brc != SQLITE_OK) {
                            rowErr = SYM_ERR_MIGRATION;
                            break;
                        }
                    }
                } else if (!bindRawMigValue(ins, (int)j + 1, val)) {
                    rowErr = SYM_ERR_MIGRATION;
                    break;
                }
            }
            if (rowErr != SYM_OK)
                break;
            if (sqlite3_step(ins) != SQLITE_DONE) {
                rowErr = SYM_ERR_MIGRATION;
                break;
            }
            copiedRows++;
            if (cfg->progress_callback &&
                cfg->progress_callback(SYM_MIGRATION_STAGE_DATA, (int)copiedRows, -1, cfg->progress_user_data) != 0) {
                rowErr = SYM_ERR_MIGRATION;
                break;
            }
        }
        sqlite3_finalize(sel);
        sqlite3_finalize(ins);
        if (rowErr != SYM_OK) {
            execMigSql(dst, "ROLLBACK");
            return rowErr;
        }
    }
    if (!execMigSql(dst, "COMMIT")) {
        execMigSql(dst, "ROLLBACK");
        return SYM_ERR_MIGRATION;
    }
    return SYM_OK;
}

static SymphonyError copyMigrationIndexesViewsTriggers(sqlite3 *dst, const std::vector<MigObject> &objs) {
    for (const auto &o : objs) {
        if (o.type == "table")
            continue;
        if (!execMigSql(dst, o.sql))
            return SYM_ERR_MIGRATION;
    }
    return SYM_OK;
}

static SymphonyError writeTargetEncMeta(SymphonyDB *dst, const std::map<std::string, MigColSpec> &specs) {
    if (!dst || !dst->handle)
        return SYM_ERR_INTERNAL;
    if (specs.empty())
        return SYM_OK;
    SymphonyError err = ensureEncMetaTable(dst);
    if (err != SYM_OK)
        return err;
    if (!execMigSql(dst->handle, "DELETE FROM _sym_enc_meta"))
        return SYM_ERR_METADATA;
    const char *sql = "INSERT OR REPLACE INTO _sym_enc_meta "
                      "(table_name,column_name,key_version,key_mode,public_pem,algo_mode,encode_type) "
                      "VALUES (?,?,?,?,?,?,?)";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(dst->handle, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return SYM_ERR_METADATA;
    }
    for (const auto &kv : specs) {
        const MigColSpec &s = kv.second;
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        sqlite3_bind_text(stmt, 1, s.table.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, s.column.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 3, s.key_version);
        sqlite3_bind_int(stmt, 4, s.key_mode);
        if (s.public_pem.empty())
            sqlite3_bind_null(stmt, 5);
        else
            sqlite3_bind_text(stmt, 5, s.public_pem.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 6, s.algo_mode);
        sqlite3_bind_int(stmt, 7, s.encode_type);
        int rc = sqlite3_step(stmt);
        if (rc != SQLITE_DONE) {
            sqlite3_finalize(stmt);
            return SYM_ERR_METADATA;
        }
    }
    sqlite3_finalize(stmt);
    return SYM_OK;
}

static SymphonyError writeTargetV3Sidecar(const SymMigrationConfig *cfg, const std::string &tempPath,
                                          SymEncryptMode effectiveMode,
                                          const std::map<std::string, MigColSpec> &specs) {
    std::vector<SymV3ColumnPolicy> policies;
    policies.reserve(specs.size());
    for (const auto &kv : specs) {
        const MigColSpec &s = kv.second;
        SymV3ColumnPolicy p;
        p.table = s.table;
        p.column = s.column;
        p.key_version = s.key_version;
        p.key_mode = s.key_mode;
        p.algo_mode = s.algo_mode;
        p.encode_type = s.encode_type;
        policies.push_back(std::move(p));
    }
    std::vector<unsigned char> root;
    bool envelope = false;
    bool passwordGiven = cfg->target_column_password && cfg->target_column_password_len > 0;
    if (passwordGiven && !specs.empty()) {
        SymphonyError err = selectEnvelopeRootKey(specs, root);
        if (err != SYM_OK)
            return err;
        if (!root.empty())
            envelope = true;
    }
    bool ok =
        writeSymSidecarV3(tempPath + ".sym", effectiveMode, policies, envelope ? cfg->target_column_password : nullptr,
                          envelope ? cfg->target_column_password_len : 0, envelope ? cfg->target_kdf_iterations : 0,
                          envelope ? root.data() : nullptr);
    wipeByteVector(root);
    if (!ok)
        return SYM_ERR_METADATA;
    if (envelope) {
        SymV3Info verify;
        bool verified = false;
        SymphonyError err = readSymSidecarV3(tempPath + ".sym", cfg->target_column_password,
                                             cfg->target_column_password_len, &verify, &verified);
        if (err != SYM_OK || !verified || !verify.hasRootKey)
            return SYM_ERR_METADATA;
    }
    return SYM_OK;
}

static SymphonyError validateMigrationData(sqlite3 *src, sqlite3 *dst, const std::vector<MigObject> &objs,
                                           const std::map<std::string, MigColSpec> &srcSpecs,
                                           const std::map<std::string, SymColCrypto *> &srcCtxs,
                                           const std::map<std::string, MigColSpec> &dstSpecs,
                                           const std::map<std::string, SymColCrypto *> &dstCtxs,
                                           const SymMigrationConfig *cfg) {
    // 1. integrity_check / foreign_key_check
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(dst, "PRAGMA integrity_check", -1, &stmt, nullptr) != SQLITE_OK) {
        return SYM_ERR_MIGRATION;
    }
    bool integrityOk = true;
    bool anyRow = false;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        anyRow = true;
        const unsigned char *txt = sqlite3_column_text(stmt, 0);
        if (!txt || strcmp((const char *)txt, "ok") != 0)
            integrityOk = false;
    }
    sqlite3_finalize(stmt);
    if (!integrityOk || !anyRow)
        return SYM_ERR_MIGRATION;

    stmt = nullptr;
    if (sqlite3_prepare_v2(dst, "PRAGMA foreign_key_check", -1, &stmt, nullptr) != SQLITE_OK) {
        return SYM_ERR_MIGRATION;
    }
    bool fkOk = sqlite3_step(stmt) != SQLITE_ROW;
    sqlite3_finalize(stmt);
    if (!fkOk)
        return SYM_ERR_MIGRATION;

    // 2. schema 对象一致性（表/索引/视图/触发器）
    std::vector<MigObject> srcObjs, dstObjs;
    if (listMigrationObjects(src, srcObjs) != SYM_OK || listMigrationObjects(dst, dstObjs) != SYM_OK) {
        return SYM_ERR_MIGRATION;
    }
    (void)objs;
    if (srcObjs.size() != dstObjs.size())
        return SYM_ERR_MIGRATION;
    for (size_t i = 0; i < srcObjs.size(); i++) {
        if (srcObjs[i].type != dstObjs[i].type || srcObjs[i].name != dstObjs[i].name ||
            srcObjs[i].sql != dstObjs[i].sql) {
            return SYM_ERR_MIGRATION;
        }
    }

    // 3. 逐表逻辑摘要校验（源逻辑明文 == 目标按新配置解密后的逻辑明文）
    int checked = 0;
    for (const auto &o : srcObjs) {
        if (o.type != "table")
            continue;
        std::vector<MigTableCol> cols;
        if (!getTableColumns(src, o.name, cols))
            return SYM_ERR_MIGRATION;
        MigDigest srcDigest, dstDigest;
        SymphonyError err = computeTableDigest(src, o.name, cols, srcSpecs, srcCtxs, &srcDigest);
        if (err != SYM_OK)
            return err;
        err = computeTableDigest(dst, o.name, cols, dstSpecs, dstCtxs, &dstDigest);
        if (err != SYM_OK)
            return err;
        if (srcDigest.rows != dstDigest.rows || CRYPTO_memcmp(srcDigest.hash, dstDigest.hash, 32) != 0) {
            return SYM_ERR_MIGRATION;
        }
        checked++;
        if (cfg->progress_callback && cfg->progress_callback(SYM_MIGRATION_STAGE_VALIDATE, checked, (int)srcObjs.size(),
                                                             cfg->progress_user_data) != 0) {
            return SYM_ERR_MIGRATION;
        }
    }
    return SYM_OK;
}

static SymphonyError verifyTargetCanReopen(const SymMigrationConfig *cfg, const std::string &tempPath,
                                           SymEncryptMode effectiveMode) {
    SymEncryptConfig vcfg = {};
    if (cfg->target_config)
        vcfg = *cfg->target_config;
    vcfg.mode = effectiveMode;
    std::string symPath = tempPath + ".sym";
    vcfg.sym_path = symPath.c_str();
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open_with_config(tempPath.c_str(), &vcfg, &db);
    if (err != SYM_OK || !db) {
        if (db)
            sym_db_close(db);
        return (err != SYM_OK) ? err : SYM_ERR_MIGRATION;
    }
    sym_db_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)");
    sym_db_exec(db, "PRAGMA journal_mode=DELETE");
    sym_db_close(db);
    return SYM_OK;
}

static SymphonyError swapMigrationFileGroup(const SymMigrationConfig *cfg, const std::string &dbPath,
                                            SymEncryptMode effectiveMode) {
    bool orig[6] = {false, false, false, false, false, false};
    for (int i = 0; i < 6; i++) {
        orig[i] = fileExists((dbPath + MIGRATE_SUFFIXES[i]).c_str());
    }
    std::string journal = migrateJournalPath(dbPath);
    std::string backupBase = migrateBackupBase(dbPath);
    std::string tempBase = migrateTempBase(dbPath);
    cleanupBackupGroup(dbPath);
    if (!writeMigrationJournal(journal, "prepared", orig))
        return SYM_ERR_MIGRATION;
    for (int i = 0; i < 6; i++) {
        if (!orig[i])
            continue;
        std::string oldPath = dbPath + MIGRATE_SUFFIXES[i];
        std::string bakPath = backupBase + MIGRATE_SUFFIXES[i];
        if (std::rename(oldPath.c_str(), bakPath.c_str()) != 0) {
            recoverMigrationInternal(dbPath);
            return SYM_ERR_MIGRATION;
        }
    }
    if (!writeMigrationJournal(journal, "backed_up", orig)) {
        recoverMigrationInternal(dbPath);
        return SYM_ERR_MIGRATION;
    }
    if (!writeMigrationJournal(journal, "installing", orig)) {
        recoverMigrationInternal(dbPath);
        return SYM_ERR_MIGRATION;
    }
    for (int i = 0; i < 3; i++) { // main / .key / .sym
        std::string tmpPath = tempBase + MIGRATE_SUFFIXES[i];
        std::string dstPath = dbPath + MIGRATE_SUFFIXES[i];
        if (fileExists(tmpPath.c_str())) {
            if (std::rename(tmpPath.c_str(), dstPath.c_str()) != 0) {
                recoverMigrationInternal(dbPath);
                return SYM_ERR_MIGRATION;
            }
        } else if (i == 0 || i == 2) {
            recoverMigrationInternal(dbPath);
            return SYM_ERR_MIGRATION;
        }
    }
    if (!writeMigrationJournal(journal, "installed", orig)) {
        recoverMigrationInternal(dbPath);
        return SYM_ERR_MIGRATION;
    }
    SymEncryptionInfo info;
    memset(&info, 0, sizeof(info));
    info.struct_size = (uint32_t)sizeof(info);
    bool verifyOk = (sym_db_inspect_encryption(dbPath.c_str(), &info) == SYM_OK && info.exists &&
                     info.encrypt_mode == (int)effectiveMode);
    if (!verifyOk) {
        recoverMigrationInternal(dbPath);
        return SYM_ERR_MIGRATION;
    }
    removePathIfExists(journal);
    if ((cfg->options & SYM_MIGRATION_OPTION_KEEP_BACKUP) == 0) {
        cleanupBackupGroup(dbPath);
    }
    cleanupTempGroup(dbPath);
    return SYM_OK;
}

static int readPragmaInt(sqlite3 *handle, const char *pragmaName, int fallback) {
    if (!handle || !pragmaName)
        return fallback;
    std::string sql = std::string("PRAGMA ") + pragmaName;
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(handle, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return fallback;
    }
    int value = fallback;
    if (sqlite3_step(stmt) == SQLITE_ROW)
        value = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return value;
}

static bool writePragmaInt(sqlite3 *handle, const char *pragmaName, int value) {
    if (!handle || !pragmaName)
        return false;
    std::string sql = std::string("PRAGMA ") + pragmaName + " = " + std::to_string(value);
    return execMigSql(handle, sql);
}

static SymphonyError copyMigrationPragmas(sqlite3 *src, sqlite3 *dst) {
    int userVersion = readPragmaInt(src, "user_version", 0);
    int applicationId = readPragmaInt(src, "application_id", 0);
    if (!writePragmaInt(dst, "user_version", userVersion))
        return SYM_ERR_MIGRATION;
    if (!writePragmaInt(dst, "application_id", applicationId))
        return SYM_ERR_MIGRATION;
    return SYM_OK;
}

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_migrate_encryption(const SymMigrationConfig *config) {
    if (!config || !config->db_path || !*config->db_path)
        return SYM_ERR_INTERNAL;
    if (config->struct_size != 0 && config->struct_size != sizeof(SymMigrationConfig)) {
        return SYM_ERR_INTERNAL;
    }
    if (config->version != 0 && config->version != SYM_MIGRATION_VERSION) {
        return SYM_ERR_INTERNAL;
    }
    if (config->source_columns == nullptr && config->source_column_count > 0) {
        return SYM_ERR_INTERNAL;
    }
    if (config->target_columns == nullptr && config->target_column_count > 0) {
        return SYM_ERR_INTERNAL;
    }
    if (config->source_column_password_len < 0 || config->target_column_password_len < 0) {
        return SYM_ERR_INTERNAL;
    }
    if (config->source_column_password_len > 0 && !config->source_column_password) {
        return SYM_ERR_INTERNAL;
    }
    if (config->target_column_password_len > 0 && !config->target_column_password) {
        return SYM_ERR_INTERNAL;
    }
    if (config->source_key_mode < -1 || config->source_key_mode > 4) {
        return SYM_ERR_INTERNAL;
    }
    int targetModeInt = (int)SYM_MODE_WHOLE_DB;
    static_assert(sizeof(SymEncryptMode) == sizeof(int), "SymEncryptMode ABI must be int-sized");
    std::memcpy(&targetModeInt, &config->target_mode, sizeof(targetModeInt));
    if (targetModeInt < (int)SYM_MODE_WHOLE_DB || targetModeInt > (int)SYM_MODE_NONE) {
        return SYM_ERR_INTERNAL;
    }
    const uint32_t allowedOptions = SYM_MIGRATION_OPTION_KEEP_BACKUP | SYM_MIGRATION_OPTION_DROP_SOURCE_COLUMNS;
    if ((config->options & ~allowedOptions) != 0)
        return SYM_ERR_INTERNAL;

    const std::string dbPath = config->db_path;
    if (!fileExists(dbPath.c_str()))
        return SYM_ERR_NOT_FOUND;
    if (hasOpenDbPath(dbPath))
        return SYM_ERR_BUSY;
    if (fileExists(migrateJournalPath(dbPath).c_str()))
        return SYM_ERR_MIGRATION;

    MigrationLockGuard lockGuard(dbPath);
    if (!acquireMigrationLock(dbPath))
        return SYM_ERR_BUSY;
    lockGuard.owned = true;

    cleanupTempGroup(dbPath);

    SymMigrationProgressCallback progress = config->progress_callback;
    void *progressData = config->progress_user_data;
    if (progress && progress(SYM_MIGRATION_STAGE_PREFLIGHT, 0, 1, progressData) != 0) {
        return SYM_ERR_MIGRATION;
    }

    MigrationSourceProfile sourceProfile;
    SymphonyError err = deriveMigrationSourceProfile(config, &sourceProfile);
    if (err != SYM_OK)
        return err;
    if (config->source_config && config->source_config->mode != 0 &&
        (int)config->source_config->mode != (int)sourceProfile.mode) {
        return SYM_ERR_MODE_MISMATCH;
    }

    const bool targetPageOn = config->target_mode == SYM_MODE_WHOLE_DB || config->target_mode == SYM_MODE_HYBRID;
    const bool explicitTargetCols = config->target_columns && config->target_column_count > 0;
    if (config->target_mode == SYM_MODE_NONE && explicitTargetCols) {
        return SYM_ERR_MODE_MISMATCH;
    }
    if (targetPageOn) {
        if (!config->target_config || config->target_key_mode < 0 || config->target_key_mode > 4) {
            return SYM_ERR_KEY;
        }
    }
    const bool dropSourceCols = (config->options & SYM_MIGRATION_OPTION_DROP_SOURCE_COLUMNS) != 0 &&
                                (config->target_mode == SYM_MODE_WHOLE_DB || config->target_mode == SYM_MODE_HYBRID);
    const bool preserveSourceCols = !explicitTargetCols && config->target_mode != SYM_MODE_NONE && !dropSourceCols;

    SymphonyError srcErr = SYM_OK;
    std::unique_ptr<sqlite3, SqliteCloser> srcHandle(openMigrationSourceRaw(config, sourceProfile, &srcErr));
    if (!srcHandle || srcErr != SYM_OK)
        return (srcErr != SYM_OK) ? srcErr : SYM_ERR_OPEN;

    std::map<std::string, MigColSpec> sourceSpecs;
    err = resolveSourceColumnSpecs(srcHandle.get(), config, sourceProfile, sourceSpecs);
    if (err != SYM_OK)
        return err;
    std::map<std::string, SymColCrypto *> sourceCtxs;
    MigScopeExit sourceCleanup([&]() {
        destroyColContexts(sourceCtxs);
        wipeColSpecs(sourceSpecs);
    });
    err = createColContexts(sourceSpecs, sourceCtxs);
    if (err != SYM_OK)
        return err;

    if (explicitTargetCols) {
        std::map<std::string, MigColSpec> preflightSpecs;
        err = expandColumnConfigs(srcHandle.get(), config->target_columns, config->target_column_count, preflightSpecs);
        wipeColSpecs(preflightSpecs);
        if (err != SYM_OK)
            return err;
    }

    bool willHaveTargetCols = explicitTargetCols || (preserveSourceCols && !sourceSpecs.empty());
    if ((config->target_mode == SYM_MODE_COLUMN || config->target_mode == SYM_MODE_TABLE ||
         config->target_mode == SYM_MODE_HYBRID) &&
        !willHaveTargetCols) {
        return SYM_ERR_MODE_MISMATCH;
    }
    SymEncryptMode effectiveMode = SYM_MODE_NONE;
    if (config->target_mode == SYM_MODE_NONE) {
        effectiveMode = SYM_MODE_NONE;
    } else if (targetPageOn) {
        effectiveMode = willHaveTargetCols ? SYM_MODE_HYBRID : SYM_MODE_WHOLE_DB;
    } else {
        effectiveMode = config->target_mode;
    }

    const std::string tempBase = migrateTempBase(dbPath);
    CustomSchemaGuard schemaGuard;
    bool swapped = false;
    MigScopeExit tempCleanup([&]() {
        if (!swapped)
            cleanupTempGroup(dbPath);
    });

    SymphonyDB *targetRaw = nullptr;
    err = createMigrationTargetDb(config, tempBase, effectiveMode, &targetRaw);
    if (err != SYM_OK || !targetRaw) {
        if (targetRaw)
            sym_db_close(targetRaw);
        return (err != SYM_OK) ? err : SYM_ERR_MIGRATION;
    }
    std::unique_ptr<SymphonyDB, SymphonyDbCloser> targetDb(targetRaw);

    std::map<std::string, MigColSpec> targetSpecs;
    std::map<std::string, SymColCrypto *> targetCtxs;
    MigScopeExit targetCleanup([&]() {
        destroyColContexts(targetCtxs);
        wipeColSpecs(targetSpecs);
    });

    err = resolveTargetColumnSpecs(srcHandle.get(), config, sourceSpecs, targetPageOn, config->target_key_mode,
                                   targetDb.get(), preserveSourceCols, targetSpecs);
    if (err != SYM_OK)
        return err;
    if ((config->target_mode == SYM_MODE_COLUMN || config->target_mode == SYM_MODE_TABLE ||
         config->target_mode == SYM_MODE_HYBRID) &&
        targetSpecs.empty()) {
        return SYM_ERR_MODE_MISMATCH;
    }
    err = createColContexts(targetSpecs, targetCtxs);
    if (err != SYM_OK)
        return err;

    std::vector<MigObject> objects;
    err = copyMigrationTables(srcHandle.get(), targetDb->handle, objects);
    if (err != SYM_OK)
        return err;
    if (progress && progress(SYM_MIGRATION_STAGE_SCHEMA, 1, 1, progressData) != 0) {
        return SYM_ERR_MIGRATION;
    }

    err = copyMigrationData(srcHandle.get(), targetDb->handle, objects, sourceSpecs, sourceCtxs, targetSpecs,
                            targetCtxs, config);
    if (err != SYM_OK)
        return err;
    err = copySqliteSequenceRows(srcHandle.get(), targetDb->handle);
    if (err != SYM_OK)
        return err;
    err = copySchemaVersionRows(srcHandle.get(), targetDb->handle);
    if (err != SYM_OK)
        return err;
    err = copyMigrationPragmas(srcHandle.get(), targetDb->handle);
    if (err != SYM_OK)
        return err;
    err = copyMigrationIndexesViewsTriggers(targetDb->handle, objects);
    if (err != SYM_OK)
        return err;

    if (!targetSpecs.empty()) {
        err = writeTargetEncMeta(targetDb.get(), targetSpecs);
        if (err != SYM_OK)
            return err;
    }
    if (!targetPageOn) {
        err = writeTargetV3Sidecar(config, tempBase, effectiveMode, targetSpecs);
        if (err != SYM_OK)
            return err;
    }

    err = validateMigrationData(srcHandle.get(), targetDb->handle, objects, sourceSpecs, sourceCtxs, targetSpecs,
                                targetCtxs, config);
    if (err != SYM_OK)
        return err;

    destroyColContexts(targetCtxs);
    targetDb.reset();

    err = verifyTargetCanReopen(config, tempBase, effectiveMode);
    if (err != SYM_OK)
        return err;

    if (progress && progress(SYM_MIGRATION_STAGE_SWAP, 0, 1, progressData) != 0) {
        return SYM_ERR_MIGRATION;
    }

    // 替换前释放源独占句柄（Windows rename 需要无打开句柄）
    srcHandle.reset();
    err = swapMigrationFileGroup(config, dbPath, effectiveMode);
    if (err != SYM_OK)
        return err;
    swapped = true;
    return SYM_OK;
}
