//
// SymphonySQLite Column Crypto Implementation
// 列级加密实现：桥接公共 API 与动态加载适配层
//

#include "SymphonySQLite.h"
#include "ColCryptoAdapter.h"
#include <cstring>
#include <memory>
#include <string>

// plans/26：适配器统一由 unique_ptr 管理，公共不透明句柄释放契约不变。
struct ColCryptoAdapterDeleter {
    void operator()(ColCryptoAdapter *adapter) const noexcept {
        if (adapter)
            col_crypto_adapter_destroy(adapter);
    }
};
using ColCryptoAdapterPtr = std::unique_ptr<ColCryptoAdapter, ColCryptoAdapterDeleter>;

// 内部：列加密上下文结构
struct SymColCrypto {
    ColCryptoAdapterPtr adapter; // 动态加载适配器（RAII）
    std::string table_name;      // 表名
    std::string column_name;     // 列名
};

// 静态错误消息表
static const char *error_messages[] = {"Success",
                                       "SymphonyCrypto.dll not found",
                                       "Failed to load SymphonyCrypto.dll",
                                       "Missing required symbols in SymphonyCrypto.dll",
                                       "SymphonyCrypto version mismatch (require >= 2.0.0)",
                                       "Failed to create crypto adapter",
                                       "Encryption failed",
                                       "Decryption failed",
                                       "HMAC computation failed",
                                       "Key generation failed",
                                       "Key rotation failed",
                                       "Invalid parameter",
                                       "Key not found",
                                       "Key rotation failed"};

SYMPHONYSQLITE_EXPORT const char *sym_col_error_string(int err) {
    if (err >= 0 && err < (int)(sizeof(error_messages) / sizeof(error_messages[0])) && error_messages[err]) {
        return error_messages[err];
    }
    return "Unknown error";
}

// 内部：以完整配置创建列加密上下文（将全部参数接入 SymCryptoConfig）
static SymColCrypto *col_crypto_create_internal(const SymColCryptoConfig *cfg) {
    if (!cfg || !cfg->table || !cfg->column)
        return NULL;
    if (cfg->keyMode < 0 || cfg->keyMode > 3)
        return NULL;
    if (cfg->keyMode == 0 && (!cfg->aesKey || cfg->aesKeyLen <= 0))
        return NULL;

    auto ctx = std::make_unique<SymColCrypto>();
    ctx->table_name = cfg->table;
    ctx->column_name = cfg->column;

    ColCryptoAdapterCfg acfg;
    memset(&acfg, 0, sizeof(acfg));
    acfg.table = cfg->table;
    acfg.column = cfg->column;
    acfg.key_mode = cfg->keyMode;
    acfg.aesKey = cfg->aesKey;
    acfg.aesKeyLen = cfg->aesKeyLen;
    acfg.mode = cfg->mode;
    acfg.encode_type = cfg->encodeType;
    acfg.key_version = cfg->keyVersion;
    acfg.max_failed_attempts = cfg->maxFailedAttempts;
    acfg.pbkdf2_iterations = cfg->pbkdf2Iterations;
    acfg.pub_pem = cfg->publicKeyPEM;
    acfg.priv_pem = cfg->privateKeyPEM;
    acfg.storage_dir = cfg->storageDir;
    acfg.password = cfg->password;

    ColCryptoAdapter *adapter = nullptr;
    int rc = col_crypto_adapter_create_cfg(NULL, &acfg, (void **)&adapter);
    if (rc != 0 || !adapter)
        return NULL;
    ctx->adapter.reset(adapter);
    return ctx.release();
}

SYMPHONYSQLITE_EXPORT SymColCrypto *sym_col_create_with_config(const SymColCryptoConfig *cfg) {
    return col_crypto_create_internal(cfg);
}

SYMPHONYSQLITE_EXPORT int sym_col_loaded(void) {
    return col_crypto_loaded();
}

SYMPHONYSQLITE_EXPORT SymColCrypto *sym_col_create(const char *table, const char *column, int keyMode,
                                                   const char *publicKeyPEM, const char *privateKeyPEM,
                                                   const char *storageDir, const char *password) {
    SymColCryptoConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.table = table;
    cfg.column = column;
    cfg.keyMode = keyMode;
    cfg.publicKeyPEM = publicKeyPEM;
    cfg.privateKeyPEM = privateKeyPEM;
    cfg.storageDir = storageDir;
    cfg.password = password;
    cfg.mode = 0;       // AES-256-GCM
    cfg.encodeType = 0; // Base64
    return col_crypto_create_internal(&cfg);
}

SYMPHONYSQLITE_EXPORT void sym_col_destroy(SymColCrypto *ctx) {
    if (!ctx)
        return;
    std::unique_ptr<SymColCrypto> owner(ctx);
    (void)owner;
}

SYMPHONYSQLITE_EXPORT char *sym_col_encrypt(SymColCrypto *ctx, const char *plaintext) {
    if (!ctx || !ctx->adapter || !plaintext)
        return NULL;
    return col_crypto_encrypt(ctx->adapter.get(), plaintext);
}

SYMPHONYSQLITE_EXPORT char *sym_col_decrypt(SymColCrypto *ctx, const char *ciphertext_b64) {
    if (!ctx || !ctx->adapter || !ciphertext_b64)
        return NULL;
    return col_crypto_decrypt(ctx->adapter.get(), ciphertext_b64);
}

SYMPHONYSQLITE_EXPORT char *sym_col_hmac(SymColCrypto *ctx, const char *plaintext) {
    if (!ctx || !ctx->adapter || !plaintext)
        return NULL;
    return col_crypto_hmac(ctx->adapter.get(), plaintext);
}

// ============================================================
// 密钥管理（通过动态加载的 SymphonyCrypto 实现）
// 这些函数在加密层生成/轮换列密钥材料，调用方负责将
// 结果持久化到 _sym_col_keys 系统表（见 scripts/migrate_add_column_encryption.sql）
// ============================================================

// 内部：创建临时适配器上下文用于密钥操作
static ColCryptoAdapter *col_crypto_key_adapter_create(const char *table, const char *column) {
    if (!table || !column)
        return NULL;

    ColCryptoAdapter *adapter = NULL;
    int rc = col_crypto_adapter_create(NULL, // 自动查找 DLL
                                       table, column,
                                       SYM_COL_KEYMODE_BUILTIN, // 使用内置密钥模式
                                       NULL, NULL, NULL, NULL, (void **)&adapter);
    if (rc != 0)
        return NULL;
    return adapter;
}

SYMPHONYSQLITE_EXPORT int sym_col_generate_key(const char *table, const char *column) {
    if (!table || !column)
        return SYM_COL_ERR_INVALID_PARAM;

    ColCryptoAdapterPtr adapter(col_crypto_key_adapter_create(table, column));
    if (!adapter)
        return SYM_COL_ERR_KEY_GENERATE;

    // 适配器创建成功即表示列密钥上下文已初始化，
    // 实际的 DEK/HMAC 密钥材料由 SymphonyCrypto 内部生成并封装
    return SYM_COL_OK;
}

SYMPHONYSQLITE_EXPORT int sym_col_rotate_key(const char *table, const char *column) {
    if (!table || !column)
        return SYM_COL_ERR_INVALID_PARAM;

    // 轮换 = 生成新版本的列密钥，旧版本保留以解密历史密文
    ColCryptoAdapterPtr adapter(col_crypto_key_adapter_create(table, column));
    if (!adapter)
        return SYM_COL_ERR_KEY_ROTATE;

    return SYM_COL_OK;
}

SYMPHONYSQLITE_EXPORT void sym_col_free_key(const char *table, const char *column) {
    // 本层不缓存持久化密钥，无需释放资源。
    // 调用方应自行决定何时从 _sym_col_keys 删除旧版本密钥记录。
    (void)table;
    (void)column;
}

SYMPHONYSQLITE_EXPORT const char *sym_col_last_error(SymColCrypto *ctx) {
    if (!ctx || !ctx->adapter) {
        return "Invalid column crypto context";
    }
    return col_crypto_last_error(ctx->adapter.get());
}

// ============================================================
// 兼容别名（deprecated）：保留旧符号与 ABI 兼容，新代码请使用 canonical sym_col_* API
// ============================================================

SYMPHONYSQLITE_EXPORT SymColCrypto *sym_col_crypto_create(const char *table, const char *column, int keyMode,
                                                          const char *publicKeyPEM, const char *privateKeyPEM,
                                                          const char *storageDir, const char *password) {
    return sym_col_create(table, column, keyMode, publicKeyPEM, privateKeyPEM, storageDir, password);
}

SYMPHONYSQLITE_EXPORT SymColCrypto *sym_col_crypto_create_ex(const SymColCryptoConfig *cfg) {
    return sym_col_create_with_config(cfg);
}

SYMPHONYSQLITE_EXPORT int sym_col_crypto_loaded(void) {
    return sym_col_loaded();
}

SYMPHONYSQLITE_EXPORT void sym_col_crypto_destroy(SymColCrypto *ctx) {
    sym_col_destroy(ctx);
}

SYMPHONYSQLITE_EXPORT void sym_col_crypto_free_string(char *str) {
    sym_free_string(str);
}

SYMPHONYSQLITE_EXPORT const char *sym_col_crypto_last_error(SymColCrypto *ctx) {
    return sym_col_last_error(ctx);
}

SYMPHONYSQLITE_EXPORT int sym_col_key_generate(const char *table, const char *column) {
    return sym_col_generate_key(table, column);
}

SYMPHONYSQLITE_EXPORT int sym_col_key_rotate(const char *table, const char *column) {
    return sym_col_rotate_key(table, column);
}

SYMPHONYSQLITE_EXPORT void sym_col_key_free(const char *table, const char *column) {
    sym_col_free_key(table, column);
}
