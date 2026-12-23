//
// SymphonySQLite Column Crypto Implementation
// 列级加密实现：桥接公共 API 与动态加载适配层
//

#include "SymColCrypto.h"
#include "ColCryptoAdapter.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

// 内部：列加密上下文结构
struct SymColCrypto {
    ColCryptoAdapter* adapter;    // 动态加载适配器
    char* table_name;             // 表名
    char* column_name;            // 列名
};

// 静态错误消息表
static const char* error_messages[] = {
    "Success",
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
    "Key rotation failed"
};

SYMPHONYSQLITE_EXPORT const char* sym_col_error_string(int err) {
    if (err >= 0 && err < (int)(sizeof(error_messages)/sizeof(error_messages[0])) && error_messages[err]) {
        return error_messages[err];
    }
    return "Unknown error";
}

// 内部：创建列加密上下文
static SymColCrypto* col_crypto_create_internal(
    const char* table,
    const char* column,
    int keyMode,
    const char* publicKeyPEM,
    const char* privateKeyPEM,
    const char* storageDir,
    const char* password
) {
    // 参数检查
    if (!table || !column) return NULL;
    
    // 分配上下文
    SymColCrypto* ctx = (SymColCrypto*)calloc(1, sizeof(SymColCrypto));
    if (!ctx) return NULL;
    
    ctx->table_name = strdup(table);
    ctx->column_name = strdup(column);
    
    // 创建适配器（自动查找 SymphonyCrypto.dll）
    void* adapter = NULL;
    int rc = col_crypto_adapter_create(
        NULL,  // 自动查找 DLL
        table, column,
        keyMode, NULL, NULL, NULL, NULL,  // 简化：暂不支持密钥参数传递
        (void**)&ctx->adapter
    );
    
    if (rc != 0) {
        free(ctx->table_name);
        free(ctx->column_name);
        free(ctx);
        return NULL;
    }
    
    return ctx;
}

SYMPHONYSQLITE_EXPORT SymColCrypto* sym_col_crypto_create(
    const char* table,
    const char* column,
    int keyMode,
    const char* publicKeyPEM,
    const char* privateKeyPEM,
    const char* storageDir,
    const char* password
) {
    return col_crypto_create_internal(
        table, column, keyMode,
        publicKeyPEM, privateKeyPEM,
        storageDir, password
    );
}

SYMPHONYSQLITE_EXPORT void sym_col_crypto_destroy(SymColCrypto* ctx) {
    if (!ctx) return;
    
    if (ctx->adapter) {
        col_crypto_adapter_destroy(ctx->adapter);
        ctx->adapter = NULL;
    }
    
    free(ctx->table_name);
    free(ctx->column_name);
    free(ctx);
}

SYMPHONYSQLITE_EXPORT char* sym_col_encrypt(SymColCrypto* ctx, const char* plaintext) {
    if (!ctx || !ctx->adapter || !plaintext) return NULL;
    return col_crypto_encrypt(ctx->adapter, plaintext);
}

SYMPHONYSQLITE_EXPORT char* sym_col_decrypt(SymColCrypto* ctx, const char* ciphertext_b64) {
    if (!ctx || !ctx->adapter || !ciphertext_b64) return NULL;
    return col_crypto_decrypt(ctx->adapter, ciphertext_b64);
}

SYMPHONYSQLITE_EXPORT char* sym_col_hmac(SymColCrypto* ctx, const char* plaintext) {
    if (!ctx || !ctx->adapter || !plaintext) return NULL;
    return col_crypto_hmac(ctx->adapter, plaintext);
}

// ============================================================
// 密钥管理（存根实现，后续完善）
// ============================================================

SYMPHONYSQLITE_EXPORT int sym_col_key_generate(const char* table, const char* column) {
    (void)table; (void)column;
    return -1; // 未实现
}

SYMPHONYSQLITE_EXPORT int sym_col_key_rotate(const char* table, const char* column) {
    (void)table; (void)column;
    return -1; // 未实现
}

SYMPHONYSQLITE_EXPORT void sym_col_key_free(const char* table, const char* column) {
    (void)table; (void)column;
}

SYMPHONYSQLITE_EXPORT void sym_col_crypto_free_string(char* str) {
    if (str) {
        free(str);
    }
}

SYMPHONYSQLITE_EXPORT const char* sym_col_crypto_last_error(SymColCrypto* ctx) {
    if (!ctx || !ctx->adapter) {
        return "Invalid column crypto context";
    }
    return col_crypto_last_error(ctx->adapter);
}

#ifdef __cplusplus
}
#endif