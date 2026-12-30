//
// SymphonySQLite Column-Level Crypto Public API
// 列级加密公共 API，基于 SymphonyCrypto 动态加载
//
// 命名规范（ADR-018）：canonical 函数统一使用 sym_col_* 前缀；
// 旧的 sym_col_crypto_* / sym_col_key_* 名称保留为 deprecated 兼容别名。
//

#ifndef SYMPHONYSQLITE_SYMCOLCRYPTO_H
#define SYMPHONYSQLITE_SYMCOLCRYPTO_H

#include <stddef.h>

#include "SymphonySQLiteExport.h"

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================
// 不透明句柄
// ============================================================

typedef struct SymColCrypto SymColCrypto;

// ============================================================
// 密钥模式（与 SymphonyCrypto 保持一致）
// ============================================================

typedef enum {
    SYM_COL_KEYMODE_PLAIN = 0,       // 模式 0：直接传入对称密钥
    SYM_COL_KEYMODE_LOCAL_PEM = 1,   // 模式 1：本地 PEM 密钥对目录
    SYM_COL_KEYMODE_BUILTIN = 2,     // 模式 2：内置硬编码密钥对
    SYM_COL_KEYMODE_EXTERNAL_PEM = 3 // 模式 3：外部传入 PEM 字符串
} SymColKeyMode;

// 完整列加密配置（对应 SymphonyCrypto SymCryptoConfig，ADR-014 / plans/13 E-05）
typedef struct {
    const char *table;
    const char *column;
    int keyMode;        // 0=直接对称密钥 1=本地 PEM 2=内置 3=外部 PEM
    const char *aesKey; // keyMode=0 原始对称密钥（DEK_sym）
    int aesKeyLen;
    int mode;       // 算法模式 0=AES-GCM 1=AES-CBC 2=SM4-GCM 3=SM4-CBC
    int encodeType; // 密文编码 0=Base64 1=Hex
    int keyVersion;
    int maxFailedAttempts;
    int pbkdf2Iterations;
    const char *publicKeyPEM;
    const char *privateKeyPEM;
    const char *storageDir;
    const char *password;
} SymColCryptoConfig;

// 全局字符串释放（与 SymphonySQLite.h 中声明相同；单独包含本头文件时也可见）
// 释放前以 OPENSSL_cleanse 清零内容（含结尾 NUL）再 free；所有库分配 char* 必须用本接口释放。
SYMPHONYSQLITE_EXPORT void sym_free_string(char *str);

// ============================================================
// 生命周期管理（canonical sym_col_*）
// ============================================================

/**
 * @brief 创建列加密上下文（动态加载 SymphonyCrypto 运行时库）
 *
 * @param table 表名
 * @param column 列名
 * @param keyMode 密钥模式 (0/1/2/3)
 * @param publicKeyPEM 公钥 PEM（模式 3）
 * @param privateKeyPEM 私钥 PEM（模式 1/3）
 * @param storageDir 密钥存储目录（模式 1）
 * @param password 私钥密码（模式 1，可选）
 * @return 成功返回上下文句柄，失败返回 NULL
 */
SYMPHONYSQLITE_EXPORT SymColCrypto *sym_col_create(const char *table, const char *column, int keyMode,
                                                   const char *publicKeyPEM, const char *privateKeyPEM,
                                                   const char *storageDir, const char *password);

/**
 * @brief 以完整配置创建列加密上下文（将 SymCryptoConfig 完整传入 SymphonyCrypto）
 * keyMode=0 时 aesKey 会与 table/column 做域分离派生（跨上下文/跨模式解密被拒绝）
 */
SYMPHONYSQLITE_EXPORT SymColCrypto *sym_col_create_with_config(const SymColCryptoConfig *cfg);

/** @brief 当前已加载的 SymphonyCrypto 适配器数量（0 表示未加载） */
SYMPHONYSQLITE_EXPORT int sym_col_loaded(void);

/**
 * @brief 销毁列加密上下文
 * @param ctx 上下文句柄（可为 NULL）
 */
SYMPHONYSQLITE_EXPORT void sym_col_destroy(SymColCrypto *ctx);

// ============================================================
// 加解密操作
// ============================================================

/**
 * @brief 加密明文
 *
 * @param ctx 列加密上下文
 * @param plaintext 明文字符串（UTF-8）
 * @return Base64 密文字符串，格式：v1|Base64(wrappedKey):Base64(IV+Tag+Ciphertext)
 *         调用方需用 sym_free_string 释放
 *         失败返回 NULL，可通过 sym_col_last_error 获取错误
 */
SYMPHONYSQLITE_EXPORT char *sym_col_encrypt(SymColCrypto *ctx, const char *plaintext);

/**
 * @brief 解密密文
 *
 * @param ctx 列加密上下文
 * @param ciphertext_b64 Base64 密文字符串
 * @return 明文字符串，调用方需用 sym_free_string 释放（释放前清零正文与结尾 NUL）
 *         失败返回 NULL（含篡改检测失败、密钥错误等）；直接 free() 不保证明文擦除
 */
SYMPHONYSQLITE_EXPORT char *sym_col_decrypt(SymColCrypto *ctx, const char *ciphertext_b64);

// ============================================================
// HMAC 索引（用于等值查询）
// ============================================================

/**
 * @brief 计算 HMAC 索引值（用于等值查询索引列）
 *
 * @param ctx 列加密上下文
 * @param plaintext 明文字符串
 * @return Hex 编码的 HMAC-SHA256 字符串（64 字符）
 *         调用方需用 sym_free_string 释放
 *         失败返回 NULL
 */
SYMPHONYSQLITE_EXPORT char *sym_col_hmac(SymColCrypto *ctx, const char *plaintext);

// ============================================================
// 密钥管理
// ============================================================

/**
 * @brief 生成列密钥（写入系统表 _sym_col_keys）
 * @return 0 成功，<0 失败
 */
SYMPHONYSQLITE_EXPORT int sym_col_generate_key(const char *table, const char *column);

/**
 * @brief 轮换列密钥（生成新版本，旧版本仍可解密）
 * @return 0 成功，<0 失败
 */
SYMPHONYSQLITE_EXPORT int sym_col_rotate_key(const char *table, const char *column);

/**
 * @brief 释放列密钥缓存（不删除持久化密钥）
 * @param table 表名
 * @param column 列名
 */
SYMPHONYSQLITE_EXPORT void sym_col_free_key(const char *table, const char *column);

// ============================================================
// 错误信息
// ============================================================

/**
 * @brief 获取最后错误信息（per-context）
 * @param ctx 列加密上下文（可为 NULL）
 * @return 错误信息字符串
 */
SYMPHONYSQLITE_EXPORT const char *sym_col_last_error(SymColCrypto *ctx);

// ============================================================
// 错误码定义
// ============================================================

typedef enum {
    SYM_COL_OK = 0,
    SYM_COL_ERR_DLL_NOT_FOUND = 100,    // SymphonyCrypto.dll 未找到
    SYM_COL_ERR_DLL_LOAD_FAILED = 101,  // DLL 加载失败
    SYM_COL_ERR_SYM_MISSING = 102,      // 关键符号缺失
    SYM_COL_ERR_VERSION_MISMATCH = 103, // 版本不兼容（要求 ≥2.0.0）
    SYM_COL_ERR_ADAPTER_CREATE = 104,   // 适配器创建失败
    SYM_COL_ERR_ENCRYPT_FAILED = 105,   // 加密失败
    SYM_COL_ERR_DECRYPT_FAILED = 106,   // 解密失败
    SYM_COL_ERR_HMAC_FAILED = 107,      // HMAC 计算失败
    SYM_COL_ERR_KEY_GENERATE = 108,     // 密钥生成失败
    SYM_COL_ERR_KEY_ROTATE = 109,       // 密钥轮换失败
    SYM_COL_ERR_INVALID_PARAM = 110,    // 无效参数
    SYM_COL_ERR_KEY_NOT_FOUND = 111,    // 密钥未找到
    SYM_COL_ERR_KEY_ROTATE_FAILED = 112 // 密钥轮换失败
} SymColError;

/**
 * @brief 获取错误码对应的错误信息
 * @param err 错误码
 * @return 错误信息字符串
 */
SYMPHONYSQLITE_EXPORT const char *sym_col_error_string(int err);

// ============================================================
// 兼容别名（deprecated）：保留旧符号与 ABI 兼容，新代码请使用上面的 canonical API
// ============================================================

/** @deprecated Use sym_col_create() */
SYMPHONYSQLITE_EXPORT SymColCrypto *sym_col_crypto_create(const char *table, const char *column, int keyMode,
                                                          const char *publicKeyPEM, const char *privateKeyPEM,
                                                          const char *storageDir, const char *password);

/** @deprecated Use sym_col_create_with_config() */
SYMPHONYSQLITE_EXPORT SymColCrypto *sym_col_crypto_create_ex(const SymColCryptoConfig *cfg);

/** @deprecated Use sym_col_loaded() */
SYMPHONYSQLITE_EXPORT int sym_col_crypto_loaded(void);

/** @deprecated Use sym_col_destroy() */
SYMPHONYSQLITE_EXPORT void sym_col_crypto_destroy(SymColCrypto *ctx);

/** @deprecated Use sym_free_string() */
SYMPHONYSQLITE_EXPORT void sym_col_crypto_free_string(char *str);

/** @deprecated Use sym_col_last_error() */
SYMPHONYSQLITE_EXPORT const char *sym_col_crypto_last_error(SymColCrypto *ctx);

/** @deprecated Use sym_col_generate_key() */
SYMPHONYSQLITE_EXPORT int sym_col_key_generate(const char *table, const char *column);

/** @deprecated Use sym_col_rotate_key() */
SYMPHONYSQLITE_EXPORT int sym_col_key_rotate(const char *table, const char *column);

/** @deprecated Use sym_col_free_key() */
SYMPHONYSQLITE_EXPORT void sym_col_key_free(const char *table, const char *column);

#ifdef __cplusplus
}
#endif

#endif // SYMPHONYSQLITE_SYMCOLCRYPTO_H
