//
// Created by Kingsley on 2026/5/10.
//

#ifndef SYMPHONYSQLITE_H
#define SYMPHONYSQLITE_H

#include <cstdint>
#include <cstddef>

#include "SymphonySQLiteExport.h"

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================
// 错误码定义
// ============================================================

/**
 * @brief 库所有操作的错误码
 */
typedef enum {
    SYM_OK = 0, /**< 操作成功 */
    SYM_ERR_OPEN = 1, /**< 数据库打开失败 */
    SYM_ERR_KEY = 2, /**< 密钥错误 */
    SYM_ERR_ENCRYPT = 3, /**< 加密/解密失败 */
    SYM_ERR_SQL = 4, /**< SQL 执行错误 */
    SYM_ERR_BUSY = 5, /**< 数据库忙 */
    SYM_ERR_NOT_FOUND = 6, /**< 资源不存在 */
    SYM_ERR_INTERNAL = 99 /**< 内部错误 */
} SymphonyError;

// ============================================================
// 不透明句柄
// ============================================================

typedef struct SymphonyDB SymphonyDB;

// ============================================================
// 简单模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open(
    const char *path,
    const char *aesKey,
    int keyLen,
    SymphonyDB **outDB
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_close(SymphonyDB *db);

// ============================================================
// RSA 密钥管理
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_rsa_generate_keypair(
    const char *storageDir,
    const char *password
);

SYMPHONYSQLITE_EXPORT int sym_rsa_has_keypair(const char *storageDir);

SYMPHONYSQLITE_EXPORT char *sym_rsa_export_public_key(const char *storageDir);

SYMPHONYSQLITE_EXPORT void sym_free_string(char *str);

// ============================================================
// 本地 RSA 模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_encrypted(
    const char *path,
    const char *storageDir,
    const char *password,
    SymphonyDB **outDB
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_encrypted(
    const char *path,
    const char *storageDir,
    const char *password,
    SymphonyDB **outDB
);

// ============================================================
// 硬编码 RSA 模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_builtin(
    const char *path,
    SymphonyDB **outDB
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin(
    const char *path,
    SymphonyDB **outDB
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin_with_key(
    const char *path,
    const char *privateKeyPEM,
    SymphonyDB **outDB
);

// ============================================================
// 外部 PEM 模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_with_pem(
    const char *path,
    const char *publicKeyPEM,
    const char *privateKeyPEM,
    SymphonyDB **outDB
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_with_pem(
    const char *path,
    const char *privateKeyPEM,
    SymphonyDB **outDB
);

// ============================================================
// SQL 执行
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec(
    SymphonyDB *db,
    const char *sql
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec_params(
    SymphonyDB *db,
    const char *sql,
    const char **params,
    int paramCount
);

// ============================================================
// Schema 管理
// ============================================================

SYMPHONYSQLITE_EXPORT void sym_db_set_schema(const char *schemaSQL);

SYMPHONYSQLITE_EXPORT int sym_db_get_schema_version(SymphonyDB *db);

// ============================================================
// 异步写入队列
// ============================================================

typedef int (*SymWriteTask)(SymphonyDB *db, void *userData);

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_start(SymphonyDB *db);

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_submit(
    SymphonyDB *db,
    SymWriteTask task,
    void *userData
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_stop(SymphonyDB *db);

SYMPHONYSQLITE_EXPORT int sym_async_pending(SymphonyDB *db);

// ============================================================
// 缓冲池
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_start(SymphonyDB *db, int maxSize);

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_write(SymphonyDB *db, const char *sql);

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_flush(SymphonyDB *db);

SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_stop(SymphonyDB *db);

SYMPHONYSQLITE_EXPORT int sym_buffer_pending(SymphonyDB *db);

// ============================================================
// SIMD / mmap
// ============================================================

SYMPHONYSQLITE_EXPORT int sym_has_simd(void);

SYMPHONYSQLITE_EXPORT const char *sym_version(void);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_set_mmap_size(SymphonyDB *db, int64_t size);

SYMPHONYSQLITE_EXPORT int64_t sym_db_get_mmap_size(SymphonyDB *db);

// ============================================================
// 查询接口
// ============================================================

typedef void *SymQueryHandle;

typedef struct {
    int currentRow;
    int totalRows;
    int finished;
    int errorCode;
} SymQueryProgress;

typedef int (*SymRowCallback)(void *userData, int cols, const char **values, const char **colNames);

typedef void (*SymProgressCallback)(int currentRow, int totalRows, void *userData);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_query(
    SymphonyDB *db,
    const char *sql,
    SymRowCallback rowCallback,
    void *rowUserData,
    SymProgressCallback progCallback,
    void *progUserData,
    int progressInterval
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_query_params(
    SymphonyDB *db,
    const char *sql,
    const char **params,
    int paramCount,
    SymRowCallback rowCallback,
    void *rowUserData,
    SymProgressCallback progCallback,
    void *progUserData,
    int progressInterval
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query(
    SymphonyDB *db,
    const char *sql,
    SymRowCallback rowCallback,
    void *rowUserData,
    SymProgressCallback progCallback,
    void *progUserData,
    int progressInterval
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query_batch(
    SymphonyDB *db,
    const char *sql,
    SymQueryHandle *outHandle,
    SymQueryProgress *outProgress
);

SYMPHONYSQLITE_EXPORT int sym_query_row_count(SymQueryHandle handle);

SYMPHONYSQLITE_EXPORT int sym_query_col_count(SymQueryHandle handle);

SYMPHONYSQLITE_EXPORT const char *sym_query_get(SymQueryHandle handle, int row, int col);

SYMPHONYSQLITE_EXPORT const char *sym_query_col_name(SymQueryHandle handle, int col);

SYMPHONYSQLITE_EXPORT void sym_query_free(SymQueryHandle handle);

SYMPHONYSQLITE_EXPORT SymQueryProgress sym_query_progress(SymphonyDB *db);

// ============================================================
// 数据库管理
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_rekey(
    SymphonyDB *db,
    const char *newAesKey,
    int keyLen
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_backup(
    SymphonyDB *db,
    const char *backupPath
);

// ============================================================
// 列级加密（动态加载 SymphonyCrypto）
// ============================================================

#if defined(SYMPHONY_HAS_COL_CRYPTO)

// 密钥模式（与 SymphonyCrypto 保持一致）
typedef enum {
    SYM_COL_KEYMODE_PLAIN = 0,        // 模式 0：直接传入对称密钥
    SYM_COL_KEYMODE_LOCAL_PEM = 1,    // 模式 1：本地 PEM 密钥对目录
    SYM_COL_KEYMODE_BUILTIN = 2,      // 模式 2：内置硬编码密钥对
    SYM_COL_KEYMODE_EXTERNAL_PEM = 3  // 模式 3：外部传入 PEM 字符串
} SymColKeyMode;

// 不透明句柄
typedef struct SymColCrypto SymColCrypto;

// 生命周期管理
SYMPHONYSQLITE_EXPORT SymColCrypto* sym_col_crypto_create(
    const char* table,
    const char* column,
    int keyMode,
    const char* publicKeyPEM,
    const char* privateKeyPEM,
    const char* storageDir,
    const char* password
);

SYMPHONYSQLITE_EXPORT void sym_col_crypto_destroy(SymColCrypto* ctx);

// 加解密操作
SYMPHONYSQLITE_EXPORT char* sym_col_encrypt(SymColCrypto* ctx, const char* plaintext);
SYMPHONYSQLITE_EXPORT char* sym_col_decrypt(SymColCrypto* ctx, const char* ciphertext_b64);

// HMAC 索引（用于等值查询）
SYMPHONYSQLITE_EXPORT char* sym_col_hmac(SymColCrypto* ctx, const char* plaintext);

// 释放加解密返回的字符串
SYMPHONYSQLITE_EXPORT void sym_col_crypto_free_string(char* str);

// 密钥管理
SYMPHONYSQLITE_EXPORT int sym_col_key_generate(const char* table, const char* column);
SYMPHONYSQLITE_EXPORT int sym_col_key_rotate(const char* table, const char* column);
SYMPHONYSQLITE_EXPORT void sym_col_key_free(const char* table, const char* column);

// 错误信息
SYMPHONYSQLITE_EXPORT const char* sym_col_crypto_last_error(SymColCrypto* ctx);

#endif // SYMPHONY_HAS_COL_CRYPTO

// ============================================================
// 错误信息
// ============================================================

SYMPHONYSQLITE_EXPORT const char *sym_db_last_error(SymphonyDB *db);

#ifdef __cplusplus
}
#endif

#endif //SYMPHONYSQLITE_H
