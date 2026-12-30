//
// Created by Kingsley on 2026/5/10.
//

#ifndef SYMPHONYSQLITE_H
#define SYMPHONYSQLITE_H

#include <stdint.h>
#include <stddef.h>

#include "SymphonySQLiteExport.h"
#include "SymColCrypto.h"

// 公共 C ABI 入口（列级加密 API 由 SymColCrypto.h 提供，已在上方 include）。
// 命名规范见 SymphonySpec ADR-018；旧 API 名称保留为 deprecated 兼容别名。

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
    SYM_OK = 0,                  /**< 操作成功 */
    SYM_ERR_OPEN = 1,            /**< 数据库打开失败 */
    SYM_ERR_KEY = 2,             /**< 密钥错误 */
    SYM_ERR_ENCRYPT = 3,         /**< 加密/解密失败 */
    SYM_ERR_SQL = 4,             /**< SQL 执行错误 */
    SYM_ERR_BUSY = 5,            /**< 数据库忙 */
    SYM_ERR_NOT_FOUND = 6,       /**< 资源不存在 */
    SYM_ERR_INTERNAL = 7,        /**< 内部错误 */
    SYM_ERR_NOT_SYMPHONY_DB = 8, /**< .sym 元数据魔数无效 */
    SYM_ERR_VERSION_TOO_NEW = 9, /**< .sym 元数据版本高于当前支持 */
    SYM_ERR_KEY_MISMATCH = 10,   /**< 主密钥校验失败 */
    SYM_ERR_MODE_MISMATCH = 11,  /**< 指定模式与 .sym 记录不一致 */
    SYM_ERR_METADATA = 12,       /**< 加密模式/列元数据读写失败 */
    SYM_ERR_LOCKED = 13,         /**< 数据库处于锁定状态（密钥已从内存清除） */
    SYM_ERR_UNSUPPORTED = 14,    /**< 不支持的加密策略/列类型/操作 */
    SYM_ERR_MIGRATION = 15,      /**< 加密迁移或恢复失败 */
    SYM_ERR_USER_RESERVED = 100  /**< >=100 预留给用户自定义扩展 */
} SymphonyError;

// ============================================================
// 不透明句柄
// ============================================================

typedef struct SymphonyDB SymphonyDB;

// ============================================================
// 简单模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open(const char *path, const char *aesKey, int keyLen, SymphonyDB **outDB);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_close(SymphonyDB *db);

// ============================================================
// RSA 密钥管理
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_rsa_generate_keypair(const char *storageDir, const char *password);

SYMPHONYSQLITE_EXPORT int sym_rsa_has_keypair(const char *storageDir);

SYMPHONYSQLITE_EXPORT char *sym_rsa_export_public_key(const char *storageDir);

/** 释放由本库分配的字符串；释放前以 OPENSSL_cleanse 清零（含结尾 NUL）再 free。
 *  所有返回 char* 的 API（含 sym_col_decrypt 明文）必须通过本接口释放；
 *  直接调用 free() 不属于库保证范围，不保证明文内存被擦除。 */
SYMPHONYSQLITE_EXPORT void sym_free_string(char *str);

// ============================================================
// 本地 RSA 模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_encrypted(const char *path, const char *storageDir,
                                                            const char *password, SymphonyDB **outDB);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_encrypted(const char *path, const char *storageDir,
                                                          const char *password, SymphonyDB **outDB);

// ============================================================
// 硬编码 RSA 模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_builtin(const char *path, SymphonyDB **outDB);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin(const char *path, SymphonyDB **outDB);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin_with_key(const char *path, const char *privateKeyPEM,
                                                                 SymphonyDB **outDB);

// ============================================================
// 外部 PEM 模式
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_with_pem(const char *path, const char *publicKeyPEM,
                                                           const char *privateKeyPEM, SymphonyDB **outDB);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_with_pem(const char *path, const char *privateKeyPEM,
                                                         SymphonyDB **outDB);

// ============================================================
// SQL 执行
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec(SymphonyDB *db, const char *sql);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec_params(SymphonyDB *db, const char *sql, const char **params,
                                                       int paramCount);

// ============================================================
// 类型化参数绑定（扩展 sym_db_exec_params，支持 INT64/DOUBLE/BLOB/NULL）
// 与 sym_db_exec_params 并存，保持 ABI 兼容
// ============================================================

typedef enum {
    SYM_PARAM_TEXT = 0,   // 文本（const char*）
    SYM_PARAM_INT64 = 1,  // 64 位整数（const int64_t*）
    SYM_PARAM_DOUBLE = 2, // 浮点数（const double*）
    SYM_PARAM_BLOB = 3,   // 二进制大对象（const void* + len）
    SYM_PARAM_NULL = 4    // SQL NULL
} SymParamType;

typedef struct {       // NOLINT(clang-analyzer-optin.performance.Padding) -- keep ABI layout stable
    SymParamType type; // 参数类型
    const void *data;  // 参数数据指针（TEXT/INT64/DOUBLE/BLOB 时有效，NULL 时忽略）
    int len;           // 数据长度（BLOB 时必填，其它忽略）
} SymParam;

/**
 * @brief 执行带类型化参数绑定的 SQL 语句
 * @param db 数据库句柄
 * @param sql SQL 语句（含 ? 占位符）
 * @param params 参数数组
 * @param paramCount 参数个数
 * @return SYM_OK 成功，非零失败
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec_typed_params(SymphonyDB *db, const char *sql, const SymParam *params,
                                                             int paramCount);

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

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_submit(SymphonyDB *db, SymWriteTask task, void *userData);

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

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_query(SymphonyDB *db, const char *sql, SymRowCallback rowCallback,
                                                 void *rowUserData, SymProgressCallback progCallback,
                                                 void *progUserData, int progressInterval);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_query_params(SymphonyDB *db, const char *sql, const char **params,
                                                        int paramCount, SymRowCallback rowCallback, void *rowUserData,
                                                        SymProgressCallback progCallback, void *progUserData,
                                                        int progressInterval);

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query(SymphonyDB *db, const char *sql, SymRowCallback rowCallback,
                                                    void *rowUserData, SymProgressCallback progCallback,
                                                    void *progUserData, int progressInterval);

SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query_batch(SymphonyDB *db, const char *sql, SymQueryHandle *outHandle,
                                                          SymQueryProgress *outProgress);

SYMPHONYSQLITE_EXPORT int sym_query_row_count(SymQueryHandle handle);

SYMPHONYSQLITE_EXPORT int sym_query_col_count(SymQueryHandle handle);

SYMPHONYSQLITE_EXPORT const char *sym_query_get(SymQueryHandle handle, int row, int col);

SYMPHONYSQLITE_EXPORT const char *sym_query_col_name(SymQueryHandle handle, int col);

SYMPHONYSQLITE_EXPORT void sym_query_free(SymQueryHandle handle);

SYMPHONYSQLITE_EXPORT SymQueryProgress sym_query_progress(SymphonyDB *db);

// ============================================================
// 数据库管理
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_rekey(SymphonyDB *db, const char *newAesKey, int keyLen);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_backup(SymphonyDB *db, const char *backupPath);

// 列级加密 API 见 SymColCrypto.h（已由本头文件包含）。

// ============================================================
// 加密模式自描述（ADR-013：.sym sidecar + _sym_enc_meta 系统表）
// ============================================================

typedef enum {
    SYM_MODE_WHOLE_DB = 0, /**< 整库加密（含旧库无 .sym 的兼容模式） */
    SYM_MODE_COLUMN = 1,   /**< 指定列加密（v3 无页加密 + 列策略） */
    SYM_MODE_TABLE = 2,    /**< 整表加密（表=所有受支持列逐列策略集合） */
    SYM_MODE_HYBRID = 3,   /**< 混合模式：整库页层 + 敏感列层（正交叠加） */
    SYM_MODE_NONE = 4      /**< 显式无页加密模式（可与列策略组合；ADR-020） */
} SymEncryptMode;

#define SYM_KEY_MODE_NONE (-1) /**< 无页密钥/无页加密模式（仅与 SYM_MODE_NONE 搭配） */

typedef struct {
    SymEncryptMode mode;         /**< 请求的模式；0 表示按 .sym 记录自动识别 */
    const char *master_key;      /**< 主密钥（key_mode=0 时用作 AES 密钥；其余用于校验） */
    int master_key_len;          /**< 主密钥长度 */
    const char *storage_dir;     /**< key_mode=1 本地 RSA 私钥目录 */
    const char *private_key_pem; /**< key_mode=3 外部 PEM 私钥 */
    const char *sym_path;        /**< 可选 .sym 路径；NULL 则使用 <db_path>.sym */
    int kdf_iterations;          /**< key_mode=4 主密码 KDF PBKDF2 迭代次数；0 使用默认 100000 */
} SymEncryptConfig;

typedef struct {
    char *table_name;  /**< 表名 */
    char *column_name; /**< 列名；NULL 表示整表加密 */
    int key_version;   /**< 密钥版本 */
    int key_mode;      /**< 密钥模式 (0-3) */
    char *created_at;  /**< 创建时间 */
} SymEncryptedColumnInfo;

/** 只读加密策略探测结果（不泄露密钥材料） */
typedef struct {
    uint32_t struct_size; /**< 调用方填 sizeof(SymEncryptionInfo) */
    uint32_t version;     /**< 结构版本，当前为 1 */
    int exists;           /**< 数据库文件是否存在 */
    int page_encrypted;   /**< 页级整库加密是否开启（1/0） */
    int encrypt_mode;     /**< SymEncryptMode 值 */
    int key_mode;         /**< 页/信封密钥模式：-1 无或未知，0..4 */
    int key_version;      /**< 当前密钥/DEK_sym 版本（0 表示无） */
    int column_count;     /**< 列策略数量（v3 可探测；页加密旧侧车可能为 0） */
    int sidecar_version;  /**< .sym 版本：0 无侧车，1/2/3 */
} SymEncryptionInfo;

#define SYM_MIGRATION_VERSION 1u              /**< SymMigrationConfig.version */
#define SYM_MIGRATION_OPTION_KEEP_BACKUP 0x1u /**< 成功后保留旧文件组备份 */
#define SYM_MIGRATION_OPTION_DROP_SOURCE_COLUMNS                                                                       \
    0x2u /**< 目标为 WHOLE/HYBRID 且未显式提供 target_columns 时，不保留源列层 */

/** 迁移阶段（传给 SymMigrationProgressCallback 的 stage） */
typedef enum {
    SYM_MIGRATION_STAGE_PREFLIGHT = 0,
    SYM_MIGRATION_STAGE_SCHEMA = 1,
    SYM_MIGRATION_STAGE_DATA = 2,
    SYM_MIGRATION_STAGE_VALIDATE = 3,
    SYM_MIGRATION_STAGE_SWAP = 4
} SymMigrationStage;

/** 迁移进度回调；返回非 0 取消迁移（旧库保持不受影响） */
typedef int (*SymMigrationProgressCallback)(int stage, int current, int total, void *userData);

/**
 * 选择性加密迁移配置（ADR-020，版本化结构）。
 *
 * 核心语义：
 * - 页层（整库，sqlite3mc/DEK_mc）与列层（sym_col_* 系列 / DEK_sym）正交叠加；
 * - target_mode 是目标策略：
 *   SYM_MODE_NONE=全部加密关闭；SYM_MODE_WHOLE_DB=页层开启（默认保留源列层=HYBRID，
 *   除非传 DROP_SOURCE_COLUMNS）；SYM_MODE_COLUMN/TABLE=页层关闭+列层；
 *   SYM_MODE_HYBRID=页层+列层；
 * - 未显式传 target_columns 且非 DROP_SOURCE_COLUMNS 时，已有源列层默认保留并重加密；
 * - 迁移离线独占：同目录临时新库 → 校验 → 旧文件组备份/清单 → 可恢复替换；失败回滚。
 */
typedef struct {
    uint32_t struct_size;                     /**< 调用方填 sizeof(SymMigrationConfig) */
    uint32_t version;                         /**< 填 SYM_MIGRATION_VERSION */
    const char *db_path;                      /**< 数据库路径（源与目标是同一路径的迁移） */
    const SymEncryptConfig *source_config;    /**< 源页配置/密码等；NONE/明文源可为 NULL */
    int source_key_mode;                      /**< 源页 keyMode：-1 自动，0..4 */
    const SymColCryptoConfig *source_columns; /**< 源列加密配置数组；column=NULL 表示整表所有受支持列 */
    size_t source_column_count;
    const char *source_column_password; /**< v3 列信封密码/或元数据自动解密所需 KEK 密码 */
    int source_column_password_len;
    SymEncryptMode target_mode;               /**< 目标模式（NONE/WHOLE_DB/COLUMN/TABLE/HYBRID） */
    const SymEncryptConfig *target_config;    /**< 目标页层配置（页层开启时必填） */
    int target_key_mode;                      /**< 目标页 keyMode：页层开启时 0..4（页层关闭时忽略/填 -1） */
    const SymColCryptoConfig *target_columns; /**< 目标列策略数组；column=NULL 展开为整表所有受支持列 */
    size_t target_column_count;
    const char *target_column_password; /**< 无页层生成列根密钥时用于 .sym v3 KEK 信封包装的密码 */
    int target_column_password_len;
    int target_kdf_iterations; /**< v3 列信封 PBKDF2 迭代次数；0 使用默认 100000 */
    uint32_t options;          /**< SYM_MIGRATION_OPTION_* */
    SymMigrationProgressCallback progress_callback;
    void *progress_user_data;
} SymMigrationConfig;

/** 创建显式无加密（NONE）数据库，写入 .sym v3 NONE 标记；不依赖 SymphonyCrypto */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_unencrypted(const char *path, SymphonyDB **outDB);

/** 打开无页加密数据库（v3 NONE/COLUMN/TABLE 或合法明文 SQLite 旧库）；拒绝页加密库 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_unencrypted(const char *path, SymphonyDB **outDB);

/** 只读探测数据库加密策略（不需要密钥，不修改数据库/侧车） */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_inspect_encryption(const char *path, SymEncryptionInfo *outInfo);

/** 从 v3 .sym KEK 信封解锁（取出 32 字节 DEK_sym 列根密钥；调用方负责清零） */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_get_column_root_key(const char *path, const char *password, int passwordLen,
                                                               unsigned char *outKey, int outCap);

/** 选择性加密迁移（ADR-020）：旧配置读逻辑明文→按新策略写入同目录临时新库→校验→可恢复文件组替换 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_migrate_encryption(const SymMigrationConfig *config);

/** 恢复被中断的迁移文件组（检查 .sym-migrate.journal 并回滚到旧文件组；无日志返回 SYM_OK） */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_recover_migration(const char *db_path);

/** 创建带 .sym 自描述元数据的数据库（配合 key_mode 选择底层创建入口） */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_with_config(const char *path, const SymEncryptConfig *config,
                                                              int key_mode, SymphonyDB **outDB);

/** 按 .sym 自动识别模式并打开；无 .sym 时按旧库 MODE_WHOLE_DB 兼容打开 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_with_config(const char *path, const SymEncryptConfig *config,
                                                            SymphonyDB **outDB);

/** 获取当前数据库加密模式 */
SYMPHONYSQLITE_EXPORT SymEncryptMode sym_db_get_encrypt_mode(SymphonyDB *db);

/** 登记列/表级加密元数据到 _sym_enc_meta */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_set_encrypted_column(SymphonyDB *db, const char *table_name,
                                                                const char *column_name, int key_version, int key_mode,
                                                                const char *public_pem);

/** 枚举 _sym_enc_meta 中的加密列/表信息；返回数量，*out_columns 需由 sym_free_encrypted_columns 释放 */
SYMPHONYSQLITE_EXPORT int sym_db_list_encrypted_columns(SymphonyDB *db, SymEncryptedColumnInfo **out_columns,
                                                        size_t *out_count);

/** 释放 sym_db_list_encrypted_columns 返回的信息数组 */
SYMPHONYSQLITE_EXPORT void sym_free_encrypted_columns(SymEncryptedColumnInfo *columns, size_t count);

// ============================================================
// 密钥生命周期机制（ADR-014 / plans/13：机制与策略分离）
//   - key_mode=4 主密码模式：PBKDF2-HMAC-SHA512(password,salt)->KEK 包装 DEK_mc/DEK_sym
//   - WRAP_ONLY 改密：仅重新包装 DEK，不重加密数据页（sym_db_change_password）
//   - FULL_ROTATE：生成新版本 DEK_sym（sym_db_rotate_sym_key）
//   - 锁定/解锁：sym_db_lock / sym_db_unlock（无内置计时器，何时调用由上层决定）
// ============================================================

/** 仅重新包装两把 DEK 修改主密码（WRAP_ONLY，数据页不动）；仅 key_mode=4 支持 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_change_password(SymphonyDB *db, const char *newPassword, int newPasswordLen);

/** 安全锁定：清零内存中的 KEK/DEK 并关闭连接；何时调用由上层应用决定 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_lock(SymphonyDB *db);

/** 解锁：重新派生/解析密钥并重开连接（key_mode=4 需要提供主密码） */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_unlock(SymphonyDB *db, const char *password, int passwordLen);

/** 查询数据库是否处于锁定状态 */
SYMPHONYSQLITE_EXPORT int sym_db_is_locked(SymphonyDB *db);

/** FULL_ROTATE：生成新版本 DEK_sym（旧版本保留用于解密历史数据），返回新版本号 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_rotate_sym_key(SymphonyDB *db, int *outNewVersion);

/** 按版本号取出内存中的 DEK_sym 原始字节（32 字节）；返回实际长度，失败 <0 */
SYMPHONYSQLITE_EXPORT int sym_db_get_sym_key(SymphonyDB *db, int version, unsigned char *outKey, int outCap);

/** 获取当前生效的 DEK_sym 版本号 */
SYMPHONYSQLITE_EXPORT int sym_db_get_sym_key_version(SymphonyDB *db);

/** 锁定内存页（Windows VirtualLock / POSIX mlock）；可选机制 API，上层按需调用；0=成功 */
SYMPHONYSQLITE_EXPORT int sym_lock_memory(void *addr, size_t len);

/** 解锁内存页；0=成功 */
SYMPHONYSQLITE_EXPORT int sym_unlock_memory(void *addr, size_t len);

/** 恒定时间内存比较（封装 CRYPTO_memcmp）；相等返回 0，否则非 0 */
SYMPHONYSQLITE_EXPORT int sym_secure_memcmp(const void *a, const void *b, size_t len);

// ============================================================
// SQL 注入防护辅助与错误信息控制（审计对齐）
// ============================================================

/** 转义 LIKE 通配符（% / _ / 转义符本身）；返回 malloc 字符串，用 sym_free_string 释放 */
SYMPHONYSQLITE_EXPORT char *sym_sql_escape_like(const char *input, char escapeChar);

/** 错误信息脱敏级别：0=详细（默认），>=1=脱敏（仅返回通用错误码描述） */
SYMPHONYSQLITE_EXPORT void sym_db_set_error_detail(int level);

/** 获取最近一次错误码（SymphonyError 枚举值） */
SYMPHONYSQLITE_EXPORT int sym_db_last_error_code(SymphonyDB *db);

// ============================================================
// 错误信息
// ============================================================

SYMPHONYSQLITE_EXPORT const char *sym_db_last_error(SymphonyDB *db);

// ============================================================
// 兼容别名（deprecated）：保留旧符号与 ABI 兼容，新代码请使用 canonical API
// ============================================================

/** @deprecated Use sym_db_exec_typed_params() */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_bind_params(SymphonyDB *db, const char *sql, const SymParam *params,
                                                       int paramCount);

/** @deprecated Use sym_db_create_with_config() */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_ex(const char *path, const SymEncryptConfig *config, int key_mode,
                                                     SymphonyDB **outDB);

/** @deprecated Use sym_db_open_with_config() */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_ex(const char *path, const SymEncryptConfig *config,
                                                   SymphonyDB **outDB);

/** @deprecated Use sym_db_get_sym_key_version() */
SYMPHONYSQLITE_EXPORT int sym_db_current_sym_key_version(SymphonyDB *db);

#ifdef __cplusplus
}
#endif

#endif // SYMPHONYSQLITE_H
