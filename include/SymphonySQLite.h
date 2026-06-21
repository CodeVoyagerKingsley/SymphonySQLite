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
    SYM_ERR_OPEN = 1, /**< 数据库打开失败（路径无效、权限不足等） */
    SYM_ERR_KEY = 2, /**< 密钥错误或密钥格式无效 */
    SYM_ERR_ENCRYPT = 3, /**< 加密/解密过程失败 */
    SYM_ERR_SQL = 4, /**< SQL 执行错误 */
    SYM_ERR_BUSY = 5, /**< 数据库忙（被其他连接锁定） */
    SYM_ERR_NOT_FOUND = 6, /**< 请求的资源不存在 */
    SYM_ERR_INTERNAL = 99 /**< 内部错误（内存不足等） */
} SymphonyError;

// ============================================================
// 不透明句柄
// ============================================================

/** @brief 数据库连接句柄，所有数据库操作都需要传入 */
typedef struct SymphonyDB SymphonyDB;

// ============================================================
// 简单模式：直接传 AES 密钥（测试/内部管理）
// ============================================================

/**
 * @brief 使用 AES 密钥打开数据库
 *
 * 最简单的加密方式，直接传入 AES 密钥。
 * 适合测试、内部工具或信任环境。
 *
 * @param path 数据库文件路径（UTF-8 编码）
 * @param aesKey AES 密钥字节数组
 * @param keyLen 密钥长度（字节）
 * @param outDB [out] 返回数据库句柄，调用方负责用 sym_db_close 关闭
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open(
    const char *path,
    const char *aesKey,
    int keyLen,
    SymphonyDB **outDB
);

/**
 * @brief 关闭数据库连接
 *
 * 释放数据库句柄占用的所有资源。如果异步线程正在运行，应先调用 sym_async_stop。
 *
 * @param db 数据库句柄，传 NULL 无操作
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_close(SymphonyDB *db);

// ============================================================
// RSA 密钥管理（本地生成，用户可选）
// ============================================================

/**
 * @brief 生成 RSA 密钥对并加密存储到磁盘
 *
 * 在指定目录下生成公钥文件和加密的私钥文件。
 * 生成后可用 sym_db_create_encrypted / sym_db_open_encrypted 操作数据库。
 *
 * @param storageDir 密钥存储目录路径（UTF-8 编码），必须存在且有写权限
 * @param password 用于加密私钥文件的密码（UTF-8 编码）
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_rsa_generate_keypair(
    const char *storageDir,
    const char *password
);

/**
 * @brief 检查指定目录下是否存在 RSA 密钥对
 *
 * @param storageDir 密钥存储目录路径（UTF-8 编码）
 * @return 1 存在，0 不存在，-1 检查出错
 */
SYMPHONYSQLITE_EXPORT int sym_rsa_has_keypair(const char *storageDir);

/**
 * @brief 导出 RSA 公钥（PEM 格式字符串）
 *
 * @param storageDir 密钥存储目录路径（UTF-8 编码）
 * @return PEM 格式公钥字符串，调用方必须用 sym_free_string 释放
 */
SYMPHONYSQLITE_EXPORT char *sym_rsa_export_public_key(const char *storageDir);

/**
 * @brief 释放库内部分配的字符串
 *
 * @param str 要释放的字符串指针，传 NULL 无操作
 */
SYMPHONYSQLITE_EXPORT void sym_free_string(char *str);

/**
 * @brief 使用本地 RSA 密钥对创建加密数据库
 *
 * 要求已通过 sym_rsa_generate_keypair 生成密钥对。
 *
 * @param path 数据库文件路径（UTF-8 编码）
 * @param storageDir 密钥存储目录路径（UTF-8 编码）
 * @param password 解密私钥文件的密码（UTF-8 编码）
 * @param outDB [out] 返回数据库句柄
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_encrypted(
    const char *path,
    const char *storageDir,
    const char *password,
    SymphonyDB **outDB
);

/**
 * @brief 使用本地 RSA 密钥对打开加密数据库
 *
 * @param path 数据库文件路径（UTF-8 编码）
 * @param storageDir 密钥存储目录路径（UTF-8 编码）
 * @param password 解密私钥文件的密码（UTF-8 编码）
 * @param outDB [out] 返回数据库句柄
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_encrypted(
    const char *path,
    const char *storageDir,
    const char *password,
    SymphonyDB **outDB
);

// ============================================================
// 硬编码 RSA 模式（开箱即用，零配置，适合分发给终端用户）
// ============================================================

/**
 * @brief 使用库内置的硬编码 RSA 密钥对创建加密数据库
 *
 * 无需额外配置，适合分发给终端用户的开箱即用场景。
 * 安全性低于本地生成密钥对模式（私钥编译在 DLL 中）。
 *
 * @param path 数据库文件路径（UTF-8 编码）
 * @param outDB [out] 返回数据库句柄
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_builtin(
    const char *path,
    SymphonyDB **outDB
);

/**
 * @brief 使用库内置的硬编码 RSA 密钥对打开加密数据库
 *
 * @param path 数据库文件路径（UTF-8 编码）
 * @param outDB [out] 返回数据库句柄
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin(
    const char *path,
    SymphonyDB **outDB
);

// ============================================================
// 基础 SQL 执行
// ============================================================

/**
 * @brief 执行 SQL 语句（INSERT/UPDATE/DELETE/DDL）
 *
 * 不支持查询（SELECT），查询请用 sym_db_query 系列函数。
 *
 * @param db 数据库句柄
 * @param sql SQL 语句（UTF-8 编码）
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec(
    SymphonyDB *db,
    const char *sql
);

/**
 * @brief 带参数绑定的 SQL 执行（防 SQL 注入）
 *
 * 使用 SQLite 原生的参数绑定机制，将参数安全地传递到 SQL 语句中。
 * 参数通过 `?` 占位符按顺序绑定，全部作为 TEXT 类型处理。
 *
 * 示例：
 * @code
 * const char* params[] = {"Alice", "25"};
 * sym_db_exec_params(db, "INSERT INTO t (name, age) VALUES (?, ?)", params, 2);
 * @endcode
 *
 * @param db 数据库句柄
 * @param sql SQL 语句，包含 `?` 占位符（UTF-8 编码）
 * @param params 参数值数组（长度 paramCount），全部作为 TEXT 绑定
 * @param paramCount 参数个数
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec_params(
    SymphonyDB *db,
    const char *sql,
    const char **params,
    int paramCount
);

// ============================================================
// Schema 管理
// ============================================================

/**
 * @brief 注册自定义 Schema SQL
 *
 * 在打开数据库之前调用，传入 NULL 或空字符串则只用内置 Schema。
 * 注册的 SQL 会在每次打开数据库时自动执行。
 *
 * @param schemaSQL Schema SQL 语句（UTF-8 编码），传 NULL 清除自定义 Schema
 */
SYMPHONYSQLITE_EXPORT void sym_db_set_schema(const char *schemaSQL);

/**
 * @brief 获取当前数据库的 Schema 版本号
 *
 * @param db 数据库句柄
 * @return Schema 版本号，-1 表示获取失败
 */
SYMPHONYSQLITE_EXPORT int sym_db_get_schema_version(SymphonyDB *db);

// ============================================================
// 异步写入队列
// ============================================================

/**
 * @brief 写任务回调函数类型
 *
 * @param db 数据库句柄
 * @param userData 用户自定义数据指针
 * @return 0 成功，非 0 失败
 */
typedef int (*SymWriteTask)(SymphonyDB *db, void *userData);

/**
 * @brief 打开读连接（内部使用）
 *
 * @param db 数据库句柄
 * @return true 成功，false 失败
 */
static bool openReaderConnection(SymphonyDB *db);

/**
 * @brief 启动异步写入线程
 *
 * 启动后可通过 sym_async_submit 提交写任务，任务在后台线程中顺序执行。
 *
 * @param db 数据库句柄
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_start(SymphonyDB *db);

/**
 * @brief 提交写任务到异步队列（非阻塞，立即返回）
 *
 * 任务在后台线程中执行，调用方无需等待。
 *
 * @param db 数据库句柄
 * @param task 写任务回调函数
 * @param userData 传递给回调的用户数据
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_submit(
    SymphonyDB *db,
    SymWriteTask task,
    void *userData
);

/**
 * @brief 停止异步写入线程
 *
 * 等待所有已提交任务执行完毕后再停止。
 *
 * @param db 数据库句柄
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_stop(SymphonyDB *db);

/**
 * @brief 获取队列中待处理的任务数
 *
 * @param db 数据库句柄
 * @return 待处理任务数
 */
SYMPHONYSQLITE_EXPORT int sym_async_pending(SymphonyDB *db);

// ============================================================
// 条目缓冲池
// ============================================================

/**
 * @brief 启动缓冲池（需先启动异步队列 sym_async_start）
 *
 * 缓冲池会累积多条 SQL，达到 maxSize 时批量提交到异步队列执行。
 * 适合高频写入场景，减少 I/O 次数。
 *
 * @param db 数据库句柄
 * @param maxSize 缓冲区最大条目数
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_start(SymphonyDB *db, int maxSize);

/**
 * @brief 写入一条 SQL 到缓冲区（不立即执行）
 *
 * 累积到 maxSize 或手动 flush 时才提交。
 *
 * @param db 数据库句柄
 * @param sql SQL 语句（UTF-8 编码）
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_write(SymphonyDB *db, const char *sql);

/**
 * @brief 强制刷新缓冲区，将其中所有 SQL 提交到异步队列
 *
 * @param db 数据库句柄
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_flush(SymphonyDB *db);

/**
 * @brief 停止缓冲池
 *
 * 停止前会自动 flush 缓冲区。
 *
 * @param db 数据库句柄
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_stop(SymphonyDB *db);

/**
 * @brief 获取缓冲区当前累积的条目数
 *
 * @param db 数据库句柄
 * @return 缓冲区条目数
 */
SYMPHONYSQLITE_EXPORT int sym_buffer_pending(SymphonyDB *db);

// ============================================================
// SIMD 工具（可选）
// ============================================================

/**
 * @brief 检查当前平台是否支持 SIMD 加速
 *
 * @return 1 支持，0 不支持
 */
SYMPHONYSQLITE_EXPORT int sym_has_simd(void);

// ============================================================
// mmap 内存映射 I/O（实验性）
// ============================================================

/**
 * @brief 设置 mmap 大小
 *
 * 启用内存映射 I/O 可提升大数据库的读取性能。
 *
 * @param db 数据库句柄
 * @param size mmap 大小（字节），0 = 禁用，建议值：4194304 (4MB)
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_set_mmap_size(SymphonyDB *db, int64_t size);

/**
 * @brief 获取当前 mmap 大小
 *
 * @param db 数据库句柄
 * @return mmap 大小（字节）
 */
SYMPHONYSQLITE_EXPORT int64_t sym_db_get_mmap_size(SymphonyDB *db);


// ============================================================
// 查询接口
// ============================================================

/** @brief 查询结果句柄（不透明） */
typedef void *SymQueryHandle;

/**
 * @brief 查询进度信息
 */
typedef struct {
    int currentRow; /**< 当前已处理行数 */
    int totalRows; /**< 总行数（-1 表示未知） */
    int finished; /**< 0=进行中, 1=完成, -1=出错 */
    int errorCode; /**< 错误码（finished == -1 时有效） */
} SymQueryProgress;

/**
 * @brief 行回调函数类型
 *
 * 每查询到一行数据时调用一次。
 *
 * @param userData 用户自定义数据
 * @param cols 列数
 * @param values 值数组（长度 cols），所有值都是字符串格式
 * @param colNames 列名数组（长度 cols）
 * @return 0 继续查询，非 0 停止查询
 */
typedef int (*SymRowCallback)(void *userData, int cols, const char **values, const char **colNames);

/**
 * @brief 进度回调函数类型
 *
 * 每隔 progressInterval 行调用一次。
 *
 * @param currentRow 当前行号
 * @param totalRows 总行数
 * @param userData 用户自定义数据
 */
typedef void (*SymProgressCallback)(int currentRow, int totalRows, void *userData);

/**
 * @brief 同步查询（阻塞，逐行回调）
 *
 * 在当前线程执行查询，每行结果通过 rowCallback 返回。
 * 适合小数据量查询或一次性导出。
 *
 * @param db 数据库句柄
 * @param sql SELECT 语句（UTF-8 编码）
 * @param rowCallback 行回调函数（可为 NULL，仅要进度）
 * @param rowUserData 传递给行回调的用户数据
 * @param progCallback 进度回调函数（可为 NULL）
 * @param progUserData 传递给进度回调的用户数据
 * @param progressInterval 进度回调间隔（每 N 行触发一次）
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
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


/**
 * @brief 异步逐条查询（后台线程，逐行回调）
 *
 * 在后台线程执行查询，每行结果通过 rowCallback 返回。
 * 适合大数据量查询，不阻塞调用方。
 *
 * @param db 数据库句柄
 * @param sql SELECT 语句（UTF-8 编码）
 * @param rowCallback 行回调函数
 * @param rowUserData 传递给行回调的用户数据
 * @param progCallback 进度回调函数（可为 NULL）
 * @param progUserData 传递给进度回调的用户数据
 * @param progressInterval 进度回调间隔（每 N 行触发一次）
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query(
    SymphonyDB *db,
    const char *sql,
    SymRowCallback rowCallback,
    void *rowUserData,
    SymProgressCallback progCallback,
    void *progUserData,
    int progressInterval
);

/**
 * @brief 异步批量查询（后台线程，返回句柄，轮询进度）
 *
 * 在后台线程执行查询，结果缓存在内存中。
 * 调用方通过 sym_query_get 按行列索引获取值。
 * 适合需要在 UI 中分页展示的场景。
 *
 * @param db 数据库句柄
 * @param sql SELECT 语句（UTF-8 编码）
 * @param outHandle [out] 返回查询句柄
 * @param outProgress [out] 返回初始进度信息（可为 nullptr）
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query_batch(
    SymphonyDB *db,
    const char *sql,
    SymQueryHandle *outHandle,
    SymQueryProgress *outProgress
);

/**
 * @brief 获取查询结果行数
 *
 * 仅对异步批量查询（sym_async_query_batch）有效。
 *
 * @param handle 查询句柄
 * @return 行数，查询未完成时返回当前已查询到的行数
 */
SYMPHONYSQLITE_EXPORT int sym_query_row_count(SymQueryHandle handle);

/**
 * @brief 获取查询结果列数
 *
 * @param handle 查询句柄
 * @return 列数
 */
SYMPHONYSQLITE_EXPORT int sym_query_col_count(SymQueryHandle handle);

/**
 * @brief 获取查询结果中指定单元格的值
 *
 * @param handle 查询句柄
 * @param row 行索引（0-based）
 * @param col 列索引（0-based）
 * @return 字符串值，越界返回 NULL。指针在 handle 生命周期内有效。
 */
SYMPHONYSQLITE_EXPORT const char *sym_query_get(SymQueryHandle handle, int row, int col);

/**
 * @brief 获取指定列的列名
 *
 * @param handle 查询句柄
 * @param col 列索引（0-based）
 * @return 列名字符串，越界返回 NULL。指针在 handle 生命周期内有效。
 */
SYMPHONYSQLITE_EXPORT const char *sym_query_col_name(SymQueryHandle handle, int col);

/**
 * @brief 释放查询句柄
 *
 * @param handle 查询句柄，传 NULL 无操作
 */
SYMPHONYSQLITE_EXPORT void sym_query_free(SymQueryHandle handle);

/**
 * @brief 获取当前查询进度（线程安全）
 *
 * 用于异步查询（sym_async_query / sym_async_query_batch）的进度轮询。
 *
 * @param db 数据库句柄
 * @return 查询进度信息
 */
SYMPHONYSQLITE_EXPORT SymQueryProgress sym_query_progress(SymphonyDB *db);

// ============================================================
// 数据库管理
// ============================================================

/**
 * @brief 更换数据库加密密钥
 *
 * 使用新的 AES 密钥重新加密整个数据库。
 * 操作会阻塞直到完成，期间不能有其他数据库操作。
 *
 * @param db 数据库句柄
 * @param newAesKey 新的 AES 密钥字节数组
 * @param keyLen 新密钥长度（字节）
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_rekey(
    SymphonyDB *db,
    const char *newAesKey,
    int keyLen
);

/**
 * @brief 备份数据库到指定路径
 *
 * 在线备份，可在数据库正常使用期间执行。
 *
 * @param db 数据库句柄
 * @param backupPath 备份文件路径（UTF-8 编码）
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_backup(
    SymphonyDB *db,
    const char *backupPath
);


// ============================================================
// 错误信息
// ============================================================

/**
 * @brief 获取最后一次操作的错误信息
 *
 * @param db 数据库句柄
 * @return 错误描述字符串，指针在 db 生命周期内有效
 */
SYMPHONYSQLITE_EXPORT const char *sym_db_last_error(SymphonyDB *db);

/**
 * @brief 使用外部传入的 RSA 私钥打开数据库
 *
 * 覆盖内置私钥，用调用方提供的 RSA 私钥解密数据库密钥。
 * 适合服务端场景（私钥由服务器保管，不编译到 DLL 中）。
 *
 * @param path 数据库文件路径（UTF-8 编码）
 * @param privateKeyPEM RSA 私钥（PEM 格式字符串，UTF-8 编码）
 * @param outDB [out] 返回数据库句柄
 * @return SYM_OK 成功，其他错误码见 SymphonyError
 */
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin_with_key(
    const char *path,
    const char *privateKeyPEM,
    SymphonyDB **outDB
);

#ifdef __cplusplus
}
#endif

#endif //SYMPHONYSQLITE_H
