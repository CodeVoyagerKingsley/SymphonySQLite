//
// Created by Kingsley on 2026/5/10.
//

#ifndef SYMPHONYSQLITE_H
#define SYMPHONYSQLITE_H

#include <cstdint>
#include <cstddef>

// 自动生成的导出宏（CMake 在构建目录生成）
#include "SymphonySQLiteExport.h"

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================
// 错误码定义
// ============================================================
typedef enum {
    SYM_OK = 0,
    SYM_ERR_OPEN = 1,
    SYM_ERR_KEY = 2,
    SYM_ERR_ENCRYPT = 3,
    SYM_ERR_SQL = 4,
    SYM_ERR_BUSY = 5,
    SYM_ERR_NOT_FOUND = 6,
    SYM_ERR_INTERNAL = 99
} SymphonyError;

// ============================================================
// 不透明句柄
// ============================================================
typedef struct SymphonyDB SymphonyDB;

// ============================================================
// 简单模式：直接传 AES 密钥（测试/内部管理）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open(
    const char *path,
    const char *aesKey,
    int keyLen,
    SymphonyDB **outDB
);

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_close(SymphonyDB *db);

// ============================================================
// RSA 密钥管理（本地生成，用户可选）
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_rsa_generate_keypair(
    const char *storageDir,
    const char *password
);

SYMPHONYSQLITE_EXPORT int sym_rsa_has_keypair(const char *storageDir);

SYMPHONYSQLITE_EXPORT char *sym_rsa_export_public_key(const char *storageDir);

SYMPHONYSQLITE_EXPORT void sym_free_string(char *str);

// 使用本地 RSA 密钥对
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
// 硬编码 RSA 模式（开箱即用，零配置，适合分发给终端用户）
// ============================================================

// 使用库内置的硬编码 RSA 密钥对创建加密数据库
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_create_builtin(
    const char *path,
    SymphonyDB **outDB
);

// 使用库内置的硬编码 RSA 密钥对打开加密数据库
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin(
    const char *path,
    SymphonyDB **outDB
);

// ============================================================
// 基础 SQL 执行
// ============================================================

SYMPHONYSQLITE_EXPORT SymphonyError sym_db_exec(
    SymphonyDB *db,
    const char *sql
);

// ============================================================
// Schema 管理
// ============================================================

// 注册自定义 Schema SQL（在打开数据库之前调用）
// 传入 NULL 或空字符串则只用内置 Schema
SYMPHONYSQLITE_EXPORT void sym_db_set_schema(const char *schemaSQL);

// 获取当前 Schema 版本
SYMPHONYSQLITE_EXPORT int sym_db_get_schema_version(SymphonyDB *db);

// ============================================================
// 异步写入队列
// ============================================================

// 写任务回调：返回 0 成功，非 0 失败
typedef int (*SymWriteTask)(SymphonyDB *db, void *userData);

static bool openReaderConnection(SymphonyDB *db);

// 启动异步写入线程
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_start(SymphonyDB *db);

// 提交写任务（非阻塞，立即返回）
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_submit(
    SymphonyDB *db,
    SymWriteTask task,
    void *userData
);

// 停止异步写入线程（等待所有任务完成）
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_stop(SymphonyDB *db);

// 获取队列中待处理任务数
SYMPHONYSQLITE_EXPORT int sym_async_pending(SymphonyDB *db);

// ============================================================
// 条目缓冲池
// ============================================================

// 启动缓冲池（需先启动异步队列）
SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_start(SymphonyDB *db, int maxSize);

// 写入一条 SQL（累积到缓冲区，不立即执行）
SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_write(SymphonyDB *db, const char *sql);

// 强制刷新缓冲区
SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_flush(SymphonyDB *db);

// 停止缓冲池
SYMPHONYSQLITE_EXPORT SymphonyError sym_buffer_stop(SymphonyDB *db);

// 获取缓冲区当前条目数
SYMPHONYSQLITE_EXPORT int sym_buffer_pending(SymphonyDB *db);

// ============================================================
// SIMD 工具（可选）
// ============================================================

// 检查当前平台是否支持 SIMD 加速
SYMPHONYSQLITE_EXPORT int sym_has_simd(void);

// ============================================================
// mmap 内存映射 I/O（实验性）
// ============================================================

// 设置 mmap 大小（字节），0 = 禁用，建议值：4194304 (4MB)
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_set_mmap_size(SymphonyDB *db, int64_t size);

// 获取当前 mmap 大小
SYMPHONYSQLITE_EXPORT int64_t sym_db_get_mmap_size(SymphonyDB *db);


// ============================================================
// 查询接口
// ============================================================

// 查询结果句柄
typedef void *SymQueryHandle;

// 查询进度
typedef struct {
    int currentRow;
    int totalRows;
    int finished; // 0=进行中, 1=完成, -1=出错
    int errorCode;
} SymQueryProgress;

// 行回调：返回 0 继续，非 0 停止
typedef int (*SymRowCallback)(void *userData, int cols, const char **values, const char **colNames);

// 进度回调
typedef void (*SymProgressCallback)(int currentRow, int totalRows, void *userData);

// A. 同步查询（阻塞，逐行回调 + 进度回调）
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_query(
    SymphonyDB *db,
    const char *sql,
    SymRowCallback rowCallback,
    void *rowUserData,
    SymProgressCallback progCallback,
    void *progUserData,
    int progressInterval
);

// B. 异步逐条查询（后台线程，逐行回调 + 进度回调）
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query(
    SymphonyDB *db,
    const char *sql,
    SymRowCallback rowCallback,
    void *rowUserData,
    SymProgressCallback progCallback,
    void *progUserData,
    int progressInterval
);

// C. 异步批量查询（后台线程，返回句柄，轮询进度）
SYMPHONYSQLITE_EXPORT SymphonyError sym_async_query_batch(
    SymphonyDB *db,
    const char *sql,
    SymQueryHandle *outHandle,
    SymQueryProgress *outProgress // 可为 nullptr
);

// 从句柄取数据
SYMPHONYSQLITE_EXPORT int sym_query_row_count(SymQueryHandle handle);

SYMPHONYSQLITE_EXPORT int sym_query_col_count(SymQueryHandle handle);

SYMPHONYSQLITE_EXPORT const char *sym_query_get(SymQueryHandle handle, int row, int col);

SYMPHONYSQLITE_EXPORT const char *sym_query_col_name(SymQueryHandle handle, int col);

SYMPHONYSQLITE_EXPORT void sym_query_free(SymQueryHandle handle);

// 获取查询进度（B/C 模式用，线程安全）
SYMPHONYSQLITE_EXPORT SymQueryProgress sym_query_progress(SymphonyDB *db);

// ============================================================
// 数据库管理
// ============================================================

// 更换数据库加密密钥
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_rekey(
    SymphonyDB *db,
    const char *newAesKey,
    int keyLen
);

// 备份数据库到指定路径
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_backup(
    SymphonyDB *db,
    const char *backupPath
);


// ============================================================
// 错误信息
// ============================================================


SYMPHONYSQLITE_EXPORT const char *sym_db_last_error(SymphonyDB *db);

// 用外部传入的 RSA 私钥打开数据库（覆盖内置私钥）
SYMPHONYSQLITE_EXPORT SymphonyError sym_db_open_builtin_with_key(
    const char *path,
    const char *privateKeyPEM,
    SymphonyDB **outDB
);
#ifdef __cplusplus
}
#endif

#endif //SYMPHONYSQLITE_H
