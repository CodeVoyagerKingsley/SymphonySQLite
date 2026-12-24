//
// SymphonySQLite 测试公共基础设施 (test_common.h)
// 抽离自 test_main.cpp：pass/fail 宏、makeDir、TEST_DIR/RSA_DIR 常量、DB 路径生成器
// 供各 test_XX_xxx.cpp 独立使用，互不干扰
//

#ifndef SYMPHONYSQLITE_TEST_COMMON_H
#define SYMPHONYSQLITE_TEST_COMMON_H

#include <cstdio>
#include <cstring>
#include <string>
#include <cerrno>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

// ============================================================
// 测试目录常量
// ============================================================

static const char *TEST_DIR = "test_output";
static const char *RSA_DIR = "test_output/rsa_keys";

// 每个测试独立的 DB 文件名，前缀为 test_XX_xxx，避免冲突
inline std::string dbPath(const char *name) {
    return std::string(TEST_DIR) + "/" + name + ".db";
}
inline std::string keyPath(const char *name) {
    return std::string(TEST_DIR) + "/" + name + ".key";
}

// ============================================================
// pass/fail 输出宏（保留原格式，兼容 CI 日志解析）
// ============================================================

static inline void test_pass(const char *msg) {
    std::printf("[PASS] %s\n", msg);
    std::fflush(stdout);
}

static inline void test_fail(const char *msg) {
    std::printf("[FAIL] %s\n", msg);
    std::fflush(stdout);
}

// ============================================================
// 目录创建
// ============================================================

static inline bool test_makeDir(const char *path) {
#ifdef _WIN32
    return _mkdir(path) == 0 || errno == EEXIST;
#else
    return ::mkdir(path, 0755) == 0 || errno == EEXIST;
#endif
}

// ============================================================
// 单个测试文件的清理：删除自有的 .db、.key 及 WAL/SHM 文件
// 注意：加密密钥文件实际路径为 dbPath(name) + ".key"（即 <name>.db.key）
// ============================================================

static inline void test_cleanupFile(const char *name) {
    std::string db = dbPath(name);
    std::remove(db.c_str());
    std::remove(keyPath(name).c_str());
    std::remove((db + ".key").c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
    std::remove((db + "-journal").c_str());
}

// ============================================================
// 测试入口统一签名
//   返回值：0=全通过，>0=失败数
//   passed/failed：累加计数器（由 test_main.cpp 回传）
// ============================================================

typedef int (*TestEntryFunc)(int *passed, int *failed);

#endif // SYMPHONYSQLITE_TEST_COMMON_H