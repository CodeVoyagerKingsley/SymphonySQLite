//
// SymphonySQLite 测试汇总入口 (test_main.cpp)
// 重构后：仅负责注册/启动 18 个独立测试，累加 passed/failed 并打印汇总
// 每个 test_XX_xxx.cpp 自身管理 DB 文件，互不干扰
//

#include <cstdio>
#include <string>

#include "SymphonySQLite.h"
#include "test_common.h"

// ============================================================
// 18 个独立测试入口声明（各自在 test_XX_xxx.cpp 中实现）
// ============================================================

int run_test_01_simple_aes(int *passed, int *failed);
int run_test_02_rsa_local(int *passed, int *failed);
int run_test_03_builtin_rsa(int *passed, int *failed);
int run_test_04_async_queue(int *passed, int *failed);
int run_test_05_buffer_pool(int *passed, int *failed);
int run_test_06_simd(int *passed, int *failed);
int run_test_07_mmap(int *passed, int *failed);
int run_test_08_query(int *passed, int *failed);
int run_test_09_write_perf(int *passed, int *failed);
int run_test_10_query_perf(int *passed, int *failed);
int run_test_11_db_mgmt(int *passed, int *failed);
int run_test_12_param_binding(int *passed, int *failed);
int run_test_13_security(int *passed, int *failed);
int run_test_14_query_param(int *passed, int *failed);
int run_test_15_multithread(int *passed, int *failed);
int run_test_16_external_pem(int *passed, int *failed);
int run_test_17_version(int *passed, int *failed);
int run_test_18_async_drain(int *passed, int *failed);
int run_test_19_encrypt_mode(int *passed, int *failed);
int run_test_20_sql_injection(int *passed, int *failed);
int run_test_21_rekey_backup(int *passed, int *failed);
int run_test_22_risk_hardening(int *passed, int *failed);
int run_test_23_encryption_layer(int *passed, int *failed);
int run_test_24_cross_consistency(int *passed, int *failed);
int run_test_25_coverage_edges(int *passed, int *failed);
int run_test_27_encryption_migration(int *passed, int *failed);

// ============================================================
// 测试注册表（名称 -> 入口函数）
// ============================================================

struct TestEntry {
    const char *name;
    TestEntryFunc func;
};

static TestEntry g_tests[] = {
    {"test_01_simple_aes",        (TestEntryFunc)run_test_01_simple_aes},
    {"test_02_rsa_local",         (TestEntryFunc)run_test_02_rsa_local},
    {"test_03_builtin_rsa",       (TestEntryFunc)run_test_03_builtin_rsa},
    {"test_04_async_queue",       (TestEntryFunc)run_test_04_async_queue},
    {"test_05_buffer_pool",       (TestEntryFunc)run_test_05_buffer_pool},
    {"test_06_simd",              (TestEntryFunc)run_test_06_simd},
    {"test_07_mmap",              (TestEntryFunc)run_test_07_mmap},
    {"test_08_query",             (TestEntryFunc)run_test_08_query},
    {"test_09_write_perf",        (TestEntryFunc)run_test_09_write_perf},
    {"test_10_query_perf",        (TestEntryFunc)run_test_10_query_perf},
    {"test_11_db_mgmt",           (TestEntryFunc)run_test_11_db_mgmt},
    {"test_12_param_binding",     (TestEntryFunc)run_test_12_param_binding},
    {"test_13_security",          (TestEntryFunc)run_test_13_security},
    {"test_14_query_param",       (TestEntryFunc)run_test_14_query_param},
    {"test_15_multithread",       (TestEntryFunc)run_test_15_multithread},
    {"test_16_external_pem",      (TestEntryFunc)run_test_16_external_pem},
    {"test_17_version",           (TestEntryFunc)run_test_17_version},
    {"test_18_async_drain",       (TestEntryFunc)run_test_18_async_drain},
    {"test_19_encrypt_mode",      (TestEntryFunc)run_test_19_encrypt_mode},
    {"test_20_sql_injection",     (TestEntryFunc)run_test_20_sql_injection},
    {"test_21_rekey_backup",      (TestEntryFunc)run_test_21_rekey_backup},
    {"test_22_risk_hardening",    (TestEntryFunc)run_test_22_risk_hardening},
    {"test_23_encryption_layer",  (TestEntryFunc)run_test_23_encryption_layer},
    {"test_24_cross_consistency", (TestEntryFunc)run_test_24_cross_consistency},
    {"test_25_coverage_edges",    (TestEntryFunc)run_test_25_coverage_edges},
    {"test_27_encryption_migration", (TestEntryFunc)run_test_27_encryption_migration},
};

static const int g_testCount = sizeof(g_tests) / sizeof(g_tests[0]);

// ============================================================
// main
// ============================================================

int main() {
    // 注册测试用的业务表与目录（全局 Schema，仅设置一次）
    test_setup_env();

    int totalPassed = 0;
    int totalFailed = 0;

    std::printf("========================================\n");
    std::printf("  SymphonySQLite 测试套件（拆分版）\n");
    std::printf("  共 %d 个独立测试\n", g_testCount);
    std::printf("========================================\n");

    for (int i = 0; i < g_testCount; i++) {
        int passed = 0;
        int failed = 0;
        std::printf("\n--- [%d/%d] %s ---\n", i + 1, g_testCount, g_tests[i].name);
        std::fflush(stdout);

        g_tests[i].func(&passed, &failed);

        totalPassed += passed;
        totalFailed += failed;

        std::printf("    -> %s: passed=%d, failed=%d\n",
                    g_tests[i].name, passed, failed);
        std::fflush(stdout);
    }

    std::printf("\n========================================\n");
    std::printf("  Tests Passed: %d\n", totalPassed);
    std::printf("  Tests Failed: %d\n", totalFailed);
    std::printf("========================================\n");

    return totalFailed > 0 ? 1 : 0;
}