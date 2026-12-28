//
// SymphonySQLite 测试汇总入口 (test_main.cpp)
// plans/19-TEST-SINGLE-EXE-CLI：源码按 test_XX_*.cpp 拆分，仅输出一个 test_main 可执行。
// 通过 --only <name> / --loop <N> / --help 支持单体、循环单体、全量与循环全量。
//

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "SymphonySQLite.h"
#include "test_common.h"

// ============================================================
// 测试入口声明（唯一注册权威：本文件 g_tests[]）
// ============================================================

#ifdef SYMPHONY_FULL_TESTS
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
int run_test_26_internal_utils(int *passed, int *failed);
extern "C" int run_test_col_crypto(int *passed, int *failed);
#endif

int run_smoke_01_open_close(int *passed, int *failed);
int run_smoke_02_table_create(int *passed, int *failed);
int run_smoke_03_insert_select(int *passed, int *failed);
int run_smoke_04_transaction_rollback(int *passed, int *failed);

// ============================================================
// 测试注册表
// ============================================================

struct TestEntry {
    const char *name;
    TestEntryFunc func;
};

static TestEntry g_tests[] = {
#ifdef SYMPHONY_FULL_TESTS
    {"test_01_simple_aes",          (TestEntryFunc) run_test_01_simple_aes},
    {"test_02_rsa_local",           (TestEntryFunc) run_test_02_rsa_local},
    {"test_03_builtin_rsa",         (TestEntryFunc) run_test_03_builtin_rsa},
    {"test_04_async_queue",         (TestEntryFunc) run_test_04_async_queue},
    {"test_05_buffer_pool",         (TestEntryFunc) run_test_05_buffer_pool},
    {"test_06_simd",                (TestEntryFunc) run_test_06_simd},
    {"test_07_mmap",                (TestEntryFunc) run_test_07_mmap},
    {"test_08_query",               (TestEntryFunc) run_test_08_query},
    {"test_09_write_perf",          (TestEntryFunc) run_test_09_write_perf},
    {"test_10_query_perf",          (TestEntryFunc) run_test_10_query_perf},
    {"test_11_db_mgmt",             (TestEntryFunc) run_test_11_db_mgmt},
    {"test_12_param_binding",       (TestEntryFunc) run_test_12_param_binding},
    {"test_13_security",            (TestEntryFunc) run_test_13_security},
    {"test_14_query_param",         (TestEntryFunc) run_test_14_query_param},
    {"test_15_multithread",         (TestEntryFunc) run_test_15_multithread},
    {"test_16_external_pem",        (TestEntryFunc) run_test_16_external_pem},
    {"test_17_version",             (TestEntryFunc) run_test_17_version},
    {"test_18_async_drain",         (TestEntryFunc) run_test_18_async_drain},
    {"test_19_encrypt_mode",        (TestEntryFunc) run_test_19_encrypt_mode},
    {"test_20_sql_injection",       (TestEntryFunc) run_test_20_sql_injection},
    {"test_21_rekey_backup",        (TestEntryFunc) run_test_21_rekey_backup},
    {"test_22_risk_hardening",      (TestEntryFunc) run_test_22_risk_hardening},
    {"test_23_encryption_layer",    (TestEntryFunc) run_test_23_encryption_layer},
    {"test_24_cross_consistency",   (TestEntryFunc) run_test_24_cross_consistency},
    {"test_25_coverage_edges",      (TestEntryFunc) run_test_25_coverage_edges},
    {"test_27_encryption_migration", (TestEntryFunc) run_test_27_encryption_migration},
    {"test_26_internal_utils",      (TestEntryFunc) run_test_26_internal_utils},
    {"test_col_crypto",             (TestEntryFunc) run_test_col_crypto},
#endif
    {"smoke_01_open_close",         (TestEntryFunc) run_smoke_01_open_close},
    {"smoke_02_table_create",       (TestEntryFunc) run_smoke_02_table_create},
    {"smoke_03_insert_select",      (TestEntryFunc) run_smoke_03_insert_select},
    {"smoke_04_transaction_rollback", (TestEntryFunc) run_smoke_04_transaction_rollback},
};

static const int g_testCount = (int) (sizeof(g_tests) / sizeof(g_tests[0]));

static void printUsage(const char *exe) {
    std::printf("用法: %s [--only <testName>] [--loop <N>] [--help]\n", exe);
    std::printf("  --only <testName>  只跑指定测试组（默认跑全部）\n");
    std::printf("  --loop <N>         重复 N 次（默认 1；同时支持 --only 与全量）\n");
    std::printf("  --help / -h        显示本帮助与可用测试组\n");
    std::printf("\n可用测试组（共 %d 项）:\n", g_testCount);
    for (int i = 0; i < g_testCount; i++) {
        std::printf("  %s\n", g_tests[i].name);
    }
}

// ============================================================
// main：参数解析 + 调度
// ============================================================

int main(int argc, char **argv) {
    std::string only;
    int loop = 1;
    bool showHelp = false;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--only" && i + 1 < argc) {
            only = argv[++i];
        } else if (arg == "--loop" && i + 1 < argc) {
            const char *val = argv[++i];
            char *end = nullptr;
            long parsed = std::strtol(val, &end, 10);
            loop = (end != val && *end == '\0' && parsed > 0)
                       ? (parsed > 1000 ? 1000 : (int) parsed) : 1;
        } else if (arg == "--help" || arg == "-h") {
            showHelp = true;
        } else {
            std::printf("未知参数: %s\n", arg.c_str());
            printUsage(argv[0]);
            return 1;
        }
    }
    if (showHelp) {
        printUsage(argv[0]);
        return 0;
    }

    const TestEntry *target = nullptr;
    if (!only.empty()) {
        for (int i = 0; i < g_testCount; i++) {
            if (only == g_tests[i].name) {
                target = &g_tests[i];
                break;
            }
        }
        if (!target) {
            std::printf("未知测试组: %s（使用 --help 查看可用列表）\n", only.c_str());
            return 1;
        }
    }

    // 注册测试用的业务表与目录（全局 Schema，仅设置一次）
    test_setup_env();

    std::printf("========================================\n");
    std::printf("  SymphonySQLite 测试套件（单 exe 参数化）\n");
    std::printf("  共 %d 个注册组，本次执行: %s，循环: %d\n",
                g_testCount, target ? target->name : "全部", loop);
    std::printf("========================================\n");
    std::fflush(stdout);

    int totalPassed = 0;
    int totalFailed = 0;
    auto runEntry = [&](const TestEntry &entry, int round) {
        if (loop > 1) {
            std::printf("\n--- 第 %d/%d 轮: %s ---\n", round, loop, entry.name);
            std::fflush(stdout);
        } else {
            std::printf("\n--- [%s] ---\n", entry.name);
            std::fflush(stdout);
        }
        int passed = 0;
        int failed = 0;
        entry.func(&passed, &failed);
        totalPassed += passed;
        totalFailed += failed;
        std::printf("    -> %s: passed=%d, failed=%d\n", entry.name, passed, failed);
        std::fflush(stdout);
    };

    for (int r = 1; r <= loop; r++) {
        if (target) {
            runEntry(*target, r);
        } else {
            for (int i = 0; i < g_testCount; i++) {
                runEntry(g_tests[i], r);
            }
        }
    }

    std::printf("\n========================================\n");
    std::printf("  Tests Passed: %d\n", totalPassed);
    std::printf("  Tests Failed: %d\n", totalFailed);
    std::printf("========================================\n");
    return totalFailed > 0 ? 1 : 0;
}
