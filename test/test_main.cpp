//
// SymphonySQLite 测试汇总入口 (test_main.cpp)
// plans/19-TEST-SINGLE-EXE-CLI：源码按 test_XX_*.cpp 拆分，仅输出一个 test_main 可执行。
// plans/20-COMMIT-GATES-AND-TEST-SUMMARIES：统一组级/断言级汇总、失败详情、去重/截断与日志。
// 通过 --only <name> / --loop <N> / --help 支持单体、循环单体、全量与循环全量。
//

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "SymphonySQLite.h"
#include "test_common.h"

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SYM_TEST_UNDER_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(undefined_behavior_sanitizer)
#define SYM_TEST_UNDER_SANITIZER 1
#endif
#endif
#ifndef SYM_TEST_UNDER_SANITIZER
#define SYM_TEST_UNDER_SANITIZER 0
#endif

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
int run_test_28_page_cipher(int *passed, int *failed);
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
    {"test_01_simple_aes", (TestEntryFunc)run_test_01_simple_aes},
    {"test_02_rsa_local", (TestEntryFunc)run_test_02_rsa_local},
    {"test_03_builtin_rsa", (TestEntryFunc)run_test_03_builtin_rsa},
    {"test_04_async_queue", (TestEntryFunc)run_test_04_async_queue},
    {"test_05_buffer_pool", (TestEntryFunc)run_test_05_buffer_pool},
    {"test_06_simd", (TestEntryFunc)run_test_06_simd},
    {"test_07_mmap", (TestEntryFunc)run_test_07_mmap},
    {"test_08_query", (TestEntryFunc)run_test_08_query},
    {"test_09_write_perf", (TestEntryFunc)run_test_09_write_perf},
    {"test_10_query_perf", (TestEntryFunc)run_test_10_query_perf},
    {"test_11_db_mgmt", (TestEntryFunc)run_test_11_db_mgmt},
    {"test_12_param_binding", (TestEntryFunc)run_test_12_param_binding},
    {"test_13_security", (TestEntryFunc)run_test_13_security},
    {"test_14_query_param", (TestEntryFunc)run_test_14_query_param},
    {"test_15_multithread", (TestEntryFunc)run_test_15_multithread},
    {"test_16_external_pem", (TestEntryFunc)run_test_16_external_pem},
    {"test_17_version", (TestEntryFunc)run_test_17_version},
    {"test_18_async_drain", (TestEntryFunc)run_test_18_async_drain},
    {"test_19_encrypt_mode", (TestEntryFunc)run_test_19_encrypt_mode},
    {"test_20_sql_injection", (TestEntryFunc)run_test_20_sql_injection},
    {"test_21_rekey_backup", (TestEntryFunc)run_test_21_rekey_backup},
    {"test_22_risk_hardening", (TestEntryFunc)run_test_22_risk_hardening},
    {"test_23_encryption_layer", (TestEntryFunc)run_test_23_encryption_layer},
    {"test_24_cross_consistency", (TestEntryFunc)run_test_24_cross_consistency},
    {"test_25_coverage_edges", (TestEntryFunc)run_test_25_coverage_edges},
    {"test_27_encryption_migration", (TestEntryFunc)run_test_27_encryption_migration},
    {"test_28_page_cipher", (TestEntryFunc)run_test_28_page_cipher},
    {"test_26_internal_utils", (TestEntryFunc)run_test_26_internal_utils},
    {"test_col_crypto", (TestEntryFunc)run_test_col_crypto},
#endif
    {"smoke_01_open_close", (TestEntryFunc)run_smoke_01_open_close},
    {"smoke_02_table_create", (TestEntryFunc)run_smoke_02_table_create},
    {"smoke_03_insert_select", (TestEntryFunc)run_smoke_03_insert_select},
    {"smoke_04_transaction_rollback", (TestEntryFunc)run_smoke_04_transaction_rollback},
};

static const int g_testCount = (int)(sizeof(g_tests) / sizeof(g_tests[0]));

// ============================================================
// 外层 signal harness：崩溃时输出最后已知 group 与日志路径
// ============================================================

static char g_signalGroup[128] = "startup";
static char g_signalLogPath[512] = "";

#if !SYM_TEST_UNDER_SANITIZER
static void harnessSignalHandler(int sig) {
    std::fprintf(stderr, "\n[HARNESS] SIGNAL=%d last_group=%s full_log=%s\n", sig, g_signalGroup, g_signalLogPath);
    std::fflush(stderr);
    std::_Exit(128 + sig);
}

static void installHarnessSignalHandlers() {
#ifdef SIGABRT
    std::signal(SIGABRT, harnessSignalHandler);
#endif
#ifdef SIGSEGV
    std::signal(SIGSEGV, harnessSignalHandler);
#endif
#ifdef SIGFPE
    std::signal(SIGFPE, harnessSignalHandler);
#endif
#ifdef SIGILL
    std::signal(SIGILL, harnessSignalHandler);
#endif
}
#else
static void installHarnessSignalHandlers() {}
#endif

static void setSignalGroup(const char *name) {
    std::snprintf(g_signalGroup, sizeof(g_signalGroup), "%s", name ? name : "<unknown>");
}

static const char *groupStatusText(int status) {
    if (status == 0)
        return "PASS";
    if (status == 1)
        return "FAIL";
    return "SKIP";
}

static std::string formatDouble(double value) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.2f", value);
    return std::string(buf);
}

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

static void printFailures(const std::string &reproSuffix, const std::string &fullLog) {
    const int failureCount = sym_test_report_failure_count();
    char line[512];
    std::snprintf(line, sizeof(line), "=== FAILURES (%d) ===", failureCount);
    sym_test_report_emit(line);
    for (int i = 0; i < failureCount; i++) {
        const SymTestFailureSummary *f = sym_test_report_failure_at(i);
        if (!f)
            continue;
        std::snprintf(line, sizeof(line), "[%d] group=%s file=%s:%d", i + 1, f->group ? f->group : "",
                      f->file ? f->file : "", f->line);
        sym_test_report_emit(line);
        std::string msgLine = "    message=";
        msgLine += f->message ? f->message : "";
        sym_test_report_emit(msgLine.c_str());
        if (f->context && *f->context) {
            std::string ctxLine = "    context=";
            ctxLine += f->context;
            sym_test_report_emit(ctxLine.c_str());
        }
        if ((f->expected && *f->expected) || (f->actual && *f->actual)) {
            std::string expLine = "    expected=";
            expLine += f->expected ? f->expected : "";
            expLine += " actual=";
            expLine += f->actual ? f->actual : "";
            sym_test_report_emit(expLine.c_str());
        }
        std::string repro = "    repro=test_main --only ";
        repro += f->group ? f->group : "";
        repro += reproSuffix;
        sym_test_report_emit(repro.c_str());
        std::string logLine = "    full_log=";
        logLine += fullLog.empty() ? "(not available)" : fullLog;
        sym_test_report_emit(logLine.c_str());
        if (f->occurrences > 1 || f->first_round > 1) {
            std::snprintf(line, sizeof(line), "    occurrences=%d first_round=%d", f->occurrences, f->first_round);
            sym_test_report_emit(line);
        }
    }
    if (sym_test_report_truncated()) {
        sym_test_report_emit("... truncated, see full log artifact");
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
            loop = (end != val && *end == '\0' && parsed > 0) ? (parsed > 1000 ? 1000 : (int)parsed) : 1;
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

    const std::string logPath = TEST_DIR + "/test_main.log";
    std::snprintf(g_signalLogPath, sizeof(g_signalLogPath), "%s", logPath.c_str());
    sym_test_report_reset();
    sym_test_report_set_log_path(logPath.c_str());
    installHarnessSignalHandlers();

    const auto overallStart = std::chrono::steady_clock::now();

    std::printf("========================================\n");
    std::printf("  SymphonySQLite 测试套件（单 exe 参数化）\n");
    std::printf("  共 %d 个注册组，本次执行: %s，循环: %d\n", g_testCount, target ? target->name : "全部", loop);
    std::printf("  full_log: %s\n", logPath.c_str());
    std::printf("========================================\n");
    std::fflush(stdout);

    // 头部信息同步写入 test_main.log，便于 CI artifact 单独查看
    {
        char line[512];
        std::snprintf(line, sizeof(line),
                      "=== SymphonySQLite test_main: target=%s loop=%d groups=%d ===", target ? target->name : "ALL",
                      loop, g_testCount);
        sym_test_report_emit(line);
    }

    for (int r = 1; r <= loop; r++) {
        sym_test_report_set_round(r);
        const auto roundStart = std::chrono::steady_clock::now();
        auto runEntry = [&](const TestEntry &entry) {
            if (loop > 1) {
                std::printf("\n--- 第 %d/%d 轮: %s ---\n", r, loop, entry.name);
            } else {
                std::printf("\n--- [%s] ---\n", entry.name);
            }
            std::fflush(stdout);

            setSignalGroup(entry.name);
            sym_test_report_begin_group(entry.name);
            int passed = 0;
            int failed = 0;
            entry.func(&passed, &failed);
            sym_test_report_end_group();

            const int count = sym_test_report_group_count();
            const SymTestGroupSummary *g = sym_test_report_group_at(count - 1);
            char line[256];
            if (g) {
                std::snprintf(line, sizeof(line), "    -> %s: status=%s passed=%d failed=%d skipped=%d time=%ss",
                              g->name ? g->name : entry.name, groupStatusText(g->status), g->passed, g->failed,
                              g->skipped, formatDouble(g->seconds).c_str());
            } else {
                std::snprintf(line, sizeof(line), "    -> %s: status=FAIL passed=0 failed=1 skipped=0 time=0.00s",
                              entry.name);
            }
            sym_test_report_emit(line);
        };

        if (target) {
            runEntry(*target);
        } else {
            for (int i = 0; i < g_testCount; i++) {
                runEntry(g_tests[i]);
            }
        }

        if (loop > 1) {
            const auto roundEnd = std::chrono::steady_clock::now();
            const double roundSeconds = std::chrono::duration<double>(roundEnd - roundStart).count();
            char line[256];
            std::snprintf(line, sizeof(line), "=== ROUND %d/%d SUMMARY ===", r, loop);
            sym_test_report_emit(line);
            int gt = 0, gp = 0, gf = 0, gs = 0, ap = 0, af = 0, as = 0;
            sym_test_report_get_round_totals(r, &gt, &gp, &gf, &gs, &ap, &af, &as);
            std::snprintf(line, sizeof(line), "Groups:     total=%d passed=%d failed=%d skipped=%d", gt, gp, gf, gs);
            sym_test_report_emit(line);
            std::snprintf(line, sizeof(line), "Assertions: passed=%d failed=%d skipped=%d", ap, af, as);
            sym_test_report_emit(line);
            std::snprintf(line, sizeof(line), "Time:       %ss", formatDouble(roundSeconds).c_str());
            sym_test_report_emit(line);
        }
    }

    const auto overallEnd = std::chrono::steady_clock::now();
    const double totalSeconds = std::chrono::duration<double>(overallEnd - overallStart).count();

    int groupsTotal = 0, groupsPassed = 0, groupsFailed = 0, groupsSkipped = 0;
    int assertionsPassed = 0, assertionsFailed = 0, assertionsSkipped = 0;
    sym_test_report_get_totals(&groupsTotal, &groupsPassed, &groupsFailed, &groupsSkipped, &assertionsPassed,
                               &assertionsFailed, &assertionsSkipped);

    if (sym_test_report_failure_count() > 0) {
        std::string reproSuffix;
        if (loop > 1) {
            char tmp[32];
            std::snprintf(tmp, sizeof(tmp), " --loop %d", loop);
            reproSuffix = tmp;
        }
        printFailures(reproSuffix, logPath);
    }

    char summaryLine[256];
    std::snprintf(summaryLine, sizeof(summaryLine), "=== SUMMARY ===");
    sym_test_report_emit(summaryLine);
    std::snprintf(summaryLine, sizeof(summaryLine), "Groups:     total=%d passed=%d failed=%d skipped=%d", groupsTotal,
                  groupsPassed, groupsFailed, groupsSkipped);
    sym_test_report_emit(summaryLine);
    std::snprintf(summaryLine, sizeof(summaryLine), "Assertions: passed=%d failed=%d skipped=%d", assertionsPassed,
                  assertionsFailed, assertionsSkipped);
    sym_test_report_emit(summaryLine);
    std::snprintf(summaryLine, sizeof(summaryLine), "Time:       %ss", formatDouble(totalSeconds).c_str());
    sym_test_report_emit(summaryLine);

    return (assertionsFailed > 0 || groupsFailed > 0) ? 1 : 0;
}
