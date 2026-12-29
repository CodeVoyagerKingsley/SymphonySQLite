//
// SymphonySQLite 测试统一汇总与断言报告接口 (test_report.h)
// 纯 C 兼容声明，可同时被 C++ 测试与 test_col_crypto.c 使用。
// 实现位于 test_common.cpp（由 test_main 链接）。
//

#ifndef SYMPHONYSQLITE_TEST_REPORT_H
#define SYMPHONYSQLITE_TEST_REPORT_H

#ifdef __cplusplus
extern "C" {
#endif

void sym_test_report_reset(void);
void sym_test_report_set_log_path(const char *path);
void sym_test_report_set_round(int round);
void sym_test_report_begin_group(const char *name);
void sym_test_report_end_group(void);

void sym_test_report_pass(const char *file, int line, const char *message);
void sym_test_report_fail(const char *file, int line, const char *message, const char *context, const char *expected,
                          const char *actual);
void sym_test_report_skip(const char *file, int line, const char *message);
void sym_test_report_emit(const char *text);

typedef struct SymTestGroupSummary {
    const char *name;
    int round;
    int status; /* 0 = PASS, 1 = FAIL, 2 = SKIP */
    int passed;
    int failed;
    int skipped;
    double seconds;
} SymTestGroupSummary;

typedef struct SymTestFailureSummary {
    const char *group;
    const char *file;
    int line;
    const char *message;
    const char *context;
    const char *expected;
    const char *actual;
    int occurrences;
    int first_round;
} SymTestFailureSummary;

int sym_test_report_group_count(void);
const SymTestGroupSummary *sym_test_report_group_at(int index);
int sym_test_report_failure_count(void);
const SymTestFailureSummary *sym_test_report_failure_at(int index);
int sym_test_report_truncated(void);

void sym_test_report_get_totals(int *groups_total, int *groups_passed, int *groups_failed, int *groups_skipped,
                                int *assertions_passed, int *assertions_failed, int *assertions_skipped);
void sym_test_report_get_round_totals(int round, int *groups_total, int *groups_passed, int *groups_failed,
                                      int *groups_skipped, int *assertions_passed, int *assertions_failed,
                                      int *assertions_skipped);

#define test_pass(msg) sym_test_report_pass(__FILE__, __LINE__, (msg))
#define test_fail(msg) sym_test_report_fail(__FILE__, __LINE__, (msg), NULL, NULL, NULL)
#define test_skip(msg) sym_test_report_skip(__FILE__, __LINE__, (msg))
#define test_fail_detail(msg, context) sym_test_report_fail(__FILE__, __LINE__, (msg), (context), NULL, NULL)
#define test_fail_expected(msg, expected, actual)                                                                      \
    sym_test_report_fail(__FILE__, __LINE__, (msg), NULL, (expected), (actual))
#define test_fail_full(msg, context, expected, actual)                                                                 \
    sym_test_report_fail(__FILE__, __LINE__, (msg), (context), (expected), (actual))

#ifdef __cplusplus
}
#endif

#endif // SYMPHONYSQLITE_TEST_REPORT_H
