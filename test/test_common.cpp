//
// SymphonySQLite 测试统一汇总与断言报告实现 (test_common.cpp)
// plans/20-COMMIT-GATES-AND-TEST-SUMMARIES：组级/断言级 Passed/Failed/Skipped、
// 失败详情 file:line/message/context/expected/actual、去重/截断、完整日志落盘。
//

#include "test_common.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

namespace {

constexpr int kMaxFailuresPerGroup = 20;
constexpr int kMaxFailuresGlobal = 200;
constexpr size_t kMaxFieldBytes = 512;
constexpr size_t kLongPreviewBytes = 128;

struct GroupStorage {
    std::string name;
    int round = 1;
    int passed = 0;
    int failed = 0;
    int skipped = 0;
    std::chrono::steady_clock::time_point start;
};

struct FailureStorage {
    std::string group;
    std::string file;
    int line = 0;
    std::string message;
    std::string context;
    std::string expected;
    std::string actual;
    int occurrences = 1;
    int firstRound = 1;
};

struct ReportState {
    std::mutex mutex;
    FILE *log = nullptr;
    std::string logPath;
    std::deque<GroupStorage> groups;
    std::deque<SymTestGroupSummary> groupViews;
    std::deque<FailureStorage> failures;
    std::deque<SymTestFailureSummary> failureViews;
    int currentIndex = -1;
    std::string currentGroup;
    int currentRound = 1;
    bool truncated = false;
};

ReportState &state() {
    static ReportState s;
    return s;
}

std::string toLowerAscii(const std::string &s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return out;
}

bool isIdentChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

std::string redactAssignments(const std::string &input) {
    static const char *const kSensitiveKeys[] = {"password", "passwd", "pwd",        "aeskey", "aes_key", "master_key",
                                                 "secret",   "token",  "cipher_key", "dek",    "kek"};
    std::string out;
    out.reserve(input.size());
    size_t i = 0;
    while (i < input.size()) {
        bool matched = false;
        if (i == 0 || !isIdentChar(input[i - 1])) {
            for (const char *key : kSensitiveKeys) {
                const size_t keyLen = std::strlen(key);
                if (i + keyLen >= input.size())
                    continue;
                bool same = true;
                for (size_t k = 0; k < keyLen; ++k) {
                    unsigned char a = static_cast<unsigned char>(input[i + k]);
                    unsigned char b = static_cast<unsigned char>(key[k]);
                    if (std::tolower(a) != std::tolower(b)) {
                        same = false;
                        break;
                    }
                }
                if (!same)
                    continue;
                size_t j = i + keyLen;
                while (j < input.size() && std::isspace(static_cast<unsigned char>(input[j])))
                    j++;
                if (j >= input.size() || (input[j] != '=' && input[j] != ':'))
                    continue;
                j++;
                while (j < input.size() && std::isspace(static_cast<unsigned char>(input[j])))
                    j++;
                out.append(input, i, j - i);
                const size_t valueStart = j;
                while (j < input.size()) {
                    char c = input[j];
                    if (std::isspace(static_cast<unsigned char>(c)) || c == ',' || c == ';' || c == ')' || c == ']' ||
                        c == '}') {
                        break;
                    }
                    j++;
                }
                if (j > valueStart) {
                    out += "<redacted>";
                }
                i = j;
                matched = true;
                break;
            }
        }
        if (!matched) {
            out.push_back(input[i]);
            i++;
        }
    }
    return out;
}

uint64_t fnv1a64(const std::string &s) {
    uint64_t h = 1469598103934665603ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

std::string sanitizeField(const char *raw) {
    if (!raw)
        return "";
    std::string clean;
    clean.reserve(std::strlen(raw));
    for (const unsigned char *p = reinterpret_cast<const unsigned char *>(raw); *p; ++p) {
        unsigned char c = *p;
        if (c == '\r' || c == '\n' || c == '\t') {
            clean.push_back(' ');
        } else if (c < 0x20 || c == 0x7F) {
            clean.push_back('?');
        } else {
            clean.push_back(static_cast<char>(c));
        }
    }
    clean = redactAssignments(clean);
    if (clean.size() <= kMaxFieldBytes)
        return clean;

    size_t keep = kLongPreviewBytes;
    while (keep > 0 && (static_cast<unsigned int>(static_cast<unsigned char>(clean[keep])) & 0xC0u) == 0x80u) {
        keep--;
    }
    char suffix[96];
    std::snprintf(suffix, sizeof(suffix), " ...[len=%zu hash=%016llx]", clean.size(),
                  static_cast<unsigned long long>(fnv1a64(clean)));
    std::string out = clean.substr(0, keep) + suffix;
    if (out.size() > kMaxFieldBytes)
        out.resize(kMaxFieldBytes);
    return out;
}

void emitUnlocked(const std::string &text) {
    ReportState &s = state();
    std::fputs(text.c_str(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
    if (s.log) {
        std::fputs(text.c_str(), s.log);
        std::fputc('\n', s.log);
        std::fflush(s.log);
    }
}

void addFailureUnlocked(const std::string &group, const std::string &file, int line, const std::string &message,
                        const std::string &context, const std::string &expected, const std::string &actual, int round) {
    ReportState &s = state();
    for (size_t i = 0; i < s.failures.size(); ++i) {
        FailureStorage &existing = s.failures[i];
        if (existing.group == group && existing.file == file && existing.line == line && existing.message == message) {
            existing.occurrences++;
            return;
        }
    }

    int storedInGroup = 0;
    for (const auto &f : s.failures) {
        if (f.group == group)
            storedInGroup++;
    }
    if (storedInGroup >= kMaxFailuresPerGroup || static_cast<int>(s.failures.size()) >= kMaxFailuresGlobal) {
        s.truncated = true;
        return;
    }

    FailureStorage rec;
    rec.group = group;
    rec.file = file;
    rec.line = line;
    rec.message = message;
    rec.context = context;
    rec.expected = expected;
    rec.actual = actual;
    rec.occurrences = 1;
    rec.firstRound = round;
    s.failures.push_back(std::move(rec));

    FailureStorage &stored = s.failures.back();
    SymTestFailureSummary view{};
    view.group = stored.group.c_str();
    view.file = stored.file.c_str();
    view.line = stored.line;
    view.message = stored.message.c_str();
    view.context = stored.context.c_str();
    view.expected = stored.expected.c_str();
    view.actual = stored.actual.c_str();
    view.occurrences = stored.occurrences;
    view.first_round = stored.firstRound;
    s.failureViews.push_back(view);
}

void refreshFailureViewsUnlocked() {
    ReportState &s = state();
    for (size_t i = 0; i < s.failures.size() && i < s.failureViews.size(); ++i) {
        s.failureViews[i].occurrences = s.failures[i].occurrences;
    }
}

} // namespace

extern "C" {

void sym_test_report_reset(void) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    if (s.log) {
        std::fclose(s.log);
        s.log = nullptr;
    }
    s.logPath.clear();
    s.groups.clear();
    s.groupViews.clear();
    s.failures.clear();
    s.failureViews.clear();
    s.currentIndex = -1;
    s.currentGroup.clear();
    s.currentRound = 1;
    s.truncated = false;
}

void sym_test_report_set_log_path(const char *path) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    if (s.log) {
        std::fclose(s.log);
        s.log = nullptr;
    }
    s.logPath = path ? path : "";
    if (!s.logPath.empty()) {
        s.log = std::fopen(s.logPath.c_str(), "wb");
    }
}

void sym_test_report_set_round(int round) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    s.currentRound = round > 0 ? round : 1;
}

void sym_test_report_begin_group(const char *name) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    GroupStorage g;
    g.name = name ? name : "<unnamed>";
    g.round = s.currentRound;
    g.start = std::chrono::steady_clock::now();
    s.groups.push_back(std::move(g));
    s.currentIndex = static_cast<int>(s.groups.size()) - 1;
    s.currentGroup = s.groups.back().name;
}

void sym_test_report_end_group(void) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    if (s.currentIndex < 0 || static_cast<size_t>(s.currentIndex) >= s.groups.size()) {
        s.currentIndex = -1;
        s.currentGroup.clear();
        return;
    }
    GroupStorage &g = s.groups[static_cast<size_t>(s.currentIndex)];
    const auto end = std::chrono::steady_clock::now();
    const double seconds = std::chrono::duration<double>(end - g.start).count();

    if (g.passed == 0 && g.failed == 0 && g.skipped == 0) {
        g.failed++;
        addFailureUnlocked(g.name, "test_main.cpp", 0, "no assertions executed",
                           "group produced 0 passed / 0 failed / 0 skipped assertions", "", "", g.round);
    }

    int status = 0;
    if (g.failed > 0)
        status = 1;
    else if (g.passed == 0 && g.skipped > 0)
        status = 2;
    else if (g.passed == 0)
        status = 1;

    SymTestGroupSummary view{};
    view.name = g.name.c_str();
    view.round = g.round;
    view.status = status;
    view.passed = g.passed;
    view.failed = g.failed;
    view.skipped = g.skipped;
    view.seconds = seconds;
    s.groupViews.push_back(view);
    s.currentIndex = -1;
    s.currentGroup.clear();
}

void sym_test_report_pass(const char *file, int line, const char *message) {
    (void)file;
    (void)line;
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    const std::string msg = sanitizeField(message);
    if (s.currentIndex >= 0 && static_cast<size_t>(s.currentIndex) < s.groups.size()) {
        s.groups[static_cast<size_t>(s.currentIndex)].passed++;
    }
    emitUnlocked("[PASS] " + msg);
}

void sym_test_report_fail(const char *file, int line, const char *message, const char *context, const char *expected,
                          const char *actual) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    const std::string msg = sanitizeField(message);
    const std::string ctx = sanitizeField(context);
    const std::string exp = sanitizeField(expected);
    const std::string act = sanitizeField(actual);
    const std::string group = s.currentGroup.empty() ? "<unknown>" : s.currentGroup;
    if (s.currentIndex >= 0 && static_cast<size_t>(s.currentIndex) < s.groups.size()) {
        s.groups[static_cast<size_t>(s.currentIndex)].failed++;
    }
    addFailureUnlocked(group, file ? file : "<unknown>", line, msg, ctx, exp, act, s.currentRound);
    refreshFailureViewsUnlocked();
    emitUnlocked("[FAIL] " + msg);
}

void sym_test_report_skip(const char *file, int line, const char *message) {
    (void)file;
    (void)line;
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    const std::string msg = sanitizeField(message);
    if (s.currentIndex >= 0 && static_cast<size_t>(s.currentIndex) < s.groups.size()) {
        s.groups[static_cast<size_t>(s.currentIndex)].skipped++;
    }
    emitUnlocked("[SKIP] " + msg);
}

void sym_test_report_emit(const char *text) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    emitUnlocked(text ? text : "");
}

int sym_test_report_group_count(void) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    return static_cast<int>(s.groupViews.size());
}

const SymTestGroupSummary *sym_test_report_group_at(int index) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    if (index < 0 || static_cast<size_t>(index) >= s.groupViews.size())
        return nullptr;
    return &s.groupViews[static_cast<size_t>(index)];
}

int sym_test_report_failure_count(void) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    refreshFailureViewsUnlocked();
    return static_cast<int>(s.failureViews.size());
}

const SymTestFailureSummary *sym_test_report_failure_at(int index) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    refreshFailureViewsUnlocked();
    if (index < 0 || static_cast<size_t>(index) >= s.failureViews.size())
        return nullptr;
    return &s.failureViews[static_cast<size_t>(index)];
}

int sym_test_report_truncated(void) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    return s.truncated ? 1 : 0;
}

void sym_test_report_get_totals(int *groups_total, int *groups_passed, int *groups_failed, int *groups_skipped,
                                int *assertions_passed, int *assertions_failed, int *assertions_skipped) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    int gt = 0, gp = 0, gf = 0, gs = 0;
    int ap = 0, af = 0, as = 0;
    for (const auto &g : s.groupViews) {
        gt++;
        if (g.status == 0)
            gp++;
        else if (g.status == 1)
            gf++;
        else
            gs++;
        ap += g.passed;
        af += g.failed;
        as += g.skipped;
    }
    if (groups_total)
        *groups_total = gt;
    if (groups_passed)
        *groups_passed = gp;
    if (groups_failed)
        *groups_failed = gf;
    if (groups_skipped)
        *groups_skipped = gs;
    if (assertions_passed)
        *assertions_passed = ap;
    if (assertions_failed)
        *assertions_failed = af;
    if (assertions_skipped)
        *assertions_skipped = as;
}

void sym_test_report_get_round_totals(int round, int *groups_total, int *groups_passed, int *groups_failed,
                                      int *groups_skipped, int *assertions_passed, int *assertions_failed,
                                      int *assertions_skipped) {
    ReportState &s = state();
    std::lock_guard<std::mutex> lock(s.mutex);
    int gt = 0, gp = 0, gf = 0, gs = 0;
    int ap = 0, af = 0, as = 0;
    for (const auto &g : s.groupViews) {
        if (g.round != round)
            continue;
        gt++;
        if (g.status == 0)
            gp++;
        else if (g.status == 1)
            gf++;
        else
            gs++;
        ap += g.passed;
        af += g.failed;
        as += g.skipped;
    }
    if (groups_total)
        *groups_total = gt;
    if (groups_passed)
        *groups_passed = gp;
    if (groups_failed)
        *groups_failed = gf;
    if (groups_skipped)
        *groups_skipped = gs;
    if (assertions_passed)
        *assertions_passed = ap;
    if (assertions_failed)
        *assertions_failed = af;
    if (assertions_skipped)
        *assertions_skipped = as;
}

} // extern "C"
