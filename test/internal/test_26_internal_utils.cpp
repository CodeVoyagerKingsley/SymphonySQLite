//
// SymphonySQLite 内部工具单元测试（test_26_internal_utils）
// 直接编译 src/InternalUtils.cpp 覆盖 jsonFindKey / fastMemcpy / fastHexEncode
// 的 SIMD 与标量尾部路径（plans/17-COVERAGE-80 Phase 2）。
// plans/20：失败记录带调用点 file:line 并纳入统一汇总。
//

#include "InternalUtils.h"
#include "SymRaii.h"
#include "SymphonyInternal.h"
#include "test_report.h"

#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <type_traits>
#include <vector>

static int g_passed = 0;
static int g_failed = 0;

static void check_impl(bool cond, const char *name, const char *file, int line) {
    if (cond) {
        sym_test_report_pass(file, line, name);
        g_passed++;
    } else {
        sym_test_report_fail(file, line, name, "check() condition was false", "true", "false");
        g_failed++;
    }
}
#define check(cond, name) check_impl((cond), (name), __FILE__, __LINE__)

static bool testJsonFindKey() {
    using namespace InternalUtils;

    bool ok = true;
    ok = ok && jsonFindKey(nullptr, "a") == nullptr;
    ok = ok && jsonFindKey("{}", nullptr) == nullptr;
    ok = ok && jsonFindKey("", "a") == nullptr;
    ok = ok && jsonFindKey("12345", "a") == nullptr;
    ok = ok && jsonFindKey("{", "a") == nullptr;

    const char *json = "{\n  \"name\" : \"alice\", \"id\": 42, \"empty\": null }";
    const char *name = jsonFindKey(json, "name");
    ok = ok && name != nullptr && std::strstr(name, "\"alice\"") == name + 1;
    const char *id = jsonFindKey(json, "id");
    ok = ok && id != nullptr && std::strstr(id, "42") == id + 1;
    const char *missing = jsonFindKey(json, "missing");
    ok = ok && missing == nullptr;

    const char *noColon = "{\"abc\" \"def\"}";
    ok = ok && jsonFindKey(noColon, "abc") == nullptr;
    const char *tailBrace = "{\"zz\": 1}";
    ok = ok && jsonFindKey(tailBrace, "aa") == nullptr;
    const char *comma = "{\"aa\": 1,\"bb\": 2}";
    const char *bb = jsonFindKey(comma, "bb");
    ok = ok && bb != nullptr && std::strstr(bb, "2") == bb + 1;

    check(ok, "26a: jsonFindKey edge cases and traversal");
    return ok;
}

static bool testFastMemcpy() {
    using namespace InternalUtils;

    const size_t sizes[] = {0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100, 257};
    bool ok = true;
    for (size_t n : sizes) {
        std::vector<unsigned char> src(n + 2, 0);
        std::vector<unsigned char> dst(n + 2, 0xCC);
        for (size_t i = 0; i < n; i++)
            src[i] = (unsigned char)((i * 37u + 11u) & 0xFFu);
        fastMemcpy(dst.data() + 1, src.data(), n);
        ok = ok && dst[0] == 0xCC && dst[n + 1] == 0xCC;
        for (size_t i = 0; i < n; i++) {
            if (dst[i + 1] != src[i]) {
                ok = false;
                break;
            }
        }
    }
    check(ok, "26b: fastMemcpy SIMD + scalar tail with sentinels");
    return ok;
}

static bool testFastHexEncode() {
    using namespace InternalUtils;

    const size_t sizes[] = {0, 1, 15, 16, 17, 31, 32, 33, 64};
    static const char *HEX = "0123456789abcdef";
    bool ok = true;
    for (size_t n : sizes) {
        std::vector<unsigned char> data(n);
        for (size_t i = 0; i < n; i++)
            data[i] = (unsigned char)((i * 29u + 3u) & 0xFFu);
        std::vector<char> out(n * 2 + 2, 'Z');
        fastHexEncode(data.data(), n, out.data());
        ok = ok && out[n * 2] == '\0' && out[n * 2 + 1] == 'Z';
        for (size_t i = 0; i < n && ok; i++) {
            const unsigned v = static_cast<unsigned>(data[i]);
            if (out[i * 2] != HEX[v >> 4u] || out[i * 2 + 1] != HEX[v & 0x0Fu]) {
                ok = false;
            }
        }
    }
    check(ok, "26c: fastHexEncode SIMD + scalar tail and null terminator");
    return ok;
}

static bool testRaiiPrimitives() {
    bool ok = true;

    int scopeRuns = 0;
    {
        auto guard = sym::makeScopeExit([&scopeRuns]() { scopeRuns++; });
        (void)guard;
    }
    ok = ok && scopeRuns == 1;
    {
        auto guard = sym::makeScopeExit([&scopeRuns]() { scopeRuns++; });
        guard.release();
    }
    ok = ok && scopeRuns == 1;

    int deleted = 0;
    struct Deleter {
        int *count;
        void operator()(int *p) const noexcept {
            if (p) {
                (*count)++;
                delete p;
            }
        }
    };
    {
        std::unique_ptr<int, Deleter> value(new int(42), Deleter{&deleted});
        ok = ok && value && *value == 42;
    }
    ok = ok && deleted == 1;

    {
        sym::EvpMdCtxPtr md(EVP_MD_CTX_new());
        ok = ok && md != nullptr;
    }
    {
        sym::EvpPkeyCtxPtr pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
        ok = ok && pctx != nullptr;
    }
    {
        // Avoid instantiating sqlite3_finalize from test_main (the test executable does not
        // link sqlite3mc directly); alias/non-copyability is checked at compile time instead.
        static_assert(std::is_same_v<sym::SqliteStmtPtr, std::unique_ptr<sqlite3_stmt, sym::SqliteStmtCloser>>,
                      "SqliteStmtPtr must use SqliteStmtCloser");
        static_assert(std::is_same_v<sym::SqliteDbPtr, std::unique_ptr<sqlite3, sym::SqliteDbCloser>>,
                      "SqliteDbPtr must use SqliteDbCloser");
        static_assert(!std::is_copy_constructible_v<sym::SqliteStmtPtr>, "SqliteStmtPtr must not be copyable");
        ok = ok && true;
    }

    {
        std::string secret = "top-secret";
        SymSecureStringGuard guard(secret);
        (void)guard;
    }
    std::string cleared = "x";
    {
        SymSecureStringGuard guard(cleared);
    }
    ok = ok && cleared.empty();

    check(ok, "26d: RAII helpers (ScopeExit, custom deleter, OpenSSL, secure string guard)");
    return ok;
}

int run_test_26_internal_utils(int *passed, int *failed) {
    g_passed = 0;
    g_failed = 0;
    std::printf("========================================\n");
    std::printf("  SymphonySQLite InternalUtils 单元测试\n");
    std::printf("========================================\n");
    testJsonFindKey();
    testFastMemcpy();
    testFastHexEncode();
    testRaiiPrimitives();
    if (passed)
        *passed = g_passed;
    if (failed)
        *failed = g_failed;
    return g_failed > 0 ? 1 : 0;
}
