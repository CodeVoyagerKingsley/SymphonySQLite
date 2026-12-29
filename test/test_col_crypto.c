//
// SymphonySQLite Column Crypto 单元测试 (C 语言版本)
// 编译为 C 代码，避免 C++ STL 头文件冲突
// plans/20：移除 assert() 直接 abort，改为计数失败并输出 file:line/message 汇总。
//

#include "SymphonySQLite.h"
#include "test_report.h"

#include <stdio.h>
#include <string.h>

// 测试用的模拟 PEM 密钥（实际应从文件加载）
static const char *TEST_PUB_PEM = "-----BEGIN PUBLIC KEY-----\n"
                                  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0vZ5J9K7vX3m2N1p\n"
                                  "Q7vY8Z9W2E4R6T7U8I9O0P1A2S3D4F5G6H7J8K9L0M1N2O3P4Q5R6S7T8U9V\n"
                                  "-----END PUBLIC KEY-----";

static const char *TEST_PRIV_PEM = "-----BEGIN PRIVATE KEY-----\n"
                                   "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD...\n"
                                   "-----END PRIVATE KEY-----";

static int g_passed = 0;
static int g_failed = 0;

static void test_assert_impl(int condition, const char *expr, const char *msg, const char *file, int line) {
    if (condition) {
        g_passed++;
        sym_test_report_pass(file, line, msg);
    } else {
        g_failed++;
        char context[256];
        snprintf(context, sizeof(context), "assert(%s)", expr ? expr : "?");
        sym_test_report_fail(file, line, msg, context, "true", "false");
    }
}

#define test_assert(cond, msg) test_assert_impl((cond) ? 1 : 0, #cond, (msg), __FILE__, __LINE__)

static void test_basic_encrypt_decrypt(void) {
    printf("\n=== 测试: 基础加解密 ===\n");

    // 使用内置密钥模式 (模式 2) 进行测试，不需要外部 PEM 密钥
    SymColCrypto *ctx = sym_col_create("test_table", "test_col", SYM_COL_KEYMODE_BUILTIN, NULL, NULL, NULL, NULL);
    test_assert(ctx != NULL, "创建上下文成功 (内置密钥模式)");
    if (!ctx)
        return;

    const char *plaintext = "Hello, Column Crypto!";
    char *ciphertext = sym_col_encrypt(ctx, plaintext);
    test_assert(ciphertext != NULL, "加密成功");
    if (!ciphertext) {
        sym_col_destroy(ctx);
        return;
    }
    printf("密文: %s\n", ciphertext);

    char *decrypted = sym_col_decrypt(ctx, ciphertext);
    test_assert(decrypted != NULL, "解密返回非空");
    test_assert(decrypted != NULL && strcmp(decrypted, "Hello, Column Crypto!") == 0, "解密结果正确");
    if (decrypted) {
        printf("明文: %s\n", decrypted);
        sym_free_string(decrypted);
    }

    sym_free_string(ciphertext);
    sym_col_destroy(ctx);
    printf("✅ 基础加解密测试通过\n");
}

static void test_hmac_consistency(void) {
    printf("\n=== 测试: HMAC 一致性 ===\n");

    SymColCrypto *ctx = sym_col_create("test_table", "test_col", SYM_COL_KEYMODE_BUILTIN, NULL, NULL, NULL, NULL);
    test_assert(ctx != NULL, "创建上下文成功 (内置密钥模式)");
    if (!ctx)
        return;

    const char *plaintext = "Test HMAC Consistency";

    char *hmac1 = sym_col_hmac(ctx, plaintext);
    test_assert(hmac1 != NULL, "HMAC 计算成功，长度 64 字符");
    if (!hmac1) {
        sym_col_destroy(ctx);
        return;
    }
    test_assert(strlen(hmac1) == 64, "HMAC 输出长度为 64 字符");

    char *hmac2 = sym_col_hmac(ctx, plaintext);
    test_assert(hmac2 != NULL, "第二次 HMAC 计算成功");
    test_assert(hmac2 != NULL && strcmp(hmac1, hmac2) == 0, "两次 HMAC 结果一致");

    // 不同明文产生不同 HMAC
    char *hmac3 = sym_col_hmac(ctx, "different text");
    test_assert(hmac3 != NULL, "不同文本 HMAC 计算成功");
    test_assert(hmac3 != NULL && strcmp(hmac1, hmac3) != 0, "不同文本产生不同 HMAC");

    sym_free_string(hmac1);
    sym_free_string(hmac2);
    sym_free_string(hmac3);
    sym_col_destroy(ctx);
    printf("✅ HMAC 一致性测试通过\n");
}

static void test_random_iv(void) {
    printf("\n=== 测试: 随机 IV (同明文加密两次产生不同密文) ===\n");

    SymColCrypto *ctx = sym_col_create("test_table", "test_col", SYM_COL_KEYMODE_BUILTIN, NULL, NULL, NULL, NULL);
    test_assert(ctx != NULL, "创建上下文成功 (内置密钥模式)");
    if (!ctx)
        return;

    char *cipher1 = sym_col_encrypt(ctx, "Random IV Test");
    char *cipher2 = sym_col_encrypt(ctx, "Random IV Test");

    test_assert(cipher1 != NULL && cipher2 != NULL, "同明文加密两次均成功");
    if (cipher1 && cipher2) {
        test_assert(strcmp(cipher1, cipher2) != 0, "同明文加密两次产生不同密文 (随机 IV)");

        // 解密结果应相同
        char *dec1 = sym_col_decrypt(ctx, cipher1);
        char *dec2 = sym_col_decrypt(ctx, cipher2);
        test_assert(dec1 != NULL && dec2 != NULL && strcmp(dec1, dec2) == 0, "解密结果一致");
        sym_free_string(dec1);
        sym_free_string(dec2);
    }

    sym_free_string(cipher1);
    sym_free_string(cipher2);
    sym_col_destroy(ctx);
    printf("✅ 随机 IV 测试通过\n");
}

static void test_tamper_detection(void) {
    printf("\n=== 测试: 篡改检测 ===\n");

    SymColCrypto *ctx = sym_col_create("test_table", "test_col", SYM_COL_KEYMODE_BUILTIN, NULL, NULL, NULL, NULL);
    test_assert(ctx != NULL, "创建上下文成功 (内置密钥模式)");
    if (!ctx)
        return;

    const char *plaintext = "Tamper Detection Test";
    char *ciphertext = sym_col_encrypt(ctx, plaintext);
    test_assert(ciphertext != NULL, "加密成功");
    if (!ciphertext) {
        sym_col_destroy(ctx);
        return;
    }

    // 篡改密文（在 Base64 中段翻转一个有效字符，确保解码后的密文字节改变）
    size_t len = strlen(ciphertext);
    size_t pos = len > 6 ? len / 2 : len - 1;
    ciphertext[pos] = (ciphertext[pos] == 'A') ? 'B' : 'A';

    char *decrypted = sym_col_decrypt(ctx, ciphertext);
    test_assert(decrypted == NULL, "篡改后解密失败 (返回 NULL)");
    sym_free_string(decrypted);

    sym_free_string(ciphertext);
    sym_col_destroy(ctx);
    printf("✅ 篡改检测测试通过\n");
}

static void test_error_handling(void) {
    printf("\n=== 测试: 错误处理 ===\n");

    // 1. 无效参数
    SymColCrypto *ctx = sym_col_create(NULL, "col", 0, NULL, NULL, NULL, NULL);
    test_assert(ctx == NULL, "NULL 表名返回 NULL");
    if (ctx)
        sym_col_destroy(ctx);

    ctx = sym_col_create("table", NULL, 0, NULL, NULL, NULL, NULL);
    test_assert(ctx == NULL, "NULL 列名返回 NULL");
    if (ctx)
        sym_col_destroy(ctx);

    // 无效密钥模式
    ctx = sym_col_create("table", "col", 999, NULL, NULL, NULL, NULL);
    test_assert(ctx == NULL, "无效密钥模式返回 NULL");
    if (ctx)
        sym_col_destroy(ctx);

    // 错误信息获取
    const char *err = sym_col_last_error(NULL);
    test_assert(err != NULL && strstr(err, "Invalid") != NULL, "错误信息获取正常");

    // 错误码字符串
    const char *err_str = sym_col_error_string(100);
    test_assert(err_str != NULL && strlen(err_str) > 0, "错误码字符串获取正常");

    printf("✅ 错误处理测试通过\n");
}

static void test_free_string(void) {
    printf("\n=== 测试: 字符串释放 ===\n");

    SymColCrypto *ctx = sym_col_create("test", "col", SYM_COL_KEYMODE_BUILTIN, NULL, NULL, NULL, NULL);
    test_assert(ctx != NULL, "创建上下文成功");
    if (!ctx)
        return;

    char *enc = sym_col_encrypt(ctx, "test");
    test_assert(enc != NULL, "加密成功");
    if (enc) {
        sym_free_string(enc); // 释放不应崩溃
        sym_test_report_pass(__FILE__, __LINE__, "字符串释放测试通过");
        g_passed++;
    }

    sym_col_destroy(ctx);
}

static void test_key_generate(void) {
    printf("\n=== 测试: 列密钥生成 ===\n");

    int rc = sym_col_generate_key("key_test_table", "key_test_col");
    test_assert(rc == 0, "列密钥生成成功");

    rc = sym_col_generate_key(NULL, "col");
    test_assert(rc != 0, "NULL 表名返回错误码");

    rc = sym_col_generate_key("table", NULL);
    test_assert(rc != 0, "NULL 列名返回错误码");

    printf("✅ 列密钥生成测试通过\n");
}

static void test_key_rotate(void) {
    printf("\n=== 测试: 列密钥轮换 ===\n");

    int rc = sym_col_rotate_key("key_test_table", "key_test_col");
    test_assert(rc == 0, "列密钥轮换成功");

    rc = sym_col_rotate_key(NULL, "col");
    test_assert(rc != 0, "NULL 表名返回错误码");

    printf("✅ 列密钥轮换测试通过\n");
}

static void test_key_free(void) {
    printf("\n=== 测试: 列密钥释放 ===\n");

    // 不应崩溃，即使未生成过密钥
    sym_col_free_key("key_test_table", "key_test_col");
    sym_col_free_key(NULL, NULL);
    test_assert(1, "列密钥释放正常");
}

static void test_legacy_aliases(void) {
    printf("\n=== 测试: 兼容别名与配置/错误覆盖 ===\n");

    SymColCrypto *ctx = sym_col_create("legacy_table", "legacy_col", SYM_COL_KEYMODE_BUILTIN, NULL, NULL, NULL, NULL);
    test_assert(ctx != NULL, "旧测试上下文创建成功");
    if (!ctx)
        return;
    const char *lastErr = sym_col_last_error(ctx);
    test_assert(lastErr != NULL && strlen(lastErr) > 0, "上下文 last_error 非空");

    for (int i = 0; i <= 12; i++) {
        const char *s = sym_col_error_string(i);
        test_assert(s != NULL && strlen(s) > 0, "错误码字符串非空");
    }
    test_assert(strcmp(sym_col_error_string(-1), "Unknown error") == 0, "负错误码返回 Unknown error");
    test_assert(strcmp(sym_col_error_string(999), "Unknown error") == 0, "未知错误码返回 Unknown error");

    // keyMode=0 配置 + 错误码/最后错误 + compat aliases
    SymColCryptoConfig cfg = {0};
    cfg.table = "cfg_table";
    cfg.column = "cfg_col";
    cfg.keyMode = SYM_COL_KEYMODE_PLAIN;
    cfg.aesKey = "0123456789abcdef0123456789abcdef";
    cfg.aesKeyLen = 32;
    cfg.mode = 0;
    cfg.encodeType = 0;
    SymColCrypto *cfgCtx = sym_col_create_with_config(&cfg);
    test_assert(cfgCtx != NULL, "keyMode=0 配置上下文创建成功");
    if (cfgCtx) {
        char *enc = sym_col_encrypt(cfgCtx, "cfg-plain");
        test_assert(enc != NULL, "cfg 加密成功");
        char *dec = sym_col_decrypt(cfgCtx, enc);
        test_assert(dec != NULL && strcmp(dec, "cfg-plain") == 0, "cfg 解密结果正确");
        sym_free_string(enc);
        sym_free_string(dec);
        sym_col_destroy(cfgCtx);
    }

    // 旧符号全部保留为兼容包装
    test_assert(sym_col_crypto_loaded() >= 0, "sym_col_crypto_loaded 可调用");
    SymColCrypto *legacyCtx =
        sym_col_crypto_create("legacy_table", "legacy_col", SYM_COL_KEYMODE_BUILTIN, NULL, NULL, NULL, NULL);
    test_assert(legacyCtx != NULL, "旧别名上下文创建成功");
    if (legacyCtx) {
        test_assert(sym_col_crypto_loaded() > 0, "SymphonyCrypto 已加载");
        test_assert(sym_col_crypto_last_error(legacyCtx) != NULL, "旧别名 last_error 非空");
        char *legacyEnc = sym_col_encrypt(legacyCtx, "legacy-alias");
        test_assert(legacyEnc != NULL, "旧别名加密成功");
        sym_col_crypto_free_string(legacyEnc);
        sym_col_crypto_destroy(legacyCtx);
    }

    SymColCrypto *legacyCfgCtx = sym_col_crypto_create_ex(&cfg);
    test_assert(legacyCfgCtx != NULL, "旧别名配置上下文创建成功");
    if (legacyCfgCtx) {
        char *legacyCfgEnc = sym_col_encrypt(legacyCfgCtx, "legacy-cfg");
        test_assert(legacyCfgEnc != NULL, "旧别名配置加密成功");
        sym_col_crypto_free_string(legacyCfgEnc);
        sym_col_crypto_destroy(legacyCfgCtx);
    }

    test_assert(sym_col_key_generate("legacy_table", "legacy_col") == 0, "旧别名密钥生成成功");
    test_assert(sym_col_key_rotate("legacy_table", "legacy_col") == 0, "旧别名密钥轮换成功");
    sym_col_key_free("legacy_table", "legacy_col");
    sym_col_key_free(NULL, NULL);

    sym_col_destroy(ctx);
    printf("✅ 兼容别名与配置/错误覆盖测试通过\n");
}

int run_test_col_crypto(int *passed, int *failed) {
    g_passed = 0;
    g_failed = 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("========================================\n");
    printf("  SymphonySQLite Column Crypto 单元测试\n");
    printf("========================================\n");

    test_basic_encrypt_decrypt();
    test_hmac_consistency();
    test_random_iv();
    test_tamper_detection();
    test_error_handling();
    test_free_string();
    test_key_generate();
    test_key_rotate();
    test_key_free();
    test_legacy_aliases();

    printf("\n========================================\n");
    printf("  Column Crypto assertions: passed=%d failed=%d\n", g_passed, g_failed);
    printf("========================================\n");
    (void)TEST_PUB_PEM;
    (void)TEST_PRIV_PEM;
    if (passed)
        *passed = g_passed;
    if (failed)
        *failed = g_failed;
    return g_failed > 0 ? 1 : 0;
}
