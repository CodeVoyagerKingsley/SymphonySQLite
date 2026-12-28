//
// SymphonySQLite Column Crypto 单元测试 (C 语言版本)
// 编译为 C 代码，避免 C++ STL 头文件冲突
//

#include "SymphonySQLite.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

// 测试用的模拟 PEM 密钥（实际应从文件加载）
static const char* TEST_PUB_PEM = 
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0vZ5J9K7vX3m2N1p\n"
    "Q7vY8Z9W2E4R6T7U8I9O0P1A2S3D4F5G6H7J8K9L0M1N2O3P4Q5R6S7T8U9V\n"
    "-----END PUBLIC KEY-----";

static const char* TEST_PRIV_PEM = 
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD...\n"
    "-----END PRIVATE KEY-----";

// 测试辅助函数
static void test_assert(int condition, const char* msg) {
    if (condition) {
        printf("[PASS] %s\n", msg);
    } else {
        printf("[FAIL] %s\n", msg);
        assert(0);
    }
}

static void test_basic_encrypt_decrypt(void) {
    printf("\n=== 测试: 基础加解密 ===\n");
    
    // 使用内置密钥模式 (模式 2) 进行测试，不需要外部 PEM 密钥
    SymColCrypto* ctx = sym_col_create("test_table", "test_col",
                                              SYM_COL_KEYMODE_BUILTIN,
                                              NULL, NULL,
                                              NULL, NULL);
    assert(ctx != NULL);
    printf("[PASS] 创建上下文成功 (内置密钥模式)\n");
    
    const char* plaintext = "Hello, Column Crypto!";
    char* ciphertext = sym_col_encrypt(ctx, plaintext);
    assert(ciphertext != NULL);
    printf("[PASS] 加密成功\n");
    printf("密文: %s\n", ciphertext);
    
    char* decrypted = sym_col_decrypt(ctx, ciphertext);
    assert(decrypted != NULL);
    assert(strcmp(decrypted, "Hello, Column Crypto!") == 0);
    printf("[PASS] 解密结果正确\n");
    printf("明文: %s\n", decrypted);
    
    sym_free_string(ciphertext);
    sym_free_string(decrypted);
    sym_col_destroy(ctx);
    printf("✅ 基础加解密测试通过\n");
}

static void test_hmac_consistency(void) {
    printf("\n=== 测试: HMAC 一致性 ===\n");
    
    SymColCrypto* ctx = sym_col_create("test_table", "test_col",
                                              SYM_COL_KEYMODE_BUILTIN,
                                              NULL, NULL, NULL, NULL);
    assert(ctx != NULL);
    printf("[PASS] 创建上下文成功 (内置密钥模式)\n");
    
    const char* plaintext = "Test HMAC Consistency";
    
    char* hmac1 = sym_col_hmac(ctx, plaintext);
    assert(hmac1 != NULL);
    assert(strlen(hmac1) == 64);
    printf("[PASS] HMAC 计算成功，长度 64 字符\n");
    
    char* hmac2 = sym_col_hmac(ctx, plaintext);
    assert(hmac2 != NULL);
    assert(strcmp(hmac1, hmac2) == 0);
    printf("[PASS] 两次 HMAC 结果一致\n");
    
    // 不同明文产生不同 HMAC
    char* hmac3 = sym_col_hmac(ctx, "different text");
    assert(hmac3 != NULL);
    assert(strcmp(hmac1, hmac3) != 0);
    printf("[PASS] 不同文本产生不同 HMAC\n");
    
    sym_free_string(hmac1);
    sym_free_string(hmac2);
    sym_free_string(hmac3);
    sym_col_destroy(ctx);
    printf("✅ HMAC 一致性测试通过\n");
}

static void test_random_iv(void) {
    printf("\n=== 测试: 随机 IV (同明文加密两次产生不同密文) ===\n");
    
    SymColCrypto* ctx = sym_col_create("test_table", "test_col",
                                              SYM_COL_KEYMODE_BUILTIN,
                                              NULL, NULL, NULL, NULL);
    assert(ctx != NULL);
    
    const char* plaintext = "Random IV Test";
    
    char* cipher1 = sym_col_encrypt(ctx, "Random IV Test");
    char* cipher2 = sym_col_encrypt(ctx, "Random IV Test");
    
    assert(cipher1 != NULL && cipher2 != NULL);
    assert(strcmp(cipher1, cipher2) != 0);
    printf("[PASS] 同明文加密两次产生不同密文 (随机 IV)\n");
    
    // 但解密结果应相同
    char* dec1 = sym_col_decrypt(ctx, cipher1);
    char* dec2 = sym_col_decrypt(ctx, cipher2);
    assert(dec1 && dec2 && strcmp(dec1, dec2) == 0);
    printf("[PASS] 解密结果一致\n");
    
    sym_free_string(cipher1);
    sym_free_string(cipher2);
    // dec1/dec2 not needed for this test
    sym_col_destroy(ctx);
    printf("✅ 随机 IV 测试通过\n");
}

static void test_tamper_detection(void) {
    printf("\n=== 测试: 篡改检测 ===\n");
    
    SymColCrypto* ctx = sym_col_create("test_table", "test_col",
                                              SYM_COL_KEYMODE_BUILTIN,
                                              NULL, NULL, NULL, NULL);
    assert(ctx != NULL);
    
    const char* plaintext = "Tamper Detection Test";
    char* ciphertext = sym_col_encrypt(ctx, plaintext);
    assert(ciphertext != NULL);
    
    // 篡改密文（在 Base64 中段翻转一个有效字符，确保解码后的密文字节改变）
    size_t len = strlen(ciphertext);
    size_t pos = len > 6 ? len / 2 : len - 1;
    ciphertext[pos] = (ciphertext[pos] == 'A') ? 'B' : 'A';
    
    char* decrypted = sym_col_decrypt(ctx, ciphertext);
    assert(decrypted == NULL);
    printf("[PASS] 篡改后解密失败 (返回 NULL)\n");
    
    sym_free_string(ciphertext);
    sym_col_destroy(ctx);
    printf("✅ 篡改检测测试通过\n");
}

static void test_error_handling(void) {
    printf("\n=== 测试: 错误处理 ===\n");
    
    // 1. 无效参数
    SymColCrypto* ctx = sym_col_create(NULL, "col", 0, NULL, NULL, NULL, NULL);
    assert(ctx == NULL);
    printf("[PASS] NULL 表名返回 NULL\n");
    
    ctx = sym_col_create("table", NULL, 0, NULL, NULL, NULL, NULL);
    assert(ctx == NULL);
    printf("[PASS] NULL 列名返回 NULL\n");
    
    // 无效密钥模式
    ctx = sym_col_create("table", "col", 999, NULL, NULL, NULL, NULL);
    assert(ctx == NULL);
    printf("[PASS] 无效密钥模式返回 NULL\n");
    
    // 错误信息获取
    const char* err = sym_col_last_error(NULL);
    assert(err != NULL && strstr(err, "Invalid") != NULL);
    printf("[PASS] 错误信息获取正常\n");
    
    // 错误码字符串
    const char* err_str = sym_col_error_string(100);
    assert(err_str != NULL && strlen(err_str) > 0);
    printf("[PASS] 错误码字符串获取正常\n");
    
    printf("✅ 错误处理测试通过\n");
}

static void test_free_string(void) {
    printf("\n=== 测试: 字符串释放 ===\n");
    
    SymColCrypto* ctx = sym_col_create("test", "col",
                                              SYM_COL_KEYMODE_BUILTIN,
                                              NULL, NULL, NULL, NULL);
    assert(ctx != NULL);
    
    char* enc = sym_col_encrypt(ctx, "test");
    assert(enc != NULL);
    
    // 释放不应崩溃
    sym_free_string(enc);
    printf("[PASS] 字符串释放测试通过\n");
    
    sym_col_destroy(ctx);
}

static void test_key_generate(void) {
    printf("\n=== 测试: 列密钥生成 ===\n");
    
    int rc = sym_col_generate_key("key_test_table", "key_test_col");
    assert(rc == 0);
    printf("[PASS] 列密钥生成成功\n");
    
    rc = sym_col_generate_key(NULL, "col");
    assert(rc != 0);
    printf("[PASS] NULL 表名返回错误码\n");
    
    rc = sym_col_generate_key("table", NULL);
    assert(rc != 0);
    printf("[PASS] NULL 列名返回错误码\n");
    
    printf("✅ 列密钥生成测试通过\n");
}

static void test_key_rotate(void) {
    printf("\n=== 测试: 列密钥轮换 ===\n");
    
    int rc = sym_col_rotate_key("key_test_table", "key_test_col");
    assert(rc == 0);
    printf("[PASS] 列密钥轮换成功\n");
    
    rc = sym_col_rotate_key(NULL, "col");
    assert(rc != 0);
    printf("[PASS] NULL 表名返回错误码\n");
    
    printf("✅ 列密钥轮换测试通过\n");
}

static void test_key_free(void) {
    printf("\n=== 测试: 列密钥释放 ===\n");
    
    // 不应崩溃，即使未生成过密钥
    sym_col_free_key("key_test_table", "key_test_col");
    printf("[PASS] 列密钥释放正常\n");
    
    sym_col_free_key(NULL, NULL);
    printf("[PASS] NULL 参数释放正常\n");
    
    printf("✅ 列密钥释放测试通过\n");
}

static void test_legacy_aliases(void) {
    printf("\n=== 测试: 兼容别名与配置/错误覆盖 ===\n");

    SymColCrypto* ctx = sym_col_create("legacy_table", "legacy_col",
                                              SYM_COL_KEYMODE_BUILTIN,
                                              NULL, NULL, NULL, NULL);
    assert(ctx != NULL);
    const char* lastErr = sym_col_last_error(ctx);
    assert(lastErr != NULL && strlen(lastErr) > 0);

    for (int i = 0; i <= 12; i++) {
        const char* s = sym_col_error_string(i);
        assert(s != NULL && strlen(s) > 0);
    }
    assert(strcmp(sym_col_error_string(-1), "Unknown error") == 0);
    assert(strcmp(sym_col_error_string(999), "Unknown error") == 0);

    // keyMode=0 配置 + 错误码/最后错误 + compat aliases
    SymColCryptoConfig cfg = {0};
    cfg.table = "cfg_table";
    cfg.column = "cfg_col";
    cfg.keyMode = SYM_COL_KEYMODE_PLAIN;
    cfg.aesKey = "0123456789abcdef0123456789abcdef";
    cfg.aesKeyLen = 32;
    cfg.mode = 0;
    cfg.encodeType = 0;
    SymColCrypto* cfgCtx = sym_col_create_with_config(&cfg);
    assert(cfgCtx != NULL);
    char* enc = sym_col_encrypt(cfgCtx, "cfg-plain");
    assert(enc != NULL);
    char* dec = sym_col_decrypt(cfgCtx, enc);
    assert(dec != NULL && strcmp(dec, "cfg-plain") == 0);
    sym_free_string(enc);
    sym_free_string(dec);
    sym_col_destroy(cfgCtx);

    // 旧符号全部保留为兼容包装
    assert(sym_col_crypto_loaded() >= 0);
    SymColCrypto* legacyCtx = sym_col_crypto_create("legacy_table", "legacy_col",
                                                    SYM_COL_KEYMODE_BUILTIN,
                                                    NULL, NULL, NULL, NULL);
    assert(legacyCtx != NULL);
    assert(sym_col_crypto_loaded() > 0);
    assert(sym_col_crypto_last_error(legacyCtx) != NULL);
    char* legacyEnc = sym_col_encrypt(legacyCtx, "legacy-alias");
    assert(legacyEnc != NULL);
    sym_col_crypto_free_string(legacyEnc);
    sym_col_crypto_destroy(legacyCtx);

    SymColCrypto* legacyCfgCtx = sym_col_crypto_create_ex(&cfg);
    assert(legacyCfgCtx != NULL);
    char* legacyCfgEnc = sym_col_encrypt(legacyCfgCtx, "legacy-cfg");
    assert(legacyCfgEnc != NULL);
    sym_col_crypto_free_string(legacyCfgEnc);
    sym_col_crypto_destroy(legacyCfgCtx);

    assert(sym_col_key_generate("legacy_table", "legacy_col") == 0);
    assert(sym_col_key_rotate("legacy_table", "legacy_col") == 0);
    sym_col_key_free("legacy_table", "legacy_col");
    sym_col_key_free(NULL, NULL);

    sym_col_destroy(ctx);
    printf("✅ 兼容别名与配置/错误覆盖测试通过\n");
}

int run_test_col_crypto(int *passed, int *failed) {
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
    printf("  所有单元测试通过！\n");
    printf("========================================\n");
    if (passed) *passed = 10;
    if (failed) *failed = 0;
    return 0;
}