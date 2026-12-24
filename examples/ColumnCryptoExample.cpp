//
// SymphonySQLite Column Crypto 使用示例
// 演示列级加密最佳实践
//

#include "SymphonySQLite.h"
#include "SymColCrypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <unistd.h>
#endif

// 测试用 PEM 密钥（示例演示用，实际应从配置文件/密钥服务加载）
static const char* EXAMPLE_PUB_PEM = 
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...\n"
    "-----END PUBLIC KEY-----";

static const char* EXAMPLE_PRIV_PEM = 
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD...\n"
    "-----END PRIVATE KEY-----";

// ============================================================
// 示例 1：基础用法 - 用户密码加密存储
// ============================================================

static void example_basic_password_encryption(void) {
    printf("\n=== 示例 1: 基础密码加密存储 ===\n");
    
    // 1. 初始化列加密上下文（模式 3：外部 PEM）
    // 实际应用中从配置文件/密钥管理服务加载
    
    SymColCrypto* pwd_ctx = sym_col_crypto_create(
        "users",           // 表名
        "password",        // 列名
        SYM_COL_KEYMODE_EXTERNAL_PEM,  // 模式 3：外部 PEM
        EXAMPLE_PUB_PEM,
        EXAMPLE_PRIV_PEM,
        NULL,              // storageDir (模式 3 不需要)
        NULL               // password (PEM 无密码)
    );
    
    if (!pwd_ctx) {
        printf("❌ 创建列加密上下文失败: %s\n", sym_col_crypto_last_error(NULL));
        return;
    }
    printf("✅ 列加密上下文创建成功\n");
    
    // 2. 模拟用户注册：加密密码并存储
    const char* plain_password = "MySecureP@ssw0rd123!";
    
    char* enc_password = sym_col_encrypt(pwd_ctx, plain_password);
    if (!enc_password) {
        printf("❌ 加密失败: %s\n", sym_col_crypto_last_error(pwd_ctx));
        sym_col_crypto_destroy(pwd_ctx);
        return;
    }
    
    char* hmac = sym_col_hmac(pwd_ctx, plain_password);
    if (!hmac) {
        printf("❌ HMAC 计算失败: %s\n", sym_col_crypto_last_error(pwd_ctx));
        sym_col_crypto_free_string(enc_password);
        sym_col_crypto_destroy(pwd_ctx);
        return;
    }
    
    printf("🔐 明文密码: %s\n", plain_password);
    printf("🔒 加密密文: %s\n", enc_password);
    printf("🔑 HMAC 索引: %s\n", hmac);
    
    // 3. 模拟数据库存储（伪代码）
    /*
    SymphonyDB* db;
    sym_db_open_encrypted("app.db", "./keys", "master_pwd", &db);
    
    sym_db_exec_params(db,
        "INSERT INTO users(name, password_enc, pwd_hmac) VALUES (?, ?, ?)",
        (const char*[]){"alice", enc_password, hmac}, 3);
    
    sym_col_crypto_free_string(enc_password);
    sym_col_crypto_free_string(hmac);
    */
    
    sym_col_crypto_free_string(enc_password);
    sym_col_crypto_free_string(hmac);
    
    // 4. 模拟用户登录验证（通过 HMAC 索引查询）
    const char* login_password = "MySecureP@ssw0rd123!";
    
    char* login_hmac = sym_col_hmac(pwd_ctx, login_password);
    if (!login_hmac) {
        printf("❌ 登录 HMAC 计算失败\n");
        sym_col_crypto_destroy(pwd_ctx);
        return;
    }
    
    printf("🔑 登录 HMAC: %s\n", login_hmac);
    
    // 查询数据库（伪代码）
    /*
    int count = 0;
    sym_db_query_params(db,
        "SELECT password_enc FROM users WHERE pwd_hmac = ?",
        (const char*[]){login_hmac}, 1,
        [](void* data, int cols, const char** values, const char** names) {
            *(char**)data = strdup(values[0]);
            return 0;
        }, &enc_password, NULL, 0);
    
    if (count > 0 && enc_password) {
        char* decrypted = sym_col_decrypt(pwd_ctx, enc_password);
        if (decrypted && strcmp(decrypted, login_password) == 0) {
            printf("✅ 登录验证成功！\n");
        } else {
            printf("❌ 密码错误\n");
        }
        sym_col_crypto_free_string(decrypted);
    }
    */
    
    sym_col_crypto_free_string(login_hmac);
    sym_col_crypto_destroy(pwd_ctx);
    printf("✅ 示例 1 完成\n");
}

// ============================================================
// 示例 2：多列加密 - 用户敏感信息
// ============================================================

static void example_multiple_columns(void) {
    printf("\n=== 示例 2: 多列加密 (密码 + 邮箱 + 手机) ===\n");
    
    // 创建多个列加密上下文
    SymColCrypto* pwd_ctx = sym_col_crypto_create("users", "password",
        SYM_COL_KEYMODE_EXTERNAL_PEM, EXAMPLE_PUB_PEM, EXAMPLE_PRIV_PEM, NULL, NULL);
    SymColCrypto* email_ctx = sym_col_crypto_create("users", "email",
        SYM_COL_KEYMODE_EXTERNAL_PEM, EXAMPLE_PUB_PEM, EXAMPLE_PRIV_PEM, NULL, NULL);
    SymColCrypto* phone_ctx = sym_col_crypto_create("users", "phone",
        SYM_COL_KEYMODE_EXTERNAL_PEM, EXAMPLE_PUB_PEM, EXAMPLE_PRIV_PEM, NULL, NULL);
    
    if (!pwd_ctx || !email_ctx || !phone_ctx) {
        printf("❌ 创建上下文失败\n");
        if (pwd_ctx) sym_col_crypto_destroy(pwd_ctx);
        if (email_ctx) sym_col_crypto_destroy(email_ctx);
        if (phone_ctx) sym_col_crypto_destroy(phone_ctx);
        return;
    }
    
    // 用户数据
    const char* password = "MyP@ssw0rd";
    const char* email = "alice@example.com";
    const char* phone = "138-0000-1234";
    
    // 加密所有敏感字段
    char* enc_pwd = sym_col_encrypt(pwd_ctx, password);
    char* hmac_pwd = sym_col_hmac(pwd_ctx, password);
    
    char* enc_email = sym_col_encrypt(email_ctx, email);
    char* hmac_email = sym_col_hmac(email_ctx, email);
    
    char* enc_phone = sym_col_encrypt(phone_ctx, phone);
    char* hmac_phone = sym_col_hmac(phone_ctx, phone);
    
    // 查询示例：通过邮箱 HMAC 查找用户
    char* query_hmac = nullptr;
    
    if (!enc_pwd || !hmac_pwd || !enc_email || !hmac_email || !enc_phone || !hmac_phone) {
        printf("❌ 加密失败\n");
        goto cleanup;
    }
    
    printf("🔐 密码加密: %s\n", enc_pwd);
    printf("📧 邮箱加密: %s\n", enc_email);
    printf("📱 手机加密: %s\n", enc_phone);
    
    // 模拟存储
    /*
    sym_db_exec_params(db,
        "INSERT INTO users(name, pwd_enc, pwd_hmac, email_enc, email_hmac, phone_enc, phone_hmac) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (const char*[]){"alice", enc_pwd, hmac_pwd, enc_email, hmac_email, enc_phone, hmac_phone}, 7);
    */
    
    query_hmac = sym_col_hmac(email_ctx, "alice@example.com");
    if (query_hmac) {
        printf("🔍 查询 HMAC: %s\n", query_hmac);
        /*
        sym_db_query_params(db,
            "SELECT * FROM users WHERE email_hmac = ?",
            (const char*[]){query_hmac}, 1, callback, &user_data, NULL, 0);
        */
        sym_col_crypto_free_string(query_hmac);
    }
    
cleanup:
    if (enc_pwd) sym_col_crypto_free_string(enc_pwd);
    if (hmac_pwd) sym_col_crypto_free_string(hmac_pwd);
    if (enc_email) sym_col_crypto_free_string(enc_email);
    if (hmac_email) sym_col_crypto_free_string(hmac_email);
    if (enc_phone) sym_col_crypto_free_string(enc_phone);
    if (hmac_phone) sym_col_crypto_free_string(hmac_phone);
    if (pwd_ctx) sym_col_crypto_destroy(pwd_ctx);
    if (email_ctx) sym_col_crypto_destroy(email_ctx);
    if (phone_ctx) sym_col_crypto_destroy(phone_ctx);
    
    printf("✅ 示例 2 完成\n");
}

// ============================================================
// 示例 3：密钥轮换演示
// ============================================================

static void example_key_rotation(void) {
    printf("\n=== 示例 3: 密钥轮换演示 ===\n");
    
    printf("📝 密钥轮换步骤:\n");
    printf("  1. 调用 sym_col_key_rotate(\"users\", \"password\") 生成新版本密钥\n");
    printf("  2. 离线/在线重新加密该列所有数据\n");
    printf("  3. 写入 _sym_col_keys 表新版本记录 (version+1)\n");
    printf("  4. 应用热加载新版本密钥\n");
    printf("  4. 旧版本密钥保留用于解密历史数据\n");
    
    /*
    // 实际调用示例
    int rc = sym_col_key_rotate("users", "password");
    if (rc == SYM_COL_OK) {
        printf("✅ 密钥轮换成功，新版本已生成\n");
        
        // 离线重新加密数据（伪代码）
        // SELECT id, password_enc FROM users;
        // UPDATE users SET password_enc = sym_col_encrypt_v2(password), pwd_hmac = sym_col_hmac_v2(password);
        
        // 写入新版本密钥记录已在 sym_col_key_rotate 内部完成
    }
    */
    
    printf("✅ 示例 3 完成 (演示)\n");
}

// ============================================================
// 示例 4：错误处理与异常安全
// ============================================================

static void example_error_handling(void) {
    printf("\n=== 示例 4: 错误处理与异常安全 ===\n");
    
    // 1. 创建失败处理
    SymColCrypto* ctx = sym_col_crypto_create("users", "password",
        SYM_COL_KEYMODE_EXTERNAL_PEM, NULL, NULL, NULL, NULL);
    
    if (!ctx) {
        const char* err = sym_col_error_string(SYM_COL_ERR_INVALID_PARAM);
        printf("✅ 正确捕获参数错误: %s\n", err);
    }
    
    // 2. 解密失败处理（篡改检测）
    SymColCrypto* ctx2 = sym_col_crypto_create("users", "password",
        SYM_COL_KEYMODE_EXTERNAL_PEM, EXAMPLE_PUB_PEM, EXAMPLE_PRIV_PEM, NULL, NULL);
    
    if (ctx2) {
        // 篡改密文
        char* tampered = strdup("tampered_ciphertext_xxx");
        char* decrypted = sym_col_decrypt(ctx2, tampered);
        
        if (!decrypted) {
            const char* err = sym_col_crypto_last_error(ctx2);
            printf("✅ 正确检测篡改: %s\n", err);
        } else {
            printf("❌ 未检测到篡改！\n");
            sym_col_crypto_free_string(decrypted);
        }
        
        free(tampered);
        sym_col_crypto_destroy(ctx2);
    }
    
    // 3. DLL 缺失处理
    printf("📝 DLL 缺失时: sym_col_crypto_create 返回 NULL,\n");
    printf("      调用 sym_col_crypto_last_error(NULL) 获取错误\n");
    
    printf("✅ 示例 4 完成\n");
}

// ============================================================
// 示例 5：性能优化建议
// ============================================================

static void example_performance_tips(void) {
    printf("\n=== 示例 5: 性能优化建议 ===\n");
    
    printf("💡 最佳实践:\n");
    printf("  1. 复用 SymColCrypto 上下文 - 创建一次，多次使用\n");
    printf("  2. 批量操作时复用上下文，避免重复创建/销毁\n");
    printf("  3. HMAC 索引仅用于等值查询，不支持范围查询\n");
    printf("  4. 大文件/大字段考虑分块加密 (sym_crypto_encrypt_file)\n");
    printf("  5. 并发场景下复用同一上下文 (线程安全)\n");
    
    /*
    // 优化示例：批量加密
    SymColCrypto* ctx = sym_col_crypto_create("users", "password", ...);
    
    for (int i = 0; i < 10000; i++) {
        char* enc = sym_col_encrypt(ctx, passwords[i]);
        char* hmac = sym_col_hmac(ctx, passwords[i]);
        // 批量写入数据库...
        sym_col_crypto_free_string(enc);
        sym_col_crypto_free_string(hmac);
    }
    
    sym_col_crypto_destroy(ctx);
    */
    
    printf("✅ 示例 5 完成\n");
}

// ============================================================
// 主函数
// ============================================================

int main(int argc, char* argv[]) {
    printf("============================================================\n");
    printf("  SymphonySQLite Column Crypto 使用示例\n");
    printf("  版本: %s\n", sym_version());
    printf("============================================================\n");
    
    // 运行所有示例
    example_basic_password_encryption();
    example_multiple_columns();
    example_key_rotation();
    example_error_handling();
    example_performance_tips();
    
    printf("\n============================================================\n");
    printf("  所有示例运行完成！\n");
    printf("============================================================\n");
    
    return 0;
}