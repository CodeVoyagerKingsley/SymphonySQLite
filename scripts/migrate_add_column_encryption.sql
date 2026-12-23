-- ============================================================
-- SymphonySQLite 列级加密迁移脚本
-- 用于为现有表添加列级加密支持
-- 使用前请务必备份数据库！
-- ============================================================

-- ============================================================
-- 1. 创建系统表 _sym_col_keys（存储列级加密密钥）
-- ============================================================

CREATE TABLE IF NOT EXISTS _sym_col_keys (
    table_name       TEXT NOT NULL,
    column_name      TEXT NOT NULL,
    key_version      INTEGER NOT NULL DEFAULT 1,
    dek_wrapped      BLOB NOT NULL,          -- RSA-OAEP 包装的 DEK (AES-256-GCM)
    hmac_key_wrapped BLOB NOT NULL,          -- RSA-OAEP 包装的 HMAC 密钥
    created_at       TEXT DEFAULT (datetime('now')),
    PRIMARY KEY (table_name, column_name, key_version)
);

-- 创建索引加速查询
CREATE INDEX IF NOT EXISTS idx_sym_col_keys_table_column 
    ON _sym_col_keys(table_name, column_name);

-- ============================================================
-- 2. 为现有表添加加密列和 HMAC 索引列
-- ============================================================

-- 示例：为 users 表的 password 列添加加密支持
-- 假设原表结构：
-- CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, password TEXT, email TEXT);

-- 步骤 1：添加加密列和 HMAC 索引列
ALTER TABLE users ADD COLUMN password_enc TEXT;      -- 存储 Base64 密文
ALTER TABLE users ADD COLUMN pwd_hmac CHAR(64);      -- 存储 Hex HMAC-SHA256

-- 步骤 2：创建唯一索引（用于等值查询）
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_pwd_hmac ON users(pwd_hmac);

-- 步骤 3：批量迁移现有数据（一次性执行）
-- 注意：需要先初始化列加密上下文，然后批量更新
-- 示例伪代码：
/*
SymColCrypto* ctx = sym_col_crypto_create("users", "password", 
                                          SYM_COL_KEYMODE_EXTERNAL_PEM,
                                          pub_pem, priv_pem, NULL, NULL);

sqlite3_stmt* stmt_select = NULL;
sqlite3_stmt* stmt_update = NULL;

sqlite3_prepare_v2(db, "SELECT id, password FROM users WHERE password_enc IS NULL", -1, &stmt_select, NULL);
sqlite3_prepare_v2(db, "UPDATE users SET password_enc = ?, pwd_hmac = ? WHERE id = ?", -1, &stmt_update, NULL);

while (sqlite3_step(stmt_select) == SQLITE_ROW) {
    int id = sqlite3_column_int(stmt_select, 0);
    const char* plain = (const char*)sqlite3_column_text(stmt_select, 1);
    
    char* enc = sym_col_encrypt(ctx, plain);
    char* hmac = sym_col_hmac(ctx, plain);
    
    sqlite3_bind_text(stmt_update, 1, enc, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt_update, 2, hmac, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt_update, 3, id);
    sqlite3_step(stmt_update);
    sqlite3_reset(stmt_update);
    
    sym_col_crypto_free_string(enc);
    sym_col_crypto_free_string(hmac);
}

sqlite3_finalize(stmt_select);
sqlite3_finalize(stmt_update);
sym_col_crypto_destroy(ctx);
*/

-- ============================================================
-- 通用迁移模板（替换 TABLE_NAME, COLUMN_NAME, NEW_COL_NAME, HMAC_COL_NAME）
-- ============================================================

/*
-- 替换以下占位符：
-- TABLE_NAME     -> 目标表名
-- COLUMN_NAME    -> 原明文列名
-- ENC_COL_NAME   -> 新加密列名 (建议: COLUMN_NAME_enc)
-- HMAC_COL_NAME  -> HMAC 索引列名 (建议: COLUMN_NAME_hmac)

-- 1. 添加加密列和 HMAC 列
ALTER TABLE TABLE_NAME ADD COLUMN ENC_COL_NAME TEXT;
ALTER TABLE TABLE_NAME ADD COLUMN HMAC_COL_NAME CHAR(64);

-- 2. 创建唯一索引
CREATE UNIQUE INDEX IF NOT EXISTS idx_TABLE_NAME_HMAC_COL_NAME 
    ON TABLE_NAME(HMAC_COL_NAME);

-- 3. 批量迁移数据（需配合应用层代码执行）
-- 参见上方伪代码示例

-- 4. 验证迁移结果
SELECT COUNT(*) as total, 
       SUM(CASE WHEN ENC_COL_NAME IS NOT NULL THEN 1 ELSE 0 END) as encrypted,
       SUM(CASE WHEN HMAC_COL_NAME IS NOT NULL THEN 1 ELSE 0 END) as has_hmac
FROM TABLE_NAME;
*/

-- ============================================================
-- 3. 为已加密列创建视图（便于透明查询）
-- ============================================================

-- 创建解密视图（仅供管理员/调试使用，生产环境建议通过应用层解密）
/*
CREATE VIEW v_users_decrypted AS
SELECT 
    id,
    name,
    sym_col_decrypt('users', 'password', password_enc) AS password,
    email
FROM users;
*/

-- ============================================================
-- 4. 密钥轮换迁移脚本（密钥轮换时执行）
-- ============================================================

-- 密钥轮换步骤：
-- 1. 生成新版本密钥
-- 2. 重新加密该列所有数据（离线/在线迁移）
-- 3. 写入 _sym_col_keys 表新版本记录
-- 4. 更新应用使用新版本密钥

/*
-- 密钥轮换示例（伪代码）
BEGIN TRANSACTION;

-- 1. 获取当前最大版本
SELECT MAX(key_version) FROM _sym_col_keys WHERE table_name='users' AND column_name='password';

-- 2. 生成新 DEK，重新加密所有数据（离线迁移）
-- UPDATE users SET password_enc = sym_col_encrypt_v2(password), pwd_hmac = sym_col_hmac_v2(password);

-- 3. 写入新版本密钥记录
INSERT INTO _sym_col_keys (table_name, column_name, key_version, dek_wrapped, hmac_key_wrapped)
VALUES ('users', 'password', 2, <new_wrapped_dek>, <new_wrapped_hmac_key>);

COMMIT;
*/

-- ============================================================
-- 5. 回滚脚本（紧急回滚用）
-- ============================================================

/*
-- 回滚列级加密（慎用！会导致加密列数据不可解密）
-- 仅在极端情况下使用，且必须有完整备份

-- 1. 删除加密列和 HMAC 列
ALTER TABLE users DROP COLUMN password_enc;
ALTER TABLE users DROP COLUMN pwd_hmac;

-- 2. 删除索引
DROP INDEX IF EXISTS idx_users_pwd_hmac;

-- 3. 删除系统表记录
DELETE FROM _sym_col_keys WHERE table_name='users' AND column_name='password';
*/

-- ============================================================
-- 6. 验证查询（迁移后验证）
-- ============================================================

-- 验证加密列完整性
SELECT 
    'users' as table_name,
    'password' as column_name,
    COUNT(*) as total_rows,
    SUM(CASE WHEN password_enc IS NOT NULL THEN 1 ELSE 0 END) as encrypted_rows,
    SUM(CASE WHEN pwd_hmac IS NOT NULL THEN 1 ELSE 0 END) as hmac_rows,
    SUM(CASE WHEN password_enc IS NOT NULL AND pwd_hmac IS NOT NULL THEN 1 ELSE 0 END) as complete_rows
FROM users;

-- 验证 HMAC 索引唯一性
SELECT COUNT(*) as total, COUNT(DISTINCT pwd_hmac) as unique_hmacs
FROM users
WHERE pwd_hmac IS NOT NULL;

-- 验证密钥记录存在
SELECT table_name, column_name, key_version, created_at
FROM _sym_col_keys
WHERE table_name = 'users' AND column_name = 'password'
ORDER BY key_version;

-- ============================================================
-- 使用说明
-- ============================================================

/*
使用步骤：
1. 备份数据库（必须！）
2. 执行本脚本中的 ALTER TABLE 语句添加加密列和 HMAC 列
2. 编写应用层迁移代码（参考伪代码示例），批量加密现有数据
3. 验证迁移结果（运行验证查询）
3. 更新应用代码：写入时使用 sym_col_encrypt + sym_col_hmac，查询时使用 HMAC 索引
4. 部署新版本应用
5. 监控运行状态

注意事项：
- 迁移期间建议停止写入，或使用在线迁移方案（分批次、双写）
- 密钥管理：妥善保管 RSA 私钥，定期轮换
- HMAC 索引仅支持等值查询，不支持范围查询/LIKE 查询
- 如需范围查询，需考虑确定性加密（AES-SIV/OPE）或明文冗余列
*/

-- ============================================================
-- 结束
-- ============================================================

-- 执行完成后，请务必验证：
-- 1. 所有目标表的加密列和 HMAC 列已创建
-- 2. 现有数据已全部加密迁移
-- 3. HMAC 索引唯一且可用于等值查询
-- 4. 系统表 _sym_col_keys 已正确记录密钥版本
-- 5. 应用层代码已更新并通过测试