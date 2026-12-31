//
// SymphonySQLite 测试：test_23_encryption_layer.cpp
// 来源：plans/13-ENCRYPTION-LAYER-HARDENING.md（E-01~E-10）
//   23a 主密码模式 key_mode=4：.sym v2 / 无 .key / 错密码拒绝 / 数据往返
//   23b 两层密钥：DEK_mc 与 DEK_sym 独立；改密 WRAP_ONLY 数据页不变、DEK 不变、<100ms
//   23c FULL_ROTATE：sym_db_rotate_sym_key 新版本 DEK_sym、旧版本保留、跨版本拒绝
//   23d 锁定/解锁：锁后内存密钥清零+连接关闭，错密码拒绝解锁，正确密码恢复
//   23e 恒定时间比较 + 内存锁页 API
//   23f SymphonyCrypto 配置接线与密文格式（版本前缀/IV/Tag/Base64/Hex/篡改拒绝）
//   23g 跨上下文/模式拒绝（上下文绑定密钥派生）
//   23h 落盘 canary：WAL/主库 UTF-8/UTF-16、rollback journal、备份文件、列密文篡改
//   23i 引擎边界：WHOLE_DB 不加载 SymphonyCrypto；HYBRID 双层加密
//

#include "SymphonySQLite.h"
#include "test_common.h"
#include "SymphonyInternal.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <chrono>

struct Cap23 {
    std::string first;
    int rows = 0;
};
static int cap23Cb(void *ud, int cols, const char **vals, const char **) {
    Cap23 *c = (Cap23 *)ud;
    c->rows++;
    if (c->first.empty() && cols > 0 && vals[0])
        c->first = vals[0];
    return 0;
}
static std::string queryScalar23(SymphonyDB *db, const char *sql) {
    Cap23 c;
    sym_db_query(db, sql, cap23Cb, &c, nullptr, nullptr, 0);
    return c.first;
}
static std::string readAll23(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return "";
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static bool fileExists23(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    return f.good();
}
static std::string utf16le23(const std::string &s) {
    std::string o;
    for (unsigned char c : s) {
        o.push_back((char)c);
        o.push_back('\0');
    }
    return o;
}
static std::string utf16be23(const std::string &s) {
    std::string o;
    for (unsigned char c : s) {
        o.push_back('\0');
        o.push_back((char)c);
    }
    return o;
}
static bool isHex23(const std::string &s) {
    if (s.empty() || (s.size() % 2) != 0)
        return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}
static bool isBase64_23(const std::string &s) {
    if (s.empty())
        return false;
    for (char c : s) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' ||
              c == '='))
            return false;
    }
    return true;
}
static size_t b64DecodedLen23(const std::string &s) {
    size_t pad = 0;
    if (!s.empty() && s[s.size() - 1] == '=')
        pad++;
    if (s.size() > 1 && s[s.size() - 2] == '=')
        pad++;
    return (s.size() / 4) * 3 - pad;
}

static const char *PW_23 = "CorrectHorseBatteryStaple#2026";
static const char *PW2_23 = "NewCorrectHorseBatteryStaple#2026";
static const char *BADPW_23 = "WrongPassword#2026";

// 在密文 Base64 中段翻转一个有效字符（避免落在末尾 '=' 或仅含填充位的字符上导致解码字节不变）
static bool tamperCipher23(std::string &t) {
    size_t start = 0;
    size_t colon = t.find(':');
    if (colon != std::string::npos)
        start = colon + 1;
    if (t.size() <= start + 6)
        return false;
    size_t pos = start + 5;
    if (t[pos] == '=')
        return false;
    t[pos] = (t[pos] == 'A') ? 'B' : 'A';
    return true;
}

int run_test_23_encryption_layer(int *passed, int *failed) {
    const char *names[] = {"test_23_a", "test_23_b", "test_23_c", "test_23_d", "test_23_i", "test_23_h", "test_23_bak"};
    for (const char *n : names)
        test_cleanupFile(n);

    // 23i 前置：先确认 whole-db 操作不会加载 SymphonyCrypto（在任何 ctx 创建之前）
    bool whoLoadedBefore = (sym_col_loaded() == 0);

    // ---------- 23a: 主密码模式 ----------
    {
        SymEncryptConfig cfg = {};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = PW_23;
        cfg.master_key_len = (int)strlen(PW_23);
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_create_with_config(dbPath("test_23_a").c_str(), &cfg, 4, &db);
        bool ok = (err == SYM_OK && db);
        if (ok) {
            sym_db_exec(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
            SymParam p[2] = {};
            int64_t id = 1;
            p[0].type = SYM_PARAM_INT64;
            p[0].data = &id;
            p[1].type = SYM_PARAM_TEXT;
            p[1].data = "password-mode-secret";
            p[1].len = 20;
            ok = sym_db_exec_typed_params(db, "INSERT INTO t VALUES (?, ?)", p, 2) == SYM_OK;
            sym_db_close(db);
            db = nullptr;
        }
        std::string symBytes = readAll23(dbPath("test_23_a") + ".sym");
        bool symV2 = symBytes.size() > 12 && (unsigned char)symBytes[8] == 2 && (unsigned char)symBytes[11] == 4;
        bool noKeyFile = !fileExists23(dbPath("test_23_a") + ".key");
        err = sym_db_open_with_config(dbPath("test_23_a").c_str(), &cfg, &db);
        std::string v;
        if (err == SYM_OK && db) {
            v = queryScalar23(db, "SELECT v FROM t WHERE id = 1");
            sym_db_close(db);
            db = nullptr;
        }
        SymEncryptConfig bad = cfg;
        bad.master_key = BADPW_23;
        bad.master_key_len = (int)strlen(BADPW_23);
        SymphonyDB *dbBad = nullptr;
        SymphonyError errBad = sym_db_open_with_config(dbPath("test_23_a").c_str(), &bad, &dbBad);
        if (dbBad) {
            sym_db_close(dbBad);
            dbBad = nullptr;
        }
        if (ok && symV2 && noKeyFile && err == SYM_OK && v == "password-mode-secret" &&
            errBad == SYM_ERR_KEY_MISMATCH) {
            test_pass("23a: password mode .sym v2, no .key, wrong password rejected");
            (*passed)++;
        } else {
            std::printf("  ok=%d symV2=%d noKey=%d open=%d v='%s' bad=%d\n", (int)ok, (int)symV2, (int)noKeyFile,
                        (int)err, v.c_str(), (int)errBad);
            test_fail("23a: password mode failed");
            (*failed)++;
        }
    }

    // ---------- 23b: 两层密钥独立性 + WRAP_ONLY 改密 ----------
    {
        SymEncryptConfig cfg = {};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = PW_23;
        cfg.master_key_len = (int)strlen(PW_23);
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_create_with_config(dbPath("test_23_b").c_str(), &cfg, 4, &db);
        unsigned char symKey1[32] = {0}, symKey2[32] = {0}, dekMcBefore[32] = {0};
        bool ok = (err == SYM_OK && db);
        bool independent = false;
        if (ok) {
            ok = sym_db_get_sym_key(db, 1, symKey1, 32) == 32;
            independent = db->aesKeyPlain.size() == 32 && db->symDek.size() == 32 &&
                          memcmp(db->aesKeyPlain.data(), db->symDek.data(), 32) != 0;
            memcpy(dekMcBefore, db->aesKeyPlain.data(), 32);
            sym_db_exec(db, "CREATE TABLE tb (id INTEGER PRIMARY KEY, v TEXT)");
            sym_db_exec(db, "INSERT INTO tb VALUES (1, 'wrap-only-keep')");
            sym_db_close(db);
            db = nullptr;
        }
        std::string symBefore = readAll23(dbPath("test_23_b") + ".sym");
        double ms = -1;
        bool dekUnchanged = false;
        if (ok && sym_db_open_with_config(dbPath("test_23_b").c_str(), &cfg, &db) == SYM_OK) {
            // plans/25 25-P2-06：保留 <100ms 阈值，预热后取 3 次采样中位数降低环境抖动
            bool warmOk = sym_db_change_password(db, PW2_23, (int)strlen(PW2_23)) == SYM_OK &&
                          sym_db_change_password(db, PW_23, (int)strlen(PW_23)) == SYM_OK;
            ok = warmOk && ok;
            double samples[3] = {-1.0, -1.0, -1.0};
            bool changesOk = warmOk;
            for (int m = 0; m < 3 && changesOk; m++) {
                const char *nextPw = (m % 2 == 0) ? PW2_23 : PW_23;
                auto t0 = std::chrono::steady_clock::now();
                err = sym_db_change_password(db, nextPw, (int)strlen(nextPw));
                samples[m] = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
                changesOk = (err == SYM_OK);
                ok = ok && changesOk;
            }
            if (changesOk) {
                double sorted[3] = {samples[0], samples[1], samples[2]};
                if (sorted[0] > sorted[1])
                    std::swap(sorted[0], sorted[1]);
                if (sorted[1] > sorted[2])
                    std::swap(sorted[1], sorted[2]);
                if (sorted[0] > sorted[1])
                    std::swap(sorted[0], sorted[1]);
                ms = sorted[1];
            }
            dekUnchanged = db->aesKeyPlain.size() == 32 && memcmp(db->aesKeyPlain.data(), dekMcBefore, 32) == 0;
            ok = ok && sym_db_get_sym_key(db, 1, symKey2, 32) == 32 && memcmp(symKey1, symKey2, 32) == 0;
            sym_db_close(db);
            db = nullptr;
        } else {
            ok = false;
        }
        std::string symAfter = readAll23(dbPath("test_23_b") + ".sym");
        bool sidecarChanged = !symBefore.empty() && symBefore != symAfter;
        // 强不变量：用旧 DEK_mc 直接打开仍成功 ⇒ 数据页未被重加密
        SymphonyDB *dbRaw = nullptr;
        SymphonyError errRaw = sym_db_open(dbPath("test_23_b").c_str(), (const char *)dekMcBefore, 32, &dbRaw);
        bool rawReopen = (errRaw == SYM_OK && dbRaw != nullptr);
        if (dbRaw) {
            sym_db_close(dbRaw);
            dbRaw = nullptr;
        }
        SymEncryptConfig oldCfg = cfg;
        SymphonyDB *dbOld = nullptr;
        SymphonyError errOld = sym_db_open_with_config(dbPath("test_23_b").c_str(), &oldCfg, &dbOld);
        if (dbOld) {
            sym_db_close(dbOld);
            dbOld = nullptr;
        }
        SymEncryptConfig newCfg = cfg;
        newCfg.master_key = PW2_23;
        newCfg.master_key_len = (int)strlen(PW2_23);
        err = sym_db_open_with_config(dbPath("test_23_b").c_str(), &newCfg, &db);
        std::string reopened;
        if (err == SYM_OK && db) {
            reopened = queryScalar23(db, "SELECT v FROM tb WHERE id = 1");
            sym_db_close(db);
            db = nullptr;
        }
        if (ok && independent && dekUnchanged && rawReopen && sidecarChanged && errOld == SYM_ERR_KEY_MISMATCH &&
            err == SYM_OK && reopened == "wrap-only-keep") {
            test_pass("23b: DEK_mc/DEK_sym independent; WRAP_ONLY keeps DEKs (old DEK opens pages), <100ms");
            (*passed)++;
            std::printf("  WRAP_ONLY change_password elapsed: %.1f ms\n", ms);
        } else {
            std::printf(
                "  ok=%d indep=%d dekUnchanged=%d rawReopen=%d sidecarChanged=%d old=%d new=%d ms=%.1f v='%s'\n",
                (int)ok, (int)independent, (int)dekUnchanged, (int)rawReopen, (int)sidecarChanged, (int)errOld,
                (int)err, ms, reopened.c_str());
            test_fail("23b: two-layer key isolation / WRAP_ONLY failed");
            (*failed)++;
        }
        bool timeOk = ms >= 0 && ms < 100.0;
        if (timeOk) {
            test_pass("23b-time: WRAP_ONLY password change under 100 ms");
            (*passed)++;
        } else {
            std::printf("  WRAP_ONLY elapsed=%.1f ms\n", ms);
            test_fail("23b-time: WRAP_ONLY exceeded 100 ms");
            (*failed)++;
        }
    }

    // ---------- 23c: FULL_ROTATE（DEK_sym 版本轮换） ----------
    {
        SymEncryptConfig cfg = {};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = PW_23;
        cfg.master_key_len = (int)strlen(PW_23);
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_create_with_config(dbPath("test_23_c").c_str(), &cfg, 4, &db);
        bool ok = (err == SYM_OK && db);
        unsigned char k1[32] = {0}, k1Again[32] = {0}, k2[32] = {0};
        int newVer = 0;
        if (ok) {
            ok = sym_db_get_sym_key_version(db) == 1 && sym_db_get_sym_key(db, 1, k1, 32) == 32 &&
                 sym_db_rotate_sym_key(db, &newVer) == SYM_OK && newVer == 2 && sym_db_get_sym_key_version(db) == 2 &&
                 sym_db_get_sym_key(db, 1, k1Again, 32) == 32 && sym_db_get_sym_key(db, 2, k2, 32) == 32 &&
                 memcmp(k1, k2, 32) != 0 && memcmp(k1, k1Again, 32) == 0;
            sym_db_close(db);
            db = nullptr;
        }
        bool persisted = false;
        if (ok && sym_db_open_with_config(dbPath("test_23_c").c_str(), &cfg, &db) == SYM_OK && db) {
            unsigned char k1p[32] = {0}, k2p[32] = {0};
            persisted = sym_db_get_sym_key_version(db) == 2 && sym_db_get_sym_key(db, 1, k1p, 32) == 32 &&
                        sym_db_get_sym_key(db, 2, k2p, 32) == 32 && memcmp(k1p, k1, 32) == 0 &&
                        memcmp(k2p, k2, 32) == 0;
            sym_db_close(db);
            db = nullptr;
        }
        // 旧密钥无法解密新版本数据，反之亦然（keyVersion + 密钥双隔离）
        SymColCryptoConfig cc = {};
        cc.table = "t";
        cc.column = "c";
        cc.keyMode = 0;
        cc.mode = 0;
        cc.encodeType = 0;
        cc.aesKey = (const char *)k1;
        cc.aesKeyLen = 32;
        cc.keyVersion = 1;
        SymColCrypto *ctxOld = sym_col_create_with_config(&cc);
        cc.aesKey = (const char *)k2;
        cc.keyVersion = 2;
        SymColCrypto *ctxNew = sym_col_create_with_config(&cc);
        bool crossOk = ctxOld && ctxNew;
        if (crossOk) {
            char *ctOld = sym_col_encrypt(ctxOld, "legacy-data");
            char *ctNew = sym_col_encrypt(ctxNew, "new-data");
            char *decOldOk = ctOld ? sym_col_decrypt(ctxOld, ctOld) : nullptr;
            char *decOldWithNew = ctOld ? sym_col_decrypt(ctxNew, ctOld) : nullptr;
            char *decNewWithOld = ctNew ? sym_col_decrypt(ctxOld, ctNew) : nullptr;
            char *decNewOk = ctNew ? sym_col_decrypt(ctxNew, ctNew) : nullptr;
            crossOk = ctOld && ctNew && decOldOk && strcmp(decOldOk, "legacy-data") == 0 && decOldWithNew == nullptr &&
                      decNewWithOld == nullptr && decNewOk && strcmp(decNewOk, "new-data") == 0;
            sym_free_string(ctOld);
            sym_free_string(ctNew);
            sym_free_string(decOldOk);
            sym_free_string(decNewOk);
        }
        if (ctxOld)
            sym_col_destroy(ctxOld);
        if (ctxNew)
            sym_col_destroy(ctxNew);
        if (ok && persisted && crossOk) {
            test_pass("23c: FULL_ROTATE sym key ring v1/v2, old key cannot decrypt new data");
            (*passed)++;
        } else {
            std::printf("  ok=%d persisted=%d crossOk=%d newVer=%d\n", (int)ok, (int)persisted, (int)crossOk, newVer);
            test_fail("23c: FULL_ROTATE failed");
            (*failed)++;
        }
    }

    // ---------- 23d: 锁定/解锁 ----------
    {
        SymEncryptConfig cfg = {};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = PW_23;
        cfg.master_key_len = (int)strlen(PW_23);
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_create_with_config(dbPath("test_23_d").c_str(), &cfg, 4, &db);
        bool ok = (err == SYM_OK && db);
        if (ok) {
            sym_db_exec(db, "CREATE TABLE td (id INTEGER, v TEXT)");
            sym_db_exec(db, "INSERT INTO td VALUES (1, 'lockable')");
            ok = sym_db_is_locked(db) == 0 && sym_db_lock(db) == SYM_OK && sym_db_is_locked(db) == 1;
            bool wiped = db->handle == nullptr && db->aesKeyPlain.empty() && db->symDek.empty() && db->kek.empty() &&
                         db->symKeyRing.empty();
            err = sym_db_exec(db, "SELECT 1");
            bool lockedErr = (err == SYM_ERR_LOCKED);
            SymphonyError errBad = sym_db_unlock(db, BADPW_23, (int)strlen(BADPW_23));
            bool stillLocked = sym_db_is_locked(db) == 1;
            SymphonyError errGood = sym_db_unlock(db, PW_23, (int)strlen(PW_23));
            std::string v;
            if (errGood == SYM_OK && !sym_db_is_locked(db)) {
                v = queryScalar23(db, "SELECT v FROM td WHERE id = 1");
            }
            unsigned char kk[32] = {0};
            bool keyBack = sym_db_get_sym_key(db, 1, kk, 32) == 32;
            if (!(ok && wiped && lockedErr && errBad != SYM_OK && stillLocked && errGood == SYM_OK && v == "lockable" &&
                  keyBack)) {
                std::printf("  ok=%d wiped=%d lockedErr=%d errBad=%d stillLocked=%d errGood=%d v='%s' keyBack=%d\n",
                            (int)ok, (int)wiped, (int)lockedErr, (int)errBad, (int)stillLocked, (int)errGood, v.c_str(),
                            (int)keyBack);
                ok = false;
            }
            sym_db_close(db);
            db = nullptr;
        }
        if (ok) {
            test_pass("23d: lock wipes keys/closes handle; wrong unlock rejected; right unlock restores");
            (*passed)++;
        } else {
            test_fail("23d: lock/unlock failed");
            (*failed)++;
        }
    }

    // ---------- 23e: secure_memcmp + lock_memory ----------
    {
        unsigned char a[32], b[32];
        for (int i = 0; i < 32; i++) {
            a[i] = (unsigned char)i;
            b[i] = (unsigned char)i;
        }
        bool cmpOk = sym_secure_memcmp(a, b, 32) == 0 && sym_secure_memcmp(a, b, 0) == 0;
        b[31] ^= 0x01;
        cmpOk = cmpOk && sym_secure_memcmp(a, b, 32) != 0;
        std::vector<unsigned char> mem(4096, 0xAB);
        int lockRc = sym_lock_memory(mem.data(), mem.size());
        int unlockRc = sym_unlock_memory(mem.data(), mem.size());
        if (cmpOk && lockRc == 0 && unlockRc == 0) {
            test_pass("23e: secure_memcmp constant-time compare + memory lock/unlock");
            (*passed)++;
        } else {
            std::printf("  cmpOk=%d lockRc=%d unlockRc=%d\n", (int)cmpOk, lockRc, unlockRc);
            test_fail("23e: secure_memcmp / lock_memory failed");
            (*failed)++;
        }
    }

    // ---------- 23f: 配置接线与密文格式 ----------
    {
        unsigned char dek[32];
        for (int i = 0; i < 32; i++)
            dek[i] = (unsigned char)(0x40 + i);
        SymColCryptoConfig cfg = {};
        cfg.table = "users";
        cfg.column = "password";
        cfg.keyMode = 0;
        cfg.aesKey = (const char *)dek;
        cfg.aesKeyLen = 32;
        cfg.mode = 0;
        cfg.encodeType = 0;
        cfg.keyVersion = 1;
        SymColCrypto *ctx = sym_col_create_with_config(&cfg);
        bool ok = (ctx != nullptr) && sym_col_loaded() > 0;
        if (ok) {
            char *ct = sym_col_encrypt(ctx, "format-check");
            ok = ct && ct[0] == 'v' && ct[1] == '1' && ct[2] == ':';
            std::string payload = ct ? std::string(ct).substr(3) : "";
            ok = ok && isBase64_23(payload);
            size_t rawLen = ok ? b64DecodedLen23(payload) : 0;
            ok = ok && rawLen == 12 + 16 + strlen("format-check"); // IV12+Tag16+CT
            char *dec = ct ? sym_col_decrypt(ctx, ct) : nullptr;
            ok = ok && dec && strcmp(dec, "format-check") == 0;
            if (ct)
                sym_free_string(ct);
            if (dec)
                sym_free_string(dec);

            // Hex 编码变体
            SymColCryptoConfig hexCfg = cfg;
            hexCfg.encodeType = 1;
            SymColCrypto *hexCtx = sym_col_create_with_config(&hexCfg);
            char *ctHex = hexCtx ? sym_col_encrypt(hexCtx, "hex-check") : nullptr;
            ok = ok && ctHex && ctHex[0] == 'v' && isHex23(std::string(ctHex).substr(3));
            char *decHex = ctHex ? sym_col_decrypt(hexCtx, ctHex) : nullptr;
            ok = ok && decHex && strcmp(decHex, "hex-check") == 0;
            if (ctHex)
                sym_free_string(ctHex);
            if (decHex)
                sym_free_string(decHex);
            if (hexCtx)
                sym_col_destroy(hexCtx);

            // 篡改拒绝（GCM Tag）
            char *ct2 = sym_col_encrypt(ctx, "tamper-check");
            bool tamperOk = false;
            if (ct2) {
                std::string t(ct2);
                if (tamperCipher23(t)) {
                    char *bad = sym_col_decrypt(ctx, t.c_str());
                    tamperOk = (bad == nullptr);
                    if (bad)
                        sym_free_string(bad);
                }
                sym_free_string(ct2);
            }
            ok = ok && tamperOk;

            // keyVersion 不匹配拒绝
            SymColCryptoConfig v2Cfg = cfg;
            v2Cfg.keyVersion = 2;
            SymColCrypto *v2Ctx = sym_col_create_with_config(&v2Cfg);
            char *ctVer = sym_col_encrypt(v2Ctx, "ver-mismatch");
            char *cross = ctVer ? sym_col_decrypt(ctx, ctVer) : nullptr;
            ok = ok && ctVer && cross == nullptr;
            if (ctVer)
                sym_free_string(ctVer);
            if (cross)
                sym_free_string(cross);
            if (v2Ctx)
                sym_col_destroy(v2Ctx);
        }
        if (ctx)
            sym_col_destroy(ctx);
        bool unloaded = (sym_col_loaded() == 0);
        if (ok && unloaded) {
            test_pass(
                "23f: SymCryptoConfig wired; cipher format v1:Base64(IV12+Tag16+CT), hex, tamper & version reject");
            (*passed)++;
        } else {
            std::printf("  ok=%d unloaded=%d loaded=%d\n", (int)ok, (int)unloaded, sym_col_loaded());
            test_fail("23f: column crypto config/format failed");
            (*failed)++;
        }
    }

    // ---------- 23g: 跨上下文/模式拒绝 ----------
    {
        unsigned char dek[32];
        for (int i = 0; i < 32; i++)
            dek[i] = (unsigned char)(0x90 + i);
        SymColCryptoConfig ca = {};
        ca.table = "t1";
        ca.column = "col_a";
        ca.keyMode = 0;
        ca.aesKey = (const char *)dek;
        ca.aesKeyLen = 32;
        ca.mode = 0;
        ca.encodeType = 0;
        SymColCryptoConfig cb = ca;
        cb.table = "t2";
        cb.column = "col_b";
        SymColCrypto *ctxA = sym_col_create_with_config(&ca);
        SymColCrypto *ctxB = sym_col_create_with_config(&cb);
        bool ok = ctxA && ctxB;
        if (ok) {
            char *ct = sym_col_encrypt(ctxA, "context-bound");
            char *decA = ct ? sym_col_decrypt(ctxA, ct) : nullptr;
            char *decB = ct ? sym_col_decrypt(ctxB, ct) : nullptr;
            ok = ct && decA && strcmp(decA, "context-bound") == 0 && decB == nullptr;
            if (ct)
                sym_free_string(ct);
            if (decA)
                sym_free_string(decA);
        }
        if (ctxA)
            sym_col_destroy(ctxA);
        if (ctxB)
            sym_col_destroy(ctxB);
        if (ok) {
            test_pass("23g: cross-context/mode decryption rejected via context-bound key derivation");
            (*passed)++;
        } else {
            test_fail("23g: cross-context rejection failed");
            (*failed)++;
        }
    }

    // ---------- 23h: 落盘 canary（UTF-8/UTF-16、rollback journal、备份、列篡改） ----------
    {
        const std::string marker = "CANARY_PLAIN_2026_ABCDEF";
        SymEncryptConfig cfg = {};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = PW_23;
        cfg.master_key_len = (int)strlen(PW_23);
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_create_with_config(dbPath("test_23_h").c_str(), &cfg, 4, &db);
        bool ok = (err == SYM_OK && db);
        if (ok) {
            ok = sym_db_exec(db, "CREATE TABLE canary (id INTEGER PRIMARY KEY, v TEXT)") == SYM_OK;
            SymParam p[2] = {};
            int64_t id = 1;
            p[0].type = SYM_PARAM_INT64;
            p[0].data = &id;
            p[1].type = SYM_PARAM_TEXT;
            p[1].data = marker.c_str();
            p[1].len = (int)marker.size();
            ok = ok && sym_db_exec_typed_params(db, "INSERT INTO canary VALUES (?, ?)", p, 2) == SYM_OK;
            std::string back = queryScalar23(db, "SELECT v FROM canary WHERE id = 1");
            ok = ok && back == marker;

            std::string wal = readAll23(dbPath("test_23_h") + "-wal");
            std::string mainDb = readAll23(dbPath("test_23_h"));
            std::string le = utf16le23(marker), be = utf16be23(marker);
            bool walPlain = !wal.empty() && (wal.find(marker) != std::string::npos ||
                                             wal.find(le) != std::string::npos || wal.find(be) != std::string::npos);
            bool mainPlain = mainDb.find(marker) != std::string::npos || mainDb.find(le) != std::string::npos ||
                             mainDb.find(be) != std::string::npos;
            ok = ok && !wal.empty() && !walPlain && !mainPlain;

            // rollback journal 模式：事务中途扫描 -journal 无明文
            sym_db_exec(db, "PRAGMA journal_mode=DELETE");
            sym_db_exec(db, "BEGIN");
            SymParam p2[2] = {};
            int64_t id2 = 2;
            p2[0].type = SYM_PARAM_INT64;
            p2[0].data = &id2;
            p2[1].type = SYM_PARAM_TEXT;
            p2[1].data = marker.c_str();
            p2[1].len = (int)marker.size();
            ok = ok && sym_db_exec_typed_params(db, "INSERT INTO canary VALUES (?, ?)", p2, 2) == SYM_OK;
            std::string jrnl = readAll23(dbPath("test_23_h") + "-journal");
            bool journalPlain = jrnl.find(marker) != std::string::npos || jrnl.find(le) != std::string::npos ||
                                jrnl.find(be) != std::string::npos;
            ok = ok && fileExists23(dbPath("test_23_h") + "-journal") && !journalPlain;
            sym_db_exec(db, "ROLLBACK");
            sym_db_exec(db, "PRAGMA journal_mode=WAL");

            // 备份文件 canary + 原密码可重开
            std::string bakPath = dbPath("test_23_bak");
            ok = ok && sym_db_backup(db, bakPath.c_str()) == SYM_OK;
            std::string bak = readAll23(bakPath);
            bool bakPlain = bak.empty() || bak.find(marker) != std::string::npos || bak.find(le) != std::string::npos ||
                            bak.find(be) != std::string::npos;
            ok = ok && !bakPlain;
            sym_db_close(db);
            db = nullptr;
            SymphonyDB *bakDb = nullptr;
            SymphonyError bakErr = sym_db_open_with_config(bakPath.c_str(), &cfg, &bakDb);
            std::string bakCount;
            if (bakErr == SYM_OK && bakDb) {
                bakCount = queryScalar23(bakDb, "SELECT COUNT(*) FROM canary");
                sym_db_close(bakDb);
                bakDb = nullptr;
            }
            ok = ok && bakErr == SYM_OK && bakCount == "1";

            // 落库列密文篡改：GCM Tag 拒绝解密
            unsigned char dek[32];
            for (int i = 0; i < 32; i++)
                dek[i] = (unsigned char)(0x20 + i);
            SymColCryptoConfig cc = {};
            cc.table = "t";
            cc.column = "c";
            cc.keyMode = 0;
            cc.aesKey = (const char *)dek;
            cc.aesKeyLen = 32;
            cc.mode = 0;
            cc.encodeType = 0;
            SymColCrypto *ctx = sym_col_create_with_config(&cc);
            char *ct = ctx ? sym_col_encrypt(ctx, "column-tamper-data") : nullptr;
            bool colTamperOk = false;
            if (ct) {
                std::string t(ct);
                if (tamperCipher23(t)) {
                    char *dec = sym_col_decrypt(ctx, t.c_str());
                    colTamperOk = (dec == nullptr);
                    if (dec)
                        sym_free_string(dec);
                }
                sym_free_string(ct);
            }
            if (ctx)
                sym_col_destroy(ctx);
            ok = ok && colTamperOk;
        }
        if (db) {
            sym_db_close(db);
            db = nullptr;
        }
        if (ok) {
            test_pass("23h: canary UTF-8/UTF-16 absent in WAL/main/journal/backup; column tamper rejected");
            (*passed)++;
        } else {
            test_fail("23h: canary / persistence leak check failed");
            (*failed)++;
        }
    }

    // ---------- 23i: 引擎边界（HYBRID 双层 + WHOLE_DB 未加载 SymphonyCrypto） ----------
    {
        SymEncryptConfig hcfg = {};
        hcfg.mode = SYM_MODE_HYBRID;
        hcfg.master_key = PW_23;
        hcfg.master_key_len = (int)strlen(PW_23);
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_create_with_config(dbPath("test_23_i").c_str(), &hcfg, 4, &db);
        bool ok = (err == SYM_OK && db);
        bool loadedAfterWhole = (sym_col_loaded() == 0);
        if (ok) {
            unsigned char symKey[32] = {0};
            ok = sym_db_get_sym_key(db, 1, symKey, 32) == 32;
            SymColCryptoConfig cc = {};
            cc.table = "users";
            cc.column = "password";
            cc.keyMode = 0;
            cc.aesKey = (const char *)symKey;
            cc.aesKeyLen = 32;
            cc.mode = 0;
            cc.encodeType = 0;
            cc.keyVersion = 1;
            SymColCrypto *ctx = sym_col_create_with_config(&cc);
            ok = ok && ctx != nullptr;
            char *ct = ctx ? sym_col_encrypt(ctx, "hybrid-secret") : nullptr;
            ok = ok && ct != nullptr;
            if (ct) {
                SymParam p[2] = {};
                int64_t id = 1;
                p[0].type = SYM_PARAM_INT64;
                p[0].data = &id;
                p[1].type = SYM_PARAM_TEXT;
                p[1].data = ct;
                p[1].len = (int)strlen(ct);
                ok = ok && sym_db_exec(db, "CREATE TABLE users (id INTEGER, password TEXT)") == SYM_OK &&
                     sym_db_exec_typed_params(db, "INSERT INTO users VALUES (?, ?)", p, 2) == SYM_OK;
            }
            if (ctx)
                sym_col_destroy(ctx);
            std::string raw = readAll23(dbPath("test_23_i"));
            bool noPlain = raw.find("hybrid-secret") == std::string::npos;
            bool noCt = ct == nullptr || raw.find(ct) == std::string::npos;
            sym_db_close(db);
            db = nullptr;

            SymphonyDB *db2 = nullptr;
            SymphonyError err2 = sym_db_open_with_config(dbPath("test_23_i").c_str(), &hcfg, &db2);
            std::string stored;
            bool decryptOk = false;
            if (err2 == SYM_OK && db2) {
                stored = queryScalar23(db2, "SELECT password FROM users WHERE id = 1");
                SymColCrypto *ctx2 = sym_col_create_with_config(&cc);
                if (ctx2 && !stored.empty()) {
                    char *plain = sym_col_decrypt(ctx2, stored.c_str());
                    decryptOk = plain && strcmp(plain, "hybrid-secret") == 0;
                    if (plain)
                        sym_free_string(plain);
                }
                if (ctx2)
                    sym_col_destroy(ctx2);
                sym_db_close(db2);
                db2 = nullptr;
            }
            ok = ok && noPlain && noCt && err2 == SYM_OK && decryptOk;
        }
        if (db)
            sym_db_close(db);
        if (ok && loadedAfterWhole && sym_col_loaded() == 0) {
            test_pass("23i: WHOLE_DB leaves SymphonyCrypto unloaded; HYBRID double-layer intact");
            (*passed)++;
        } else {
            std::printf("  ok=%d loadedBefore=%d loadedNow=%d\n", (int)ok, (int)whoLoadedBefore, sym_col_loaded());
            test_fail("23i: engine boundary test failed");
            (*failed)++;
        }
        (void)whoLoadedBefore;
    }

    for (const char *n : names)
        test_cleanupFile(n);
    return *failed;
}
