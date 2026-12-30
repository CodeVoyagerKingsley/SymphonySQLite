//
// SymphonySQLite 覆盖率补充测试：test_25_coverage_edges.cpp
// 来源：plans/17-COVERAGE-80.md（总行覆盖率 >= 80%、diff coverage >= 80%）
// 覆盖公共 API 错误/边界分支、兼容别名包装、RSA 模式错误清理、
// sidecar 解析/写回失败、password key_mode=4、异步/缓冲池错误路径与白盒错误脱敏映射。
//

#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "SymphonySQLite.h"
#include "test_common.h"
#include "SymphonyInternal.h"
#include "builtin_keys_loader.h"

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <fstream>
#include <thread>
#include <chrono>

#ifdef _WIN32
#include <windows.h>
#endif

static void clearHidden25(const std::string &path) {
#ifdef _WIN32
    DWORD attrs = GetFileAttributesA(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_HIDDEN)) {
        SetFileAttributesA(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    }
#else
    (void)path;
#endif
}

static const char *K25 = "0123456789abcdef0123456789abcdef";
static const char *K25B = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
static const char *PW25 = "CorrectPass#25";
static const char *PW25B = "NewCorrectPass#25";

static void expect25(bool cond, const char *label, int *passed, int *failed) {
    if (cond) {
        test_pass(label);
        (*passed)++;
    } else {
        test_fail(label);
        (*failed)++;
    }
}

static bool writeFile25(const std::string &path, const std::string &data) {
    clearHidden25(path);
    FILE *f = fopen(path.c_str(), "wb");
    if (!f)
        return false;
    bool ok = fwrite(data.data(), 1, data.size(), f) == data.size();
    if (fclose(f) != 0)
        ok = false;
    return ok;
}

static bool readFile25(const std::string &path, std::string &out) {
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f)
        return false;
    out.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return true;
}

static bool copyFile25(const std::string &src, const std::string &dst) {
    std::string data;
    if (!readFile25(src, data))
        return false;
    return writeFile25(dst, data);
}

static void removeFile25(const std::string &path) {
    clearHidden25(path);
    std::remove(path.c_str());
}

static void removeDir25(const std::string &path) {
#ifdef _WIN32
    _rmdir(path.c_str());
#else
    rmdir(path.c_str());
#endif
}

static bool ensurePemDir25(const std::string &dir, const std::string &pub, const std::string &priv) {
    if (!test_makeDir(dir.c_str()))
        return false;
    return writeFile25(dir + "/public.pem", pub) && writeFile25(dir + "/private.pem", priv);
}

static void setEnv25(const char *name, const std::string &value) {
#ifdef _WIN32
    _putenv_s(name, value.c_str());
#else
    setenv(name, value.c_str(), 1);
#endif
}

static void unsetEnv25(const char *name) {
#ifdef _WIN32
    _putenv_s(name, "");
#else
    unsetenv(name);
#endif
}

struct QueryCtx25 {
    int rows = 0;
    int stopAfter = 0;
    std::string first;
};

static int rowCb25(void *ud, int cols, const char **vals, const char ** /*names*/) {
    QueryCtx25 *c = (QueryCtx25 *)ud;
    c->rows++;
    if (c->first.empty() && cols > 0 && vals[0])
        c->first = vals[0];
    if (c->stopAfter > 0 && c->rows >= c->stopAfter)
        return 1;
    return 0;
}

static void progCb25(int /*cur*/, int /*total*/, void *ud) {
    int *calls = (int *)ud;
    (*calls)++;
}

static int noopTask25(SymphonyDB *, void *) {
    return 0;
}

// ---------------------------------------------------------------------------
// A. open/schema/keygen/basic close
// ---------------------------------------------------------------------------
static void testBasicAndKeygen25(int *passed, int *failed) {
    std::string badOpen = TEST_DIR + "/missing_dir_25/child.db";
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(badOpen.c_str(), K25, 32, &db);
    expect25(err != SYM_OK && db == nullptr, "25a: invalid open path returns error", passed, failed);

    const char *schemaName = "test_25_schema_fail";
    test_cleanupFile(schemaName);
    sym_db_set_schema("THIS IS NOT VALID SQL;");
    db = nullptr;
    err = sym_db_open(dbPath(schemaName).c_str(), K25, 32, &db);
    sym_db_set_schema(""); // clear path
    test_setup_env();      // restore default schema/dirs
    expect25(err == SYM_ERR_SQL && db == nullptr, "25b: invalid custom schema rejected on open", passed, failed);
    test_cleanupFile(schemaName);

    const char *basicName = "test_25_basic";
    test_cleanupFile(basicName);
    db = nullptr;
    err = sym_db_open(dbPath(basicName).c_str(), K25, 32, &db);
    if (err == SYM_OK && db) {
        int ver = sym_db_get_schema_version(db);
        int verNull = sym_db_get_schema_version(nullptr);
        bool bufOk = sym_buffer_start(db, 3) == SYM_OK;
        SymphonyError closeErr = sym_db_close(db);
        db = nullptr;
        expect25(ver >= 1 && verNull == -1 && bufOk && closeErr == SYM_OK,
                 "25c: schema version + close with buffer pool", passed, failed);
    } else {
        test_fail("25c: basic open failed");
        (*failed)++;
    }
    test_cleanupFile(basicName);

    // RSA 密钥生成：新目录（密码分支 + createDirectory 成功）与父目录缺失（失败）
    std::string newDir = TEST_DIR + "/rsa_gen_25";
    removeFile25(newDir + "/private.pem");
    removeFile25(newDir + "/public.pem");
    removeDir25(newDir);
    SymphonyError genErr = sym_rsa_generate_keypair(newDir.c_str(), "pass25");
    bool hasPair = sym_rsa_has_keypair(newDir.c_str()) == 1;
    char *pub = sym_rsa_export_public_key(newDir.c_str());
    bool pubOk = pub && strlen(pub) > 0;
    sym_free_string(pub);
    std::string nested = TEST_DIR + "/missing_parent_25/child_rsa";
    SymphonyError genBad = sym_rsa_generate_keypair(nested.c_str(), nullptr);
    bool hasBad = sym_rsa_has_keypair(nested.c_str()) == 0;
    bool exportBad = sym_rsa_export_public_key(nested.c_str()) == nullptr;
    expect25(genErr == SYM_OK && hasPair && pubOk && genBad != SYM_OK && hasBad && exportBad,
             "25d: RSA keygen new dir with password + missing-parent failure", passed, failed);
    removeFile25(newDir + "/private.pem");
    removeFile25(newDir + "/public.pem");
    removeDir25(newDir);
}

// ---------------------------------------------------------------------------
// B. RSA / PEM / builtin 创建打开错误路径
// ---------------------------------------------------------------------------
static void testRsaPemErrors25(int *passed, int *failed) {
    std::string pub = loadBuiltinPublicKey();
    std::string priv = loadBuiltinPrivateKey();
    std::string rsaDir = TEST_DIR + "/rsa_pem_25";
    std::string badDir = TEST_DIR + "/rsa_bad_25";
    std::string emptyDir = TEST_DIR + "/rsa_empty_25";
    removeFile25(rsaDir + "/public.pem");
    removeFile25(rsaDir + "/private.pem");
    removeFile25(badDir + "/public.pem");
    removeFile25(badDir + "/private.pem");
    removeFile25(emptyDir + "/public.pem");
    removeFile25(emptyDir + "/private.pem");
    bool setup = ensurePemDir25(rsaDir, pub, priv) && ensurePemDir25(badDir, "not a public pem", "not a private pem") &&
                 ensurePemDir25(emptyDir, "", "");
    if (!setup) {
        test_fail("25e: prepare RSA pem dirs failed");
        (*failed)++;
        return;
    }

    // 有效加密库（用于复制 .key）
    const char *encName = "test_25_enc_valid";
    test_cleanupFile(encName);
    std::string encPath = dbPath(encName);
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_create_encrypted(encPath.c_str(), rsaDir.c_str(), nullptr, &db);
    bool encOk = (err == SYM_OK && db != nullptr);
    if (db) {
        sym_db_exec(db, "CREATE TABLE enc25 (id INTEGER)");
        sym_db_close(db);
        db = nullptr;
    }

    // create_encrypted: 公钥解析失败 + open 失败 + .key 写入失败
    err = sym_db_create_encrypted(dbPath("test_25_enc_badpub").c_str(), badDir.c_str(), nullptr, &db);
    bool badPubOk = (err == SYM_ERR_ENCRYPT && db == nullptr);

    std::string nested = TEST_DIR + "/missing_dir_25/enc.db";
    err = sym_db_create_encrypted(nested.c_str(), rsaDir.c_str(), nullptr, &db);
    bool badPathOk = (err != SYM_OK && db == nullptr);

    const char *keyDirName = "test_25_enc_keydir";
    test_cleanupFile(keyDirName);
    std::string keyDirPath = dbPath(keyDirName);
    removeFile25(keyDirPath + ".key");
    removeDir25(keyDirPath + ".key");
    bool madeKeyDir = test_makeDir((keyDirPath + ".key").c_str());
    err = sym_db_create_encrypted(keyDirPath.c_str(), rsaDir.c_str(), nullptr, &db);
    bool keyDirOk = (madeKeyDir && err != SYM_OK && db == nullptr);
    removeFile25(keyDirPath);
    removeDir25(keyDirPath + ".key");
    test_cleanupFile(keyDirName);

    // open_encrypted: 缺 .key / private.pem 为空 / 解密失败 / sqlite open 失败
    err = sym_db_open_encrypted(dbPath("test_25_open_missing").c_str(), rsaDir.c_str(), nullptr, &db);
    bool missKeyOk = (err == SYM_ERR_NOT_FOUND && db == nullptr);

    const char *emptyName = "test_25_open_empty";
    std::string emptyPath = dbPath(emptyName);
    test_cleanupFile(emptyName);
    bool copiedEmpty = copyFile25(encPath + ".key", emptyPath + ".key");
    err = sym_db_open_encrypted(emptyPath.c_str(), emptyDir.c_str(), nullptr, &db);
    bool emptyPrivOk = (copiedEmpty && err == SYM_ERR_ENCRYPT && db == nullptr);
    removeFile25(emptyPath + ".key");
    test_cleanupFile(emptyName);

    const char *badKeyName = "test_25_open_badkey";
    std::string badKeyPath = dbPath(badKeyName);
    test_cleanupFile(badKeyName);
    writeFile25(badKeyPath + ".key", std::string("SYMKSYME", 8) + "12345678");
    err = sym_db_open_encrypted(badKeyPath.c_str(), rsaDir.c_str(), nullptr, &db);
    bool badKeyOk = (err == SYM_ERR_KEY && db == nullptr);
    removeFile25(badKeyPath + ".key");
    test_cleanupFile(badKeyName);

    std::string openDir = TEST_DIR + "/open_enc_dir_25";
    removeFile25(openDir + ".key");
    removeDir25(openDir);
    bool madeOpenDir = test_makeDir(openDir.c_str()) && copyFile25(encPath + ".key", openDir + ".key");
    err = sym_db_open_encrypted(openDir.c_str(), rsaDir.c_str(), nullptr, &db);
    bool openDirOk = (madeOpenDir && err == SYM_ERR_OPEN && db == nullptr);
    removeFile25(openDir + ".key");
    removeDir25(openDir);

    // create_with_pem / open_with_pem 错误路径 + 有效 .key 来源
    const char *pemInvName = "test_25_pem_invalid";
    test_cleanupFile(pemInvName);
    err = sym_db_create_with_pem(dbPath(pemInvName).c_str(), "bad pem", priv.c_str(), &db);
    bool pemInvOk = (err == SYM_ERR_ENCRYPT && db == nullptr);

    std::string pemNested = TEST_DIR + "/missing_dir_25/pem.db";
    err = sym_db_create_with_pem(pemNested.c_str(), pub.c_str(), priv.c_str(), &db);
    bool pemNestedOk = (err != SYM_OK && db == nullptr);

    const char *pemKeyDirName = "test_25_pem_keydir";
    test_cleanupFile(pemKeyDirName);
    std::string pemKeyDir = dbPath(pemKeyDirName);
    removeFile25(pemKeyDir + ".key");
    removeDir25(pemKeyDir + ".key");
    bool madePemKeyDir = test_makeDir((pemKeyDir + ".key").c_str());
    err = sym_db_create_with_pem(pemKeyDir.c_str(), pub.c_str(), priv.c_str(), &db);
    bool pemKeyDirOk = (madePemKeyDir && err != SYM_OK && db == nullptr);
    removeFile25(pemKeyDir);
    removeDir25(pemKeyDir + ".key");
    test_cleanupFile(pemKeyDirName);

    const char *pemOkName = "test_25_pem_ok";
    test_cleanupFile(pemOkName);
    std::string pemOkPath = dbPath(pemOkName);
    err = sym_db_create_with_pem(pemOkPath.c_str(), pub.c_str(), priv.c_str(), &db);
    bool pemOk = (err == SYM_OK && db != nullptr);
    if (db) {
        sym_db_close(db);
        db = nullptr;
    }

    err = sym_db_open_with_pem(dbPath("test_25_open_pem_missing").c_str(), priv.c_str(), &db);
    bool pemMissOk = (err == SYM_ERR_NOT_FOUND && db == nullptr);

    const char *pemBadKeyName = "test_25_open_pem_badkey";
    std::string pemBadKeyPath = dbPath(pemBadKeyName);
    test_cleanupFile(pemBadKeyName);
    writeFile25(pemBadKeyPath + ".key", std::string("SYMKSYME", 8) + "12345678");
    err = sym_db_open_with_pem(pemBadKeyPath.c_str(), priv.c_str(), &db);
    bool pemBadKeyOk = (err == SYM_ERR_KEY && db == nullptr);
    removeFile25(pemBadKeyPath + ".key");
    test_cleanupFile(pemBadKeyName);

    std::string pemDir = TEST_DIR + "/open_pem_dir_25";
    removeFile25(pemDir + ".key");
    removeDir25(pemDir);
    bool madePemDir = pemOk && test_makeDir(pemDir.c_str()) && copyFile25(pemOkPath + ".key", pemDir + ".key");
    err = sym_db_open_with_pem(pemDir.c_str(), priv.c_str(), &db);
    bool pemDirOk = (madePemDir && err == SYM_ERR_OPEN && db == nullptr);
    removeFile25(pemDir + ".key");
    removeDir25(pemDir);

    // builtin RSA 创建/打开错误路径 + open_builtin_with_key 成功与失败
    std::string builtinNested = TEST_DIR + "/missing_dir_25/builtin.db";
    err = sym_db_create_builtin(builtinNested.c_str(), &db);
    bool bNestedOk = (err != SYM_OK && db == nullptr);

    const char *bKeyDirName = "test_25_builtin_keydir";
    test_cleanupFile(bKeyDirName);
    std::string bKeyDir = dbPath(bKeyDirName);
    removeFile25(bKeyDir + ".key");
    removeDir25(bKeyDir + ".key");
    bool madeBKeyDir = test_makeDir((bKeyDir + ".key").c_str());
    err = sym_db_create_builtin(bKeyDir.c_str(), &db);
    bool bKeyDirOk = (madeBKeyDir && err != SYM_OK && db == nullptr);
    removeFile25(bKeyDir);
    removeDir25(bKeyDir + ".key");
    test_cleanupFile(bKeyDirName);

    const char *bOkName = "test_25_builtin_ok";
    test_cleanupFile(bOkName);
    std::string bOkPath = dbPath(bOkName);
    err = sym_db_create_builtin(bOkPath.c_str(), &db);
    bool bCreateOk = (err == SYM_OK && db != nullptr);
    if (db) {
        sym_db_exec(db, "CREATE TABLE b25 (id INTEGER)");
        sym_db_close(db);
        db = nullptr;
    }

    err = sym_db_open_builtin(dbPath("test_25_open_builtin_missing").c_str(), &db);
    bool bMissKeyOk = (err == SYM_ERR_NOT_FOUND && db == nullptr);

    const char *bBadKeyName = "test_25_open_builtin_badkey";
    std::string bBadKeyPath = dbPath(bBadKeyName);
    test_cleanupFile(bBadKeyName);
    writeFile25(bBadKeyPath + ".key", std::string("SYMKSYME", 8) + "12345678");
    err = sym_db_open_builtin(bBadKeyPath.c_str(), &db);
    bool bBadKeyOk = (err == SYM_ERR_KEY && db == nullptr);
    removeFile25(bBadKeyPath + ".key");
    test_cleanupFile(bBadKeyName);

    std::string bOpenDir = TEST_DIR + "/open_builtin_dir_25";
    removeFile25(bOpenDir + ".key");
    removeDir25(bOpenDir);
    bool madeBOpenDir = bCreateOk && test_makeDir(bOpenDir.c_str()) && copyFile25(bOkPath + ".key", bOpenDir + ".key");
    err = sym_db_open_builtin(bOpenDir.c_str(), &db);
    bool bOpenDirOk = (madeBOpenDir && err == SYM_ERR_OPEN && db == nullptr);
    removeFile25(bOpenDir + ".key");
    removeDir25(bOpenDir);

    err = sym_db_open_builtin_with_key(dbPath("test_25_open_bkey_missing").c_str(), priv.c_str(), &db);
    bool bWithKeyMissOk = (err == SYM_ERR_NOT_FOUND && db == nullptr);

    err = sym_db_open_builtin_with_key(bOkPath.c_str(), "not a private pem", &db);
    bool bWithKeyBadPrivOk = (err == SYM_ERR_KEY && db == nullptr);

    err = sym_db_open_builtin_with_key(bOkPath.c_str(), priv.c_str(), &db);
    bool bWithKeyOk = (err == SYM_OK && db != nullptr);
    if (db) {
        sym_db_close(db);
        db = nullptr;
    }

    std::string bWithKeyDir = TEST_DIR + "/open_bkey_dir_25";
    removeFile25(bWithKeyDir + ".key");
    removeDir25(bWithKeyDir);
    bool madeBWithKeyDir =
        bCreateOk && test_makeDir(bWithKeyDir.c_str()) && copyFile25(bOkPath + ".key", bWithKeyDir + ".key");
    err = sym_db_open_builtin_with_key(bWithKeyDir.c_str(), priv.c_str(), &db);
    bool bWithKeyDirOk = (madeBWithKeyDir && err == SYM_ERR_OPEN && db == nullptr);
    removeFile25(bWithKeyDir + ".key");
    removeDir25(bWithKeyDir);

    expect25(encOk && badPubOk && badPathOk && keyDirOk && missKeyOk && emptyPrivOk && badKeyOk && openDirOk &&
                 pemInvOk && pemNestedOk && pemKeyDirOk && pemOk && pemMissOk && pemBadKeyOk && pemDirOk && bNestedOk &&
                 bKeyDirOk && bCreateOk && bMissKeyOk && bBadKeyOk && bOpenDirOk && bWithKeyMissOk &&
                 bWithKeyBadPrivOk && bWithKeyOk && bWithKeyDirOk,
             "25e: RSA/PEM/builtin create/open failure cleanup paths", passed, failed);

    test_cleanupFile(encName);
    test_cleanupFile(pemOkName);
    test_cleanupFile(bOkName);
    removeFile25(rsaDir + "/public.pem");
    removeFile25(rsaDir + "/private.pem");
    removeDir25(rsaDir);
    removeFile25(badDir + "/public.pem");
    removeFile25(badDir + "/private.pem");
    removeDir25(badDir);
    removeFile25(emptyDir + "/public.pem");
    removeFile25(emptyDir + "/private.pem");
    removeDir25(emptyDir);
}

// ---------------------------------------------------------------------------
// C. 参数绑定 / 查询 / 句柄 / 错误脱敏 / 兼容别名
// ---------------------------------------------------------------------------
static void testExecQueryPaths25(int *passed, int *failed) {
    const char *dbName = "test_25_query_edges";
    test_cleanupFile(dbName);
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(dbPath(dbName).c_str(), K25, 32, &db);
    if (!(err == SYM_OK && db)) {
        test_fail("25f: open query edge DB failed");
        (*failed)++;
        return;
    }

    bool ok = true;
    ok = ok && sym_db_exec(db, "CREATE TABLE q25 (id INTEGER PRIMARY KEY, d REAL, b BLOB, v TEXT)") == SYM_OK;
    // typed params: INT64 + TEXT + DOUBLE + BLOB + NULL + invalid type
    int64_t id1 = 1;
    SymParam p1[4] = {};
    p1[0].type = SYM_PARAM_INT64;
    p1[0].data = &id1;
    p1[1].type = SYM_PARAM_DOUBLE;
    double dv = 3.5;
    p1[1].data = &dv;
    p1[2].type = SYM_PARAM_BLOB;
    static const unsigned char blob[] = {'a', 0, 'b'};
    p1[2].data = blob;
    p1[2].len = 3;
    p1[3].type = SYM_PARAM_TEXT;
    p1[3].data = "one";
    p1[3].len = 3;
    ok = ok && sym_db_exec_typed_params(db, "INSERT INTO q25 VALUES (?, ?, ?, ?)", p1, 4) == SYM_OK;

    SymParam p2[4] = {};
    int64_t id2 = 2;
    p2[0].type = SYM_PARAM_INT64;
    p2[0].data = &id2;
    p2[1].type = SYM_PARAM_DOUBLE;
    double dv2 = 7.25;
    p2[1].data = &dv2;
    p2[2].type = SYM_PARAM_NULL;
    p2[3].type = SYM_PARAM_TEXT;
    p2[3].data = "two";
    p2[3].len = 3;
    ok = ok && sym_db_exec_typed_params(db, "INSERT INTO q25 VALUES (?, ?, ?, ?)", p2, 4) == SYM_OK;

    SymParam p3[4] = {};
    int64_t id3 = 3;
    p3[0].type = SYM_PARAM_INT64;
    p3[0].data = &id3;
    p3[1].type = SYM_PARAM_NULL;
    p3[2].type = SYM_PARAM_NULL;
    p3[3].type = SYM_PARAM_TEXT;
    p3[3].data = "three";
    p3[3].len = 5;
    ok = ok && sym_db_exec_typed_params(db, "INSERT INTO q25 VALUES (?, ?, ?, ?)", p3, 4) == SYM_OK;

    // prepare 失败与 step 约束失败（SQL 占位符/参数个数必须与数组长度一致，避免越界读）
    ok = ok && sym_db_exec_typed_params(db, "NOT VALID SQL", nullptr, 0) == SYM_ERR_SQL;
    SymParam dup[2] = {};
    dup[0].type = SYM_PARAM_INT64;
    dup[0].data = &id1;
    dup[1].type = SYM_PARAM_TEXT;
    dup[1].data = "dup";
    dup[1].len = 3;
    ok = ok && sym_db_exec_typed_params(db, "INSERT INTO q25 (id, v) VALUES (?, ?)", dup, 2) != SYM_OK; // 主键约束失败

    // exec_params prepare/step 错误
    const char *badParams[1] = {"x"};
    ok = ok && sym_db_exec_params(db, "NOT VALID SQL", badParams, 1) == SYM_ERR_SQL;
    const char *dupParams[1] = {"1"};
    ok = ok && sym_db_exec_params(db, "INSERT INTO q25 (id, v) VALUES (?, 'x')", dupParams, 1) == SYM_ERR_SQL;

    // 兼容别名 sym_db_bind_params（typed params 旧名称）
    SymParam bindParams[2] = {};
    int64_t id4 = 4;
    bindParams[0].type = SYM_PARAM_INT64;
    bindParams[0].data = &id4;
    bindParams[1].type = SYM_PARAM_TEXT;
    bindParams[1].data = "legacy";
    bindParams[1].len = 6;
    ok = ok && sym_db_bind_params(db, "INSERT INTO q25 (id, v) VALUES (?, ?)", bindParams, 2) == SYM_OK;

    // 查询：提前终止、进度回调、非法 SQL
    QueryCtx25 qctx;
    qctx.stopAfter = 1;
    int progCalls = 0;
    ok = ok && sym_db_query(db, "SELECT id, v FROM q25 ORDER BY id", rowCb25, &qctx, progCb25, &progCalls, 1) == SYM_OK;
    ok = ok && qctx.rows == 1 && progCalls >= 1;
    QueryCtx25 full;
    int progFull = 0;
    ok = ok && sym_db_query(db, "SELECT id, v FROM q25 ORDER BY id", rowCb25, &full, progCb25, &progFull, 1) == SYM_OK;
    ok = ok && full.rows == 4 && progFull >= 5;
    ok = ok && sym_db_query(db, "SELECT FROM broken", nullptr, nullptr, nullptr, nullptr, 0) == SYM_ERR_SQL;

    // query_params：非法 SQL、正常/早停/进度、step 约束失败
    const char *qparams[1] = {"2"};
    ok = ok && sym_db_query_params(db, "SELECT FROM broken", qparams, 0, nullptr, nullptr, nullptr, nullptr, 0) ==
                   SYM_ERR_SQL;
    QueryCtx25 pfull;
    int pprog = 0;
    ok = ok && sym_db_query_params(db, "SELECT id, v FROM q25 WHERE id >= ? ORDER BY id", qparams, 1, rowCb25, &pfull,
                                   progCb25, &pprog, 1) == SYM_OK;
    ok = ok && pfull.rows == 3 && pprog >= 4;
    const char *oneParam[1] = {"1"};
    QueryCtx25 pstop;
    pstop.stopAfter = 1;
    ok = ok && sym_db_query_params(db, "SELECT id FROM q25 ORDER BY id", oneParam, 0, rowCb25, &pstop, nullptr, nullptr,
                                   0) == SYM_OK;
    ok = ok && pstop.rows == 1;
    const char *dupQ[1] = {"1"};
    ok = ok && sym_db_query_params(db, "INSERT INTO q25 (id, v) VALUES (?, 'y')", dupQ, 1, nullptr, nullptr, nullptr,
                                   nullptr, 0) == SYM_ERR_SQL;

    expect25(ok, "25f: typed params/exec_params/query/query_params error and callback paths", passed, failed);

    // 异步批量查询句柄与进度
    bool asyncOk = sym_async_start(db) == SYM_OK;
    SymQueryHandle handle = nullptr;
    SymQueryProgress progress = {};
    if (asyncOk) {
        asyncOk = sym_async_query_batch(db, "SELECT id, v FROM q25 ORDER BY id", &handle, &progress) == SYM_OK;
        asyncOk = asyncOk && handle != nullptr && sym_query_row_count(handle) == 4 &&
                  sym_query_col_count(handle) == 2 && sym_query_get(handle, 0, 1) != nullptr &&
                  strcmp(sym_query_get(handle, 0, 1), "one") == 0 && sym_query_col_name(handle, 1) != nullptr &&
                  strcmp(sym_query_col_name(handle, 1), "v") == 0 && sym_query_get(handle, -1, 0) == nullptr &&
                  sym_query_get(handle, 99, 0) == nullptr && sym_query_get(handle, 0, 99) == nullptr &&
                  sym_query_col_name(handle, -1) == nullptr && sym_query_col_name(handle, 99) == nullptr;
        sym_query_free(handle);
        asyncOk = asyncOk && progress.finished == 1 && progress.currentRow == 4;
        SymQueryProgress pNull = sym_query_progress(nullptr);
        asyncOk = asyncOk && pNull.finished == -1;
        sym_async_stop(db);
    }
    bool nullHandlesOk = sym_query_row_count(nullptr) == 0 && sym_query_col_count(nullptr) == 0 &&
                         sym_query_get(nullptr, 0, 0) == nullptr && sym_query_col_name(nullptr, 0) == nullptr;
    sym_query_free(nullptr);
    expect25(asyncOk && nullHandlesOk, "25g: async_query_batch handles + bounds + null handling", passed, failed);

    // 兼容别名版本查询 + sym_db_get_sym_key 缺失版本
    unsigned char keyBuf[32] = {0};
    int verLegacy = sym_db_current_sym_key_version(db);
    int verLegacyNull = sym_db_current_sym_key_version(nullptr);
    int keyMiss = sym_db_get_sym_key(db, 99, keyBuf, 32);
    int keySmall = sym_db_get_sym_key(db, 1, keyBuf, 8);
    expect25(verLegacy == sym_db_get_sym_key_version(db) && verLegacyNull == -1 && keyMiss == -1 && keySmall == -1,
             "25h: legacy key version alias + missing version", passed, failed);

    // 错误脱敏映射（白盒覆盖全部 SymphonyError 分支）
    bool detailOk = true;
    int savedCode = db->lastErrorCode;
    sym_db_set_error_detail(1);
    for (int code = 0; code <= 14; code++) {
        db->lastErrorCode = code;
        const char *msg = sym_db_last_error(db);
        if (!msg || !*msg)
            detailOk = false;
    }
    sym_db_set_error_detail(0);
    db->lastErrorCode = savedCode;
    const char *sqlMsg = "SQL error";
    bool sqlHasMsg = strstr(sym_db_last_error(db), sqlMsg) == nullptr; // detail=0 恢复原始 lastError
    expect25(detailOk && sqlHasMsg, "25i: error detail suppression mapping for all codes", passed, failed);

    sym_db_close(db);
    test_cleanupFile(dbName);

    // 兼容别名 create_ex / open_ex（SymEncryptConfig + keyMode 0）
    const char *legacyName = "test_25_legacy_cfg";
    test_cleanupFile(legacyName);
    SymEncryptConfig cfg = {};
    cfg.mode = SYM_MODE_WHOLE_DB;
    cfg.master_key = K25;
    cfg.master_key_len = 32;
    db = nullptr;
    SymphonyError cErr = sym_db_create_ex(dbPath(legacyName).c_str(), &cfg, 0, &db);
    bool legacyOk = (cErr == SYM_OK && db != nullptr);
    if (db) {
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError oErr = sym_db_open_ex(dbPath(legacyName).c_str(), &cfg, &db);
    legacyOk = legacyOk && oErr == SYM_OK && db != nullptr && sym_db_current_sym_key_version(db) == 0;
    if (db) {
        sym_db_close(db);
        db = nullptr;
    }
    expect25(legacyOk, "25j: deprecated sym_db_create_ex/open_ex/current_sym_key_version aliases", passed, failed);
    test_cleanupFile(legacyName);
}

// ---------------------------------------------------------------------------
// D. _sym_enc_meta 畸形表错误路径
// ---------------------------------------------------------------------------
static void testEncMetaErrors25(int *passed, int *failed) {
    const char *dbName = "test_25_meta_edges";
    test_cleanupFile(dbName);
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(dbPath(dbName).c_str(), K25, 32, &db);
    if (!(err == SYM_OK && db)) {
        test_fail("25k: open meta edge DB failed");
        (*failed)++;
        return;
    }
    SymEncryptedColumnInfo *cols = nullptr;
    size_t count = 0;
    bool b1 = sym_db_list_encrypted_columns(db, &cols, &count) == 0 && cols == nullptr && count == 0;
    bool b2 = sym_db_exec(db, "DROP TABLE IF EXISTS _sym_enc_meta") == SYM_OK;
    bool b3 = b2 && sym_db_exec(db, "CREATE TABLE _sym_enc_meta (id INTEGER)") == SYM_OK;
    SymphonyError e1 = b3 ? sym_db_set_encrypted_column(db, "t", "c", 1, 1, nullptr) : SYM_OK;
    bool b4 = b3 && e1 == SYM_ERR_SQL;
    bool b5 = sym_db_exec(db, "DROP TABLE IF EXISTS _sym_enc_meta") == SYM_OK;
    bool b6 =
        b5 && sym_db_exec(db, "CREATE TABLE _sym_enc_meta ("
                              "table_name TEXT NOT NULL, column_name TEXT, key_version INTEGER NOT NULL DEFAULT 1,"
                              "key_mode INTEGER, public_pem TEXT, extra TEXT NOT NULL)") == SYM_OK;
    SymphonyError e2 = b6 ? sym_db_set_encrypted_column(db, "t", "c", 1, 1, nullptr) : SYM_OK;
    bool b7 = b6 && e2 == SYM_ERR_SQL;
    bool ok = b1 && b4 && b7;
    if (!ok) {
        std::printf("  25k debug: b1=%d b2=%d b3=%d e1=%d b4=%d b5=%d b6=%d err=%s e2=%d b7=%d\n", (int)b1, (int)b2,
                    (int)b3, (int)e1, (int)b4, (int)b5, (int)b6, sym_db_last_error(db), (int)e2, (int)b7);
    }

    expect25(ok, "25k: malformed _sym_enc_meta prepare/step failure paths", passed, failed);
    sym_db_close(db);
    test_cleanupFile(dbName);
}

// ---------------------------------------------------------------------------
// E. key_mode 1/3 配置创建/打开、sidecar 写失败与 v2/keyMode 混合
// ---------------------------------------------------------------------------
static void testConfigModes25(int *passed, int *failed) {
    std::string pub = loadBuiltinPublicKey();
    std::string priv = loadBuiltinPrivateKey();
    std::string rsaDir = TEST_DIR + "/rsa_mode_25";
    removeFile25(rsaDir + "/public.pem");
    removeFile25(rsaDir + "/private.pem");
    bool prep = ensurePemDir25(rsaDir, pub, priv);

    // keyMode=3 无效/空 private PEM
    const char *k3BadName = "test_25_k3_bad";
    test_cleanupFile(k3BadName);
    SymphonyDB *db = nullptr;
    SymEncryptConfig k3Bad = {};
    k3Bad.mode = SYM_MODE_WHOLE_DB;
    k3Bad.private_key_pem = "garbage private pem";
    SymphonyError e1 = sym_db_create_with_config(dbPath(k3BadName).c_str(), &k3Bad, 3, &db);
    bool k3BadOk = (e1 == SYM_ERR_KEY && db == nullptr);
    SymEncryptConfig k3Null = k3Bad;
    k3Null.private_key_pem = nullptr;
    SymphonyError e2 = sym_db_create_with_config(dbPath(k3BadName).c_str(), &k3Null, 3, &db);
    bool k3NullOk = (e2 == SYM_ERR_KEY && db == nullptr);
    test_cleanupFile(k3BadName);

    // keyMode=1 配置：创建(COLUMN) -> 打开 -> async reader -> lock/unlock
    const char *k1Name = "test_25_k1";
    test_cleanupFile(k1Name);
    SymEncryptConfig k1 = {};
    k1.mode = SYM_MODE_COLUMN;
    k1.storage_dir = rsaDir.c_str();
    SymphonyError e3 = sym_db_create_with_config(dbPath(k1Name).c_str(), &k1, 1, &db);
    bool k1CreateOk = (e3 == SYM_OK && db != nullptr);
    if (db) {
        sym_db_exec(db, "CREATE TABLE k1t (id INTEGER, c TEXT)");
        sym_db_set_encrypted_column(db, "k1t", "c", 1, 1, nullptr);
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError e4 = sym_db_open_with_config(dbPath(k1Name).c_str(), &k1, &db);
    bool k1OpenOk = (e4 == SYM_OK && db != nullptr);
    if (k1OpenOk) {
        k1OpenOk = (sym_db_get_encrypt_mode(db) == SYM_MODE_COLUMN);
        bool asyncOk = (sym_async_start(db) == SYM_OK);
        if (asyncOk)
            sym_async_stop(db); // 保留 reader
        bool lockOk = (sym_db_lock(db) == SYM_OK && sym_db_is_locked(db) == 1);
        bool unlockOk = (lockOk && sym_db_unlock(db, nullptr, 0) == SYM_OK && sym_db_is_locked(db) == 0);
        k1OpenOk = k1OpenOk && asyncOk && lockOk && unlockOk;
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(k1Name);

    // keyMode=3 配置：创建 -> 打开 -> async reader -> rekey（重建 reader）-> backup -> 重开
    const char *k3Name = "test_25_k3";
    const char *k3BakName = "test_25_k3_bak";
    test_cleanupFile(k3Name);
    test_cleanupFile(k3BakName);
    SymEncryptConfig k3 = {};
    k3.mode = SYM_MODE_COLUMN;
    k3.private_key_pem = priv.c_str();
    SymphonyError e5 = sym_db_create_with_config(dbPath(k3Name).c_str(), &k3, 3, &db);
    bool k3CreateOk = (e5 == SYM_OK && db != nullptr);
    if (db) {
        sym_db_exec(db, "CREATE TABLE k3t (id INTEGER, v TEXT)");
        sym_db_exec(db, "INSERT INTO k3t VALUES (1, 'k3')");
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError e6 = sym_db_open_with_config(dbPath(k3Name).c_str(), &k3, &db);
    bool k3OpenOk = (e6 == SYM_OK && db != nullptr);
    if (k3OpenOk) {
        bool asyncStart = (sym_async_start(db) == SYM_OK);
        if (asyncStart)
            sym_async_stop(db); // 保留 reader 用于 rekey 重建
        SymphonyError rekeyErr = sym_db_rekey(db, K25B, 32);
        SymphonyError bakErr = sym_db_backup(db, dbPath(k3BakName).c_str());
        k3OpenOk = asyncStart && rekeyErr == SYM_OK && bakErr == SYM_OK;
        sym_db_close(db);
        db = nullptr;
    }
    SymphonyError e7 = sym_db_open_with_config(dbPath(k3Name).c_str(), &k3, &db);
    bool k3ReopenOk = (e7 == SYM_OK && db != nullptr);
    if (db) {
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(k3Name);
    test_cleanupFile(k3BakName);

    // 无 .sym 兼容路径：open_with_config 回退 sym_db_open_encrypted
    const char *rawName = "test_25_k1_raw";
    test_cleanupFile(rawName);
    SymphonyError e8 = sym_db_create_encrypted(dbPath(rawName).c_str(), rsaDir.c_str(), nullptr, &db);
    bool rawCreate = (e8 == SYM_OK && db != nullptr);
    if (db) {
        sym_db_close(db);
        db = nullptr;
    }
    SymEncryptConfig fb = {};
    fb.mode = SYM_MODE_WHOLE_DB;
    fb.storage_dir = rsaDir.c_str();
    SymphonyError e9 = sym_db_open_with_config(dbPath(rawName).c_str(), &fb, &db);
    bool rawOpen = (rawCreate && e9 == SYM_OK && db != nullptr);
    if (db) {
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(rawName);

    // sidecar 写失败：普通 key_mode=0、password 非法路径、password 写 sidecar 失败
    const char *badSymName = "test_25_bad_sym0";
    const char *pwBadSymName = "test_25_pw_bad_sym";
    test_cleanupFile(badSymName);
    test_cleanupFile(pwBadSymName);
    std::string badSymPath = TEST_DIR + "/missing_dir_25/bad.sym";
    SymEncryptConfig bsc = {};
    bsc.mode = SYM_MODE_WHOLE_DB;
    bsc.master_key = K25;
    bsc.master_key_len = 32;
    bsc.sym_path = badSymPath.c_str();
    SymphonyError e10 = sym_db_create_with_config(dbPath(badSymName).c_str(), &bsc, 0, &db);
    bool badSym0 = (e10 == SYM_ERR_METADATA && db == nullptr);
    test_cleanupFile(badSymName);

    SymEncryptConfig pbad = {};
    pbad.mode = SYM_MODE_WHOLE_DB;
    pbad.master_key = PW25;
    pbad.master_key_len = (int)strlen(PW25);
    pbad.kdf_iterations = 1000;
    std::string nestedPw = TEST_DIR + "/missing_dir_25/pw.db";
    SymphonyError e11 = sym_db_create_with_config(nestedPw.c_str(), &pbad, 4, &db);
    bool pwBadPath = (e11 != SYM_OK && db == nullptr);
    pbad.sym_path = badSymPath.c_str();
    SymphonyError e12 = sym_db_create_with_config(dbPath(pwBadSymName).c_str(), &pbad, 4, &db);
    bool pwBadSym = (e12 == SYM_ERR_METADATA && db == nullptr);
    test_cleanupFile(pwBadSymName);

    // v2 sidecar 但 keyMode 非 4 -> metadata 拒绝
    const char *mixName = "test_25_v2mix";
    test_cleanupFile(mixName);
    std::string mixPath = dbPath(mixName);
    std::string mixData(12, '\0');
    memcpy(&mixData[0], "SYMSYM01", 8);
    mixData[8] = 2;
    mixData[9] = 0;
    mixData[10] = 0;
    mixData[11] = 1;
    bool mixWritten = writeFile25(mixPath + ".sym", mixData);
    SymEncryptConfig mixCfg = {};
    mixCfg.mode = SYM_MODE_WHOLE_DB;
    mixCfg.master_key = K25;
    mixCfg.master_key_len = 32;
    SymphonyError e13 = sym_db_open_with_config(mixPath.c_str(), &mixCfg, &db);
    bool mixOk = (mixWritten && e13 == SYM_ERR_METADATA && db == nullptr);
    removeFile25(mixPath + ".sym");
    test_cleanupFile(mixName);

    expect25(prep && k3BadOk && k3NullOk && k1CreateOk && k1OpenOk && k3CreateOk && k3OpenOk && k3ReopenOk && rawOpen &&
                 badSym0 && pwBadPath && pwBadSym && mixOk,
             "25l: config keyMode1/3 + sidecar failure + v2 mismatch paths", passed, failed);

    removeFile25(rsaDir + "/public.pem");
    removeFile25(rsaDir + "/private.pem");
    removeDir25(rsaDir);
}

// ---------------------------------------------------------------------------
// F. password (key_mode=4) sidecar 篡改、写回失败、lock/unlock、rekey
// ---------------------------------------------------------------------------
static void testPasswordLifecycle25(int *passed, int *failed) {
    const char *name = "test_25_pw";
    test_cleanupFile(name);
    std::string path = dbPath(name);
    std::string symPath = path + ".sym";
    SymEncryptConfig cfg = {};
    cfg.mode = SYM_MODE_WHOLE_DB;
    cfg.master_key = PW25;
    cfg.master_key_len = (int)strlen(PW25);
    cfg.kdf_iterations = 1000;

    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_create_with_config(path.c_str(), &cfg, 4, &db);
    bool createOk = (err == SYM_OK && db != nullptr);
    if (db) {
        sym_db_exec(db, "CREATE TABLE pwt (id INTEGER, v TEXT)");
        sym_db_exec(db, "INSERT INTO pwt VALUES (1, 'pw')");
        sym_db_close(db);
        db = nullptr;
    }

    std::string symData;
    bool tamperOk = false;
    if (readFile25(symPath, symData) && symData.size() > 61) {
        std::string tampered = symData;
        tampered[60] = static_cast<char>(static_cast<unsigned char>(tampered[60]) ^ 0x5Au);
        bool wrote = writeFile25(symPath, tampered);
        SymphonyDB *tmp = nullptr;
        SymphonyError te = sym_db_open_with_config(path.c_str(), &cfg, &tmp);
        tamperOk = (wrote && te == SYM_ERR_METADATA && tmp == nullptr);
        writeFile25(symPath, symData);
    }

    SymphonyError oe = sym_db_open_with_config(path.c_str(), &cfg, &db);
    bool openOk = (oe == SYM_OK && db != nullptr);
    bool changeFailOk = false, rotateFailOk = false, lockFailOk = false;
    if (openOk) {
        // change_password 写 sidecar 目标为目录 -> MoveFileEx/rename 失败
        removeFile25(symPath);
        bool madeSymDir = test_makeDir(symPath.c_str());
        SymphonyError chErr = sym_db_change_password(db, PW25B, (int)strlen(PW25B));
        changeFailOk = (madeSymDir && chErr == SYM_ERR_METADATA);
        removeDir25(symPath);
        writeFile25(symPath, symData); // 还原旧口令的有效 sidecar

        // rotate 写 sidecar .tmp 为目录 -> fopen 失败 -> 回滚 ring
        std::string tmpDir = symPath + ".tmp";
        removeFile25(tmpDir);
        removeDir25(tmpDir);
        bool madeTmpDir = test_makeDir(tmpDir.c_str());
        int newVer = 0;
        SymphonyError rotErr = sym_db_rotate_sym_key(db, &newVer);
        rotateFailOk = (madeTmpDir && rotErr == SYM_ERR_METADATA && sym_db_get_sym_key_version(db) == 1);
        removeDir25(tmpDir);

        // 带 reader 的 lock 与 unlock：锁后把 db 路径变成目录 -> openHandleWithKey 失败
        bool asyncStart = (sym_async_start(db) == SYM_OK);
        if (asyncStart)
            sym_async_stop(db); // 保留 reader
        bool lockOk = (asyncStart && sym_db_lock(db) == SYM_OK && sym_db_is_locked(db) == 1);
        removeFile25(path);
        bool madeDbDir = test_makeDir(path.c_str());
        SymphonyError unErr = sym_db_unlock(db, PW25, (int)strlen(PW25));
        lockFailOk = (lockOk && madeDbDir && unErr == SYM_ERR_OPEN && sym_db_is_locked(db) == 1);
        removeDir25(path);
        sym_db_close(db);
        db = nullptr;
    }
    removeFile25(path);
    removeFile25(symPath);
    removeFile25(symPath + ".tmp");
    removeDir25(path);
    removeDir25(symPath);
    removeDir25(symPath + ".tmp");
    test_cleanupFile(name);

    // password rekey 成功 + 新密码态重开
    const char *rkName = "test_25_pw_rekey_ok";
    test_cleanupFile(rkName);
    std::string rkPath = dbPath(rkName);
    err = sym_db_create_with_config(rkPath.c_str(), &cfg, 4, &db);
    bool rkOk = (err == SYM_OK && db != nullptr);
    if (db) {
        sym_db_exec(db, "CREATE TABLE rkt (id INTEGER, v TEXT)");
        sym_db_exec(db, "INSERT INTO rkt VALUES (1, 'rk')");
        rkOk = rkOk && (sym_db_rekey(db, K25B, 32) == SYM_OK);
        sym_db_close(db);
        db = nullptr;
    }
    err = sym_db_open_with_config(rkPath.c_str(), &cfg, &db);
    bool rkReopen = (err == SYM_OK && db != nullptr);
    if (db) {
        QueryCtx25 q;
        sym_db_query(db, "SELECT v FROM rkt WHERE id = 1", rowCb25, &q, nullptr, nullptr, 0);
        rkReopen = rkReopen && q.rows == 1 && q.first == "rk";
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(rkName);

    // password rekey keyLen 非 32 -> syncKeyStateAfterRekey 失败
    const char *rkBadName = "test_25_pw_rekey_bad";
    test_cleanupFile(rkBadName);
    err = sym_db_create_with_config(dbPath(rkBadName).c_str(), &cfg, 4, &db);
    bool rkBadCreate = (err == SYM_OK && db != nullptr);
    SymphonyError rkBadErr = SYM_ERR_INTERNAL;
    if (db) {
        rkBadErr = sym_db_rekey(db, "short", 5);
        sym_db_close(db);
        db = nullptr;
    }
    bool rkBadOk = (rkBadCreate && rkBadErr == SYM_ERR_KEY);
    test_cleanupFile(rkBadName);

    expect25(createOk && tamperOk && openOk && changeFailOk && rotateFailOk && lockFailOk && rkOk && rkReopen &&
                 rkBadOk,
             "25m: password v2 HMAC tamper + sidecar write failures + lock/unlock + rekey", passed, failed);
}

// ---------------------------------------------------------------------------
// G. 异步/缓冲池错误路径与 backup 边界
// ---------------------------------------------------------------------------
static void testAsyncBufferBackup25(int *passed, int *failed) {
    // keyMode=0 async double start / submit after stop / buffer invalid SQL rollback
    const char *asyncName = "test_25_async_edges";
    test_cleanupFile(asyncName);
    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open(dbPath(asyncName).c_str(), K25, 32, &db);
    bool asyncOk = (err == SYM_OK && db != nullptr);
    if (asyncOk) {
        asyncOk = asyncOk && sym_db_exec(db, "CREATE TABLE ae25 (id INTEGER PRIMARY KEY, v TEXT)") == SYM_OK;
        bool firstStart = (sym_async_start(db) == SYM_OK);
        bool doubleStart = (sym_async_start(db) == SYM_ERR_BUSY);
        bool stop1 = (sym_async_stop(db) == SYM_OK);
        bool submitAfterStop = (sym_async_submit(db, noopTask25, nullptr) == SYM_ERR_BUSY);
        bool restart = (sym_async_start(db) == SYM_OK);
        bool bufStart = (sym_buffer_start(db, 1) == SYM_OK);
        SymphonyError bufWrite = sym_buffer_write(db, "INSERT INTO missing_table_25 VALUES (1)");
        bool drained = false;
        for (int i = 0; i < 400; i++) {
            if (sym_async_pending(db) == 0) {
                drained = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        bool bufStop = (sym_buffer_stop(db) == SYM_OK);
        bool asyncStop = (sym_async_stop(db) == SYM_OK);
        asyncOk = asyncOk && firstStart && doubleStart && stop1 && submitAfterStop && restart && bufStart &&
                  bufWrite == SYM_OK && drained && bufStop && asyncStop;
        sym_db_close(db);
        db = nullptr;
    }
    expect25(asyncOk, "25n: async double-start/submit-after-stop + buffer rollback error", passed, failed);
    test_cleanupFile(asyncName);

    // 无 asyncQueue 时 buffer 达阈值返回 BUSY 与 flush 失败回退
    const char *bufName = "test_25_buf_noasync";
    test_cleanupFile(bufName);
    err = sym_db_open(dbPath(bufName).c_str(), K25, 32, &db);
    bool bufOk = (err == SYM_OK && db != nullptr);
    if (bufOk) {
        bufOk = bufOk && sym_db_exec(db, "CREATE TABLE bn25 (id INTEGER)") == SYM_OK;
        bufOk = bufOk && sym_buffer_start(db, 1) == SYM_OK;
        SymphonyError w1 = sym_buffer_write(db, "INSERT INTO bn25 VALUES (1)");
        bool busyOk = (w1 == SYM_ERR_BUSY);
        bool stopOk = (sym_buffer_stop(db) == SYM_OK);
        bool start2 = (sym_buffer_start(db, 5) == SYM_OK);
        bool write1 = (sym_buffer_write(db, "INSERT INTO bn25 VALUES (1)") == SYM_OK);
        bool pendingOne = (sym_buffer_pending(db) == 1);
        bool flushOk = (sym_buffer_flush(db) == SYM_OK);
        bool pendingZero = (sym_buffer_pending(db) == 0);
        bool stop2 = (sym_buffer_stop(db) == SYM_OK);
        bufOk = bufOk && busyOk && stopOk && start2 && write1 && pendingOne && flushOk && pendingZero && stop2;
        sym_db_close(db);
        db = nullptr;
    }
    expect25(bufOk, "25o: buffer pool without async queue threshold/flush failure paths", passed, failed);
    test_cleanupFile(bufName);

    // keyMode=2 缺 .key 时 sym_async_start 打开 Reader 失败
    const char *bafName = "test_25_builtin_async_fail";
    test_cleanupFile(bafName);
    db = nullptr;
    err = sym_db_create_builtin(dbPath(bafName).c_str(), &db);
    bool bafOk = (err == SYM_OK && db != nullptr);
    if (bafOk) {
        removeFile25(dbPath(bafName) + ".key");
        SymphonyError ae = sym_async_start(db);
        bafOk = (ae == SYM_ERR_OPEN);
        sym_async_stop(db);
        sym_db_close(db);
        db = nullptr;
    }
    expect25(bafOk, "25p: reader open failure for builtin mode with missing .key", passed, failed);
    test_cleanupFile(bafName);

    // backup：目标为目录、sidecar 复制失败、缺/坏 .key、重复备份隐藏 .key 覆盖
    const char *bakSrcName = "test_25_bak_src";
    test_cleanupFile(bakSrcName);
    SymEncryptConfig bcfg = {};
    bcfg.mode = SYM_MODE_WHOLE_DB;
    bcfg.master_key = K25;
    bcfg.master_key_len = 32;
    db = nullptr;
    err = sym_db_create_with_config(dbPath(bakSrcName).c_str(), &bcfg, 0, &db);
    bool bakEdgeOk = (err == SYM_OK && db != nullptr);
    if (bakEdgeOk) {
        std::string bakDir = TEST_DIR + "/backup_dir_25";
        removeDir25(bakDir);
        bool madeDir = test_makeDir(bakDir.c_str());
        SymphonyError bd = sym_db_backup(db, bakDir.c_str());
        bool bakDirOk = (madeDir && bd == SYM_ERR_OPEN);
        removeDir25(bakDir);

        const char *bakOutName = "test_25_bak_out";
        test_cleanupFile(bakOutName);
        std::string bakOutPath = dbPath(bakOutName);
        removeFile25(bakOutPath);
        removeFile25(bakOutPath + ".sym");
        removeFile25(bakOutPath + ".key");
        removeDir25(bakOutPath + ".sym");
        bool madeSymDest = test_makeDir((bakOutPath + ".sym").c_str());
        SymphonyError bs = sym_db_backup(db, bakOutPath.c_str());
        bool bakSymFailOk = (madeSymDest && bs == SYM_ERR_METADATA);
        removeDir25(bakOutPath + ".sym");
        removeFile25(bakOutPath);
        removeFile25(bakOutPath + ".sym");
        removeFile25(bakOutPath + ".key");
        test_cleanupFile(bakOutName);
        bakEdgeOk = bakEdgeOk && bakDirOk && bakSymFailOk;
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(bakSrcName);

    const char *bMissName = "test_25_builtin_bak_miss";
    const char *bBadName = "test_25_builtin_bak_bad";
    const char *bTwiceName = "test_25_builtin_bak_twice";
    const char *bOutName = "test_25_builtin_bak_out";
    const char *bTwiceOutName = "test_25_builtin_bak_twice_out";
    test_cleanupFile(bMissName);
    test_cleanupFile(bBadName);
    test_cleanupFile(bTwiceName);
    test_cleanupFile(bOutName);
    test_cleanupFile(bTwiceOutName);
    bool missOk = false, corruptOk = false, twiceOk = false;

    db = nullptr;
    err = sym_db_create_builtin(dbPath(bMissName).c_str(), &db);
    if (err == SYM_OK && db) {
        removeFile25(dbPath(bMissName) + ".key");
        missOk = (sym_db_backup(db, dbPath(bOutName).c_str()) == SYM_ERR_KEY);
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(bMissName);
    test_cleanupFile(bOutName);

    err = sym_db_create_builtin(dbPath(bBadName).c_str(), &db);
    if (err == SYM_OK && db) {
        writeFile25(dbPath(bBadName) + ".key", std::string("SYMKSYME", 8) + "12345678");
        corruptOk = (sym_db_backup(db, dbPath(bOutName).c_str()) == SYM_ERR_KEY);
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(bBadName);
    removeFile25(dbPath(bBadName) + ".key");
    test_cleanupFile(bOutName);

    err = sym_db_create_builtin(dbPath(bTwiceName).c_str(), &db);
    if (err == SYM_OK && db) {
        sym_db_exec(db, "CREATE TABLE bt25 (id INTEGER)");
        bool b1 = (sym_db_backup(db, dbPath(bTwiceOutName).c_str()) == SYM_OK);
        bool b2 = (sym_db_backup(db, dbPath(bTwiceOutName).c_str()) == SYM_OK);
        twiceOk = (b1 && b2);
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(bTwiceName);
    test_cleanupFile(bTwiceOutName);

    if (!(bakEdgeOk && missOk && corruptOk && twiceOk)) {
        std::printf("  25q debug: bakEdgeOk=%d missOk=%d corruptOk=%d twiceOk=%d\n", (int)bakEdgeOk, (int)missOk,
                    (int)corruptOk, (int)twiceOk);
    }
    expect25(bakEdgeOk && missOk && corruptOk && twiceOk,
             "25q: backup destination/sidecar/missing-key/corrupt-key/repeat paths", passed, failed);
}

// ---------------------------------------------------------------------------
// H. ColCrypto 环境变量指向无效 DLL 时清理与恢复
// ---------------------------------------------------------------------------
static void testColCryptoEnv25(int *passed, int *failed) {
    const char *oldEnv = std::getenv("SYMPHONY_CRYPTO_DLL_PATH");
    std::string saved = oldEnv ? oldEnv : "";
    std::string bogus = TEST_DIR + "/no_such_crypto_25/SymphonyCrypto.dll";
    setEnv25("SYMPHONY_CRYPTO_DLL_PATH", bogus);

    SymColCrypto *ctx = sym_col_create("t25", "c25", SYM_COL_KEYMODE_BUILTIN, nullptr, nullptr, nullptr, nullptr);
    bool failOk = (ctx == nullptr);
    int gen = sym_col_generate_key("t25", "c25");
    bool genFailOk = (gen != 0);
    if (ctx)
        sym_col_destroy(ctx);

    if (oldEnv)
        setEnv25("SYMPHONY_CRYPTO_DLL_PATH", saved);
    else
        unsetEnv25("SYMPHONY_CRYPTO_DLL_PATH");

    SymColCrypto *okCtx = sym_col_create("t25", "c25", SYM_COL_KEYMODE_BUILTIN, nullptr, nullptr, nullptr, nullptr);
    bool restoreOk = (okCtx != nullptr);
    if (okCtx)
        sym_col_destroy(okCtx);

    expect25(failOk && genFailOk && restoreOk, "25r: invalid SymphonyCrypto path cleanup + env restore", passed,
             failed);
}

static void testMemoryHygiene25(int *passed, int *failed) {
    char buf[64];
    memset(buf, 0x5A, sizeof(buf));
    const char *marker = "PLAINTEXT_MEMORY_25";
    memcpy(buf, marker, strlen(marker));
    symSecureZeroMemory(buf, sizeof(buf));
    bool zeroOk = true;
    for (size_t i = 0; i < sizeof(buf); ++i) {
        if (buf[i] != '\0') {
            zeroOk = false;
            break;
        }
    }
    std::string s = "MIGRATION_SECRET_25_ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    s.reserve(128);
    symSecureClearString(s);
    bool strOk = s.empty();
    sym_free_string(nullptr);

    const char *qName = "test_25_hygiene_query";
    test_cleanupFile(qName);
    SymphonyDB *db = nullptr;
    bool dbOk = sym_db_create_unencrypted(dbPath(qName).c_str(), &db) == SYM_OK && db != nullptr;
    bool qOk = false;
    if (dbOk) {
        qOk = sym_db_exec(db, "CREATE TABLE h25 (v TEXT)") == SYM_OK;
        std::string big = "HYGIENE_PLAINTEXT_25_";
        big.append(1024, 'Q');
        const char *params[1] = {big.c_str()};
        qOk = qOk && sym_db_exec_params(db, "INSERT INTO h25(v) VALUES (?)", params, 1) == SYM_OK;
        qOk = qOk && sym_async_start(db) == SYM_OK;
        SymQueryHandle handle = nullptr;
        SymQueryProgress progress;
        if (qOk) {
            qOk = sym_async_query_batch(db, "SELECT v FROM h25", &handle, &progress) == SYM_OK && handle != nullptr;
        }
        if (qOk) {
            const char *got = sym_query_get(handle, 0, 0);
            qOk = (got != nullptr && big == got);
        }
        if (handle)
            sym_query_free(handle);
        sym_db_close(db);
        db = nullptr;
    }
    test_cleanupFile(qName);
    expect25(zeroOk && strOk && dbOk && qOk,
             "25s: plaintext zero/secure clear helpers + QueryResult/free_string hygiene", passed, failed);
}

int run_test_25_coverage_edges(int *passed, int *failed) {
    testBasicAndKeygen25(passed, failed);
    testRsaPemErrors25(passed, failed);
    testExecQueryPaths25(passed, failed);
    testEncMetaErrors25(passed, failed);
    testConfigModes25(passed, failed);
    testPasswordLifecycle25(passed, failed);
    testAsyncBufferBackup25(passed, failed);
    testColCryptoEnv25(passed, failed);
    testMemoryHygiene25(passed, failed);
    return *failed;
}
