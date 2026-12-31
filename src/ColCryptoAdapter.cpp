//
// SymphonySQLite Column Crypto Adapter Implementation
// 动态加载 SymphonyCrypto.dll 并提供列级加密接口
//

#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "ColCryptoAdapter.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <string>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

#ifdef _WIN32
#include <windows.h>
#define STRCPY(dst, src) strcpy_s(dst, _TRUNCATE, src)
#else
#include <dlfcn.h>
#include <sys/types.h>
#include <unistd.h>
#define STRCPY(dst, src) strncpy(dst, src, 255)
#endif

// 内部：加载单个符号
static void *load_sym(void *handle, const char *name) {
#ifdef _WIN32
    return (void *)GetProcAddress((HMODULE)handle, name);
#else
    return dlsym(handle, name);
#endif
}

// 内部：释放适配器内存
static void adapter_free(ColCryptoAdapter *a) {
    if (!a)
        return;

    // 销毁 SymphonyCrypto 上下文
    if (a->crypto_ctx && a->p_ctx_destroy) {
        ((void (*)(void *))a->p_ctx_destroy)(a->crypto_ctx);
    }

    // 卸载 DLL
    if (a->handle) {
#ifdef _WIN32
        FreeLibrary((HMODULE)a->handle);
#else
        dlclose(a->handle);
#endif
    }

    // 释放字符串
    free(a->table_name);
    free(a->column_name);

    // 释放自身
    free(a);
}

// plans/26：创建阶段作用域守卫；成功移交后 release()，失败自动 adapter_free。
struct AdapterGuard {
    ColCryptoAdapter *p;
    explicit AdapterGuard(ColCryptoAdapter *value) : p(value) {}
    ~AdapterGuard() {
        if (p)
            adapter_free(p);
    }
    void release() noexcept {
        p = nullptr;
    }
};

// 最低兼容版本
#define MIN_SYMPHONY_CRYPTO_VERSION "2.0.0"

// 简单版本比较
static int version_satisfies(const char *version, const char *min_version) {
    if (!version || !min_version)
        return 0;

    int v1[3] = {0}, v2[3] = {0};
    sscanf(version, "%d.%d.%d", &v1[0], &v1[1], &v1[2]);
    sscanf(min_version, "%d.%d.%d", &v2[0], &v2[1], &v2[2]);

    for (int i = 0; i < 3; i++) {
        if (v1[i] > v2[i])
            return 1;
        if (v1[i] < v2[i])
            return 0;
    }
    return 1; // 相等也满足
}

// 内部：查找 SymphonyCrypto 运行时库路径
static const char *locate_symphony_crypto_dll(void) {
    // 1. 环境变量
    const char *env_path = getenv("SYMPHONY_CRYPTO_DLL_PATH");
    if (env_path && *env_path)
        return env_path;

    // 2. 同目录
    static char path[512];
#ifdef _WIN32
    GetModuleFileNameA(NULL, path, sizeof(path));
    char *last_slash = strrchr(path, '\\');
    if (last_slash) {
        strcpy(last_slash + 1, "SymphonyCrypto.dll");
        if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES)
            return path;
    }
#else
    // Linux: 尝试 /proc/self/exe；兼容 staged 名称与预编译库原始命名
    ssize_t len = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (len > 0) {
        path[len] = '\0';
        char *last_slash = strrchr(path, '/');
        if (last_slash) {
            static const char *const candidates[] = {"libsymphonycrypto.so", "SymphonyCrypto.so",
                                                     "SymphonyCrypto.so.2"};
            for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
                STRCPY(last_slash + 1, candidates[i]);
                if (access(path, R_OK) == 0)
                    return path;
            }
        }
    }
#endif

// 3. 默认名称（依赖动态库搜索路径）
#ifdef _WIN32
    return "SymphonyCrypto.dll";
#else
    return "libsymphonycrypto.so";
#endif
}

// ============================================================
// 公共 API 实现
// ============================================================

// 上下文绑定派生：label 域分离的 HMAC-SHA256(key, "symcol-<label>-v1|table|column")
static void deriveBoundKey(const unsigned char *key, int keyLen, const char *label, const char *table,
                           const char *column, unsigned char out[32]) {
    std::string msg = std::string("symcol-") + label + "-v1|" + table + "|" + column;
    unsigned int outLen = 0;
    HMAC(EVP_sha256(), key, keyLen, (const unsigned char *)msg.data(), msg.size(), out, &outLen);
}

// 无原始密钥（key_mode 1/2/3）时的 HMAC 键域分离派生（SHA-256，非密钥化，仅保持确定性）
static void deriveLegacyHmacKey(const char *table, const char *column, unsigned char out[32]) {
    std::string msg = std::string("symcol-hmac-v1|legacy|") + table + "|" + column;
    unsigned int len = 0;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md)
        return;
    if (EVP_DigestInit_ex(md, EVP_sha256(), nullptr) == 1 && EVP_DigestUpdate(md, msg.data(), msg.size()) == 1) {
        EVP_DigestFinal_ex(md, out, &len);
    }
    EVP_MD_CTX_free(md);
}

static int g_loaded_adapters = 0;

int col_crypto_loaded(void) {
    return g_loaded_adapters;
}

int col_crypto_adapter_create_cfg(const char *dll_path, const ColCryptoAdapterCfg *cfg, void **out_adapter) {
    if (!cfg || !cfg->table || !cfg->column || !out_adapter)
        return COLCRYPTO_ERR_INVALID_PARAM;
    int key_mode = cfg->key_mode;
    if (key_mode < 0 || key_mode > 3)
        return COLCRYPTO_ERR_INVALID_PARAM;

    const char *final_dll_path = dll_path ? dll_path : locate_symphony_crypto_dll();
    if (!final_dll_path)
        return COLCRYPTO_ERR_DLL_NOT_FOUND;

    void *handle = NULL;
#ifdef _WIN32
    handle = LoadLibraryA(final_dll_path);
    if (!handle)
        return COLCRYPTO_ERR_DLL_LOAD_FAILED;
#else
    handle = dlopen(final_dll_path, RTLD_LAZY | RTLD_LOCAL);
    if (!handle)
        return COLCRYPTO_ERR_DLL_LOAD_FAILED;
#endif

    ColCryptoAdapter *a = (ColCryptoAdapter *)calloc(1, sizeof(ColCryptoAdapter));
    if (!a) {
#ifdef _WIN32
        FreeLibrary((HMODULE)handle);
#else
        dlclose(handle);
#endif
        return COLCRYPTO_ERR_ADAPTER_CREATE;
    }

    AdapterGuard guard(a);
    a->handle = handle;
    a->table_name = strdup(cfg->table);
    a->column_name = strdup(cfg->column);
    a->key_mode = key_mode;

#define LOAD_SYM(name)                                                                                                 \
    do {                                                                                                               \
        a->p_##name = load_sym(handle, "sym_crypto_" #name);                                                           \
        if (!a->p_##name) {                                                                                            \
            return COLCRYPTO_ERR_SYM_MISSING;                                                                          \
        }                                                                                                              \
    } while (0)
    LOAD_SYM(ctx_create);
    LOAD_SYM(ctx_destroy);
    LOAD_SYM(encrypt);
    LOAD_SYM(decrypt);
    LOAD_SYM(hmac);
    LOAD_SYM(free_string);
    LOAD_SYM(last_error);
    LOAD_SYM(version);
#undef LOAD_SYM

    const char *(*p_version)(void) = (const char *(*)(void))a->p_version;
    if (p_version) {
        const char *ver = p_version();
        if (ver && !version_satisfies(ver, MIN_SYMPHONY_CRYPTO_VERSION)) {
            return COLCRYPTO_ERR_VERSION_MISMATCH;
        }
    }

    // 密钥派生与 HMAC 键
    const char *cfgAesKey = NULL;
    int cfgAesKeyLen = 0;
    if (key_mode == 0 && cfg->aesKey && cfg->aesKeyLen > 0) {
        // 上下文绑定：同一 DEK_sym 在不同 (table,column) 下派生不同密钥
        deriveBoundKey((const unsigned char *)cfg->aesKey, cfg->aesKeyLen, "ctx", cfg->table, cfg->column,
                       a->context_key);
        a->has_context_key = 1;
        deriveBoundKey((const unsigned char *)cfg->aesKey, cfg->aesKeyLen, "hmac", cfg->table, cfg->column,
                       a->hmac_key);
        a->has_hmac_key = 1;
        cfgAesKey = (const char *)a->context_key;
        cfgAesKeyLen = 32;
    } else if (key_mode == 0 && cfg->aesKey && cfg->aesKeyLen == 0) {
        size_t l = strlen(cfg->aesKey);
        if (l > 0) {
            deriveBoundKey((const unsigned char *)cfg->aesKey, (int)l, "ctx", cfg->table, cfg->column, a->context_key);
            a->has_context_key = 1;
            deriveBoundKey((const unsigned char *)cfg->aesKey, (int)l, "hmac", cfg->table, cfg->column, a->hmac_key);
            a->has_hmac_key = 1;
            cfgAesKey = (const char *)a->context_key;
            cfgAesKeyLen = 32;
        }
    } else {
        deriveLegacyHmacKey(cfg->table, cfg->column, a->hmac_key);
        a->has_hmac_key = 1;
    }

    // 构建完整 SymCryptoConfig 并传入（替换原 p_ctx_create(NULL)）
    SymCryptoConfig sc;
    memset(&sc, 0, sizeof(sc));
    sc.mode = (cfg->mode >= 0 && cfg->mode <= 3) ? cfg->mode : 0;
    sc.keyMode = key_mode;
    sc.publicKeyPEM = cfg->pub_pem;
    sc.privateKeyPEM = cfg->priv_pem;
    sc.storageDir = cfg->storage_dir;
    sc.password = cfg->password;
    sc.aesKey = cfgAesKey;
    sc.aesKeyLen = cfgAesKeyLen;
    sc.encodeType = cfg->encode_type;
    sc.bufferSize = 0;
    sc.pbkdf2Iterations = cfg->pbkdf2_iterations;
    sc.keyVersion = cfg->key_version;
    sc.maxFailedAttempts = cfg->max_failed_attempts;
    sc.fileIOMode = 0;

    void *(*p_ctx_create)(const void *) = (void *(*)(const void *))a->p_ctx_create;
    if (!p_ctx_create) {
        return COLCRYPTO_ERR_SYM_MISSING;
    }
    a->crypto_ctx = p_ctx_create(&sc);
    if (!a->crypto_ctx) {
        return COLCRYPTO_ERR_ADAPTER_CREATE;
    }

    g_loaded_adapters++;
    guard.release();
    *out_adapter = a;
    return COLCRYPTO_OK;
}

int col_crypto_adapter_create(const char *dll_path, const char *table, const char *column, int key_mode,
                              const char *pub_pem, const char *priv_pem, const char *storage_dir, const char *password,
                              void **out_adapter) {
    ColCryptoAdapterCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.table = table;
    cfg.column = column;
    cfg.key_mode = key_mode;
    cfg.pub_pem = pub_pem;
    cfg.priv_pem = priv_pem;
    cfg.storage_dir = storage_dir;
    cfg.password = password;
    cfg.mode = 0;
    cfg.encode_type = 0;
    return col_crypto_adapter_create_cfg(dll_path, &cfg, out_adapter);
}

void col_crypto_adapter_destroy(void *adapter) {
    ColCryptoAdapter *a = (ColCryptoAdapter *)adapter;
    if (a) {
        // 销毁内部 crypto 上下文
        if (a->crypto_ctx && a->p_ctx_destroy) {
            ((void (*)(void *))a->p_ctx_destroy)(a->crypto_ctx);
            a->crypto_ctx = NULL;
        }
        if (g_loaded_adapters > 0)
            g_loaded_adapters--;
        if (a->has_hmac_key)
            OPENSSL_cleanse(a->hmac_key, sizeof(a->hmac_key));
        if (a->has_context_key)
            OPENSSL_cleanse(a->context_key, sizeof(a->context_key));
        adapter_free(a);
    }
}

// 内部：复制动态库返回的字符串并在库内释放原指针，避免跨 CRT/分配器 free。
// sensitive=true 时（解密明文）在调用 DLL free_string 前先擦除 DLL 返回缓冲（含结尾 NUL），
// 避免依赖 DLL 内部释放实现；调用方副本由 sym_free_string 清零后释放。
static char *copy_and_free_dll_string(ColCryptoAdapter *a, char *dll_str, bool sensitive) {
    if (!dll_str)
        return NULL;
    size_t len = strlen(dll_str);
    char *copy = (char *)malloc(len + 1);
    if (copy) {
        memcpy(copy, dll_str, len + 1);
    }
    if (sensitive) {
        OPENSSL_cleanse(dll_str, len + 1);
    }
    if (a && a->p_free_string) {
        ((void (*)(char *))a->p_free_string)(dll_str);
    }
    return copy;
}

char *col_crypto_encrypt(void *adapter, const char *plaintext) {
    ColCryptoAdapter *a = (ColCryptoAdapter *)adapter;
    if (!a || !a->crypto_ctx || !a->p_encrypt || !plaintext)
        return NULL;

    char *(*p_encrypt)(void *, const char *) = (char *(*)(void *, const char *))a->p_encrypt;
    return copy_and_free_dll_string(a, p_encrypt(a->crypto_ctx, plaintext), false);
}

char *col_crypto_decrypt(void *adapter, const char *ciphertext_b64) {
    ColCryptoAdapter *a = (ColCryptoAdapter *)adapter;
    if (!a || !a->crypto_ctx || !a->p_decrypt || !ciphertext_b64)
        return NULL;

    char *(*p_decrypt)(void *, const char *) = (char *(*)(void *, const char *))a->p_decrypt;
    return copy_and_free_dll_string(a, p_decrypt(a->crypto_ctx, ciphertext_b64), true);
}

char *col_crypto_hmac(void *adapter, const char *plaintext) {
    ColCryptoAdapter *a = (ColCryptoAdapter *)adapter;
    if (!a || !a->crypto_ctx || !a->p_hmac || !plaintext)
        return NULL;
    if (!a->has_hmac_key)
        return NULL;

    char *(*p_hmac)(void *, const unsigned char *, int, const unsigned char *, int, int) =
        (char *(*)(void *, const unsigned char *, int, const unsigned char *, int, int))a->p_hmac;

    char *raw = p_hmac(a->crypto_ctx, (const unsigned char *)plaintext, (int)strlen(plaintext), a->hmac_key, 32,
                       0); // 0 = SYM_HASH_SHA256
    return copy_and_free_dll_string(a, raw, false);
}

const char *col_crypto_last_error(void *adapter) {
    ColCryptoAdapter *a = (ColCryptoAdapter *)adapter;
    if (!a || !a->p_last_error)
        return "Invalid adapter";

    const char *(*p_last_error)(void *) = (const char *(*)(void *))a->p_last_error;
    return p_last_error(a->crypto_ctx);
}

const char *col_crypto_version(void *adapter) {
    ColCryptoAdapter *a = (ColCryptoAdapter *)adapter;
    if (!a || !a->p_version)
        return "unknown";

    const char *(*p_version)(void *) = (const char *(*)(void *))a->p_version;
    return p_version(a->crypto_ctx);
}

// 内部错误消息表
static const char *adapter_error_messages[] = {"Success",
                                               "SymphonyCrypto.dll not found",
                                               "Failed to load SymphonyCrypto.dll",
                                               "Missing required symbols in SymphonyCrypto.dll",
                                               "SymphonyCrypto version mismatch (require >= 2.0.0)",
                                               "Failed to create crypto adapter",
                                               "Encryption failed",
                                               "Decryption failed",
                                               "HMAC computation failed",
                                               "Key generation failed",
                                               "Key rotation failed",
                                               "Invalid parameter",
                                               "Key not found",
                                               "Key rotation failed"};

const char *col_crypto_error_string(int err) {
    if (err >= 0 && err < (int)(sizeof(adapter_error_messages) / sizeof(adapter_error_messages[0])) &&
        adapter_error_messages[err]) {
        return adapter_error_messages[err];
    }
    return "Unknown error";
}
