//
// SymphonySQLite Column Crypto Adapter Implementation
// 动态加载 SymphonyCrypto.dll 并提供列级加密接口
//

#include "ColCryptoAdapter.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef _WIN32
    #include <windows.h>
    #define STRCPY(dst, src) strcpy_s(dst, _TRUNCATE, src)
#else
    #include <dlfcn.h>
    #define STRCPY(dst, src) strncpy(dst, src, 255)
#endif

// 内部：加载单个符号
static void* load_sym(void* handle, const char* name) {
    #ifdef _WIN32
        return (void*)GetProcAddress((HMODULE)handle, name);
    #else
        return dlsym(handle, name);
    #endif
}

// 内部：释放适配器内存
static void adapter_free(ColCryptoAdapter* a) {
    if (!a) return;
    
    // 销毁 SymphonyCrypto 上下文
    if (a->crypto_ctx && a->p_ctx_destroy) {
        ((void(*)(void*))a->p_ctx_destroy)(a->crypto_ctx);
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

// 宏：加载单个符号并检查
#define LOAD_SYM(a, handle, name, pname, ret_err) \
    do { \
        a->pname = (void*)load_sym(handle, "sym_crypto_" #name); \
        if (!a->pname) { \
            adapter_free(a); \
            return ret_err; \
        } \
    } while(0)

// 最低兼容版本
#define MIN_SYMPHONY_CRYPTO_VERSION "2.0.0"

// 简单版本比较
static int version_satisfies(const char* version, const char* min_version) {
    if (!version || !min_version) return 0;
    
    int v1[3] = {0}, v2[3] = {0};
    sscanf(version, "%d.%d.%d", &v1[0], &v1[1], &v1[2]);
    sscanf(min_version, "%d.%d.%d", &v2[0], &v2[1], &v2[2]);
    
    for (int i = 0; i < 3; i++) {
        if (v1[i] > v2[i]) return 1;
        if (v1[i] < v2[i]) return 0;
    }
    return 1; // 相等也满足
}

// 内部：查找 SymphonyCrypto.dll 路径
static const char* locate_symphony_crypto_dll(void) {
    // 1. 环境变量
    const char* env_path = getenv("SYMPHONY_CRYPTO_DLL_PATH");
    if (env_path && *env_path) return env_path;
    
    // 2. 同目录
    static char path[512];
    #ifdef _WIN32
        GetModuleFileNameA(NULL, path, sizeof(path));
        char* last_slash = strrchr(path, '\\');
        if (last_slash) {
            strcpy(last_slash + 1, "SymphonyCrypto.dll");
            return path;
        }
    #else
        // Linux: 尝试 /proc/self/exe
        ssize_t len = readlink("/proc/self/exe", path, sizeof(path) - 1);
        if (len > 0) {
            path[len] = '\0';
            char* last_slash = strrchr(path, '/');
            if (last_slash) {
                strcpy(last_slash + 1, "libsymphonycrypto.so");
                return path;
            }
        }
    #endif
    
    // 3. 默认名称（依赖 PATH）
    #ifdef _WIN32
        return "SymphonyCrypto.dll";
    #else
        return "libsymphonycrypto.so";
    #endif
}

// 版本满足检查
static int check_version(void* adapter) {
    const char* (*p_version)(void*) = (const char*(*)(void*))((ColCryptoAdapter*)adapter)->p_version;
    if (!p_version) return COLCRYPTO_ERR_SYM_MISSING;
    
    const char* ver = p_version(((ColCryptoAdapter*)adapter)->crypto_ctx);
    if (!ver) return COLCRYPTO_ERR_VERSION_MISMATCH;
    
    if (!version_satisfies(ver, MIN_SYMPHONY_CRYPTO_VERSION)) {
        return COLCRYPTO_ERR_VERSION_MISMATCH;
    }
    return COLCRYPTO_OK;
}

// ============================================================
// 公共 API 实现
// ============================================================

int col_crypto_adapter_create(const char* dll_path,
                              const char* table, const char* column,
                              int key_mode, const char* pub_pem, const char* priv_pem,
                              const char* storage_dir, const char* password,
                              void** out_adapter) {
    // 参数检查
    if (!table || !column || !out_adapter) return COLCRYPTO_ERR_INVALID_PARAM;
    
    // 1. 确定 DLL 路径
    const char* final_dll_path = dll_path ? dll_path : locate_symphony_crypto_dll();
    if (!final_dll_path) return COLCRYPTO_ERR_DLL_NOT_FOUND;
    
    // 2. 加载 DLL
    void* handle = NULL;
    #ifdef _WIN32
        handle = LoadLibraryA(final_dll_path);
        if (!handle) return COLCRYPTO_ERR_DLL_LOAD_FAILED;
    #else
        handle = dlopen(final_dll_path, RTLD_LAZY | RTLD_LOCAL);
        if (!handle) return COLCRYPTO_ERR_DLL_LOAD_FAILED;
    #endif
    
    // 3. 分配适配器
    ColCryptoAdapter* a = (ColCryptoAdapter*)calloc(1, sizeof(ColCryptoAdapter));
    if (!a) {
        #ifdef _WIN32
            FreeLibrary((HMODULE)handle);
        #else
            dlclose(handle);
        #endif
        return COLCRYPTO_ERR_ADAPTER_CREATE;
    }
    
    // 验证密钥模式
    if (key_mode < 0 || key_mode > 3) {
        #ifdef _WIN32
            FreeLibrary((HMODULE)handle);
        #else
            dlclose(handle);
        #endif
        return COLCRYPTO_ERR_INVALID_PARAM;
    }
    
    a->handle = handle;
    a->table_name = strdup(table);
    a->column_name = strdup(column);
    a->key_mode = key_mode;
    
    // 4. 加载核心符号
    #define LOAD_SYM(name) \
        do { \
            a->p_##name = load_sym(handle, "sym_crypto_" #name); \
            if (!a->p_##name) { adapter_free(a); return COLCRYPTO_ERR_SYM_MISSING; } \
        } while(0)
    
    LOAD_SYM(ctx_create);
    LOAD_SYM(ctx_destroy);
    LOAD_SYM(encrypt);
    LOAD_SYM(decrypt);
    LOAD_SYM(hmac);
    LOAD_SYM(free_string);
    LOAD_SYM(last_error);
    LOAD_SYM(version);
    #undef LOAD_SYM
    
    // 5. 版本兼容性检查（需要先创建临时上下文获取版本，或直接调用 version 函数）
    // 这里先创建一个临时上下文来检查版本
    // 实际实现中，sym_crypto_version 可能不需要上下文
    const char* (*p_version)(void*) = (const char*(*)(void*))a->p_version;
    if (p_version) {
        // 尝试调用版本函数（传 NULL 上下文尝试）
        const char* ver = p_version(NULL);
        if (ver && !version_satisfies(ver, MIN_SYMPHONY_CRYPTO_VERSION)) {
            adapter_free(a);
            return COLCRYPTO_ERR_VERSION_MISMATCH;
        }
    }
    
    // 6. 创建实际的加密上下文
    void* (*p_ctx_create)(const void*) = (void*(*)(const void*))a->p_ctx_create;
    if (p_ctx_create) {
        a->crypto_ctx = p_ctx_create(NULL);
        if (!a->crypto_ctx) {
            adapter_free(a);
            return COLCRYPTO_ERR_ADAPTER_CREATE;
        }
    } else {
        adapter_free(a);
        return COLCRYPTO_ERR_SYM_MISSING;
    }
    
    *out_adapter = a;
    return COLCRYPTO_OK;
}

void col_crypto_adapter_destroy(void* adapter) {
    ColCryptoAdapter* a = (ColCryptoAdapter*)adapter;
    if (a) {
        // 销毁内部 crypto 上下文
        if (a->crypto_ctx && a->p_ctx_destroy) {
            ((void(*)(void*))a->p_ctx_destroy)(a->crypto_ctx);
            a->crypto_ctx = NULL;
        }
        adapter_free(a);
    }
}

char* col_crypto_encrypt(void* adapter, const char* plaintext) {
    ColCryptoAdapter* a = (ColCryptoAdapter*)adapter;
    if (!a || !a->crypto_ctx || !a->p_encrypt || !plaintext) return NULL;
    
    char* (*p_encrypt)(void*, const char*) = (char*(*)(void*, const char*))a->p_encrypt;
    return p_encrypt(a->crypto_ctx, plaintext);
}

char* col_crypto_decrypt(void* adapter, const char* ciphertext_b64) {
    ColCryptoAdapter* a = (ColCryptoAdapter*)adapter;
    if (!a || !a->crypto_ctx || !a->p_decrypt || !ciphertext_b64) return NULL;
    
    char* (*p_decrypt)(void*, const char*) = (char*(*)(void*, const char*))a->p_decrypt;
    return p_decrypt(a->crypto_ctx, ciphertext_b64);
}

char* col_crypto_hmac(void* adapter, const char* plaintext) {
    ColCryptoAdapter* a = (ColCryptoAdapter*)adapter;
    if (!a || !a->crypto_ctx || !a->p_hmac || !plaintext) return NULL;
    
    // 派生 HMAC 密钥：从列 DEK 派生固定 HMAC 密钥
    // 简化：使用固定派生逻辑，实际应从列 DEK 派生
    static unsigned char hmac_key[32] = {
        0x24, 0x7A, 0x9E, 0x3C, 0x5F, 0x8A, 0x1D, 0x7B,
        0x9C, 0xE4, 0x2F, 0x6A, 0x3D, 0x8B, 0x1E, 0x5F,
        0x7C, 0x4A, 0x9E, 0x2D, 0x6B, 0x1F, 0x8A, 0x3C,
        0x5E, 0x7D, 0x4B, 0x9F, 0x2A, 0x6C, 0x1E, 0x8F
    };
    
    char* (*p_hmac)(void*, const unsigned char*, int, const unsigned char*, int, int) = 
        (char*(*)(void*, const unsigned char*, int, const unsigned char*, int, int))a->p_hmac;
    
    return p_hmac(a->crypto_ctx, (const unsigned char*)plaintext, strlen(plaintext),
                  hmac_key, 32, 0); // 0 = SYM_HASH_SHA256
}

const char* col_crypto_last_error(void* adapter) {
    ColCryptoAdapter* a = (ColCryptoAdapter*)adapter;
    if (!a || !a->p_last_error) return "Invalid adapter";
    
    const char* (*p_last_error)(void*) = (const char*(*)(void*))a->p_last_error;
    return p_last_error(a->crypto_ctx);
}

const char* col_crypto_version(void* adapter) {
    ColCryptoAdapter* a = (ColCryptoAdapter*)adapter;
    if (!a || !a->p_version) return "unknown";
    
    const char* (*p_version)(void*) = (const char*(*)(void*))a->p_version;
    return p_version(a->crypto_ctx);
}

// 内部错误消息表
static const char* adapter_error_messages[] = {
    "Success",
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
    "Key rotation failed"
};

const char* col_crypto_error_string(int err) {
    if (err >= 0 && err < (int)(sizeof(adapter_error_messages)/sizeof(adapter_error_messages[0])) && adapter_error_messages[err]) {
        return adapter_error_messages[err];
    }
    return "Unknown error";
}

#ifdef __cplusplus
}
#endif
