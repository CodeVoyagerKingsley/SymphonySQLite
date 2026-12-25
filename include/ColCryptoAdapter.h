//
// SymphonySQLite Column Crypto Adapter - 动态加载 SymphonyCrypto.dll 适配层
// 纯 C API，运行时 LoadLibrary/dlopen 加载 SymphonyCrypto.dll
//

#ifndef SYMPHONYSQLITE_COLCRYPTO_ADAPTER_H
#define SYMPHONYSQLITE_COLCRYPTO_ADAPTER_H

#include <stddef.h>

// ============================================================
// 平台抽象：动态库加载
// ============================================================

#ifdef _WIN32
    #include <windows.h>
    #define COLCRYPTO_API __declspec(dllimport)
    #define COLCRYPTO_CALL __cdecl
    typedef HMODULE ColCryptoHandle;
    #define COLCRYPTO_LOAD(path) LoadLibraryA(path)
    #define COLCRYPTO_SYM(handle, name) GetProcAddress(handle, name)
    #define COLCRYPTO_UNLOAD(handle) FreeLibrary(handle)
#else
    #define COLCRYPTO_API
    #define COLCRYPTO_CALL
    typedef void* ColCryptoHandle;
    #define COLCRYPTO_LOAD(path) dlopen(path, RTLD_LAZY | RTLD_LOCAL)
    #define COLCRYPTO_SYM(handle, name) dlsym(handle, name)
    #define COLCRYPTO_UNLOAD(handle) dlclose(handle)
#endif

// ============================================================
// SymphonyCrypto 核心函数指针类型定义
// 对应 SymphonyCrypto v2.0.0+ 多实例上下文 API
// ============================================================

// 不透明上下文句柄（SymphonyCrypto 内部定义）
typedef struct SymCryptoCtx SymCryptoCtx;

// 配置结构体（与 SymphonyCrypto.h SymCryptoConfig 保持一致）
typedef struct {
    int mode;                    // 加密算法模式
    int keyMode;                 // 密钥模式: 0/1/2/3
    const char* publicKeyPEM;    // 公钥 PEM
    const char* privateKeyPEM;   // 私钥 PEM
    const char* storageDir;      // 密钥存储目录
    const char* password;        // 私钥密码
    const char* aesKey;          // 对称密钥（模式0）
    int aesKeyLen;               // 密钥长度
    int encodeType;              // 编码方式
    size_t bufferSize;           // 缓冲区大小
    int pbkdf2Iterations;        // PBKDF2 迭代次数
    int keyVersion;              // 密钥版本
    int maxFailedAttempts;       // 最大失败次数
    int fileIOMode;              // 文件 IO 模式
} SymCryptoConfig;

// 核心函数指针类型
typedef SymCryptoCtx* (*PFN_sym_crypto_ctx_create)(const void* cfg);
typedef void        (*PFN_sym_crypto_ctx_destroy)(void* ctx);
typedef char*       (*PFN_sym_crypto_encrypt)(void* ctx, const char* plain);
typedef char*       (*PFN_sym_crypto_decrypt)(void* ctx, const char* cipher);
typedef char*       (*PFN_sym_crypto_hmac)(void* ctx, const unsigned char* data, int len,
                                           const unsigned char* key, int keyLen, int algo);
typedef void        (*PFN_sym_crypto_free_string)(char* str);
typedef const char* (*PFN_sym_crypto_last_error)(void* ctx);
typedef const char* (*PFN_sym_crypto_version)(void* ctx);

// ============================================================
// 列加密适配器上下文
// ============================================================

typedef struct ColCryptoAdapter {
    // SymphonyCrypto.dll 句柄
    void* handle;
    
    // 核心函数指针
    void* p_ctx_create;
    void* p_ctx_destroy;
    void* p_encrypt;
    void* p_decrypt;
    void* p_hmac;
    void* p_free_string;
    void* p_last_error;
    void* p_version;
    
    // 内部 SymphonyCrypto 上下文
    void* crypto_ctx;
    
    // 配置缓存
    int key_mode;
    char* table_name;
    char* column_name;

    // 上下文绑定派生密钥（key_mode=0 时由 aesKey + table + column 派生）
    unsigned char context_key[32];
    int has_context_key;
    // HMAC 索引密钥（由 aesKey 派生；legacy 模式为域分离哈希）
    unsigned char hmac_key[32];
    int has_hmac_key;
} ColCryptoAdapter;

// 完整适配器创建参数（对应 SymCryptoConfig 各字段）
typedef struct {
    const char* table;
    const char* column;
    int key_mode;                // 0/1/2/3
    const char* aesKey;          // key_mode=0 原始对称密钥
    int aesKeyLen;
    int mode;                    // 算法模式 0=AES-GCM 1=AES-CBC 2=SM4-GCM 3=SM4-CBC
    int encode_type;             // 0=Base64 1=Hex
    int key_version;
    int max_failed_attempts;
    int pbkdf2_iterations;
    const char* pub_pem;
    const char* priv_pem;
    const char* storage_dir;
    const char* password;
} ColCryptoAdapterCfg;

// ============================================================
// 对外 API（供 SymphonySQLite 内部调用）
// ============================================================

#ifdef __cplusplus
extern "C" {
#endif

// 创建/销毁适配器
// dll_path: SymphonyCrypto.dll 路径（NULL 则自动查找）
// 返回 0 成功，<0 失败（错误码见下方）
int col_crypto_adapter_create(const char* dll_path,
                              const char* table, const char* column,
                              int key_mode, const char* pub_pem, const char* priv_pem,
                              const char* storage_dir, const char* password,
                              void** out_adapter);

// 全参数创建（将完整 SymCryptoConfig 传入 sym_crypto_ctx_create）
int col_crypto_adapter_create_cfg(const char* dll_path,
                                  const ColCryptoAdapterCfg* cfg,
                                  void** out_adapter);

void col_crypto_adapter_destroy(void* adapter);

// 当前已加载的适配器数量（0 表示 SymphonyCrypto 未被加载/使用）
int col_crypto_loaded(void);

// 核心加解密操作
char* col_crypto_encrypt(void* adapter, const char* plaintext);
char* col_crypto_decrypt(void* adapter, const char* ciphertext_b64);

// HMAC 索引（用于等值查询索引列）
char* col_crypto_hmac(void* adapter, const char* plaintext);

// 错误/版本查询
const char* col_crypto_last_error(void* adapter);
const char* col_crypto_version(void* adapter);

// 错误码定义
enum {
    COLCRYPTO_OK = 0,
    COLCRYPTO_ERR_DLL_NOT_FOUND = -1,      // DLL 未找到
    COLCRYPTO_ERR_DLL_LOAD_FAILED = -2,    // DLL 加载失败
    COLCRYPTO_ERR_SYM_MISSING = -2,        // 关键符号缺失
    COLCRYPTO_ERR_VERSION_MISMATCH = -3,   // 版本不兼容（要求 ≥2.0.0）
    COLCRYPTO_ERR_ADAPTER_CREATE = -4,     // 适配器创建失败
    COLCRYPTO_ERR_ENCRYPT_FAILED = -5,     // 加密失败
    COLCRYPTO_ERR_DECRYPT_FAILED = -6,     // 解密失败
    COLCRYPTO_ERR_HMAC_FAILED = -7,        // HMAC 计算失败
    COLCRYPTO_ERR_INVALID_ADAPTER = -8,    // 无效适配器
    COLCRYPTO_ERR_INVALID_PARAM = -9       // 无效参数
};

#ifdef __cplusplus
}
#endif

#endif // SYMPHONYSQLITE_COLCRYPTO_ADAPTER_H