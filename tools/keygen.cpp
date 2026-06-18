//
// Created by Kingsley on 2026/6/17.
//
//
// SymphonySQLite 内置密钥对生成工具
// 编译: cl keygen.cpp /EHsc /I H:/openssl/MSVC2022_Static/include /link H:/openssl/MSVC2022_Static/lib/libcrypto.lib crypt32.lib
//

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <cstdio>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#endif

// Windows 控制台编码处理
class ConsoleEncodingHelper {
private:
    UINT originalOutputCP;
    UINT originalInputCP;

public:
    ConsoleEncodingHelper() {
        originalOutputCP = GetConsoleOutputCP();
        originalInputCP = GetConsoleCP();
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
    }

    ~ConsoleEncodingHelper() {
        SetConsoleOutputCP(originalOutputCP);
        SetConsoleCP(originalInputCP);
    }
};
int main() {
    ConsoleEncodingHelper encodingHelper;
    // 生成 RSA-4096 密钥对
    EVP_PKEY* pkey = EVP_PKEY_new();
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);

    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096);
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);

    // 导出公钥
    BIO* pubBio = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(pubBio, pkey);

    char* pubData = nullptr;
    long pubLen = BIO_get_mem_data(pubBio, &pubData);

    printf("// 内置 RSA-4096 公钥\n");
    printf("static const char* BUILTIN_PUBLIC_KEY =\n");
    printf("    \"");
    for (long i = 0; i < pubLen; i++) {
        if (pubData[i] == '\n') {
            printf("\\n\"\n    \"");
        } else if (pubData[i] == '\r') {
            // 跳过 \r
        } else {
            putchar(pubData[i]);
        }
    }
    printf("\";\n\n");

    BIO_free(pubBio);

    // 导出私钥（无密码保护）
    BIO* privBio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(privBio, pkey, nullptr, nullptr, 0, nullptr, nullptr);

    char* privData = nullptr;
    long privLen = BIO_get_mem_data(privBio, &privData);

    printf("// 内置 RSA-4096 私钥\n");
    printf("static const char* BUILTIN_PRIVATE_KEY =\n");
    printf("    \"");
    for (long i = 0; i < privLen; i++) {
        if (privData[i] == '\n') {
            printf("\\n\"\n    \"");
        } else if (privData[i] == '\r') {
            // 跳过 \r
        } else {
            putchar(privData[i]);
        }
    }
    printf("\";\n");

    BIO_free(privBio);
    EVP_PKEY_free(pkey);

    printf("\n// 将以上代码复制到 builtin_keys.h 的 BUILTIN 区域，替换 PLACEHOLDER\n");

    return 0;
}