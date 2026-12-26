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
#endif
int main() {
#ifdef _WIN32
    ConsoleEncodingHelper encodingHelper;
#endif

    printf("Generating RSA-4096 key pair...\n");

    EVP_PKEY* pkey = EVP_PKEY_new();
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);

    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096);
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);

    // 导出私钥到内存
    BIO* privBio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(privBio, pkey, nullptr, nullptr, 0, nullptr, nullptr);

    char* privData = nullptr;
    long privLen = BIO_get_mem_data(privBio, &privData);

    printf("\n// XOR-obfuscated private key (^ 0xAA)\n");
    printf("static const unsigned char KEY_BLOB_PRIVATE[] = {\n    ");
    for (long i = 0; i < privLen; i++) {
        printf("0x%02X", (unsigned char)(privData[i] ^ 0xAA));
        if (i < privLen - 1) printf(", ");
        if ((i + 1) % 12 == 0) printf("\n    ");
    }
    printf("\n};\n");
    printf("static const size_t KEY_BLOB_PRIVATE_LEN = %ld;\n", privLen);
    BIO_free(privBio);

    // 导出公钥到内存
    BIO* pubBio = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(pubBio, pkey);

    char* pubData = nullptr;
    long pubLen = BIO_get_mem_data(pubBio, &pubData);

    printf("\n// XOR-obfuscated public key (^ 0xAA)\n");
    printf("static const unsigned char KEY_BLOB_PUBLIC[] = {\n    ");
    for (long i = 0; i < pubLen; i++) {
        printf("0x%02X", (unsigned char)(pubData[i] ^ 0xAA));
        if (i < pubLen - 1) printf(", ");
        if ((i + 1) % 12 == 0) printf("\n    ");
    }
    printf("\n};\n");
    printf("static const size_t KEY_BLOB_PUBLIC_LEN = %ld;\n", pubLen);
    BIO_free(pubBio);

    EVP_PKEY_free(pkey);

    printf("\n// Copy the arrays above to builtin_keys.h\n");
    return 0;
}