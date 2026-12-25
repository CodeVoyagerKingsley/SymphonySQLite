//
// Created by Kingsley on 2026/6/21.
//

#ifndef SYMPHONYSQLITE_BUILTIN_KEYS_LOADER_H
#define SYMPHONYSQLITE_BUILTIN_KEYS_LOADER_H

#include <string>
#include "builtin_keys.h"

// NEVER-018: 编译期拦截占位密钥（RSA-4096 PEM 长度下限）
static_assert(KEY_BLOB_PRIVATE_LEN >= 3000 && KEY_BLOB_PUBLIC_LEN >= 700,
              "Built-in RSA-4096 keys appear to be PLACEHOLDER; run SymphonyKeygen");

inline std::string loadBuiltinPrivateKey() {
    std::string pem;
    pem.reserve(KEY_BLOB_PRIVATE_LEN);
    for (size_t i = 0; i < KEY_BLOB_PRIVATE_LEN; i++) {
        pem += (char)(KEY_BLOB_PRIVATE[i] ^ 0xAA);
    }
    return pem;
}

inline std::string loadBuiltinPublicKey() {
    std::string pem;
    pem.reserve(KEY_BLOB_PUBLIC_LEN);
    for (size_t i = 0; i < KEY_BLOB_PUBLIC_LEN; i++) {
        pem += (char)(KEY_BLOB_PUBLIC[i] ^ 0xAA);
    }
    return pem;
}

#endif
