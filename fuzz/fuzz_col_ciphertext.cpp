// Fuzz harness: column ciphertext parsing (Base64/Hex, truncation, tamper,
// invalid encoding) through sym_col_decrypt / sym_col_hmac.
// Nightly-only libFuzzer target (BUILD_FUZZERS=ON, Linux Clang + ASan).
#include "SymphonySQLite.h"

#include <cstdint>
#include <cstring>
#include <string>

namespace {

struct ColFuzzEnv {
    SymColCrypto *base64Ctx = nullptr;
    SymColCrypto *hexCtx = nullptr;
    bool ready = false;

    ColFuzzEnv() {
        const unsigned char key[32] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        };
        SymColCryptoConfig cfg = {};
        cfg.table = "users";
        cfg.column = "secret";
        cfg.keyMode = SYM_COL_KEYMODE_PLAIN;
        cfg.aesKey = reinterpret_cast<const char *>(key);
        cfg.aesKeyLen = static_cast<int>(sizeof(key));
        cfg.mode = 0;       // AES-256-GCM
        cfg.encodeType = 0; // Base64
        cfg.keyVersion = 1;
        base64Ctx = sym_col_create_with_config(&cfg);
        cfg.encodeType = 1; // Hex
        hexCtx = sym_col_create_with_config(&cfg);
        ready = base64Ctx && hexCtx;
    }

    ~ColFuzzEnv() {
        if (base64Ctx)
            sym_col_destroy(base64Ctx);
        if (hexCtx)
            sym_col_destroy(hexCtx);
    }
};

ColFuzzEnv &env() {
    static ColFuzzEnv instance;
    return instance;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 8192)
        return 0;
    ColFuzzEnv &e = env();
    if (!e.ready)
        return 0;

    std::string input(reinterpret_cast<const char *>(data), size);
    char *plain = sym_col_decrypt(e.base64Ctx, input.c_str());
    if (plain)
        sym_free_string(plain);
    plain = sym_col_decrypt(e.hexCtx, input.c_str());
    if (plain)
        sym_free_string(plain);

    // HMAC input is plaintext rather than ciphertext, but shares the adapter
    // string ownership path and parsing boundaries.
    char *mac = sym_col_hmac(e.base64Ctx, input.c_str());
    if (mac)
        sym_free_string(mac);
    return 0;
}
