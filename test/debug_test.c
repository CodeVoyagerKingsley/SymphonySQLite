#include "SymColCrypto.h"
#include <stdio.h>

int main() {
    printf("Testing SymphonySQLite Column Crypto...\n");
    
    SymColCrypto* ctx = sym_col_crypto_create("test_table", "test_col",
                                              2, NULL, NULL, NULL, NULL);
    if (!ctx) {
        printf("FAIL: Failed to create context\n");
        return 1;
    }
    printf("[PASS] Context created successfully\n");
    
    // Test encryption
    char* ciphertext = sym_col_encrypt(ctx, "test");
    if (!ciphertext) {
        printf("FAIL: Encryption returned NULL\n");
        const char* err = sym_col_crypto_last_error(ctx);
        printf("Error: %s\n", err);
        return 1;
    }
    printf("[PASS] Encryption successful: %s\n", ciphertext);
    
    // Test decryption
    char* decrypted = sym_col_decrypt(ctx, ciphertext);
    if (!decrypted) {
        printf("FAIL: Decryption failed\n");
        return 1;
    }
    printf("[PASS] Decryption successful: %s\n", decrypted);
    
    sym_col_crypto_free_string(ciphertext);
    sym_col_crypto_destroy(ctx);
    printf("SUCCESS\n");
    return 0;
}