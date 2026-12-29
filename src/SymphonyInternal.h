//
// SymphonySQLite 内部共享头文件
//

#ifndef SYMPHONYSQLITE_INTERNAL_H
#define SYMPHONYSQLITE_INTERNAL_H

#include <string>
#include <vector>
#include <utility>
#include <mutex>
#include <atomic>
#include <thread>
#include <memory>

#include "SymphonySQLite.h"

extern "C" {
#include "sqlite3mc_amalgamation.h"
}

class AsyncWriteQueue;
class BufferPool;

// 页级加密 cipher（内部状态，不进入公共 ABI）
enum SymPageCipher {
    SYM_PAGE_CIPHER_UNKNOWN = 0,
    SYM_PAGE_CIPHER_LEGACY_CHACHA20 = 1, // 旧默认 ChaCha20-Poly1305（保持可读）
    SYM_PAGE_CIPHER_AES256_GCM_SIV = 2   // 新默认 AES-256-GCM-SIV (RFC 8452)
};

struct ReaderContext {
    sqlite3 *handle;
    std::thread thread;
    std::atomic<bool> running{false};
    std::atomic<int> progressCurrentRow{0};
    std::atomic<int> progressTotalRows{-1};
    std::atomic<int> progressFinished{0};
    std::atomic<int> progressErrorCode{0};
    void *resultHandle;
    std::mutex mutex;

    ReaderContext() : handle(nullptr), resultHandle(nullptr) {}
};

struct SymphonyDB {
    sqlite3 *handle;
    std::string lastError;
    int lastErrorCode = 0;
    std::mutex mutex;
    std::string filePath;
    AsyncWriteQueue *asyncQueue;
    BufferPool *bufferPool;
    std::shared_ptr<ReaderContext> reader;

    int keyMode;
    SymEncryptMode encryptMode;
    int pageCipher;
    std::string storageDir;
    std::string aesKeyPlain;
    std::string externalPrivateKeyPEM;
    // key_mode=4 主密码模式：KEK 与 DEK_sym 原始字节（锁定/销毁时必须清零）
    std::string kek;
    std::string symDek;
    std::string kdfSalt;
    unsigned int kdfIterations = 0;
    int symKeyVersion = 0;
    std::vector<std::pair<int, std::string>> symKeyRing; // version -> raw DEK_sym
    bool locked = false;
    SymphonyDB()
        : handle(nullptr), asyncQueue(nullptr), bufferPool(nullptr), reader(nullptr), keyMode(-1),
          encryptMode(SYM_MODE_WHOLE_DB), pageCipher(SYM_PAGE_CIPHER_UNKNOWN) {}
};

// 内部函数声明（不暴露于公共 C ABI）
bool openReaderConnection(SymphonyDB *db);

#endif