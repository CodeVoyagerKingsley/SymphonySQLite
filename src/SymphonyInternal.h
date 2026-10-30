//
// SymphonySQLite 内部共享头文件
//

#ifndef SYMPHONYSQLITE_INTERNAL_H
#define SYMPHONYSQLITE_INTERNAL_H

#include <string>
#include <mutex>
#include <atomic>
#include <thread>

extern "C" {
#include "sqlite3mc_amalgamation.h"
}

class AsyncWriteQueue;
class BufferPool;

struct ReaderContext {
    sqlite3* handle;
    std::thread thread;
    std::atomic<bool> running{false};
    int progressCurrentRow;
    int progressTotalRows;
    int progressFinished;
    int progressErrorCode;
    void* resultHandle;
    std::mutex mutex;

    ReaderContext() : handle(nullptr),
                      progressCurrentRow(0), progressTotalRows(-1),
                      progressFinished(0), progressErrorCode(0),
                      resultHandle(nullptr) {}
};

struct SymphonyDB {
    sqlite3* handle;
    std::string lastError;
    std::mutex mutex;
    std::string filePath;
    AsyncWriteQueue* asyncQueue;
    BufferPool* bufferPool;
    ReaderContext* reader;

    int keyMode;
    std::string storageDir;
    std::string aesKeyPlain;
    std::string externalPrivateKeyPEM;
    SymphonyDB() : handle(nullptr), asyncQueue(nullptr), bufferPool(nullptr),
                   reader(nullptr), keyMode(-1) {}
};

#endif