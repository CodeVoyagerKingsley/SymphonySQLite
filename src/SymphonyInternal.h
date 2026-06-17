//
// Created by Kingsley on 2026/6/17.
//

//
// SymphonySQLite 内部共享头文件
//

#ifndef SYMPHONYSQLITE_INTERNAL_H
#define SYMPHONYSQLITE_INTERNAL_H

#include "BufferPool.h"

#include <string>
#include <mutex>

extern "C" {
#include "sqlite3mc_amalgamation.h"
}
class BufferPool;
class AsyncWriteQueue;

struct SymphonyDB {
    sqlite3* handle;
    std::string lastError;
    std::mutex mutex;
    std::string filePath;
    AsyncWriteQueue* asyncQueue;
    BufferPool* bufferPool;

    SymphonyDB() : handle(nullptr), asyncQueue(nullptr), bufferPool(nullptr) {}
};

#endif
