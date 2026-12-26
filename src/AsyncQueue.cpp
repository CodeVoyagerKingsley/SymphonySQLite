//
// Created by Kingsley on 2026/5/10.
//
//
// SymphonySQLite 异步写入队列 - 实现
//

#include "AsyncQueue.h"
#include "SymphonySQLite.h"
#include "SymphonyInternal.h"

#include <chrono>

// 需要访问 SymphonyDB 内部
// struct SymphonyDB {
//     sqlite3* handle;
//     std::string lastError;
//     std::mutex mutex;
//     std::string filePath;
//     AsyncWriteQueue* asyncQueue;
//
//     SymphonyDB() : handle(nullptr), asyncQueue(nullptr) {}
// };

AsyncWriteQueue::AsyncWriteQueue(SymphonyDB* owner)
    : db_(owner) {
}

AsyncWriteQueue::~AsyncWriteQueue() {
    stop();
}

bool AsyncWriteQueue::start() {
    if (running_.load()) return false;
    running_.store(true);
    writerThread_ = std::thread(&AsyncWriteQueue::writerLoop, this);
    return true;
}

bool AsyncWriteQueue::submit(int (*callback)(SymphonyDB*, void*), void* userData) {
    if (!running_.load()) return false;

    WriteTask task;
    task.callback = callback;
    task.userData = userData;

    if (queue_.enqueue(task)) {
        pendingCount_.fetch_add(1);
        return true;
    }
    return false; // 队列满
}

void AsyncWriteQueue::stop() {
    running_.store(false);
    if (writerThread_.joinable()) {
        writerThread_.join();
    }
}

// BEGIN IMMEDIATE 带重试；多次失败时降级为无事务逐条执行，绝不静默丢弃任务
// db_->mutex 与 sym_db_backup 共用：确保备份不会在未提交批次的中途读取源连接
void AsyncWriteQueue::executeBatch(WriteTask* items, size_t count) {
    std::lock_guard<std::mutex> dbLock(db_->mutex);
    bool txnOk = false;
    for (int attempt = 0; attempt < 50 && !txnOk; attempt++) {
        char* errMsg = nullptr;
        int rc = sqlite3_exec(db_->handle, "BEGIN IMMEDIATE", nullptr, nullptr, &errMsg);
        if (rc == SQLITE_OK && !errMsg) {
            txnOk = true;
            break;
        }
        if (errMsg) sqlite3_free(errMsg);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    if (!txnOk) {
        // 兜底：事务不可用时逐条自动提交执行，保证任务不丢
        for (size_t i = 0; i < count; i++) {
            items[i].callback(db_, items[i].userData);
        }
        pendingCount_.fetch_sub((int)count);
        return;
    }

    bool commitOk = true;
    for (size_t i = 0; i < count; i++) {
        if (items[i].callback(db_, items[i].userData) != 0) {
            commitOk = false;
            break;
        }
    }

    if (commitOk) {
        sqlite3_exec(db_->handle, "COMMIT", nullptr, nullptr, nullptr);
    } else {
        sqlite3_exec(db_->handle, "ROLLBACK", nullptr, nullptr, nullptr);
    }

    pendingCount_.fetch_sub((int)count);
}

void AsyncWriteQueue::writerLoop() {
    while (running_.load()) {
        WriteTask items[BATCH_SIZE];
        size_t count = queue_.try_dequeue_bulk(items, BATCH_SIZE);

        if (count == 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            continue;
        }

        executeBatch(items, count);
    }

    // 排空剩余（加固版：具备与主循环一致的事务与错误保护）
    WriteTask remaining[BATCH_SIZE];
    size_t n;
    while ((n = queue_.try_dequeue_bulk(remaining, BATCH_SIZE)) > 0) {
        executeBatch(remaining, n);
    }
}