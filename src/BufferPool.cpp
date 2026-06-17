//
// Created by Kingsley on 2026/5/10.
//
//
// SymphonySQLite 条目缓冲池 - 实现
//

#include "BufferPool.h"
#include "SymphonyInternal.h"
#include "AsyncQueue.h"

// 异步队列的写任务回调
static int flushCallback(SymphonyDB* db, void* userData) {
    auto* sqls = static_cast<std::vector<std::string>*>(userData);
    for (const auto& sql : *sqls) {
        char* errMsg = nullptr;
        int rc = sqlite3_exec(db->handle, sql.c_str(), nullptr, nullptr, &errMsg);
        if (errMsg) {
            sqlite3_free(errMsg);
        }
        if (rc != SQLITE_OK) {
            return -1;
        }
    }
    delete sqls;
    return 0;
}

BufferPool::BufferPool(SymphonyDB* owner, int maxSize)
    : db_(owner), maxSize_(maxSize > 0 ? maxSize : DEFAULT_MAX), pendingCount_(0) {
    buffer_.reserve(maxSize_.load());
}

BufferPool::~BufferPool() {
    flush();
}

bool BufferPool::write(const char* sql) {
    if (!sql || !db_) return false;

    std::lock_guard<std::mutex> lock(mutex_);
    buffer_.push_back(sql);
    pendingCount_.store((int)buffer_.size());

    if (buffer_.size() >= (size_t)maxSize_.load()) {
        // 内部刷新，不重复加锁
        if (buffer_.empty()) return true;
        auto* batch = new std::vector<std::string>(std::move(buffer_));
        buffer_.clear();
        buffer_.reserve(maxSize_.load());
        pendingCount_.store(0);

        if (!db_->asyncQueue) {
            delete batch;
            return false;
        }
        return db_->asyncQueue->submit(flushCallback, batch);
    }
    return true;
}

bool BufferPool::flush() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (buffer_.empty()) return true;

    auto* batch = new std::vector<std::string>(std::move(buffer_));
    buffer_.clear();
    buffer_.reserve(maxSize_.load());
    pendingCount_.store(0);

    if (!db_->asyncQueue) {
        delete batch;
        return false;
    }
    return db_->asyncQueue->submit(flushCallback, batch);
}