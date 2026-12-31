//
// Created by Kingsley on 2026/5/10.
//
//
// SymphonySQLite 条目缓冲池 - 实现
//

#include "BufferPool.h"
#include "SymphonyInternal.h"
#include "AsyncQueue.h"

#include <memory>

// 异步队列的写任务回调
static int flushCallback(SymphonyDB *db, void *userData) {
    // 使用 std::unique_ptr 托管生命周期，无论中途出错返回还是正常结束，都会自动 delete
    std::unique_ptr<std::vector<std::string>> sqls(static_cast<std::vector<std::string> *>(userData));

    for (const auto &sql : *sqls) {
        char *errMsg = nullptr;
        int rc = sqlite3_exec(db->handle, sql.c_str(), nullptr, nullptr, &errMsg);
        if (errMsg) {
            sqlite3_free(errMsg);
        }
        if (rc != SQLITE_OK) {
            return -1; // 触发错误返回时，unique_ptr 会自动安全释放内存
        }
    }
    return 0;
}

BufferPool::BufferPool(SymphonyDB *owner, int maxSize)
    : db_(owner), maxSize_(maxSize > 0 ? maxSize : DEFAULT_MAX), pendingCount_(0) {
    buffer_.reserve(maxSize_.load());
}

BufferPool::~BufferPool() {
    flush();
}

bool BufferPool::write(const char *sql) {
    if (!sql)
        return false;
    return write(std::string(sql));
}

bool BufferPool::write(const std::string &sql) {
    if (!db_)
        return false;

    std::lock_guard<std::mutex> lock(mutex_);
    buffer_.push_back(sql);
    pendingCount_.store((int)buffer_.size());

    if (buffer_.size() >= (size_t)maxSize_.load()) {
        if (buffer_.empty())
            return true;
        auto batch = std::make_unique<std::vector<std::string>>(std::move(buffer_));
        buffer_.clear();
        buffer_.reserve(maxSize_.load());
        pendingCount_.store(0);

        if (!db_->asyncQueue) {
            return false;
        }
        if (!db_->asyncQueue->submit(flushCallback, batch.get())) {
            return false;
        }
        batch.release();
        return true;
    }
    return true;
}

bool BufferPool::write(std::string &&sql) {
    if (!db_)
        return false;

    std::lock_guard<std::mutex> lock(mutex_);
    buffer_.push_back(std::move(sql)); // 核心优化：直接移动，零堆内存重新分配和字符拷贝
    pendingCount_.store((int)buffer_.size());

    if (buffer_.size() >= (size_t)maxSize_.load()) {
        if (buffer_.empty())
            return true;
        auto batch = std::make_unique<std::vector<std::string>>(std::move(buffer_));
        buffer_.clear();
        buffer_.reserve(maxSize_.load());
        pendingCount_.store(0);

        if (!db_->asyncQueue) {
            return false;
        }
        if (!db_->asyncQueue->submit(flushCallback, batch.get())) {
            return false;
        }
        batch.release();
        return true;
    }
    return true;
}

bool BufferPool::flush() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (buffer_.empty())
        return true;

    auto batch = std::make_unique<std::vector<std::string>>(std::move(buffer_));
    buffer_.clear();
    buffer_.reserve(maxSize_.load());
    pendingCount_.store(0);

    if (!db_->asyncQueue) {
        return false;
    }
    if (!db_->asyncQueue->submit(flushCallback, batch.get())) {
        return false;
    }
    batch.release();
    return true;
}