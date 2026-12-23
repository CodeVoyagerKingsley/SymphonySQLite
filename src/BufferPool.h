//
// Created by Kingsley on 2026/6/17.
//

//
// SymphonySQLite 条目缓冲池 - 内部头文件
//

#ifndef SYMPHONYSQLITE_BUFFERPOOL_H
#define SYMPHONYSQLITE_BUFFERPOOL_H

#include <vector>
#include <string>
#include <mutex>
#include <atomic>

struct SymphonyDB;

class BufferPool {
public:
    explicit BufferPool(SymphonyDB* owner, int maxSize);
    ~BufferPool();

    // 写入一条 SQL（支持重载与移动语义，减少拷贝）
    bool write(const char* sql);
    bool write(const std::string& sql);
    bool write(std::string&& sql);

    // 强制刷新
    bool flush();

    // 获取当前缓冲条目数
    int pending() const { return pendingCount_.load(); }

    // 设置最大缓冲大小
    void setMaxSize(int size) { maxSize_.store(size); }

private:
    SymphonyDB* db_;
    std::vector<std::string> buffer_;
    std::mutex mutex_;
    std::atomic<int> maxSize_;
    std::atomic<int> pendingCount_;

    static constexpr int DEFAULT_MAX = 64;  // 默认最大缓冲条目数
};

#endif // SYMPHONYSQLITE_BUFFERPOOL_H
