//
// Created by Kingsley on 2026/6/17.
//

//
// SymphonySQLite 异步写入队列 - 内部头文件
//

#ifndef SYMPHONYSQLITE_ASYNCQUEUE_H
#define SYMPHONYSQLITE_ASYNCQUEUE_H

#include <atomic>
#include <thread>
#include <vector>
#include <functional>

#include "concurrentqueue.h"

// 写任务
struct WriteTask {
    int (*callback)(struct SymphonyDB* db, void* userData);
    void* userData;
};

// 异步队列管理器
class AsyncWriteQueue {
public:
    explicit AsyncWriteQueue(struct SymphonyDB* owner);
    ~AsyncWriteQueue();

    // 启动 Writer 线程
    bool start();

    // 提交任务（非阻塞）
    bool submit(int (*callback)(struct SymphonyDB*, void*), void* userData);

    // 停止（等待所有任务完成）
    void stop();

    // 待处理任务数
    int pending() const { return pendingCount_.load(); }

private:
    void writerLoop();
    void executeBatch(WriteTask* items, size_t count);

    struct SymphonyDB* db_;
    moodycamel::ConcurrentQueue<WriteTask> queue_;
    std::atomic<int> pendingCount_{0};
    std::thread writerThread_;
    std::atomic<bool> running_{false};

    static constexpr int BATCH_SIZE = 32;      // 每次批量取出的最大任务数
    static constexpr size_t QUEUE_CAPACITY = 1024; // 队列容量
};

#endif // SYMPHONYSQLITE_ASYNCQUEUE_H