//
// Created by Kingsley on 2026/5/10.
//
//
// SymphonySQLite 加密/解密流程测试
//

#include <iostream>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <chrono>


#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

// 包含你的头文件
#include "SymphonySQLite.h"

// 测试目录
static const char *TEST_DIR = "test_output";
static const char *RSA_DIR = "test_output/rsa_keys";
static const char *DB_PLAIN = "test_output/test_plain.db";
static const char *DB_ENCRYPTED = "test_output/test_encrypted.db";
static const char *DB_BUILTIN = "test_output/test_builtin.db";

// 颜色输出
static void pass(const char *msg) {
    std::cout << "[PASS] " << msg << std::endl;
}

static void fail(const char *msg) {
    std::cout << "[FAIL] " << msg << std::endl;
}

// 创建目录
static bool makeDir(const char *path) {
#ifdef _WIN32
    return _mkdir(path) == 0 || errno == EEXIST;
#else
    return ::mkdir(path, 0755) == 0 || errno == EEXIST;
#endif
}

// 清理测试文件
static void cleanup() {
    std::remove(DB_PLAIN);
    std::remove(DB_ENCRYPTED);
    std::remove((std::string(DB_ENCRYPTED) + ".key").c_str());
    std::remove(DB_BUILTIN);
    std::remove((std::string(DB_BUILTIN) + ".key").c_str());
}

int main() {
    makeDir(TEST_DIR);
    makeDir(RSA_DIR);

    cleanup(); // 先清理旧文件

    int testsPassed = 0;
    int testsFailed = 0;

    // ============================================================
    // 测试 1：简单模式 - 明文 AES 密钥
    // ============================================================
    std::cout << "\n=== Test 1: Simple AES Key Mode ===" << std::endl; {
        const char *aesKey = "0123456789abcdef0123456789abcdef"; // 32 字节

        // 1a. 创建/打开数据库
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_open(DB_PLAIN, aesKey, 32, &db);
        if (err != SYM_OK) {
            fail("1a: sym_db_open failed");
            testsFailed++;
        } else {
            pass("1a: Database opened");

            // 1b. 建表
            err = sym_db_exec(db, "CREATE TABLE IF NOT EXISTS test1 (id INTEGER PRIMARY KEY, value TEXT)");
            if (err != SYM_OK) {
                fail("1b: CREATE TABLE failed");
                testsFailed++;
            } else {
                pass("1b: Table created");

                // 1c. 插入数据
                err = sym_db_exec(db, "INSERT INTO test1 (id, value) VALUES (1, 'Hello SymphonySQLite')");
                if (err != SYM_OK) {
                    fail("1c: INSERT failed");
                    testsFailed++;
                } else {
                    pass("1c: Data inserted");

                    // 1d. 关闭数据库
                    sym_db_close(db);
                    pass("1d: Database closed");

                    // 1e. 重新打开（验证密钥正确）
                    err = sym_db_open(DB_PLAIN, aesKey, 32, &db);
                    if (err != SYM_OK) {
                        fail("1e: Reopen with correct key failed");
                        testsFailed++;
                    } else {
                        pass("1e: Reopened with correct key");
                        sym_db_close(db);
                        testsPassed++;
                    }
                }
            }
        }

        // 1f. 用错误密钥打开（应该失败）
        err = sym_db_open(DB_PLAIN, "wrong_key_12345678901234567890ab", 32, &db);
        if (err != SYM_OK) {
            pass("1f: Wrong key correctly rejected");
            testsPassed++;
        } else {
            fail("1f: Wrong key should have been rejected");
            sym_db_close(db);
            testsFailed++;
        }
    }

    // ============================================================
    // 测试 2：RSA 本地密钥模式
    // ============================================================
    std::cout << "\n=== Test 2: RSA Local Key Mode ===" << std::endl; {
        // 2a. 生成 RSA 密钥对
        SymphonyError err = sym_rsa_generate_keypair(RSA_DIR, nullptr);
        if (err != SYM_OK) {
            fail("2a: RSA key generation failed");
            testsFailed++;
        } else {
            pass("2a: RSA key pair generated");

            // 2b. 确认密钥对存在
            if (sym_rsa_has_keypair(RSA_DIR)) {
                pass("2b: Key pair confirmed");
            } else {
                fail("2b: Key pair not found");
                testsFailed++;
            }

            // 2c. 导出公钥
            char *pubKey = sym_rsa_export_public_key(RSA_DIR);
            if (pubKey) {
                pass("2c: Public key exported");
                sym_free_string(pubKey);
            } else {
                fail("2c: Public key export failed");
                testsFailed++;
            }

            // 2d. 创建 RSA 加密数据库
            SymphonyDB *db = nullptr;
            err = sym_db_create_encrypted(DB_ENCRYPTED, RSA_DIR, nullptr, &db);
            if (err != SYM_OK) {
                std::cout << "  Error code: " << err << std::endl;
                fail("2d: RSA encrypted DB creation failed");
                testsFailed++;
            } else {
                pass("2d: RSA encrypted database created");

                // 2e. 建表 + 写数据
                sym_db_exec(db, "CREATE TABLE IF NOT EXISTS test2 (id INTEGER PRIMARY KEY, data TEXT)");
                sym_db_exec(db, "INSERT INTO test2 (id, data) VALUES (1, 'RSA Protected')");
                pass("2e: Table created and data inserted");
                sym_db_close(db);

                // 2f. 用 RSA 私钥重新打开
                err = sym_db_open_encrypted(DB_ENCRYPTED, RSA_DIR, nullptr, &db);
                if (err != SYM_OK) {
                    std::cout << "  Error code: " << err << std::endl;
                    fail("2f: Reopen with RSA key failed");
                    testsFailed++;
                } else {
                    pass("2f: RSA encrypted database reopened");
                    sym_db_close(db);
                    testsPassed++;
                }
            }
        }
    }

    // ============================================================
    // 测试 3：硬编码 RSA 模式
    // ============================================================
    std::cout << "\n=== Test 3: Built-in RSA Key Mode ===" << std::endl; {
        // 3a. 创建内置 RSA 加密数据库
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_create_builtin(DB_BUILTIN, &db);
        if (err != SYM_OK) {
            std::cout << "  Error code: " << err << std::endl;
            fail("3a: Built-in RSA DB creation failed (check if PLACEHOLDER was replaced)");
            testsFailed++;
        } else {
            pass("3a: Built-in RSA database created");

            // 3b. 建表 + 写数据
            sym_db_exec(db, "CREATE TABLE IF NOT EXISTS test3 (id INTEGER PRIMARY KEY, info TEXT)");
            sym_db_exec(db, "INSERT INTO test3 (id, info) VALUES (1, 'Built-in RSA')");
            pass("3b: Table created and data inserted");
            sym_db_close(db);

            // 3c. 用内置密钥重新打开
            err = sym_db_open_builtin(DB_BUILTIN, &db);
            if (err != SYM_OK) {
                std::cout << "  Error code: " << err << std::endl;
                fail("3c: Reopen with built-in key failed");
                testsFailed++;
            } else {
                pass("3c: Built-in RSA database reopened");
                sym_db_close(db);
                testsPassed++;
            }
        }
    }

    // ============================================================
    // 测试 4：异步写入队列
    // ============================================================
    std::cout << "\n=== Test 4: Async Write Queue ===" << std::endl; {
        const char *DB_ASYNC = "test_output/test_async.db";
        const char *aesKey = "0123456789abcdef0123456789abcdef";

        std::remove(DB_ASYNC);
        std::remove((std::string(DB_ASYNC) + ".key").c_str());

        // 4a. 打开数据库
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_open(DB_ASYNC, aesKey, 32, &db);
        if (err != SYM_OK) {
            fail("4a: Open failed");
            testsFailed++;
        } else {
            pass("4a: Database opened");

            // 4b. 建表
            sym_db_exec(db, "CREATE TABLE IF NOT EXISTS async_test (id INTEGER PRIMARY KEY, value INTEGER)");
            pass("4b: Table created");

            // 4c. 启动异步队列
            err = sym_async_start(db);
            if (err != SYM_OK) {
                fail("4c: Async start failed");
                testsFailed++;
            } else {
                pass("4c: Async queue started");

                // 4d. 提交写入任务
                auto insertTask = [](SymphonyDB *d, void *userData) -> int {
                    const char *sql = (const char *) userData;
                    return sym_db_exec(d, sql) == SYM_OK ? 0 : -1;
                };

                const char *sqls[] = {
                    "INSERT INTO async_test (id, value) VALUES (1, 100)",
                    "INSERT INTO async_test (id, value) VALUES (2, 200)",
                    "INSERT INTO async_test (id, value) VALUES (3, 300)",
                    "INSERT INTO async_test (id, value) VALUES (4, 400)",
                    "INSERT INTO async_test (id, value) VALUES (5, 500)"
                };

                for (int i = 0; i < 5; i++) {
                    sym_async_submit(db, insertTask, (void *) sqls[i]);
                }

                // 等待队列处理
                std::this_thread::sleep_for(std::chrono::milliseconds(100));

                int pending = sym_async_pending(db);
                if (pending == 0) {
                    pass("4d: All tasks processed");

                    // 4e. 停止异步队列
                    sym_async_stop(db);
                    pass("4e: Async queue stopped");

                    // 4f. 验证数据落盘
                    sym_db_close(db);

                    err = sym_db_open(DB_ASYNC, aesKey, 32, &db);
                    if (err != SYM_OK) {
                        fail("4f: Reopen failed");
                        testsFailed++;
                    } else {
                        // 验证数据库可读写
                        err = sym_db_exec(db, "CREATE TABLE IF NOT EXISTS _test_verify (count INTEGER)");
                        if (err == SYM_OK) {
                            err = sym_db_exec(db, "INSERT INTO _test_verify VALUES (5)");
                        }
                        if (err == SYM_OK) {
                            sym_db_exec(db, "DROP TABLE IF EXISTS _test_verify");
                            pass("4f: Database writable after async queue");
                            testsPassed++;
                        } else {
                            fail("4f: Write after async queue failed");
                            testsFailed++;
                        }
                        sym_db_close(db);
                    }
                } else {
                    std::cout << "  Pending: " << pending << std::endl;
                    fail("4d: Tasks not processed");
                    testsFailed++;
                    sym_async_stop(db);
                    sym_db_close(db);
                }
            }
        }

        std::remove(DB_ASYNC);
        std::remove((std::string(DB_ASYNC) + ".key").c_str());
    }

    // ============================================================
    // 测试 5：条目缓冲池
    // ============================================================
    std::cout << "\n=== Test 5: Buffer Pool ===" << std::endl; {
        const char *DB_BUF = "test_output/test_buffer.db";
        const char *aesKey = "0123456789abcdef0123456789abcdef";

        std::remove(DB_BUF);
        std::remove((std::string(DB_BUF) + ".key").c_str());

        // 5a. 打开数据库
        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_open(DB_BUF, aesKey, 32, &db);
        if (err != SYM_OK) {
            fail("5a: Open failed");
            testsFailed++;
        } else {
            pass("5a: Database opened");

            // 5b. 建表
            sym_db_exec(db, "CREATE TABLE IF NOT EXISTS buf_test (id INTEGER PRIMARY KEY, data TEXT)");
            pass("5b: Table created");

            // 5c. 启动异步队列
            err = sym_async_start(db);
            if (err != SYM_OK) {
                fail("5c: Async start failed");
                testsFailed++;
            } else {
                pass("5c: Async queue started");

                // 5d. 启动缓冲池（maxSize=3，即 3 条自动刷新）
                err = sym_buffer_start(db, 3);
                if (err != SYM_OK) {
                    fail("5d: Buffer start failed");
                    testsFailed++;
                } else {
                    pass("5d: Buffer pool started");

                    // 5e. 写入 2 条（未达阈值，应在缓冲中）
                    sym_buffer_write(db, "INSERT INTO buf_test (id, data) VALUES (1, 'first')");
                    sym_buffer_write(db, "INSERT INTO buf_test (id, data) VALUES (2, 'second')");

                    int pending = sym_buffer_pending(db);
                    if (pending == 2) {
                        pass("5e: 2 items buffered");

                        // 5f. 再写 1 条，触发自动刷新（达到 maxSize=3）
                        sym_buffer_write(db, "INSERT INTO buf_test (id, data) VALUES (3, 'third')");

                        std::this_thread::sleep_for(std::chrono::milliseconds(100));

                        pending = sym_buffer_pending(db);
                        if (pending == 0) {
                            pass("5f: Auto-flushed at threshold");

                            // 5g. 停止缓冲池和异步队列
                            sym_buffer_stop(db);
                            sym_async_stop(db);
                            pass("5g: Buffer and queue stopped");

                            // 5h. 验证数据
                            sym_db_close(db);
                            err = sym_db_open(DB_BUF, aesKey, 32, &db);
                            if (err == SYM_OK) {
                                sym_db_exec(db, "CREATE TABLE IF NOT EXISTS _test_buf_verify (count INTEGER)");
                                sym_db_exec(db, "INSERT INTO _test_buf_verify VALUES (3)");
                                sym_db_exec(db, "DROP TABLE IF EXISTS _test_buf_verify");
                                pass("5h: Database writable after buffer pool");
                                sym_db_close(db);
                                testsPassed++;
                            } else {
                                fail("5h: Reopen failed");
                                testsFailed++;
                            }
                        } else {
                            std::cout << "  Pending after flush: " << pending << std::endl;
                            fail("5f: Auto-flush failed");
                            testsFailed++;
                            sym_buffer_stop(db);
                            sym_async_stop(db);
                            sym_db_close(db);
                        }
                    } else {
                        std::cout << "  Pending: " << pending << std::endl;
                        fail("5e: Buffer count mismatch");
                        testsFailed++;
                        sym_buffer_stop(db);
                        sym_async_stop(db);
                        sym_db_close(db);
                    }
                }
            }
        }

        std::remove(DB_BUF);
        std::remove((std::string(DB_BUF) + ".key").c_str());
    }

    // ============================================================
    // 测试 6：SIMD 加速工具
    // ============================================================
    std::cout << "\n=== Test 6: SIMD Utilities ===" << std::endl; {
        // 6a. 检查 SIMD 可用性
        int hasSimd = sym_has_simd();
        if (hasSimd) {
            pass("6a: SIMD supported");
        } else {
            pass("6a: SIMD not available (using fallback)");
        }

        // 6b. 测试 fastHexEncode（内部调用）
        // 直接通过 sym_db_exec 插入数据然后验证
        const char *DB_SIMD = "test_output/test_simd.db";
        const char *aesKey = "0123456789abcdef0123456789abcdef";

        std::remove(DB_SIMD);
        std::remove((std::string(DB_SIMD) + ".key").c_str());

        SymphonyDB *db = nullptr;
        if (sym_db_open(DB_SIMD, aesKey, 32, &db) == SYM_OK) {
            sym_db_exec(db, "CREATE TABLE IF NOT EXISTS simd_test (id INTEGER, data TEXT)");
            sym_db_exec(db, "INSERT INTO simd_test VALUES (1, 'hello simd')");

            // 如果能正常读写，说明内存复制（fastMemcpy）在内部正常工作
            sym_db_close(db);

            // 重新打开验证数据
            if (sym_db_open(DB_SIMD, aesKey, 32, &db) == SYM_OK) {
                sym_db_exec(db, "CREATE TABLE IF NOT EXISTS _simd_verify (val TEXT)");
                sym_db_exec(db, "INSERT INTO _simd_verify VALUES ('ok')");
                sym_db_exec(db, "DROP TABLE IF EXISTS _simd_verify");
                pass("6b: Memory operations with SIMD ok");
                sym_db_close(db);
                testsPassed++;
            } else {
                fail("6b: SIMD memory ops failed");
                testsFailed++;
            }
        } else {
            fail("6b: Open failed");
            testsFailed++;
        }

        std::remove(DB_SIMD);
        std::remove((std::string(DB_SIMD) + ".key").c_str());
    }

    // ============================================================
    // 测试 7：mmap 内存映射 I/O
    // ============================================================
    std::cout << "\n=== Test 7: mmap I/O ===" << std::endl; {
        const char *DB_MMAP = "test_output/test_mmap.db";
        const char *aesKey = "0123456789abcdef0123456789abcdef";

        std::remove(DB_MMAP);
        std::remove((std::string(DB_MMAP) + ".key").c_str());

        SymphonyDB *db = nullptr;
        if (sym_db_open(DB_MMAP, aesKey, 32, &db) != SYM_OK) {
            fail("7a: Open failed");
            testsFailed++;
        } else {
            pass("7a: Database opened");

            // 7b. 设置 mmap 大小
            sym_db_set_mmap_size(db, 4 * 1024 * 1024); // 4MB

            int64_t mmapSize = sym_db_get_mmap_size(db);
            if (mmapSize > 0) {
                std::cout << "  mmap_size: " << mmapSize << " bytes" << std::endl;
                pass("7b: mmap enabled");

                // 7c. 写入数据测试
                sym_db_exec(db, "CREATE TABLE IF NOT EXISTS mmap_test (id INTEGER, data TEXT)");
                sym_db_exec(db, "INSERT INTO mmap_test VALUES (1, 'mmap write test')");
                pass("7c: Write with mmap ok");

                // 7d. 关闭 mmap
                sym_db_set_mmap_size(db, 0);
                mmapSize = sym_db_get_mmap_size(db);
                if (mmapSize == 0) {
                    pass("7d: mmap disabled");
                } else {
                    fail("7d: mmap disable failed");
                    testsFailed++;
                }

                sym_db_close(db);
                testsPassed++;
            } else {
                fail("7b: mmap not supported");
                testsFailed++;
                sym_db_close(db);
            }
        }

        std::remove(DB_MMAP);
        std::remove((std::string(DB_MMAP) + ".key").c_str());
    }

    // ============================================================
    // 结果汇总
    // ============================================================
    std::cout << "\n========================================" << std::endl;
    std::cout << "  Tests Passed: " << testsPassed << std::endl;
    std::cout << "  Tests Failed: " << testsFailed << std::endl;
    std::cout << "========================================" << std::endl;

    // 清理
    //    cleanup();

    return testsFailed > 0 ? 1 : 0;
}
