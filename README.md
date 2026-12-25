# SymphonySQLite

高性能 SQLite 二次封装库 — 内置 AES-256 加密、RSA-4096 密钥保护、异步无锁写入、SIMD 加速。

---

## 介绍

SymphonySQLite：一个让 SQLite 拥有企业级加密和超快写入速度的 C/C++ 库。支持 RSA-4096 密钥管理、异步非阻塞写入、SIMD 加速，零配置内置密钥模式让你 5 分钟即可集成加密数据库。专为本地高性能存储场景打造。

### 主要特性

- 🔐 **AES-256-CBC 透明加密** + **RSA-4096 密钥保护**
  - 三种密钥模式：明文 / 本地 PEM / 内置密钥对
  - 支持外部传入 RSA 私钥
- 🛡️ **安全加固** — 密钥内存清零、**XOR 混淆/还原（对称操作，非加密）**：源码编译时混淆内置密钥、运行时混淆 `.key` 文件、`.key` 文件隐藏、路径遍历拦截、错误信息脱敏
- 🔒 **参数绑定** — `sym_db_exec_params` 防 SQL 注入
- ⚡ **异步无锁写入队列** — 非阻塞，28x 性能提升
- 📦 **批量缓冲池** — 自动合并小写入，150x 性能提升
- 📖 **完整 CRUD** — 增删改 + 三种查询（同步回调 / 异步逐条 / 异步批量）
- 📊 **查询进度** — 轮询进度结构体，适配 QML/UI
- 🚀 **SIMD 加速** — SSE4.2 / AVX2
- 🗺️ **mmap 内存映射 I/O** — 可配置
- 🔄 **数据库管理** — 在线备份、密钥更换
- 🧵 **纯 C ABI** — 40+ 个导出函数，任何语言可调用
- ✅ **71 项测试** — 全部通过

### 性能

10000 行写入/查询压测（Windows 10, MSVC 2022, Release /MT）：

| 模式         | 耗时       | 吞吐量      | 对比同步 |
| ------------ | ---------- | ----------- | -------- |
| 同步写入     | ~6000 ms   | 81 KB/s     | 基准     |
| 异步写入     | ~210 ms    | 2.3 MB/s    | 28x      |
| **缓冲写入** | **~40 ms** | **12 MB/s** | **150x** |
| 同步查询     | ~2 ms      | 244 MB/s    | —        |
| 异步逐条     | ~210 ms    | 2.3 MB/s    | —        |
| 批量查询     | ~3 ms      | 163 MB/s    | —        |

---

 ## 软件架构

 本项目采用分层模块化设计，各层职责清晰：

 

 ┌─────────────────────────────────────────────────────────────┐
 │                      公共 API 层                            │
 │                 (SymphonySQLite.h)                         │
 ├─────────────────────────────────────────────────────────────┤
 │                      异步写入层                             │
 │    ┌─────────────────┐      ┌─────────────────────────┐    │
 │    │  AsyncWriteQueue │      │      BufferPool         │    │
 │    │  (非阻塞提交)     │      │  (批量合并写入)          │    │
 │    └─────────────────┘      └─────────────────────────┘    │
 ├─────────────────────────────────────────────────────────────┤
 │                      加密引擎层                             │
 │    ┌─────────────────┐      ┌─────────────────────────┐    │
 │    │  RSA-4096 密钥   │      │    AES-256 透明加密     │    │
 │    │  (本地/内置)     │      │    (sqlite3mc 引擎)     │    │
 │    └─────────────────┘      └─────────────────────────┘    │
 ├─────────────────────────────────────────────────────────────┤
 │                      基础设施层                             │
 │    ┌─────────────────┐      ┌─────────────────────────┐    │
 │    │   SIMD 加速      │      │     Schema 管理          │    │
 │    │ (SSE4.2/AVX2)   │      │  (内置/自定义)           │    │
 │    └─────────────────┘      └─────────────────────────┘    │
 ├─────────────────────────────────────────────────────────────┤
 │                      存储层                                │
 │              (sqlite3mc 加密数据库)                         │
 └─────────────────────────────────────────────────────────────┘

 **核心模块说明：**

 | 模块                | 说明                                                      |
 | ------------------- | --------------------------------------------------------- |
 | **AsyncWriteQueue** | 异步写入队列，非阻塞提交任务，后台 Writer 线程批量执行    |
 | **BufferPool**      | 条目缓冲池，累积 SQL 语句达到阈值后批量提交，减少事务开销 |
 | **加密引擎**        | 支持 AES-256 透明加密 + RSA-4096 非对称密钥管理           |
 | **SIMD 加速**       | 利用 SSE4.2 / AVX2 加速内存复制和 Hex 编码                |
 | **Schema 管理**     | 内置 `_sym_schema_version` 版本管理，支持用户自定义扩展   |

---

 ## 安装教程

 ### 依赖项

 - CMake 3.20+
 - C++20 兼容编译器（MSVC 2022 / GCC 10+ / Clang 10+）
 - OpenSSL 3.1.3+（MSVC 静态库）
 - sqlite3mc（已包含在 `3rdparty/` 中，无需额外下载）

 ### 方式一：使用 CMake 集成（推荐）

 ```cmake
 add_subdirectory(path/to/SymphonySQLite)
 target_link_libraries(your_target PRIVATE SymphonySQLite)
 ```

 

 ### 方式二：直接编译

 bash

 ```
 git clone https://github.com/Kingsley/SymphonySQLite.git
 cd SymphonySQLite
 cmake -B build -G "Visual Studio 17 2022"  # Windows
 cmake -B build                              # Linux/macOS
 cmake --build build --config Release
 ```

 

 ### 方式三：包管理器（后续支持）

 暂未接入，后续将支持 vcpkg / Conan。

------

 ## 使用说明

 ### 快速开始 — 内置密钥模式（零配置）

 c

 ```
 #include "SymphonySQLite.h"
 
 SymphonyDB* db = nullptr;
 sym_db_create_builtin("mydata.db", &db);
 sym_db_exec(db, "CREATE TABLE IF NOT EXISTS t (id INTEGER, data TEXT)");
 sym_db_exec(db, "INSERT INTO t VALUES (1, 'hello')");
 sym_db_close(db);
 ```

 

 ### 异步写入（高吞吐场景）

 c

 ```
 sym_async_start(db);
 
 sym_async_submit(db, [](SymphonyDB* d, void* sql) - int {
     return sym_db_exec(d, (const char*)sql) == SYM_OK ? 0 : -1;
 }, "INSERT INTO t VALUES (1, 'async')");
 
 sym_async_stop(db);
 ```

 

 ### 缓冲池（批量合并写入）

 c

 ```
 sym_async_start(db);
 sym_buffer_start(db, 64);  // 64 条自动刷新
 
 for (int i = 0; i < 100; i++) {
     char sql[256];
     snprintf(sql, sizeof(sql), "INSERT INTO t VALUES (%d, 'buffer')", i);
     sym_buffer_write(db, sql);
 }
 
 sym_buffer_flush(db);
 sym_buffer_stop(db);
 sym_async_stop(db);
 ```

 

 ### 查询（三种模式）

 c

 ```
 // A. 同步查询
 int count = 0;
 sym_db_query(db, "SELECT * FROM t", myCallback, &count, nullptr, nullptr, 0);
 
 // B. 异步逐条（后台线程回调）
 sym_async_start(db);
 sym_async_query(db, "SELECT * FROM t", myCallback, &data, nullptr, nullptr, 100);
 
 // C. 异步批量（返回句柄）
 SymQueryHandle h;
 sym_async_query_batch(db, "SELECT * FROM t", &h, nullptr);
 int rows = sym_query_row_count(h);
 const char* val = sym_query_get(h, 0, 0);
 sym_query_free(h);
 ```

 

 ### RSA 密钥对管理

 c

 ```
 // 生成本地密钥对
 sym_rsa_generate_keypair("./keys", "password");
 
 // 使用本地密钥
 sym_db_create_encrypted("data.db", "./keys", "password", &db);
 sym_db_open_encrypted("data.db", "./keys", "password", &db);
 
 // 导出公钥
 char* pub = sym_rsa_export_public_key("./keys");
 sym_free_string(pub);
 ```

 

 ### 自定义 Schema

 c

 ```
 sym_db_set_schema(
     "CREATE TABLE IF NOT EXISTS my_table (id INTEGER PRIMARY KEY, name TEXT);"
 );
 sym_db_create_builtin("mydata.db", &db);
 ```

 

------

 ## 导出函数

 | 类别     | 函数                                                         |
 | -------- | ------------------------------------------------------------ |
 | 生命周期 | `sym_db_open` `sym_db_close` `sym_db_create_encrypted` `sym_db_open_encrypted` `sym_db_create_builtin` `sym_db_open_builtin` `sym_db_open_builtin_with_key` |
 | SQL 执行 | `sym_db_exec`                                                |
 | 查询     | `sym_db_query` `sym_async_query` `sym_async_query_batch` `sym_query_progress` `sym_query_row_count` `sym_query_col_count` `sym_query_get` `sym_query_col_name` `sym_query_free` |
 | 异步写入 | `sym_async_start` `sym_async_submit` `sym_async_stop` `sym_async_pending` |
 | 缓冲池   | `sym_buffer_start` `sym_buffer_write` `sym_buffer_flush` `sym_buffer_stop` `sym_buffer_pending` |
 | RSA 密钥 | `sym_rsa_generate_keypair` `sym_rsa_has_keypair` `sym_rsa_export_public_key` `sym_free_string` |
 | Schema   | `sym_db_set_schema` `sym_db_get_schema_version`              |
 | mmap     | `sym_db_set_mmap_size` `sym_db_get_mmap_size`                |
 | SIMD     | `sym_has_simd`                                               |
 | 错误     | `sym_db_last_error`                                          |
 | 列级加密 | `sym_col_crypto_create/destroy/encrypt/decrypt/hmac/free_string`, `sym_col_key_generate/rotate/free`, `sym_col_error_string` |
 | 类型化参数绑定 | `sym_db_bind_params`                                         |

------

 ## 安全边界与 SQL 注入防护（审计对齐）

 > 依据 `SymphonySpec/Audit/SQL 注入审计2026-11-02.md` 中适用于 SQLite 的条目加固。

 - **raw 接口信任边界**：`sym_db_exec` 允许执行任意 SQL（DDL/迁移需要），**SQL 文本位严禁拼接用户输入**；所有用户输入必须走 `sym_db_exec_params` 或 `sym_db_bind_params`（TEXT/INT64/DOUBLE/BLOB/NULL 类型化绑定）。
 - **堆叠查询默认禁用**：`sym_db_exec` / `sym_db_exec_params` / `sym_db_bind_params` 均通过 `sqlite3_prepare_v2` + `pzTail` 单语句门禁，`' ; DROP TABLE ...'` 返回 `SYM_ERR_SQL`。
 - **LIKE 通配符转义**：`sym_sql_escape_like(input, '\\')` 转义 `%` / `_` / `\`，返回 `malloc` 串，`sym_free_string` 释放；查询使用 `... LIKE ? ESCAPE '\'`。
 - **错误信息脱敏**：`sym_db_set_error_detail(1)` 开启后 `sym_db_last_error()` 仅返回通用错误码描述，不泄露 SQL/表名/库结构；`sym_db_last_error_code()` 返回 `SymphonyError` 数值（默认级别 0 为详细模式）。

 | 错误码 | 符号 | 含义 |
 |--------|------|------|
 | 0~7 | `SYM_OK` / `SYM_ERR_OPEN` / `KEY` / `ENCRYPT` / `SQL` / `BUSY` / `NOT_FOUND` / `INTERNAL` | 基础错误 |
 | 8 | `SYM_ERR_NOT_SYMPHONY_DB` | `.sym` sidecar 魔数无效 |
 | 9 | `SYM_ERR_VERSION_TOO_NEW` | `.sym` 版本高于当前支持 |
 | 10 | `SYM_ERR_KEY_MISMATCH` | 主密钥校验失败 |
 | 11 | `SYM_ERR_MODE_MISMATCH` | 指定模式与 `.sym` 记录不一致 |
 | 12 | `SYM_ERR_METADATA` | 元数据/HMAC 校验失败 |
 | ≥100 | `SYM_ERR_USER_RESERVED` | 预留用户自定义扩展 |

 ## 参与贡献

 1. Fork 本仓库
 2. 新建 Feat_xxx 分支
 3. 提交代码（遵循项目的代码风格）
 4. 新建 Pull Request

 ## 许可证

 本仓库使用 [AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.html) 开源许可证。

 如需在闭源商业项目中使用，请联系作者获取商业授权。

 ## 作者

 **Kingsley | Kaixin9611**

 - 📧 邮箱：<1312144+KingsleyQi@user.noreply.gitee.com

 ## 联系与支持

 - 商业授权 / 技术支持：同上

------

  如果你觉得这个项目有帮助，欢迎 ⭐ Star 支持一下！
