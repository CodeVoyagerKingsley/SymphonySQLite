> 🌐 Language: [English](README.en.md) | 中文

<p align="center">
  <a href="CHANGELOG.md">
    <img src="https://img.shields.io/badge/SYMPHONY_SQLITE-V2.7.0-007EC6?style=for-the-badge&logo=sqlite&logoColor=white&labelColor=555555" alt="SymphonySQLite v2.7.0">
  </a>
</p>

<p align="center">
  <a href="https://github.com/CodeVoyagerKingsley/SymphonySQLite/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/CodeVoyagerKingsley/SymphonySQLite/ci.yml?branch=master&style=for-the-badge&logo=github&logoColor=white&label=CI&labelColor=333333" alt="CI">
  </a>
  <img src="https://img.shields.io/badge/C%2B%2B-20-success?style=for-the-badge&logo=cplusplus&logoColor=white&labelColor=555555" alt="C++20">
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/LICENSE-AGPL--3.0-dfb317?style=for-the-badge&logo=gnu&logoColor=white&labelColor=555555" alt="License AGPL-3.0">
  </a>
</p>

<p align="center">
  <a href="https://github.com/CodeVoyagerKingsley/SymphonySQLite/actions/workflows/smoke.yml">
    <img src="https://img.shields.io/badge/Smoke_Test_--_Ubuntu-passing-success?style=for-the-badge&logo=ubuntu&logoColor=white&labelColor=E95420" alt="Smoke Test - Ubuntu">
  </a>
  <a href="https://github.com/CodeVoyagerKingsley/SymphonySQLite/actions/workflows/smoke.yml">
    <img src="https://img.shields.io/badge/Smoke_Test_--_Windows-passing-success?style=for-the-badge&logo=windows&logoColor=white&labelColor=0078D4" alt="Smoke Test - Windows">
  </a>
  <a href="https://codevoyagerkingsley.github.io/SymphonySQLite/">
    <img src="https://img.shields.io/badge/Docs_--_GitHub_Pages-online-success?style=for-the-badge&logo=readthedocs&logoColor=white&labelColor=555555" alt="Docs - GitHub Pages">
  </a>
</p>

<h1 align="center">SymphonySQLite</h1>

<p align="center">高性能 SQLite 二次封装库 — 内置 AES-256-GCM-SIV 整库加密、RSA-4096 密钥保护、AES-256-GCM 列级加密、异步无锁写入、SIMD 加速。</p>

> 当前版本 v2.7.0，完整变更记录见 [CHANGELOG.md](CHANGELOG.md)。

---

## 介绍

SymphonySQLite 是一个让 SQLite 拥有企业级加密和超快写入速度的 C/C++ 库。支持 RSA-4096 密钥管理、列级加密、异步非阻塞写入、SIMD 加速，零配置内置密钥模式可在 5 分钟内完成加密数据库集成。专为本地高性能存储场景打造。

### 主要特性

- **双层加密体系**
  - 整库加密：新库默认 **AES-256-GCM-SIV**（RFC 8452，sqlite3mc 2.8.0 `aes256gcm`，28B reserved，含页号/页头 AAD 认证），旧版 **ChaCha20-Poly1305** 库（32B reserved）自动透明读取；RSA-4096(OAEP-SHA256) 封装 AES 数据密钥
  - 页加密兼容与迁移（plans/24）：新库写 AES-256-GCM-SIV；旧 ChaCha20-Poly1305 库（含 `.sym` v1/v2/v3）可直接打开；`sym_db_backup`/`sym_db_rekey` 保持原 cipher，不静默切换；需要转换时使用 `sym_db_migrate_encryption` 显式迁移；旧版本库无法打开新 AES-GCM-SIV 库；`.sym` 字节布局与 migration journal 保持 v1/v2/v3 不变
  - 列级加密：AES-256-GCM + HMAC-SHA256，运行时动态加载 SymphonyCrypto 运行时库（Windows `SymphonyCrypto.dll` / Linux `libsymphonycrypto.so`，要求 ≥ 2.0.0），CMake 自动 staging 到输出目录，编译期零静态依赖
- **四种密钥模式（keyMode 0-3）**：明文密钥 / 本地 PEM / 内置密钥对 / 外部 PEM
- **主密码双层密钥架构（keyMode=4，ADR-014/020）**：PBKDF2-HMAC-SHA512(password, salt16) → KEK，独立随机生成 DEK_mc（整库）与 DEK_sym（列级），AES-256-GCM 包装、分离存储于 `.sym` v2；无页层列加密使用 `.sym` v3 KEK 信封保护 `DEK_sym`；改密仅重包装 DEK（WRAP_ONLY，数据页不动）；支持 DEK_sym 版本轮换（FULL_ROTATE）
- **锁定/解锁机制 API**：`sym_db_lock()` / `sym_db_unlock()`（清零内存 KEK/DEK 并关闭连接，无内置计时器，调用时机由上层决定）、`sym_secure_memcmp()`、`sym_lock_memory()`
- **加密模式自描述（ADR-013/020）**：`.sym` sidecar（v1/v2/v3）+ `_sym_enc_meta` 系统表；显式无加密 `NONE` / 整库 / 列级 / 表级 / 混合正交双层策略，打开时自动识别，旧库零迁移
- **显式无加密与选择性加密迁移（plans/18、ADR-020）**：`sym_db_create_unencrypted` / `sym_db_open_unencrypted` / `sym_db_inspect_encryption` / `sym_db_get_column_root_key` / `sym_db_migrate_encryption` / `sym_db_recover_migration`；离线独占、同目录临时新库、逻辑明文重加密、金标准校验、旧文件组备份+可恢复原子替换与失败回滚；覆盖 NONE↔列/表/整库/HYBRID 全矩阵；表=所有受支持列逐列策略集合，不做 SQL 透明/行 payload
- **安全加固** — 密钥内存清零、XOR 混淆/还原（对称操作，非加密）、路径遍历拦截、错误信息脱敏
- **SQL 注入防护** — 类型化参数绑定（TEXT/INT64/DOUBLE/BLOB/NULL）、单语句门禁（禁堆叠查询）、LIKE 通配符转义
- **异步无锁写入队列** — 非阻塞，28x 性能提升
- **批量缓冲池** — 自动合并小写入，150x 性能提升
- **完整 CRUD** — 增删改 + 三种查询（同步回调 / 异步逐条 / 异步批量）+ 进度轮询
- **SIMD 加速** — SSE4.2 / AVX2（与 CMake 开关对齐）
- **mmap 内存映射 I/O** — 可配置
- **数据库管理** — 在线备份、密钥更换
- **纯 C ABI** — 94 个导出函数（含旧命名兼容别名），任何语言可调用
- **34 项 CTest 全绿** — 源码按 `test_01`~`test_25` / `test_27` / `test_28` 拆分，只输出一个 `test_main.exe`（33 个注册组：27 功能 + 内部工具 + 列加密 + 4 冒烟），支持 `--only <组名>` / `--loop <N>` / `--help`；CTest 通过参数调度同一 exe 并行运行，`ctest -L smoke` 快速主干验证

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

```text
┌─────────────────────────────────────────────────────────────┐
│                      公共 API 层                             │
│                   (SymphonySQLite.h)                        │
├─────────────────────────────────────────────────────────────┤
│                      异步写入层                              │
│    ┌─────────────────┐      ┌─────────────────────────┐     │
│    │ AsyncWriteQueue │      │       BufferPool       │     │
│    │  (非阻塞提交)   │      │   (批量合并写入)        │     │
│    └─────────────────┘      └─────────────────────────┘     │
├─────────────────────────────────────────────────────────────┤
│                      加密引擎层                             │
│    ┌─────────────────┐      ┌─────────────────────────┐     │
│    │  RSA-4096 密钥   │      │ AES-256-GCM-SIV 加密    │     │
│    │  (本地/内置)     │      │    (sqlite3mc 引擎)     │     │
│    └─────────────────┘      └─────────────────────────┘     │
│    ┌─────────────────┐      ┌─────────────────────────┐     │
│    │  .sym sidecar   │      │  列级加密 (AES-256-GCM  │     │
│    │  + _sym_enc_meta│      │  + HMAC, 动态加载)      │     │
│    └─────────────────┘      └─────────────────────────┘     │
├─────────────────────────────────────────────────────────────┤
│                      基础设施层                             │
│    ┌─────────────────┐      ┌─────────────────────────┐     │
│    │   SIMD 加速      │      │     Schema 管理         │     │
│    │  (SSE4.2/AVX2)  │      │   (内置/自定义)         │     │
│    └─────────────────┘      └─────────────────────────┘     │
├─────────────────────────────────────────────────────────────┤
│                      存储层                                 │
│              (sqlite3mc 加密数据库)                          │
└─────────────────────────────────────────────────────────────┘
```

核心模块说明：

| 模块                | 说明                                                         |
| ------------------- | ------------------------------------------------------------ |
| **AsyncWriteQueue** | 异步写入队列，非阻塞提交任务，后台 Writer 线程批量执行       |
| **BufferPool**      | 条目缓冲池，累积 SQL 语句达到阈值后批量提交，减少事务开销     |
| **加密引擎**        | 页层默认 AES-256-GCM-SIV（RFC 8452），旧 ChaCha20-Poly1305 兼容读取 + RSA-4096 非对称密钥管理 |
| **列级加密**         | ColCryptoAdapter 动态加载 SymphonyCrypto 运行时库（Windows `SymphonyCrypto.dll` / Linux `libsymphonycrypto.so`），AES-256-GCM + HMAC-SHA256 |
| **SIMD 加速**       | 利用 SSE4.2 / AVX2 加速内存复制和 Hex 编码                   |
| **Schema 管理**     | 内置 `_sym_schema_version` 版本管理，支持自定义扩展          |

### 密钥模式（keyMode 0-3）

| keyMode | 接口                               | AES-256 数据密钥来源                        | 私钥存放                              |
| ------- | ---------------------------------- | ------------------------------------------- | ------------------------------------- |
| 0       | `sym_db_open`                      | 调用方直接传入                              | 调用方自管                            |
| 1       | `sym_db_create/open_encrypted`     | 随机生成，RSA 公钥加密后存 `<db>.key` 文件  | `storageDir/private.pem`             |
| 2       | `sym_db_create/open_builtin`       | 同上                                        | 编译进库（XOR 混淆 blob）或外部 PEM   |
| 3       | `sym_db_create/open_with_pem`      | 同上                                        | 调用方外部传入 PEM                    |
| 4       | `sym_db_create_with_config/open_ex`（key_mode=4） | PBKDF2-HMAC-SHA512 主密码 → KEK 包装 DEK_mc/DEK_sym（`.sym` v2） | 无（KEK 在内存，`sym_db_lock` 清零） |

### 加密模式（ADR-013/020，`SymEncryptMode`）

| 值 | 宏                   | 含义                                   |
| -- | -------------------- | -------------------------------------- |
| 0  | `SYM_MODE_WHOLE_DB`  | 整库页层加密（含旧库无 `.sym` 兼容模式）|
| 1  | `SYM_MODE_COLUMN`    | 指定列加密（v3 无页层 + 列策略）       |
| 2  | `SYM_MODE_TABLE`     | 整表加密（所有受支持列逐列策略集合）   |
| 3  | `SYM_MODE_HYBRID`    | 混合模式（页层 + 列层正交叠加）        |
| 4  | `SYM_MODE_NONE`      | 显式无加密（无页/列密钥，`.sym` v3）   |

> 页层（`DEK_mc`，sqlite3mc）与列层（`DEK_sym`，`sym_col_*`）正交叠加；`NONE` 关闭全部加密且不依赖 SymphonyCrypto。列加密继续由应用层显式调用 `sym_col_*`，不做 SQL 透明改写；受支持列需为非 PK/FK/唯一或普通索引/生成列/WITHOUT ROWID 的 TEXT 列，否则迁移预检拒绝。

---

## 安装教程

### 依赖项

- CMake 3.20+
- C++20 兼容编译器（MSVC 2022 / GCC 10+ / Clang 10+）
- OpenSSL 3.x
- sqlite3mc 2.8.0（SQLite 3.54.1 内核，已包含在 `3rdparty/` 中，无需额外下载；页层支持 `aes256gcm`/AES-256-GCM-SIV 与旧 `chacha20`）
- SymphonyCrypto 运行时库（仓库内置预编译模块 `3rdparty/SymphonyCrypto/`，仅列级加密需要，运行时动态加载；CMake 自动复制到输出目录；Linux 预编译 `.so` 静态链接 OpenSSL 4 与 C++ 运行时，仅依赖 glibc `libc.so.6`，无需额外安装 OpenSSL 4 运行时）

### 方式一：使用 Release 包（推荐）

GitHub Releases（tag `v2.7.0`）提供以下资产与统一 `SHA256SUMS`：

- `SymphonySQLite-2.7.0-linux-x64-gcc.tar.gz`（shared）
- `SymphonySQLite-2.7.0-linux-x64-gcc-static.tar.gz`（static，独立 `-static` 包）
- `SymphonySQLite-2.7.0-windows-x64-mingw64.zip`（shared）
- `SymphonySQLite-2.7.0-windows-x64-msvc.zip`（shared）

解压后目录包含 `include/`、`bin/`、`lib/`、`lib/cmake/SymphonySQLite/`、`LICENSE`、`THIRD-PARTY-NOTICES.md`、`README.md` / `README.en.md` 与 `CHANGELOG.md`。消费者工程使用 CMake package config：

```cmake
find_package(SymphonySQLite 2.7.0 CONFIG REQUIRED)
target_link_libraries(your_target PRIVATE SymphonySQLite::SymphonySQLite)
```

配置示例（按解压路径调整）：

```bash
cmake -S your_project -B build -DCMAKE_PREFIX_PATH=/path/to/SymphonySQLite-2.7.0-linux-x64-gcc
```

- **shared 包**：消费者的 `INTERFACE_LINK_LIBRARIES` 不暴露 OpenSSL，不需要手动链接 OpenSSL；运行时按下方“运行时依赖”放置动态库。
- **static 包**：`SymphonySQLiteConfig.cmake` 会 `find_dependency(OpenSSL)`（Unix 同时 `find_dependency(Threads)`），并导出 `SYMPHONYSQLITE_STATIC_DEFINE`；消费者需提供 OpenSSL 开发库，且在 MinGW/GCC 上使用 C++ 链接器（或显式链接 C++ 运行时），因为静态库由 C++ 实现但对外为 C ABI。
- **Windows CRT**：MSVC shared 发布包使用动态 CRT（`/MD`，需要 VC++ Redistributable）；手工构建默认 Release 仍为 `/MT`。静态包与手工 Release `/MT` 的消费者必须保持一致的 CRT 配置（README 与包内说明为准）。公共头含 UTF-8 中文注释，MSVC CMake 消费者会通过导出 target 自动获得 `/utf-8`；脱离 CMake 手工编译时需显式添加 `/utf-8`。
- **运行时库**：Windows 包内 `bin/SymphonyCrypto.dll` 与 `SymphonySQLite.dll` 同目录即可被加载（该预编译 DLL 使用 MSVC `/MT` 静态 CRT 与静态 OpenSSL，仅依赖 Windows 系统 DLL，无 VC++ Redistributable 或 CRT 运行时依赖）；MinGW 包附带 `libstdc++-6.dll` / `libgcc_s_seh-1.dll` / `libwinpthread-1.dll`；MSVC 包按构建附带 OpenSSL 运行时 DLL（若构建使用动态 OpenSSL）。Linux 包内 `bin/libsymphonycrypto.so` 静态链接 OpenSSL 4 与 C++ 运行时，仅依赖 glibc，无需安装 `libcrypto.so.4` / `libssl.so.4`；`libSymphonySQLite.so` 需要 OpenSSL 3 运行时（`libcrypto.so.3` / `libssl.so.3`）与系统 C++ 运行时。

### 方式二：使用 CMake add_subdirectory

```cmake
add_subdirectory(path/to/SymphonySQLite)
target_link_libraries(your_target PRIVATE SymphonySQLite)
```

### 方式三：直接编译

```bash
git clone https://gitee.com/KingsleyQi/SymphonySQLite.git
cd SymphonySQLite
cmake -B build -G "Visual Studio 17 2022"  # Windows
cmake -B build                              # Linux
cmake --build build --config Release
ctest --test-dir build -C Release -j4       # 并行运行全部测试
# 静态构建（独立构建目录，供 -static 包）：
cmake -B build-static -DCMAKE_BUILD_TYPE=Release -DSYMPHONY_BUILD_STATIC=ON -DBUILD_TESTS=OFF
cmake --build build-static -j4
```

### 方式四：包管理器（后续支持）

暂未接入，后续将支持 vcpkg / Conan。

### 发布与开发验证说明

- 发布包构建、消费者 smoke、MSVC ASan 与 `/RTC1` 独立验证、Nightly fuzz 预算/corpus/crash issue 流程详见 [`docs/release.md`](docs/release.md)。
- 持久化格式变更硬规则：列密文 / `.sym` v1/v2/v3 / migration journal / 页密文任一格式变更，必须 **bump 版本 + 提供读旧写新或迁移路径 + 在 `CHANGELOG.md` 的 Compatibility / Data Format 小节高亮**。

---

## 使用说明

### 快速开始 — 内置密钥模式（零配置）

```c
#include "SymphonySQLite.h"

SymphonyDB* db = nullptr;
sym_db_create_builtin("mydata.db", &db);
sym_db_exec(db, "CREATE TABLE IF NOT EXISTS t (id INTEGER, data TEXT)");
sym_db_exec(db, "INSERT INTO t VALUES (1, 'hello')");
sym_db_close(db);
```

### 加密模式自描述（v2.6.0 新增，ADR-013）

```c
SymEncryptConfig cfg = {0};
cfg.mode = SYM_MODE_HYBRID;
cfg.master_key = "0123456789abcdef0123456789abcdef";
cfg.master_key_len = 32;

sym_db_create_with_config("mydata.db", &cfg, 0, &db);  // key_mode=0：主密钥即 AES 密钥
sym_db_exec(db, "INSERT INTO t VALUES (1, 'hello')");

// 登记列级加密元数据到 _sym_enc_meta（配合 sym_col_* 使用）
sym_db_set_encrypted_column(db, "accounts", "password", 1, 2, NULL);
sym_db_close(db);

// 重新打开：自动读取 .sym 识别模式与校验主密钥，无需额外配置
sym_db_open_with_config("mydata.db", &cfg, &db);
SymEncryptMode m = sym_db_get_encrypt_mode(db);  // SYM_MODE_HYBRID

// 枚举加密列/表信息
SymEncryptedColumnInfo* cols = NULL;
size_t count = 0;
sym_db_list_encrypted_columns(db, &cols, &count);
sym_free_encrypted_columns(cols, count);
```

### 异步写入（高吞吐场景）

```c
sym_async_start(db);

sym_async_submit(db, [](SymphonyDB* d, void* sql) -> int {
    return sym_db_exec(d, (const char*)sql) == SYM_OK ? 0 : -1;
}, (void*)"INSERT INTO t VALUES (1, 'async')");

sym_async_stop(db);
```

### 缓冲池（批量合并写入）

```c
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

```c
// A. 同步查询
int count = 0;
sym_db_query(db, "SELECT * FROM t", myCallback, &count, NULL, NULL, 0);

// B. 异步逐条（后台线程回调）
sym_async_start(db);
sym_async_query(db, "SELECT * FROM t", myCallback, &data, NULL, NULL, 100);

// C. 异步批量（返回句柄）
SymQueryHandle h;
sym_async_query_batch(db, "SELECT * FROM t", &h, NULL);
int rows = sym_query_row_count(h);
const char* val = sym_query_get(h, 0, 0);
sym_query_free(h);
```

### RSA 密钥对管理

```c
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

```c
sym_db_set_schema(
    "CREATE TABLE IF NOT EXISTS my_table (id INTEGER PRIMARY KEY, name TEXT);"
);
sym_db_create_builtin("mydata.db", &db);
```

---

## 导出函数

共 94 个 C ABI 导出函数（canonical API + deprecated 兼容别名；`SymphonySQLite.h` 为唯一公共入口并已包含 `SymColCrypto.h`，C/C++ 均可用，索引由 `scripts/gen_api_docs.py` 生成，可用 `scripts/query_docs.py` 查询）：

| 类别                 | 函数                                                                                                     |
| -------------------- | -------------------------------------------------------------------------------------------------------- |
| 生命周期             | `sym_db_open` `sym_db_close` `sym_db_create_encrypted` `sym_db_open_encrypted` `sym_db_create_builtin` `sym_db_open_builtin` `sym_db_open_builtin_with_key` `sym_db_create_with_pem` `sym_db_open_with_pem` |
| 加密模式自描述       | `sym_db_create_with_config` `sym_db_open_with_config` `sym_db_get_encrypt_mode` `sym_db_set_encrypted_column` `sym_db_list_encrypted_columns` `sym_free_encrypted_columns` |
| 无加密与选择性迁移   | `sym_db_create_unencrypted` `sym_db_open_unencrypted` `sym_db_inspect_encryption` `sym_db_get_column_root_key` `sym_db_migrate_encryption` `sym_db_recover_migration` |
| 密钥生命周期机制     | `sym_db_change_password` `sym_db_lock` `sym_db_unlock` `sym_db_is_locked` `sym_db_rotate_sym_key` `sym_db_get_sym_key` `sym_db_get_sym_key_version` `sym_lock_memory` `sym_unlock_memory` `sym_secure_memcmp` |
| SQL 执行             | `sym_db_exec` `sym_db_exec_params` `sym_db_exec_typed_params`                                                  |
| 注入防护与错误控制   | `sym_sql_escape_like` `sym_db_set_error_detail` `sym_db_last_error_code` `sym_db_last_error`           |
| 查询                 | `sym_db_query` `sym_db_query_params` `sym_async_query` `sym_async_query_batch` `sym_query_progress` `sym_query_row_count` `sym_query_col_count` `sym_query_get` `sym_query_col_name` `sym_query_free` |
| 异步写入             | `sym_async_start` `sym_async_submit` `sym_async_stop` `sym_async_pending`                               |
| 缓冲池               | `sym_buffer_start` `sym_buffer_write` `sym_buffer_flush` `sym_buffer_stop` `sym_buffer_pending`         |
| RSA 密钥             | `sym_rsa_generate_keypair` `sym_rsa_has_keypair` `sym_rsa_export_public_key` `sym_free_string`          |
| Schema               | `sym_db_set_schema` `sym_db_get_schema_version`                                                         |
| 数据库管理           | `sym_db_rekey` `sym_db_backup`                                                                          |
| mmap / SIMD / 版本   | `sym_db_set_mmap_size` `sym_db_get_mmap_size` `sym_has_simd` `sym_version`                              |
| 列级加密             | `sym_col_create` `sym_col_create_with_config` `sym_col_destroy` `sym_col_loaded` `sym_col_encrypt` `sym_col_decrypt` `sym_col_hmac` `sym_free_string` `sym_col_last_error` `sym_col_generate_key` `sym_col_rotate_key` `sym_col_free_key` `sym_col_error_string` |

> **API 命名规范（ADR-018）**：公开函数统一 `sym_<domain>_<verb>[_<object>]`，类型使用 `Sym*`（历史 `SymphonyDB`/`SymphonyError` 保留为例外）。旧名 `sym_db_bind_params` / `sym_db_create_ex` / `sym_db_open_ex` / `sym_db_current_sym_key_version` / `sym_col_crypto_*` / `sym_col_key_*` 仍作为 deprecated 兼容别名导出，新代码应使用上表 canonical 名称；列加密字符串建议统一用 `sym_free_string` 释放。

---

## 安全边界与 SQL 注入防护

依据 `SymphonySpec/Audit/SQL 注入审计2026-11-02.md` 中适用于 SQLite 的条目加固：

- **raw 接口信任边界**：`sym_db_exec` 允许执行任意 SQL（DDL/迁移需要），**SQL 文本位严禁拼接外部输入**；所有外部输入必须走 `sym_db_exec_params` 或 `sym_db_exec_typed_params`（TEXT/INT64/DOUBLE/BLOB/NULL 类型化绑定）。
- **堆叠查询默认禁用**：`sym_db_exec` / `sym_db_exec_params` / `sym_db_exec_typed_params` 均通过 `sqlite3_prepare_v2` + `pzTail` 单语句门禁，`'; DROP TABLE ...'` 返回 `SYM_ERR_SQL`。
- **LIKE 通配符转义**：`sym_sql_escape_like(input, '\\')` 转义 `%` / `_` / `\`，返回 `malloc` 串，用 `sym_free_string` 释放；查询使用 `... LIKE ? ESCAPE '\'`。
- **错误信息脱敏**：`sym_db_set_error_detail(1)` 开启后 `sym_db_last_error()` 仅返回通用错误码描述，不泄露 SQL/表名/库结构；`sym_db_last_error_code()` 返回 `SymphonyError` 数值（默认级别 0 为详细模式）。
- **明文内存擦除边界（plans/22）**：
  - 所有经 `sym_free_string()` 释放的库分配字符串在释放前执行 `OPENSSL_cleanse`（覆盖正文与结尾 NUL）再 `free`；`sym_col_decrypt()` 返回明文必须用 `sym_free_string()` 释放，直接 `free()` 不保证清零。
  - `ColCryptoAdapter` 在 `sym_col_decrypt()` 路径复制 DLL 返回明文后，先擦除 DLL 原始缓冲区（含结尾 NUL）再调用 DLL 的 `sym_free_string`；SQLite 侧副本由 `sym_free_string()` 擦除。
  - 迁移引擎对 `MigValue` 文本/Blob、`MigColSpec` 密钥/密码/私钥副本、摘要行缓冲与 `QueryResult` 结果缓存执行作用域结束清零；`SymphonyDB` 关闭时清零密钥、私钥 PEM、`lastError` 与密钥环。
  - SymphonyCrypto 源码审计与运行时加固（Linux v2.0.6 / Windows DLL v2.0.5）：明文返回串均为独立 `malloc`（无 arena/pool），`sym_crypto_free_string` 已以 `OPENSSL_cleanse` 擦除正文与结尾 NUL；Linux 2.0.6 运行时额外清理解密/加密与文件路径临时明文缓冲、解包密钥缓冲，并在 `sym_crypto_ctx_destroy` 释放前擦除 `symKey`/`wrappedKey`/`lastError`；Linux `.so` 静态链接 C++ 运行时与 OpenSSL 4.0.2（仅依赖 glibc），已通过构建脚本应用 OpenSSL `master_key` 线程局部 key 清理补丁，修复重复 `dlopen → 调用 → dlclose` 约 1024 次后的 pthread/TLS key 泄漏（Windows 内置 DLL 仍为 2.0.5 / OpenSSL 4.0.x，存在同一隐患，随 OpenSSL 4.1.1 全平台升级一并修复，关联 CR-P0-03）；Windows DLL 使用 MSVC `/MT` 静态 CRT 与静态 OpenSSL（仅依赖 Windows 系统 DLL），Linux 自定义交叉链接 DSO 补齐 `__dso_handle`/`__cxa_finalize` 清理与 `OPENSSL_cleanup()` 调用以保证 `dlclose` 后退出阶段安全且释放 OpenSSL 全局分配；SQLite 适配层额外擦除 DLL 原始返回缓冲，不保留第二份未清零明文。
  - 边界：仅降低进程堆/栈释放后的残留风险，不保证 swap/core dump/SSD/崩溃转储等物理擦除；`sym_db_query` 回调参数由 SQLite 持有且库不缓存，调用方需自行处理副本；`sym_db_last_error()` 可能包含 SQL 错误文本，应避免在 raw SQL 中拼接敏感字面量。
- **RAII 与资源所有权（plans/26）**：公共 C ABI 保持不透明句柄与显式释放接口（`sym_db_close`、`sym_query_free`、`sym_free_string` 等）；内部 C++ 统一使用 `unique_ptr` 自定义 deleter、`sym::ScopeExit` 与安全清理 guard 管理 SQLite 语句、异步查询缓冲、列加密适配器与 OpenSSL 密钥对象，析构与错误路径自动释放；`SymphonyDB` 析构统一停止队列/刷新缓冲池/关闭 Reader 与主句柄/清理敏感字段；规范与审查清单见 [docs/raii.md](docs/raii.md)。

### 错误码

| 错误码 | 符号                                                         | 含义                        |
| ------ | ------------------------------------------------------------ | --------------------------- |
| 0      | `SYM_OK`                                                     | 操作成功                    |
| 1~7    | `SYM_ERR_OPEN` / `KEY` / `ENCRYPT` / `SQL` / `BUSY` / `NOT_FOUND` / `INTERNAL` | 基础错误 |
| 8      | `SYM_ERR_NOT_SYMPHONY_DB`                                    | `.sym` sidecar 魔数无效     |
| 9      | `SYM_ERR_VERSION_TOO_NEW`                                    | `.sym` 版本高于当前支持     |
| 10     | `SYM_ERR_KEY_MISMATCH`                                       | 主密钥校验失败              |
| 11     | `SYM_ERR_MODE_MISMATCH`                                      | 指定模式与 `.sym` 记录不一致 |
| 12     | `SYM_ERR_METADATA`                                           | 元数据/HMAC 校验失败        |
| 13     | `SYM_ERR_LOCKED`                                             | 数据库已锁定（密钥已清零）  |
| 14     | `SYM_ERR_UNSUPPORTED`                                        | 不支持的策略/列类型/操作    |
| 15     | `SYM_ERR_MIGRATION`                                          | 加密迁移或恢复失败          |
| >=100  | `SYM_ERR_USER_RESERVED`                                      | 预留自定义扩展              |

---

## 部署与运行约束

依据 `plans/12-SQLITE-RISK-MATRIX.md` 的 SQLite 风险对照评估：

### 连接级默认配置（主连接与 Reader 连接一致）

> **并发与 WAL 调优专题**：锁/WAL 模型、checkpoint 模式、PRAGMA 作用域、多进程边界、L0~L3 升级矩阵与本地实测基线见 [`docs/concurrency.md`](docs/concurrency.md)。默认发布包已包含推荐配置，直接使用预编译 Release 包即可，无需选择 CMake 编译选项或修改源码；编译期选项仅供维护者/CI 使用。

| PRAGMA | 默认值 | 作用 |
|--------|--------|------|
| `busy_timeout` | `5000`（ms） | 写锁冲突时等待重试而非立即 `SQLITE_BUSY` |
| `trusted_schema` | `OFF` | 阻止恶意 VIEW/TRIGGER 在 schema 中调用函数/虚拟表 |
| `foreign_keys` | `ON` | 外键约束显式开启（SQLite 默认关闭） |

### 文件与部署

- **文件权限**：`.db`、`.key`、`.sym` 以及 keyMode 1 的 `storageDir/private.pem` 均属敏感文件，应限制为仅服务账号可读写（POSIX 建议 0600 / 目录 0700；Windows 收紧目录 ACL）。
- **网络文件系统**：不支持 NFS/SMB 等多进程共享文件系统访问同一数据库（锁语义不可靠，可能损坏）。
- **日志文件**：不应手动删除或替换 `-wal` / `-shm` / `-journal`；异常中断后由 SQLite 自动恢复。
- **热备份**：始终使用 `sym_db_backup`（目标库加密 + Backup API 一致快照 + sidecar 拷贝），不要在事务活跃时直接拷贝数据库文件。
- **同步设置**：保持默认 `synchronous=FULL`，不要改为 `OFF`。
- **mmap**：默认不启用，仅调用 `sym_db_set_mmap_size` 后生效；使用 mmap 时须保证进程无野指针越界写入。
- **危险 PRAGMA**：`sym_db_exec` 属 raw 信任边界，禁止通过该接口执行外部输入；会话中不应执行 `PRAGMA writable_schema=ON`、`PRAGMA journal_mode=OFF/MEMORY` 或篡改 `PRAGMA schema_version`。
- **长事务持锁**：AsyncWriteQueue 事务仅包裹单批回调，回调内不要执行网络等慢操作，避免拉长写锁持有时间。
- **能力边界**：本库为嵌入式单机库（无主从复制/分片，不支持多机共享同一份数据）；适合几十 GB 以内、写并发不高的场景。
- **引擎安全更新**：内置 sqlite3mc 已升级至 **2.8.0 / SQLite 3.54.1**（含上游安全修复与新版 AES 实现）；引擎级 CVE 需通过升级 `3rdparty/sqlite3mc` 修复（升级前运行全量 CTest）。

---

## 测试与 CI

- **测试**：源码拆分为 `test_01`~`test_25`、`test_27_encryption_migration`、`test_28_page_cipher`、`test_col_crypto.c`、`internal/test_26_internal_utils.cpp`、`test_smoke.cpp`，由 `test_main.cpp` 注册并链接为**单一 `test_main.exe`**（33 个注册组）；`test_main` 默认全量，`--only <name>` 跑单体、`--loop <N>` 循环单体/全量、`--help` 列组名；`ctest -C Debug -j4` 共 34 项全部通过（33 个 `--only` 条目 + 1 个全量 `SymphonySQLiteTests`；coverage 补充 `test_25_coverage_edges` 19 项检查（含 25s 明文内存卫生）+ `test_26_internal_utils` 3 项检查 + `test_28_page_cipher` 13 项页 cipher/迁移检查）
- **统一测试汇总（plans/20）**：`test_main` 输出组级/断言级 `Passed/Failed/Skipped`、耗时、`=== FAILURES (N) ===`（`group/file:line/message/context/expected/actual/repro/full_log`，字段截断/脱敏/去重，每组≤20/全局≤200）与 `=== SUMMARY ===`；`--loop` 输出每轮摘要与累计；0 断言组判失败；`test_col_crypto.c` 移除 `assert()` abort 改为计数失败；完整日志落盘 `test_output*/.../test_main.log`；CTest 生成 JUnit XML，CI 通过 `scripts/ci_test_summary.py` 写 Step Summary 与精简 `::error` annotations，full log/JUnit 作为 artifact 上传
- **CTest 分层**：标签 `smoke`（4 项，TIMEOUT 30s）/ `col_crypto`（1 项）/ `full`（27 功能 + 内部工具 + 全量，TIMEOUT 300/60/420s）；`ctest -L smoke` 用于快速主干验证（独立 `.github/workflows/smoke.yml`，`SYMPHONY_BUILD_FULL_TESTS=OFF` 时仍只构建一个 `test_main.exe`）
- **并行隔离**：CTest 每条 `--only <name>` 通过 `SYMPHONY_TEST_DIR` 使用专属输出目录，多进程调用同一个 `test_main.exe`，支持 `ctest -j4` 无冲突并行
- **CI**（`.github/workflows/ci.yml` + `.github/workflows/smoke.yml` + `.github/workflows/nightly.yml`）：
  - Linux / GCC（启用 ccache）、Windows / MinGW64 与 Windows / MSVC 2022 构建并行测试（`ctest -j4`）；三平台显式校验 SymphonyCrypto 测试完整执行且无 `[SKIP]`（CMake 自动 staging `SymphonyCrypto.dll` / `libsymphonycrypto.so`，列加密测试不跳过）
  - Linux ASan + UBSan 动态检测
  - Windows MSVC 专项：`windows-msvc-asan`（Debug + `/MDd` + `/fsanitize=address`，仅验证 ASan 与 MSVC ABI/CRT，不宣称覆盖 UBSan）与独立 `windows-msvc-rtc`（Debug + `/RTC1`，不与 ASan 混用；`SYMPHONY_MSVC_ASAN` / `SYMPHONY_MSVC_RTC` 默认 OFF，不改变现有 Release `/MT` 产物）
  - CMake package consumer smoke：Linux shared+static（static 触发 `find_dependency(OpenSSL/Threads)`）、MinGW shared、MSVC shared 均通过独立 consumer 工程 `find_package(SymphonySQLite CONFIG REQUIRED)` 编译链接运行；shared 配置不依赖 OpenSSL/Threads
  - gcovr 覆盖率（产出 `coverage.json` / `coverage.xml` / `coverage/index.html`）；总行覆盖率门槛 80%，PR/push 增量覆盖率门槛 80%（`diff-cover`；本地参考基线：总行 87.7%、生产源码 `src/` 88.4%）
  - 静态分析（Linux）：clang-tidy（`clang-analyzer-*` + `bugprone-*`）与 cppcheck（error/warning）按 `ci/baselines/*.json` baseline 拦截新增严重问题；`scripts/check_versions.py` 校验版本与 API 索引一致性
  - 本地提交门禁（plans/20，详见 [`docs/commit-gates.md`](docs/commit-gates.md)）：`python scripts/setup_hooks.py` 启用 `core.hooksPath=.githooks`；pre-commit 执行 clang-format、`git diff --cached --check`、临时/敏感/私钥文件拦截与版本/API 一致性检查，commit-msg 校验双语 Conventional Commit；pre-push 在约 55s 预算内增量构建 `test_main` + `ctest -L smoke` + 受影响测试组（源码/测试基础设施改动跑全部非聚合 CTest，`SYMPHONY_BUILD_DIR` 可指定构建目录），不提供跳过开关；禁止 `--no-verify`/`--skip-tests`
  - Release（`.github/workflows/release.yml`，`v*` tag 或 `workflow_dispatch` dry-run）：Linux GCC shared、Linux GCC static、Windows MinGW64 shared、Windows MSVC shared 四类发布包；自动生成 `SHA256SUMS`、Release notes（CHANGELOG 对应版本节 + Compatibility / Data Format）并上传资产/创建 GitHub Release；包路径/运行时依赖见 [`docs/release.md`](docs/release.md)
  - Nightly（仅 schedule / workflow_dispatch，Linux）：Mull 变异测试（独立 job 并行）+ libFuzzer/ASan fuzz（4 个 target：`.sym` v1/v2/v3、参数绑定/查询、迁移配置边界、列密文解析）；fuzz 总预算 1800s 按 target 分配，corpus cache/artifact 持久化，crash 输入产物上传并按 `target + stack hash + commit` 去重创建 issue（`issues: write` 仅限 fuzz job）；`scripts/fuzz_ci.py` 输出 JSON 报告/Step Summary，`scripts/mull_summary.py` 输出 killed/survived/not_covered/timeout/score；不含 Windows/macOS 变异/fuzz
  - 构建产物 artifact 上传（链名 + commit sha，保留 7 天）；Doxygen API 文档与 `docs/api_index.json` 打包为 docs artifact（保留 7 天）；push 到 master/main 时通过 GitHub Pages（Source=GitHub Actions）部署 Doxygen HTML 到 `https://codevoyagerkingsley.github.io/SymphonySQLite/`
- **API 索引**：`python scripts/gen_api_docs.py` 生成 `docs/api_index.json`，`python scripts/query_docs.py <名称>` 查询

---

## Spec 文档体系

本项目配套独立的规格文档仓库 `SymphonySpec/SymphonySQLite`，是架构与决策的唯一权威记录：

| 文档                            | 说明                                                       |
| ------------------------------- | ---------------------------------------------------------- |
| `00-INDEX.md`                   | 文档体系总索引                                             |
| `01-STATE.md`                   | 唯一权威现状（版本、架构、模块、API、已知问题）            |
| `02-DECISIONS.md`               | 架构决策记录（含 ADR-016/017/018/019/020，另见 `docs/adr/` ADR-014/015） |
| `03-NEVER-RETRY.md`             | 反模式禁忌清单 NEVER-001 ~ NEVER-042（含 Shell Here Document 与 WSL 禁令） |
| `AI_SESSION_BOOTSTRAP.md`       | AI 协作会话规则 BS-001 ~ BS-010（含 BS-004 第 9/11 条与 BS-008 归档流程） |
| `plans/`                        | 实施计划（缺陷治理 / 测试拆分 / 列级加密 / 加密模式 / SQL 注入加固 / CI 建设 / 质量门禁 / API 命名治理 / 覆盖率 ≥80% 治理 / 无加密与选择性加密迁移 / 单一参数化测试可执行等 19 份） |
| `log/`                          | 每日开发流水账（按日期归档）                               |
| `docs/archive/`                 | 历史归档文件                                               |

另有安全审计归档：`SymphonySpec/Audit/SQL 注入审计2026-11-02.md`（本仓库 SQL 注入加固的依据）。

---

## 参与贡献

1. Fork 本仓库
2. 新建 Feat_xxx 分支
3. 提交代码（遵循项目的代码风格）
4. 新建 Pull Request

## 许可证

本仓库使用 [AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.html) 开源许可证（全文见 [`LICENSE`](./LICENSE)）。

第三方组件（BSD 2-Clause / MIT / Public Domain / Apache-2.0 等）的版权与许可声明见 [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md)；二进制分发时需一并附带。

闭源商业项目的商业授权通过仓库联系信息获取。

## 维护者

**Kingsley | Kaixin9611**

- 邮箱：<1312144+KingsleyQi@user.noreply.gitee.com>

## 联系与支持

- 商业授权 / 技术支持：同上

---

问题报告与功能贡献通过仓库 Issue / Pull Request 提交。
