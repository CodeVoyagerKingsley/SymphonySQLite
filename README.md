# SymphonySQLite

## 介绍

SymphonySQLite：一个让 SQLite 拥有企业级加密和超快写入速度的 C/C++ 库。支持 RSA-4096 密钥管理、异步非阻塞写入、SIMD 加速，零配置内置密钥模式让你 5 分钟即可集成加密数据库。专为本地高性能存储场景打造

### 软件架构

本项目采用分层模块化设计，各层职责清晰：

text

```
┌─────────────────────────────────────────────────────────────┐
│                      公共 API 层                           │
│                 (SymphonySQLite.h)                         │
├─────────────────────────────────────────────────────────────┤
│                      异步写入层                            │
│    ┌─────────────────┐      ┌─────────────────────────┐    │
│    │  AsyncWriteQueue │      │      BufferPool         │    │
│    │  (非阻塞提交)     │      │  (批量合并写入)          │    │
│    └─────────────────┘      └─────────────────────────┘    │
├─────────────────────────────────────────────────────────────┤
│                      加密引擎层                            │
│    ┌─────────────────┐      ┌─────────────────────────┐    │
│    │  RSA-4096 密钥   │      │    AES-256 透明加密     │    │
│    │  (本地/内置)     │      │    (SQLite 加密扩展)    │    │
│    └─────────────────┘      └─────────────────────────┘    │
├─────────────────────────────────────────────────────────────┤
│                      基础设施层                            │
│    ┌─────────────────┐      ┌─────────────────────────┐    │
│    │   SIMD 加速      │      │     Schema 管理          │    │
│    │ (SSE4.2/AVX2)   │      │  (内置/自定义)           │    │
│    └─────────────────┘      └─────────────────────────┘    │
├─────────────────────────────────────────────────────────────┤
│                      存储层                               │
│              (sqlite3mc 加密数据库)                        │
└─────────────────────────────────────────────────────────────┘
```



**核心模块说明：**

| 模块                | 说明                                                      |
| ------------------- | --------------------------------------------------------- |
| **AsyncWriteQueue** | 异步写入队列，非阻塞提交任务，后台 Writer 线程批量执行    |
| **BufferPool**      | 条目缓冲池，累积 SQL 语句达到阈值后批量提交，减少事务开销 |
| **加密引擎**        | 支持 AES-256 透明加密 + RSA-4096 非对称密钥管理           |
| **SIMD 加速**       | 利用 SSE4.2 / AVX2 加速内存复制和 Hex 编码                |
| **Schema 管理**     | 内置鼠标键盘宏场景数据模型，支持用户自定义扩展            |

### 安装教程

#### 方式一：使用 CMake 集成（推荐）

cmake

```
# 在你的 CMakeLists.txt 中添加
add_subdirectory(path/to/SymphonySQLite)
target_link_libraries(your_target PRIVATE SymphonySQLite)
```



#### 方式二：直接编译

bash

```
git clone https://gitee.com/your-username/SymphonySQLite.git
cd SymphonySQLite
mkdir build && cd build
cmake ..
make -j$(nproc)
sudo make install  # 可选，安装到系统目录
```



#### 方式三：使用包管理器（后续支持）

暂未接入包管理器，后续将支持 vcpkg / Conan。

#### 依赖项

- **CMake** 3.10+
- **C++17** 兼容编译器（GCC 7+ / Clang 5+ / MSVC 2017+）
- **OpenSSL** 1.1.0+（加密支持）
- **sqlite3mc**（已包含在项目中，无需额外下载）

#### 使用说明

##### 快速开始 — 内置密钥模式（零配置）

c

```
#include "SymphonySQLite.h"

// 创建加密数据库（使用内置 RSA 密钥）
SymphonyDB* db = nullptr;
SymphonyError err = sym_db_create_builtin("mydata.db", &db);
if (err != SYM_OK) {
    printf("创建失败: %s\n", sym_db_last_error(db));
    return;
}

// 执行 SQL
sym_db_exec(db, "INSERT INTO macro_config (name) VALUES ('my_macro')");

// 关闭
sym_db_close(db);
```



##### 异步写入（高吞吐场景）

c

```
// 启动异步队列
sym_async_start(db);

// 提交写任务（非阻塞，立即返回）
sym_async_submit(db, [](SymphonyDB* db, void* data) -> int {
    return sym_db_exec(db, "INSERT INTO macro_event (config_id, seq, event_type) VALUES (1, 1, 'key_down')");
}, nullptr);

// 等待所有任务完成并停止
sym_async_stop(db);
```



##### 缓冲池（批量合并写入）

c

```
// 启动缓冲池，最大 64 条
sym_buffer_start(db, 64);

// 写入 SQL（累积到缓冲区）
for (int i = 0; i < 100; i++) {
    char sql[256];
    snprintf(sql, sizeof(sql), "INSERT INTO macro_event (config_id, seq, event_type) VALUES (1, %d, 'key_down')", i);
    sym_buffer_write(db, sql);
}

// 强制刷新（实际写入数据库）
sym_buffer_flush(db);

// 停止缓冲池
sym_buffer_stop(db);
```



##### RSA 密钥对管理（本地）

c

```
// 生成 RSA-4096 密钥对到指定目录
sym_rsa_generate_keypair("./keys", "your_password");

// 使用本地密钥创建加密数据库
sym_db_create_encrypted("mydata.db", "./keys", "your_password", &db);

// 使用本地密钥打开加密数据库
sym_db_open_encrypted("mydata.db", "./keys", "your_password", &db);
```



##### 自定义 Schema

c

```
// 在打开数据库之前调用
sym_db_set_schema(
    "CREATE TABLE IF NOT EXISTS my_table (id INTEGER PRIMARY KEY, name TEXT);"
);

// 后续打开的数据库会自动应用此 Schema
sym_db_create_builtin("mydata.db", &db);
```



## 参与贡献

1. Fork 本仓库
2. 新建 Feat_xxx 分支
3. 提交代码（请遵循项目的代码风格）
4. 新建 Pull Request

**代码风格要求：**

- C++ 文件使用 `.cpp` / `.h` 后缀
- 使用 `clang-format` 格式化（配置文件见项目根目录）
- 提交信息遵循 [Conventional Commits](https://www.conventionalcommits.org/) 规范

## 许可证

本仓库使用 [AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.html) 开源许可证。

如需在闭源商业项目中使用，请联系作者获取商业授权。

## 👤 作者

**Kingsley** | **Kaixin9611**

- 📧 邮箱：[**1312144+KingsleyQi@user.noreply.gitee.com**]()

## 💬 联系与支持

- 商业授权 / 技术支持：[1312144+KingsleyQi@user.noreply.gitee.com]()

---

> 如果你觉得这个项目有帮助，欢迎 ⭐ Star 支持一下！
