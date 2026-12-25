 # SymphonySQLite

 **SymphonySQLite** — A C/C++ library that brings enterprise-grade encryption and blazing-fast write performance to SQLite. Features RSA-4096 key management, asynchronous non-blocking writes, SIMD acceleration, and a zero-config built-in key mode that lets you integrate an encrypted database in minutes. Built for high-performance local storage scenarios.

---

## Key Features

- 🔐 **AES-256-CBC Transparent Encryption** + **RSA-4096 Key Protection**
  - Three key modes: Plaintext / Local PEM / Built-in Key Pair
  - External RSA private key support
- 🛡️ **Security Hardening** — Key zeroing, XOR obfuscation at compile time, XOR obfuscation at runtime (.key file), .key file hiding, path traversal blocking, error message sanitization
- 🔒 **Parameter Binding** — `sym_db_exec_params` for SQL injection prevention
- ⚡ **Asynchronous Lock-Free Write Queue** — Non-blocking, 28x faster
- 📦 **Batch Buffer Pool** — Automatic small-write merging, 150x faster
- 📖 **Full CRUD** — Insert/Update/Delete + 3 query modes (Sync / Async Row-by-Row / Async Batch)
- 📊 **Query Progress** — Pollable progress struct, QML/UI friendly
- 🚀 **SIMD Acceleration** — SSE4.2 / AVX2
- 🗺️ **mmap I/O** — Configurable memory-mapped I/O
- 🔄 **Database Management** — Online backup, key rekeying
- 🧵 **Pure C ABI** — 40+ exported functions, callable from any language
- ✅ **71 Tests** — All passing

## Performance

10,000 rows write/query benchmark (Windows 10, MSVC 2022, Release /MT):

| Mode             | Time       | Throughput  | vs Sync  |
| ---------------- | ---------- | ----------- | -------- |
| Sync Write       | ~6000 ms   | 81 KB/s     | Baseline |
| Async Write      | ~210 ms    | 2.3 MB/s    | 28x      |
| **Buffer Write** | **~40 ms** | **12 MB/s** | **150x** |
| Sync Query       | ~2 ms      | 244 MB/s    | —        |
| Async Query      | ~210 ms    | 2.3 MB/s    | —        |
| Batch Query      | ~3 ms      | 163 MB/s    | —        |

---

 ## Software Architecture

 Layered modular design with clear separation of concerns:

 

 ┌─────────────────────────────────────────────────────────────┐
 │                      Public API Layer                       │
 │                   (SymphonySQLite.h)                        │
 ├─────────────────────────────────────────────────────────────┤
 │                  Asynchronous Write Layer                   │
 │    ┌─────────────────┐      ┌─────────────────────────┐    │
 │    │  AsyncWriteQueue │      │      BufferPool         │    │
 │    │ (Non-blocking)   │      │  (Batch Merge Write)    │    │
 │    └─────────────────┘      └─────────────────────────┘    │
 ├─────────────────────────────────────────────────────────────┤
 │                    Encryption Engine Layer                  │
 │    ┌─────────────────┐      ┌─────────────────────────┐    │
 │    │  RSA-4096 Key    │      │   AES-256 Transparent   │    │
 │    │  (Local/Built-in)│      │   (sqlite3mc Engine)    │    │
 │    └─────────────────┘      └─────────────────────────┘    │
 ├─────────────────────────────────────────────────────────────┤
 │                    Infrastructure Layer                     │
 │    ┌─────────────────┐      ┌─────────────────────────┐    │
 │    │   SIMD Accel.    │      │    Schema Management    │    │
 │    │ (SSE4.2/AVX2)   │      │  (Built-in / Custom)    │    │
 │    └─────────────────┘      └─────────────────────────┘    │
 ├─────────────────────────────────────────────────────────────┤
 │                       Storage Layer                         │
 │              (sqlite3mc Encrypted Database)                 │
 └─────────────────────────────────────────────────────────────┘

 **Core Module Description:**

 | Module                | Description                                                  |
 | --------------------- | ------------------------------------------------------------ |
 | **AsyncWriteQueue**   | Non-blocking write queue; background Writer thread executes tasks in batches |
 | **BufferPool**        | Batches SQL statements, commits when threshold reached, reducing transaction overhead |
 | **Encryption Engine** | AES-256 transparent encryption + RSA-4096 asymmetric key management |
 | **SIMD Acceleration** | SSE4.2 / AVX2 for fast memory copy and Hex encoding          |
 | **Schema Management** | Built-in `_sym_schema_version` version tracking with custom extension support |

---

 ## Installation

 ### Dependencies

 - CMake 3.20+
 - C++20 compatible compiler (MSVC 2022 / GCC 10+ / Clang 10+)
 - OpenSSL 3.1.3+ (MSVC static library)
 - sqlite3mc (included in `3rdparty/`, no additional download required)

 ### Method 1: CMake Integration (Recommended)

 ```cmake
 add_subdirectory(path/to/SymphonySQLite)
 target_link_libraries(your_target PRIVATE SymphonySQLite)
 ```

 

 ### Method 2: Direct Build

 bash

 ```
 git clone https://github.com/Kingsley/SymphonySQLite.git
 cd SymphonySQLite
 cmake -B build -G "Visual Studio 17 2022"  # Windows
 cmake -B build                              # Linux/macOS
 cmake --build build --config Release
 ```

 

 ### Method 3: Package Manager (Coming Soon)

 vcpkg / Conan support is planned.

------

 ## Usage

 ### Quick Start — Built-in Key Mode (Zero Config)

 c

 ```
 #include "SymphonySQLite.h"
 
 SymphonyDB* db = NULL;
 sym_db_create_builtin("mydata.db", &db);
 sym_db_exec(db, "CREATE TABLE IF NOT EXISTS t (id INTEGER, data TEXT)");
 sym_db_exec(db, "INSERT INTO t VALUES (1, 'hello')");
 sym_db_close(db);
 ```

 

 ### Asynchronous Write (High Throughput)

 c

 ```
 sym_async_start(db);
 
 sym_async_submit(db, [](SymphonyDB* d, void* sql) - int {
     return sym_db_exec(d, (const char*)sql) == SYM_OK ? 0 : -1;
 }, "INSERT INTO t VALUES (1, 'async')");
 
 sym_async_stop(db);
 ```

 

 ### Buffer Pool (Batch Merge)

 c

 ```
 sym_async_start(db);
 sym_buffer_start(db, 64);  // Auto-flush at 64 entries
 
 for (int i = 0; i < 100; i++) {
     char sql[256];
     snprintf(sql, sizeof(sql), "INSERT INTO t VALUES (%d, 'buffer')", i);
     sym_buffer_write(db, sql);
 }
 
 sym_buffer_flush(db);
 sym_buffer_stop(db);
 sym_async_stop(db);
 ```

 

 ### Query (Three Modes)

 c

 ```
 // A. Sync query
 int count = 0;
 sym_db_query(db, "SELECT * FROM t", myCallback, &count, NULL, NULL, 0);
 
 // B. Async row-by-row (background thread callback)
 sym_async_start(db);
 sym_async_query(db, "SELECT * FROM t", myCallback, &data, NULL, NULL, 100);
 
 // C. Async batch (returns handle)
 SymQueryHandle h;
 sym_async_query_batch(db, "SELECT * FROM t", &h, NULL);
 int rows = sym_query_row_count(h);
 const char* val = sym_query_get(h, 0, 0);
 sym_query_free(h);
 ```

 

 ### RSA Key Pair Management

 c

 ```
 // Generate local key pair
 sym_rsa_generate_keypair("./keys", "password");
 
 // Use local key
 sym_db_create_encrypted("data.db", "./keys", "password", &db);
 sym_db_open_encrypted("data.db", "./keys", "password", &db);
 
 // Export public key
 char* pub = sym_rsa_export_public_key("./keys");
 sym_free_string(pub);
 ```

 

 ### Custom Schema

 c

 ```
 sym_db_set_schema(
     "CREATE TABLE IF NOT EXISTS my_table (id INTEGER PRIMARY KEY, name TEXT);"
 );
 sym_db_create_builtin("mydata.db", &db);
 ```

 

------

 ## Exported Functions

 | Category      | Functions                                                    |
 | ------------- | ------------------------------------------------------------ |
 | Lifecycle     | `sym_db_open` `sym_db_close` `sym_db_create_encrypted` `sym_db_open_encrypted` `sym_db_create_builtin` `sym_db_open_builtin` `sym_db_open_builtin_with_key` |
 | SQL Execution | `sym_db_exec`                                                |
 | Query         | `sym_db_query` `sym_async_query` `sym_async_query_batch` `sym_query_progress` `sym_query_row_count` `sym_query_col_count` `sym_query_get` `sym_query_col_name` `sym_query_free` |
 | Async Write   | `sym_async_start` `sym_async_submit` `sym_async_stop` `sym_async_pending` |
 | Buffer Pool   | `sym_buffer_start` `sym_buffer_write` `sym_buffer_flush` `sym_buffer_stop` `sym_buffer_pending` |
 | RSA Key       | `sym_rsa_generate_keypair` `sym_rsa_has_keypair` `sym_rsa_export_public_key` `sym_free_string` |
 | Schema        | `sym_db_set_schema` `sym_db_get_schema_version`              |
 | mmap          | `sym_db_set_mmap_size` `sym_db_get_mmap_size`                |
 | SIMD          | `sym_has_simd`                                               |
 | Error         | `sym_db_last_error`                                          |
 | Column Crypto | `sym_col_crypto_create/destroy/encrypt/decrypt/hmac/free_string`, `sym_col_key_generate/rotate/free`, `sym_col_error_string` |
 | Typed Params  | `sym_db_bind_params`                                         |

------

 ## Security Boundary & SQL Injection Hardening

 > Aligned with SQLite-applicable findings from `SymphonySpec/Audit/SQL 注入审计2026-11-02.md`.

 - **Raw SQL trust boundary**: `sym_db_exec` executes arbitrary SQL (needed for DDL/migration). **Never concatenate user input into SQL text**; bind all user input via `sym_db_exec_params` or `sym_db_bind_params` (TEXT/INT64/DOUBLE/BLOB/NULL).
 - **Stacked queries disabled**: `sym_db_exec`, `sym_db_exec_params` and `sym_db_bind_params` enforce a single-statement gate via `sqlite3_prepare_v2` + `pzTail`; `'; DROP TABLE ...'` returns `SYM_ERR_SQL`.
 - **LIKE escaping**: `sym_sql_escape_like(input, '\\')` escapes `%`, `_` and the escape character; free with `sym_free_string`; query with `... LIKE ? ESCAPE '\'`.
 - **Error sanitization**: `sym_db_set_error_detail(1)` makes `sym_db_last_error()` return generic code-only messages without leaking SQL/table/schema names; `sym_db_last_error_code()` returns the `SymphonyError` value (level 0 = detailed by default).

 | Code | Symbol | Meaning |
 |------|--------|---------|
 | 0-7 | `SYM_OK` / `SYM_ERR_OPEN` / `KEY` / `ENCRYPT` / `SQL` / `BUSY` / `NOT_FOUND` / `INTERNAL` | Core errors |
 | 8 | `SYM_ERR_NOT_SYMPHONY_DB` | Invalid `.sym` sidecar magic |
 | 9 | `SYM_ERR_VERSION_TOO_NEW` | `.sym` version newer than supported |
 | 10 | `SYM_ERR_KEY_MISMATCH` | Master key verification failed |
 | 11 | `SYM_ERR_MODE_MISMATCH` | Requested mode differs from `.sym` |
 | 12 | `SYM_ERR_METADATA` | Metadata / HMAC verification failed |
 | >=100 | `SYM_ERR_USER_RESERVED` | Reserved for user-defined codes |

 ## Contributing

 1. Fork this repository
 2. Create a new branch: `Feat_xxx`
 3. Commit your changes (follow the project's code style)
 4. Submit a Pull Request

 ## License

 This repository is licensed under [AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.html).

 For commercial use in closed-source projects, please contact the author for a commercial license.

 ## Author

 **Kingsley | Kaixin9611**

 - 📧 Email: [1312144+KingsleyQi@user.noreply.gitee.com]()

------

  If you find this project helpful, please ⭐ Star it to show your support!
