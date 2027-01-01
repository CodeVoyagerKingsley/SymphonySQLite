> 🌐 Language: English | [中文](README.md)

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

<p align="center">A high-performance SQLite wrapper library — built-in AES-256-GCM-SIV whole-database encryption, RSA-4096 key protection, AES-256-GCM column-level encryption, asynchronous lock-free writes, and SIMD acceleration.</p>

> Current version v2.7.0. See [CHANGELOG.md](CHANGELOG.md) for the full change history.

---

## Introduction

**SymphonySQLite** is a C/C++ library that brings enterprise-grade encryption and blazing-fast write performance to SQLite. It features RSA-4096 key management, column-level encryption, asynchronous non-blocking writes, SIMD acceleration, and a zero-config built-in key mode enabling encrypted database integration in minutes. Built for high-performance local storage scenarios.

### Key Features

- **Dual-layer encryption**
  - Whole-database: new databases default to **AES-256-GCM-SIV** (RFC 8452, sqlite3mc 2.8.0 `aes256gcm`, 28-byte reserved, page-number/header AAD authentication); legacy **ChaCha20-Poly1305** databases (32-byte reserved) remain transparently readable; AES data keys are wrapped by RSA-4096 (OAEP-SHA256)
  - Page-cipher compatibility & migration (plans/24): new databases write AES-256-GCM-SIV; old ChaCha20-Poly1305 databases (including `.sym` v1/v2/v3) open transparently; `sym_db_backup`/`sym_db_rekey` preserve the source cipher without silent switching; use `sym_db_migrate_encryption` for explicit migration; older library versions cannot open new AES-GCM-SIV databases; `.sym` byte layout and migration journal stay v1/v2/v3 compatible
  - Column-level cryptography: AES-256-GCM + HMAC-SHA256, dynamically loading the SymphonyCrypto runtime library at runtime (Windows `SymphonyCrypto.dll` / Linux `libsymphonycrypto.so`, requires >= 2.0.0); CMake stages it next to build outputs, zero static dependency at compile time
- **Four key modes (keyMode 0-3)**: Plaintext key / Local PEM / Built-in key pair / External PEM
- **Master-password two-layer key architecture (keyMode=4, ADR-014)**: PBKDF2-HMAC-SHA512(password, salt16) -> KEK wrapping independently generated DEK_mc (whole-db) and DEK_sym (column) with AES-256-GCM, stored separately in `.sym` v2; password change only re-wraps DEKs (WRAP_ONLY, data pages untouched); supports DEK_sym version rotation (FULL_ROTATE)
- **Lock/unlock mechanism APIs**: `sym_db_lock()` / `sym_db_unlock()` (wipe in-memory KEK/DEKs and close connection; no built-in timer, caller decides when), `sym_secure_memcmp()`, `sym_lock_memory()`
- **Self-describing encryption mode (ADR-013)**: `.sym` sidecar + `_sym_enc_meta` system table; four encryption modes (whole-db / column / table / hybrid) auto-detected on open, zero migration for legacy databases
- **Security hardening** — key zeroing, XOR obfuscation (symmetric operation, not encryption), path traversal blocking, error message sanitization
- **SQL injection prevention** — typed parameter binding (TEXT/INT64/DOUBLE/BLOB/NULL), single-statement gate (stacked queries blocked), LIKE wildcard escaping
- **Asynchronous lock-free write queue** — non-blocking, 28x faster
- **Batch buffer pool** — automatic small-write merging, 150x faster
- **Full CRUD** — Insert/Update/Delete + 3 query modes (Sync / Async Row-by-Row / Async Batch) + progress polling
- **SIMD acceleration** — SSE4.2 / AVX2 (aligned with the CMake switch)
- **mmap I/O** — configurable memory-mapped I/O
- **Database management** — online backup, key rekeying
- **Pure C ABI** — 94 exported functions (including legacy-name compatibility aliases), callable from any language
- **34 CTest entries all passing** — split `test_01`~`test_25` / `test_27` / `test_28` sources producing a single `test_main.exe` (33 registered groups: 27 functional + internal utils + column crypto + 4 smoke), with `--only <name>` / `--loop <N>` / `--help`; CTest dispatches the same exe with args, `ctest -L smoke` for quick trunk verification

### Performance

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

```text
┌─────────────────────────────────────────────────────────────┐
│                     Public API Layer                        │
│                   (SymphonySQLite.h)                        │
├─────────────────────────────────────────────────────────────┤
│                 Asynchronous Write Layer                    │
│    ┌─────────────────┐      ┌─────────────────────────┐     │
│    │ AsyncWriteQueue │      │       BufferPool       │     │
│    │  (Non-blocking) │      │  (Batch Merge Write)  │     │
│    └─────────────────┘      └─────────────────────────┘     │
├─────────────────────────────────────────────────────────────┤
│                  Encryption Engine Layer                    │
│    ┌─────────────────┐      ┌─────────────────────────┐     │
│    │  RSA-4096 Key    │      │  AES-256-GCM-SIV       │     │
│    │  (Local/Built-in)│      │   (sqlite3mc Engine)   │     │
│    └─────────────────┘      └─────────────────────────┘     │
│    ┌─────────────────┐      ┌─────────────────────────┐     │
│    │  .sym sidecar   │      │  Column Crypto (AES-256- │     │
│    │  + _sym_enc_meta│      │  GCM + HMAC, dynamic)   │     │
│    └─────────────────┘      └─────────────────────────┘     │
├─────────────────────────────────────────────────────────────┤
│                   Infrastructure Layer                      │
│    ┌─────────────────┐      ┌─────────────────────────┐     │
│    │   SIMD Accel.   │      │   Schema Management     │     │
│    │  (SSE4.2/AVX2) │      │  (Built-in / Custom)   │     │
│    └─────────────────┘      └─────────────────────────┘     │
├─────────────────────────────────────────────────────────────┤
│                      Storage Layer                           │
│              (sqlite3mc Encrypted Database)                 │
└─────────────────────────────────────────────────────────────┘
```

Core module description:

| Module                | Description                                                                                       |
| --------------------- | -------------------------------------------------------------------------------------------------- |
| **AsyncWriteQueue**   | Non-blocking write queue; background Writer thread executes tasks in batches                        |
| **BufferPool**        | Batches SQL statements, commits when threshold reached, reducing transaction overhead              |
| **Encryption Engine** | Page layer default AES-256-GCM-SIV (RFC 8452), legacy ChaCha20-Poly1305 readable + RSA-4096 asymmetric key management |
| **Column Crypto**     | ColCryptoAdapter dynamically loads the SymphonyCrypto runtime library (Windows `SymphonyCrypto.dll` / Linux `libsymphonycrypto.so`); AES-256-GCM + HMAC-SHA256 |
| **SIMD Acceleration** | SSE4.2 / AVX2 for fast memory copy and Hex encoding                                                |
| **Schema Management** | Built-in `_sym_schema_version` version tracking with custom extension support                      |

### Key Modes (keyMode 0-3)

| keyMode | API                                 | AES-256 Data Key Source                                  | Private Key Storage                                   |
| ------- | ----------------------------------- | -------------------------------------------------------- | ----------------------------------------------------- |
| 0       | `sym_db_open`                       | Provided directly by the caller                           | Managed by the caller                                 |
| 1       | `sym_db_create/open_encrypted`      | Randomly generated, RSA-wrapped into `<db>.key` file      | `storageDir/private.pem`                              |
| 2       | `sym_db_create/open_builtin`         | Same as above                                             | Compiled into the library (XOR-obfuscated blob) or external PEM |
| 3       | `sym_db_create/open_with_pem`        | Same as above                                             | External PEM provided by the caller                   |
| 4       | `sym_db_create_with_config/open_ex` (key_mode=4) | PBKDF2-HMAC-SHA512 password -> KEK wrapping DEK_mc/DEK_sym (`.sym` v2) | None (KEK in memory, wiped by `sym_db_lock`) |

### Encryption Modes (ADR-013/020, `SymEncryptMode`)

| Value | Macro                 | Meaning                                                                    |
| ----- | --------------------- | -------------------------------------------------------------------------- |
| 0     | `SYM_MODE_WHOLE_DB`   | Whole-database page encryption (legacy DBs without `.sym` fall back here)   |
| 1     | `SYM_MODE_COLUMN`     | Per-column encryption (v3 no page layer + column policies)                  |
| 2     | `SYM_MODE_TABLE`      | Per-column policies over all supported columns of a table                   |
| 3     | `SYM_MODE_HYBRID`     | Orthogonal page layer + column layer                                        |
| 4     | `SYM_MODE_NONE`       | Explicitly unencrypted (no page/column keys, `.sym` v3)                     |

> The page layer (`DEK_mc`, sqlite3mc) and column layer (`DEK_sym`, `sym_col_*`) are orthogonal; `NONE` disables both and does not depend on SymphonyCrypto. Column/table encryption remains explicit in the application layer (no SQL transparency); supported columns must be TEXT and not PK/FK/unique or ordinary index/generated/`WITHOUT ROWID`, otherwise migration preflight rejects.

---

## Installation

### Dependencies

- CMake 3.20+
- C++20 compatible compiler (MSVC 2022 / GCC 10+ / Clang 10+)
- OpenSSL 3.x
- sqlite3mc 2.8.0 (SQLite 3.54.1 core, included in `3rdparty/`, no additional download required; page layer supports `aes256gcm`/AES-256-GCM-SIV and legacy `chacha20`)
- SymphonyCrypto runtime library (bundled prebuilt module in `3rdparty/SymphonyCrypto/`, required only for column-level crypto, loaded dynamically at runtime; CMake copies it next to build outputs; the prebuilt Linux `.so` statically links OpenSSL 4 and the C++ runtime, depending only on glibc `libc.so.6`, so no OpenSSL 4 runtime installation is required)

### Method 1: Release Packages (Recommended)

GitHub Releases (tag `v2.7.0`) publish these assets plus a unified `SHA256SUMS`:

- `SymphonySQLite-2.7.0-linux-x64-gcc.tar.gz` (shared)
- `SymphonySQLite-2.7.0-linux-x64-gcc-static.tar.gz` (static, separate `-static` package)
- `SymphonySQLite-2.7.0-windows-x64-mingw64.zip` (shared)
- `SymphonySQLite-2.7.0-windows-x64-msvc.zip` (shared)

Archives contain `include/`, `bin/`, `lib/`, `lib/cmake/SymphonySQLite/`, `LICENSE`, `THIRD-PARTY-NOTICES.md`, `README.md` / `README.en.md` and `CHANGELOG.md`. Consumer projects use the CMake package config:

```cmake
find_package(SymphonySQLite 2.7.0 CONFIG REQUIRED)
target_link_libraries(your_target PRIVATE SymphonySQLite::SymphonySQLite)
```

Example configure command:

```bash
cmake -S your_project -B build -DCMAKE_PREFIX_PATH=/path/to/SymphonySQLite-2.7.0-linux-x64-gcc
```

- **Shared packages**: the consumer `INTERFACE_LINK_LIBRARIES` does not expose OpenSSL, so no manual OpenSSL link is required; place runtime libraries as described in Runtime dependencies below.
- **Static package**: `SymphonySQLiteConfig.cmake` calls `find_dependency(OpenSSL)` (and `find_dependency(Threads)` on Unix) and exports `SYMPHONYSQLITE_STATIC_DEFINE`; consumers must provide OpenSSL development libraries and, on MinGW/GCC, link with the C++ driver (or explicitly link the C++ runtime) because the implementation is C++ behind a C ABI.
- **Windows CRT**: the MSVC shared package uses the dynamic CRT (`/MD`, requires VC++ Redistributable); a manual default Release build still uses `/MT`. Static packages and manual Release `/MT` consumers must use matching CRT settings. Public headers contain UTF-8 Chinese comments; MSVC CMake consumers automatically receive `/utf-8` through the exported target—add `/utf-8` explicitly when compiling manually without CMake.
- **Runtime libraries**: on Windows keep `bin/SymphonyCrypto.dll` next to `SymphonySQLite.dll` (or on `PATH`) — the bundled DLL uses the MSVC `/MT` static CRT and static OpenSSL, importing only Windows system DLLs with no VC++ Redistributable or CRT runtime dependency; MinGW packages bundle `libstdc++-6.dll` / `libgcc_s_seh-1.dll` / `libwinpthread-1.dll`; MSVC packages bundle OpenSSL runtime DLLs when built with dynamic OpenSSL. On Linux `bin/libsymphonycrypto.so` statically links OpenSSL 4 and the C++ runtime and depends only on glibc, so no `libcrypto.so.4` / `libssl.so.4` installation is required, while `libSymphonySQLite.so` requires the OpenSSL 3 runtime (`libcrypto.so.3` / `libssl.so.3`) and the system C++ runtime.

### Method 2: CMake add_subdirectory

```cmake
add_subdirectory(path/to/SymphonySQLite)
target_link_libraries(your_target PRIVATE SymphonySQLite)
```

### Method 3: Direct Build

```bash
git clone https://gitee.com/KingsleyQi/SymphonySQLite.git
cd SymphonySQLite
cmake -B build -G "Visual Studio 17 2022"  # Windows
cmake -B build                              # Linux
cmake --build build --config Release
ctest --test-dir build -C Release -j4       # Run all tests in parallel
# Static build (separate build tree for -static packages):
cmake -B build-static -DCMAKE_BUILD_TYPE=Release -DSYMPHONY_BUILD_STATIC=ON -DBUILD_TESTS=OFF
cmake --build build-static -j4
```

### Method 4: Package Manager (Coming Soon)

vcpkg / Conan support is planned.

### Release and Development Verification Notes

- Release workflow, consumer smoke tests, independent MSVC ASan and `/RTC1` jobs, and Nightly fuzz budget/corpus/crash issue handling are documented in [`docs/release.md`](docs/release.md).
- Persistent format hard rule: any change to column ciphertext / `.sym` v1/v2/v3 / migration journal / page ciphertext must **bump the version + provide a read-old/write-new or migration path + highlight it in the `Compatibility / Data Format` section of `CHANGELOG.md`**.

---

## Usage

### Quick Start — Built-in Key Mode (Zero Config)

```c
#include "SymphonySQLite.h"

SymphonyDB* db = NULL;
sym_db_create_builtin("mydata.db", &db);
sym_db_exec(db, "CREATE TABLE IF NOT EXISTS t (id INTEGER, data TEXT)");
sym_db_exec(db, "INSERT INTO t VALUES (1, 'hello')");
sym_db_close(db);
```

### Self-Describing Encryption Mode (new in v2.6.0, ADR-013)

```c
SymEncryptConfig cfg = {0};
cfg.mode = SYM_MODE_HYBRID;
cfg.master_key = "0123456789abcdef0123456789abcdef";
cfg.master_key_len = 32;

sym_db_create_with_config("mydata.db", &cfg, 0, &db);  // key_mode=0: master key is the AES key
sym_db_exec(db, "INSERT INTO t VALUES (1, 'hello')");

// Register column-level encryption metadata into _sym_enc_meta (used with sym_col_*)
sym_db_set_encrypted_column(db, "accounts", "password", 1, 2, NULL);
sym_db_close(db);

// Reopen: the .sym sidecar identifies the mode and verifies the master key automatically
sym_db_open_with_config("mydata.db", &cfg, &db);
SymEncryptMode m = sym_db_get_encrypt_mode(db);  // SYM_MODE_HYBRID

// Enumerate encrypted columns/tables
SymEncryptedColumnInfo* cols = NULL;
size_t count = 0;
sym_db_list_encrypted_columns(db, &cols, &count);
sym_free_encrypted_columns(cols, count);
```

### Asynchronous Write (High Throughput)

```c
sym_async_start(db);

sym_async_submit(db, [](SymphonyDB* d, void* sql) -> int {
    return sym_db_exec(d, (const char*)sql) == SYM_OK ? 0 : -1;
}, (void*)"INSERT INTO t VALUES (1, 'async')");

sym_async_stop(db);
```

### Buffer Pool (Batch Merge)

```c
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

```c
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

```c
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

```c
sym_db_set_schema(
    "CREATE TABLE IF NOT EXISTS my_table (id INTEGER PRIMARY KEY, name TEXT);"
);
sym_db_create_builtin("mydata.db", &db);
```

---

## Exported Functions

94 exported C ABI functions in total (canonical API + deprecated compatibility aliases; `SymphonySQLite.h` is the single public entry and includes `SymColCrypto.h`, usable from C/C++; index generated by `scripts/gen_api_docs.py`, queryable via `scripts/query_docs.py`):

| Category                  | Functions                                                                                                                                       |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Lifecycle                 | `sym_db_open` `sym_db_close` `sym_db_create_encrypted` `sym_db_open_encrypted` `sym_db_create_builtin` `sym_db_open_builtin` `sym_db_open_builtin_with_key` `sym_db_create_with_pem` `sym_db_open_with_pem` |
| Self-Describing Crypto    | `sym_db_create_with_config` `sym_db_open_with_config` `sym_db_get_encrypt_mode` `sym_db_set_encrypted_column` `sym_db_list_encrypted_columns` `sym_free_encrypted_columns` |
| Unencrypted & Migration   | `sym_db_create_unencrypted` `sym_db_open_unencrypted` `sym_db_inspect_encryption` `sym_db_get_column_root_key` `sym_db_migrate_encryption` `sym_db_recover_migration` |
| Key Lifecycle Mechanisms  | `sym_db_change_password` `sym_db_lock` `sym_db_unlock` `sym_db_is_locked` `sym_db_rotate_sym_key` `sym_db_get_sym_key` `sym_db_get_sym_key_version` `sym_lock_memory` `sym_unlock_memory` `sym_secure_memcmp` |
| SQL Execution             | `sym_db_exec` `sym_db_exec_params` `sym_db_exec_typed_params`                                                                                          |
| Injection & Error Control | `sym_sql_escape_like` `sym_db_set_error_detail` `sym_db_last_error_code` `sym_db_last_error`                                                     |
| Query                     | `sym_db_query` `sym_db_query_params` `sym_async_query` `sym_async_query_batch` `sym_query_progress` `sym_query_row_count` `sym_query_col_count` `sym_query_get` `sym_query_col_name` `sym_query_free` |
| Async Write               | `sym_async_start` `sym_async_submit` `sym_async_stop` `sym_async_pending`                                                                         |
| Buffer Pool               | `sym_buffer_start` `sym_buffer_write` `sym_buffer_flush` `sym_buffer_stop` `sym_buffer_pending`                                                   |
| RSA Key                   | `sym_rsa_generate_keypair` `sym_rsa_has_keypair` `sym_rsa_export_public_key` `sym_free_string`                                                   |
| Schema                    | `sym_db_set_schema` `sym_db_get_schema_version`                                                                                                   |
| Database Management       | `sym_db_rekey` `sym_db_backup`                                                                                                                    |
| mmap / SIMD / Version     | `sym_db_set_mmap_size` `sym_db_get_mmap_size` `sym_has_simd` `sym_version`                                                                        |
| Column Crypto             | `sym_col_create` `sym_col_create_with_config` `sym_col_destroy` `sym_col_loaded` `sym_col_encrypt` `sym_col_decrypt` `sym_col_hmac` `sym_free_string` `sym_col_last_error` `sym_col_generate_key` `sym_col_rotate_key` `sym_col_free_key` `sym_col_error_string` |

> **API naming convention (ADR-018)**: public functions use `sym_<domain>_<verb>[_<object>]`; public types use `Sym*` (legacy `SymphonyDB` / `SymphonyError` remain documented exceptions). Old names `sym_db_bind_params` / `sym_db_create_ex` / `sym_db_open_ex` / `sym_db_current_sym_key_version` / `sym_col_crypto_*` / `sym_col_key_*` remain exported as deprecated compatibility aliases; new code should use the canonical names above and free column strings with `sym_free_string`.

---

## Security Boundary & SQL Injection Hardening

Aligned with the SQLite-applicable findings from `SymphonySpec/Audit/SQL 注入审计2026-11-02.md`:

- **Raw SQL trust boundary**: `sym_db_exec` executes arbitrary SQL (needed for DDL/migration). **Never concatenate external input into SQL text**; bind all external input via `sym_db_exec_params` or `sym_db_exec_typed_params` (TEXT/INT64/DOUBLE/BLOB/NULL).
- **Stacked queries disabled**: `sym_db_exec`, `sym_db_exec_params` and `sym_db_exec_typed_params` enforce a single-statement gate via `sqlite3_prepare_v2` + `pzTail`; `'; DROP TABLE ...'` returns `SYM_ERR_SQL`.
- **LIKE escaping**: `sym_sql_escape_like(input, '\\')` escapes `%`, `_` and the escape character; free with `sym_free_string`; query with `... LIKE ? ESCAPE '\'`.
- **Error sanitization**: `sym_db_set_error_detail(1)` makes `sym_db_last_error()` return generic code-only messages without leaking SQL/table/schema names; `sym_db_last_error_code()` returns the `SymphonyError` value (level 0 = detailed by default).
- **Plaintext memory hygiene boundary (plans/22)**:
  - Every library-allocated string released through `sym_free_string()` is cleansed with `OPENSSL_cleanse` (payload and trailing NUL) before `free`; plaintext returned by `sym_col_decrypt()` must be released via `sym_free_string()`; direct `free()` does not guarantee erasure.
  - On the `sym_col_decrypt()` path, `ColCryptoAdapter` copies the DLL-returned plaintext, wipes the original DLL buffer (including trailing NUL), then invokes the DLL `sym_free_string`; the SQLite-side copy is wiped by `sym_free_string()`.
  - The migration engine clears `MigValue` text/blob buffers, `MigColSpec` key/password/private-key copies, digest row buffers and `QueryResult` caches at scope end; `SymphonyDB` destruction wipes keys, private-key PEM, `lastError` and the key ring.
  - SymphonyCrypto source audit and runtime hardening (Linux v2.0.6 / Windows DLL v2.0.5): returned plaintext strings use independent `malloc` allocations (no arena/pool), and `sym_crypto_free_string` calls `OPENSSL_cleanse` on the payload and trailing NUL; the Linux 2.0.6 runtime additionally wipes decrypt/encrypt and file-path temporary plaintext buffers and unwrapped key buffers, and clears `symKey`/`wrappedKey`/`lastError` in `sym_crypto_ctx_destroy` before release; the Linux `.so` statically links the C++ runtime and OpenSSL 4.0.2 (depending only on glibc) and is built with the OpenSSL `master_key` thread-local key cleanup patch, fixing the pthread/TLS key leak after ~1024 repeated `dlopen → call → dlclose` cycles (the bundled Windows DLL remains 2.0.5 / OpenSSL 4.0.x with the same latent risk, to be fixed together with the cross-platform OpenSSL 4.1.1 upgrade, CR-P0-03); the Windows DLL uses the MSVC `/MT` static CRT with static OpenSSL (importing only Windows system DLLs), and custom-linked Linux DSOs provide `__dso_handle`/`__cxa_finalize` cleanup and request `OPENSSL_cleanup()` so exit after `dlclose` is safe and OpenSSL global allocations are released; the SQLite adapter also wipes the original DLL buffer, leaving no second uncleared plaintext copy.
  - Boundary: this reduces residual risk in process user-space heap/stack buffers only; physical erasure (swap/core dump/SSD/crash dumps) is out of scope. `sym_db_query` callback arguments are borrowed from SQLite and not cached by the library; callers must handle copies. `sym_db_last_error()` may contain SQL error text, so sensitive literals should not be concatenated into raw SQL.
- **RAII and resource ownership (plans/26)**: the public C ABI keeps opaque handles with explicit release APIs (`sym_db_close`, `sym_query_free`, `sym_free_string`, etc.), while internal C++ uses custom-deleter `unique_ptr`, `sym::ScopeExit`, and secure cleanup guards for SQLite statements, async query buffers, column-crypto adapters and OpenSSL key objects so destructors and error paths release resources automatically; `SymphonyDB` destruction uniformly stops the queue, flushes the buffer pool, closes Reader/main handles, and clears sensitive fields; see [docs/raii.md](docs/raii.md) for the rules and review checklist.

### Error Codes

| Code  | Symbol                                                       | Meaning                                       |
| ----- | ------------------------------------------------------------ | --------------------------------------------- |
| 0     | `SYM_OK`                                                     | Success                                       |
| 1-7   | `SYM_ERR_OPEN` / `KEY` / `ENCRYPT` / `SQL` / `BUSY` / `NOT_FOUND` / `INTERNAL` | Core errors                |
| 8     | `SYM_ERR_NOT_SYMPHONY_DB`                                    | Invalid `.sym` sidecar magic                  |
| 9     | `SYM_ERR_VERSION_TOO_NEW`                                    | `.sym` version newer than supported           |
| 10    | `SYM_ERR_KEY_MISMATCH`                                       | Master key verification failed                |
| 11    | `SYM_ERR_MODE_MISMATCH`                                      | Requested mode differs from `.sym`            |
| 12    | `SYM_ERR_METADATA`                                           | Metadata / HMAC verification failed           |
| 13    | `SYM_ERR_LOCKED`                                             | Database locked (keys wiped)                  |
| 14    | `SYM_ERR_UNSUPPORTED`                                        | Unsupported policy/column type/operation      |
| 15    | `SYM_ERR_MIGRATION`                                          | Encryption migration or recovery failed       |
| >=100 | `SYM_ERR_USER_RESERVED`                                      | Reserved for custom extensions                 |

---

## Deployment & Operational Constraints

Based on the SQLite risk matrix assessment in `plans/12-SQLITE-RISK-MATRIX.md`:

### Connection-level defaults (identical on main and Reader connections)

> **Concurrency and WAL tuning guide**: lock/WAL model, checkpoint modes, PRAGMA scopes, multi-process boundaries, L0-L3 upgrade matrix and local benchmark baseline are documented in [`docs/concurrency.md`](docs/concurrency.md). Default release packages already include the recommended configuration; prebuilt Release packages can be used directly without selecting CMake compile options or modifying source code. Compile-time options are for maintainers/CI only.

| PRAGMA | Default | Purpose |
|--------|---------|---------|
| `busy_timeout` | `5000` (ms) | Wait on write-lock contention instead of failing immediately with `SQLITE_BUSY` |
| `trusted_schema` | `OFF` | Prevent malicious VIEW/TRIGGERs from invoking functions/virtual tables in schema |
| `foreign_keys` | `ON` | Explicitly enable foreign-key enforcement (off by default in SQLite) |

### Files & deployment

- **File permissions**: `.db`, `.key`, `.sym` and `storageDir/private.pem` (keyMode 1) are sensitive files; restrict to the service account only (POSIX 0600 / dir 0700; tighten Windows directory ACLs).
- **Network filesystems**: NFS/SMB shared multi-process access to the same database is not supported (unreliable locking may corrupt data).
- **Journal files**: never manually delete or replace `-wal` / `-shm` / `-journal`; SQLite recovers automatically after interruptions.
- **Hot backup**: always use `sym_db_backup` (keyed destination + Backup API consistent snapshot + sidecar copy); never copy the database file directly while transactions are active.
- **Synchronous mode**: keep the default `synchronous=FULL`; do not switch it to `OFF`.
- **mmap**: disabled by default, only enabled after calling `sym_db_set_mmap_size`; ensure the process never writes past mapped memory bounds.
- **Dangerous PRAGMAs**: `sym_db_exec` is a raw trust boundary; external input must not be passed through this interface, and `PRAGMA writable_schema=ON`, `PRAGMA journal_mode=OFF/MEMORY`, and `PRAGMA schema_version` tampering must not be used in sessions.
- **Long transactions**: AsyncWriteQueue transactions only wrap one batch callback; avoid slow operations (e.g. network calls) inside callbacks to keep write-lock hold times short.
- **Capability boundaries**: embedded single-node library (no replication/sharding, no multi-host shared database); suitable for up to tens of GB with low write concurrency.
- **Engine security updates**: bundled sqlite3mc is upgraded to **2.8.0 / SQLite 3.54.1** (upstream security fixes and revised AES implementations); engine-level CVEs are fixed by upgrading `3rdparty/sqlite3mc` (run full CTest before upgrading).

---

## Testing & CI

- **Tests**: split sources (`test_01`~`test_25`, `test_27_encryption_migration`, `test_28_page_cipher`, `test_col_crypto.c`, `internal/test_26_internal_utils.cpp`, `test_smoke.cpp`) registered by `test_main.cpp` and linked into a **single `test_main.exe`** (33 registered groups); `test_main` runs all by default, `--only <name>` runs one group, `--loop <N>` repeats a group or all, `--help` lists groups; `ctest -C Debug -j4` runs 34 entries, all passing (33 `--only` entries + 1 full `SymphonySQLiteTests`; coverage additions: `test_25_coverage_edges` 19 checks (including 25s plaintext memory hygiene) + `test_26_internal_utils` 3 checks + `test_28_page_cipher` 13 page-cipher/migration checks)
- **Unified test summary (plans/20)**: `test_main` prints per-group/per-assertion `Passed/Failed/Skipped`, elapsed time, `=== FAILURES (N) ===` (`group/file:line/message/context/expected/actual/repro/full_log`, truncated/redacted/deduplicated, max 20/group and 200/global) and `=== SUMMARY ===`; `--loop` prints per-round summary and cumulative total; zero-assertion groups fail with `no assertions executed`; `test_col_crypto.c` replaces `assert()` aborts with counted failures; full log is written to `test_output*/.../test_main.log`; CTest emits JUnit XML, CI uses `scripts/ci_test_summary.py` to write Step Summary and concise `::error` annotations, and uploads full logs/JUnit as artifacts
- **CTest layers**: labels `smoke` (4 entries, timeout 30s) / `col_crypto` (1 entry) / `full` (27 functional + internal utils + full, timeout 300/60/420s); `ctest -L smoke` for quick trunk verification (standalone `.github/workflows/smoke.yml`; `SYMPHONY_BUILD_FULL_TESTS=OFF` still builds only one `test_main.exe`)
- **Parallel isolation**: each CTest `--only <name>` entry uses a dedicated `SYMPHONY_TEST_DIR`, spawning multiple processes of the same `test_main.exe` for conflict-free `ctest -j4`
- **CI** (`.github/workflows/ci.yml` + `.github/workflows/smoke.yml` + `.github/workflows/nightly.yml`):
  - Linux / GCC (with ccache), Windows / MinGW64 and Windows / MSVC 2022 builds with parallel tests (`ctest -j4`); all three chains explicitly verify SymphonyCrypto tests run to completion with no `[SKIP]` (CMake stages `SymphonyCrypto.dll` / `libsymphonycrypto.so`, no column-crypto test skip)
  - Linux ASan + UBSan
  - Windows MSVC dedicated jobs: `windows-msvc-asan` (Debug + `/MDd` + `/fsanitize=address`; verifies ASan and MSVC ABI/CRT only, not UBSan) and separate `windows-msvc-rtc` (Debug + `/RTC1`, never combined with ASan; `SYMPHONY_MSVC_ASAN` / `SYMPHONY_MSVC_RTC` default OFF and do not change existing Release `/MT` artifacts)
  - CMake package consumer smoke: Linux shared+static (`find_dependency(OpenSSL/Threads)` for static), MinGW shared and MSVC shared build/link/run standalone consumers via `find_package(SymphonySQLite CONFIG REQUIRED)`; shared configuration does not require OpenSSL/Threads
  - gcovr coverage (produces `coverage.json` / `coverage.xml` / `coverage/index.html`); 80% total line coverage gate and 80% PR/push diff coverage gate (`diff-cover`; local reference baseline: 87.7% total, 88.4% production `src/`)
  - Static analysis (Linux): clang-tidy (`clang-analyzer-*` + `bugprone-*`) and cppcheck (error/warning) compared against `ci/baselines/*.json` to block only new serious findings; `scripts/check_versions.py` validates version and API index consistency
  - Local commit gates (plans/20, see [`docs/commit-gates.md`](docs/commit-gates.md)): `python scripts/setup_hooks.py` enables `core.hooksPath=.githooks`; pre-commit runs clang-format, `git diff --cached --check`, blocks temporary/sensitive/private-key files and checks version/API consistency, commit-msg validates bilingual Conventional Commits; pre-push incrementally builds `test_main` + runs `ctest -L smoke` + affected groups within a ~55s budget (full non-aggregate CTest for source/infra changes; `SYMPHONY_BUILD_DIR` selects the build dir), with no skip switch; `--no-verify`/`--skip-tests` are forbidden
  - Release (`.github/workflows/release.yml`, `v*` tag or `workflow_dispatch` dry-run): Linux GCC shared, Linux GCC static, Windows MinGW64 shared and Windows MSVC shared packages; generates `SHA256SUMS`, release notes (matching CHANGELOG section + Compatibility / Data Format) and uploads assets / creates GitHub Release; package layout and runtime dependencies are in [`docs/release.md`](docs/release.md)
  - Nightly (schedule / workflow_dispatch only, Linux): Mull mutation testing (separate parallel job) + libFuzzer/ASan fuzzing (4 targets: `.sym` v1/v2/v3, parameter binding/query, migration config boundaries, column ciphertext parsing); 1800s total fuzz budget split across targets, persistent corpus cache/artifacts, crash inputs uploaded and deduplicated issues created by `target + stack hash + commit` (`issues: write` scoped to the fuzz job); `scripts/fuzz_ci.py` writes JSON report/Step Summary and `scripts/mull_summary.py` prints killed/survived/not_covered/timeout/score summary; no Windows/macOS mutation or fuzzing
  - Build artifacts uploaded per chain (chain name + commit sha, 7-day retention); Doxygen API documentation and `docs/api_index.json` uploaded as docs artifact (7-day retention); on push to master/main, Doxygen HTML is deployed to GitHub Pages (Source=GitHub Actions) at `https://codevoyagerkingsley.github.io/SymphonySQLite/`
- **API index**: `python scripts/gen_api_docs.py` generates `docs/api_index.json`; `python scripts/query_docs.py <name>` queries it

---

## Spec Documentation System

This project is paired with a dedicated specification repository, `SymphonySpec/SymphonySQLite`, the single authoritative record of architecture and decisions:

| Document                      | Description                                                                                          |
| ----------------------------- | ------------------------------------------------------------------------------------------------------ |
| `00-INDEX.md`                 | Master index of the documentation system                                                              |
| `01-STATE.md`                 | Single authoritative current state (version, architecture, modules, APIs, known issues)               |
| `02-DECISIONS.md`             | Architecture Decision Records (including ADR-016/017/018/019/020; see also `docs/adr/` ADR-014/015)           |
| `03-NEVER-RETRY.md`           | Anti-pattern list NEVER-001 ~ NEVER-042 (incl. Shell Here Document and WSL bans)                              |
| `AI_SESSION_BOOTSTRAP.md`     | AI collaboration session rules BS-001 ~ BS-010 (incl. BS-004 rules 9/11 and BS-008 archiving procedure)        |
| `plans/`                      | Implementation plans (defect remediation / test split / column crypto / encryption mode / SQL injection hardening / CI construction / quality gates / API naming governance / coverage >=80% governance / unencrypted mode & selective migration / single parameterized test executable, 19 documents) |
| `log/`                        | Daily development logs (archived by date)                                                             |
| `docs/archive/`               | Historical archived files                                                                             |

Security audit archive: `SymphonySpec/Audit/SQL 注入审计2026-11-02.md` (the basis for this repository's SQL injection hardening).

---

## Contributing

1. Fork this repository
2. Create a new branch: `Feat_xxx`
3. Commit changes (follow the project's code style)
4. Submit a Pull Request

## License

This repository is licensed under [AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.html) (full text in [`LICENSE`](./LICENSE)).

Third-party component notices (BSD 2-Clause / MIT / Public Domain / Apache-2.0, etc.) are listed in [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md); include it when distributing binaries.

Commercial licensing for closed-source projects is available via the contact information below.

## Maintainer

**Kingsley | Kaixin9611**

- Email: <1312144+KingsleyQi@user.noreply.gitee.com>

## Contact & Support

- Commercial licensing / technical support: see above

---

Issue reports and feature contributions are submitted through the repository Issue / Pull Request channels.
