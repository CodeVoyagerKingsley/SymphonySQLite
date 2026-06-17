# SymphonySQLite

## Introduction

**SymphonySQLite** — A C/C++ library that brings enterprise-grade encryption and  blazing-fast write performance to SQLite. Featuring RSA-4096 key  management, asynchronous non-blocking writes, and SIMD acceleration,  with a zero-config built-in key mode that lets you integrate an  encrypted database in just 5 minutes. Built for high-performance local  storage scenarios.

## Software Architecture

This project adopts a layered modular design with clear separation of concerns:

text

```
┌─────────────────────────────────────────────────────────────┐
│                      Public API Layer                      │
│                 (SymphonySQLite.h)                         │
├─────────────────────────────────────────────────────────────┤
│                    Asynchronous Write Layer                │
│    ┌─────────────────┐      ┌─────────────────────────┐    │
│    │  AsyncWriteQueue │      │      BufferPool         │    │
│    │ (Non-blocking)   │      │  (Batch Merge Write)    │    │
│    └─────────────────┘      └─────────────────────────┘    │
├─────────────────────────────────────────────────────────────┤
│                      Encryption Engine Layer               │
│    ┌─────────────────┐      ┌─────────────────────────┐    │
│    │  RSA-4096 Key    │      │   AES-256 Transparent   │    │
│    │  (Local/Built-in)│      │   Encryption (SQLite    │    │
│    └─────────────────┘      │   Encryption Extension)  │    │
│                             └─────────────────────────┘    │
├─────────────────────────────────────────────────────────────┤
│                    Infrastructure Layer                    │
│    ┌─────────────────┐      ┌─────────────────────────┐    │
│    │   SIMD Accel.    │      │    Schema Management    │    │
│    │ (SSE4.2/AVX2)   │      │  (Built-in/Custom)      │    │
│    └─────────────────┘      └─────────────────────────┘    │
├─────────────────────────────────────────────────────────────┤
│                       Storage Layer                        │
│              (sqlite3mc Encrypted Database)                │
└─────────────────────────────────────────────────────────────┘
```



**Core Module Description:**

| Module                | Description                                                  |
| --------------------- | ------------------------------------------------------------ |
| **AsyncWriteQueue**   | Asynchronous write queue with non-blocking task submission; background writer thread executes in batches |
| **BufferPool**        | Entry buffer pool that batches SQL statements and commits them when threshold is reached, reducing transaction overhead |
| **Encryption Engine** | AES-256 transparent encryption + RSA-4096 asymmetric key management |
| **SIMD Acceleration** | Leverages SSE4.2 / AVX2 to accelerate memory copy and Hex encoding |
| **Schema Management** | Built-in data model for mouse/keyboard macro scenarios, with support for custom user extensions |

## Installation

### Method 1: CMake Integration (Recommended)

cmake

```
# Add this to your CMakeLists.txt
add_subdirectory(path/to/SymphonySQLite)
target_link_libraries(your_target PRIVATE SymphonySQLite)
```



### Method 2: Direct Build

bash

```
git clone https://gitee.com/your-username/SymphonySQLite.git
cd SymphonySQLite
mkdir build && cd build
cmake ..
make -j$(nproc)
sudo make install  # Optional: install to system directory
```



### Method 3: Package Manager (Coming Soon)

Package manager support (vcpkg / Conan) is planned for future releases.

### Dependencies

- **CMake** 3.10+
- **C++17** compatible compiler (GCC 7+ / Clang 5+ / MSVC 2017+)
- **OpenSSL** 1.1.0+ (encryption support)
- **sqlite3mc** (included in the project, no additional download required)

## Usage

### Quick Start — Built-in Key Mode (Zero Configuration)

c

```
#include "SymphonySQLite.h"

// Create an encrypted database (using built-in RSA key)
SymphonyDB* db = NULL;
SymphonyError err = sym_db_create_builtin("mydata.db", &db);
if (err != SYM_OK) {
    printf("Creation failed: %s\n", sym_db_last_error(db));
    return;
}

// Execute SQL
sym_db_exec(db, "INSERT INTO macro_config (name) VALUES ('my_macro')");

// Close
sym_db_close(db);
```



### Asynchronous Write (High-Throughput Scenarios)

c

```
// Start the async queue
sym_async_start(db);

// Submit a write task (non-blocking, returns immediately)
sym_async_submit(db, [](SymphonyDB* db, void* data) -> int {
    return sym_db_exec(db, "INSERT INTO macro_event (config_id, seq, event_type) VALUES (1, 1, 'key_down')");
}, NULL);

// Wait for all tasks to complete and stop
sym_async_stop(db);
```



### Buffer Pool (Batch Merge Writes)

c

```
// Start the buffer pool with max 64 entries
sym_buffer_start(db, 64);

// Write SQL (accumulated in buffer)
for (int i = 0; i < 100; i++) {
    char sql[256];
    snprintf(sql, sizeof(sql), "INSERT INTO macro_event (config_id, seq, event_type) VALUES (1, %d, 'key_down')", i);
    sym_buffer_write(db, sql);
}

// Force flush (actually write to database)
sym_buffer_flush(db);

// Stop the buffer pool
sym_buffer_stop(db);
```



### RSA Key Pair Management (Local)

c

```
// Generate an RSA-4096 key pair to the specified directory
sym_rsa_generate_keypair("./keys", "your_password");

// Create an encrypted database using the local key
sym_db_create_encrypted("mydata.db", "./keys", "your_password", &db);

// Open an encrypted database using the local key
sym_db_open_encrypted("mydata.db", "./keys", "your_password", &db);
```



### Custom Schema

c

```
// Call this before opening the database
sym_db_set_schema(
    "CREATE TABLE IF NOT EXISTS my_table (id INTEGER PRIMARY KEY, name TEXT);"
);

// Subsequent database openings will automatically apply this schema
sym_db_create_builtin("mydata.db", &db);
```



## Contributing

1. Fork this repository
2. Create a new branch: `Feat_xxx`
3. Commit your changes (please follow the project's code style)
4. Submit a Pull Request

**Code Style Requirements:**

- C++ files use `.cpp` / `.h` extensions
- Format code using `clang-format` (configuration file is in the project root)
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) specification

## License

This repository is licensed under [AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.html).

For commercial use in closed-source projects, please contact the author for a commercial license.

## 👤 Author

**Kingsley** | **Kaixin9611**

- 📧 Email: **[1312144+KingsleyQi@user.noreply.gitee.com]()**

## 💬 Contact & Support

- Commercial Licensing / Technical Support: [1312144+KingsleyQi@user.noreply.gitee.com]()

------

> If you find this project helpful, please ⭐ Star it to show your support!
