# RAII 与资源所有权规范（plans/26）

本文件约定 SymphonySQLite 内部 C++ 资源所有权规则。公共 C ABI 与内部实现采用不同策略，避免把 C++ 所有权语义暴露给调用方。

## 1. 公共 C ABI 边界

- 对外句柄（`SymphonyDB*`、`SymColCrypto*`、`SymQueryHandle` 等）与返回字符串保持不透明原始指针/`char*` 契约，分别由 `sym_db_close`、`sym_col_destroy`、`sym_query_free`、`sym_free_string` 等显式释放。
- 边界函数不得把 C++ 异常传播到调用方；内部转换失败必须转换为既有错误码或返回 `NULL`。
- 返回敏感明文的缓冲区在释放前必须按 plans/22 规则清零；调用方直接 `free` 不属于库保证范围。
- C ABI 边界内确需裸分配/释放的少数行，必须标注 `// RAII-EXEMPT: <理由>`，由 `scripts/check_raii.py` 审阅放行。

## 2. 内部 C++ 规则

1. **禁止新增裸 owning 资源管理**：不得用裸 `new`/`delete`、`malloc`/`free`、`calloc`、`strdup`、`dlopen`/`dlclose` 成对管理内部对象；改用 `std::unique_ptr` 自定义 deleter、`std::vector`/`std::string`、`sym::ScopeExit` 或专用 RAII 类。
2. **`unique_ptr` 优先**：默认使用 `std::make_unique` 与自定义 deleter（`src/SymRaii.h` 中的 `SqliteStmtPtr`、`SqliteDbPtr`、`EvpPkeyPtr`、`EvpPkeyCtxPtr`、`EvpMdCtxPtr`、`BioPtr`、`sym::ScopeExit`）。
3. **`shared_ptr` 仅用于共享生命周期**：当前仅 `ReaderContext`（历史异步查询线程通过 `weak_ptr` 守卫）使用 `shared_ptr`，其他内部对象不得随意改用 `shared_ptr`。
4. **非 owning 指针明确语义**：函数参数、回调、SQLite 借用指针等非拥有资源可用裸指针/引用，但需保持生命周期短于持有者。
5. **敏感内存**：密钥、私钥 PEM、明文临时缓冲使用 `symSecureClearString`/`symSecureClearByteVector`/`SymSecureStringGuard` 或迁移路径等价守卫；析构或作用域结束时清零。
6. **错误路径**：资源获取后立即交由 RAII 对象持有；使用 `ScopeExit` 处理必须显式提交的 C ABI 输出（`release()` 后移交所有权）。
7. **不完整类型**：持有 `unique_ptr<ForwardDeclared>` 的类必须把析构函数定义在能看到完整类型的 `.cpp` 中（如 `SymphonyDB::~SymphonyDB()`）。

## 3. 既有类型迁移对照

| 资源 | 迁移方式 |
|---|---|
| `SymphonyDB` 的 `asyncQueue` / `bufferPool` | `std::unique_ptr`，由 `~SymphonyDB()` 按停止→刷新→关闭顺序释放 |
| `SymphonyDB` 的 `sqlite3* handle` | 由 `~SymphonyDB()` 统一关闭；创建函数使用 `std::unique_ptr<SymphonyDB>` 处理失败路径 |
| `ReaderContext::handle` | 通过显式关闭/析构关闭，兼容 plans/23 的 WAL 读锁及时释放语义 |
| 异步查询 SQL 副本与 `QueryResult` | `std::unique_ptr` 守卫；成功返回时 `release()` 移交 C ABI 句柄 |
| SQLite 语句 `sqlite3_stmt*` | `sym::SqliteStmtPtr` 自动 `sqlite3_finalize` |
| `BufferPool::flush` batch | `std::unique_ptr`，仅在 `submit` 成功后 `release()` |
| `SymColCrypto` 内部字段 | `std::string` + `unique_ptr` adapter；公共不透明句柄由 `sym_col_destroy` 释放 |
| 主库 OpenSSL 密钥对象 | `sym::OpenSslPtr` 别名（`EvpPkeyPtr`/`EvpPkeyCtxPtr`/`BioPtr`/`EvpMdCtxPtr`） |
| 迁移路径 | 统一使用 `SqliteDbPtr`/`SqliteStmtPtr`/`sym::ScopeExit` 与现有安全擦除 |

## 4. 审查清单

- 新增/修改函数是否存在提前 return、异常或线程创建失败时的资源泄漏？
- 是否把 C ABI 边界释放责任误带入内部对象，或反向把内部 `unique_ptr` 暴露到公共头？
- 析构关闭顺序是否保持：停队列 → 刷新缓冲池 → 关闭 Reader 句柄 → 关闭主句柄 → 清零敏感字段？
- 是否有敏感临时缓冲未在作用域结束前清零？
- 变更是否通过 `scripts/check_raii.py`、非聚合 CTest、clang-tidy/cppcheck 与覆盖门禁？
