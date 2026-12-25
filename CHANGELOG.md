# Changelog

All notable changes to SymphonySQLite are documented here.
本文件记录 SymphonySQLite 的所有重要变更，格式遵循 Semantic Versioning。

## [2.6.0] - 2026-12-25

### Added
- Column-level encryption API (`sym_col_*`) via dynamic `LoadLibrary`/`dlopen` of `SymphonyCrypto.dll` (>= 2.0.0), AES-256-GCM + HMAC-SHA256, zero static dependency | 列级加密 API (`sym_col_*`)：动态加载 SymphonyCrypto.dll，AES-256-GCM + HMAC-SHA256，零静态依赖
- Typed parameter binding `sym_db_bind_params` (TEXT/INT64/DOUBLE/BLOB/NULL) | 类型化参数绑定 `sym_db_bind_params`
- 18 standalone test executables + `SYMPHONY_TEST_DIR` process isolation for parallel CTest | 18 个独立测试可执行 + `SYMPHONY_TEST_DIR` 进程级隔离，支持并行 CTest
- GitHub Actions CI (Linux GCC + Windows MinGW64, `ctest -j4`, ASan/UBSan, coverage, Doxygen Pages) | GitHub Actions CI（Linux GCC + Windows MinGW64、并行测试、Sanitizer、覆盖率、Doxygen Pages）
- `scripts/query_docs.py` for querying `docs/api_index.json` | 新增 `scripts/query_docs.py` 查询 API 索引
- ADR-013 self-describing encryption mode: `.sym` sidecar + `_sym_enc_meta` system table, `SymEncryptMode`/`SymEncryptConfig`/`SymEncryptedColumnInfo`, error codes 8-12, and `sym_db_create_ex`/`sym_db_open_ex`/`sym_db_get_encrypt_mode`/`sym_db_set_encrypted_column`/`sym_db_list_encrypted_columns`/`sym_free_encrypted_columns` | ADR-013 加密模式自描述：`.sym` sidecar + `_sym_enc_meta` 系统表、模式枚举/配置结构、错误码 8-12 与 6 个新 API

### Changed
- Bumped `SYMPHONY_ENABLE_COL_CRYPTO` default to ON; whole-db encryption still uses OpenSSL + sqlite3mc directly | 列级加密默认开启；整库加密仍直接使用 OpenSSL + sqlite3mc
- `executeQuery` skips `COUNT(*)` by default (`needTotal=false`) | `executeQuery` 默认跳过 `COUNT(*)`
- `SymphonyError` enum renumbered continuously with `SYM_ERR_USER_RESERVED=100` | `SymphonyError` 枚举连续编号并预留 100+
- `sym_db_backup` uses WAL checkpoint + file copy to keep encrypted backups openable with the same key | `sym_db_backup` 改为 WAL checkpoint + 文件拷贝，保证加密备份同密钥可打开

### Fixed
- D-001~D-014: public header hygiene, ReaderContext thread safety, BufferPool leak, OpenSSL path portability, key zeroization, XOR terminology, query progress cost, typed params, backup compatibility, error code numbering, RSA memory ownership | D-001~D-014 缺陷治理全部完成
- Stale hidden `<name>.db.key` files polluting RSA reopen tests (`SYM_ERR_KEY`) | 修复遗留隐藏 `<name>.db.key` 导致 RSA 重开测试失败
- Double-free in `rsaDecrypt` and `unique_ptr` ownership in RSA/key-file routines | 修复 `rsaDecrypt` 双重释放，统一 `unique_ptr` 所有权
- Compile-time PLACEHOLDER guard for built-in RSA keys (NEVER-018) | 内置 RSA 密钥占位符编译期拦截（NEVER-018）
- Key lifecycle hardening: `sym_db_rekey` syncs `.key`/`.sym`/in-memory key and rebuilds Reader; handles WAL journal mode switch (sqlite3mc rekey unsupported in WAL) | 密钥生命周期加固：`sym_db_rekey` 同步 `.key`/`.sym`/内存密钥并重建 Reader，自动处理 WAL 模式切换（sqlite3mc rekey 不支持 WAL）
- `sym_db_backup` rewritten: keyed destination + SQLite Backup API for a consistent encrypted snapshot, copies `.key`/`.sym` sidecars alongside | 重写 `sym_db_backup`：目标库先 sqlite3_key 再用 Backup API 生成一致加密快照，并复制 `.key`/`.sym` sidecar
- `writeEncryptedKeyToFile` clears Windows hidden attribute before overwrite, checks write results; all 3 call sites check the return value | `writeEncryptedKeyToFile` 覆盖前清除 Windows 隐藏属性并检查写入结果，3 处调用点检查返回值
- AsyncWriteQueue retries `BEGIN IMMEDIATE` and falls back to per-task execution instead of silently dropping batches | AsyncWriteQueue 对 BEGIN 失败重试并降级逐条执行，不再静默丢弃任务
- `SQLITE_THREADSAFE=1` (serialized) for safe concurrent use of a connection by writer thread and caller | `SQLITE_THREADSAFE=1`（串行化），保障 Writer 线程与调用方并发使用同一连接
- CI adds Windows / MSVC 2022 job; `OPENSSL_USE_STATIC_LIBS` and `CMAKE_MSVC_RUNTIME_LIBRARY` are overridable cache options | CI 新增 Windows / MSVC 2022 job；OpenSSL 静态链接与 MSVC CRT 运行库改为可覆盖缓存选项
- New test `test_21_rekey_backup` (7 assertions) covering rekey/backup sidecar consistency and hidden `.key` overwrite | 新增 `test_21_rekey_backup`（7 断言）覆盖 rekey/backup sidecar 一致性与隐藏 `.key` 覆盖写
- Risk-matrix hardening (plans/12): unified connection PRAGMAs on main and Reader connections — `busy_timeout=5000`, `trusted_schema=OFF`, `foreign_keys=ON` | 风险矩阵加固（plans/12）：主连接与 Reader 连接统一 PRAGMA —— busy_timeout=5000、trusted_schema=OFF、foreign_keys=ON
- New test `test_22_risk_hardening` (5 assertions): PRAGMA parity (main + Reader), busy_timeout lock-wait behavior, foreign-key enforcement, WAL/main-DB plaintext absence | 新增 `test_22_risk_hardening`（5 断言）：主/Reader PRAGMA 一致、busy_timeout 锁等待、外键强制、WAL/主库无明文
- README/README.en add "Deployment & Operational Constraints" section (file permissions, NFS, journal files, hot backup, synchronous, mmap, dangerous PRAGMAs, capability boundaries, sqlite3mc 3.53.1 upgrade tracking) | README 增加「部署与运行约束」章节（文件权限、NFS、日志文件、热备份、synchronous、mmap、危险 PRAGMA、能力边界、sqlite3mc 3.53.1 升级跟踪）

### Verification
- `ctest -C Debug -j4`: 24/24 passing (22 standalone + aggregate + column crypto; 51 + 9 = 60 assertions) | 24/24 全通过（51 + 9 = 60 断言）
- 22 independent tests parallel under 12s vs ~36s serial | 22 项独立测试并行 12 秒内（串行约 36 秒）
- Project sources compile with zero warnings | 自研源码零编译警告

## [2.5.0] - 2026-12-22

- Spec documentation system initialization and 6-batch defect governance | Spec 文档体系初始化与 6 批缺陷治理
- External PEM key mode (`sym_db_create/open_with_pem`) and Qt/QML proxy integration | 外部 PEM 密钥模式与 Qt/QML Proxy 集成
- Test suite split into 18 independent files | 测试拆分为 18 个独立文件
