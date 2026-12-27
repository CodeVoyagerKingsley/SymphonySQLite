# Changelog

All notable changes to SymphonySQLite are documented here.
本文件记录 SymphonySQLite 的所有重要变更，格式遵循 Semantic Versioning。

## [Unreleased]

### Added
- Quality gates (plans/15): CMake stages the bundled prebuilt SymphonyCrypto runtime next to build outputs and installs it (Windows `SymphonyCrypto.dll` / Linux `libsymphonycrypto.so`), column-crypto tests no longer skip, Linux loader accepts staged/prebuilt library names, and `test_17_version` asserts `sym_version()` equals CMake `PROJECT_VERSION` | 质量门禁（plans/15）：CMake 将仓库内置预编译 SymphonyCrypto 运行时复制到输出目录并随 install 安装（Windows `SymphonyCrypto.dll` / Linux `libsymphonycrypto.so`），列加密测试不再跳过，Linux loader 兼容 staged/预编译库名，`test_17_version` 断言 `sym_version()` 与 CMake `PROJECT_VERSION` 一致
- Static analysis gate (plans/15): `.clang-tidy` (`clang-analyzer-*` + `bugprone-*`, warning/error only), `scripts/check_static_analysis.py` with committed baselines `ci/baselines/clang-tidy.json` / `ci/baselines/cppcheck.json` (file+check+message key, line-drift safe), `scripts/run_clang_tidy.py`, and Linux static-analysis CI job; `scripts/check_versions.py` validates version consistency and header exported symbols against generated `docs/api_index.json` | 静态分析门禁（plans/15）：`.clang-tidy`（`clang-analyzer-*` + `bugprone-*`，仅 warning/error）、`scripts/check_static_analysis.py` 与提交的 baseline `ci/baselines/clang-tidy.json` / `ci/baselines/cppcheck.json`（file+check+message 键，避免行号漂移）、`scripts/run_clang_tidy.py` 及 Linux 静态分析 CI job；`scripts/check_versions.py` 校验版本一致性与头文件导出符号 vs 生成的 `docs/api_index.json`
- Coverage gates (plans/15): total line coverage threshold 50% (`scripts/check_coverage.py`) and PR/push diff coverage threshold 75% (`diff-cover` with `fetch-depth: 0`); coverage artifacts uploaded with `if: always()` | 覆盖率门禁（plans/15）：总行覆盖率阈值 50%（`scripts/check_coverage.py`）与 PR/push 增量覆盖率阈值 75%（`diff-cover`，`fetch-depth: 0`）；coverage artifact 使用 `if: always()` 上传
- Local minimal pre-commit formatting (plans/15): `.clang-format` + `.githooks/pre-commit` + `scripts/format_staged.py`, formatting staged C/C++ only, excluding `3rdparty/`/`build*/`, warning-skip when clang-format is missing; no compile/test/static analysis | 本地极简 pre-commit 格式化（plans/15）：`.clang-format` + `.githooks/pre-commit` + `scripts/format_staged.py`，仅格式化 staged C/C++，排除 `3rdparty/`/`build*/`，clang-format 缺失时告警跳过；不编译/不测试/不静态分析
- Nightly quality workflow (plans/15): `.github/workflows/nightly.yml` (schedule + workflow_dispatch only, Linux-only) with Mull 0.40.0 + LLVM 18 mutation job (`mull.yml`, src only, `--allow-surviving`, reports artifact) and libFuzzer/ASan fuzz job (`BUILD_FUZZERS=ON`, `fuzz/fuzz_sidecar_open.cpp` for `.sym` parser and `fuzz/fuzz_query_params.cpp` for parameter binding/query, 60s budget each, crash artifacts) | Nightly 质量工作流（plans/15）：`.github/workflows/nightly.yml`（仅 schedule + workflow_dispatch，仅 Linux），含 Mull 0.40.0 + LLVM 18 变异 job（`mull.yml`、仅 src、`--allow-surviving`、报告 artifact）与 libFuzzer/ASan fuzz job（`BUILD_FUZZERS=ON`，`fuzz/fuzz_sidecar_open.cpp` 覆盖 `.sym` 解析、`fuzz/fuzz_query_params.cpp` 覆盖参数绑定/查询，各 60s，crash artifact）
- CI construction (plans/14): smoke test set S-01~S-04 (`smoke_01_open_close` / `smoke_02_table_create` / `smoke_03_insert_select` / `smoke_04_transaction_rollback`) with CTest labels (`smoke` / `col_crypto` / `full`) and timeouts; standalone `.github/workflows/smoke.yml` (Linux GCC + Windows MinGW64) | CI 建设（plans/14）：冒烟用例集 S-01~S-04、CTest 分层标签与超时、独立 smoke workflow（Linux GCC + Windows MinGW64）
- `test_24_cross_consistency` (5 assertions): fixed-key deterministic query-result hex vector (X-02) + logical-dump SHA-256 vector (X-01, not file bytes) + reopen / `.sym` sidecar logical hash consistency | 新增 `test_24_cross_consistency`（5 断言）：固定密钥确定性查询结果 Hex 向量（X-02）+ 逻辑转储 SHA-256 向量（X-01，非文件字节）+ 重开 / `.sym` sidecar 逻辑哈希一致性
- CI coverage now outputs `coverage.json` + `coverage.xml` + `coverage/index.html` with explicit `gcov` detection and baseline summary; build artifacts uploaded per chain (`<chain>-${{ github.sha }}`, 7-day retention); Linux GCC job uses ccache | CI 覆盖率输出 json/xml/html + gcov 探测与基线摘要；各链上传构建产物（链名 + sha，保留 7 天）；Linux GCC 启用 ccache
- CMake option `SYMPHONY_BUILD_FULL_TESTS` (default ON) to allow smoke-only CI builds; CMake option `BUILD_FUZZERS` (default OFF) builds libFuzzer harnesses with Clang ASan | 新增 CMake 选项 `SYMPHONY_BUILD_FULL_TESTS`（默认 ON），支持仅冒烟 CI 构建；新增 `BUILD_FUZZERS`（默认 OFF），使用 Clang ASan 构建 libFuzzer harness

### Changed
- CI main workflow now runs 7 jobs (linux / windows-mingw / windows-msvc / sanitizer / coverage / static-analysis / docs; no macOS), with explicit no-skip SymphonyCrypto verification on the three platform chains | CI 主工作流现为 7 个 job（linux / windows-mingw / windows-msvc / sanitizer / coverage / static-analysis / docs；无 macOS），三条平台链显式校验 SymphonyCrypto 测试无 skip
- Test suite is now 30 CTest entries: 24 standalone (`test_01`~`test_24`) + aggregate + column crypto + 4 smoke (66 + 9 + 8 = 83 assertions); `test_col_crypto` keeps assertions enabled in Release (`-UNDEBUG` / `/UNDEBUG`) | 测试套件增至 30 项 CTest：24 独立 + 汇总 + 列加密 + 4 冒烟（66 + 9 + 8 = 83 断言）；`test_col_crypto` 在 Release 下保持断言开启（`-UNDEBUG` / `/UNDEBUG`）

### Fixed
- CI build/runtime fixes: POSIX headers (`unistd.h`/`sys/types.h`/`_GNU_SOURCE`) for `readlink`/`mlock` on Linux; `keygen` Windows libs restricted to WIN32; `bcrypt` linkage on Windows/MSVC/MinGW; explicit OpenSSL roots (MSVC preinstalled 3.6.5, MSYS2 prefix); docs job generates `compile_commands.json` + clang-tools; column-crypto runtime library staged and tests no longer skip; build/ctest failures emit `::error` annotations; non-Windows defaults to shared OpenSSL (non-PIC `libcrypto.a`); `test_22` uses public `sym_async_query`; docs job uploads Doxygen HTML + `api_index.json` artifact instead of Pages (Pages API requires repo Pages enabled); fixed flaky Base64 padding-bit tamper tests | CI 构建/运行修复：Linux 补充 POSIX 头（unistd.h/sys/types.h/_GNU_SOURCE）修复 readlink/mlock；keygen Windows 库仅限 WIN32；Windows/MSVC/MinGW 链接 bcrypt；显式 OpenSSL 根路径（MSVC 预装 3.6.5、MSYS2 前缀）；docs job 生成 compile_commands.json + clang-tools；SymphonyCrypto 运行时库自动 staging 且测试不再跳过；构建/ctest 失败输出 ::error 注解；非 Windows 默认共享 OpenSSL（非 PIC libcrypto.a）；test_22 改用公共 sym_async_query；docs job 上传 Doxygen HTML + api_index.json artifact 取代 Pages（Pages API 需仓库先启用 Pages）；修复 Base64 填充位偶发篡改测试

- CI run 52047604043 fixes: pass `--gcov-ignore-errors=output_error` to gcovr for read-only system header `.gcov` write failures; deploy Doxygen HTML to GitHub Pages on push to master/main now that Pages Source is GitHub Actions | CI run 52047604043 修复：gcovr 增加 `--gcov-ignore-errors=output_error` 忽略只读系统头 `.gcov` 输出失败；Pages Source 已设为 GitHub Actions，push master/main 时部署 Doxygen HTML 到 GitHub Pages
- CI run 52044621913 fixes: serialize coverage tests (`ctest -j1`) and clear stale `.gcda` to avoid concurrent shared-library gcda corruption, install `python3-lxml`, select gcov via `cc -print-prog-name=gcov`, make gcovr fail loudly with `set -euo pipefail` + `gcovr.log` error annotations, parse `coverage.xml` line-rate first and fallback summary case-insensitively; add Linux clang-tidy taint baseline entry for `src/ColCryptoAdapter.cpp` | CI run 52044621913 修复：coverage 测试改串行（`ctest -j1`）并清理旧 `.gcda` 避免共享库并发损坏，安装 `python3-lxml`，通过 `cc -print-prog-name=gcov` 匹配 gcov，gcovr 使用 `set -euo pipefail` 失败显式报错并输出 `gcovr.log` 注解，阈值优先解析 `coverage.xml` line-rate 并大小写不敏感回退 summary；补充 `src/ColCryptoAdapter.cpp` 的 Linux clang-tidy taint baseline
- CI run 51954879589 fixes: provision OpenSSL 4.0.2 runtime for Linux `SymphonyCrypto.so` (`scripts/install_openssl4.sh`, CI cache/install), stage SymphonyCrypto next to every test executable and add Windows loader fallback, copy DLL-returned strings before freeing (fixes MSVC ucrtbase vs DLL msvcrt cross-CRT crash in `test_col_crypto`/`test_23`), refresh cppcheck baseline with 3 Ubuntu findings, unbuffer `test_col_crypto` stdout and expand MSVC failure annotations | CI run 51954879589 修复：为 Linux `SymphonyCrypto.so` 提供 OpenSSL 4.0.2 运行时（`scripts/install_openssl4.sh` + CI 缓存/安装）、SymphonyCrypto 复制到每个测试可执行同目录并增加 Windows loader 回退、DLL 返回字符串复制后释放（修复 `test_col_crypto`/`test_23` 在 MSVC ucrtbase 与 DLL msvcrt 间跨 CRT 释放崩溃）、刷新 cppcheck baseline 3 条 Ubuntu 存量、`test_col_crypto` 输出无缓冲并扩展 MSVC 失败注解

### Nightly
- Mull mutation testing and libFuzzer fuzzing moved out of PR/push gates into `nightly.yml` (schedule + workflow_dispatch only, Linux only); initial mutation run has no hard threshold (`--allow-surviving`); Windows and macOS are not in mutation/fuzz scope | Mull 变异测试与 libFuzzer fuzz 移出 PR/push 门禁，仅放入 `nightly.yml`（仅 schedule + workflow_dispatch，仅 Linux）；变异初期不设硬门槛（`--allow-surviving`）；Windows/macOS 不在变异/fuzz 范围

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
- Encryption-layer hardening (plans/13 E-01~E-11, ADR-014/015): master-password keyMode=4 — PBKDF2-HMAC-SHA512 (100k iterations, per-DB 16B salt) -> KEK wrapping independent random DEK_mc/DEK_sym with AES-256-GCM in `.sym` v2 | 加密层加固（plans/13 E-01~E-11、ADR-014/015）：主密码 keyMode=4 —— PBKDF2-HMAC-SHA512（10 万次迭代、每库 16B 随机盐）→ KEK 以 AES-256-GCM 包装独立随机 DEK_mc/DEK_sym，存 `.sym` v2
- `sym_db_change_password` (WRAP_ONLY rewrap, data pages untouched, atomic temp-file+rename, <100 ms) and `sym_db_rotate_sym_key` (FULL_ROTATE DEK_sym version ring) | `sym_db_change_password`（WRAP_ONLY 仅重包装、数据页不动、临时文件原子替换、<100ms）与 `sym_db_rotate_sym_key`（FULL_ROTATE DEK_sym 版本环）
- `sym_db_lock` / `sym_db_unlock` / `sym_db_is_locked` (wipe KEK/DEKs + close connection; no built-in timer), `sym_secure_memcmp`, `sym_lock_memory` / `sym_unlock_memory` | `sym_db_lock` / `sym_db_unlock` / `sym_db_is_locked`（清零 KEK/DEK + 关连接；无内置计时器）、`sym_secure_memcmp`、`sym_lock_memory` / `sym_unlock_memory`
- Column crypto adapter now wires full `SymCryptoConfig` (mode/aesKey/encodeType/keyVersion/maxFailedAttempts/...), derives context-bound keys (cross-context/mode rejection) and removes the hardcoded static HMAC key; add `sym_col_crypto_create_ex` / `sym_col_crypto_loaded` | 列加密适配层完整接入 `SymCryptoConfig`（mode/aesKey/encodeType/keyVersion/maxFailedAttempts 等），上下文绑定密钥派生（跨上下文/模式拒绝），移除硬编码 HMAC 静态键；新增 `sym_col_crypto_create_ex` / `sym_col_crypto_loaded`
- Key buffers cleared with `OPENSSL_cleanse`; new error code `SYM_ERR_LOCKED=13`; new test `test_23_encryption_layer` (10 assertions) | 密钥缓冲区改用 `OPENSSL_cleanse` 清零；新增错误码 `SYM_ERR_LOCKED=13`；新增 `test_23_encryption_layer`（10 断言）

### Verification
- `ctest -C Debug -j4`: 25/25 passing (23 standalone + aggregate + column crypto; 61 + 9 = 70 assertions) | 25/25 全通过（61 + 9 = 70 断言）
- 23 independent tests parallel under 15s vs ~40s serial | 23 项独立测试并行 15 秒内（串行约 40 秒）
- Project sources compile with zero warnings | 自研源码零编译警告

## [2.5.0] - 2026-12-22

- Spec documentation system initialization and 6-batch defect governance | Spec 文档体系初始化与 6 批缺陷治理
- External PEM key mode (`sym_db_create/open_with_pem`) and Qt/QML proxy integration | 外部 PEM 密钥模式与 Qt/QML Proxy 集成
- Test suite split into 18 independent files | 测试拆分为 18 个独立文件
