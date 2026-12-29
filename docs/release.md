# Release, Packaging & Nightly Verification / 发布、打包与 Nightly 验证

本文件对应 `plans/21-RELEASE-AND-PACKAGING.md`，记录发布链路、CMake package config、Windows MSVC ASan / `/RTC1` 与 Nightly fuzz 沉淀约定。

## 1. 版本与兼容性

- 当前发布版本：**`2.7.0`**（`CMakeLists.txt` 为唯一真相源，`sym_version()` 与 `version.h` 一致；`scripts/check_versions.py` 校验 CMake / Doxyfile / README / CHANGELOG / API 索引）。
- `SOVERSION` 与 SemVer 主版本一致：`SOVERSION 2`，Linux 共享库安装为 `libSymphonySQLite.so.2` / `.so.2.7.0`。
- 历史标签 `v2.6.0` 保持不动；首个正式发布标签为 `v2.7.0`（tag 触发 `.github/workflows/release.yml`）。
- **持久化格式硬规则**：列密文 / `.sym` v1/v2/v3 / migration journal / 页密文任一格式变更，必须 **bump 版本 + 提供读旧写新或显式迁移路径 + 在 `CHANGELOG.md` 的 `Compatibility / Data Format` 小节高亮**。2.7.0 的页密文格式（AES-256-GCM-SIV 新库 / ChaCha20-Poly1305 旧库兼容）与迁移路径已在该小节记录。

## 2. Release Workflow 与资产

`.github/workflows/release.yml` 在 `push.tags: ['v*']` 时构建并发布；`workflow_dispatch` 是 dry-run（默认 `publish=false`，仅上传工作流 artifact 与校验和；勾选 `publish=true` 且提供 `tag` 才创建/更新 GitHub Release）。

| 资产 | 内容 |
|---|---|
| `SymphonySQLite-2.7.0-linux-x64-gcc.tar.gz` | Linux GCC shared 包 |
| `SymphonySQLite-2.7.0-linux-x64-gcc-static.tar.gz` | Linux GCC static 包（独立 `-static` 资产，`SYMPHONY_BUILD_STATIC=ON`） |
| `SymphonySQLite-2.7.0-windows-x64-mingw64.zip` | Windows MinGW64 shared 包（附带 MinGW 运行时 DLL） |
| `SymphonySQLite-2.7.0-windows-x64-msvc.zip` | Windows MSVC 2022 shared 包（动态 CRT `/MD`，附带 OpenSSL 运行时 DLL） |
| `SHA256SUMS` | 上述归档的 SHA-256 校验和 |

每个归档的顶层目录为 `SymphonySQLite-<version>-<platform>/`，至少包含：

- `include/`：`SymphonySQLite.h`、`SymColCrypto.h`、`SymphonySQLiteExport.h`、`version.h`
- `bin/`：`SymphonySQLite.dll` / `libSymphonySQLite.so*`（shared）与 `SymphonyCrypto.dll` / `libsymphonycrypto.so`
- `lib/`：导入库或静态库、`lib/cmake/SymphonySQLite/`（Config / ConfigVersion / Targets）
- 根目录：`LICENSE`、`THIRD-PARTY-NOTICES.md`、`README.md`、`README.en.md`、`CHANGELOG.md`
- `docs/`：`release.md`、`commit-gates.md`

Release job 会自动：

1. 下载四类构建 artifact，生成 `SHA256SUMS`；
2. 从 `CHANGELOG.md` 提取 `2.7.0` 整节（含 `Compatibility / Data Format`）生成 `release-notes.md`；
3. 运行 `scripts/verify_release_assets.py` 校验归档结构、文档/运行时库存在、README 运行时说明与每个 SHA-256；
4. 在 tag push 或手动 `publish=true` 时用 `gh release create/upload` 发布资产；tag 必须等于 `v${PROJECT_VERSION}`。

## 3. CMake Package Config 与 Consumer Smoke

安装导出目标统一为 `SymphonySQLite::SymphonySQLite`：

```cmake
find_package(SymphonySQLite 2.7.0 CONFIG REQUIRED)
target_link_libraries(app PRIVATE SymphonySQLite::SymphonySQLite)
```

- **shared 包**：库以 `PRIVATE` 链接 OpenSSL/Threads，`SymphonySQLiteConfig.cmake` 不调用 `find_dependency`；consumer smoke 通过 `-DCMAKE_DISABLE_FIND_PACKAGE_OpenSSL=TRUE` / `-DCMAKE_DISABLE_FIND_PACKAGE_Threads=TRUE` 显式证明下游无需查找 OpenSSL/Threads。
- **static 包**：`SYMPHONY_BUILD_STATIC=ON` 使用独立构建树；目标以 `PUBLIC` 定义 `SYMPHONYSQLITE_STATIC_DEFINE`，Config 模板对静态包调用 `find_dependency(OpenSSL)`（Unix 同时 `find_dependency(Threads)`）。MinGW/GCC 下 C ABI 消费者需使用 C++ 链接器或显式链接 C++ 运行时。
- **Windows CRT**：手工构建默认 Debug `/MDd`、Release `/MT`；CI 的 MSVC shared 与 Release MSVC 包覆盖为 `/MD`（动态 CRT，需要 VC++ Redistributable）。静态包消费者应与库使用匹配的 CRT。公共头含 UTF-8 中文注释，导出 target 在 MSVC 上自动传递 `/utf-8`；脱离 CMake 手工编译须显式加 `/utf-8`。
- **运行时依赖**：
  - Windows：`SymphonyCrypto.dll` 在 `SymphonySQLite.dll` 同目录或 `PATH`；MinGW 包附带 `libstdc++-6.dll`/`libgcc_s_seh-1.dll`/`libwinpthread-1.dll`；MSVC 动态 OpenSSL 包附带 `libcrypto*.dll`/`libssl*.dll`。
  - Linux：`libSymphonySQLite.so` 依赖 OpenSSL 3 运行时；`libsymphonycrypto.so` 依赖 OpenSSL 4 运行时 `libcrypto.so.4`/`libssl.so.4`（`scripts/install_openssl4.sh` 可构建安装到 `/usr/local/openssl-4.0.2/lib64`）。
- `scripts/test_cmake_package.py` 创建临时独立工程验证配置、编译、链接、运行，并校验 `sym_version()` 与包版本；CI 的 Linux 常规 job 覆盖 shared + static，MinGW/MSVC 常规 job 覆盖 shared，Release workflow 四个构建 job 全部执行对应 smoke。

本地验收示例（MinGW）：

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=OFF -DOPENSSL_ROOT_DIR=D:/msys64/mingw64
cmake --build build -j4
cmake --install build --prefix /tmp/symphony-stage
python scripts/test_cmake_package.py --prefix /tmp/symphony-stage --build-dir /tmp/symphony-consumer --mode shared --generator Ninja
```

## 4. Windows MSVC ASan 与 `/RTC1`

两项均为默认 OFF 的独立 CMake 选项，不改变默认 Release `/MT` 与现有三平台 CI：

| 选项 | 作用 | 范围/约束 |
|---|---|---|
| `SYMPHONY_MSVC_ASAN=ON` | Debug 配置追加 `/fsanitize=address`；强制要求 `-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDebugDLL`（`/MDd`），并移除 Debug 默认 `/RTC1` | 仅 MSVC；验证 ASan 与 MSVC ABI/CRT 运行，**不宣称覆盖 UBSan**；与 `/RTC1` 互斥 |
| `SYMPHONY_MSVC_RTC=ON` | Debug 配置追加 `/RTC1`（`/RTC1` 不能与优化 Release 或 ASan 混用） | 独立 `windows-msvc-rtc` job，仅 Debug 核心测试；与 ASan job 分离 |

`windows-msvc-asan` job 根据 CMake 实际使用的 `cl.exe` 路径选择同版本 `clang_rt.asan_dynamic-x86_64.dll`（避免多工具集下误选旧版 runtime 导致入口点不匹配），复制到 `test_main.exe` 同目录后以 `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1` 运行 33 项非聚合 CTest。`windows-msvc-rtc` job 运行核心测试集合（不包含 100ms 计时阈值组，避免 `/RTC1` 插桩干扰计时断言），结果单独归档日志/JUnit。

## 5. Nightly Fuzz 沉淀

`.github/workflows/nightly.yml` 的 fuzz job（与 Mull job 并行，Linux-only）：

- **目标**（`fuzz/`，`BUILD_FUZZERS=ON`，Clang + libFuzzer + ASan）：
  - `fuzz_sidecar_open`：`.sym` v1/v2/v3 边界、截断/畸形信封、密码长度 0/1/15/64/4096；对 fuzzer 可控的 PBKDF2 迭代数做上限钳制以避免资源耗尽误报。
  - `fuzz_query_params`：参数绑定、查询、LIKE 转义。
  - `fuzz_migration_config`：`SymMigrationConfig` 非法/超大字段、路径、结构版本/大小、key mode、迁移源/恢复边界。
  - `fuzz_col_ciphertext`：列密文 Base64/Hex、截断、篡改、非法编码与字符串释放。
- **预算**：总预算 `1800s`（30 分钟）由 `scripts/fuzz_ci.py` 平均分配到 4 个 target（各 450s），job `timeout-minutes: 45` 兜底。
- **Corpus**：仓库 `fuzz/corpus/<target>/` 保存 seed；CI `actions/cache` 按 run 键保存并恢复 `corpus/` 增量，同时上传 corpus artifact，不把生成 corpus 提交 git。
- **Crash 处理**：libFuzzer crash/timeout/oom 输入写入 `artifacts/fuzz/<target>/` 并上传 artifact；`scripts/fuzz_ci.py issues` 解析 log 提取规范化栈哈希，以 `target + stack_hash + commit` 生成去重 key（`symphony-fuzz-key:<key>` 标记写入 issue body），通过 `gh issue list --search` 查重后仅在不存在时 `gh issue create`。`issues: write` 仅声明在 fuzz job。
- **摘要**：`scripts/fuzz_ci.py run` 写 `artifacts/fuzz/fuzz-report.json` 与 `GITHUB_STEP_SUMMARY` 表格（target/result/return/time/artifacts）；失败时 job 失败但 artifact 与去重 issue 仍由 `if: always()` / `if: failure()` 步骤处理。

本地复现单个 crash：

```bash
cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_FUZZERS=ON -DBUILD_TESTS=OFF -DBUILD_KEYGEN=OFF
cmake --build build-fuzz -j4
build-fuzz/bin/fuzz_sidecar_open artifacts/fuzz/fuzz_sidecar_open/crash-XXXX
# 或短预算冒烟：
python3 scripts/fuzz_ci.py run --build-dir build-fuzz --budget-seconds 20
```

## 6. 验证矩阵与本地命令

| 场景 | 验收 |
|---|---|
| 版本一致性 | `python scripts/check_versions.py` 通过（2.7.0 / 94 导出符号） |
| CMake consumer shared | 三平台 release job 的 `test_cmake_package.py --mode shared` 通过；shared 不查找 OpenSSL/Threads |
| CMake consumer static | Linux release job + 常规 CI Linux job 的 `--mode static` 通过；Config 查找 OpenSSL/Threads |
| Release 资产 | `scripts/package_release.py` + `scripts/verify_release_assets.py` 校验四类归档与 `SHA256SUMS` |
| Windows ASan | `windows-msvc-asan` 33 项非聚合 CTest 通过；日志/JUnit artifact |
| `/RTC1` | `windows-msvc-rtc` 核心测试通过；与 ASan job 独立 |
| Fuzz 沉淀 | 30min 预算、corpus cache/artifact、crash artifact 与去重 issue 流程通过 |

本地常规检查：

```bash
python scripts/check_versions.py
python -m py_compile scripts/*.py
ctest --test-dir build_test -j4 -E "^SymphonySQLiteTests$" --output-on-failure
ctest --test-dir build_test -R "^SymphonySQLiteTests$" --output-on-failure  # 慢速聚合单独运行
```
