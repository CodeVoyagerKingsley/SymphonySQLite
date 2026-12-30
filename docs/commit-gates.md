# Commit Gates & Test Summaries / 提交门禁与测试汇总

本文件记录 SymphonySQLite 的本地与 GitHub 侧提交门禁（`plans/20-COMMIT-GATES-AND-TEST-SUMMARIES.md`）。**本地 hook 可被 `--no-verify` 等绕过，但 BS-004 明令禁止任何绕过；服务端 required checks 是最终防线。**

## 1. 一次性启用本地 Hooks

```bash
python scripts/setup_hooks.py
# 等价于：
git config core.hooksPath .githooks
# 校验：
python scripts/setup_hooks.py --check
```

启用后由 Git 调用三个 hook：

| Hook | 触发时机 | 内容 |
|---|---|---|
| `.githooks/pre-commit` | `git commit` 之前 | 1) `scripts/format_staged.py` 对 staged C/C++ 执行 clang-format（缺失时仅告警）；2) `scripts/preflight.py --mode pre-commit` 检查 `git diff --cached --check`、禁止构建产物/临时文件/日志/密钥文件/私钥内容、版本/API 相关改动运行 `scripts/check_versions.py` |
| `.githooks/commit-msg` | 提交信息生成后 | `scripts/check_commit_message.py` 校验 BS-008 双语 `EN \| CN` Conventional Commit；正文 `- ` 条目也要求 `\|` |
| `.githooks/pre-push` | `git push` 之前 | `scripts/preflight.py --mode pre-push`：增量构建 `test_main`（默认 `build_test`，可用 `SYMPHONY_BUILD_DIR` 指定；无构建目录时自动 configure）+ `ctest -L smoke` + 受影响测试组；`src/`、`include/`、`3rdparty/`、`CMakeLists.txt`、测试基础设施变更时跑全部非聚合 CTest（`-E "^SymphonySQLiteTests$"`）。整体预算约 55s（BS-004 单命令 <60s） |

**不提供跳过开关**：`SYMPHONY_SKIP_HOOK_TESTS` 等不存在/不生效；禁止 `--no-verify`、`--skip-tests`。若构建环境不完整，需配置 `SYMPHONY_BUILD_DIR` 或在本地修复后再推送。

## 2. 统一测试汇总

`test_main`（`test/test_main.cpp` + `test/test_report.h` + `test/test_common.cpp`）统一输出：

```text
--- [test_27_encryption_migration] ---
[PASS] ...
[FAIL] ...
    -> test_27_encryption_migration: status=PASS passed=11 failed=0 skipped=0 time=6.10s

=== FAILURES (1) ===
[1] group=test_27_encryption_migration file=test/test_27_encryption_migration.cpp:612
    message=27d step5: target inspect encrypt_mode == SYM_MODE_WHOLE_DB
    context=expected=0 actual=3
    expected=... actual=...
    repro=test_main --only test_27_encryption_migration
    full_log=test_output_single/test_27_encryption_migration/test_main.log

=== SUMMARY ===
Groups:     total=32 passed=31 failed=1 skipped=0
Assertions: passed=1234 failed=1 skipped=0
Time:       16.40s
```

- 组级/断言级 `Passed/Failed/Skipped` 与耗时；`--loop <N>` 每轮输出 `=== ROUND r/N SUMMARY ===` 与最终累计；重复失败按 `group + file + line + message` 去重并显示 `occurrences` / `first_round`。
- 0 断言且 0 跳过/失败组判定失败并输出 `no assertions executed`。
- 失败条目包含 `group/file:line/message/context/expected/actual/repro/full_log`；message/context 限 512 字符，超长字段显示前 128 字节 + 总长度/FNV-1a 哈希；`password=`/`aesKey=`/`secret=` 等赋值自动脱敏。
- 每组最多保留 20 条唯一失败、全局 200 条；超出输出 `... truncated, see full log artifact`，完整日志仍写入 `test_main.log` 与 CTest 日志。
- `test_col_crypto.c` 已移除 `assert()` abort，所有断言走 `test_report` 计数，失败后可继续执行并打印汇总。
- 崩溃/信号在非 sanitizer 构建由 signal harness 输出 `[HARNESS] SIGNAL=... last_group=... full_log=...`；ASan/UBSan 构建由 sanitizer 自身报告。

## 3. CI 集成

- `ci.yml`（核心 7 job + `windows-msvc-asan` / `windows-msvc-rtc` 两个 Windows 专项 job）与 `smoke.yml`（2 平台）均已在 `push` 与 `pull_request` 触发；Release workflow 由 `v*` tag 或手动 dry-run 触发；Nightly（仅 schedule/manual）不作为每次提交门禁。详见 [`docs/release.md`](release.md)。
- 所有 CTest 调用增加 `--output-junit`（`junit.xml` / `crypto-junit.xml`）；失败日志/JUnit/`test_main.log` 通过 `actions/upload-artifact` 保存（`if: always()`）。
- `scripts/ci_test_summary.py` 解析 JUnit、结构化 `=== FAILURES ===`/`=== SUMMARY ===`、sanitizer 与 harness 标记，输出：
  - `GITHUB_STEP_SUMMARY` 精简汇总 + 失败详情；
  - `::error title=Test failure ...` annotations（含 file:line/message/context/expected/actual/repro/full_log），不再依赖对整段长日志 grep 关键词。
- `scripts/mull_summary.py` 读取 Mull 报告 JSON/log，输出 `killed/survived/not_covered/timeout/total/score` 到日志与 `GITHUB_STEP_SUMMARY`；完整报告仍作为 artifact 保存。

## 4. GitHub 服务端 Required Checks（由管理员在 UI/API 配置）

对 `master`（及如存在的 `main`）配置 Ruleset 或 Branch Protection：

1. Require a pull request before merging（禁止直接 push；至少要求必要 review/up-to-date）。
2. Require status checks to pass before merging，按 **job 显示名** 勾选：
   - CI（`.github/workflows/ci.yml`）：
     - `Linux / GCC / Release`
     - `Windows / MinGW64 / Release`
     - `Windows / MSVC 2022 (x64)`
     - `Windows / MSVC 2022 ASan`
     - `Windows / MSVC 2022 RTC1 (Debug)`
     - `Linux / ASan + UBSan`
     - `Linux / Coverage (gcovr)`
     - `Linux / Static Analysis (clang-tidy + cppcheck)`
     - `Doxygen HTML / API Index`
   - Smoke（`.github/workflows/smoke.yml`）：
     - `Smoke / Linux GCC`
     - `Smoke / Windows MinGW64`
3. 不把 Nightly（Mull/Fuzz）加入每次 commit 的 required checks。
4. 设置完成后，在 GitHub PR 上确认上述 check 出现且必须全绿才能合并。

> 说明：GitHub required checks 仅约束 GitHub 仓库。Gitee 主推送路径不在 GitHub Ruleset 管辖内，因此 **Gitee 推送前的本地 pre-push 是当前实际门禁**；后续可在 Gitee 仓库启用保护分支/流水线。任何新机器/新 AI 会话必须先执行 `python scripts/setup_hooks.py` 并遵守 BS-004（禁止绕过）。
