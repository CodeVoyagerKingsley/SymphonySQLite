# SQLite 并发与 WAL 调优指南

> 本文档对应 `plans/23-SQLITE-CONCURRENCY-TUNING.md`，记录 SymphonySQLite 的安全默认并发模型、WAL/锁语义、PRAGMA 作用域、checkpoint 与降级策略、L0~L3 升级路径以及本地实测基线。默认发布包已包含推荐配置，直接使用预编译 Release 包即可；CMake 编译开关仅供维护者/CI 使用，无需为常规使用选择编译选项或修改源码。

## 一、默认行为

主连接与 Reader 连接统一通过 `applyConnectionPragmas()` 初始化连接级 PRAGMA，两处保持一致：

| 配置 | 默认值 | 生效范围 | 说明 |
|---|---|---|---|
| `journal_mode` | `WAL` | 库级（打开/创建后设置） | 允许单写者与并发读；产生 `-wal` / `-shm` 文件 |
| `busy_timeout` | `5000` ms | 连接级 | 写锁冲突时等待重试而非立即返回 `SQLITE_BUSY` |
| `foreign_keys` | `ON` | 连接级 | 外键约束显式开启（SQLite 默认关闭） |
| `trusted_schema` | `OFF` | 连接级 | 阻止 schema 中不受信对象调用函数/虚拟表 |
| `synchronous` | `FULL`（2） | 连接级 | 保持默认耐久性，不静默降级为 `NORMAL`/`OFF` |
| `wal_autocheckpoint` | `1000` 页（SQLite 默认） | 连接级 | 写连接在达到阈值时自动执行 passive checkpoint；库内不启动后台 checkpoint 线程 |
| AsyncWriteQueue | 单 Writer 线程 + 32 条批量事务 | 进程内 | 使用 `BEGIN IMMEDIATE` 带重试；失败批次回滚；不跨进程 |
| BufferPool | 默认 64 条批量刷新 | 进程内 | 达到阈值或显式 `sym_buffer_flush` 时作为一个批量任务入队 |

`PRAGMA journal_mode` 是数据库级持久设置；其余列出的 PRAGMA 为连接级。通过 `sym_db_exec()` 对主连接执行连接级 PRAGMA 不会自动同步到 Reader 连接。

## 二、锁与 WAL 模型

1. **文件锁状态**：SQLite 锁状态不止简单的“读/写两态”；回滚日志模式下包括 `UNLOCKED` / `SHARED` / `RESERVED` / `PENDING` / `EXCLUSIVE`。WAL 模式下还存在 WAL-index 锁（`READ_LOCK`、`WRITE_LOCK`、`CKPT_LOCK`）；科普材料可以简化，但实现与排障必须以 SQLite 官方锁模型为准。
2. **单写者与快照隔离**：同一数据库文件在任一时刻只允许一个写事务；WAL 模式下读事务使用快照，读写互不阻塞而不保证跨连接的可重复读升级。延迟事务（`BEGIN` 后先读再写）在升级写锁时可能直接得到 `SQLITE_BUSY_SNAPSHOT`，`busy_timeout` 不总是重试该场景；写事务应直接使用 `BEGIN IMMEDIATE`。
3. **`synchronous` 取舍**：`synchronous=FULL` 在断电时提供更强持久性；`NORMAL` 在 WAL 模式下可能丢失最近已提交事务（数据库损坏风险较低但持久性下降），日志/采集类场景可按需显式选择，密码库/账本类默认必须保持 `FULL`。库内不提供静默降级。
4. **checkpoint 模式与 busy**：
   - `PASSIVE`：不等待读者/写者，能推进多少推进多少；结果可能包含 busy 标志。
   - `FULL`：等待所有读者结束后 checkpoint 到 WAL 末尾。
   - `RESTART`：在 `FULL` 基础上等待后续读者结束，使下一次写从 WAL 开头重新开始。
   - `TRUNCATE`：在 `RESTART` 基础上将 WAL 截断为 0 字节；可能阻塞写者。
   - 库内默认不创建后台 checkpoint 线程，避免与 AsyncQueue、迁移、锁生命周期冲突；需要显式 checkpoint 时可由应用通过 `sym_db_exec(db, "PRAGMA wal_checkpoint(...)")` 执行并检查返回码/忙状态。
5. **避免 NFS/SMB**：网络文件系统锁语义不可靠，不支持多进程共享同一数据库文件；应使用本地文件系统。

## 三、PRAGMA 作用域与运行时配置边界

| 项目 | 作用域 | 通过 `sym_db_exec` 修改后的影响 |
|---|---|---|
| `busy_timeout`、`foreign_keys`、`trusted_schema`、`synchronous` | 连接级 | 仅影响当前执行语句的主连接；Reader 保持初始化值，需要单独配置或等待运行时调优 API |
| `wal_autocheckpoint` | 连接级 | 仅影响当前写连接的自动 checkpoint 阈值；Reader 不继承 |
| `journal_mode` | 数据库级 | 修改会持久化到数据库文件；迁移/rekey 等流程会临时切换并恢复 WAL |

**运行时调优 API 评估结论（plans/23 Phase 1）**：`SymDbTuningConfig` 等版本化公共配置 API 涉及 ABI 扩展，需先经过 API 评审；本计划不新增公共符号，默认安全配置已满足 L0 场景。若未来立项，必须包含 `struct_size`/`version`、默认值、主连接与 Reader 一致生效以及 ABI/符号文档校验。显式 `sym_db_checkpoint(mode)` / 轻量诊断 API 同样暂不新增；当前使用 SQL PRAGMA 与已有 `sym_async_pending()` / `sym_buffer_pending()` 即可观测，后续按评审结果决定。

## 四、事务使用规范

- 写事务优先使用 `BEGIN IMMEDIATE`，事务尽量短；禁止在事务/异步回调内执行网络、文件拷贝等慢 IO。
- 所有 SQL 执行检查返回码；失败路径必须 `ROLLBACK`。AsyncWriteQueue 批量回调返回非 0 时整个批次回滚，队列不会静默丢弃任务；BufferPool 提交失败时释放批次并返回错误。
- 参数绑定使用 `sym_db_exec_params()` / `sym_db_exec_typed_params()` / `sym_db_query_params()`；绑定 TEXT/BLOB 默认使用 `SQLITE_TRANSIENT` 由 SQLite 复制数据。若使用 SQLite C API 的 `SQLITE_STATIC`，调用方必须保证缓冲区在 `sqlite3_step` / `sqlite3_finalize` 完成前有效，不能传入临时字符串指针。
- `sym_db_exec()` 仅允许单条语句，尾随 SQL 返回 `SYM_ERR_SQL`；不要拼接外部输入，所有参数走绑定接口。
- 大事务/长事务检测：库内不自动中断长事务，应用应控制单事务规模；长读事务会延迟 WAL checkpoint 并增大 WAL 体积，应尽快结束读事务/查询。

## 五、多进程与 L0~L3 升级路径

AsyncWriteQueue 与 BufferPool 是**进程内**单写者机制，不具备跨进程互斥能力；WAL 允许跨进程并发读，但同一时刻只能有一个写进程。

| 层级 | 形态 | 适用场景 | 不做什么 |
|---|---|---|---|
| L0 默认 | 单进程 WAL + `busy_timeout=5000` + AsyncWriteQueue/BufferPool + 短事务/批量 | 桌面应用、常规客户端 | 不自动切换引擎、不默认 `synchronous=NORMAL` |
| L1 协调 | 单实例锁/单写者进程/应用层队列；多进程只读仍可用 WAL | 多进程启动但写频率低/中等 | 不在库内隐式启动跨进程写服务 |
| L2 分片 | 按时间/租户/业务拆多个独立加密 DB 文件 + manifest/备份策略 | 单库过大、备份/checkpoint 窗口长、写竞争局部集中 | 不把“文件大小阈值”当作换引擎条件 |
| L3 后端适配 | 独立可选适配模块/部署形态（libSQL server 或其余后端需先 POC） | L0~L2 用尽仍不满足多节点/高并发写 | 不进入默认包、不隐式迁移、不破坏本地离线加密保证 |

- **阈值仅作诊断**：文件大小、写入量、`SQLITE_BUSY` 次数等只用于 checkpoint 调优建议、分片/归档建议、容量规划与备份窗口告警，**不会自动切换 libSQL**。引擎切换必须是显式配置/离线迁移。
- **libSQL/L3 评估结论**：当前无 L3 多节点/高并发写业务需求，不启动 POC，不将 libSQL 放入默认包；如未来立项，必须先完成独立 POC（多写者真实语义、事务隔离、sqlite3mc 页加密/SymphonyCrypto 列加密兼容、备份/迁移/密钥生命周期），形成 ADR/计划，并以独立预构建模块/独立 CMake package/README/版本交付；默认 `SymphonySQLite` 包不依赖该后端，默认路径不暴露编译选项。
- **多进程验证边界**：本地测试以同进程独立连接验证文件锁等待/超时与并发读写（SQLite 文件锁语义一致）；跨进程部署按 L1 单写者进程/应用锁协调，单元测试不启动额外守护进程。

## 六、诊断指标与观测

建议应用侧观测以下指标并记入运维日志（不包含密钥/明文）：

- busy 错误计数与 `sym_db_last_error_code()`；
- 写事务持锁时长 P99、`PRAGMA busy_timeout` 是否触发；
- `sym_async_pending()`、`sym_buffer_pending()` 排队深度与等待时间；
- `-wal` 文件大小、`PRAGMA wal_checkpoint(PASSIVE)` 的 `busy/log/checkpointed` 返回、`PRAGMA wal_autocheckpoint`；
- 备份/迁移耗时与 `PRAGMA page_count`/数据库文件大小增长趋势。

## 七、本地实测基线

环境：Windows 10/11 + MinGW64 GCC，`build_test` Debug 构建；`PRAGMA wal_autocheckpoint=0` 用于测量 WAL 增长；加密配置为 keyMode 0（AES-256-GCM-SIV 页加密）。数据为本地单次测量，仅作回归参考，不构成硬门禁；Release/CI 绝对值可能更低。

| 场景 | 实测结果 |
|---|---|
| 1000 行 BufferPool 批量写 | 35.4 ms |
| 10000 行 BufferPool 批量写 | 185.7 ms |
| WAL 文件大小（1000 / 10000 行后） | 65,952 B / 605,672 B |
| `PRAGMA wal_checkpoint(PASSIVE)`（10000 行后首次） | 45.85 ms |
| 紧随其后的 `FULL` / `RESTART` / `TRUNCATE` | 0.02 / 0.01 / 0.18 ms；TRUNCATE 后 WAL 0 B |
| 双连接并发读写（1000 行写 + 读线程） | 52.3 ms，最终 `COUNT(*)=11000` |
| `sym_db_backup`（约 0.5 MB 加密库） | 114.7 ms，备份文件 557,056 B |
| NONE→COLUMN 迁移（5000 行 TEXT 列） | 828.9 ms（源库写入 98.8 ms） |

结论：默认 L0 配置在常规负载下满足安全与性能预期，无需调整默认 `synchronous=FULL`、`busy_timeout=5000` 或自动 checkpoint 阈值；大写入后由应用按需执行 checkpoint 或通过 `wal_autocheckpoint`/`busy_timeout` 观测指标评估 L1/L2 演进。

## 八、关联实现与测试

- 连接级 PRAGMA：`src/SymphonySQLite.cpp` `applyConnectionPragmas()`（主连接与 Reader）；
- 异步队列：`src/AsyncQueue.cpp` 单 Writer + `BEGIN IMMEDIATE` 重试/回滚；
- 缓冲池：`src/BufferPool.cpp` 批量入队与失败释放；
- 回归：`test/test_22_risk_hardening.cpp`（主/Reader PRAGMA、busy_timeout 等待/超时、外键、WAL 无明文、checkpoint 模式、`BEGIN IMMEDIATE` 等待）、`test_04_async_queue`、`test_05_buffer_pool`、`test_15_multithread`、`test_27_encryption_migration`；
- 变更记录：`CHANGELOG.md`；计划与决策：`SymphonySpec/SymphonySQLite/plans/23-SQLITE-CONCURRENCY-TUNING.md`、ADR-022。
