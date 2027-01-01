# mortis 视觉架构指南

本系列文档（Architecture Storyline Guides）面向首次阅读代码库或准备动手修改核心模块的工程师，围绕真实用户命令（`mortis weave -uDN @world`、`mortis resolve --dump-snapshot` + `mortis replay`、`mortis prune`）用 Mermaid 架构图和源码走查串起 `mortis` 的完整设计。

> 如需查阅逐字段规格表或规范条款，请配合阅读：[架构总览参考](../ARCHITECTURE.md)、[求解与执行语义规范](../SEMANTICS.md)、[兼容性边界与 §5 拒绝项](../COMPATIBILITY.md)、[生命周期钩子协议](../HOOKS.md) 与 [v0.5 防腐化蓝图](../DESIGN-V05.md)。

---

## 1. 3 分钟建立全局心智模型

读代码前，先记住 `mortis` 最核心的三条工程骨架：

1. **严格向下的 9-Crate 依赖骨架（`L4 -> L3 -> L2 -> L1 -> L0`）**
   整个工作区严格锁定为 **9 个 crate**（CI 门禁 [check-arch.py](../../scripts/check-arch.py) 强制校验 `EXPECTED_CRATES = 9`）。底层 L0 的 `mortis-kernel` 与 `mortis-pms` 零外部依赖；L2 的三个领域引擎（`mortis-fetch`、`mortis-solver`、`mortis-merge`）横向互不导入；所有 OS 级 `ROOT` 隔离、无竞态 `O_NOFOLLOW` 文件操作、进程组清理与环境清洗统一收拢在 [mortis_store::sys](../../crates/mortis-store/src/sys/mod.rs)，绝不新建第 10 个 crate。
2. **Phase 0 / Phase 1 / Phase 2 时空分离**
   - **Phase 0（宿主采集与冻结）：** 执行配置加载、`EMERGE_DEFAULT_OPTS` 重放、可选 `upgrade --sync`、`pre-resolve` 钩子、显式远端 binhost 刷新、按需 overlay 水合与有界 `--autounmask-write` 回写，把所有外部状态冻结为只读的 `ResolveSnapshot`。
   - **Phase 1（纯内存确定性规划）：** `mortis_solver::resolve(&ResolveSnapshot, &ResolveRequest)` 与 `mortis_solver::depclean(&ResolveSnapshot, &DepcleanRequest)` 零磁盘、零网络、零子进程运行，产出无环 `ResolvePlan` 或 `DepcleanPlan`。因此 `--dump-snapshot` + `mortis replay` 可以在另一台机器上零宿主机 I/O 完整复现线上求解。
   - **Phase 2（异步流水线与强类型落盘事务）：** `mortis-exec` 重叠预取与受控并发 `ebuild` 构建，再经 `mortis-merge` 在全局合入锁与编译期锁序事务（`DurableTx` / `LockScope` / `DirectCommitToken`）下串行落盘，磁盘格式与现代 Portage 100% 互通。
3. **编译器 + CI 机械防腐化护栏**
   关键架构不变量不是靠文档口头约束，而是机械锁死：Rust 类型系统在 [tx.rs](../../crates/mortis-kernel/src/tx.rs) 中于编译期强制 `CONFMEM(1) -> PLIB(2) -> VDB(3)` 锁序、直接锁提交前原子重命名与钩子无锁执行；[check-arch.py](../../scripts/check-arch.py) 在 CI 中自动阻断超 1000 行生产文件、L0 新增依赖、Phase-1 偷用 `std::fs`/`std::process` 与内核领域污染；[portage-parity.py](../../scripts/portage-parity.py) 在 `gentoo/stage3:latest` 中持续与真实 Portage 对拍。

---

## 2. 阅读地图与全景入口

```mermaid
flowchart LR
    cmd["`用户命令入口
    weave / resolve / prune`"]:::data
    c1["`01 全局与时空管线
    9-Crate 与 Phase 0/1/2`"]:::core
    c2["`02 求解与策略
    4 层 SAT 与 5 类 DAG`"]:::engine
    c3["`03 执行与落盘事务
    并发构建与编译期锁序`"]:::runtime
    c4["`04 CLI 与 Python 边界
    标志唯一真源与极简桥`"]:::store
    c5["`05 防腐化与开发指南
    机械门禁与改动清单`"]:::gate

    cmd --> c1
    c1 --> c2
    c2 --> c3
    c1 --> c4
    c3 --> c4
    c4 --> c5

    classDef core fill:#1e3a5f,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef store fill:#134e4a,stroke:#2dd4bf,stroke-width:2px,color:#f0fdfa
    classDef engine fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef runtime fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef gate fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef data fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc,stroke-dasharray: 5 3
```

---

## 3. 章节导览

| 章节 | 核心主线与涵盖范围 | 关键 Crate / 目录 |
| --- | --- | --- |
| [01 · 全局架构与时空三阶段管线](./01-overview-and-pipeline.md) | 从 `mortis weave -uDN @world` 走完 9-Crate 骨架与 Phase 0/1/2 全链路，拆解 `--dump-snapshot` + `mortis replay` 离线复现边界 | 全工作区 9 Crates、`mortis_store::sys`、`snapshot/` |
| [02 · 依赖求解、策略隔离与 Depclean 复用](./02-solver-and-policy.md) | 沿着 `:=` 子槽升级、`|| ()` 析取、保留 VDB 守护与 `--autounmask-write` 走完 `PortageUniverse`、`policy/`、4 层热求解、Stage B 5 类 DAG 及 `mortis prune` 复用机制 | `mortis-solver`、`mortis/src/hook_exec/autounmask.rs` |
| [03 · 异步执行流水线与原子合入事务](./03-execution-and-merge-tx.md) | 并发预取、4 门禁 OOM 防护 + FIFO jobserver、`merge-wait` 屏障、纯 Rust `.gpkg.tar` / ELF `preserved-libs` 合入与编译期 `DurableTx` 锁序事务 | `mortis-fetch`、`mortis-exec`、`mortis-merge`、`mortis-kernel/src/tx.rs` |
| [04 · CLI 唯一真源与 Rust ↔ Python 边界](./04-cli-and-python-boundary.md) | 唯一真源标志表、`EMERGE_DEFAULT_OPTS` 与 `mtimedb` 恢复、生命周期钩子、以及纯 Rust 主路径与极简 Python 桥接层的清晰红线 | `mortis`、`merge_helper.py`、`portage_merge_fallback.py` |
| [05 · 防腐化机械防线与实战开发指南](./05-anti-rot-and-dev-guide.md) | CI 机械门禁 `[R1]`–`[R8]`、`RuleId` 与 `SEMANTICS.md` 变更流程、常见改动的唯一真源落点与 Portage 差分验证命令 | `scripts/check-arch.py`、`scripts/portage-parity.py`、`AGENTS.md` |

---

## 4. 按角色与问题推荐阅读路线

- **首次接手仓库的新贡献者：** 顺序通读 `01` → `02` → `03` → `04` → `05`，20 分钟即可建立全仓心智模型。
- **排查依赖解析异常、版本静默降级、`|| ()` 选错分支或 `--autounmask-write` 问题：** 先看 [01 · 全局架构与时空三阶段管线](./01-overview-and-pipeline.md)（了解 Phase 0/1 边界与 `--dump-snapshot` 抓包），再精读 [02 · 依赖求解、策略隔离与 Depclean 复用](./02-solver-and-policy.md) 与 [SEMANTICS.md](../SEMANTICS.md)。
- **修改并行构建调度、OOM 准入、纯 Rust 合入、`CONFIG_PROTECT` 或 `preserved-libs` 锁序：** 跳过求解细节，直奔 [03 · 异步执行流水线与原子合入事务](./03-execution-and-merge-tx.md)，再核对 [05 · 防腐化机械防线与实战开发指南](./05-anti-rot-and-dev-guide.md)。
- **新增 CLI 标志、改动 `EMERGE_DEFAULT_OPTS`、`--resume`、钩子协议或 Python helper：** 重点阅读 [04 · CLI 唯一真源与 Rust ↔ Python 边界](./04-cli-and-python-boundary.md) 与 [HOOKS.md](../HOOKS.md)。
- **提交 PR 前自检架构边界与测试门禁：** 直接打开 [05 · 防腐化机械防线与实战开发指南](./05-anti-rot-and-dev-guide.md) 核对清单并运行验证套件。
