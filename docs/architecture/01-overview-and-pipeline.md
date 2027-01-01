# 01 · 全局架构与时空三阶段管线

> 导航：[mortis 视觉架构指南](./README.md) · 下一篇：[02 · 依赖求解、策略隔离与 Depclean 复用](./02-solver-and-policy.md) · 契约参考：[ARCHITECTURE.md](../ARCHITECTURE.md) · [SEMANTICS.md](../SEMANTICS.md)

当你敲下 `mortis weave -uDN @world` 时，一条看似普通的系统升级命令会横跨 9 个分层清晰的 Rust crate，依次经过 **Phase 0（宿主采集与冻结）→ Phase 1（纯内存确定性求解）→ Phase 2（异步并发执行与串行落盘）** 三个时空阶段。

本章先用静态分层图定位每个 crate 的职责与硬边界，再沿着这条真实命令走完从宿主机磁盘到最终落盘的全链路，最后拆解 `--dump-snapshot` 与 `mortis replay` 如何利用 Phase 0/1 硬切面实现零 I/O 离线复现。

---

## 1. 9-Crate 静态分层骨架

`mortis` 严格限定为 **9 个 workspace crate**，依赖方向严格自顶向下（`L4 -> L3 -> L2 -> L1 -> L0`），绝不允许同层互导或反向依赖。

```mermaid
flowchart TD
    subgraph L4["L4 二进制入口层"]
        cli["`mortis
        CLI 入口与能力编织`"]:::runtime
    end

    subgraph L3["L3 异步编排层"]
        exec["`mortis-exec
        流水线调度与构建执行`"]:::runtime
    end

    subgraph L2["L2 平行领域引擎（横向零依赖）"]
        fetch["`mortis-fetch
        异步 HTTP 预取与续传`"]:::engine
        solver["`mortis-solver
        CDCL 求解与 DAG 排序`"]:::engine
        merge["`mortis-merge
        纯 Rust 合入与 VDB 事务`"]:::engine
    end

    subgraph L1["L1 状态存储与 OS 底座"]
        store["`mortis-store
        配置 / 缓存 / VDB / 快照`"]:::store
        sys["`mortis_store::sys
        ROOT 隔离 / safe_fs / pgrp`"]:::gate
    end

    subgraph L0["L0 纯净原语与契约"]
        kernel["`mortis-kernel
        Cordis 原语（零外部依赖）`"]:::core
        pms["`mortis-pms
        PMS 语法（零外部依赖）`"]:::core
        plan["`mortis-plan
        JSON 线缆契约与 Seam`"]:::data
    end

    cli --> exec
    exec --> fetch
    exec --> solver
    exec --> merge
    fetch --> store
    solver --> store
    merge --> store
    fetch --> kernel
    solver --> kernel
    merge --> kernel
    store --> sys
    store --> pms
    store --> plan

    classDef core fill:#1e3a5f,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef store fill:#134e4a,stroke:#2dd4bf,stroke-width:2px,color:#f0fdfa
    classDef engine fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef runtime fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef gate fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef data fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc,stroke-dasharray: 5 3
```

> **图例说明：** 为保持主干清晰，图中仅画出相邻层及关键跨层边；`mortis`（L4）和 `mortis-exec`（L3）在各自的 `Cargo.toml` 中亦直接声明对下层 crate 的依赖，L2 三个引擎亦直接依赖 `mortis-plan`（其中 `mortis-solver` 与 `mortis-merge` 还直接依赖 `mortis-pms`），完整依赖见下表；而 `mortis_store::sys` 是 `mortis-store` 内部模块而非第 10 个 crate。

### 精确 `Cargo.toml` 依赖矩阵与硬约束

下表直接核验自工作区全部 9 份 `crates/*/Cargo.toml`：

| 层级 | Crate | 直接依赖的 Workspace Crates | 关键外部依赖与架构红线 |
| --- | --- | --- | --- |
| L0 | [`mortis-kernel`](../../crates/mortis-kernel/Cargo.toml) | 无 | **零外部依赖**（CI `[R3]` 强校验）；严禁出现任何 Gentoo/Portage 领域词（`[R6]`） |
| L0 | [`mortis-pms`](../../crates/mortis-pms/Cargo.toml) | 无 | **零外部依赖**（`[R3]`）；PMS EAPI 0–9 完整 AST + 零分配线性快校验器 [validate.rs](../../crates/mortis-pms/src/validate.rs) |
| L0 | [`mortis-plan`](../../crates/mortis-plan/Cargo.toml) | 无 | 仅依赖 `serde` / `serde_json`；定义 `schema_version = 1` 全量线缆 DTO 与 `PlanSource` / `Resolver` seam |
| L1 | [`mortis-store`](../../crates/mortis-store/Cargo.toml) | `mortis-pms`, `mortis-plan` | **不依赖 `mortis-kernel`**；整合配置、并行 `md5-cache`/VDB、GPKG OpenPGP 验签、`ResolveSnapshot` 与 OS 底座 [`mortis_store::sys`](../../crates/mortis-store/src/sys/mod.rs)（`[R6]` 禁止 `sys` 混入 PMS/VDB 领域类型） |
| L2 | [`mortis-fetch`](../../crates/mortis-fetch/Cargo.toml) | `mortis-kernel`, `mortis-plan`, `mortis-store` | **不依赖 `mortis-pms`，也不导入 `solver`/`merge`**；基于 `tokio` + `hyper` + `rustls` 实现并发预取 |
| L2 | [`mortis-solver`](../../crates/mortis-solver/Cargo.toml) | `mortis-kernel`, `mortis-pms`, `mortis-plan`, `mortis-store` | **不导入 `fetch`/`merge`**；基于 `resolvo` 实现纯内存 SAT 与 5 类 DAG（`[R8]` 禁止 Phase-1 目录调用 `std::fs`/`std::process`） |
| L2 | [`mortis-merge`](../../crates/mortis-merge/Cargo.toml) | `mortis-kernel`, `mortis-pms`, `mortis-plan`, `mortis-store` | **不导入 `fetch`/`solver`**；纯 Rust 解压/落盘、ELF `preserved-libs`、VDB、`mtimedb` 与编译期锁序事务 |
| L3 | [`mortis-exec`](../../crates/mortis-exec/Cargo.toml) | 全部 7 个下层 crate | 编排 `fetch`、`solver`（`SolverData` / `FetchPlanner`）与 `merge` 的异步调度器 |
| L4 | [`mortis`](../../crates/mortis/Cargo.toml) | 全部 8 个库 crate | CLI 解析、生命周期钩子、仓库同步、查询命令与 Cordis `Capabilities`/`Fiber` 编织 |

### 关键底座设计速览

1. **为什么 `mortis-kernel` 保持通用且零依赖（[lib.rs](../../crates/mortis-kernel/src/lib.rs)）：**
   它提供四组领域无关的 Cordis 原语——去重与碰撞检测的 `EffectPlan`、LIFO 临时资源回滚的 `Journal`、基于 `TypeId` 拓扑排序的能力注入容器 `Capabilities` + `Fiber` + `weave`，以及编译期 HRTB 锁序事务 `DurableTx` / `LockScope` / `DirectLock` / `DirectCommitToken`（[tx.rs](../../crates/mortis-kernel/src/tx.rs)）。CLI 在 [wiring.rs](../../crates/mortis/src/wiring.rs) 中利用 `mortis_kernel::weave` 声明式编织 `WeaveProgress`、`WeaveKeyring`、`WeaveBuildRunner`、`WeaveMergeProvider`：由于 `WeaveMergeProvider` 通过 `optional()` 声明对 `Arc<dyn SignatureVerifier>` 的弱依赖，无论切片传入顺序如何，密钥环总是先于 `NativeMergeProvider` 初始化，且缺失密钥环时优雅降级而非全局静默变量。
2. **为什么 OS 安全原语收拢在 [`mortis_store::sys`](../../crates/mortis-store/src/sys/mod.rs)：**
   跨根路径限定（`root_path`）、无竞态 `O_NOFOLLOW` 文件描述符操作（`safe_fs`）、进程组隔离与 `-pgid` `SIGKILL` 清理（`pgrp`）、子进程环境清洗（`env_scrub`）及凭据脱敏（`redact`）被 `store`、`fetch`、`merge`、`exec` 与 CLI 共同复用。收拢在 `mortis-store::sys` 既避免了第 10 个 crate 膨胀，又由 [check-arch.py](../../scripts/check-arch.py) `[R7]` 杜绝各处私自重复造 `open_dir_nofollow` / `resolve_in_root*` 轮子。

---

## 2. `mortis weave -uDN @world` 的时空三阶段全链路

`mortis` 的运行期被两条清晰的数据契约切成三段：**`ResolveSnapshot`** 把外部世界与纯内存规划隔离开，**`ResolvePlan`** 把确定性规划与异步执行隔离开。

```mermaid
flowchart LR
    disk_in["`宿主机状态
    /etc/portage 与 VDB`"]:::data

    subgraph P0["Phase 0 采集与冻结（有副作用）"]
        p0_start["`启动与预检
        配置 / sync / pre-resolve`"]:::store
        p0_load["`只读索引与预备
        binhost / 水合 / 集合展开`"]:::store
    end

    snap["`ResolveSnapshot
    不可变内存快照 IR`"]:::data

    subgraph P1["Phase 1 纯内存求解（零 I/O）"]
        p1_sat["`Stage A 求解
        4 层热 CDCL 与校验`"]:::engine
        p1_dag["`Stage B 排程
        5 类 DAG 与 Tarjan 破环`"]:::engine
    end

    plan["`ResolvePlan
    无环拓扑执行计划`"]:::data

    subgraph P2["Phase 2 异步波次执行（有副作用）"]
        p2_pipe["`并发流水线
        Fetch 与 4 门禁 Build`"]:::runtime
        p2_merge["`串行事务落盘
        Merge 与 MtimeDb / Hooks`"]:::runtime
    end

    disk_out["`宿主机落盘
    ROOT / VDB / @world`"]:::data

    bundle["`脱敏快照包
    .json.zst 离线文件`"]:::gate
    replay["`mortis replay
    零宿主机 I/O 复现`"]:::core

    disk_in --> p0_start
    p0_start --> p0_load
    p0_load --> snap
    snap --> p1_sat
    p1_sat --> p1_dag
    p1_dag --> plan
    plan --> p2_pipe
    p2_pipe --> p2_merge
    p2_merge --> disk_out

    snap -.->|"导出快照"| bundle
    bundle -.->|"离线读取"| replay
    replay -.->|"纯内存求解"| p1_sat

    classDef core fill:#1e3a5f,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef store fill:#134e4a,stroke:#2dd4bf,stroke-width:2px,color:#f0fdfa
    classDef engine fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef runtime fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef gate fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef data fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc,stroke-dasharray: 5 3
```

### 沿着 `mortis weave -uDN @world` 逐步走查源码

1. **Step 1 — 冷启动预检、默认参数重放与可选同步（Phase 0 入口）**
   入口 [`weave_cmd`](../../crates/mortis/src/cmd_weave.rs) 调用 [`cold_start_writable`](../../crates/mortis/src/startup.rs) 完成严格顺序的启动流水线：先通过 [`wiring::load_portage_config`](../../crates/mortis/src/wiring.rs) 快速加载 `PortageConfig`（~5 ms）并幂等重放 `EMERGE_DEFAULT_OPTS`（确保 `--color=n` / `-q` 在启动终端 spinner 之前生效）；若带 `--sync` 则执行 `run_sync_for_upgrade`；随后触发 `pre-resolve` 生命周期钩子（支持声明式宿主工具在求解前落盘配置并自动重载）。
2. **Step 2 — 显式远端 Binhost 刷新与并发只读索引加载（Phase 0 数据采集）**
   [`wiring::refresh_binhosts_phase0`](../../crates/mortis/src/wiring.rs) 仅在 `-g`/`-G` 或 `FEATURES="getbinpkg"`（且未显式 `--getbinpkg=n`）时执行 HTTP 刷新；当 `<eroot>/var/cache/edb/binhost` 只读时，刷新结果直接留在内存覆盖表 `BTreeMap<String, Vec<u8>>` 中传递。接着 [`wiring::load_solver_data_readonly`](../../crates/mortis/src/wiring.rs) 调用 [`Engine::load_data_with_binhost_overrides`](../../crates/mortis-solver/src/lib.rs)，用 `std::thread::scope` 三路并行执行 `load_repos`、`load_vdb`、`load_binpkgs_with_overrides`。整个读取路径严格只读，绝不在求解期间隐式写回 `repo-index-*.bin`。
3. **Step 3 — 冻结辅助输入与两阶段按需 Overlay 水合（Phase 0 → `ResolveSnapshot`）**
   进入 [`Engine::resolve_with_hydration`](../../crates/mortis-solver/src/lib.rs) 后，[`snapshot_prep::prepare_live_resolve_phase0`](../../crates/mortis-solver/src/snapshot_prep.rs) 一次性收集所有依赖宿主机磁盘或插件的辅助状态，使后续 Phase 1 彻底脱离外部 I/O：
   - 跨根（`ROOT != /`）时加载宿主机 `BROOT` VDB（[`broot.rs`](../../crates/mortis-solver/src/provider/broot.rs)）；
   - 当 binpkg 启用且未关闭 `--binpkg-respect-user-patches` 时，预计算 `/etc/portage/patches` 的 `user_patch_digests`（无补丁目录时单次 `read_dir` 零遍历快退）；
   - 递归预展开目标与 `@world_sets` 引用的文件/属主/插件 `@sets` 至 `expanded_sets`，并记录是否触及 `@preserved-rebuild`；
   - 仅在引用 `@preserved-rebuild`（或 `depclean` 需要 ELF 校验）时才扫描 `ElfLinkageSnapshot`。
   若存在未缓存或 `_md5_` 待校验的 overlay ebuild，[`hydrate::collect_initial_seeds`](../../crates/mortis-solver/src/hydrate.rs) 先跑 Stage 1 初始水合，求解循环再配最多 `MAX_RESOLVE_HYDRATE_PASSES = 4` 轮 Stage 2 安全网，只水合本次求解实际触及的深层依赖 `Cpn`。
4. **Step 4 — 纯内存规划与外层 `--autounmask-write` 热重载循环（Phase 1）**
   内核调用 `resolve_on_universe`（外部纯入口为 [`mortis_solver::resolve`](../../crates/mortis-solver/src/lib.rs)，返回 `ResolveOutcome::{Ready, NeedsHydration, Conflict}`）。求解器在单一规范投影 `PortageUniverse` 上完成 Stage A 4 层热 CDCL 与 Stage B 5 类 DAG 排序（详见 [02 · 依赖求解、策略隔离与 Depclean 复用](./02-solver-and-policy.md)）。
   如果开启 `--autounmask-write` 且冲突纯可修，外层循环 [`hook_exec::resolve_with_autounmask`](../../crates/mortis/src/hook_exec/autounmask.rs) 最多执行 `MAX_AUTOUNMASK_ROUNDS = 8` 轮配置写入并通过 [`Engine::reload_config`](../../crates/mortis-solver/src/lib.rs) **仅重载 `PortageConfig`**，让大型仓库与 VDB 索引始终留在内存热态。
5. **Step 5 — Post-Phase-1 下载体积富化（不污染 Phase 1 纯度）**
   纯 Phase 1 产出的 `ActionKind::Ebuild` 将 `download_size` 置为 `0`（远端 binpkg 大小已直接来自内存 `binpkgs`）。仅当 live 路径求解成功，[`enrich_plan_download_sizes`](../../crates/mortis-solver/src/dag/download.rs) 才针对**最终选中的少数 ebuild** 解析 `SRC_URI`、读取对应 `Manifest` 并检查 `$DISTDIR` / `ro_distdirs`，算出真实待下载字节数。
6. **Step 6 — 能力编织、并发流水线、串行事务与收尾（Phase 2）**
   经 `--ask` 确认（或跳过空计划并按需更新 `@world`）后，[`execute_resolved_weave`](../../crates/mortis/src/cmd_weave.rs) 完成三件事：
   - 调用 [`wiring::weave_capabilities`](../../crates/mortis/src/wiring.rs) 通过 Cordis `weave` 组装 `BuildRunner`、`MergeProvider`、`SignatureVerifier`、`EmergeLog`、`WorldTargets`、`ExecEventSink` 与 `LiveDashboard`；
   - 通过 `ResumeTracker` 轮换 `<EROOT>/var/cache/edb/mtimedb` 的 `resume` → `resume_backup`，并包一层 `ExecEventSink` 随每个包合入完成实时调用 `mark_merged`；
   - 启动 [`mortis_exec::Scheduler::run`](../../crates/mortis-exec/src/scheduler/mod.rs) 并发预取 distfile/binpkg、在 4 门禁 OOM 防护与 Linux FIFO jobserver 控制下并发执行 `ebuild` 编译阶段、按 `merge-wait` 屏障与全局合入互斥锁串行调用 `mortis-merge` 落盘，最后执行 `finalize_wave`（`env-update`、`ldconfig`、`@world`）并触发 `post-weave` 生命周期钩子（详见 [03 · 异步执行流水线与原子合入事务](./03-execution-and-merge-tx.md)）。

---

## 3. 为什么切开 Phase 0 与 Phase 1？—— `--dump-snapshot` 与 `mortis replay`

当生产环境出现复杂的依赖冲突或奇怪的升级计划时，过去往往只能让人把整个 `/etc/portage` 和 `/var/db/pkg` 打包发来，既容易泄露镜像凭据、路径隐私，又很难在异构机器上复现。把 Phase 0 和 Phase 1 彻底切开之后，一条两步命令即可零风险复现：

```bash
# 在线上宿主机抓取完整冻结快照（含已水合 overlay 与预展开 @sets）
mortis resolve --dump-snapshot /tmp/world.json.zst -uDN @world

# 同样支持 depclean 紧凑快照（仅打包 VDB 对应的 live ebuild）
mortis prune -p --dump-snapshot /tmp/prune.json.zst

# 在任意开发机上零宿主机 I/O、零网络完全复现
mortis replay /tmp/world.json.zst -t -v
```

### 这条离线链路在源码里如何闭环

1. **一次冻结、零重复克隆（[cmd_replay.rs](../../crates/mortis/src/cmd_replay.rs) → [lib.rs](../../crates/mortis-solver/src/lib.rs)）：**
   [`main.rs`](../../crates/mortis/src/main.rs) 在检测到 `--dump-snapshot` 时转入 [`cmd_replay::resolve_with_snapshot_dump`](../../crates/mortis/src/cmd_replay.rs)，调用 [`Engine::resolve_with_hydration_and_snapshot`](../../crates/mortis-solver/src/lib.rs)。它会先完整跑完 Stage-1 与 Stage-2 水合及 `_md5_` 校验，再通过 `snapshot_from_live_resolve` 把已稳定的 `SolverData` + `LiveResolvePhase0` 一次性组装为 [`ResolveSnapshot`](../../crates/mortis-store/src/snapshot/mod.rs)，配合 [`SolveIntent`](../../crates/mortis-solver/src/lib.rs)（`Resolve(ResolveRequest)` 或 `Depclean(DepcleanRequest)`）封装成线缆信封。
2. **默认失败关闭脱敏与原子私有落盘（[sanitize.rs](../../crates/mortis-store/src/snapshot/sanitize.rs)、[snapshot/mod.rs](../../crates/mortis-store/src/snapshot/mod.rs)）：**
   `write_snapshot_bundle` 写入前必经 `sanitize_snapshot`：
   - **始终剥离（即使指定 `--raw-paths`）：** URL 中的 `userinfo@` 凭据与敏感查询/片段参数、GnuPG keyring 路径、`.netrc` 引用、原始 `/etc/portage/env/*` 文件内容，以及非白名单/密钥类环境变量与代理变量；
   - **默认归一化（未传 `--raw-paths`）：** 把宿主机本地路径（`config_root`、`root`、`broot`、仓库位置、`distdir`、`pkgdir` 及告警文本中的路径）替换为逻辑占位符，同时保留跨根 `ROOT != /` 拓扑保真度；
   - 经 `zstd`（level 3）压缩后，以 `O_NOFOLLOW` + `0600` 权限临时文件 + `sync_all` + 原子 `rename` 落盘。
3. **防炸弹读取与纯内存执行（[`replay_cmd`](../../crates/mortis/src/cmd_replay.rs)）：**
   `read_snapshot_bundle` 严格校验目标为常规文件，强制卡死压缩上限 `MAX_SNAPSHOT_BUNDLE_COMPRESSED_BYTES = 128 MiB`、zstd 窗口 `SNAPSHOT_ZSTD_WINDOW_LOG_MAX = 27`（128 MiB）、解压上限 `MAX_SNAPSHOT_BUNDLE_DECOMPRESSED_BYTES = 256 MiB` 及 `SNAPSHOT_SCHEMA_VERSION = 1`。解压完成后，`replay_cmd` 直接把 `(&snap, &req)` 喂给纯函数 `mortis_solver::resolve` 或 `mortis_solver::depclean`：
   - **永不**读取当前机器的 `/etc/portage`、`/var/db/pkg`、`EMERGE_DEFAULT_OPTS` 或 `hooks.d`；
   - **永不**发起任何网络请求或写磁盘；
   - **永不**调用 `enrich_plan_download_sizes`；若快照漏掉了未水合的 overlay 包，则返回结构化 `ResolveOutcome::NeedsHydration` 提示重新在原机抓包。

---

> 返回目录：[mortis 视觉架构指南](./README.md) · 下一篇：[02 · 依赖求解、策略隔离与 Depclean 复用](./02-solver-and-policy.md)
