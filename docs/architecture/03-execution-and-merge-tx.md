# 03 · 异步执行流水线与原子合入事务

> 导航：[mortis 视觉架构指南](./README.md) · 上一篇：[02 · 依赖求解、策略隔离与 Depclean 复用](./02-solver-and-policy.md) · 下一篇：[04 · CLI 唯一真源与 Rust ↔ Python 边界](./04-cli-and-python-boundary.md) · 契约参考：[SEMANTICS.md](../SEMANTICS.md)

当 `mortis-solver` 交付一份无环且已排好拓扑序的 `ResolvePlan` 后，真正的风险才刚刚开始：一边要压榨多核与带宽并发拉包、编译，另一边又绝不能把宿主机压到 OOM，更不能把 `/usr` 或 `/var/db/pkg` 改到一半留下损坏现场。

本章跟踪一个**真实升级主角包**——假设它是 `dev-libs/foo-2.0`（从源码升级替换已安装的 `dev-libs/foo-1.0`），同时具备四种最棘手的工程特征：

1. 它声明了 `pkg_pretend`、`pkg_preinst`、`pkg_postinst`（以及旧版 `1.0` 的 `pkg_prerm`/`pkg_postrm`）生命周期钩子；
2. 它把共享库从 `libfoo.so.1` 升级到了 `libfoo.so.2`，而宿主机上还有其他未重编的二进制依赖 `libfoo.so.1`，从而触发 `preserved-libs`；
3. 它附带的新版 `/etc/foo.conf` 与管理员改过的宿主机文件不同，命中 `CONFIG_PROTECT`；
4. 同一个升级波次里还混有无需编译的远程 `.gpkg.tar` 二进制包、一个被 `!!` 硬阻塞替换的旧包，以及一个 `sys-libs/glibc` 工具链升级包。

我们沿着 `dev-libs/foo-2.0` 从进入 `Scheduler::run` 到安全落盘的完整生命线，拆解 `mortis-exec` 的三级异步流水线与 `mortis-merge` + `mortis-kernel` 的编译期锁序事务。

---

## 1. 三级异步流水线：`mortis-exec` 如何并发又防 OOM

```mermaid
flowchart LR
    PLAN["`ResolvePlan 与 Manifest
    compile_wave 编译 DAG`"]:::data
    PRETEND["`前置 pkg_pretend
    仅声明 pretend 的源码包`"]:::runtime
    FETCH["`阶段 1 · 并发拉包
    ActionFetcher 去重拉取`"]:::engine
    STAGE["`Binpkg 并行预解包
    隔离目录验签与扫 ELF`"]:::store
    GATE["`4-Gate 防 OOM 准入
    PSI · RAM/tmpfs · MEGA · K`"]:::gate
    FIFO["`Linux FIFO Jobserver
    全局共享编译令牌池`"]:::core
    BUILD["`阶段 2 · 并行编译
    ebuild clean..install [package]`"]:::runtime
    BARRIER["`merge-wait 排空屏障
    system · 工具链 · 硬阻塞`"]:::gate
    NATIVE["`阶段 3 · 串行合入
    NativeMergeProvider 默认`"]:::core
    FALLBACK["`冷回退合入
    PortageMergeProvider`"]:::runtime
    FIN["`波次收尾
    finalize_wave_pure_rust`"]:::store

    PLAN --> PRETEND --> FETCH
    FETCH --> STAGE
    FETCH --> GATE
    FIFO -.->|"注入 MAKEFLAGS"| BUILD
    GATE --> BUILD
    STAGE --> BARRIER
    BUILD --> BARRIER
    BARRIER --> NATIVE
    BARRIER -.->|"tbz2 · backup · portage 模式"| FALLBACK
    NATIVE --> FIN
    FALLBACK --> FIN

    classDef core fill:#1e3a5f,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef store fill:#134e4a,stroke:#2dd4bf,stroke-width:2px,color:#f0fdfa
    classDef engine fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef runtime fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef gate fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef data fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc,stroke-dasharray: 5 3
```

### 1. 编译执行 DAG 与 `EffectPlan` 前置冲突检验

进入 `Scheduler::run`（[scheduler/mod.rs](../../crates/mortis-exec/src/scheduler/mod.rs)）后，第一步是调用 `compile_wave`（[plan_dag.rs](../../crates/mortis-exec/src/plan_dag.rs)）。

- **副作用前冲突拦截**：所有 `PlannedAction` 先装入 Cordis `EffectPlan<ActionEffect>`，若同一 `(kind, cpv, slot)` 出现矛盾定义，在碰任何网络或磁盘前直接中止。
- **`--dry-run` 与实跑共用同一张图**：`--dry-run` 直接消费 `CompiledWave` 渲染屏障排程（[scheduler/tasks.rs](../../crates/mortis-exec/src/scheduler/tasks.rs)），保证预览与真实调度零漂移。
- **把依赖拆成两张前置表**：对源码包 `dev-libs/foo-2.0`，只有 `BDEPEND` 和 `DEPEND` 进入 `build_prereqs`（必须等前置合入后才能开编）；`IDEPEND`/`RDEPEND` 进入 `merge_prereqs`（可以提前并行编译，只需在合入前满足）；`PDEPEND` 既不阻塞编译/合入，也不会在 `--keep-going` 时级联跳过主包。
- **`!!` 硬阻塞精准编排**：遇到 `DepEdgeKind::HardBlocker` 时，若旧包是 `ActionKind::Uninstall`，`compile_wave` 自动把新包记入旧包的 `hard_blocker_owners`，把旧包记入新包的 `merge_prereqs`，强制排出 `Build(new) → Uninstall(old) → Merge(new)`，避免先卸旧包后新包编译失败把系统留在断档期。

### 2. 前置 `pkg_pretend` 批处理

主循环开始前，`run_pretend_batch`（[scheduler/pretend.rs](../../crates/mortis-exec/src/scheduler/pretend.rs)）**只**挑出 `defined_phases` 显式包含 `"pretend"` 的源码包（如我们的 `dev-libs/foo-2.0`），在信号量并发下批量跑完前置检查。若某个包 `pkg_pretend` 失败且未开 `--keep-going`，波次立刻干净退出，并排空已收集的 `elog`/`eerror`（不会白白下载或编译半小时后才报错）。

### 3. 阶段 1：去重并发拉包 + 无锁并行 Binpkg 预解包

- **按文件去重拉取**：`build_fetch_units`（[plan_dag.rs](../../crates/mortis-exec/src/plan_dag.rs)）把共享同一源码包的多个动作合并为单个 `FetchUnit`（`dist:<filename>` 或 `bin:<idx>:<cpv>`）。通过 `ActionFetcher`（默认 `MortisFetcher<HttpTransport>`）在 `fetch_jobs` 信号量控制下立即并发拉取，每个动作的 `pending_fetches` 归零就立刻转入 `ActionPhase::Fetched`，无需等整波全下完。
- **Binpkg 无锁流水线预解包**：波次里同行的 `.gpkg.tar` 二进制包，只要提供者支持并行预解包（`NativeMergeProvider::supports_parallel_binpkg_staging() == true`），就会由 `BinpkgStager`（[scheduler/staging.rs](../../crates/mortis-exec/src/scheduler/staging.rs)）以 `jobs.clamp(2, 4)` 并发、最多缓冲 `MAX_STAGING_BUFFER = 4` 个提前执行 `prepare_binpkg`——在隔离的 `PORTAGE_TMPDIR` 临时目录中完成 OpenPGP 验签、解压、`INSTALL_MASK`/`sfperms` 和 ELF 预扫描。因为**完全不触碰 `/` 与活 VDB**，它能与当前正在执行的串行合入安全重叠；同时主动礼让尚未合入的 `acct-user/*`、`acct-group/*` 与 `sys-apps/baselayout`，防止抢跑导致 UID/GID 解析滞后。

### 4. 阶段 2：4-Gate 防 OOM 准入 + Linux FIFO Jobserver 并行编译

当 `dev-libs/foo-2.0` 的 distfile 就绪且 `build_prereqs` 全部合入完成，调度器把它送进 `AdmissionController::evaluate`（[admission/mod.rs](../../crates/mortis-exec/src/admission/mod.rs)），依据 `LinuxHostProbe` 采集的 `/proc` 与 `statvfs` 遥测（[admission/probe.rs](../../crates/mortis-exec/src/admission/probe.rs)）依次过关：

| 关卡 | 依据的真实指标 | 拒绝/限流条件 |
| --- | --- | --- |
| **并发上限** | `active.total` vs `max_jobs` | 达到 `--jobs` 上限时拒绝（未指定时由 `auto_build_jobs()` 按 CPU 与总内存自动推算 `1..=8`） |
| **Gate 1 · 内存 PSI** | `/proc/pressure/memory` | `some avg10 > 5.0` 或 `full avg10 > 2.0` 时暂停新任务（仅在 `active.total > 0` 时拦截，避免外部常驻压力导致 0 任务死锁；内核不支持 PSI 时安静跳过） |
| **Gate 2 · 预测 RAM / tmpfs / MEGA / 负载** | `/proc/meminfo`、`statvfs` + `/proc/mounts`、`/proc/loadavg`、`CHECKREQS_MEMORY` | ① 1 分钟负载超 `--load-average`；② `PORTAGE_TMPDIR` 空余不足（兼顾磁盘与 `tmpfs`）；③ 扣除在途 `reserved_ram_bytes + reserved_tmpfs_bytes` 及默认 `2 GiB` 安全余量后不足以覆盖本包估算；④ `MEGA` 类重型包（如 `llvm-core/*`、`dev-lang/rust`、`sys-devel/gcc`、`www-client/chromium` 或 `CHECKREQS_MEMORY >= 4 GiB`，默认估算 `8 GiB RAM + 6 GiB tmp`）并发上限为 1，除非剩余内存足以同时覆盖两份外加安全余量 |
| **Gate 3 · 感知构建系统的并行度 `K`** | `free_cores`、`ram_headroom / per_thread`、`make.conf` / `package.env` | 计算 `K = min(free_cores, ram_headroom / 1 GiB)`，严格尊重用户按 `env > package.env > make.conf` 配置的 `-j` 上限（[admission/caps.rs](../../crates/mortis-exec/src/admission/caps.rs)），**绝不把用户显式 `-j1` 往上调**；统一生成受控的 `NINJAOPTS`、`CMAKE_BUILD_PARALLEL_LEVEL`、`CARGO_BUILD_JOBS` |

通过准入后，**纯 Rust Linux FIFO Jobserver**（[jobserver.rs](../../crates/mortis-exec/src/jobserver.rs)）协调多包共享全局编译线程池：

- 在私有临时目录用 `mkfifo` 创建命名管道（root 下设为 `root:portage 0750` 目录 + `0660` FIFO，拒绝退化到 `0666`，并注册进 Cordis `Journal` 兜底清理），预写入 `capacity - 1` 个 `+` 令牌字节。
- **精确挂载条件**：当 `base_k > 1`，且显式 `MAKEOPTS -j` 与 Gate 3 内存上限 `max_ram_jobs` 均**未设置或 `>= js.capacity()`**（即 `is_none_or(|m| m >= js.capacity())`）时挂载 FIFO，**仅在显式小于 `js.capacity()` 时摘除**（严禁按 `base_k < js.capacity()` 摘除）。挂载后：
  - 把 `-j` 从 `MAKEOPTS` 剥离（防止 GNU Make 4.4+ 遇到子 Make 命令行 `-jN` 时重置 jobserver 模式），并在 `MAKEFLAGS` 的 `--` 之前写入干净的 `-j<base_k> --jobserver-auth=fifo:<path>`；
  - 自动把 FIFO 路径追加进无损 `OsString` 版 `SANDBOX_WRITE`，让 Portage sandbox 放行令牌读写；
  - 在 `ActiveBuilds` 中每个 FIFO 构建只记 `counted_cores = 1`，避免多包互相饿死核心配额；
  - 当波次在途编译归零（`active_builds.total == 0`）时，调用 `js.reseed_tokens()` 补齐被 OOM 或 `SIGKILL` 强杀子进程泄漏的令牌。
- 实际构建由 `PortageBuildRunner`（[portage_runner.rs](../../crates/mortis-exec/src/portage_runner.rs)）在独立进程组 `.process_group(0)` 中调用 `ebuild <path> clean setup unpack prepare configure compile [test] install [package]`——当 `FEATURES=buildpkg` 或 `@system` 命中 `FEATURES=buildsyspkg` 时追加 `package` 阶段（若同时命中 `PKG_INSTALL_MASK` 或 `FEATURES=packdebug` 则拆出独立 `package` 阶段处理打包过滤），**永远不调用 `ebuild merge` / `qmerge`**，构建产物完整停留在 `${D}` 与 `build-info/`，交回 Rust 侧掌控合入。

### 5. `merge-wait` 排空屏障与全局串行合入

`dev-libs/foo-2.0` 编译完成转入 `ActionPhase::Built`，进入由全局 `merge_mutex` 保护的**严格单并发合入队列**（同一时刻全机最多一个合入或卸载）：

- **谁触发排空屏障？** `needs_merge_wait`（[plan_dag.rs](../../crates/mortis-exec/src/plan_dag.rs)）严格限定三类高危目标：`action.in_system`（`@system` 核心包）、`is_toolchain_cpv`（`sys-devel/*`、`llvm-core/*`、`dev-build/*`、`sys-libs/{glibc,musl}`、`dev-lang/{python,perl,rust}*`），以及 `!!` 硬阻塞双方。普通库或应用不会误伤同波次其他无关编译，因为它们的下游本来就受 `build_prereqs` 约束。
- **反队头阻塞**：当波次里 `sys-libs/glibc` 准备合入而正在等待在途编译排空（`BarrierWaiting`）时，暂停新编译准入，但 `select_merge_candidate`（[scheduler/state.rs](../../crates/mortis-exec/src/scheduler/state.rs)）仍允许已就绪的非屏障包先合入，避免合入流水线空转；一旦 `build_handles.is_empty()`，立刻放行屏障包并在完成后发出 `BarrierReleased`。
- **优雅中断铁律**：收到 `SIGINT`/`SIGTERM` 时，主循环立刻取消在途拉包、编译和 binpkg 预解包，但对已经启动的 `merge_handle` **坚持 `await` 到原子事务自然结束**，绝不拦腰截断 VDB 与 `/` 写入。

### 6. 默认纯 Rust 合入 vs 冷回退与波次收尾

- **默认快车道（`NativeMergeProvider`）**：[native_merge.rs](../../crates/mortis-exec/src/native_merge.rs) 把 `merge_ebuild`、`merge_binpkg` / `commit_prepared_binpkg` 与 `unmerge` 直接交给 `mortis-merge::MergeEngine` 执行。合入过程中若某包改了 `/etc/env.d/`，会立即触发波次内 `env-update`；若只改了共享库，则直接以纯 Rust 在波次内跑一次 `run_ldconfig_best_effort`（零 Python），确保后续同波次编译立刻看到最新动态链接缓存。
- **精确冷回退（`PortageMergeProvider`）**：仅在显式 `--merge=portage`、遇到传统 `.tbz2`/`.xpak` 二进制包、GPKG 内层使用 `lz4`/`lzip`/`lzop` 压缩，或触发 `FEATURES=unmerge-backup` / 降级触发 `FEATURES=downgrade-backup` 时，才懒启动冷回退守护进程（[portage_merge.rs](../../crates/mortis-exec/src/portage_merge.rs)）。
- **波次收尾（`finalize_wave`）**：如果整波未启动过 Python 守护进程、未修改 `/etc/env.d/` 且目标根已初始化 `/etc/profile.env`，则走 100% 纯 Rust 的 `finalize_wave_pure_rust`（[native_finalize.rs](../../crates/mortis-exec/src/native_finalize.rs)）：按需执行 `ROOT` 限域的宿主机 `ldconfig -X`（绝不执行客体根里的二进制）、再生 GNU info `dir`（`regen_info_dirs`）、在 OFD 锁下原子更新 `@world`（`update_world_locked_in_root`）、汇总 `preserved_libs_registry` 与扫描 `._cfgNNNN_*` 保护文件。

---

## 2. 单包原子合入与 Cordis `DurableTx` 编译期锁序

现在把镜头推进到 `dev-libs/foo-2.0` 的合入瞬间。它要在满足 Portage 跨进程锁兼容的前提下，同时协调外部 Bash 钩子、`/etc/foo.conf` 的 `CONFIG_PROTECT`、`libfoo.so.1` 的 `preserved-libs` 保留，以及新旧 VDB 目录的崩溃安全切换。

核心控制流位于 `merge_core_tx`（[transaction.rs](../../crates/mortis-merge/src/transaction.rs)），全程受 Cordis `DurableTx` 类型态（[tx.rs](../../crates/mortis-kernel/src/tx.rs)）约束：

```mermaid
sequenceDiagram
    autonumber
    participant TX as merge_core_tx (DurableTx)
    participant HOOK as LifecycleHook (无锁)
    participant LOCK as 锁序 CONFMEM(1) → PLIB(2) → VDB(3)
    participant FS as 宿主机根 / 与 VDB

    rect rgba(100, 149, 237, 0.14)
        TX->>LOCK: Step 0 · with_locked 获取 VDB(3)
        LOCK->>FS: 快照同槽旧实例 dev-libs/foo-1.0
        LOCK-->>TX: 释放 VDB(3)
    end

    Note over TX,HOOK: Binpkg 前置（源码跳过）: 无锁跑阶段钩子 + INSTALL_MASK 预检

    rect rgba(100, 149, 237, 0.14)
        TX->>LOCK: Step 1 · with_locked 获取 PLIB(2) → VDB(3)
        LOCK->>FS: 碰撞检测 check_collisions_for_merge
        LOCK-->>TX: 释放 VDB(3) 与 PLIB(2)
    end

    TX->>HOOK: Step 2 · run_hook 执行 pkg_preinst（零锁持有）
    HOOK-->>TX: 返回 notices，刷新 INSTALL_MASK / sfperms / NEEDED.ELF.2

    rect rgba(100, 149, 237, 0.14)
        TX->>LOCK: Step 4-6 · with_locked 获取 CONFMEM(1) → PLIB(2) → VDB(3)
        LOCK->>FS: 二次碰撞复核，暂存 -MERGING-foo-2.0 并流式写 CONTENTS
        LOCK->>FS: 安装文件树（/etc/foo.conf 落为 ._cfg0000_foo.conf）
        LOCK->>FS: LinkageMap 检出 libfoo.so.1，原子写 CONTENTS 与 metadata
        LOCK->>FS: confmem.commit_and_unlock（DirectCommitToken 先 rename 再解锁）
        LOCK-->>TX: 释放 PLIB(2) 与 VDB(3)
    end

    TX->>HOOK: Step 7a · run_hook 执行旧版 1.0 pkg_prerm（零锁）
    rect rgba(100, 149, 237, 0.14)
        TX->>LOCK: Step 7b · with_locked 获取 CONFMEM(1) → VDB(3)
        LOCK->>FS: 差量删 1.0 旧文件（跳过 libfoo.so.1）并清理过期 confmem
        LOCK-->>TX: 先原子落盘 confmem 再解锁，释放 VDB(3)（旧 VDB 暂保留）
    end
    TX->>HOOK: Step 7c · run_hook 执行旧版 1.0 pkg_postrm（零锁）

    rect rgba(100, 149, 237, 0.14)
        TX->>LOCK: Step 8a · M-01 阶段一 获取 PLIB(2) [按需] → VDB(3)
        LOCK->>FS: 先 commit_and_unlock 写入 libfoo.so.1 到 preserved_libs_registry
        LOCK->>FS: 再原子重命名 -MERGING-foo-2.0 → foo-2.0，删旧 VDB 并 fsync_dir
        LOCK-->>TX: 释放 VDB(3)
    end

    rect rgba(100, 149, 237, 0.14)
        TX->>LOCK: Step 8b · M-01 阶段二 获取 PLIB(2) → VDB(3)
        LOCK->>FS: reconcile_preserved_handoffs 对账移交，按需 commit_and_unlock
        LOCK-->>TX: 释放 VDB(3)
    end

    TX->>HOOK: Step 9 · run_hook 执行 2.0 pkg_postinst（零锁；按需补刷 metadata）
    TX->>HOOK: Step 9.5 · 若改了 env.d 且存在保留库，无锁刷新 env-update

    rect rgba(100, 149, 237, 0.14)
        TX->>LOCK: Step 10 · with_locked 获取 PLIB(2) → VDB(3)
        LOCK->>FS: prune_unused_preserved_locked（经 ForeignVdbOwners 防误删）
        LOCK-->>TX: 按需 commit_and_unlock，释放 VDB(3)
    end
```

### 1. Cordis `DurableTx` 的四条编译期铁律

Portage 的三把跨进程 OFD 建议锁在 [lock_rank.rs](../../crates/mortis-merge/src/lock_rank.rs) 中固化为严格全序常量：

- `CONFMEM = 1`：直锁 `<EROOT>/var/lib/portage/config`（`ConfMemGuard`）；
- `PLIB = 2`：直锁 `<EROOT>/var/lib/portage/preserved_libs_registry`（`PlibGuard`）；
- `VDB = 3`：目录锁文件 `<EROOT>/var/db/pkg/.portage_lockfile`（`LockGuard`）。

保持极简且零领域依赖的 [tx.rs](../../crates/mortis-kernel/src/tx.rs)（仅 195 行，含 12 个 `compile_fail` doctest）把四条并发与崩溃安全不变量从“文档约定”升级成了 **`rustc` 编译错误**：

1. **单调递增锁序（防 AB-BA 死锁）**：`LockScope<'s, const MAX_RANK: u8>` 的 `advance::<R>()` 内含 `const { assert!(R > MAX_RANK, "lock hierarchy inversion") }`。在拿到 `VDB(3)` 后试图获取 `PLIB(2)`，或重复获取同秩锁，哪怕经由条件分支 `lock_direct_if::<2>(false, ...)` 后再拿秩 2，都会直接触发 `E0080` 编译失败。
2. **HRTB 品牌防锁逃逸**：`DurableTx::with_locked` 使用高阶生命周期 `for<'s> FnOnce(LockScope<'s, 0>, &mut Ctx)` 与不变品牌 `Brand<'s>`。任何 `RankedLock`、`DirectLock` 或 `LockScope` 都无法被返回、塞进 `Ctx` 或逃逸到锁窗外部（`E0521`）。
3. **外部 Hook 绝对无锁**：`DurableTx` 把 `hook: H` 藏在私有字段里；进入 `with_locked(&mut self, ...)` 期间闭包只能拿到 `&mut Ctx` 且 `self` 已被独占借用，试图在锁窗内回调 `tx.run_hook(...)` 直接触发 `E0499` 编译失败。这样 Portage 的 `pkg_preinst`/`pkg_postinst`/`env-update` 绝不会在持有 `VDB` 或直锁时重入死锁。
4. **`DirectCommitToken` 强制“先原子 rename、紧接解锁”**：对直锁文件（`confmem`、`preserved_libs_registry`），若在临界区中途先 `fs::rename` 替换了底层 inode，随后继续持有旧 inode 的锁，其他并发进程会立刻拿到新 inode 的锁造成竞态。`store_unlocked` 强制要求传入 `DirectCommitToken<'_, G, R>`——该零大小证明只能由 `DirectLock::commit_and_unlock` 在 `drop(guard)` 前一行铸造，且绑定私有守卫类型 `G`（`ConfMemGuard` / `PlibGuard`）与固定秩 `R`，既无法外部伪造（`E0423`），也无法跨锁跨秩偷渡（`E0308` / `E0521`）。

### 2. 为什么用 `store_standalone` 消灭 `DirectLock: Deref` 自死锁

`DirectLock<'s, T, G, R>` 实现了 `Deref<Target = T>` / `DerefMut`，以便在锁窗内自然地读写 `confmem.entries` 或 `plib.register(...)`。但这也埋下了一个经典陷阱：如果 `ConfMem` 或 `PreservedLibRegistry` 提供带 `&self` 接收者的公开落盘方法 `pub fn store(&self, path)`，锁窗内的开发者一旦顺手写下 `confmem.store(&ctx.cm_path)`，Rust 方法解析就会经由 `Deref` 调用它去**再次申请同一把 Linux `F_OFD_SETLKW` 直锁**，瞬间触发单线程自死锁！

因此，[protect.rs](../../crates/mortis-merge/src/protect.rs) 和 [elf/registry.rs](../../crates/mortis-merge/src/elf/registry.rs) 刻意把公开的无锁落盘入口设计成**不带 `&self` 的关联函数**：

- `ConfMem::store_standalone(cm: &Self, path: &Path)`
- `PreservedLibRegistry::store_standalone(reg: &Self, registry_path: &Path)`

锁窗内只能通过 `DirectLock::commit_and_unlock(|data, tok| data.store_unlocked(path, tok))` 持久化，任何试图在 `DirectLock` 上点号调用 `.store(...)` 或 `.store_standalone(...)` 的代码都会直接触发 `E0599` 编译报错（两者均自带 `compile_fail` doctest 永久锁定）。

### 3. M-01 两阶段崩溃安全提交与 `CONFIG_PROTECT`

回到我们的主角包 `dev-libs/foo-2.0`：

- **流式记录防半写失踪（Step 4–6）**：在向 `/` 复制任何文件前，先暂存 `-MERGING-foo-2.0` 并打开 `ContentsStream` 边落盘边追加记录，随后撤除临时目录清理守卫——即使此刻宿主机掉电，`-MERGING-foo-2.0/CONTENTS` 也留有所有已写入路径供恢复。`/etc/foo.conf` 经 `decide_protect`（[protect.rs](../../crates/mortis-merge/src/protect.rs)）做 Portage 三向 MD5 / 符号链接判定（结合 `confmem` 与 `protect-if-modified`），落盘为 `._cfg0000_foo.conf` 并记录新摘要。
- **M-01 两阶段提交（Step 8a / 8b）**：位于 `commit_merge_vdb_and_preserved`（[preserved.rs](../../crates/mortis-merge/src/preserved.rs)）。
  - **Step 8a（提交前先登记新保留库）**：通过 `lock_plib_if` 仅在存在新 `slot_preserved`（如 `libfoo.so.1`）时申请 `PLIB(2)`，拿到 `VDB(3)` 后**先**通过 `commit_and_unlock` 把 `libfoo.so.1` 落盘进 `preserved_libs_registry`，**再**原子提交 `final_vdb_dir`（`-MERGING-foo-2.0 → foo-2.0`）、删除旧版 `foo-1.0` VDB 目录并 `fsync_dir`。如果在这之后崩了，`libfoo.so.1` 已经登记在案，绝不会变成无人认领的孤儿库。
  - **Step 8b（提交后对账移交）**：另开一个 `PLIB(2) → VDB(3)` 锁窗执行 `reconcile_preserved_handoffs`，把被新包接管的旧保留库从前任拥有者的 VDB `CONTENTS` / `NEEDED.ELF.2` 与注册表中剥离。万一机器恰好崩溃在 8a 与 8b 之间，后续任意一次合入的 Step 10 `prune_unused_preserved` 会先扫描 `ForeignVdbOwners`，发现该路径已归属新包活 VDB，于是**只清理过期追踪记录、绝不误删活文件**。

### 4. 附：独立卸载事务 `transaction_unmerge.rs` 的同构设计

独立卸载（`mortis prune` 或硬/软阻塞清理）由 `unmerge_tx`（[transaction_unmerge.rs](../../crates/mortis-merge/src/transaction_unmerge.rs)）执行，同样完整套用 `DurableTx` 锁序与 M-01 顺序：

1. **Phase 1（`PLIB(2) → VDB(3)`）**：校验 VDB 存在性与挂载可写性，通过 `LinkageMap` 预先算出卸载后仍被其他包依赖、必须保留的共享库集合，随即释放全部锁。
2. **无锁 `pkg_prerm`** → **Phase 2（`CONFMEM(1) → VDB(3)`）**：结合 `ForeignVdbOwners` 差量删除文件（跳过被其他包共享或需保留的库）、清理过期 `ConfMem` 并经 `commit_and_unlock` 落盘 → **无锁 `pkg_postrm`**。
3. **Phase 3（`commit_unmerge_vdb_and_preserved`）**：在 `PLIB(2) → VDB(3)` 下**先**把保留库持久化到 `preserved_libs_registry`（`commit_and_unlock`），**再**删除 VDB 目录并 `fsync_dir`，最后按需无锁刷新 `env-update` 并在 `PLIB(2) → VDB(3)` 下清理不再有活消费者的旧保留库。

---

> 上一篇：[02 · 依赖求解、策略隔离与 Depclean 复用](./02-solver-and-policy.md) · 下一篇：[04 · CLI 唯一真源与 Rust ↔ Python 边界](./04-cli-and-python-boundary.md)
