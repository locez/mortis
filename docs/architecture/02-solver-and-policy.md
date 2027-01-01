# 02 · 依赖求解、策略隔离与 Depclean 复用

> 导航：[mortis 视觉架构指南](./README.md) · 上一篇：[01 · 全局架构与时空三阶段管线](./01-overview-and-pipeline.md) · 下一篇：[03 · 异步执行流水线与原子合入事务](./03-execution-and-merge-tx.md) · 契约参考：[SEMANTICS.md](../SEMANTICS.md)

依赖求解是包管理器最容易长出“补丁叠补丁”面条代码的地方。`mortis-solver` 的核心解法是将复杂度隔离在四个清晰切面里：**统一投影（`universe/`）→ 无状态纯策略（`policy/`）→ Stage A 四层热求解闭环（`provider/` + `conflict/`）→ Stage B 五类 DAG 排序与破环（`dag/`）**。

本章以一次极具代表性的真实升级命令为主线：

```bash
mortis weave -uDN --autounmask-write @world
```

假设宿主机同时踩中 **4 个经典 Portage 难题**：
1. **核心库 `:=` 子槽升级与回退：** `dev-libs/icu` 从 `0/75` 升到 `0/76`，已装消费者 `app-text/libxml2`（记录了 `dev-libs/icu:0/75=`）需要联动重建；但如果另一个孤儿依赖把 `icu` 拦回 `0/75`，试探性重建又必须回滚，不能白拖一堆编译依赖进来。
2. **非对称 `|| ( ( A B ) C )` 析取与多槽依赖：** 某个依赖声明 `|| ( dev-lang/python:3.13 dev-lang/python:3.12 )`，既要按 Portage 偏好择优，又不能被 CDCL 的 VSIDS 启发式带偏。
3. **保留 VDB 的运行时依赖守护：** 局部升级或阻塞卸载旧包时，一个原本未列入目标、保持原样的已装包 `K` 的 `RDEPEND` 可能被这次变动悄然破坏，必须被自动拉回求解图兜底。
4. **被 mask / keyword / USE 拦截并触发 `--autounmask-write`（或高版本因 USE 差点静默降级）：** 求解器既不能把 USE 变成自由 SAT 变量乱改，也不能静默降级糊弄过去，必须在热索引上精准生成 `ConfigChange` 并快速重解。

最后，我们再看 `mortis prune` 如何复用同一套 `PortageUniverse + policy/` 底座，彻底消除 SAT 与 `depclean` 之间的语义漂移。

---

## 1. 统一投影与无状态策略层（`universe/` + `policy/`）

所有 Phase 1 求解与清理入口在动用 SAT 之前，都先把只读 `ResolveSnapshot` 投影为一个规范视图 [`PortageUniverse`](../../crates/mortis-solver/src/universe/mod.rs)，并把所有 Portage 业务判断委托给 [`policy/`](../../crates/mortis-solver/src/policy/mod.rs) 下的纯函数：

1. **统一投影 [`PortageUniverse`](../../crates/mortis-solver/src/universe/mod.rs)（`PROJ-01..05`）：**
   - **`PROJ-01`（`profiles/updates` 统一重写）：** 通过 `ScopedUpdates` 在内存中统一应用各仓库的 `move` / `slotmove`（同时保留磁盘真实 `physical_cpv` 供 VDB/合入/拉取定位），构建有效 CPN 索引 `vdb_effective_by_cpn` 与 `binpkg_effective_by_cpn`。
   - **`PROJ-02`（原地 `--dynamic-deps=y` 叠加，[`universe/dynamic.rs`](../../crates/mortis-solver/src/universe/dynamic.rs)）：** 将活 ebuild 的 `*DEPEND`、`EAPI`、`KEYWORDS` 叠加到已装 VDB 上，同时在 AST 中**原地替换**绑定的 `:slot/subslot=` 原子，绝不把 `|| ( a:0/1= b )` 错误展平为合取。
   - **`PROJ-03`（统一重算已构建包有效 IUSE）：** `compute_built_use_sets` 统一按 EAPI >= 5 与 EAPI < 5 规则重算 `iuse_effective`，彻底无视磁盘上过期的 `IUSE_EFFECTIVE`。
   - **`PROJ-04`（跨根 `BROOT` 零 I/O 绑定）：** 当 `ROOT != /` 时直接借用快照里的 `broot_vdb` 构造 [`BrootResolver`](../../crates/mortis-solver/src/provider/broot.rs)。
   - **`PROJ-05`（共享评估器）：** 编译一次 `UseEvaluator`，供 SAT、`depclean`、`why`、`deps_tree` 共用。
2. **四大无状态策略模块（[`policy/`](../../crates/mortis-solver/src/policy/mod.rs)）：**
   - **可见性 [`policy/visibility.rs`](../../crates/mortis-solver/src/policy/visibility.rs)（`VIS-01..10`）：** 单一函数 `eval_visibility` 统一覆盖 `VisibilityMode::{Sat, VdbNoMasks, RepoVisibleOnly, BinpkgProactive}`。前置校验 EAPI 0–9、CLI 过滤器（[`provider/exclude.rs`](../../crates/mortis-solver/src/provider/exclude.rs)）、`package.mask`、`KEYWORDS`、`LICENSE`/`PROPERTIES`/`RESTRICT`、`CHOST`、零分配 PMS 语法与 `IUSE_EFFECTIVE` 校验，以及 binpkg 的 USE/dep/user-patch/slot 漂移。唯一例外是源码包的 `REQUIRED_USE`——前置只查语法合法性，求值结果作为 `deferred_required_use` **延迟到选后检查（`VIS-10`）**。
   - **VDB 替换处置 [`policy/disposition.rs`](../../crates/mortis-solver/src/policy/disposition.rs)（`TRG-01..09`）：** `eval_vdb_disposition` 严格按 4 级优先级输出 `VdbDisposition`：**硬盾 `Keep`**（CLI `--exclude` 豁免或局部 `--emptytree` 守护包）→ **`ForceExclude`**（`--emptytree` 无条件排除；`@preserved-rebuild` 或非选择模式目标在有替代包时排除）→ **回退/作用域截断 `Keep`**（无可见替代或超出 `--deep=<N>`）→ **可组合 `PreferReplacement`**（由 `VdbTriggers` 组合 `masked_downgrade`、`same_ver_rebuild`、`upgrade_ver`、`rebuilt_binpkg`、`speculative_subslot` 与 `--newrepo` 的 `exact_origin`，例如 `--newrepo -u` 会同时保留 origin 与 upgrade 触发器）。
   - **确定性全序排名 [`policy/rank.rs`](../../crates/mortis-solver/src/policy/rank.rs)（`RANK-01..02`）：** 用 `#[derive(Ord)]` 结构体替代散乱闭包，包括 `CandidateRankKey`、`SlotCandidateRankKey`、`SlotRankKey`、`MultislotAtomRankKey`、`AnyOfBranchKey` 与对齐 Portage `dep_zapdeps` 的 `promote_any_of_cohort`。
   - **依赖类路由真值表 [`policy/routing.rs`](../../crates/mortis-solver/src/policy/routing.rs)（`DEP-01..06`）：** 单一 `const fn route_dep_class(DepRouteCtx) -> DepRouting` 决定每类 `(SolvableKind, DepClass)` 走向 `FullRequire`、`OptionalSatisfiable`、`CheckHostBroot`、`VdbSubslotAndBlockers`、`VdbSatisfiedOnly`、`VdbSubslotOnly` 或 `Drop`（例如 `Binpkg` 永远保留 `IDEPEND`，跨根 `Binpkg` 永远丢弃 `BDEPEND`）。

---

## 2. Stage A：四层热求解闭环

Stage A 的核心架构洞见在于把**昂贵但不变的环境准备（Layer 0 `SolveEnv`）**与**轻量可重置的求解会话（`SolverSession` = `PortageProvider` + `resolvo::Solver`）**彻底拆开：高频的偏好收紧与试探剪枝（Layer 1–2）在同一热 `Solver` 实例上原地完成（0 次重建）；低频的健全性兜底（Layer 3）通过单调递增的 `SoundnessState` 仅重置轻量 `SolverSession`，而 `PortageUniverse` 与 `SolveEnv` 全程保持热态。

```mermaid
flowchart TD
    snap["`ResolveSnapshot
    不可变输入快照`"]:::data
    univ["`PortageUniverse 与 policy
    统一投影与纯策略规则`"]:::store
    l0["`Layer 0 不可变 SolveEnv
    目标 / 槽位 / 子槽绑定`"]:::core
    sstate["`SoundnessState
    单调递增的健全性集合`"]:::data

    subgraph warm["轻量 SolverSession（Layer 1–2 复用同一热 Solver）"]
        l1["`Layer 1 基础 CDCL
        resolvo 首次可满足求解`"]:::engine
        l2a["`Layer 2A 选择收紧
        AnyOf 与多槽偏好收敛`"]:::engine
        l2b["`Layer 2B 试探剪枝
        回退多余子槽重建至 VDB`"]:::engine
    end

    l3a["`Layer 3A Binpkg 验真
    无等价 ebuild 合法性检查`"]:::gate
    l3b["`Layer 3B 保留 VDB 守护
    rdep_guard 完整性校验`"]:::gate
    l4a["`Layer 4A 选后 REQUIRED_USE
    校验源码包最终 USE 约束`"]:::gate
    l4b["`Layer 4B D1 防降级门禁
    拦截高版本 USE 静默降级`"]:::gate
    stage_b["`进入 Stage B
    5 类 DAG 排序与破环`"]:::runtime

    snap --> univ
    univ --> l0
    l0 --> l1
    sstate --> l1
    l1 --> l2a
    l2a --> l2b
    l2b --> l3a
    l3a -.->|"封禁未验真 binpkg（最多 16 轮）"| sstate
    l3a --> l3b
    l3b -.->|"拉入被破坏 VDB（最多 8 轮）"| sstate
    l3b --> l4a
    l4a --> l4b
    l4b --> stage_b

    classDef core fill:#1e3a5f,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef store fill:#134e4a,stroke:#2dd4bf,stroke-width:2px,color:#f0fdfa
    classDef engine fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef runtime fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef gate fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef data fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc,stroke-dasharray: 5 3
```

### 逐层走查：每一层解决什么 Portage 故障模式？

1. **Layer 0 — 不可变 `SolveEnv`（[`provider/session.rs`](../../crates/mortis-solver/src/provider/session.rs)）**
   在 [`solve_and_order`](../../crates/mortis-solver/src/provider/solve.rs) 循环开始前仅构建一次 `SolveEnv::build`：
   - 汇总 VDB / Repo / Binpkg 全量 `known_slots`，展开 CLI 与 `@world` 根目标（`@world`/`@selected` 中已消失的陈旧原子按 Portage `_missing_args` 发告警跳过，避免阻断整个系统升级）；
   - 调用 [`collect_subslot_bindings`](../../crates/mortis-solver/src/provider/subslot.rs) 扫描所有已装 VDB 带有 `:slot/subslot=` 的依赖（以及 `-uD` 下 `--rebuild-if-new-slot=y` 对应的更高主槽），并保留 `|| ( a:0/1= b )` 的完整析取语义（只要有稳定分支已满足就不误触发）；
   - 预建 `WorldMatcher` 与全局 VDB 反向阻塞索引 [`vdb_reverse_blockers`](../../crates/mortis-solver/src/provider/vdb_blockers.rs)（覆盖 Portage bug #128809）。
2. **Layer 1 — 基础 CDCL 可满足求解（[`provider/solve.rs`](../../crates/mortis-solver/src/provider/solve.rs)、[`provider/encode.rs`](../../crates/mortis-solver/src/provider/encode.rs)、[`provider/resolvo_impl.rs`](../../crates/mortis-solver/src/provider/resolvo_impl.rs)）**
   新建轻量 `PortageProvider` 与 `resolvo::Solver`，借助 `build_session_root_requirements` 编码根需求、活跃 `SoundnessState` 守护槽位与惰性 `:=` 条件触发器：
   - **多槽共存与同槽互斥：** `NameKey::PkgSlot { cpn, slot }` 设 `allow_multiple = false`，使 `python:3.12` 与 `python:3.13` 自然共存而同槽严格单版本；候选细分为 `Vdb`、`Binpkg`、`Ebuild` 三类 `SolvableEntry`；
   - **固定 USE：** 每个候选的 `EffectiveUse` 均在编码前由 `UseEvaluator` 算死，USE 绝不是 SAT 自由变量；
   - **统一 `ChoiceGroup`（`SOLVE-01`）：** 不对称嵌套 `|| ( ( A B ) C )` 与升级态多槽依赖统一编码为 `ChoiceGroupKind::{AnyOf, MultiSlotAtom}`，防止 `DecideQueue` 在旧槽位提前短路；
   - **惰性 `:=` 触发器：** `build_binding_condition` 把 `VdbSubslotBinding` 编为 `resolvo::Condition`（`VersionSetKey::NotSubslot` 组合 `And`/`Or`），只有当 `dev-libs/icu:0` 真正脱离 `0/75` 时才激活 `app-text/libxml2` 进入 SAT 求解。
   若本层直接 UNSAT，立即转交 [`conflict::build_conflict_report`](../../crates/mortis-solver/src/conflict/mod.rs) 生成结构化冲突报告。
3. **Layer 2A — 同 Solver 选择收紧 `tighten_choice_groups`（`SOLVE-02`，上限 `MAX_CHOICE_TIGHTEN_PASSES = 32`，[`provider/solve.rs`](../../crates/mortis-solver/src/provider/solve.rs)）**
   - *解决的故障模式：* CDCL 只承诺“找到一个可行解”，不保证字典序最优；冲突学习和 VSIDS 分数可能让 `|| ()` 或多槽选择漂移到靠后的分支（例如选到非首选的 Python 槽位）。
   - *工作机制：* 复用同一个热 `Solver` 与 `SolverCache`，在临时 `opt_constraints` 中压入 `VersionSetKey::PinBranches` 尝试把当前排名 `pos > 0` 的选择组收紧到 `ranked[..pos]`；同时核验 `owner_kept`（防止求解器干脆扔掉父包来逃避收紧），并把因 UNSAT 排除的前缀长度记录在永久单调表 `unsat_prefix_len` 中，把逃逸组记录在每次取得进展即重置的 `evaded_groups` 中。
4. **Layer 2B — 同 Solver 试探性子槽重建剪枝 `prune_speculative_rebuilds`（`SOLVE-03`，上限 `MAX_SPECULATIVE_REVERT_PASSES = 4`，[`provider/solve.rs`](../../crates/mortis-solver/src/provider/solve.rs)、[`provider/subslot_prune.rs`](../../crates/mortis-solver/src/provider/subslot_prune.rs)）**
   - *解决的故障模式：* 在 `-uD` 下，`TRG-09` 会先给可能发生子槽重建的消费者排高非 VDB 候选；但如果上游 `icu` 最终被另一个包拦在 `0/75`，`libxml2` 的试探性重建就没有必要，还会凭空拉进大量 `BDEPEND`/`DEPEND`。
   - *工作机制：* `find_unneeded_speculative_rebuild_pins` 检查仅因 `TRG-09` 触发且绑定子槽未断的重建项，在同一热 `Solver` 上将其 pin 回已装 `Vdb`（整批 pin 失败时自动逐个试探，防止单个不可回退项连坐其他无辜项），连带剪掉所有死编译依赖。
5. **Layer 3A — 未验真 Binpkg 合法性校验 `find_unjustified_unequiv_binpkgs`（`VIS-09` / `SOLVE-04`，上限 `MAX_BINPKG_BAN_PASSES = 16`，[`provider/solve.rs`](../../crates/mortis-solver/src/provider/solve.rs)）**
   - *解决的故障模式：* 在 `-k`/`-g`（非 `--usepkgonly`）下，一个在 live repo 里没有可见等价 ebuild 的二进制包（`binpkg_no_equiv_ebuild`），必须由一条从根出发的良基依赖链上的“零可见源码匹配”活跃正向原子证明其合理性，否则不能绕过掩码或循环自证。
   - *工作机制：* 发现未获证明的 binpkg 时，将其 `binpkg_idx` 加入单调集合 `soundness.banned_unequiv_binpkg_idxs`，丢弃轻量 `SolverSession` 回到 Layer 1 重解（保持 `SolveEnv` 热态，确保 `Candidates` 与冲突图干净，不污染后续 `--autounmask-write`）。
6. **Layer 3B — 保留 VDB 反向运行时依赖守护 `find_broken_kept_vdb_deps`（`SOLVE-05`，上限 `MAX_COMPLETE_GRAPH_PASSES = 8`，[`provider/rdep_guard.rs`](../../crates/mortis-solver/src/provider/rdep_guard.rs)）**
   - *解决的故障模式：* 局部升级或阻塞移除旧包时，宿主机上保持原样、未进入 SAT 的已装包 `K` 的 `RDEPEND`/`IDEPEND`/`PDEPEND` 可能因为版本、子槽或显式 USE 变更而断裂（Portage `_complete_graph`）。
   - *工作机制：* 快速过滤提及变动包名（含 `profiles/updates` 反向别名）的保留 VDB 包，找出原本在 VDB 满足、解后失效的运行时表达式，通过 `soundness.record_broken_kept_vdb` 写入 `complete_graph_vdb_idxs`（局部 `--emptytree` 下额外按表达式去重写入 `complete_graph_guard_exprs`），重置轻量 `SolverSession` 把 `K` 拉回 SAT。若 8 轮仍未收敛则拒绝输出半残计划。
7. **Layer 4A — 选后 `REQUIRED_USE` 校验（`VIS-10` / `SOLVE-06`，0 次重解，[`provider/solve.rs`](../../crates/mortis-solver/src/provider/solve.rs)、[`conflict/required_use.rs`](../../crates/mortis-solver/src/conflict/required_use.rs)）**
   - *解决的故障模式：* 如果在前置候选过滤就把 `REQUIRED_USE` 失败的新版剔除，SAT 会静默降级到旧版或扭曲 `|| ()` 分支选择。
   - *工作机制：* 直到选定最终集合且 `|| ()` 落定之后，才筛查选中 `Ebuild` 的 `required_use_failure`，连同所有已选父包的入向 USE-dep 锁定约束一起交给 `build_required_use_conflict_report`，产出精准的 `package.use` 修复建议。
8. **Layer 4B — D1 反静默降级门禁 `check_invalid_use_downgrade_guard`（`SOLVE-07`，0 次重解，[`conflict/invalid_use.rs`](../../crates/mortis-solver/src/conflict/invalid_use.rs)）**
   - *解决的故障模式：* 因为 USE 是固定常量，当某槽存在更高版本可见源码包 `H`（或更高优先级仓库的同版本包），但 `H` 仅仅因为某个用户可调 USE-dep 未满足而被跳过时，CDCL 会合法地退而选出旧版本（Gentoo bug #345979）。
   - *工作机制：* 选后逐槽扫描更高可见源码包 `H`，用严格只允许改 USE 的 `probe_policy`（禁止顺带改 mask/keyword/license）验证仅翻 USE 即可令 `H` 完全合规、且不触发兄弟 USE 冲突、保留 VDB 拦截或新阻塞。在开启 `--autounmask=y` 且允许 USE 修改时主动中止并返回带 `ConfigChange::Use` 的冲突报告；若用户显式关闭（`--autounmask=n` / `--autounmask-use=n` / `--binpkg-respect-use=y`），则保留有效解并向 `solved.invalid_use_skipped` 写入醒目的 `SkippedUpdate` 告警。

---

## 3. Stage B 5 类 DAG 排程与 UNSAT `--autounmask-write` 热重载闭环

Stage A 结束后走向两条分支：可行解进入 **Stage B（[`dag/`](../../crates/mortis-solver/src/dag/mod.rs)）** 排定无环合入顺序；UNSAT 冲突进入 **[`conflict/`](../../crates/mortis-solver/src/conflict/mod.rs)** 分析缺口，并在启用 `--autounmask-write` 时由 Phase 0 外层循环热重载重解。

```mermaid
flowchart LR
    sat_out["`Stage A 输出
    可行解或 UNSAT 冲突`"]:::core

    subgraph SB["Stage B 5 类 DAG 排程（可行解路径）"]
        b_build["`动作分类与阻塞门禁
        构建 5 类有向边`"]:::engine
        b_scc["`Tarjan SCC 分层破环
        7 级松弛与 Portage 护盾`"]:::engine
        b_topo["`Kahn 确定性拓扑排序
        隐式 libc 边与 nomerge 桥`"]:::engine
        b_cycle["`严格循环诊断
        USE 翻转与 binpkg 引导`"]:::gate
    end

    plan_ok["`ResolvePlan
    无环有序执行计划`"]:::data

    subgraph AU["UNSAT 分析与热重载闭环（冲突路径）"]
        c_analyze["`冲突图与多缺口分析
        AND/OR 可修性与矛盾校验`"]:::gate
        c_report["`ConflictReport
        结构化 ConfigChange`"]:::data
        au_write["`配置写入决策
        config-writer 或 zz-mortis`"]:::runtime
        au_reload["`热重载 PortageConfig
        保留仓库/VDB/Binpkg 索引`"]:::store
    end

    sat_out -->|"可行解"| b_build
    b_build --> b_scc
    b_scc -->|"无环"| b_topo
    b_topo --> plan_ok
    b_scc -->|"不可破严格环"| b_cycle

    sat_out -->|"UNSAT"| c_analyze
    c_analyze --> c_report
    c_report -->|"纯可修且启用写入"| au_write
    au_write --> au_reload
    au_reload -.->|"最多 8 轮重解"| sat_out

    classDef core fill:#1e3a5f,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef store fill:#134e4a,stroke:#2dd4bf,stroke-width:2px,color:#f0fdfa
    classDef engine fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef runtime fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef gate fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef data fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc,stroke-dasharray: 5 3
```

### Stage B 排程与安全门禁走查

1. **动作分类、阻塞卸载与双安全门禁（[`dag/mod.rs`](../../crates/mortis-solver/src/dag/mod.rs)、[`dag/blocker_safety.rs`](../../crates/mortis-solver/src/dag/blocker_safety.rs)）：**
   [`order_plan`](../../crates/mortis-solver/src/dag/mod.rs) 先把非 VDB 选定项归类为 `New` / `Upgrade` / `Downgrade` / `SlotRebuild` / `Reinstall` / `NewSlot`，并结合前向阻塞与全局反向阻塞 `vdb_reverse_blockers` 决定是否插入 `ActionKind::Uninstall`。卸载节点落地前必过两道纵深防御门禁：
   - [`validate_blocker_uninstall`](../../crates/mortis-solver/src/dag/blocker_safety.rs)：拒绝自动卸载 `@system` / `@profile` / `@world_sets` / `@selected` 保护包（除非同 CPN 另一未阻塞槽位接替了全部保护原子），且绝不自动卸载硬阻塞 `!!` 匹配包；
   - [`verify_no_kept_vdb_broken`](../../crates/mortis-solver/src/dag/blocker_safety.rs)：校验所有软阻塞自动卸载不会破坏任何保留已装包的 `RDEPEND`/`IDEPEND`/`PDEPEND`。
2. **5 类有向边 + 7 级 Tarjan SCC 单边最小影响破环（[`dag/mod.rs`](../../crates/mortis-solver/src/dag/mod.rs)、[`dag/graph.rs`](../../crates/mortis-solver/src/dag/graph.rs)）：**
   仅消费 Stage A 选定分支的依赖，构建 `BDEPEND`、`DEPEND`、`IDEPEND`、`RDEPEND`（区分普通与 `RdependSlotOp` `:=`）、`PDEPEND`、`HardBlocker`、`SoftBlocker` 边；多槽无槽依赖由 `select_disjunctive_prereq` 避环择优单选一个前驱。随后 `break_cycles` 逐层运行 Tarjan SCC，每轮在每个 SCC 内仅用 `pick_min_impact_edge` 切掉对环影响最小的一条边并重跑 SCC（保留同环其余有效顺序约束）：

   | 松弛层级 | 边类型与条件（`EdgeKind::relax_tier`） | 设计理由 |
   | --- | --- | --- |
   | Tier 1 | `PDEPEND`；`Binpkg` 的 `BDEPEND`/`DEPEND` | 合入后依赖与已编译二进制包的构建依赖可安全延后 |
   | Tier 2 | `SoftBlocker`（`!`） | 软阻塞允许短暂文件重叠，可后置清理 |
   | Tier 3 | VDB 已满足的普通 `RDEPEND` | 宿主机已有满足条件的旧版运行时 |
   | Tier 4 | VDB 已满足的 `BDEPEND`/`DEPEND`/`IDEPEND`/`RDEPEND(:=)` | 宿主已有可用旧版工具或同子槽库，晚于 `PDEPEND` 松弛避免误用旧依赖编译 |
   | Tier 5 | VDB 未满足的普通 `RDEPEND` | 仅当无更轻选项时才打破运行时环并记录告警 |
   | Tier 6 | VDB 未满足的 `Binpkg` `RDEPEND(:=)` | 二进制包已预绑定 ABI，不依赖编译期链接 |
   | Tier 7 | 运行中宿主机 `sys-apps/portage` VDB 已满足的 `RDEPEND`/`RDEPEND(:=)` | 尽量保护中途执行 `ebuild`/`merge_helper.py` 的 Portage 环境 |
   | **不可破（`None`）** | `HardBlocker`（`!!`）；未满足的 `IDEPEND`（`Ebuild` 与 `Binpkg` 均不可破）；未满足的源码 `BDEPEND`/`DEPEND`/`RDEPEND(:=)`；运行中 `sys-apps/portage` 未满足的 `RDEPEND`/`RDEPEND(:=)` | 打破会导致编译链接错 ABI、安装钩子缺工具、文件冲突或中途破坏正在运行的 Portage |

3. **引导工具链优先级与隐式 `libc` 边（[`dag/toolchain.rs`](../../crates/mortis-solver/src/dag/toolchain.rs)、[`dag/graph.rs`](../../crates/mortis-solver/src/dag/graph.rs)）：**
   `ToolchainNodes::resolve` 从活跃求解图与 VDB 动态解析 `virtual/os-headers` 与 `virtual/libc` 的真实提供者，并在无环图上按需注入 `libc -> os-headers` 边（仅当不引入新环时）。随后 `topo_sort_deterministic` 按 5 档优先级桶做确定性 Kahn 拓扑排序：**硬阻塞卸载 (0) → `os-headers` 及其前置依赖 (1) → `libc` 及其前置依赖 (2) → 普通合入 (3) → 软阻塞卸载 (4)**。排完序后，`inject_implicit_libc_deps` 给排在 `libc` 之后的全部源码 `Ebuild` 补上隐式 `DepEdgeKind::Depend` 边，防止并行构建抢跑在 `libc` 合入前编译。
4. **不可破循环诊断（[`dag/cycle_diag.rs`](../../crates/mortis-solver/src/dag/cycle_diag.rs)）：**
   若 7 级松弛后仍存在严格 SCC，`build_cycle_conflict` 会解析每条严格边的 PMS AST 标注触发该边的 `USE="..."` 守卫，对候选单标志翻转做全图校验（`IUSE`/强制/掩码、`REQUIRED_USE`、`LICENSE`/`PROPERTIES`/`RESTRICT`、入向依赖与模拟 Tarjan SCC 缩环验证），给出最多 3 条可直接复制执行的 `USE="..." mortis weave -1 <cpn>` 破环命令，并自动检测可用本地/远端 binpkg 提示 `-k`/`-g` 引导方案。
5. **`[nomerge]` 树形桥接链（[`dag/nomerge.rs`](../../crates/mortis-solver/src/dag/nomerge.rs)）：**
   为 `-t` / `--tree` 视图中缺少动作父节点的孤儿升级动作，通过 4 级 BFS 在保持不变的 VDB 节点间寻找最短 `@world` 溯源链，并在 `--dynamic-deps=n` 时比对活 ebuild 标出过期的 `(VDB only)` 边。

### UNSAT 结构化分析与 `--autounmask-write` 热重载闭环

1. **多缺口提取与 Mixed UNSAT 守护（[`conflict/`](../../crates/mortis-solver/src/conflict/mod.rs)）：**
   [`build_conflict_report`](../../crates/mortis-solver/src/conflict/mod.rs) 不只是转发 `resolvo` 文本，而是构建机器可执行的 `ConflictReport`：
   - [`evaluate_fixability`](../../crates/mortis-solver/src/conflict/fixability.rs) 在冲突图上做 AND/OR 可修性求值，并主动探测未被 CDCL 触及的合取兄弟需求，防止出现“Mixed UNSAT”（一半可自动改配置、另一半缺包或硬阻塞不可修）时错误落盘半成品配置；
   - [`inspect_solvable_gaps`](../../crates/mortis-solver/src/conflict/gaps.rs) 单趟提取同一个包上并存的 `Masked`、`Keyword`、`License` 与 `RequiredUse` 缺口；
   - [`analyze_license_gaps`](../../crates/mortis-solver/src/conflict/license.rs) 遇到 `|| ( LicA LicB )` 时确定性优先选择非 EULA / 自由协议分支并附带 `LicenseAlternative` 告知用户；
   - [`detect_cross_atom_use_contradiction`](../../crates/mortis-solver/src/conflict/checks.rs) 与 `verify_merged_use_changes` 在合并归一化后拦截跨原子自相矛盾的 USE 修改。
2. **有界热重载闭环（[`hook_exec/autounmask.rs`](../../crates/mortis/src/hook_exec/autounmask.rs)）：**
   仅当非只读、启用 `--autounmask-write` 且 `conflict.is_purely_fixable()` 成立时进入外层有界循环（上限 `MAX_AUTOUNMASK_ROUNDS = 8`）：
   - **停滞检测：** 将规范化后的 `ConfigChange` 拆为语义单元 `ChangeUnit`，一旦新回合建议全部已在前轮写过，立即中止并给出三大常见诱因提示（`config-writer` 钩子未实际落盘、环境变量遮蔽、字典序更晚的文件覆盖 `zz-mortis`）；
   - **交互与落盘：** `--ask` 模式先验 TTY 再展示拟写条目及许可证法律提示，经 [`config_writer.rs`](../../crates/mortis/src/hook_exec/config_writer.rs) 交给外部 `config-writer` 钩子或内置原子写入器 `zz-mortis`；
   - **热索引重解：** 当 `--autounmask-continue` 激活时，调用 [`Engine::reload_config`](../../crates/mortis-solver/src/lib.rs) **仅重读 `PortageConfig`**（~5 ms），让 `RepoIndex`、`VdbIndex`、`BinpkgIndex` 全程留在内存复用，绝不在循环中重复触发 `pre-resolve` 钩子。

---

## 4. `mortis prune` 如何复用 `PortageUniverse + policy/` 而不发生语义漂移

在传统实现中，`depclean` 往往单独写一套 VDB 解析、包可见性与依赖过滤逻辑，久而久之就会与 SAT 产生微妙偏差（比如 SAT 认为某包已被掩码或跨根忽略 `BDEPEND`，`depclean` 却另算一套）。`mortis prune` 通过共享同一套 Phase 0/1 底座彻底根除了这类漂移：

1. **轻量 Phase 0 与同样可离线复现的快照（[`cmd_prune.rs`](../../crates/mortis/src/cmd_prune.rs)、[`snapshot_prep.rs`](../../crates/mortis-solver/src/snapshot_prep.rs)）：**
   [`prepare_live_depclean_phase0`](../../crates/mortis-solver/src/snapshot_prep.rs) 跳过全仓库 `md5-cache` 扫描，仅调用 [`load_vdb_repo_index`](../../crates/mortis-solver/src/universe/dynamic.rs) 精准读取与已装 VDB 匹配的 live ebuild（保持 `< 50 ms` 响应），并按 `needs_depclean_elf_linkage` 仅在 `!FEATURES=preserve-libs`、存在 `RESTRICT="preserve-libs"` 或引用 `@preserved-rebuild` 时才扫描 `ElfLinkageSnapshot`。加上 `--dump-snapshot` 同样导出 `SolveIntent::Depclean` 包供 `mortis replay` 零 I/O 离线复现。
2. **共享 `PortageUniverse` 与 `policy/`（[`depclean.rs`](../../crates/mortis-solver/src/depclean.rs)）：**
   [`compute_depclean_on_universe`](../../crates/mortis-solver/src/depclean.rs) 直接消费与 SAT 完全一致的 `PortageUniverse`：
   - `profiles/updates`（`PROJ-01`）、`--dynamic-deps` 活依赖叠加（`PROJ-02`）、`effective_vdb_use`（`PROJ-03`）零重复代码；
   - `universe.eval_vdb_visibility` 直接调用 [`policy::visibility::eval_visibility`](../../crates/mortis-solver/src/policy/visibility.rs) 计算 Portage 三级阶梯可见性（`hard_visible` / `no_masks` / `equiv_ebuild_visible`）；
   - `DepcleanCtx::expand_pkg_deps` 与卸载排序 [`order_removals`](../../crates/mortis-solver/src/depclean_order.rs) 同样调用 [`policy::routing::route_dep_class`](../../crates/mortis-solver/src/policy/routing.rs)（显式传入 `removal_action: true` 以在跨根清理时保留 EAPI 0–6 `DEPEND` 保护）。
3. **严格失败关闭的两阶段不动点 + 纯内存 ELF 保护 + 逆向卸载 DAG：**
   - **播种保护根：** 从 `@system`、`@profile`、`@world_sets`、`@selected`（定向清理且开启 `--deselect` 时跳过目标对应的 `@selected` 原子）及 `--exclude` 播种；`strict_sets = true` 确保任意无法解析的保护根原子或缺失硬依赖直接拒绝清理，绝不误删；
   - **两阶段不动点：** `run_fixed_point` 先收敛全部无条件依赖，再按 Portage `dep_zapdeps` 语义先结算已有保留包满足的 `|| ()`，再逐个结算未满足的 `|| ()` 并回炉展开；
   - **纯内存 ELF 共享库保护（[`depclean_libs.rs`](../../crates/mortis-solver/src/depclean_libs.rs)）：** `protect_elf_lib_consumers` 纯内存查 `ElfLinkageSnapshot`，保护仍被保留包动态链接的唯一共享库提供者，并重新跑通不动点收敛；
   - **逆向拓扑卸载计划（[`depclean_order.rs`](../../crates/mortis-solver/src/depclean_order.rs)）：** `order_removals` 按“依赖者先于被依赖者”拓扑排序，并给每个 `DepcleanEntry` 写入精确反向依赖索引 `deps`，使 `prune --keep-going` 在某个包卸载失败时只级联跳过依赖链下游，而无需粗暴中止所有无关包的清理。

---

> 上一篇：[01 · 全局架构与时空三阶段管线](./01-overview-and-pipeline.md) · 下一篇：[03 · 异步执行流水线与原子合入事务](./03-execution-and-merge-tx.md)
