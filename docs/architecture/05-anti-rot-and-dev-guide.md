# 05 · 防腐化机械防线与实战开发指南

> 导航：[mortis 视觉架构指南](./README.md) · 上一篇：[04 · CLI 唯一真源与 Rust ↔ Python 边界](./04-cli-and-python-boundary.md) · 契约参考：[SEMANTICS.md](../SEMANTICS.md) · [COMPATIBILITY.md](../COMPATIBILITY.md) · [HOOKS.md](../HOOKS.md)

架构文档如果只靠开发者“自觉遵守”，三个月就会和代码脱节。假设你今天准备给 `mortis` 提一个 PR——无论是新增一个 CLI 参数、修一个 SAT 冲突 Bug、给 `PortageConfig` 加个新字段，还是未来升级支持 EAPI 10——你的改动不会只靠口头约定把关，而是会依次穿过 **三道自动化机械防线**。

---

## 1. 三道自动化防腐化防线全景

```mermaid
flowchart TD
    PR["`开发者 PR 提交
    改代码 · 改规则 · 改依赖`"]:::data

    subgraph L1["第一道防线 · rustc 编译期铁律"]
        direction LR
        C1["`DurableTx 锁序类型态
        单调锁秩 · 无锁 Hook · 防自死锁`"]:::gate
        C2["`Snapshot 穷举脱敏
        新增字段漏脱敏即编译失败`"]:::gate
        C3["`全局 Lint 与 EAPI 唯一真源
        unsafe_code=deny · EAPI 0..9`"]:::core
    end

    subgraph L2["第二道防线 · scripts/check-arch.py 8 条红线"]
        direction LR
        A1["`R1 ~ R4 规模与纯度
        千行上限 · 9 Crate · 零依赖`"]:::engine
        A2["`R5 ~ R8 边界与防漂移
        禁行号 · 禁域泄露 · Phase 1 禁 I/O`"]:::engine
    end

    subgraph L3["第三道防线 · GitHub Actions 三大流水线"]
        direction LR
        CI1["`ci.yml · 每次 PR
        fmt · clippy · doc · test · audit`"]:::store
        CI2["`portage-parity.yml
        真 Portage 差分与 19k 包审计`"]:::runtime
        CI3["`release.yml · v* 标签
        静态 musl · 冒烟 · SLSA 溯源`"]:::store
    end

    MERGE["`安全合入 main / 正式发布
    架构零腐化 · 语义零漂移`"]:::core

    PR --> L1 --> L2 --> L3 --> MERGE

    classDef core fill:#1e3a5f,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef store fill:#134e4a,stroke:#2dd4bf,stroke-width:2px,color:#f0fdfa
    classDef engine fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef runtime fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef gate fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef data fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc,stroke-dasharray: 5 3
```

### 第一道防线：`rustc` 编译期铁律（改坏根本编不过）

1. **锁序、无锁 Hook 与防自死锁类型态**
   - [tx.rs](../../crates/mortis-kernel/src/tx.rs)（195 行）用 12 个 `compile_fail` doctest 锁定 `const { assert!(R > MAX_RANK) }` 单调锁秩、HRTB `'s` 防逃逸、`with_locked` 与 `run_hook` 独占互斥、以及不可伪造且绑定守卫与秩的 `DirectCommitToken`。
   - [protect.rs](../../crates/mortis-merge/src/protect.rs) 的 `ConfMem::store_standalone` 与 [elf/registry.rs](../../crates/mortis-merge/src/elf/registry.rs) 的 `PreservedLibRegistry::store_standalone` 刻意省略 `&self` 接收者（配 `compile_fail,E0599` doctest），从语法层面封死持锁期间经由 `DirectLock: Deref` 重入导致 Linux OFD 自死锁。
2. **快照脱敏穷举解构**
   - [sanitize.rs](../../crates/mortis-store/src/snapshot/sanitize.rs) 与 [sanitize_indexes.rs](../../crates/mortis-store/src/snapshot/sanitize_indexes.rs) 对 `ResolveSnapshot`、`PortageConfig`、`RepoConfig`、`BinrepoConfig`、`VdbPkg`、`BinpkgEntry`、`ElfLinkageSnapshot` 等全部 20+ 核心结构采用**不带 `..` 的穷举解构**。你给 `PortageConfig` 每新增一个字段，若未显式决定它是脱敏、剥离还是安全透传，`rustc` 直接拒绝编译。
3. **工作区 Lint 与 EAPI 单一常量**
   - 根 [Cargo.toml](../../Cargo.toml) 锁定 `edition = "2024"`、`rust-version = "1.99"`、全局 `unsafe_code = "deny"`（所有必需 FFI 必须精准局部 `#[allow(unsafe_code)]` 并附 `SAFETY:` 注释）、`missing_docs = "warn"`、`dbg_macro = "warn"`、`print_stdout = "warn"`。
   - EAPI 上限统一收口于 [mortis-pms/src/lib.rs](../../crates/mortis-pms/src/lib.rs) 的 `MAX_SUPPORTED_EAPI: u8 = 9`、`parse_supported_eapi` 与 `is_supported_eapi`，全仓零散落硬编码。

### 第二道防线：`scripts/check-arch.py` 的 8 条机械红线

[check-arch.py](../../scripts/check-arch.py) 是一个零外部依赖的 Python 3 标准库脚本（206 行），由 [test_check_arch.py](../../scripts/test_check_arch.py) 自身单测保障，在每次 CI 与本地门禁中强制检查全部 8 条规则：

| 规则 | 精确红线 | 检测机制与防什么腐化 |
| --- | --- | --- |
| **R1** | 所有非测试 `.rs` 生产文件 `< 1000` 行 | 自动跳过 `tests/`、`benches/`、`tests.rs`、`tests_*`、`*_tests.rs`、`*_tests_*`；逼迫模块在膨胀前拆出清晰子模块或 `*_tests.rs` |
| **R2** | 工作区 `crates/*/Cargo.toml` 数量 `== 9` | 防止图省事随手新增第 10 个 crate 破坏 L0–L4 五层架构 |
| **R3** | `mortis-kernel` 与 `mortis-pms` 零生产/构建依赖；`tx.rs < 200` 行 | 校验 `dependencies`、`build-dependencies` 及 `target.*.dependencies`；同时盯死 [tx.rs](../../crates/mortis-kernel/src/tx.rs)（当前 195 行）保持极简微内核 |
| **R4** | [docs/SEMANTICS.md](../SEMANTICS.md) `<= 300` 行 | 当前 240 行；确保语义规范保持高密度契约索引，不退化成散文流水账 |
| **R5** | 生产 `.rs` 中零 `depgraph.py:<行号>` 注释 | Portage 升级行号就过期；强制改用稳定 Portage 符号名 + `RuleId` |
| **R6** | 零领域符号跨层污染 | 禁止 `Portage`/`Ebuild`/`Vdb`/`DepAtom`/`mortis_pms`/`mortis_store`/`USE_ORDER`/`PRESERVED_LIBS` 出现在 `mortis-kernel/src/*`，禁止 `mortis_pms`/`Ebuild`/`Vdb`/`DepAtom` 出现在 `mortis-store/src/sys/*` |
| **R7** | 零重复 OS 安全原语定义 | 禁止在 `mortis-store/src/sys/*` 之外再次定义 `fn open_dir_nofollow` 或 `fn resolve_in_root*`，防止绕过 `ROOT` 限域封装 |
| **R8** | 纯 Phase-1 求解目录零 `std::fs` / `std::process` | 剥离注释、字符串与 `#[cfg(test)]` 后，扫描 `mortis-solver/src/{policy,universe,provider,conflict,dag}/*`（含跨行分组 `use std::{fs, ...}`；唯一豁免 [dag/download.rs](../../crates/mortis-solver/src/dag/download.rs)），从机制上保障 `mortis replay` 100% 纯内存 |

### 第三道防线：GitHub Actions 三条自动化流水线

1. **[ci.yml](../../.github/workflows/ci.yml)（每次 push / PR，Rust `1.99.1`）**
   - `check` 作业跑齐 8 项并输出汇总表：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked`、`cargo test --workspace --locked --no-fail-fast`、`cargo build --release --locked`、`python3 -m py_compile`（检查全仓 Python 桥接与脚本语法）、Python `unittest`、以及 `python3 scripts/check-arch.py`。
   - `cooldown` 作业运行 [check-cooldown.py](../../scripts/check-cooldown.py)，强制 `Cargo.lock` 中所有 crates.io 依赖满足 **15 天发布冷静期**（配合 `.cargo/cooldown-allow.toml` 白名单）。
   - `audit` 作业执行 `cargo audit --file Cargo.lock` RustSec 漏洞扫描。
2. **[portage-parity.yml](../../.github/workflows/portage-parity.yml)（`gentoo/stage3:latest` 真 Portage 差分）**
   - `prep`：编译 release 产物与测试二进制，执行 `emerge-webrsync`，跑完依赖真 Portage 的 Rust 集成测试（`probe`、`mortis-exec` 7 个集成测试、`set_plugin`、`hydrate`）与 Python 单测，并用 [portage-watch.py](../../scripts/portage-watch.py) 探测稳定版与 `~amd64` Portage 版本漂移。
   - `parity-pr`（PR 快速子集）：跑 [portage-parity.py](../../scripts/portage-parity.py) 的 `--suite matrix`、`--suite overlays-config` 与离线 `--suite merge --no-real-binpkgs`。
   - `parity-stable`（合入 `main` / 每日定时）：全树 `::gentoo` 解析审计（`store_hardening`）+ `--suite all --strict-overlays` + 16 个真实 Gentoo binhost 包的全生命周期 `--suite binhost-merge`。
   - `full-tree-solve`（每日定时 / 手动）：全量约 19,000 CPN 级 `::gentoo` SAT 求解审计（`full_tree_audit`）。
   - `parity-testing` + `report`：检测到 `~amd64` 新版 Portage 时自动升级容器内 `sys-apps/portage` 重跑全量差分，并通过 `portage-watch.py report` 自动维护漂移 GitHub Issue。
3. **[release.yml](../../.github/workflows/release.yml)（`v*` 标签或手动 dry-run）**
   - 构建 `x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl` 双架构纯静态二进制（`RUSTFLAGS=-C target-feature=+crt-static`）；
   - 通过 `file` 与 `! readelf -l ... | grep INTERP` 校验零动态链接器依赖；
   - 执行 [release-smoke.py](../../scripts/release-smoke.py) 冒烟测试，打包二进制与三壳补全，生成 `SHA256SUMS`，通过 `actions/attest-build-provenance@v2` 签发 SLSA 构建溯源证明并发布 GitHub Release。

---

## 2. 实战「改哪看哪」开发导航表

遇到具体任务时，按下面 9 个高频场景直接定位入口文件、必须守住的不变量以及对应的本地验证命令：

| 你今天要改什么 | 第一时间打开的入口文件 | 核心关注点与红线 | 本地快速验证命令 |
| --- | --- | --- | --- |
| **1. 给 CLI 加新参数或改续跑行为** | [flag_defs.rs](../../crates/mortis/src/flag_defs.rs) · [flag_apply.rs](../../crates/mortis/src/flag_apply.rs) · [default_opts_tokens.rs](../../crates/mortis/src/default_opts_tokens.rs) · [request.rs](../../crates/mortis-plan/src/request.rs) | 只在 `FLAGS` 登记一处，选准 `scopes`/`FlagTier`/`ResumePolicy`；新请求字段归入 `ResolveRequest` 5 组子策略之一，保持 `#[serde(flatten)]` 兼容 | `cargo test -p mortis -- flag_spec default_opts resume_opts completions` |
| **2. 修 SAT 求解 / 升级判定 / 冲突提示 Bug** | 先看 [SEMANTICS.md](../SEMANTICS.md) 定 `RuleId` → [policy/](../../crates/mortis-solver/src/policy/mod.rs) · [universe/](../../crates/mortis-solver/src/universe/mod.rs) · [solve.rs](../../crates/mortis-solver/src/provider/solve.rs) · [conflict/](../../crates/mortis-solver/src/conflict/mod.rs) | 遵守 No-Flag-Sprawl（不乱加临时布尔位）；R8 严禁在 Phase-1 求解模块出现 `std::fs`/`std::process`；不写 `depgraph.py:<行号>` | `cargo test -p mortis-solver` + `python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite matrix` |
| **3. 给 `PortageConfig` 增加配置字段** | [config/mod.rs](../../crates/mortis-store/src/config/mod.rs) · [config/paths.rs](../../crates/mortis-store/src/config/paths.rs) · [snapshot/sanitize.rs](../../crates/mortis-store/src/snapshot/sanitize.rs) · [snapshot/wire_config.rs](../../crates/mortis-store/src/snapshot/wire_config.rs) | 对齐 `INCREMENTALS` 与 `USE_ORDER` 优先级；补齐穷举脱敏（防凭据/宿主机路径泄露）与快照 DTO 序列化往返 | `cargo test -p mortis-store` + `python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite overlays-config` |
| **4. 升级支持到 EAPI 10 或修 PMS 语法** | [mortis-pms/src/lib.rs](../../crates/mortis-pms/src/lib.rs) · [validate.rs](../../crates/mortis-pms/src/validate.rs) · [expr.rs](../../crates/mortis-pms/src/expr.rs) · [profile.rs](../../crates/mortis-store/src/config/profile.rs) · [visibility.rs](../../crates/mortis-solver/src/policy/visibility.rs) | 上调 `MAX_SUPPORTED_EAPI` 后同步审视快速验证器 `validate.rs` 与完整 AST、profile 规则、`transaction.rs` 的 EAPI 行为差异；保持 `mortis-pms` 零依赖（R3） | `cargo test -p mortis-pms` + `python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite matrix` |
| **5. 改合入事务 / `CONFIG_PROTECT` / `preserved-libs` / 锁** | [transaction.rs](../../crates/mortis-merge/src/transaction.rs) · [transaction_unmerge.rs](../../crates/mortis-merge/src/transaction_unmerge.rs) · [preserved.rs](../../crates/mortis-merge/src/preserved.rs) · [protect.rs](../../crates/mortis-merge/src/protect.rs) · [native_merge.rs](../../crates/mortis-exec/src/native_merge.rs) | 锁序必须走 `DurableTx` (`CONFMEM 1 → PLIB 2 → VDB 3`) 且 Hook 零锁；`ROOT != /` 一律用 [root_path.rs](../../crates/mortis-store/src/sys/root_path.rs) 与 [safe_fs.rs](../../crates/mortis-store/src/sys/safe_fs.rs)，绝不用宿主机 `fs::canonicalize` | `cargo test -p mortis-merge -p mortis-exec` + `python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite merge --unroot always` |
| **6. 调 4-Gate 防 OOM 准入 / FIFO Jobserver / 调度器** | [admission/mod.rs](../../crates/mortis-exec/src/admission/mod.rs) · [admission/caps.rs](../../crates/mortis-exec/src/admission/caps.rs) · [jobserver.rs](../../crates/mortis-exec/src/jobserver.rs) · [plan_dag.rs](../../crates/mortis-exec/src/plan_dag.rs) · [scheduler/mod.rs](../../crates/mortis-exec/src/scheduler/mod.rs) | 绝不覆盖显式 `-j1`；FIFO 仅在 `max_ram_jobs < js.capacity()` 时摘除且 `counted_cores = 1`；优雅中断绝不强杀在途 `merge_handle` | `cargo test -p mortis-exec` |
| **7. 改外部生命周期 Hook 或 `--autounmask-write`** | [HOOKS.md](../HOOKS.md) · [hooks/mod.rs](../../crates/mortis-store/src/hooks/mod.rs) · [hook_exec/runner.rs](../../crates/mortis/src/hook_exec/runner.rs) · [hook_exec/autounmask.rs](../../crates/mortis/src/hook_exec/autounmask.rs) | 子进程必须 `.process_group(0)` + `ScrubProfile::LifecycleHook` 清洗环境；维持混合 UNSAT 拦截与最多 8 轮热重载收敛上限 | `cargo test -p mortis hook_exec` + `cargo test -p mortis-exec --test hooks` |
| **8. 改 HTTP 下载 / 镜像站 / Git & Rsync 同步** | [mortis-fetch/src/engine.rs](../../crates/mortis-fetch/src/engine.rs) · [http.rs](../../crates/mortis-fetch/src/http.rs) · [sync/engine.rs](../../crates/mortis/src/sync/engine.rs) · [sync/git.rs](../../crates/mortis/src/sync/git.rs) · [sync/rsync.rs](../../crates/mortis/src/sync/rsync.rs) | 共享 `DISTDIR`/`PKGDIR` 临时文件校验 `uid == euid && (mode & 0o077) == 0 && nlink == 1`；Git 禁用 filter driver 并钉死已验签 commit OID；Rsync 强制 `--chmod=ug-s` | `cargo test -p mortis-fetch` + `python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite sync` |
| **9. 改 `depclean` / `prune` 孤儿清理与共享库保护** | [depclean.rs](../../crates/mortis-solver/src/depclean.rs) · [depclean_libs.rs](../../crates/mortis-solver/src/depclean_libs.rs) · [depclean_order.rs](../../crates/mortis-solver/src/depclean_order.rs) · [cmd_prune.rs](../../crates/mortis/src/cmd_prune.rs) | 与 SAT 共用 `PortageUniverse` + `policy/`（零重复可见性代码）；跨根下 `IDEPEND`/`BDEPEND` 门控与 `BROOT` 保持一致 | `cargo test -p mortis-solver depclean` + `python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite depclean` |

---

## 3. 离线复现利器：`--dump-snapshot` + `mortis replay` 调试工作流

遇到用户反馈的复杂真实树求解冲突、意外降级或 `depclean` 误删，你**不需要**在本地克隆对方的整个 `/etc/portage`、Overlays 和 `/var/db/pkg`。`mortis` 沿着 Phase 0 / Phase 1 的硬边界内置了完整的离线抓取与复现闭环（[cmd_replay.rs](../../crates/mortis/src/cmd_replay.rs) + [snapshot/mod.rs](../../crates/mortis-store/src/snapshot/mod.rs)）：

### 1. 现场抓取脱敏快照（Phase 0 结束即冻结）

```bash
# 抓取依赖求解现场（默认自动脱敏镜像凭据、密钥路径、宿主机路径）
mortis resolve --dump-snapshot bug.json.zst -uDN @world

# 或抓取 depclean 清理现场
mortis prune -p --dump-snapshot depclean-bug.json.zst
```

- 在写出 `.json.zst`（zstd level 3，读取端设 128 MiB 压缩 / 256 MiB 解压硬上限防炸弹）之前，`resolve_with_snapshot_dump` 会先跑完两阶段 Overlay 水合与 `_md5_` 新鲜度校验，再经 `sanitize_snapshot` 穷举清理凭据、`GnuPG` 路径、`.netrc` 与本机路径（仅在显式加 `--raw-paths` 时保留本机路径，凭据与敏感变量永远剥离）。

### 2. 在任意开发机上纯内存毫秒级复现

```bash
# 零宿主机配置读取、零 VDB 读取、零网络、零 Hook、零磁盘写入
cargo run -- replay -v -t --verbose-conflicts bug.json.zst

# 需要机器对比时直接输出 JSON
cargo run -- replay --json bug.json.zst
```

- `mortis replay` 直接反序列化 `(ResolveSnapshot, SolveIntent)` 并调用纯函数 `mortis_solver::resolve(&snap, &req)` 或 `mortis_solver::depclean(&snap, &req)`。
- 因为跳过全部 I/O 与配置扫描，你可以反复修改 `mortis-solver` 源码，在几百毫秒内完成一次“修改 → 重放 → 对比冲突图”的紧反馈循环，并把最小化后的场景抽成 `mortis-solver/tests/` 的永久单元测试。

### 3. 提交 PR 前的本地总闸门

在敲 `git commit` 前，按以下顺序跑通本地标准门禁（纯 Rust 改动最快 1 分钟内全部绿灯）：

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo test --workspace --locked
python3 -m unittest discover -s scripts -p 'test_*.py' -v
python3 scripts/check-arch.py
python3 scripts/check-cooldown.py   # 仅改动 Cargo.lock 时必跑
```

涉及 Portage 行为对齐的改动，在 `cargo build --release --locked` 后补充跑通对应 `--suite` 的真 Portage 差分测试（`sat`、`matrix`、`overlays-config`、`sync`、`tree`、`depclean`、`merge --unroot always`、`binhost-merge --unroot always`），确认与宿主机 Portage 零偏差后再提交。

---

> 上一篇：[04 · CLI 唯一真源与 Rust ↔ Python 边界](./04-cli-and-python-boundary.md) · 返回目录：[mortis 视觉架构指南](./README.md) · 从头阅读：[01 · 全局架构与时空三阶段管线](./01-overview-and-pipeline.md)
