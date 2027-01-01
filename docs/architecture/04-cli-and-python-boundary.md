# 04 · CLI 唯一真源与 Rust ↔ Python 边界

> 导航：[mortis 视觉架构指南](./README.md) · 上一篇：[03 · 异步执行流水线与原子合入事务](./03-execution-and-merge-tx.md) · 下一篇：[05 · 防腐化机械防线与实战开发指南](./05-anti-rot-and-dev-guide.md) · 契约参考：[COMPATIBILITY.md](../COMPATIBILITY.md)

Gentoo 生态的工程复杂度集中体现在两个界面上：**对用户的 CLI 参数兼容性**（短参聚类、正反布尔、`EMERGE_DEFAULT_OPTS` 继承、`mtimedb` 断点续跑、三壳动态补全），以及 **对 Portage 的运行时边界**（何时 100% 纯 Rust 直跑、何时必须借道 Portage Python 生态）。

本章用两条真实用户故事线，讲清 `mortis` 如何把这两个最容易失控的边界收束干净。

---

## 1. 故事线 A：三层参数叠加如何由一张表统一驱动

设想一个日常高危场景：

1. 用户的 `make.conf` 中长期写着 `EMERGE_DEFAULT_OPTS="--usepkg=n --jobs=4 --ask"`（平时禁用二进制包、默认 4 并发并确认）；
2. 昨天用原生 Portage 跑了一次 `emerge -uDNk --select=n @world` 在第 12 个包中断，Portage 在 `/var/cache/edb/mtimedb` 的 `resume.myopts` 里写入了 `{"--update": true, "--deep": true, "--newuse": true, "--usepkg": true, "--select": "n"}`（同时也验证 `emerge` → `mortis` 双向无缝续跑）；
3. 今天用户想只用远程二进制包把剩下的包续跑完，并恢复记录 `@world`，于是敲下：
   ```bash
   mortis --resume -G --select=y
   ```

在早期实现中，新增一个选项要同时改 CLI 解析器、`EMERGE_DEFAULT_OPTS` 解析器、`mtimedb` 序列化/恢复、`--help` 文本和补全脚本 6 处代码，极易出现“某参数在命令行有效、放进 `EMERGE_DEFAULT_OPTS` 失效、进 `mtimedb` 丢了否定态”的语义漂移。

现在，所有行为统一由 [flag_defs.rs](../../crates/mortis/src/flag_defs.rs) 的唯一常量表 `FLAGS` 声明，经 [flag_spec.rs](../../crates/mortis/src/flag_spec.rs) 与 [flag_apply.rs](../../crates/mortis/src/flag_apply.rs) 驱动四大消费者，最终收敛为分组化的 `ResolveRequest`：

```mermaid
flowchart LR
    DEFS["`flag_defs.rs
    FLAGS 唯一参数声明表`"]:::core
    APPLY["`flag_apply.rs
    FieldLens 与 BinpkgState`"]:::core
    CLI["`args_solver.rs
    解析本次 CLI -G --select=y`"]:::engine
    ENV["`default_opts.rs
    重放 EMERGE_DEFAULT_OPTS`"]:::engine
    RES["`resume_opts.rs
    恢复 mtimedb 持久化项`"]:::engine
    HELP["`flag_help 与 completions
    生成帮助与三壳动态补全`"]:::store
    LAYER["`BinpkgState 三层合流
    Env → Resume → CLI`"]:::gate
    REQ["`ResolveRequest
    5 组强类型子策略`"]:::data
    WIRE["`serde flatten 扁平线格式
    schema_version = 1 兼容`"]:::data

    DEFS --> APPLY
    DEFS --> HELP
    APPLY --> CLI
    APPLY --> ENV
    APPLY --> RES
    CLI --> LAYER
    ENV --> LAYER
    RES --> LAYER
    LAYER --> REQ --> WIRE

    classDef core fill:#1e3a5f,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef store fill:#134e4a,stroke:#2dd4bf,stroke-width:2px,color:#f0fdfa
    classDef engine fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef runtime fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef gate fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef data fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc,stroke-dasharray: 5 3
```

### 一步步看 `mortis --resume -G --select=y` 的四层流转

1. **一表定义语义与镜头（[flag_defs.rs](../../crates/mortis/src/flag_defs.rs) + [flag_apply.rs](../../crates/mortis/src/flag_apply.rs)）**
   每条 `FlagSpec` 同时声明短/长名、所属子命令掩码 `scopes`、帮助分级 `FlagTier::{Common, Advanced}`、值类型 `ValueKind`、强类型绑定 `OptBinding`（借由零开销 `const FieldLens` 直接指向 `ResolveRequest` 子字段及 `ExplicitFlags` 覆写位），以及 `mtimedb` 持久化策略 `ResumePolicy`：
   - `Persist(MyoptFormat)`：需要存入并恢复的求解/执行开关（支持 `Bool`、`OptBoolPortage`、`OptYn`、`AlwaysYn`、`Deep`、`OptU64`、`AtomList` 7 种现代 Portage JSON 编码）；
   - `RestoreOnly`：只恢复不主动写出的兼容键（如 `--select`，用于读取 Portage 写入的 `"--select": "n"`，而 `mortis` 写回时统一规范化为 `--oneshot`）；
   - `Ephemeral`：瞬态 UI/模式开关（如 `--ask`、`--pretend`、`--tree`、`--color`、`--verbose`、`--quiet`、`--resume`、`--skipfirst`），绝不落盘也绝不恢复；
   - `Unmanaged`：不归 `resume_opts` 管辖的键（Portage 未知键原样透传）。

2. **第一步 · CLI 基线解析（[args_solver.rs](../../crates/mortis/src/args_solver.rs)）**
   `parse_solver_tokens` 扫描本次命令行参数，通过 `flag_spec::find_short` / `find_long` 找到绑定并调用 `apply_cli_binding`：
   - `-G` 落入 `BinpkgState::apply_cli(Getbinpkgonly, true)`，记录 `explicit.binpkg_cli = Some({ getbinpkgonly: Some(true) })` 与 `explicit.getbinpkgonly = true`；
   - `--select=y` 将 `req.selection.oneshot` 设为 `false`，并置 `explicit.oneshot = true`；
   - 此时形成一份**纯净未污染的 CLI baseline**（`WeaveArgs`），专门留给后续幂等重放使用。

3. **第二步 · 幂等重放 `EMERGE_DEFAULT_OPTS`（[default_opts.rs](../../crates/mortis/src/default_opts.rs) + [default_opts_tokens.rs](../../crates/mortis/src/default_opts_tokens.rs)）**
   加载 `PortageConfig` 后（哪怕中途因 `pre-resolve` 或 `--autounmask-write` 重载配置），`replay_weave_defaults` 每次都从纯净 baseline 克隆重放，确保幂等无脏状态：
   - `--jobs=4` 与 `--ask` 因 CLI 未显式指定而被继承（且在 `--pretend` / `--dry-run` / `--json` / `--ndjson` 下自动抑制 `--ask`）；
   - `--usepkg=n` 写入 `env_binpkg`（存入 `explicit.binpkg_env`），调用 `env_binpkg.overlay(cli_binpkg)` 时采用**先否定、后肯定**的顺序：下层 `--usepkg=n` 不会击穿显式 CLI `-G`。

4. **第三步 · 恢复 `mtimedb` 与 `BinpkgState` 三层合流（[resume.rs](../../crates/mortis/src/resume.rs) + [resume_opts.rs](../../crates/mortis/src/resume_opts.rs)）**
   `run_resume_weave` 加载 `/var/cache/edb/mtimedb` 后调用 `restore_myopts`：
   - `--update` / `--deep` / `--newuse` 对应的 `explicit.*` 为 `false`，按 `MyoptFormat` 恢复到 `args.request.upgrade`；
   - `myopts` 中旧的 `"--select": "n"` 查到 `explicit.oneshot == true`，立刻让位于本次 CLI 的 `--select=y`（`oneshot` 保持 `false`）；
   - 最关键的是 4 个二进制包标志（`-k`/`-g`/`-K`/`-G`）不再各自做顺序敏感的布尔判断，而是通过统一的 `BinpkgState` 做严格三层叠加：
     ```text
     combined = binpkg_env (--usepkg=n)
              → overlay(saved_binpkg: --usepkg=true)
              → overlay(cli_binpkg:   -G / getbinpkgonly=true)
              → finalize(&mut args.request)
     ```
     最终 `BinpkgState::finalize` 推导出 `usepkg = true`、`getbinpkg = true`、`usepkgonly = true`、`no_getbinpkg = false`。同时，它把“仅禁用本地/远程二进制包的 `--usepkg=n`”与“显式封锁 `FEATURES=getbinpkg` 的 `--getbinpkg=n`（置 `no_getbinpkg = true`）”精确区分开，与 Portage 语义完全对齐。

5. **第四步 · 同源帮助与三壳补全 + 分组 `ResolveRequest`**
   - [flag_help.rs](../../crates/mortis/src/flag_help.rs) 与 [completions/mod.rs](../../crates/mortis/src/completions/mod.rs)（配合 [flag_tables.rs](../../crates/mortis/src/flag_tables.rs)）直接消费同一张 `FLAGS` / `SUBCOMMANDS` 表，按 `scopes` 与 `FlagTier` 自动渲染子命令分级帮助以及 `fish` / `zsh` / `bash` 动态补全。
   - 求解入口契约 `ResolveRequest`（[request.rs](../../crates/mortis-plan/src/request.rs)）把 30+ 个标志内聚为 5 个子策略结构体：`SelectionPolicy`、`UpgradePolicy`、`BinpkgPolicy`、`GraphPolicy`（四者均标注 `#[serde(flatten)]`）以及嵌套的 `AutounmaskPolicy`。借助 `ResolveRequestWire`，它在 Rust 内部结构清晰，在 JSON 线格式上仍 100% 保持 `schema_version = 1` 扁平字段向后兼容。

---

## 2. 故事线 B：一次升级为什么 90% 纯 Rust 完成，Python 仅在哪些冷路径出场？

再看一次日常 `mortis upgrade -g @world`：

- 解析 `make.globals` / 级联 `make.profile` / `/etc/portage/*` / `repos.conf` / `binrepos.conf` → **纯 Rust (`mortis-store`)**；
- 扫描 `md5-cache`、`/var/db/pkg`、`$PKGDIR` 与远程 `Packages` 索引 → **纯 Rust (`mortis-store` + `mortis-fetch`)**；
- 宇宙投影、可见性评估、CDCL SAT 求解、5 类边 DAG 排序与破环 → **纯 Rust (`mortis-solver`)**；
- 多镜像并发 HTTP/TLS 拉包、BLAKE2B/SHA512 校验、OpenPGP 验签 → **纯 Rust (`mortis-fetch` + `mortis-store`)**；
- GPKG 二进制包并行预解包、冲突检测、`CONFIG_PROTECT`、`preserved-libs` ELF 链接图、原子 VDB 提交、无 `env.d` 变更时的 `ldconfig -X` 与 `@world` 更新 → **纯 Rust (`mortis-merge` + `mortis-exec`)**。

只要这次升级的仓库缓存完整、目标不是外部 Python 插件集合、且待合入包没有声明 Bash 生命周期钩子或修改 `/etc/env.d/`，**整个升级过程甚至一次 `python3` 都不会启动**。

只有当真正踩到 Portage Bash/Python 生态专属语义时，才按层、按需触发对应的小型隔离桥接：

```mermaid
flowchart LR
    subgraph RUST["纯 Rust 主航道（默认热路径）"]
        direction LR
        R1["`L1 · mortis-store
        配置 · 缓存 · VDB · 验签`"]:::store
        R2["`L2 · solver + fetch
        CDCL 求解 · 并发下载`"]:::engine
        R3["`L2/L3 · merge + exec
        纯 Rust 事务与波次收尾`"]:::core
        R1 --> R2 --> R3
    end

    P1["`L1 · hydrate.rs
    未缓存 Overlay 元数据`"]:::runtime
    P2["`L1 · set_plugin.rs
    外部插件集合展开`"]:::runtime
    P3["`L3 · phase_env.rs
    纯 Rust 解压与 RAII 隔离`"]:::gate
    P4["`L3 · merge_helper.py
    Hook · elog · env-update`"]:::runtime
    P5["`L3 · portage_merge_fallback.py
    portage 模式 · tbz2 · 备份`"]:::runtime
    P6["`L3 · ebuild(1) 进程
    clean..install [package]`"]:::runtime
    P7["`L4 · probe.py
    portage 探针与 fetch 注入`"]:::runtime

    R1 -.->|"缺/旧 md5-cache"| P1
    R1 -.->|"插件 @set"| P2
    R3 -.->|"源码编译"| P6
    R3 -.->|"声明 Hook / env.d"| P3
    P3 --> P4
    R3 -.->|"冷回退"| P5
    R2 -.->|"旧探针 / $PKGDIR 注入"| P7

    classDef core fill:#1e3a5f,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef store fill:#134e4a,stroke:#2dd4bf,stroke-width:2px,color:#f0fdfa
    classDef engine fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef runtime fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef gate fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef data fill:#334155,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc,stroke-dasharray: 5 3
```

### 全仓 Python 桥接与 Portage 外部工具清单（实测源码规模）

| 层级 | 源码文件 | 行数 | 触发条件（热路径永不启动） | 职责边界 |
| --- | --- | ---: | --- | --- |
| **L1** | [cache/hydrate.rs](../../crates/mortis-store/src/cache/hydrate.rs)（内嵌 `HYDRATE_PY`） | 659 行 | Overlay 缺少或过期 `md5-cache`（由 [mortis-solver/src/hydrate.rs](../../crates/mortis-solver/src/hydrate.rs) 536 行驱动两阶段闭包） | 单次批量调用 Portage `portdb.aux_get` 补齐未缓存 `.ebuild` 元数据 |
| **L1** | [config/set_plugin.rs](../../crates/mortis-store/src/config/set_plugin.rs)（内嵌 `EXPAND_SET_PY`） | 608 行 | 请求了无法纯 Rust 求值的 Portage 插件集合（如 `@smart-live-rebuild`、`@security`） | 按需调用 `getSetAtoms`，且只在确实依赖 `bintree` 时懒加载 `bintree.populate()` |
| **L3** | [merge_common.py](../../crates/mortis-exec/src/merge_common.py) | 385 行 | 被 [portage_merge_worker.rs](../../crates/mortis-exec/src/portage_merge_worker.rs) 通过 `concat!(include_str!(...))` 拼装为守护进程公共底座 | 在 `import portage` 前把 `fd 0 → /dev/null`、`fd 1 → stderr` 隔离，统一 JSON-RPC 循环、locale 与孤儿 elog 排空 |
| **L3** | [merge_helper.py](../../crates/mortis-exec/src/merge_helper.py)（`NativeBridge`） | 302 行 | 源码/二进制包声明了 Bash 生命周期阶段、`PORTAGE_ELOG_SYSTEM` 含非 `echo` 插件，或修改了 `/etc/env.d/` | 仅提供 3 个窄 RPC：`run-phase`、`elog-process`、`env-update`，**绝不重复实现 `@world` / `CONFIG_PROTECT` / `preserved_libs_registry`** |
| **L3** | [portage_merge_fallback.py](../../crates/mortis-exec/src/portage_merge_fallback.py)（`PortageFallback`） | 710 行 | 显式 `--merge=portage`、传统 `.tbz2`/`.xpak`、不支持的 GPKG 内层压缩（`lz4`/`lzip`/`lzop`）或 `unmerge-backup` / 降级 `downgrade-backup` | 提供 4 个冷回退 RPC：`merge-ebuild`、`merge-binpkg`、`unmerge`、`finalize-wave` |
| **L4** | [probe.py](../../crates/mortis/src/probe.py)（由 [probe.rs](../../crates/mortis/src/probe.rs) 内嵌） | 477 行 | 显式指定 `mortis fetch --solver=portage`，或 `mortis fetch`（含默认 `--solver=native`）有 binpkg 直接落盘到 `$PKGDIR`（`base_dir.is_none()`，见 [main.rs](../../crates/mortis/src/main.rs)） | 只读依赖图探针（`plan`）与 `fetch` 阶段的 `$PKGDIR/Packages` 注册（`inject`）；而 `weave` / `upgrade` 阶段的 `$PKGDIR` 索引更新由 `NativeMergeProvider`（[native_merge.rs](../../crates/mortis-exec/src/native_merge.rs)）通过纯 Rust [pkgdir_index.rs](../../crates/mortis-exec/src/pkgdir_index.rs) 完成 |

> **安全边界前移 — `phase_env.rs` 与 `ebuild(1)`**：
> - **Rust 先行暂存环境**：调用 `merge_helper.py` 的 `run-phase` 前，[portage_merge.rs](../../crates/mortis-exec/src/portage_merge.rs) 会先在纯 Rust [phase_env.rs](../../crates/mortis-exec/src/phase_env.rs)（964 行）中执行 `stage_phase_build_dir`：使用 `O_NOFOLLOW`/`S_ISREG`/`nlink == 1` 做 `ROOT` 限域的 `environment.bz2` 解压（硬上限 `MAX_ENV_BYTES = 64 MiB` 与抗 bzip2 压缩炸弹的 `max_compressed_env_bytes`），并用 `StagedPhaseBuildDir` 的 `Drop` 保证即使 RPC 超时或异步取消，临时目录也会被彻底回收。
> - **`ebuild(1)` 只管编译打包、不管合入**：[portage_runner.rs](../../crates/mortis-exec/src/portage_runner.rs) 调用 Portage 的 `ebuild(1)` 执行 `clean..install`（生成 `${D}` 与 `build-info/`），并在 `FEATURES=buildpkg` 或 `@system` 命中 `FEATURES=buildsyspkg` 时追加 `package`（若命中 `PKG_INSTALL_MASK` 或 `FEATURES=packdebug` 则拆出独立 `package` 阶段），**绝不调用 `merge` / `qmerge`**，合入控制权与锁序始终留在 `mortis-merge`；另外 `mortis config` 与验证型/非 Git-Rsync 同步则按需委派给 `emerge --config` / `emaint sync`。

### 为什么 4 处 Python 桥接坚持按层独立，绝不跨层合并？

1. **守住严格单向 Crate DAG**：L1 (`mortis-store`)、L3 (`mortis-exec`)、L4 (`mortis`) 分属不同架构层，如果把 4 处脚本合并成一个“大一统 Python 守护进程”，要么迫使 `mortis-store` 依赖 `mortis-exec` 造成循环依赖，要么把只读查询工具绑上重型合入依赖。
2. **隔离生命周期、环境清洗与权限面**：L1 的 `hydrate.rs` / `set_plugin.rs` 是一次性短命只读子进程，经 [config/python.rs](../../crates/mortis-store/src/config/python.rs) 以 `ScrubProfile::PythonHelper` 清洗环境；L3 的 `merge_helper.py` / `portage_merge_fallback.py` 是按波次常驻的双槽守护进程，由 `WorkerPool` 懒启动并经 [portage_merge_worker.rs](../../crates/mortis-exec/src/portage_merge_worker.rs) 以 `ScrubProfile::PortageSubprocess`、独立进程组和 `16 MiB` 单行响应上限运行；L4 的 `probe.py` 则是随时可退场的兼容探针。
3. **防止逻辑回流腐化**：通过让 `merge_helper.py` 保持 302 行极瘦体积并与 710 行冷回退脚本物理分离，任何试图把 Rust 已接管的 `@world`、`CONFIG_PROTECT` 或 `preserved_libs_registry` 逻辑重新塞回 Python 的改动都会立刻暴露。

---

> 上一篇：[03 · 异步执行流水线与原子合入事务](./03-execution-and-merge-tx.md) · 下一篇：[05 · 防腐化机械防线与实战开发指南](./05-anti-rot-and-dev-guide.md)
