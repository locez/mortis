# Architecture

`mortis` is a Gentoo Portage frontend written in Rust. It replaces Portage's
configuration parsing, dependency resolution, package fetching, and package
merging with native Rust implementations while keeping every file on disk
100% compatible with modern `emerge`.

Companion docs: [SCHEDULER.md](SCHEDULER.md) (parallel build scheduling,
dynamic FIFO jobserver, and AIMD host protection), [SEMANTICS.md](SEMANTICS.md)
(solver and DAG rule tables), [COMPATIBILITY.md](COMPATIBILITY.md) (user-facing
guarantees and non-goals), [HOOKS.md](HOOKS.md) (external lifecycle hooks), and
[BENCHMARKS.md](BENCHMARKS.md) (performance measurements).

## 1. The Hybrid Model

A Gentoo ebuild is an executable Bash script, so a package manager cannot
replace Portage's build environment without reimplementing Portage's entire
eclass ecosystem. At the same time, almost everything *around* compiling a
package—parsing `/etc/portage`, reading `md5-cache` and `/var/db/pkg`, solving
dependencies, fetching distfiles and binpkgs, verifying OpenPGP signatures,
unpacking archives, managing `CONFIG_PROTECT` and `preserved-libs`, and
writing VDB entries—is deterministic data processing where Rust shines.

`mortis` splits the work along that boundary:

- **Rust owns** configuration, repository and VDB indexing, CDCL SAT solving,
  concurrent HTTP/TLS fetching, GPKG unpacking, file installation, ELF
  `preserved-libs` tracking, VDB commits, `mtimedb`, and `@world` updates.
- **Portage owns** arbitrary ebuild Bash: source builds via
  `ebuild <path> clean..install` (plus `package` when `buildpkg` /
  `buildsyspkg` applies—never `ebuild merge` or `qmerge`), and declared Bash
  lifecycle hooks (`pkg_preinst`, `pkg_postinst`, `pkg_prerm`, `pkg_postrm`,
  `env-update`).

Because both share the same on-disk formats (`/var/db/pkg`, `@world`,
`/var/cache/edb/mtimedb`, `preserved_libs_registry`, `/var/lib/portage/config`,
`/var/log/emerge.log`, and Linux OFD locks), you can switch between `mortis`
and `emerge` at any time—including mid-upgrade `--resume`. Zero-hook binary
merges and `prune` runs never spawn Python.

## 2. Workspace Layout (9 Crates, 5 Layers)

The workspace is intentionally capped at **9 crates** across 5 strict layers.
Dependencies flow strictly downward (`L4 -> L3 -> L2 -> L1 -> L0`), and the
three L2 domain engines never import each other.

| Layer | Crate | Responsibility |
| --- | --- | --- |
| L0 | `mortis-kernel` | Domain-free orchestration primitives: keyed `EffectPlan` collision checks, LIFO `Journal` cleanup, typed capability wiring (`mortis_kernel::weave`), and compile-time lock-ordering transactions (`DurableTx`). |
| L0 | `mortis-pms` | Gentoo PMS EAPI 0–9 grammar, AST types, version ordering, atom matching, and zero-allocation syntax validators. |
| L0 | `mortis-plan` | Versioned (`schema_version = 1`) JSON wire contracts and trait boundaries shared across crates. |
| L1 | `mortis-store` | Portage config and cascading profile loader, parallel `md5-cache` and VDB readers, USE/visibility evaluator, `Manifest`/`Packages`/OpenPGP verification, `ResolveSnapshot`, and OS-safety helpers (`mortis_store::sys`). |
| L2 | `mortis-fetch` | Concurrent HTTP/TLS distfile and GPKG prefetcher with mirror layouts, resume, rate limiting, and atomic landing. |
| L2 | `mortis-solver` | Pure-Rust `resolvo` CDCL SAT solver, 5-class DAG scheduler, structured conflict analyzer, `depclean`, `why`, and `deps`. |
| L2 | `mortis-merge` | Pure-Rust package merge and unmerge engine: GPKG extraction, `CONFIG_PROTECT`, collision checks, ELF `preserved-libs`, VDB writing, and `mtimedb`. |
| L3 | `mortis-exec` | Pipelined wave scheduler coordinating prefetching, resource-gated parallel `ebuild` builds, `merge-wait` barriers, serialized merges, and `emerge.log`. |
| L4 | `mortis` | CLI binary, single-source flag table (`EMERGE_DEFAULT_OPTS`, `mtimedb`, shell completions), parallel repo `sync`, lifecycle hooks, queries, and live TTY dashboards. |

Three boundaries keep the workspace from turning into a tangle:

1. **Zero external dependencies at the foundation:** `mortis-kernel` and
   `mortis-pms` have no third-party dependencies. `mortis-kernel` stays free
   of Gentoo/Portage types, and `mortis-pms` is the sole owner of PMS parsing.
2. **Decoupled L2 engines:** `mortis-fetch`, `mortis-solver`, and
   `mortis-merge` communicate through `mortis-plan` types and traits rather
   than importing one another directly.
3. **One OS-safety module (`mortis_store::sys`):** `ROOT`-confined path
   resolution (avoiding host `fs::canonicalize` under `ROOT != /`), race-free
   `O_NOFOLLOW` descriptor helpers, process-group cleanup, credential
   redaction, and subprocess environment scrubbing live once in
   `crates/mortis-store/src/sys/` instead of being duplicated across crates.

## 3. Three-Phase Dataflow (Prep -> Pure Plan -> Execute)

Running `mortis weave -uDN @world` crosses two hard boundaries:
`ResolveSnapshot` isolates the solver from the host filesystem and network,
and `ResolvePlan` isolates deterministic planning from side-effectful execution.

```mermaid
flowchart LR
    host["Host State"]
    prep["Phase 0: Prep"]
    snap["ResolveSnapshot (read-only)"]
    replay["--dump-snapshot / replay"]
    solve["Phase 1: Pure Solver"]
    plan["ResolvePlan (acyclic)"]
    exec["Phase 2: Fetch, Build, Merge"]
    out["Updated ROOT & VDB"]

    host --> prep --> snap --> solve --> plan --> exec --> out
    snap -.-> replay -.-> solve
```

- **Phase 0 — Prep & Freeze (side-effectful):** Loads `PortageConfig`, replays
  `EMERGE_DEFAULT_OPTS` idempotently, optionally runs `--sync` and
  `pre-resolve` hooks, refreshes remote binhost `Packages` indexes when
  enabled, and loads repo caches, VDB, and binpkgs read-only in parallel.
  Uncached overlay ebuilds are hydrated on demand, and all host-dependent
  inputs (`BROOT` VDB for cross-root installs, expanded `@sets`,
  `/etc/portage/patches` digests) freeze into a read-only `ResolveSnapshot`.
- **Phase 1 — Pure Plan (zero I/O):** `mortis_solver::resolve` and
  `mortis_solver::depclean` run strictly in memory—no disk, network, or
  subprocess calls—returning an acyclic `ResolvePlan` (or `DepcleanPlan` /
  `ConflictReport`). On live runs, missing distfile sizes are enriched
  afterward for the final selected ebuilds only. Because Phase 1 is pure,
  `mortis resolve --dump-snapshot <file.json.zst>` strips credentials and host
  paths into a portable bundle that `mortis replay` reproduces offline in
  milliseconds.
- **Phase 2 — Execute (imperative wave):** After optional `--ask`
  confirmation, the CLI wires runtime services via `mortis_kernel::weave`,
  rotates `/var/cache/edb/mtimedb` for bidirectional `--resume`, and runs
  `mortis-exec::Scheduler`—overlapping fetches, bounded parallel builds, and
  serialized merges before finalizing `ldconfig`, `env-update`, `@world`, and
  `post-weave` hooks.

## 4. Dependency Resolution

Gentoo dependency resolution has several quirks that trip up standard SAT
encodings. Four design choices shape `mortis-solver`:

1. **Fixed USE flags and deferred `REQUIRED_USE`:** USE flags are never free
   SAT variables. Each candidate's effective USE set is precomputed from PMS
   `USE_ORDER` before solving. Source ebuilds with unsatisfied `REQUIRED_USE`
   are intentionally *not* excluded upfront—filtering them early would cause
   the solver to silently downgrade to an older version or distort `|| ( ... )`
   choices. Instead, `REQUIRED_USE` is checked once selection settles, yielding
   a targeted `package.use` fix.
2. **Shared `PortageUniverse` and pure `policy/` rules:** `profiles/updates`
   moves, `--dynamic-deps=y` live dependency overlays (substituting bound
   `:=` sub-slots in place without flattening `|| ( ... )`), effective VDB
   `IUSE`, visibility filtering, VDB upgrade triggers, candidate ranking, and
   cross-root `BROOT` routing live in one shared layer (`universe/` and
   `policy/`). SAT resolution, `prune` (`depclean`), `why`, and `deps` all
   consume this same view so they cannot drift apart.
3. **Stage A — CDCL plus bounded refinement:** `resolvo` solves
   satisfiability over `(category/package, SLOT)` slots (allowing multi-slot
   coexistence like `python:3.12` + `3.13` while keeping versions within a slot
   exclusive). Because CDCL only guarantees *a* valid model rather than
   Portage's preference order, Stage A keeps `PortageUniverse` warm and runs
   bounded refinement passes: tightening `|| ( ... )` and multi-slot branch
   preferences, reverting speculative `:=` sub-slot rebuilds whose upstream
   provider did not actually move, verifying binpkgs that lack a visible
   equivalent repo ebuild, checking kept-VDB runtime dependencies
   (`rdep_guard`), and flagging higher versions blocked solely by adjustable
   USE flags. Under `--autounmask-write`, an outer Phase-0 loop applies
   purely fixable config changes and reloads only `PortageConfig` while keeping
   repo, VDB, and binpkg indexes hot in memory.
4. **Stage B — 5-class DAG ordering and cycle breaking:** Builds a typed
   dependency graph (`BDEPEND`, `DEPEND`, `IDEPEND`, `RDEPEND`, `PDEPEND`,
   soft `!`, and hard `!!` blockers) using only Stage A's chosen branches.
   Tarjan SCC breaks cycles in strict priority tiers (`PDEPEND` and soft
   blockers first; hard blockers, unsatisfied build deps, and running
   `sys-apps/portage` runtime deps are never broken). `virtual/os-headers` is
   ordered before `virtual/libc`, implicit build edges keep subsequent source
   builds behind `libc`, and unbreakable cycles produce verified `USE="..."`
   or binpkg bootstrap hints.

For the exact rule definitions and Portage symbol mapping, see
[docs/SEMANTICS.md](SEMANTICS.md).

## 5. Execution, Merge Safety & Python Boundary

### Pipelined Fetching, Resource-Gated Builds & `merge-wait`

`mortis-exec` compiles `ResolvePlan` into one wave DAG shared verbatim by
`--dry-run` and live execution (validating action uniqueness via `EffectPlan`
before any I/O):

- **Fetch & parallel binpkg staging:** Deduplicated distfiles and remote
  binpkgs download concurrently as soon as the wave starts. Verified
  `.gpkg.tar` packages unpack and scan ELF metadata in isolated temporary
  directories in parallel while other packages compile or merge.
- **Resource-gated parallel builds & dynamic FIFO jobserver:** Ready builds run
  in critical-path, barrier-first DAG order using 4-tier resource profiles
  (`Light`/`Standard`/`Heavy`/`Mega`, `*FLAGS`, `CHECKREQS_*`, and opt-in
  `build-profiles.json` EMA history on live `ROOT == /` weaves). Macro
  admission checks cgroup v2 limits, zero-double-count unmaterialized peak RAM
  (via cross-`pid-sandbox` live `RssAnon`), per-mount `st_dev` `PORTAGE_TMPDIR`
  space, tier concurrency caps, and opt-in `--load-average` hysteresis.
  Cooperating tools (`emake`, Cargo, and verified BROOT Ninja `>= 1.13`) stay
  attached to a single wave-scoped FIFO jobserver steered mid-build by an
  `AsyncFd` Token-Vault and 3-zone asymmetric AIMD controller (`MemAvailable`,
  memory/IO PSI, `pswpin`), while non-jobserver builds reserve bounded `-jK`
  slots out of the same global budget. Build children default to `SCHED_BATCH`,
  `nice +10`, and `IOPRIO_CLASS_BE` priority 7 (overridable via
  `PORTAGE_NICENESS` / `PORTAGE_IONICE_COMMAND`) and run in isolated process
  groups with parallel `250ms` `SIGTERM` grace before `-pgid` `SIGKILL`
  (see [docs/SCHEDULER.md](SCHEDULER.md)).
- **Serialized merges & `merge-wait` barriers:** Only one package merges or
  unmerges at a time. Ordinary packages merge without stalling unrelated
  sibling builds, whereas `@system` packages, core toolchains (`glibc`, `musl`,
  `gcc`, `llvm`, `python`, `perl`, `rust`), and `!!` hard blockers
  (`Build(new) -> Uninstall(old) -> Merge(new)`) drain active builds to zero
  before merging. Ready non-barrier merges may still bypass a waiting barrier.
  On `SIGINT`/`SIGTERM`, active builds abort immediately while any in-flight
  merge finishes atomically.

### Compile-Time Lock Ordering & Crash-Safe Merges

Portage synchronizes concurrent package managers with three OFD advisory locks
acquired strictly in rank order: `confmem (1) -> preserved_libs_registry (2) ->
vdb_dir (3)`. In `mortis-merge`, `mortis-kernel`'s `DurableTx` and `LockScope`
typestate enforce three invariants at compile time:

1. Locks can only be acquired in strictly ascending rank order and cannot
   escape their locked closure.
2. External Bash hooks (`pkg_preinst`, `pkg_postinst`, `pkg_prerm`,
   `pkg_postrm`, `env-update`) can only run when zero locks are held.
3. Direct-locked files (`confmem`, `preserved_libs_registry`) can only be
   persisted through `commit_and_unlock`, ensuring atomic rename happens
   immediately before releasing the lock.

```mermaid
flowchart LR
    pre["Unlocked: pkg_preinst"]
    inst["Locked (1 → 2 → 3): stage, copy, confmem"]
    rm["Unlocked: old pkg_prerm / pkg_postrm"]
    commit["Locked (2 → 3): register preserved-libs, commit VDB"]
    post["Unlocked: pkg_postinst, env-update"]
    prune["Locked (2 → 3): prune unused preserved-libs"]

    pre --> inst --> rm --> commit --> post --> prune
```

During upgrades, new `preserved_libs_registry` entries are written *before*
the staged VDB directory is atomically moved into place, and handoffs/pruning
reconcile afterward against live VDB owners—so a crash mid-merge never loses
track of a preserved shared library or deletes a file owned by another package.

### The Rust <-> Python Boundary

Most operations—including zero-hook GPKG upgrades, `prune`, `sync`, and all
query commands—never launch Python. Small, isolated helpers run only when
Gentoo's Python/Bash ecosystem is genuinely required:

| Layer | Bridge | When It Runs |
| --- | --- | --- |
| L1 `mortis-store` | Embedded `cache/hydrate.rs` / `config/set_plugin.rs` helpers | Overlay lacks fresh `md5-cache`, or user targets a Portage plugin `@set` (e.g. `@security`). |
| L3 `mortis-exec` | `ebuild(1)` | Source builds (`clean..install [package]` only; never `merge`/`qmerge`). |
| L3 `mortis-exec` | Slim `merge_helper.py` (with Rust `phase_env.rs`) | Package declares Bash phase hooks, modifies `/etc/env.d`, or uses non-`echo` `PORTAGE_ELOG_SYSTEM`. |
| L3 / L4 cold path | `portage_merge_fallback.py`, `probe.py` | Explicit `--merge=portage`, legacy `.tbz2`/xpak, `unmerge-backup`/`downgrade-backup`, or `--solver=portage` / `fetch` `$PKGDIR` index injection. |

Helpers stay separated by layer rather than merged into one daemon so the
workspace DAG stays acyclic and Rust-owned logic (`@world`, `CONFIG_PROTECT`,
`preserved_libs_registry`) never drifts back into Python.

## 6. Navigating the Code & Testing

| Want to change... | Start here |
| --- | --- |
| CLI flags, `EMERGE_DEFAULT_OPTS`, `--resume` opts, completions | `crates/mortis/src/flag_defs.rs`, `flag_apply.rs`, `crates/mortis-plan/src/request.rs` |
| Portage config, repo cache, VDB, or snapshots | `crates/mortis-store/src/{config,cache,vdb,snapshot}/` |
| `ROOT`-confined paths, `O_NOFOLLOW`, pgrp, or env scrubbing | `crates/mortis-store/src/sys/` |
| Solver visibility, upgrade rules, DAG ordering, or `depclean` | [docs/SEMANTICS.md](SEMANTICS.md), `crates/mortis-solver/src/{universe,policy,provider,dag,depclean.rs}` |
| Build admission, FIFO jobserver, or wave scheduler | [docs/SCHEDULER.md](SCHEDULER.md), `crates/mortis-exec/src/{admission,jobserver.rs,plan_dag.rs,scheduler}/` |
| Native merge/unmerge transactions & lock hierarchy | `crates/mortis-merge/src/{transaction.rs,transaction_unmerge.rs,preserved.rs,protect.rs}`, `crates/mortis-kernel/src/tx.rs` |

### Local Verification & Portage Parity

Run the Rust checks and architecture guard locally before committing:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-arch.py
```

On a Gentoo host, `scripts/portage-parity.py` diffs `mortis` directly against
live `emerge` without modifying `/`: `--suite sat` is read-only, synthetic
suites run under `/tmp`, and `--suite merge` compares real `emerge -1` against
native Rust merges inside an isolated rootless namespace (via `sys-apps/unroot`)
or falls back to `--merge=portage`:

```sh
cargo build --release --locked
python3 scripts/portage-parity.py --mortis target/release/mortis --suite matrix
python3 scripts/portage-parity.py --mortis target/release/mortis --suite merge --unroot always
```

Available suites: `sat`, `matrix`, `overlays-config`, `sync`, `tree`,
`depclean`, `merge`, `binhost-merge`, and `all` (see `scripts/portage-parity.py
--help`, `AGENTS.md`, and `.github/workflows/` for the full CI matrix).
