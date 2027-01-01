# AGENTS.md — Mortis Engineering Contract

Short, enforceable guardrails for humans and coding agents working in this repository.
For architecture and full compatibility details, see `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY.md`, and `docs/HOOKS.md` (do not duplicate them here).

## 1. Portage Oracle & Anti-Bloat Boundary

- **Oracle:** Behavioral fixes and parity checks MUST be verified against **PMS + the live modern Portage installed on the dev host / `gentoo/stage3:latest`** (tracked via `scripts/portage-watch.py`). Never guess Portage behavior or hardcode ephemeral Portage version numbers into rules or comments.
- **No Portage legacy bloat:** Honor `docs/COMPATIBILITY.md` §5. Never clone rejected historical quirks (e.g., `cache-formats=pms`, `profile-formats=pms`, `/etc/env.d` in `USE_ORDER`, `PORTDIR`/`SYNC`/`FETCHCOMMAND`, earliest-wins config ties, cross-slot older-slot `--rebuilt-binaries` `[NS]` oscillation, or `--emptytree` (without `-u`) redundant older-slot `|| ( ... )` rebuilds).
- **Cordis microkernel purity:** `crates/mortis-kernel` stays generic and domain-free (`EffectPlan`, `Effect`, `Journal`, `Capabilities`, `DurableTx`). Never leak Gentoo/Portage types into `mortis-kernel`.

## 2. Single-Source-of-Truth Map (Do Not Reimplement)

When adding or fixing behavior, reuse or extend the canonical owner rather than writing a parallel copy:

- **OS, `ROOT`-confinement, process-group & subprocess env safety (`mortis-store::sys`, zero Portage deps):**
  - `ROOT`-confined path resolution: `mortis_store::sys::root_path::{resolve_in_root_path, resolve_in_root_rel, resolve_in_root_non_symlink, normalize_lexical, parent_key_confined}`. Never use host `fs::canonicalize` or host `anc.is_dir()` on paths under `ROOT != /`.
  - Race-free `O_NOFOLLOW`/fd filesystem ops: `mortis_store::sys::safe_fs` (`open_dir_nofollow`, `open_regular_nofollow`, `fstatat_nofollow`, `fchmod_regular_at_nofollow` with `SYS_FCHMODAT2` / `aarch64-musl` `libc::c_long` widening, `remove_dir_all_writable`, `remove_path_nofollow`, `current_euid`, `is_effective_root`).
  - Process-group isolation: `mortis_store::sys::pgrp::{ProcessGroupGuard, kill_process_group}`.
  - Subprocess env hygiene: `mortis_store::sys::env_scrub::{scrub_command_env, scrub_command_env_with_root, ScrubProfile, SyncToolKind}` (`PortageSubprocess`, `PythonHelper`, `LifecycleHook`, `SyncTool`, `HostTool`; never export `PYTHONSAFEPATH=1` or forced `PYTHONDONTWRITEBYTECODE=1`).
- **PMS grammar & fast validation (`mortis-pms`, zero external deps):**
  - Full AST parsers and zero-alloc linear fast validators: `mortis_pms::validate::{fast_dep_expr_ok, fast_dep_atom_ok, fast_misc_expr_ok, fast_pms_version_ok}`. Never duplicate PMS lexing/validation outside `mortis-pms`.
- **Portage merge state ops (`mortis-merge`):**
  - `@world`, `CONFIG_PROTECT` scans, preserved-libs summaries: `mortis_merge::finalize::{update_world_locked_in_root, find_cfg_updates_in_root, read_preserved_libs_summary_in_root}`.
  - `mtimedb`: `mortis_merge::mtimedb::MtimeDb` (`replace_resume`, `update_locked`).
- **Package visibility, USE, keywords, masks & licenses (`mortis-store`):**
  - Canonical evaluator: `mortis_store::use_eval::UseEvaluator` (including `check_keywords_with_extra_rule` for `doctor`). Never write ad-hoc keyword/mask matchers in CLI crates.
- **Cross-root `BROOT` resolution (`mortis-store` + `mortis-solver`):**
  - Configure explicitly via `PortageConfig::broot: Option<PathBuf>`; load `BROOT` VDB per cross-root solve (`mortis-solver/src/provider/broot.rs`) with zero process-global VDB caches. Gate `IDEPEND`/`BDEPEND` consistently on `!cross_root` across solver, `depclean`, blockers, `nomerge`, and diagnostics.
- **Portage subprocess bridge (`mortis-exec`):**
  - `crates/mortis-exec/src/merge_helper.py` is strictly the slim native bridge for Portage `ebuild` phase hooks (`run-phase`, with pure-Rust `phase_env.rs` `environment.bz2` extraction and RAII staging), `env-update`, and non-`echo` `elog-process` plugins; cold-path `--merge=portage` / legacy `.tbz2` / backup-feature fallbacks live separately in `crates/mortis-exec/src/portage_merge_fallback.py`. Never duplicate Rust-owned `@world`, `CONFIG_PROTECT`, or `preserved_libs_registry` logic back into Python, and never merge Python bridges across crates.

## 3. Hard Concurrency, Crash-Safety & Security Invariants

- **Lock hierarchy (deadlock-free with Portage):** Strictly `confmem (1, direct) -> preserved_libs_registry (2, direct) -> vdb_dir (3, .portage_lockfile)`, enforced at compile time via `mortis_kernel::{DurableTx, LockScope, DirectLock, DirectCommitToken}` (`crates/mortis-kernel/src/tx.rs`) and `mortis_merge::lock_rank`. Release **all** locks before invoking external lifecycle hooks (`DurableTx::run_hook`), `env-update`, or `ldconfig`. On direct-locked files (`confmem`, `preserved_libs_registry`), `store_unlocked` requires a single-use `DirectCommitToken` minted exclusively by `DirectLock::commit_and_unlock` so atomic rename MUST occur immediately before releasing the direct lock (never mid-critical-section).
- **Crash-safe persistence ordering (`mortis-merge`):** `commit_merge_vdb_and_preserved` uses two-phase persistence (register new `slot_preserved` before VDB commit; reconcile handoffs after commit) paired with `ForeignVdbOwners` checks in `preserved.rs::prune_unused_preserved`; `commit_unmerge_vdb_and_preserved` persists `preserved_libs_registry` before removing the VDB dir.
- **Process-group & pipe isolation:** Every spawned build, helper daemon, hook, `ldconfig`, and `install-info` runs in `.process_group(0)` and tears down via `-pgid` `SIGKILL` (disarmed immediately on reap). RPC daemons isolate `fd 0` (`/dev/null`) and `fd 1` before importing Portage, sanitize lone UTF-16 surrogates in JSON, and read `stdout`/`stderr` with explicit byte caps.
- **Admission & jobserver:** Size the wave-scoped FIFO jobserver to cgroup-aware `pool_cap = min(MAKEOPTS -j, C_eff)` and NEVER detach verified FIFO tools (`emake`, `cargo`, BROOT `ninja >= 1.13`) solely for RAM; dynamically regulate circulating tokens via `JobserverVault` (`AsyncFd` `EPOLLIN` withholding, zero mid-wave token minting, `desired_explicit = target_global_slots - active_fifo_builds - non_fifo_reserved`) paired with asymmetric AIMD (`R_live = M_avail`, fast `Δtotal_us` PSI, `Δpswpin`) and zero-double-count unmaterialized RAM/per-mount `tmpfs` accounting; enforce universal Gate 8 slot-budget saturation, preserve non-`-j` `MAKEOPTS` flags inside `MAKEFLAGS` before `--`, and emit `NINJAOPTS="-l0"` when `make.conf` sets `NINJAOPTS=-jN`.
- **Untrusted input & shared-directory bounds:** Enforce pre-parse bounds on XZ dictionary memory (`XZ_MEM_LIMIT_KB`), zstd windows, PAX control headers & cumulative xattr bytes, OpenPGP cleartext signature tails (`MAX_DETACHED_SIG_BYTES`), and HTTP stalls/redirects. Shared `DISTDIR`/`PKGDIR` temp files must verify `uid == euid && (mode & 0o077) == 0 && nlink == 1`; direct `rsync` enforces `--chmod=ug-s`; Git sync disables filter drivers via Git's own `--local --includes` config parser and pins verified commit OIDs.

## 4. Diff, File-Size & Supply-Chain Discipline

- **File-size ceiling:** Every production `.rs` file MUST stay strictly **`< 1,000` lines**. Split cohesive submodules or extract `*_tests.rs` before a file crosses ~950 lines.
- **Subtraction-first & direct edits:** Modify internal signatures directly and update callers; never leave transitional wrapper structs, parallel sibling helpers, or >15-line duplicated logic/test fixtures.
- **Dependencies & git hygiene:** Avoid touching `Cargo.lock`; any dependency change MUST pass `scripts/check-cooldown.py` (and honor `.cargo/cooldown-allow.toml`). Never run `git push` unless explicitly instructed.

## 5. Standard Verification Gates

Run all relevant gates before declaring work complete (full list for hardening/release changes):

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo test --workspace --locked
python3 -m unittest discover -s scripts -p 'test_*.py' -v
python3 scripts/check-cooldown.py
cargo build --release --locked
python3 scripts/release-smoke.py --mortis ./target/release/mortis
python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite sat
python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite matrix
python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite overlays-config
python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite sync
python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite tree
python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite depclean
python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite merge --unroot always
python3 scripts/portage-parity.py --mortis ./target/release/mortis --suite binhost-merge --unroot always
```
