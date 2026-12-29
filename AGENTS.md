# AGENTS.md — Mortis Engineering Contract

Short, enforceable guardrails for humans and coding agents working in this repository.
For architecture and full compatibility details, see `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY.md`, and `docs/HOOKS.md` (do not duplicate them here).

## 1. Portage Oracle & Anti-Bloat Boundary

- **Oracle:** Behavioral fixes and parity checks MUST be verified against **PMS + the live modern Portage installed on the dev host / `gentoo/stage3:latest`** (tracked via `scripts/portage-watch.py`). Never guess Portage behavior or hardcode ephemeral Portage version numbers into rules or comments.
- **No Portage legacy bloat:** Honor `docs/COMPATIBILITY.md` §5. Never clone rejected historical quirks (e.g., `cache-formats=pms`, `profile-formats=pms`, `/etc/env.d` in `USE_ORDER`, `PORTDIR`/`SYNC`/`FETCHCOMMAND`, earliest-wins config ties, cross-slot older-slot `--rebuilt-binaries` `[NS]` oscillation, or `--emptytree` (without `-u`) redundant older-slot `|| ( ... )` rebuilds).
- **Cordis microkernel purity:** `crates/mortis-kernel` stays generic and domain-free (`EffectPlan`, `Effect`, `Journal`, `Capabilities`). Never leak Gentoo/Portage types into `mortis-kernel`.

## 2. Single-Source-of-Truth Map (Do Not Reimplement)

When adding or fixing behavior, reuse or extend the canonical owner rather than writing a parallel copy:

- **`ROOT`-confined path & Portage state ops (`mortis-merge`):**
  - Path confinement: `mortis_merge::resolve_in_root_path` (`root_path.rs`). Never use host `fs::canonicalize` or host `anc.is_dir()` on paths under `ROOT != /`.
  - `@world`, `CONFIG_PROTECT` scans, preserved-libs summaries: `mortis_merge::finalize::{update_world_locked_in_root, find_cfg_updates_in_root, read_preserved_libs_summary_in_root}`.
  - `mtimedb`: `mortis_merge::mtimedb::MtimeDb` (`replace_resume`, `update_locked`).
- **Package visibility, USE, keywords, masks & licenses (`mortis-store`):**
  - Canonical evaluator: `mortis_store::use_eval::UseEvaluator` (including `check_keywords_with_extra_rule` for `doctor`). Never write ad-hoc keyword/mask matchers in CLI crates.
- **Cross-root `BROOT` resolution (`mortis-store` + `mortis-solver`):**
  - Configure explicitly via `PortageConfig::broot: Option<PathBuf>`; load `BROOT` VDB per cross-root solve (`mortis-solver/src/provider/broot.rs`) with zero process-global VDB caches. Gate `IDEPEND`/`BDEPEND` consistently on `!cross_root` across solver, `depclean`, blockers, `nomerge`, and diagnostics.
- **Portage subprocess bridge (`mortis-exec`):**
  - `crates/mortis-exec/src/merge_helper.py` is strictly the minimal bridge for Portage `ebuild` hooks, `--merge=portage`, `env_update`, and non-`echo` elog plugins. Never duplicate Rust-owned `@world`, `CONFIG_PROTECT`, or `preserved_libs_registry` logic back into Python.
  - Subprocess env hygiene: reuse `scrub_portage_subprocess_env` (`portage_merge_worker.rs`) for Portage builds/helpers, `HOOK_ROOT_SCRUB_VARS` + `LD_*`/`BASH_FUNC_*` (`mortis/src/hook_exec/runner.rs`) for lifecycle hooks, and `GIT_CONFIG_HIJACK_VARS` (`mortis/src/sync/env.rs`) for sync tools.

## 3. Hard Concurrency, Crash-Safety & Security Invariants

- **Lock hierarchy (deadlock-free with Portage):** Strictly `confmem (direct) -> preserved_libs_registry (direct) -> vdb_dir (.portage_lockfile)`. Release **all** locks before invoking external lifecycle hooks, `env-update`, or `ldconfig`. On direct-locked files (`confmem`, `preserved_libs_registry`), atomic rename MUST occur immediately before releasing the direct lock (never mid-critical-section).
- **Crash-safe persistence ordering (`mortis-merge`):** `commit_merge_vdb_and_preserved` uses two-phase persistence (register new `slot_preserved` before VDB commit; reconcile handoffs after commit) paired with `ForeignVdbOwners` checks in `preserved.rs::prune_unused_preserved`; `commit_unmerge_vdb_and_preserved` persists `preserved_libs_registry` before removing the VDB dir.
- **Process-group & pipe isolation:** Every spawned build, helper daemon, hook, `ldconfig`, and `install-info` runs in `.process_group(0)` and tears down via `-pgid` `SIGKILL` (disarmed immediately on reap). RPC daemons isolate `fd 0` (`/dev/null`) and `fd 1` before importing Portage, sanitize lone UTF-16 surrogates in JSON, and read `stdout`/`stderr` with explicit byte caps.
- **Admission & jobserver:** Detach FIFO jobserver strictly on `max_ram_jobs < js.capacity()` (never on `base_k < js.capacity()`), count `counted_cores = 1` per FIFO build, and insert `-jN --jobserver-auth=...` before `--` in `MAKEFLAGS`.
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
