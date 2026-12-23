# mortis — Design RFC

Status: Phase 1 (`mortis fetch`) and Phase 2 (`mortis resolve` + native
`FetchManifest` bridge) complete; Phase 2.1 UX polish and Phase 3A
(`mortis weave` pipelined fetch + parallel `ebuild` build + serialized merge
scheduler) in progress. Phase 3B (pure-Rust `mortis-merge` drop-in behind
`MergeProvider`) is roadmap only.

## 1. Goal

A modern Gentoo Portage frontend in Rust with a **hybrid** architecture:
pure-Rust metadata, solving, fetching, and pipelined DAG execution, while
source builds stay delegated to Portage's own `ebuild(1)` (phases
`clean..install`, never `ebuild merge`/`qmerge`). Every on-disk artifact
stays 100 % Portage compatible (`/var/db/pkg` incl. `metadata` `#format=1`,
`PKGDIR` `.gpkg.tar` + `Packages`, `DISTDIR` incl. mirror `layout.conf`
`filename-hash`/`content-hash`, `.<file>.portage_lockfile` locks), so native
`emerge` can coexist with or take over from mortis at any time.

## 2. Hard rules

1. **Standalone & generic.** No dependency on any distro tooling beyond
   Portage itself. Drivable by other tools via `--config-root <dir>`,
   `--root <dir>`, `--repo-override <name>=<path>`, `--plan <file|->` and
   `--json` (versioned wire contract, §5–§7).
2. **Pure tests.** Unit/integration tests use static fixtures, mocks, and
   in-process HTTP servers only. No VM/container/Stage3/ZFS harnesses, no
   root, no real merges against `/`.
3. **Supply-chain cooldown.** Every crate version in `Cargo.lock` was
   published ≥ 15 days before locking and is not yanked (§8).
4. **Cordis architecture** (§4): keyed revertible effects, reactive
   coeffects, three-role seams; small, domain-free kernel.
5. **Lean diffs.** No speculative code, no duplicated blocks, files
   < ~800 lines, `rustfmt` + `clippy -D warnings` clean, edition 2024.

## 3. Layers and crate DAG

| Layer | Crate | Role |
| --- | --- | --- |
| L0 | `mortis-kernel` | Cordis primitives (effects, journal, coeffects). Zero deps, zero Gentoo strings. |
| L0 | `mortis-pms` | Pure-Rust PMS EAPI 0–8 grammar & AST (`Cpn`, `Cpv`, `Version`, `Slot`/`SlotDep`, `UseDep`, `Blocker`, `DepAtom`, `PackagePattern`, `DepExpr`, `RequiredUseExpr`, `Keyword`, `IuseEntry`). Zero deps. |
| L0 | `mortis-plan` | Versioned serde wire contract (`schema_version = 1`): `FetchManifest`, `FetchReport`, `ResolveRequest`, `ResolvePlan`, `ConflictReport`, `ExecOptions`, `ExecReport`; `PlanSource` & `Resolver` seams. |
| L1 | `mortis-store` | Portage-compatible on-disk readers: `layout.conf`, `Manifest`, binhost `Packages`, digests, locks, GnuPG keybox/keyring, `SignatureVerifier` seam (rpgp), gpkg verification; plus cascading config/profiles, parallel `md5-cache` + `/var/cache/edb/dep` loader, VDB reader, and PMS `USE_ORDER` evaluator. |
| L2 | `mortis-fetch` | Async prefetch engine: `Transport` seam (hyper + rustls/ring), `EventSink` seam, keyed fetch plan, AIMD scheduler. |
| L2 | `mortis-solver` | Pure-Rust `resolvo` SAT dependency solver (Stage A), 5-class DAG merge-order scheduler (Stage B), and `NativePlanSource` (`impl PlanSource`). |
| L3 | `mortis-exec` | Pipelined execution scheduler: `BuildRunner`, `MergeProvider`, and `ExecEventSink` seams; 4-gate OOM-proof admission controller; Linux FIFO jobserver; `merge-wait` drain barrier; Portage Phase 3A providers. |
| L4 / bin | `mortis-cli` | `mortis` binary (`fetch`, `resolve`, `weave`): `lexopt` CLI, Portage probe (`PlanSource`), Cordis `weave` wiring. |

Dependencies only point downward (L0 → L1 → L2 → L3 → cli); crates within a
layer never import each other (`mortis-fetch` and `mortis-solver` are
siblings and stay decoupled via `mortis-plan`).

```mermaid
flowchart TD
    cli["mortis-cli (L4 bin)"] --> exec["mortis-exec (L3)"]
    cli --> fetch["mortis-fetch (L2)"]
    cli --> solver["mortis-solver (L2)"]
    cli --> store
    cli --> plan
    cli --> kernel
    exec --> fetch
    exec --> solver
    exec --> store["mortis-store (L1)"]
    exec --> plan["mortis-plan (L0)"]
    exec --> pms["mortis-pms (L0)"]
    exec --> kernel["mortis-kernel (L0)"]
    fetch --> store
    fetch --> plan
    fetch --> kernel
    solver --> store
    solver --> plan
    solver --> pms
    solver --> kernel
    store --> pms
    store --> plan
    probe["Portage probe (python3 + portage API)"] -. "FetchManifest JSON" .-> cli
    solver -. "NativePlanSource (PlanSource seam)" .-> plan
```

## 4. Cordis mapping

| Primitive | Kernel API | Use in mortis |
| --- | --- | --- |
| Revertible typed effects | `Effect`, `EffectKey`, `EffectPlan::insert` | One `FetchEffect` per destination path (and in `NativePlanSource` Manifest digest collision checks). Two packages referencing the same distfile with identical size/digests/signature/mtime merge owners; conflicting content aborts with `EffectCollision` before any I/O. The same plan feeds `--dry-run` and the real run. |
| Revertible apply | `Journal::{record, commit, rollback}` | Undo actions run LIFO on failure (restoring a set-aside destination file in `mortis-fetch`, cleaning up the temporary Linux FIFO jobserver pipe on drop/abort in `mortis-exec`). |
| Reactive coeffects | `Capabilities::{provide, inject, optional}`, `CapId`, `Fiber`, `weave` | The CLI wires fibers (keyring → `Arc<dyn SignatureVerifier>`, progress → `Arc<dyn EventSink>` / `Arc<dyn ExecEventSink>`, native resolver → `Arc<dyn Resolver>`, build/merge providers → `Arc<dyn BuildRunner>` / `Arc<dyn MergeProvider>`) and `weave` runs them providers-first in a deterministic order, rejecting missing providers, duplicates and cycles up front. |
| Three-role seams | traits at module boundaries | `PlanSource` (plan) — Portage probe / JSON file / `NativePlanSource`; `Resolver` (plan) — `mortis-solver::Engine` / mock; `Transport` (fetch) — HTTP / mock; `EventSink` (fetch) — TTY / NDJSON / silent; `SignatureVerifier` (store) — rpgp / mock; `BuildRunner`, `MergeProvider`, `ExecEventSink` (exec) — Portage Phase 3A providers / Phase 3B pure-Rust merge / mocks. |

## 5. Phase 1 — `mortis fetch`

```
mortis fetch [--config-root DIR] [--root DIR] [--repo-override NAME=PATH]...
             [--plan FILE|-] [--solver native|portage | --native]
             [--ignore-default-opts] [--emit-plan] [--dry-run]
             [--jobs N] [--per-host N] [--distdir DIR] [--pkgdir DIR]
             [--json | --ndjson] [ATOM|@SET ...]
```

1. **Plan.** Read a `FetchManifest` via any `PlanSource` provider: a JSON
   file/stdin (`--plan`), the pure-Rust `mortis_solver::NativePlanSource`
   (default `--solver=native` / `--native`, §6), or the embedded Portage
   Python probe (`--solver=portage`, honoring `PORTAGE_CONFIGROOT`).
   The manifest carries settings (`DISTDIR`, `PKGDIR`, `GENTOO_MIRRORS`,
   `local` mirrors, GnuPG dir), distfiles (USE-evaluated `SRC_URI`, `->`
   renames resolved, `mirror://` third-party mirrors expanded, Manifest size
   + digests, `RESTRICT` fetch/mirror/primaryuri, owning CPVs), and remote
   binpkgs (CPV, `BUILD_ID`, remote URIs, `PKGDIR`-relative or absolute
   `location` path, `Packages` size/MD5/SHA1/… and `_mtime_`, resolved
   signature policy). `--emit-plan` prints it.
2. **Plan effects.** `mortis-fetch` folds the manifest into an
   `EffectPlan<FetchEffect>` keyed by absolute destination path. Candidate
   URLs follow Portage `fetch()` order: `local_mirrors` (`/etc/portage/mirrors`
   `local`, always allowed) then `GENTOO_MIRRORS` (skipped under
   `RESTRICT=mirror`/`fetch`), then `uris` (reversed before mirrors under
   `RESTRICT=primaryuri`). Mirror paths resolve via `<mirror>/distfiles/layout.conf`
   (`flat`, `filename-hash`, `content-hash`; flat on error).
3. **Execute.** Bounded global and per-host concurrency (with AIMD backoff on
   429/503); local `DISTDIR` is always flat; distfiles stream into
   `DISTDIR/<file>.__download__` under `DISTDIR/.<file>.portage_lockfile`,
   binpkgs into `<dest>.partial` under `.<dest-name>.partial.portage_lockfile`
   (Linux OFD `fcntl` locks). Streaming `MultiHasher` verification, `Range`
   resume + safe ≥ 16 MiB strong-ETag chunking, gpkg signature checks for
   `required` and `if_present` binpkgs, `_mtime_` preservation, and `PKGDIR`
   registration via `bintree.inject`.
4. **Report.** `FetchReport` (`schema_version = 1`): `present | fetched |
   planned | restricted | invalid | failed`. Exit 0 iff `is_success()` (3 =
   `RESTRICT=fetch`, 4 = verification `invalid`).

## 6. Phase 2 — `mortis resolve` & native `FetchManifest` bridge

```
mortis resolve [-uDNUkgG1e] [--with-bdeps=y|n] [--noreplace] [--changed-slot]
               [--binpkg-respect-use=y|n] [--config-root DIR] [--root DIR]
               [--repo-override NAME=PATH]... [--json] [--] [ATOM|@SET ...]
```

Pure-Rust store loading + `resolvo` SAT solving replaces Portage's ~21 s
Python `backtrack_depgraph` with sub-second resolution (~0.5 s on a 1,373-pkg
`@world`, 35x faster) while staying 100 % compatible with Portage's on-disk
configuration, caches and VDB.

### 6.1 Store layer (`mortis-store`)

- **Configuration & cascading profiles (`config/`)**: Reads `make.globals`,
  `repos.conf`, `binrepos.conf` + `PORTAGE_BINHOST` (tri-state
  `verify_signature`), `make.conf` (quotes, comments, continuations,
  `${VAR}` expansion, incremental stacking, `USE` isolated from
  `defaults_scope`), recursive `make.profile` `parent` DAG (relative and
  cross-repo `repo:relpath` parents, diamond deduplication, EAPI 7+ `@profile`
  bare atoms, `/etc/portage/profile/`), `/etc/portage/package.*` + `env/` +
  `mirrors` + `sets.conf`, `profiles/license_groups`,
  `profiles/thirdpartymirrors`, and sets (`@system`, `@profile`, `@selected`,
  `@world`, `@installed`, `@preserved-rebuild`).
- **Parallel repository cache loader (`cache.rs`, `std::thread::scope`)**:
  Reads `<repo>/metadata/md5-cache/<cat>/<pf>` when present, falling back
  seamlessly to `<root>/var/cache/edb/dep/<repo_location_rel>/<cat>/<pf>`
  for overlays lacking `metadata/md5-cache` while verifying the `.ebuild`
  still exists on disk so deleted overlay ebuilds never resurrect as ghosts.
- **Parallel VDB reader (`vdb.rs`, `std::thread::scope`)**: Reads
  `<root>/var/db/pkg/<cat>/<pf>/metadata` (`#format=1` + `#dir_mtime=<ns>`)
  in a single read when fresh, with automatic fallback to individual VDB
  files when absent or stale.
- **PMS `USE_ORDER` & visibility (`use_eval/`)**: Exact `USE_ORDER`
  (`package.env` before `package.use` before process `env`), dynamic
  `USE_EXPAND*` + `IUSE_EFFECTIVE`, cascading `use.{force,mask,stable.*}`,
  `REQUIRED_USE`, `ACCEPT_KEYWORDS` (incl. `was_unmasked` `#`, `is_missing_keyword`
  `*`, `!is_stable` `~`), `ACCEPT_LICENSE`, and `package.mask`/`unmask`.

### 6.2 Stage A (`resolvo` CDCL) & Stage B (5-Class DAG)

1. **Fixed USE & upfront filtering**: Effective USE is precomputed per
   candidate; mask/keyword/license/`REQUIRED_USE`/`--binpkg-respect-use`
   rejections enter `Candidates::excluded` with structured `ExclusionTag`
   for clear `ConflictReport` trees.
2. **`NameId = (Cpn, Slot)` & multi-variant `SolvableId`**: Multi-slot
   coexistence (`allow_multiple = false`), unslotted multi-slot
   `Requirement::Union`, distinct `Vdb`/`Binpkg`/`Ebuild` variants,
   orphaned VDB holdback, `Binpkg` retaining `IDEPEND + RDEPEND + PDEPEND`,
   and sub-slot `:=` rebuilds via bound VDB `RDEPEND` with VDB-pin pruning
   of unneeded speculative rebuilds.
3. **Asymmetric `|| ( ( a b ) c )`**: Synthetic `AnyOfGroup` `NameId`s
   ordered by Portage precedence + bounded VSIDS tightening; Stage B consumes
   only Stage A's chosen branches.
4. **Blockers & optional non-root VDB**: Forward + VDB reverse blockers
   (`!` soft, `!!` hard) with self-block exemption; non-root VDB stays
   optional so obsolete blocked packages uninstall cleanly.
5. **Stage B & Phase 2.1 UX**: 5-class DAG (`BDEPEND`, `DEPEND`, `IDEPEND`,
   `RDEPEND`, `PDEPEND`, `HardBlocker`, `SoftBlocker`) with VDB-satisfaction
   relaxation and Tarjan SCC tiered cycle breaking. Exports typed
   `PlannedDep` edges, `defined_phases`, `ebuild_path`, `in_world`/`in_system`,
   `keyword_tag` (`~`/`#`/`*`), `old_repo`, `skipped_updates` (e.g. updates
   blocked by a masked dep), `rebuild_causes` (grouping `rR` rebuilds by
   upstream sub-slot trigger), and `USE_EXPAND` / `USE_EXPAND_HIDDEN`
   grouped enabled-first USE display.
6. **`NativePlanSource`**: Converts a solved `(SolverData, ResolvePlan)`
   directly into a `FetchManifest` for untouched `mortis-fetch`.

## 7. Phase 3A — `mortis weave` (Hybrid Pipelined Execution)

```
mortis upgrade [WEAVE_OPTIONS...] [ATOM|@SET ...]    # shorthand for weave -uDN @world
mortis weave [-a[=y|n]|-p|--dry-run] [-j N] [--fetch-jobs N] [--per-host N]
             [-l|--load-average F] [--keep-going[=y|n]] [--ignore-default-opts]
             [--json | --ndjson] [RESOLVE_OPTIONS...] [ATOM|@SET ...]
mortis -pvuDN [ATOM|@SET ...]                        # emerge shorthand -> weave
```

Phase 3A executes a `ResolvePlan`'s exported 5-class DAG (`PlannedAction.deps`)
by overlapping per-package concurrent fetching (`mortis-fetch`), bounded
parallel source builds (`BuildRunner`), and strictly serialized system
merges (`MergeProvider`) under a global merge mutex (inheriting
`EMERGE_DEFAULT_OPTS` from `make.conf`/env unless `--ignore-default-opts` is
set, while writing `qlop`-compatible `/var/log/emerge.log` via the optional
`EmergeLog` capability and rendering a zero-flicker DEC 2026 vertical-tree
TTY dashboard):

- **Cordis execution seams (`mortis-exec/src/seam.rs`)**:
  - `BuildRunner`: `pretend`, `build` (`ebuild <path> clean setup unpack
    prepare configure compile [test] install` — NEVER `ebuild merge`/`qmerge`),
    and `clean`. Upfront `pkg_pretend` runs only for ebuilds declaring
    `"pretend"` in `defined_phases`.
  - `MergeProvider`: `merge_ebuild` (from `${D}` + `build-info/`),
    `merge_binpkg`, `unmerge`, and `finalize_wave` (coalesced `env-update`,
    `ldconfig`, `@world` updates for non-oneshot targets, `elog` summary).
    Phase 3A ships a Portage 3.0.83 `dblink.merge()` helper for 100 %
    `metadata` `#format=1`, `CONFIG_PROTECT`, `preserved-libs`, and
    `collision-protect` fidelity; Phase 3B will swap in pure-Rust
    `mortis-merge` behind this same trait without changing the scheduler.
  - `ExecEventSink`: live progress events (`Pretend*`, `Fetch*`, `Build*`,
    `Barrier*`, `Merge*`, `UnmergeFinished`, `WaveSummary`).
- **4-gate OOM-proof admission (`admission.rs`)**:
  1. Linux PSI (`/proc/pressure/memory`, pausing when `some avg10 > 5.0` or
     `full avg10 > 2.0`; clean no-op if unavailable);
  2. Predictive `MemAvailable` + `PORTAGE_TMPDIR` `statvfs`/`tmpfs` headroom
     + `MEGA`-package serialization (max 1 concurrent `llvm`/`rust`/`gcc`/
     `chromium`/`firefox`/`webkit-gtk`/`qtwebengine`/`libreoffice` unless RAM
     explicitly covers both) + optional `--load-average`;
  3. Build-system-aware bounded `NINJAOPTS`, `CMAKE_BUILD_PARALLEL_LEVEL`,
     and `CARGO_BUILD_JOBS`, strictly honoring any user `-j` cap (never
     overriding `-j1` from `MAKEOPTS`/`NINJAOPTS`/`package.env`).
- **Pure-Rust Linux FIFO jobserver (`jobserver.rs`)**: `libc::mkfifo` in a
  private temp dir with `N - 1` tokens, `MAKEFLAGS="--jobserver-auth=fifo:..."`,
  and `SANDBOX_WRITE` whitelisting, cleaned up via RAII / `kernel::Journal`.
  Each `ebuild` subprocess runs in its own process group (`process_group(0)`)
  with a RAII `ProcessGroupGuard` so abort/cancellation terminates the entire
  child tree cleanly with zero orphans.
- **Pipelined scheduling & `merge-wait` drain barrier (`scheduler/`)**:
  - Source packages enter build as soon as their own distfiles verify and
    their `BDEPEND`/`DEPEND` are merged; binpkgs skip build and enter merge
    once fetched, signature-verified, and `IDEPEND`-satisfied.
  - For `@system` (`in_system`), core toolchains/runtimes, and `!!` hard
    blockers (`Build(new) → Uninstall(old) → Merge(new)`), the scheduler
    pauses new build admissions, drains `active_builds` to 0 (while allowing
    ready non-barrier merges to bypass the waiting barrier), merges serially,
    and resumes.
  - `SIGINT`/`SIGTERM` triggers graceful cancellation: stops new admissions,
    lets any in-flight merge complete atomically, terminates active builds,
    cleans FIFO/temp state, and returns a structured `ExecReport`.
  - `--dry-run` runs the exact same scheduler & barrier planner with zero
    network, subprocess, or filesystem mutations.

## 8. Dependency policy

- Minimal crates, `default-features = false`, only needed features; exact
  `=x.y.z` pins in root `[workspace.dependencies]`; workers request new deps
  from the architect.
- Pure Rust: `resolvo = "=0.13.0"` (`default-features = false`),
  `std::thread::scope` (no `rayon`), hand-written recursive-descent PMS
  parsers (no `winnow`), rustls + `ring` (no aws-lc/cmake), RustCrypto
  digests on the `digest 0.10` line shared with `pgp`, `pgp` (rpgp) behind
  `SignatureVerifier`, `lexopt` instead of clap derive, hand-written error
  enums (no `thiserror`), `libc::mkfifo` + `tokio` `process`/`signal` for
  Phase 3A (no extra external crates beyond `tokio`'s `signal-hook-registry`
  and `errno`). Transitive proc-macros come only from `serde`, `pgp`, and
  `resolvo` (`futures-macro`, `tracing-attributes`).
- Lockfile resolution is time-limited at the source: cargo 1.99 supports
  `--publish-time` on `generate-lockfile` as an unstable flag, enabled on the
  stable toolchain with `RUSTC_BOOTSTRAP=1` (resolution only, never
  compilation):

  ```sh
  RUSTC_BOOTSTRAP=1 cargo generate-lockfile -Zunstable-options \
      --publish-time <today-15d>T00:00:00Z
  ```

  `scripts/check-cooldown.py` re-verifies every locked version against the
  crates.io API (publish date and yank state, with transient retry) and fails
  on violations. Fallback for individual crates:
  `cargo update -p <crate> --precise <ver>`.
