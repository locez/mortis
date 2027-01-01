# mortis — Architecture

> **Visual Storyline Guides (Mermaid, 中文):** Start with [docs/architecture/README.md](architecture/README.md)
> for end-to-end visual walkthroughs of the 9-crate pipeline, solver, merge transactions, CLI boundaries, and anti-rot guardrails.

`mortis` is a standalone Gentoo Portage frontend in Rust built on a **hybrid**
architecture: pure-Rust configuration, metadata loading, CDCL SAT dependency
resolution, async prefetching, pipelined DAG execution, and native package
merging/VDB writing, paired with Portage's own `ebuild(1)` build phases
(`clean..install`, plus `package` when `FEATURES=buildpkg`/`buildsyspkg`
applies — never `ebuild merge`/`qmerge`) and persistent lifecycle hook
helper.

Every on-disk artifact remains 100% compatible with modern Portage so native
`emerge` can inspect, resume, or take over at any time. Companion references:
[docs/SEMANTICS.md](SEMANTICS.md) (canonical resolver & execution rule tables,
`RuleId`s, and Portage subsystem ownership map),
[docs/COMPATIBILITY.md](COMPATIBILITY.md) (user-facing compatibility guarantees,
default options, and §5 intentional rejections), [docs/HOOKS.md](HOOKS.md)
(external lifecycle hooks and `config-writer` wire protocol), and
[docs/DESIGN-V05.md](DESIGN-V05.md) (phased v0.5 anti-rot refactoring blueprint).

## 1. Crate DAG & Layer Boundaries

The workspace stays strictly at **9 crates** with dependencies flowing strictly
downward (`L0 -> L1 -> L2 -> L3 -> L4`). Crates within the same layer never
import each other (`mortis-fetch`, `mortis-solver`, and `mortis-merge` stay
decoupled at L2).

| Layer | Crate | Responsibility |
| --- | --- | --- |
| L0 | `mortis-kernel` | Domain-free Cordis primitives (`EffectPlan`, `Journal`, `Capabilities` + `Fiber` + `weave`, and compile-time HRTB-branded `DurableTx` / `LockScope` / `DirectLock` / `DirectCommitToken` typestate in `tx.rs`). Zero external deps. |
| L0 | `mortis-pms` | Pure-Rust PMS EAPI 0–9 grammar, AST, and version ordering (`Version`, `Cpv`, `Cpn`, `Slot`, `SlotDep`, `UseDep`, `DepAtom`, `PackagePattern`, `DepExpr`, `RequiredUseExpr`, `Keyword`, `IuseEntry`). Zero external deps. |
| L0 | `mortis-plan` | Versioned `serde` wire contract (`schema_version = 1`): `FetchManifest`, `FetchReport`, `ResolveRequest` (grouped into typed `SelectionPolicy`, `UpgradePolicy`, `BinpkgPolicy`, `GraphPolicy` `#[serde(flatten)]` sub-policies + nested `AutounmaskPolicy` with full `schema_version = 1` wire compatibility), `ResolvePlan`, `ConflictReport`, `ConfigChange`, `LicenseAlternative`, `DepcleanRequest`, `DepcleanPlan`, `ExecOptions`, `ExecReport`, `SyncReport` (incl. additive `SyncDiffSummary`, `SyncUpgradableEntry`, `SyncRemovedInstalled`), and lifecycle hook envelopes (`HookEvent`, `HookOnError`, `PreResolveRequest`, `ConfigWriterRequest`, `PostWeaveRequest`, `PostPruneRequest`, `PostDeselectRequest`, `HookResponse`); `PlanSource` & `Resolver` seams. |
| L1 | `mortis-store` | Portage on-disk readers & evaluators: cascading config/profiles, `repos.conf` sync settings (`load_sync_repos`), parallel `md5-cache` + `/var/cache/edb/dep` loader with columnar binary snapshots and targeted diff/hydration (`cache::{mod,scan,snapshot,diff,hydrate}`), parallel & single-package VDB reader (`vdb::{mod,owners}`), VDB `CONTENTS` parser & parallel reverse-owner lookup (`contents`), `profiles/use*.desc` reader (`use_desc`), `USE_ORDER` & visibility evaluator (`use_eval`), `layout.conf`, `Manifest`, `Packages`, streaming digests, OFD locks, GnuPG keybox/keyring, `SignatureVerifier` seam (`pgp`), `gpkg-1` verification, and lifecycle hooks discovery, root security checks, and pure-Rust `watch`/`stamp` fast-path (`hooks/`). |
| L2 | `mortis-fetch` | Async concurrent HTTP/1.1 + `rustls` (`ring`) prefetcher: `Transport` & `EventSink` seams, keyed `FetchEffect` planning, mirror `layout.conf` cache, per-host AIMD limiter, `Range` resume, strong-ETag chunking, crash-safe atomic landing. |
| L2 | `mortis-solver` | Pure-Rust `resolvo` CDCL SAT solver (Stage A), modern Portage package/binpkg exclude/include/live filter matcher (`provider::exclude`, shared with `depclean`), 5-class DAG & VDB-relaxed Tarjan SCC scheduler with USE-flag AST & binpkg build-cycle diagnostics (Stage B, `dag/graph.rs`), multi-gap structured `--autounmask-write` conflict analysis & Mixed UNSAT fixability guards (`conflict/`), warm `PortageConfig` reload (`Engine::reload_config`), VDB-only `depclean` & `why`, parallel full-repo `why_all` & USE-evaluated `deps_tree`, UX diagnostics (`skipped_updates`, `rebuild_causes`), and `NativePlanSource` (`impl PlanSource`). |
| L2 | `mortis-merge` | Pure-Rust package merge & unmerge engine: `.gpkg.tar` pure-Rust decompression (`zstd`/`xz`/`bz2`/`gz`) & PAX/xattr/ownership tar extraction (legacy `.tbz2`/xpak transparently delegated to Portage), `CONFIG_PROTECT`/`confmem`, merged-usr collision protection, ELF `PT_DYNAMIC` & `preserved_libs_registry`, VDB `#format=1` writer, modern Portage `/var/cache/edb/mtimedb` JSON reader/writer (`mtimedb`), and `LifecycleHook` seam. |
| L3 | `mortis-exec` | Hybrid pipelined execution scheduler: `BuildRunner`, `MergeProvider` (`NativeMergeProvider` default using slim `merge_helper.py` + pure-Rust `phase_env.rs` `environment.bz2` staging, and cold-path `PortageMergeProvider` daemon running `portage_merge_fallback.py`), `ActionFetcher`, and `ExecEventSink` seams; 4-gate admission controller; Linux FIFO jobserver; `ProcessGroupGuard`; `merge-wait` drain barrier; structured `FinalizeOutcome` (`recorded_world`, `deselected_world`) -> `ExecReport`; `EmergeLog`; re-exports `mortis_merge::mtimedb` (`mortis_exec::mtimedb`). |
| L4 | `mortis` | `mortis` binary (`upgrade`, `weave`, `prune`, `resolve`, `replay`, `fetch`, `sync`, `search`, `why`, `deps`, `show`, `files`, `belongs`, `use`, `doctor`, `--deselect`, `completions`, top-level emerge/eix shorthands): `lexopt` CLI unified under `flag_defs.rs` + `flag_spec.rs` + `flag_apply.rs` + `flag_tables.rs` + `flag_help.rs` driving `args*.rs`, idempotent `EMERGE_DEFAULT_OPTS` inheritance (`default_opts.rs`), `mtimedb["myopts"]` persistence (`resume_opts.rs`), and dynamic shell completions (`completions/`); query & diagnostic commands (`query.rs`, `query_why.rs`, `query_show.rs`, `query_card.rs`, `cmd_deps.rs`, `cmd_files.rs`, `cmd_use.rs`, `cmd_doctor.rs`, `doctor_checks.rs`), lifecycle hook executor / built-in `zz-mortis` config writer / bounded `--autounmask-write` loop (`hook_exec/`), parallel repository sync engine, post-sync snapshot diff & `repo.postsync.d` / `postsync.d` runner (`sync/`), `--resume`/`--skipfirst` recovery (`resume.rs`), `--merge=native\|portage`, Portage probe (`PlanSource`), Cordis `weave` wiring, `-pv` flat & `-t`/`--tree` plan renderers (`resolve_out.rs`, `resolve_tree.rs`, `prompt.rs`), zero-flicker DEC 2026 live TTY dashboards. |

```mermaid
flowchart TD
    cli["mortis (L4 bin)"]
    exec["mortis-exec (L3)"]
    fetch["mortis-fetch (L2)"]
    solver["mortis-solver (L2)"]
    merge["mortis-merge (L2)"]
    store["mortis-store (L1)"]
    kernel["mortis-kernel (L0)"]
    pms["mortis-pms (L0)"]
    plan["mortis-plan (L0)"]

    cli --> exec
    cli --> fetch
    cli --> solver
    cli --> merge
    cli --> store
    cli --> plan
    cli --> pms
    cli --> kernel

    exec --> fetch
    exec --> solver
    exec --> merge
    exec --> store
    exec --> plan
    exec --> pms
    exec --> kernel

    fetch --> store
    fetch --> plan
    fetch --> kernel

    solver --> store
    solver --> plan
    solver --> pms
    solver --> kernel

    merge --> store
    merge --> plan
    merge --> pms
    merge --> kernel

    store --> pms
    store --> plan
```

## 2. Cordis Primitives & Seams

`mortis-kernel` keeps orchestration modular, testable, and free of hidden
global state using five domain-free primitives (pre-I/O spatial planning,
ephemeral LIFO cleanup, CLI DI wiring, compile-time two-phase persistence
transaction typestate in `tx.rs` enforcing `mortis-merge`'s lock hierarchy,
direct-lock commit-before-unlock, and unlocked hook invariants, plus boundary
seams — see
[docs/SEMANTICS.md](SEMANTICS.md#1-end-to-end-spatiotemporal-pipeline--transaction-boundary)
and [docs/DESIGN-V05.md](DESIGN-V05.md)):

| Primitive | Kernel API | Role in `mortis` |
| --- | --- | --- |
| Keyed typed effects | `Effect`, `EffectKey`, `EffectPlan::insert` | Canonical key-ordered pre-I/O deduplication and collision detection shared verbatim by `--dry-run` and real execution. Identical effects absorb metadata (e.g. unioning distfile owners); conflicting content on the same key fails fast with `EffectCollision` before any I/O (`mortis-fetch`, `mortis-solver`'s `FetchPlanner`, and `mortis-exec`'s `plan_dag`). |
| Ephemeral revertible cleanup | `Journal::{record, commit, rollback}` | LIFO undo on failure for non-durable resources: restores a set-aside destination file in `mortis-fetch` if no verified replacement lands, unlinks temporary staging files in `mortis-merge`, and cleans up the temporary Linux FIFO jobserver pipe in `mortis-exec` on drop or abort. |
| Compile-time two-phase persistence | `DurableTx`, `LockScope`, `RankedLock`, `DirectLock`, `DirectCommitToken` (`tx.rs`) | Invariant HRTB `'s`-branded repeatable unlocked/locked windows enforcing strict monotonic lock ordering (`CONFMEM(1) -> PLIB(2) -> VDB(3)`), non-escaping guards, unlocked external hooks (`run_hook`), and `DirectCommitToken`-gated atomic rename immediately before direct-lock release across `mortis-merge/src/{transaction,transaction_unmerge,preserved,protect,elf/registry}.rs`. |
| Reactive coeffects | `Capabilities::{provide, inject, optional}`, `CapId`, `Fiber`, `weave` | Typed `TypeId` capability context wired by fibers in `mortis/src/wiring.rs` in deterministic, input-order-independent provider-first order (rejecting missing required providers, duplicates, and cycles up front). Optional capabilities degrade cleanly when absent (`SignatureVerifier`, `EventSink`, `ExecEventSink`, `EmergeLog`, `ActionFetcher`, `WorldTargets`). |
| Three-role seams | Boundary traits | `PlanSource` (`NativePlanSource` / Portage probe / JSON file), `Resolver` (`mortis-solver::Engine` / mock), `Transport` (`HttpTransport` / mock), `SignatureVerifier` (`PgpVerifier` / mock), `EventSink` & `ExecEventSink` (TTY / plain / NDJSON / silent), `BuildRunner` & `MergeProvider` (`NativeMergeProvider` / `PortageMergeProvider` / mocks), `LifecycleHook` (slim persistent `merge_helper.py` `run-phase` + pure-Rust `phase_env.rs` / `NoopLifecycleHook`), `HostProbe` (`/proc` + `statvfs` / mock). |

## 3. Modern Portage On-Disk Compatibility Contracts

All disk formats and lookup precedence rules mirror modern Portage:

- **Configuration & cascading profiles (`mortis-store/src/config/`)**:
  Loads `make.globals`, `repos.conf` (including `auto-sync`, `sync-type`,
  `sync-uri`, `sync-depth`/`clone-depth`, `sync-git-verify-commit-signature`,
  `sync-openpgp-key-path`, `sync-rsync-verify-metamanifest`,
  `sync-rsync-extra-opts`, `sync-git-clone-extra-opts`,
  `sync-git-pull-extra-opts`, and `sync-user`, plus `load_sync_repos` retaining
  missing `location` directories for initial clones and repo completions),
  `metadata/layout.conf`, `binrepos.conf` + `PORTAGE_BINHOST` (tri-state
  `verify-signature: Option<bool>`, without inheriting `[DEFAULT]` onto
  `PORTAGE_BINHOST`), and `make.conf` (shell quotes, comments, line
  continuations, `${VAR}` expansion, `source`, with `USE` isolated from
  `defaults_scope` so child profile `-*` resets never leak into `make.conf`).
  Walks recursive `make.profile` `parent` DAGs (relative and cross-repo
  `repo:relpath` parents, diamond deduplication, EAPI 7+ bare `@profile` atoms,
  `/etc/portage/profile`), `/etc/portage/{package.*,env,mirrors,sets,sets.conf}`,
  `profiles/{license_groups,thirdpartymirrors}`, and sets (`@system`,
  `@profile`, `@selected`, `@world`, `@installed`, `@preserved-rebuild`).
  Honors `--config-root`, `--root`, repeatable `--repo-override <name>=<path>`,
  `PORTAGE_CONFIGROOT`/`ROOT` env fallbacks, and idempotent
  `EMERGE_DEFAULT_OPTS` replay (disabled by `--ignore-default-opts`).
- **Lifecycle hook manifests, security & `watch`/`stamp` fast-path (`mortis-store/src/hooks/`)**:
  Discovers `<config_root>/etc/mortis/hooks.d/*.conf` in strict byte-wise
  lexicographic order using an existence-first `lstat` check (`ENOENT`/`ENOTDIR`
  is a silent no-op without inspecting ancestors), parses strict `[hook]` INI
  manifests (`manifest.rs`), enforces root (`euid == 0`) ancestor/symlink-chain,
  `O_RDONLY | O_CLOEXEC | O_NOFOLLOW` + `fstat`, executable-bit, and `O_NOFOLLOW`
  stamp checks (`security.rs`), and evaluates the cycle-safe (`(st_dev, st_ino)`),
  VCS-skipping, `4,096`-entry-capped `watch`/`stamp` `mtime` fast-path with
  race-free pre-spawn `T_watch` auto-managed stamps under
  `<config_root>/var/cache/mortis/hooks/<name>.stamp` (`watch.rs`; see
  [docs/HOOKS.md](HOOKS.md)).
- **Parallel repository cache, columnar binary snapshots & targeted diffing (`cache/{mod,scan,snapshot,diff,hydrate}.rs`)**:
  Uses `std::thread::scope` to read `<repo>/metadata/md5-cache/<cat>/<pf>`
  when present, persisting a columnar binary hot/cold chunked snapshot for
  fast summary queries (`load_repos_summary` reads hot metadata chunks only)
  and parallel full decodes (`load_repos`). `cache::diff` provides strictly
  read-only pre-sync baseline reads (`load_repos_cached_summary`), targeted
  TOC binary-search hydration (`load_repos_for_cpns`, used by `search` `< 5`
  auto-expand cards without scanning all ebuilds), and deterministic
  `diff_repo_indexes` (`RepoTreeDiff`) for post-sync summaries. For overlays
  without an in-tree `metadata/md5-cache`, falls back seamlessly to
  `<root>/var/cache/edb/dep/<repo_location_rel>/<cat>/<pf>` (identical
  `KEY=VALUE` format) while verifying the corresponding `.ebuild` still exists
  on disk so deleted overlay ebuilds never resurrect as ghosts.
- **Parallel & single-package VDB reader, `CONTENTS` owners & USE descriptions (`vdb/{mod,owners}.rs`, `contents.rs`, `use_desc.rs`)**:
  `vdb` uses `std::thread::scope` to read `<root>/var/db/pkg/<cat>/<pf>/metadata`
  (`#format=1` + exact `#dir_mtime=<ns>`) in a single read when fresh, falling
  back automatically to individual VDB files when absent or stale, while also
  reading non-consolidated files (`IUSE_EFFECTIVE`, `SIZE`, `BINPKGMD5`),
  skipping `-MERGING-*` directories, and exposing shallow name scans
  (`load_vdb_names`) plus targeted single-package reads (`load_vdb_pkg`).
  `contents` parses Portage `CONTENTS` records (`dir`/`obj`/`sym`) and
  executes parallel reverse-owner queries (`find_file_owners`) sharing
  merged-usr alias resolution (`OwnerAliases` / `MERGED_USR_DIRS`) with
  `vdb/owners.rs` for `mortis files` and `mortis belongs`. `use_desc` loads
  `profiles/{use.desc,use.local.desc,desc/*.desc}` (`UseDescIndex`) for
  `mortis use` and `mortis show -v`.
- **Distfiles, mirrors & advisory locks (`layout.rs`, `lock.rs`, `mortis-fetch`)**:
  Local `DISTDIR` is always flat; distfiles stream into
  `DISTDIR/<file>.__download__` under `DISTDIR/.<file>.portage_lockfile`, and
  binpkgs into `<dest>.partial` under `.<dest-name>.partial.portage_lockfile`.
  Lock files use `0660` (`chgrp portage` when root), Linux OFD `fcntl` locks
  (which conflict across processes with Portage's classic `fcntl.lockf`), and
  unlink-on-release. Mirror paths follow each mirror's `distfiles/layout.conf`
  (`flat`, `filename-hash`, `content-hash` with `url_quote`), trying
  `local_mirrors` (`/etc/portage/mirrors` `local`, always allowed) before
  `GENTOO_MIRRORS` (skipped under `RESTRICT=mirror`/`fetch`) and `uris`
  (ordered before mirrors under `RESTRICT=primaryuri`; EAPI 8 `fetch+`/`mirror+`
  overrides honored).
- **Binary packages & pure-Rust OpenPGP (`packages.rs`, `keyring.rs`, `signature.rs`, `gpkg.rs`)**:
  Reads `$PKGDIR/Packages` and remote binhost caches from
  `<root>/var/cache/edb/binhost/<host>/<url_path_trimmed>/Packages` (falling
  back to `<location>/Packages`). Reads trusted public keys from GnuPG
  `pubring.kbx` (keybox blob type 2, stripping embedded GnuPG `Packet::Trust`
  packets so signing subkeys are preserved by `pgp`) with legacy
  `pubring.gpg` fallback. Verifies `gpkg-1` outer ustar/GNU/PAX containers via
  inline clearsigned `Manifest` + single-pass streaming per-member `.sig` and
  `MultiHasher` size+digest checks, returning typed `StoreError::Unsigned` when
  valid but unsigned so `SignaturePolicy::{Ignore, IfPresent, Required}` stays
  cleanly separated from container parsing. Landed binpkgs synchronize file
  `mtime` to remote `_mtime_` and register `$PKGDIR` packages via Portage's
  `bintree.inject()` for `FEATURES=pkgdir-index-trusted`.
- **Resume state (`mortis-merge/src/mtimedb.rs`, re-exported via `mortis_exec::mtimedb`)**:
  Reads and atomically writes `<EROOT>/var/cache/edb/mtimedb` (dot-prefixed
  temp file + `sync_all` + `0644` + best-effort `portage` `fchown` + `rename`)
  in modern Portage's exact tab-indented, sorted-key JSON format, preserving
  non-resume top-level keys (`info`, `ldpath`, `starttime`, `updates`,
  `version`), validating `EROOT`-normalized `[pkg_type, root, cpv, action]`
  `mergelist` 4-tuples, `favorites`, `myopts`, and `binpkgs`, rotating
  `resume` -> `resume_backup` on new transactions, pruning merged packages live
  (`mark_merged`), and promoting failed packages to index 0
  (`promote_failed_first`) for bidirectional `mortis`/`emerge` `--resume` and
  `--skipfirst` interoperability.
- **Observability (`mortis-exec/src/emerge_log.rs`)**:
  Appends Portage-exact entries to `<ROOT>/var/log/emerge.log` (or
  `EMERGE_LOG_DIR`) using lazy file opening, `File::lock()`, and `0660` +
  `portage` group ownership, verified for full `qlop` (`-l`, `-m`, `-u`, `-t`)
  compatibility.

## 4. PMS & `resolvo` SAT Solver Invariants (`mortis-solver`)

Dependency resolution runs in two stages: **Stage A** (`resolvo` lazy CDCL
solving) and **Stage B** (5-class DAG ordering & cycle breaking), governed by
the canonical rule tables in [docs/SEMANTICS.md](SEMANTICS.md) and enforcing
five PMS invariants unconditionally:

1. **Fixed USE, upfront visibility filtering & deferred post-selection `REQUIRED_USE` (`provider/candidates.rs`, `provider/exclude.rs`, `provider/solve.rs`)**:
   USE flags are never free SAT variables. Effective USE per candidate is
   precomputed via exact PMS `USE_ORDER` (`package.env` applied before
   `package.use`, process `env` overriding both), dynamic `USE_EXPAND*`, and
   normalized `IUSE_EFFECTIVE`. Candidates failing `package.mask`/`unmask`,
   `ACCEPT_KEYWORDS` (`#`/`*`/`~` status), `ACCEPT_LICENSE` (`@GROUP`
   expansion), `ACCEPT_PROPERTIES`/`ACCEPT_RESTRICT`, `CHOST`, metadata syntax
   (including malformed `REQUIRED_USE`), `--binpkg-respect-use` (matching
   Portage `"auto"` semantics so mismatched GPKGs never pull unintended trees),
   or CLI package/binpkg filters (`provider/exclude.rs`: `FilterPattern` /
   `ResolveFilters`, handling `--exclude`, `--usepkg-{exclude,include}`,
   `--getbinpkg-{exclude,include}`, and `--usepkg-exclude-live` with upfront
   `validate_resolve_filters`, exact-overlap cancellation, VDB exemption, and
   `ExclusionTag::{CliExclude, BinpkgExcluded}`) are recorded in
   `Candidates::excluded` with structured `ExclusionTag` so `resolvo::Conflict`
   translates directly into actionable `ConflictReport` trees (treating CLI
   exclusions as unfixable under `--autounmask-write`). By contrast, runtime
   `REQUIRED_USE` satisfaction on source ebuilds is **deferred until after
   package selection and `|| ( ... )` choices settle** (`provider/solve.rs` ->
   `conflict/required_use.rs`), matching Portage so a failing `REQUIRED_USE`
   never silently downgrades versions or distorts disjunction choices.
2. **`NameId = (Cpn, Slot)` & multi-variant `SolvableId`**:
   Solvable names are keyed by `(cat/pkg, SLOT)` with `allow_multiple = false`,
   allowing multi-slot packages (`python:3.12` + `3.13`, `gcc:14` + `15`,
   `llvm:18` + `19`) to coexist while keeping intra-slot versions mutually
   exclusive. Unslotted dependencies matching multiple slots encode as
   `Requirement::Union`. Distinct `SolvableId` variants represent `Vdb(cpv)`,
   `Binpkg(cpv, build_id)`, and `Ebuild(cpv, repo)`. Orphaned VDB packages
   have only `Vdb`. `Ebuild` requires all 5 dep classes (honoring
   `--with-bdeps`); `Binpkg` requires **`IDEPEND + RDEPEND + PDEPEND`** (never
   dropping `IDEPEND`). Sub-slot `:=` rebuilds emerge naturally from bound VDB
   `RDEPEND`, with bounded VDB-pin re-solving pruning transitive deps of any
   reverted speculative rebuild.
3. **Asymmetric nested `|| ( ( a b ) c )` groups**:
   Encoded via synthetic `AnyOfGroup` `NameId`s whose branch solvables are
   ranked in Portage preference order (VDB > targeted > binpkg when `-k`/`-g`
   > viable > strict leftmost) with top branch `favored` plus a bounded
   post-solve tightening pass against CDCL VSIDS drift. Stage B consumes only
   Stage A's chosen branch dependencies.
4. **Soft `!` vs hard `!!` blockers & optional non-root VDB**:
   Blockers encode through `KnownDependencies::constrains` with self-block
   exemption (`!<cat/A-2` never blocks `A-2`). Non-root VDB packages remain
   favored/optional rather than hard SAT roots so obsolete blocked packages
   uninstall cleanly. Stage B also scans installed VDB runtime blockers
   against newly merged packages (Portage bug #128809).
5. **Stage B 5-class DAG, VDB-relaxed Tarjan SCC, cycle diagnostics & `FetchPlanner` (`dag/graph.rs`)**:
   Builds a typed graph (`BDEPEND`, `DEPEND`, `IDEPEND`, `RDEPEND`, `PDEPEND`,
   `HardBlocker`, `SoftBlocker`), relaxes edges already satisfied by installed
   VDB (respecting `:=` sub-slot changes), and breaks remaining Tarjan SCCs in
   tiered order (`PDEPEND`/`SoftBlocker` first, then `RDEPEND`). When an
   unbreakable `BDEPEND`/`DEPEND`/`IDEPEND`/`HardBlocker` cycle remains,
   `dag/graph.rs` emits `ConflictReason::Cycle`, parses each strict edge's PMS
   dependency AST to annotate active `USE="..."` guards, graph-verifies
   candidate single-flag USE toggles against `IUSE`/forced/masked flags,
   `REQUIRED_USE`, `LICENSE`, incoming USE constraints, and simulated SCC
   re-evaluation for copy-pasteable `USE="..." mortis weave -1 <cpn>` hints,
   and checks available local/remote binpkgs that drop build-time edges to
   suggest `-k`/`-g` bootstrapping. Exports strictly acyclic `PlannedDep`
   indices (`target_index < action_index`), `skipped_updates`, `rebuild_causes`,
   and `USE_EXPAND`/`USE_EXPAND_HIDDEN` metadata. `NativePlanSource`
   (`FetchPlanner`) turns `(SolverData, ResolvePlan)` directly into a
   `FetchManifest` without re-solving.
6. **Structured conflict analysis & warm config reload (`conflict/`, `Engine::reload_config`)**:
   Translates `resolvo::Conflict` graphs into structured `ConflictReport`
   diagnostics with single-pass multi-gap extraction across `Masked`, `Keyword`,
   `License`, and `RequiredUse` (`gaps.rs`), deterministic `|| ( LicA LicB )`
   license disjunction branch selection (`license.rs`), conjunctive vs.
   disjunctive `AnyOf` Mixed UNSAT fixability evaluation (`fixability.rs`), and
   cross-atom USE contradiction checks (`checks.rs`) feeding
   `ConflictReport::config_changes` and `config_fixes` (targeting `zz-mortis`).
   Between `--autounmask-write` rounds, `Engine::reload_config` reloads only
   `PortageConfig` while keeping `RepoIndex`, `VdbIndex`, and `BinpkgIndex`
   warm in memory.
7. **Dependency query engines (`why.rs`, `why_all.rs`, `deps_tree.rs`)**:
   VDB-only `why` traces installed reverse dependencies back to
   `@world`/`@system`/`@profile`; `why_all` scans all repository (and VDB-only)
   ebuilds in parallel via `std::thread::scope` with a raw-substring pre-filter
   before AST parsing, preserving active `flag?`/`!flag?` USE guards; and
   `deps_tree` expands USE-evaluated forward dependency trees (`UseEvaluator`),
   preferring installed VDB packages, handling `|| ( )` disjunctions, guarding
   cycles/diamonds, and honoring `--depth` and `--with-bdeps`.

## 5. Hybrid Execution Architecture (`mortis-exec`)

`mortis-exec` executes the solved 5-class DAG by overlapping per-package
fetching, bounded parallel source builds, and strictly serialized merges:

- **Upfront `pkg_pretend` & delegated source builds (`portage_runner.rs`)**:
  Batches `pkg_pretend` exclusively for ebuilds declaring `"pretend"` in
  `defined_phases`. Source builds invoke only
  `ebuild <path> clean setup unpack prepare configure compile [test] install [package]`
  (appending `package` — or running a split `package` phase when
  `PKG_INSTALL_MASK` / `FEATURES=packdebug` applies — whenever
  `FEATURES=buildpkg` or `buildsyspkg` on `@system` is active; never
  `ebuild merge` or `qmerge`), capturing per-package logs, scanning the last
  `FAILURE_LOG_TAIL_LINES = 40` lines internally for failure headlines, and
  printing log paths plus the last `LOG_TAIL_LINES = 25` lines on failure in
  `weave_out.rs` via bounded UTF-8-lossy tail reads.
- **Process-group isolation (`ProcessGroupGuard`)**:
  Every `ebuild` subprocess (plus `cp` and `tar` helpers during split
  `package` / `packdebug` staging) runs in its own process group
  (`process_group(0)`). On cancellation (`SIGINT`/`SIGTERM`), build failure, or
  `--keep-going` abort, `ProcessGroupGuard` immediately sends `SIGKILL` to the
  entire process group (`kill(-pgid, SIGKILL)`) on drop so no orphan
  `sandbox`/`cargo`/`ninja`/`gcc` trees survive.
- **4-gate OOM-proof admission & FIFO jobserver (`admission/`, `jobserver.rs`)**:
  1. **PSI**: Reads `/proc/pressure/memory` and pauses new build admissions
     when `some avg10 > 5.0` or `full avg10 > 2.0` (clean no-op if
     unreadable).
  2. **Predictive RAM, `tmpfs` & `MEGA` class**: Combines `/proc/meminfo`
     (`MemAvailable`), `statvfs` + `/proc/mounts` `tmpfs` deduction for
     `PORTAGE_TMPDIR`, `CHECKREQS_MEMORY`, optional `--load-average`, and
     serialization of `MEGA`-class builds (`llvm`, `rust`, `gcc`, `chromium`,
     `firefox`, `webkit-gtk`, `qtwebengine`, `libreoffice`) unless RAM
     explicitly covers concurrent headroom.
  3. **Build-system-aware parallelism**: Sets bounded `NINJAOPTS`,
     `CMAKE_BUILD_PARALLEL_LEVEL`, and `CARGO_BUILD_JOBS` while strictly
     respecting existing user `-j` caps (never overriding `-j1` from
     `MAKEOPTS`/`NINJAOPTS`/`package.env`).
  4. **Pure-Rust Linux FIFO jobserver**: Creates a private `libc::mkfifo`
     with `N - 1` tokens, exports `MAKEFLAGS="--jobserver-auth=fifo:<path>"`,
     whitelists the FIFO path in `SANDBOX_WRITE`, avoids `-j1` double-counting
     for jobserver-managed builds, and cleans up via RAII + `Journal`.
- **`merge-wait` drain barrier & non-barrier bypass (`scheduler/`)**:
  A full drain to `active_builds == 0` triggers strictly for `@system`
  (`in_system`), core toolchains/runtimes, and `!!` hard blockers
  (`Build(new) -> Uninstall(old) -> Merge(new)`). Ordinary packages merge
  under the global merge mutex without stalling unrelated sibling builds, and
  ready non-barrier merges bypass a waiting barrier while slow builds finish
  draining.
- **Serialized `MergeProvider` (`mortis-merge` default, slim `merge_helper.py` hook bridge & cold-path `portage_merge_fallback.py`)**:
  - **Native pure-Rust merge (`NativeMergeProvider`, default `--merge=native`)**:
    Executes the entire merge/unmerge hot path in pure Rust via `mortis-merge`:
    pure-Rust/bundled `.gpkg.tar` decompression (`zstd`, `lzma-rust2` with BCJ
    filters, `bzip2`/`libbz2-rs-sys`, `flate2`/`zlib-rs`, with transparent
    Portage fallback for legacy `.tbz2`/xpak),
    tar/PAX extraction resolving `uid`/`gid`/`uname`/`gname`
    with `lchown` strictly before `chmod` (preserving SUID/SGID safely and
    degrading cleanly on `EPERM`/`EINVAL` in Linux user namespaces), two-pass
    symlink merging, intra-package hardlinks, `xattr` copying, 3-way MD5
    `CONFIG_PROTECT` + `CONFIG_PROTECT_MASK` + `var/lib/portage/config`
    (`confmem`) + `._cfgNNNN_` deduplication, merged-usr parent-inode
    (`(st_dev, st_ino, basename)`) collision & unmerge reconciliation, pure-Rust
    ELF32/ELF64 `PT_DYNAMIC` `NEEDED.ELF.2` & `ld.so.conf`/`DT_RUNPATH`
    `preserved_libs_registry` tracking (preserving SONAME-only symlinks,
    recording preserved entries under the upgraded package's VDB `CONTENTS` and
    new `COUNTER`, and pruning unused libs), and modern Portage VDB staging
    (preserving `build-info/SIZE`, writing individual files + `#format=1`
    `metadata` stamped with `#dir_mtime` after the final directory write).
    Ebuild bash hooks (`pkg_setup`/`pkg_preinst`/`pkg_postinst`/`pkg_prerm`/
    `pkg_postrm`) are skipped completely when absent from `DEFINED_PHASES`
    (>50% of packages); when required, pure-Rust `phase_env.rs` stages an
    isolated `PORTAGE_BUILDDIR` and extracts `environment.bz2` with bounded
    `bzip2` + `O_NOFOLLOW` checks and RAII cleanup, then dispatches through the
    warm slim `merge_helper.py` daemon (`run-phase`, `elog-process`,
    `env-update`) behind the `LifecycleHook` seam.
  - **Portage daemon fallback (`PortageMergeProvider`, `--merge=portage`)**:
    Loads the dedicated cold-path `portage_merge_fallback.py` daemon on demand
    (only for `--merge=portage`, legacy `.tbz2`/xpak, or
    `FEATURES=unmerge-backup`/`downgrade-backup`) over the same hardened
    `MergeWorker` (single `portage` import, cached `bintree`, binary-safe
    bounded stderr ring buffer, `process_group(0)` isolation, clean `quit` on
    `finalize_wave`, transparent respawn on crash), serving both as the opt-in
    Portage backend and as the differential test oracle.
  - **Graceful shutdown & structured finalization**: On `SIGINT`/`SIGTERM`, new
    admissions stop, any in-flight merge finishes atomically, active build
    process groups are terminated, and `finalize_wave()` (`env-update`,
    `ldconfig`, `@world`, preserved-libs & `CONFIG_PROTECT` notices) still runs
    whenever at least one package merged. `FinalizeOutcome` populates structured
    `recorded_world` and `deselected_world` fields directly onto `ExecReport`
    so `post-weave` and `post-prune` hooks consume exact `@world` mutations
    without parsing human notice strings.
- **Resume persistence & `--skipfirst` recovery (`mortis_exec::mtimedb`, `mortis/src/resume.rs`)**:
  New `weave`/`upgrade` transactions rotate any existing `mtimedb["resume"]`
  into `resume_backup` and persist the ordered merge list; `mergelist` is
  updated live after each merged package (synergizing cleanly with
  `--keep-going`), and failed packages are promoted to index 0 under parallel
  builds so `mortis --resume --skipfirst` skips the failing package and safely
  cascades over its dependents while staying interoperable with
  `emerge --resume`.
- **Lifecycle hook runner, built-in `zz-mortis` writer & bounded `--autounmask-write` loop (`mortis/src/hook_exec/`)**:
  Executes hooks directly via `execve` with `cwd = /`, dedicated process groups
  (`process_group(0)`), concurrent `stdin`/`stdout`/`stderr` pipe threads
  (`EPIPE`-tolerant `stdin`, `1 MiB` `stdout` cap, `64 KiB` `stderr` capture +
  full drain), wall-clock timeouts (`SIGTERM` -> 2 s grace -> `SIGKILL`), and
  external `SIGINT`/`SIGTERM` process-group forwarding (`130`/`143`). Dispatches
  `pre-resolve` (including cold-start config recovery and idempotent
  `EMERGE_DEFAULT_OPTS` replay), `config-writer` (or the dot-staged,
  final-state-deduplicating built-in `zz-mortis` fallback writer preserving
  flat-file and symlink layouts), and `post-weave`/`post-prune`/`post-deselect`
  events. Orchestrates bounded `--autounmask-write` re-solving up to
  `MAX_AUTOUNMASK_ROUNDS = 8` with stagnation detection and warm index reuse
  (see [docs/HOOKS.md](HOOKS.md)).
- **Parallel repository sync engine & post-sync diff (`mortis/src/sync/`)**:
  Synchronizes configured `repos.conf` repositories concurrently under a
  `tokio::sync::Semaphore` (`-j` default `4`, bare = CPUs) with deterministic
  result ordering, active process-group cancellation on `SIGINT`/`SIGTERM`,
  native `git` (`clone`/`fetch`/`merge --ff-only`, safe shallow/detached graft
  reset, `sync-user`, ephemeral `GNUPGHOME` + `git verify-commit`) and direct
  `rsync` (`--stats` parsing + `gemato verify` fallback) backends, concurrent
  per-repository `emaint sync -r <repo>` delegation (for verified rsync when
  `emaint` is available and non-git/rsync backends), Portage per-repo
  `/etc/portage/repo.postsync.d/*` and global `/etc/portage/postsync.d/*`
  execution (`postsync.rs`), in-memory
  pre/post repository snapshot diffing (`diff.rs`: upgradable installed
  packages, removed-while-installed warnings, tree delta, additive
  `SyncReport::diff`), and a synchronized live TTY sync dashboard (`dash.rs`).
- **Query, plan-tree, file-ownership, USE lookup & doctor commands (`mortis/src/`)**:
  `query.rs`, `query_show.rs`, and `query_card.rs` power `search` (`< 5` hit
  auto-expansion via `load_repos_for_cpns`, rich filters) and `show` (`-v` USE
  descriptions via `UseDescIndex`). `query_why.rs` handles both VDB-only `why`
  and parallel full-repository `why -a`/`--all` (`mortis_solver::why_all`);
  `cmd_deps.rs` renders USE-evaluated forward dependency trees
  (`mortis_solver::deps_tree`); `resolve_tree.rs` provides the
  single-source-of-truth `-t`/`--tree` indented plan renderer shared by
  `resolve_out.rs` and the interactive `--ask` `t` toggle in `prompt.rs`; and
  `flag_defs.rs` + `flag_spec.rs` + `flag_apply.rs` + `flag_tables.rs` form the
  single source of truth for CLI flag metadata, typed `ResolveRequest` lenses,
  and `myopts` persistence driving `args_solver.rs`, `default_opts.rs`,
  `resume_opts.rs`, `flag_help.rs`, and `completions/`. `cmd_files.rs`
  implements VDB-only `files` and parallel merged-usr `belongs` via
  `mortis_store::contents`; `cmd_use.rs` implements `use` via
  `mortis_store::use_desc`; and `cmd_doctor.rs` + `doctor_checks.rs` implement
  read-only `doctor` audits combining `mortis-store` (`config`, `cache`, `vdb`,
  `use_eval`) with `mortis-merge::finalize`
  (`read_preserved_libs_summary_in_root`, `find_cfg_updates_in_root`).
- **Live TTY dashboards (`mortis/src/weave_dash.rs`, `mortis/src/sync/dash.rs`)**:
  Render vertical-tree status displays (`Progress`, `Fetch`, `Build`, `Merge`
  for `weave`/`prune`; active repo stages for `sync`) wrapped in single-buffer
  DEC Synchronized Output (`\x1b[?2026h`..`\x1b[?2026l`) with `TIOCGWINSZ`
  width clipping, cursor hide/restore, and live barrier drain counts.

## 6. Wire Contract (`mortis-plan`, `schema_version = 1`)

All machine-readable JSON contracts (`FetchManifest`, `FetchReport`,
`ResolveRequest`, `ResolvePlan`, `ConflictReport`, `ConfigChange`,
`DepcleanRequest`, `DepcleanPlan`, `ExecOptions`, `ExecReport`, `SyncReport`,
and the lifecycle hook request/response envelopes specified in
[docs/HOOKS.md](HOOKS.md)) carry `schema_version = 1`, use `snake_case` (or
`kebab-case` for `HookEvent`/`HookOnError`) enum variants, and mark additive
optional fields `#[serde(default)]` for forward compatibility. Breaking changes
increment `SCHEMA_VERSION` / `HOOK_SCHEMA_VERSION`.

## 7. Portage Parity & CI

Compatibility with live Gentoo Portage upgrades and static release artifacts is
enforced continuously by three GitHub Actions workflows and stdlib-only Python
harnesses (`scripts/portage-parity.py`, `scripts/release-smoke.py`):

- **`.github/workflows/ci.yml`** (`push` to `main` & `pull_request` on
  `ubuntu-latest`): runs `cargo fmt --all --check`, `cargo clippy --workspace
  --all-targets --locked -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc
  --workspace --no-deps --locked`, `cargo test --workspace --locked`,
  `cargo build --release --locked`, `py_compile` across all Python helpers and
  scripts, Python unit tests (`test_*.py`), the stdlib architecture & anti-rot
  gate (`scripts/check-arch.py`), `scripts/check-cooldown.py` (with a
  daily UTC cache bucket so `.cooldown-cache.json` refreshes cleanly across
  runs), and `rustsec/audit-check` advisory scanning against `Cargo.lock`.
- **`.github/workflows/portage-parity.yml`** (daily `schedule` `0 3 * * *`
  at 03:00 UTC, `workflow_dispatch`, `push` to `main`, and path-filtered
  `pull_request` touching `Cargo.toml`, `Cargo.lock`, `crates/**`,
  `scripts/*.py`, or the workflow): runs inside official
  **`gentoo/stage3:latest`** containers, builds `mortis --release --locked`,
  syncs `::gentoo` via `emerge-webrsync --quiet`, runs the 5 Portage-gated
  Rust test suites (`probe`, `mortis-exec`, and `mortis-store` hydrator /
  set-plugin tests), and executes fast PR parity (`matrix`, `overlays-config`,
  and offline `merge`) on pull requests or the full `--suite all
  --strict-overlays`, 16-package `--suite binhost-merge`, full-tree
  parse/SAT audits, and `~amd64` Portage watch on `main` / daily schedules.
- **`.github/workflows/release.yml`** (`v*` tags & `workflow_dispatch`): builds
  statically linked `x86_64-unknown-linux-musl` (`ubuntu-latest`) and
  `aarch64-unknown-linux-musl` (`ubuntu-24.04-arm`) binaries, checks static
  linkage (`file` / `readelf`), runs `scripts/release-smoke.py` natively on
  each built binary against a synthetic Portage root (`resolve --json`,
  `weave --dry-run`, `prune --dry-run`, `search`, `show`, `use`, `doctor
  --json`, `deps`, `why`, `files`, `belongs`, `completions`, `--deselect -p`),
  packages the stripped release archives with completions and `SHA256SUMS`, and
  publishes SLSA build provenance via `actions/attest-build-provenance` for all
  release artifacts.

### Running Differential Parity Locally

`scripts/portage-parity.py` is safe to run on any Gentoo host: `--suite sat` is
strictly read-only against the host Portage tree, and `--suite merge` operates
exclusively inside isolated temporary merged-usr roots under `/tmp` (never
touching `/`, auto-cleaned on exit unless `--keep` or `--workdir` is set):

```sh
cargo build --release --locked
python3 scripts/portage-parity.py --mortis target/release/mortis --suite all

# Rootless real-`emerge` merge parity via `sys-apps/unroot` (no `sudo` needed):
python3 scripts/portage-parity.py --mortis target/release/mortis --suite merge --unroot=always

# Force legacy non-root `--merge=portage` fallback, or target an unpacked stage3 rootfs:
python3 scripts/portage-parity.py --mortis target/release/mortis --suite merge --unroot=never
python3 scripts/portage-parity.py --mortis target/release/mortis --suite merge --unroot-root ~/roots/gentoo-stage3

# Optional custom binhost mirror or single suite (`sat` | `matrix` | `merge` | `all`):
python3 scripts/portage-parity.py --mortis target/release/mortis --suite all \
  --binhost https://distfiles.gentoo.org/releases/amd64/binpackages/23.0/x86-64
```

- **SAT suite (`--suite sat`)**: compares `emerge -pv --dynamic-deps=n` against
  `mortis resolve --json` (`CPV`, `SLOT`, and effective `USE` flags) across
  `@world` (`-uDN`, `-uD --changed-use`, `--with-bdeps=y|n`), leaf targets, and
  env `USE` overrides.
- **Matrix suite (`--suite matrix`, `scripts/parity_matrix.py`)**: builds an
  isolated `PORTAGE_OVERRIDE_EPREFIX` synthetic repo, aged VDB, local `$PKGDIR`,
  and localhost HTTP `PORTAGE_BINHOST` under `/tmp` and compares `emerge -pv`
  against `mortis resolve --json` across `--dynamic-deps`, `--with-bdeps`,
  `--rebuilt-binaries`, `--binpkg-changed-deps`, `--binpkg-respect-use`,
  `--exclude`, `--usepkg-{exclude,include}`, `--getbinpkg-{exclude,include}`,
  `--usepkg-exclude-live`, `EMERGE_DEFAULT_OPTS` filter inheritance, EAPI 8
  `IDEPEND` (source & binpkg), classic flat-file `/etc/portage/package.use`,
  blockers, `||` branch preference, and `:=` sub-slot cascades.
- **Merge suite (`--suite merge`)**: compares `emerge -1` (when run as root or
  inside a rootless `sys-apps/unroot` namespace, verifying `uid`/`gid`/SUID/SGID
  and `security.capability` xattrs) or `mortis weave --merge=portage` (non-root
  fallback) against `mortis weave --merge=native` across real Gentoo 23.0
  `.gpkg.tar` packages (incl. multilib `abi_x86_32`, hardlinks, `shadow`,
  `iputils`, `ca-certificates`), repacked `zst` / `xz --x86 --lzma2` BCJ / `bz2`
  / `gz` codecs, ELF64 `preserved-libs` + merged-usr +
  `CONFIG_PROTECT`/`confmem` upgrades, and real source ebuild `${D}` merges
  (`app-misc/editor-wrapper`), asserting 0 filesystem and VDB diffs (normalizing
  volatile build metadata — `COUNTER`, `BUILD_TIME`, and `CONTENTS` timestamps
  — and excluding runtime cache/scratch paths in `IGNORED_REL_PREFIXES`).
  - **`--unroot={auto,always,never}`** (default `auto`): when invoked as
    non-root for `--suite merge` (or `--suite all`'s merge phase), probes
    `unroot inspect host --json` for available `user` and `mount` namespaces.
    When available, re-executes `--suite merge` inside an ephemeral rootless
    `unroot` namespace (subordinate-ID rich rootfs with strictly read-only
    `--map-ro` host OS/repo mounts and read-write `--map <workdir>`) so real
    `emerge -1` runs as namespace UID 0 without `sudo` or host filesystem
    writes. In restricted CI/sandboxes or when `unroot` is absent, `auto` falls
    back cleanly to `--merge=portage`, while `always` fails fast with a
    diagnostic and `never` preserves the legacy non-root path.
  - **`--unroot-root <DIR>`**: enters an existing unpacked stage3 or custom
    rootfs directory instead of constructing an ephemeral read-only bind rootfs
    (auto-detecting managed `.unroot/meta.json` vs unmanaged `--single`).
