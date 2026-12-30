# mortis — v0.5 Architecture Redesign & Anti-Rot Blueprint

> **Status:** Implementation-ready design specification (baseline: HEAD `0f561cc`, post-`v0.4.5`).
> **Companion docs:** [SEMANTICS.md](SEMANTICS.md) (permanent domain contract & `RuleId` tables),
> [ARCHITECTURE.md](ARCHITECTURE.md) (current workspace structure),
> [COMPATIBILITY.md](COMPATIBILITY.md) (Portage on-disk interop & §5 rejections),
> [HOOKS.md](HOOKS.md) (lifecycle hook protocol).

## 0. Diagnosis: Why Redesign Before v0.5

At HEAD `0f561cc` (post-`v0.4.5`), Mortis's macro architecture is sound — 9 crates obey a strict
acyclic DAG (`L0 -> L1 -> L2 -> L3 -> L4`), `mortis-kernel` has zero Portage symbols, and 0
production `.rs` files exceed the 1,000-line ceiling — yet empirical audit confirms real structural
drag from rapid parity convergence (133k pure prod lines across 257 `.rs` files; 68 files in the
800–999L band; 62% of the last 100 commits were parity patches):

| Rot Vector | Measured Baseline | Live Defects Caught |
| --- | --- | --- |
| **OS/FS/env duplication** | `resolve_in_root` 3×; `safe_fs` 4× (3,163L Rust + 285L Python); env scrubbers 5×+1 | **Active cross-root symlink escape** in `mortis-solver/src/depclean_libs.rs:489` (16L single-hop leaf check); 17-file `7ad1c6b` env fix |
| **Parallel PMS parser** | 338L zero-alloc PMS lexer/validator in `mortis-solver/src/provider/binpkg_validate.rs:387-724` | Duplicates `mortis-pms` grammar outside L0 |
| **Solver monolith & policy drift** | `provider/` 10,487L; `PortageProvider` 28 fields, `ProviderState` 18 caches, `CandidateMeta` 20 fields (6 VDB pref fields + `binpkg_no_equiv_ebuild`); 7 outer passes + 2 full rebuild loops in `solve.rs` (974L) | **2 live VDB-trigger drifts** (`preferred_visible_subslot` vs `build_pkg_slot_candidates` at `candidates.rs:516,528`); **2 live `depclean_dynamic.rs` drifts** (EAPI < 5 `IUSE_EFFECTIVE` & missing syntax checks) |
| **CLI & Python sprawl** | `ResolveRequest` 38 fields (incl. redundant `autounmask_license`); 8,391L across 16 CLI/opt/resume files; `merge_helper.py` 1,460L | Adding 1 Portage flag touches 6–8 files across 3 crates; 507L cold-path `--merge=portage` bloats the native hook bridge |
| **Kernel vs. IO reality** | `EffectPlan` used in 3 narrow dedup sites; `Journal` in 3 ephemeral cleanup sites; **~95%+ persistent IO bypasses `mortis-kernel`** | Hidden writes during "reads" (`repo-index-*.bin`, binhost HTTP cache); lock-order/crash invariants enforced only by convention |

This blueprint locks in **four concrete pillars** to eliminate these defects while staying
strictly within **9 crates** and preserving 100% Portage on-disk compatibility.

---

## 1. Pillar 1 — Spatiotemporal Disk-In -> SAT -> Disk-Out & Cordis Option B

### 1.1 Three-Phase Pipeline (Separating Pure Resolution from Imperative State)

A monolithic `DiskSnapshot -> SAT -> EffectPlan -> DiskCommit` model is **provably impossible**
for Gentoo: source ebuilds run arbitrary Bash (`${D}`, `build-info/`, bound `RDEPEND`, and
`NEEDED.ELF.2` do not exist pre-build); unlocked `pkg_preinst`/`pkg_postinst` can mutate `${D}`
and VDB; and package $N$'s live merge alters `LinkageMap`, `preserved_libs_registry`, `ConfMem`,
and `/etc/env.d` seen by package $N+1$. Mortis therefore enforces a clean **three-phase
spatiotemporal split**:

```mermaid
flowchart LR
    subgraph P0["Phase 0: Explicit Side-Effectful Prep (Outer Loops)"]
        sync["sync / pre-resolve hooks"]
        cache["explicit repo-index & binhost refresh"]
        outer["NeedsHydration (PortageHydrator) / NeedsConfigChanges (autounmask)"]
    end
    subgraph P1["Phase 1: Pure Core (Zero Disk/Net/Subprocess IO)"]
        snap["ResolveSnapshot (read-only IR)"]
        sat["Stage A Warm-Solver + Stage B DAG"]
        out["ResolveOutcome::{Ready, NeedsHydration, Conflict}"]
        snap --> sat --> out
    end
    subgraph P2["Phase 2: Imperative Wave Execution"]
        fetch["Fetch (EffectPlan<FetchEffect>) + Parallel Builds (Admission/FIFO)"]
        tx["Sequential MergeTransaction (Cordis DurableTx)"]
        fin["Wave Finalize (@world, ldconfig, install-info, env-update, mtimedb)"]
        fetch --> tx --> fin
    end
    P0 -->|"immutable snapshot"| P1
    out -->|"NeedsHydration / Conflict"| outer
    outer -->|"reload/hydrate"| snap
    out -->|"Ready(ResolvePlan)"| P2
```

**Mandatory Phase-0 / Phase-1 boundary rules:**
1. **Zero hidden writes during reads:** Remove automatic `write_snapshot()` inside
   `mortis-store/src/cache/mod.rs::load_repos*` (make snapshot warming an explicit Phase-0 step
   called by `sync` or explicit cache warmers; read-only queries never mutate `<cfg>/var/cache/mortis`).
   Keep remote HTTP `refresh_binhost_indexes` strictly in Phase 0 (`mortis/src/wiring.rs`), never
   inside snapshot loading.
2. **Zero disk/subprocess IO inside `mortis-solver`:** Move `Manifest` + `DISTDIR` download-size
   estimation (`crates/mortis-solver/src/dag/mod.rs:877-925`) and `@set` plugin expansion /
   `BrootResolver` loading / `UserPatchCache` scans / `depclean_libs` ELF scans into snapshot
   assembly so `solve(&ResolveSnapshot, &SolveIntent) -> ResolveOutcome` is 100% deterministic
   and pure.
3. **Explicit outer loops:** `pre-resolve` config regeneration (`mortis/src/startup.rs`),
   Stage 1/2 overlay hydration (`mortis-solver/src/hydrate.rs`), and `--autounmask-write`
   (`mortis/src/hook_exec/autounmask.rs`) remain explicit Phase-0 drivers wrapping Phase 1 via
   `ResolveOutcome`.

### 1.2 `ResolveSnapshot` IR & Offline `--dump-snapshot` / `mortis replay`

`ResolveSnapshot` lives in **L1 `mortis-store`** (which depends on L0 `mortis-pms` and
`mortis-plan` and owns `RepoIndex`/`VdbIndex`/`BinpkgIndex`), keeping the `L0 -> L1 -> L2` DAG
strictly acyclic; `ResolveOutcome` lives in **L2 `mortis-solver`** (typed `Cpn`, zero L0 bloat):

```rust
// crates/mortis-store/src/snapshot.rs (L1; schema_version = 1, Serialize/Deserialize)
pub struct ResolveSnapshot {
    pub schema_version: u32,
    pub config: SnapshotConfig,              // normalized vars, profiles, rules, updates, sets (sanitized)
    pub repos: RepoIndex,                    // loaded metadata + pending UncachedEbuild list
    pub vdb: VdbIndex,                       // target EROOT /var/db/pkg
    pub broot_vdb: Option<VdbIndex>,         // host BROOT /var/db/pkg when ROOT != /
    pub binpkgs: BinpkgIndex,                // local $PKGDIR + cached remote binhosts
    pub user_patch_digests: BTreeMap<(Cpv, String), String>, // pre-hashed /etc/portage/patches
    pub expanded_sets: BTreeMap<String, Vec<String>>,        // pre-expanded dynamic/owner/plugin @sets
    pub manifest_sizes: BTreeMap<(String, Cpn, String), u64>,// optional for --pretend download totals
}

// crates/mortis-solver/src/lib.rs (L2)
pub enum ResolveOutcome {
    Ready(Box<ResolvePlan>),
    NeedsHydration(BTreeSet<Cpn>),           // Stage 2 demand-driven overlay misses
    Conflict(Box<ConflictReport>),
}
```

- **CLI workflow:** `mortis resolve --dump-snapshot <file.json.zst> ...` serializes
  `(ResolveSnapshot, SolveIntent)` right before Phase 1; `mortis replay <file.json.zst>` runs
  Phase 1 purely in memory with zero host filesystem access — turning every user bug report into
  a deterministic unit test in seconds.
- **Mandatory sanitization rules for `--dump-snapshot` (fail-closed before writing):**
  1. Strip all `userinfo@` credentials from `binrepos`, `gentoo_mirrors`, `local_mirrors`,
     `thirdparty_mirrors`, and `sync_uri` (hoisting URL credential redaction alongside
     `mortis_store::sys` so both `mortis-fetch` and `--dump-snapshot` share one implementation).
  2. Never serialize `~/.netrc`, GnuPG keyboxes, or raw `/etc/portage/env/*` contents beyond
     allowlisted Portage solver variables (`USE`, `FEATURES`, `ACCEPT_*`, `USE_EXPAND*`, `CHOST`,
     `ABI*`, `CPU_FLAGS_*`, `PORTAGE_ARCHLIST`). Drop all proxy URLs with credentials and any env
     var matching `*_TOKEN`, `*_KEY`, `*_SECRET`, `*_PASS*`, `AWS_*`, `GITHUB_*`, `SSH_*`,
     `HOME`, `USER`, `SUDO_USER`.
  3. Normalize host-local paths (`config_root`, `root`, `repo.location`, `distdir`, `pkgdir`) to
     logical placeholders (`/`, `/repos/<name>`, `/distfiles`, `/binpkgs`) unless `--raw-paths`
     is explicitly requested.

### 1.3 Cordis Option B: Compile-Time Two-Phase `DurableTx` in `mortis-kernel`

Keep `mortis-kernel` strictly **domain-free** (0 external deps, 0 Gentoo/Portage types) with
three honest, non-overlapping primitives:

| Primitive | File | Scope | Real Consumers |
| --- | --- | --- | --- |
| `EffectPlan<E>` | `effect.rs` | Static pre-IO deduplication & collision rejection | `DistfileEffect`, `FetchEffect`, `ActionEffect` |
| `Journal` | `journal.rs` | Volatile in-memory LIFO cleanup for ephemeral artifacts | Fetch set-aside restore, FIFO jobserver pipe, `fs_ops_attrs` single staging temp file |
| `Capabilities`/`Fiber`/`weave` | `coeffect.rs` | Deterministic CLI service-locator DI wiring | `mortis/src/wiring.rs` |
| **`DurableTx` + `LockScope` (NEW, <200L)** | **`tx.rs`** | **Compile-time unlocked/locked-window typestate enforcing monotonic lock hierarchy, unlocked hook phases, and atomic direct-lock rename-before-unlock** | `mortis-merge/src/{transaction.rs, transaction_unmerge.rs}` (and future declarative state writers) |

Real `mortis-merge/src/transaction.rs` interleaves **5+ separate locked windows** with unlocked
external hooks (Step 0 `vdb` snapshot -> unlocked binpkg phases -> Step 1 `plib->vdb` preflight ->
unlocked `preinst` -> Steps 4–6 `confmem->plib->vdb` install -> Step 7 per-replaced-pkg unlocked
`prerm` + locked `confmem->vdb` diff-unlink + unlocked `postrm` -> Step 8a/8b locked `plib->vdb`
two-phase VDB commit -> Step 9 unlocked `postinst` + optional `vdb` `#dir_mtime` re-consolidate +
unlocked `env-update` -> Step 10 locked `plib->vdb` `prune_unused_preserved`). Rather than a
single linear pass, `mortis-kernel/src/tx.rs` models **repeatable locked windows** around an
unlocked transaction handle (`<200L`, zero external deps):

```rust
/// Guard bound to a direct-locked file (e.g. `confmem` or `preserved_libs_registry`):
/// atomic rename consumes the guard immediately before unlock (never mid-critical-section).
#[must_use = "direct locks must exit via commit_and_unlock() or unchanged_unlock()"]
pub struct DirectLock<G, const R: u8> { guard: G }
impl<G, const R: u8> DirectLock<G, R> {
    pub fn commit_and_unlock<E>(self, atomic_rename: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        let res = atomic_rename();
        drop(self.guard); // strictly after rename (matches AGENTS.md §3 & transaction.rs:514)
        res
    }
    pub fn unchanged_unlock(self) { drop(self.guard); }
}

/// Non-direct lock guard (e.g. `.portage_lockfile` on `vdb_dir`).
pub struct RankedLock<G, const R: u8> { _guard: G }

/// Monotonic lock-rank token (`MAX_RANK` = highest lock rank acquired in this window).
pub struct LockScope<const MAX_RANK: u8>(());
impl<const MAX_RANK: u8> LockScope<MAX_RANK> {
    /// Acquires a ranked lock with compile-time proof `R > MAX_RANK` (Rust 1.99 const assert).
    pub fn lock<const R: u8, G, E>(self, acquire: impl FnOnce() -> Result<G, E>)
        -> Result<(LockScope<R>, RankedLock<G, R>), E> {
        const { assert!(R > MAX_RANK, "lock hierarchy inversion") };
        Ok((LockScope(()), RankedLock { _guard: acquire()? }))
    }
    /// Acquires a direct-locked file with compile-time proof `R > MAX_RANK`.
    pub fn lock_direct<const R: u8, G, E>(self, acquire: impl FnOnce() -> Result<G, E>)
        -> Result<(LockScope<R>, DirectLock<G, R>), E> {
        const { assert!(R > MAX_RANK, "lock hierarchy inversion") };
        Ok((LockScope(()), DirectLock { guard: acquire()? }))
    }
}

/// Unlocked transaction handle: ONLY handle permitted to run external hooks or open locked windows.
pub struct DurableTx<Ctx> { pub ctx: Ctx }
impl<Ctx> DurableTx<Ctx> {
    pub fn new(ctx: Ctx) -> Self { Self { ctx } }
    /// External hooks (`preinst`/`prerm`/`postrm`/`postinst`, `env-update`, `ldconfig`) run
    /// strictly while zero locks are held (`with_locked` passes `&mut Ctx`, never `&mut DurableTx`).
    pub fn run_hook<R, E>(&mut self, f: impl FnOnce(&mut Ctx) -> Result<R, E>) -> Result<R, E> {
        f(&mut self.ctx)
    }
    /// Repeatable critical section: locks drop before returning to the unlocked handle.
    pub fn with_locked<R, E>(&mut self, f: impl FnOnce(LockScope<0>, &mut Ctx) -> Result<R, E>) -> Result<R, E> {
        f(LockScope(()), &mut self.ctx)
    }
}
```

In `mortis-merge`, domain ranks bind via zero-cost constants (`CONFMEM = 1`, `PLIB = 2`,
`VDB = 3`). Every `AGENTS.md` §3 rule becomes a **compile-time error**: acquiring `CONFMEM(1)`
after `VDB(3)` fails `const { assert!(1 > 3) }`; calling `tx.run_hook(...)` inside `with_locked`
is rejected by the borrow checker; and Step 8a acquires `(scope2, plib)` -> `(scope3, vdb)`,
commits `plib.commit_and_unlock(|| reg.store_unlocked(&reg_path))?` **before** primary VDB rename
while `vdb` remains held, then drops `vdb` cleanly before Step 9 unlocked `pkg_postinst`.

---

## 2. Pillar 2 — Strict 9-Crate Invariant & Four-Layer Anti-Pollution Quarantine

### 2.1 Keep Exactly 9 Crates: Hoist OS/FS Safety to `mortis_store::sys` & Grammar to `mortis-pms`

No 10th `mortis-fs` crate will be added. Because every L2/L3/L4 crate already depends on L1
`mortis-store`, all Portage-free OS safety primitives consolidate into one cohesive internal
module **`crates/mortis-store/src/sys/`**:

| New Canonical Module (`mortis_store::sys::*`) | Replaces / Deletes | Bugs Fixed & Net Savings |
| --- | --- | --- |
| `sys::root_path` (`resolve_in_root_path`, `resolve_in_root_rel`, `normalize_lexical`, `parent_key_confined`) | Moves from `mortis-merge/src/root_path.rs` (558L; re-exported for compat); deletes `mortis-store/src/contents.rs:747` (70L) and `mortis-solver/src/depclean_libs.rs:489` (16L) | **Fixes active cross-root symlink-escape security bug** in `depclean_libs.rs` (now handles intermediate dir symlinks & 40-hop `ELOOP` confinement) |
| `sys::safe_fs` (`open_dir_nofollow`, `open_regular_nofollow`, `fstatat_nofollow`, `fstat_fd`, `remove_dir_all_writable`, `current_euid`, `SYS_FCHMODAT2` / `fchmodat2`) | Consolidates `mortis-merge/src/safe_fs.rs` (771L), `mortis-exec/src/safe_fs.rs` (841L), `mortis/src/sync/rsync_stage.rs` (704L), `mortis-store/src/hooks/security.rs` (847L) | Eliminates 4× duplication (3,163L -> ~1,500–2,000L net deletion) and concentrates `#[allow(unsafe_code)]` syscall wrappers in one audited place |
| `sys::pgrp` (`ProcessGroupGuard`, `kill_process_group`) | Consolidates `mortis-exec/src/{runner_env.rs, portage_merge_worker.rs}`, `mortis-store/src/hooks/security.rs`, `mortis-store/src/packages_scan.rs`, `mortis/src/sync/proc.rs` | Uniform `-pgid` `SIGKILL` + disarm-on-reap everywhere |
| `sys::env_scrub` (`ScrubProfile::{PortageSubprocess, LifecycleHook, SyncTool, HostTool}`) | Consolidates 5 independent scrubbers (`store/config/python.rs`, `merge/finalize_info.rs`, `exec/portage_merge_worker.rs`, `mortis/hook_exec/runner.rs`, `mortis/sync/env.rs`) + `mortis/probe.rs` | Prevents 17-file env-hardening commits like `7ad1c6b` |
| **`mortis-pms/src/validate.rs`** (L0) | Moves 338L fast zero-alloc PMS validator (`fast_dep_expr_ok`, `fast_dep_atom_ok`, `fast_pms_version_ok`, `fast_misc_expr_ok`) out of `mortis-solver/src/provider/binpkg_validate.rs:387-724` | Restores `mortis-pms` as the **single PMS grammar owner**; verified by differential fuzz/property tests against `parse_dep_expr` |

### 2.2 Four-Layer Anti-Pollution Quarantine (Not "Declarative Everything")

Instead of an over-abstracted DSL or ceremonial `fn`-pointer tables (`EBUILD_GATES`) /
polymorphic `trait SolvePass` wrappers, Mortis quarantines Portage semantics through **four
complementary structural walls**:

1. **Quarantine 1 — Gate Projection (`mortis-solver/src/universe.rs`, `PortageUniverse`):**
   Projects raw `ResolveSnapshot` once into an effective view shared by SAT, `depclean`, `why`,
   and `deps_tree`:
   - `ScopedUpdates` (`profiles/updates` `move`/`slotmove`) applied uniformly, keeping both
     `effective_cpv`/`effective_slot` and `physical_cpv` (needed for VDB paths, merge replacement,
     and fetch lookups).
   - `--dynamic-deps=y` live `*DEPEND + EAPI + KEYWORDS` overlay with in-place `:=` substitution
     (single implementation shared by `PortageProvider` and `depclean`).
   - Single `effective_vdb_use(vdb_idx)` computing profile + explicit `IUSE` + EAPI 5+ built `USE`
     — **fixes the live EAPI < 5 divergence** between `candidates.rs:238-270` and
     `depclean_dynamic.rs:34-87`.
   - Host `BrootResolver` view (`ROOT != /`).

2. **Quarantine 2 — Pure Policy Module (`mortis-solver/src/policy/`):**
   Pure, stateless functions with strong enums and `#[derive(Ord)]` keys (each cross-referenced to
   a stable `RuleId` in [SEMANTICS.md](SEMANTICS.md)):
   - `policy/visibility.rs`: Single `eval_candidate_visibility(ctx, cand) -> VisibilityOutcome`
     (`Visible`, `Excluded(ExclusionTag)`, `DeferredRequiredUse(String)`) shared by
     `cached_repo_meta`, `cached_binpkg_meta`, `binpkg_satisfies_proactive`, and
     `depclean_dynamic::repo_pkg_is_visible` (**fixes `depclean_dynamic`'s missing syntax checks**).
     Binpkg-only cross-atom attribute `binpkg_no_equiv_ebuild: bool` remains explicitly on binpkg
     candidate metadata (NOT folded into `VdbDisposition`).
   - `policy/disposition.rs`: Single `eval_vdb_disposition(ctx, vdb, top_replacement) -> VdbDisposition`
     replacing the 6 VDB fields (`5 bool`s + `repo_change_preferred: Option<SolvableId>`) and 3×
     duplicated ladders across `preferred_visible_subslot`, `build_pkg_slot_candidates`, and
     `sort_candidates` — **fixes both live drift bugs** (`candidates.rs:516` `==` vs `>=` on
     `same_ver_rebuild`, and `candidates.rs:528` missing `want_check &&` on `rebuilt_binpkg`).
     Triggers compose simultaneously (e.g. under `--newrepo -u`, if `exact_origin` fails SAT, a
     strictly higher version still beats VDB via `VdbTriggers::UPGRADE_VER` while a same-version
     foreign repo does not):
     ```rust
     pub struct VdbTriggers { // composable bitflags / bools matching TRG-01..TRG-09
         pub masked_downgrade: bool,    // TRG-01: any visible replacement (allows downgrade)
         pub same_ver_rebuild: bool,    // TRG-03..06: ver >= installed
         pub upgrade_ver: bool,         // TRG-07: ver > installed
         pub rebuilt_binpkg: bool,      // TRG-08: rebuilt binpkg >= highest_visible_ebuild
         pub speculative_subslot: bool, // TRG-09: ver >= installed (revertible in Layer 2B)
     }
     pub enum VdbDisposition {
         ForceExclude(ExclusionTag),    // --emptytree / @preserved-rebuild / unselective target
         Keep,                          // --exclude / beyond --deep=<N> / no active trigger
         PreferReplacement { triggers: VdbTriggers, exact_origin: Option<SolvableId> }, // TRG-02
     }
     // Single `VdbDisposition::beats_vdb(sid, cand, vdb, highest_visible_ebuild) -> bool` used by sort_candidates!
     ```
   - `policy/routing.rs`: Single `route_dep_class(DepRouteCtx) -> DepRouting`
     (`Drop | CheckHostBroot | OptionalSatisfiable | VdbSubslotOnly | FullRequire`) shared by
     `resolvo_impl.rs`, `broot.rs`, `depclean.rs`, `new_slot.rs`, and `rdep_guard.rs`.
   - `policy/rank.rs`: `#[derive(PartialEq, Eq, PartialOrd, Ord)]` `CandidateRankKey` and
     `AnyOfBranchKey` replacing multi-branch comparator closures.

3. **Quarantine 3 — Effect-as-Return:**
   Solver and policy functions never perform hidden I/O, spawn Python, or mutate config; they
   return typed outcomes (`ResolveOutcome`, `ConfigChange`, `PlannedAction`, `DepcleanPlan`) for
   Phase 0 or Phase 2 to apply.

4. **Quarantine 4 — Isolated Convergence Passes:**
   Each irreducible post-CDCL pass in `solve.rs` is a standalone, bounded pure function over the
   same warm `Solver` (see Pillar 3) — zero shared mutable flags leaking between passes.

### 2.3 CLI, `ResolveRequest`, and Python Bridge Containment

- **Grouped `ResolveRequest` (`mortis-plan/src/request.rs`):** Group the 38 flat fields into
  five typed `#[serde(flatten)]` structs (`TraversalPolicy`, `BinpkgPolicy`, `RebuildPolicy`,
  `FilterPolicy`, `AutounmaskPolicy`) so `schema_version = 1` wire JSON stays backward-compatible
  while eliminating flat-struct bloat; retire legacy duplicate `autounmask_license` (deserialized
  as fallback into `AutounmaskPolicy::allow_license` during transition, removed from writers).
- **Single Flag Descriptor Table (`mortis/src/flag_defs.rs`):** Drive CLI parsing (`args_solver`),
  `EMERGE_DEFAULT_OPTS` replay (`default_opts`), and `mtimedb["myopts"]` persistence
  (`resume_opts`) from one declarative flag registry, cutting 8,391L across 16 files so a new
  option edits 1–2 files instead of 6–8 across 3 crates.
- **Python Bridge Slimming (Preserve Crate DAG!):** Do **not** merge L1 (`hydrate.rs`,
  `set_plugin.rs`), L3 (`merge_helper.py`), and L4 (`probe.py`) Python bridges — merging them
  would violate the `L1 -> L3 -> L4` DAG. Instead, inside L3 `mortis-exec`:
  1. Split the **507L cold-path `--merge=portage` backend** (`_cmd_merge_{ebuild,binpkg}`,
     `_cmd_unmerge`, `_cmd_finalize_wave` at `merge_helper.py:556-1062`) into a separate
     `portage_merge_fallback.py` loaded strictly when `--merge=portage`, legacy `.tbz2`, or
     `FEATURES=unmerge-backup`/`downgrade-backup` triggers.
  2. Move `environment.bz2` decompression/staging (`_extract_phase_environment`, ~95L) and safe
     cleanup (~285L Python `safe_fs`) into Rust using `mortis_store::sys::safe_fs` + bundled
     `bzip2`, shrinking `merge_helper.py` from **1,460L -> ~250–300L** strictly owning
     `run-phase`, `elog-process`, and `env-update`.

---

## 3. Pillar 3 — Minimal 4-Layer Warm-`Solver` Topology

Direct analysis of `resolvo 0.13.0` (`solver/mod.rs:488-524`, `solver/cache.rs:18-48`) proves
that `Solver::solve(problem)` resets `SolverState` (clauses, trail, VSIDS) while **retaining
`SolverCache<D>` intact** — newly interned `VersionSetId`s and `ConditionId`s query cleanly with
zero provider teardown. Dissecting all 7 current steps in `provider/solve.rs` yields:

| Current Step (`solve.rs`) | First-Principles Verdict | Mathematical Reason / Proof | Target Layer |
| --- | --- | --- | --- |
| 1. `tighten_any_of` (Pass 1) | `MATHEMATICALLY_IRREDUCIBLE` | CDCL solves satisfiability, not lexicographic MaxSAT; VSIDS can pick `pos > 0` branch | **Layer 2A** (unified) |
| 2. `tighten_multislot_unions` | **`CAN_COLLAPSE`** | Encode update-scoped multi-slot positive atoms as `ChoiceGroup::MultiSlotAtom`; stops `Requirement::Union` short-circuiting on already-decided older slots in **1 pass**; residual VSIDS drift merges into Layer 2A | Absorbed into Layer 0 + **Layer 2A** |
| 3. `tighten_any_of` (Pass 2) | **`CAN_ELIMINATE`** | Artifact of splitting Steps 1 & 2 (and carried stale `tried_groups` bug) | **Deleted** |
| 4. `prune_speculative_rebuilds` | `MATHEMATICALLY_IRREDUCIBLE` | True 2-level lexicographic objective (maximize `:=`/new-slot upgrades, then revert unneeded rebuilds); `Condition` cannot gate `favored` | **Layer 2B** (warm `Solver`) |
| 5. `find_unjustified_unequiv_binpkgs` (`MAX=16`) | **`CAN_COLLAPSE`** (0 rebuilds) | Well-founded justification check is non-first-order (cycles), but banning needs **0 provider rebuilds**: emit `VersionSetKey::ForbidSolvables` in `Problem::constraints` on the SAME warm `Solver` | **Layer 3A** (warm `Solver`, 0 rebuilds) |
| 6. `find_broken_kept_vdb_deps` (`MAX=8`) | `IRREDUCIBLE` loop / **`CAN_COLLAPSE`** rebuild | Upfront encoding false-UNSATs soft-blocked orphan VDBs (`resolvo` lacks `Condition::Not`), but pulling kept VDB `K` needs **0 rebuilds** in 99%+ cases via `AnyInSlot(K)` + `IF KeptVdb(K) => guard_deps` in `Problem::requirements` | **Layer 3B** (warm `Solver`; cold reset *only* if `--emptytree` already cached `K`) |
| 7. Post-selection `REQUIRED_USE` | `MATHEMATICALLY_IRREDUCIBLE` | Upfront exclusion causes silent downgrades & `|| ()` hijacking and loses selected parent USE-lock context for autounmask | **Layer 4A** (0 re-solves) |

**Target Minimal Loop Topology (`crates/mortis-solver/src/provider/solve.rs`):**

```rust
// LAYER 0 (Once): Build base_reqs + soft_reqs using unified `ChoiceGroup::{AnyOf, MultiSlotAtom}`
//                 Instantiate ONE `Solver::new(provider)` (retains warm `SolverCache`).
let mut soundness_reqs: Vec<ConditionalRequirement> = Vec::new(); // monotonic Layer 3B guards
let mut soundness_constraints: Vec<VersionSetId> = Vec::new();    // monotonic Layer 3A bans

let solved = loop {
    // LAYER 1 — Base CDCL Satisfiability (warm SolverCache)
    let active_reqs = combine(&base_reqs, &soundness_reqs); // guard_reqs first under --emptytree
    let mut sol = solver.solve(
        Problem::new()
            .requirements(active_reqs.clone())
            .constraints(soundness_constraints.clone())
            .soft_requirements(soft_reqs.clone()),
    ).map_err(|e| build_conflict_report(e, &solver, &active_reqs))?;

    // LAYER 2 — Ephemeral Lexicographic Optimization (reset cleanly whenever Layer 3 fires)
    let mut opt_constraints = soundness_constraints.clone();
    tighten_choice_groups(&mut solver, &active_reqs, &soft_reqs, &mut opt_constraints, &mut sol); // 2A
    prune_speculative_rebuilds(&mut solver, &active_reqs, &soft_reqs, &mut opt_constraints, &mut sol); // 2B

    // LAYER 3 — Monotonic Soundness Verifiers (incremental on SAME warm Solver!)
    if let Some(unjustified) = find_unjustified_unequiv_binpkgs(solver.provider(), &sol) {
        check_budget(&mut binpkg_bans, MAX_BINPKG_BAN_PASSES)?; // fail closed
        soundness_constraints.extend(solver.provider().intern_forbid_solvables(&unjustified));
        continue; // 0 provider rebuilds!
    }
    if let Some(broken_vdb) = find_broken_kept_vdb_deps(solver.provider(), &sol) {
        check_budget(&mut rdep_rounds, MAX_COMPLETE_GRAPH_PASSES)?; // fail closed
        if solver.provider().needs_emptytree_cache_reset(&broken_vdb) {
            solver = reset_solver_for_cached_emptytree(solver, &broken_vdb);
        }
        soundness_reqs.extend(solver.provider().intern_kept_vdb_guard_reqs(&broken_vdb));
        continue; // 0 provider rebuilds on 99%+ of runs!
    }
    break solver.provider().finalize_solution(sol);
};

// LAYER 4 — Terminal Validation & Stage B DAG (0 re-solves)
check_post_select_required_use(solver.provider(), &solved)?;       // 4A (VIS-10 / SOLVE-06)
check_invalid_use_downgrade_guard(solver.provider(), &solved)?;    // 4B (D1 / SOLVE-07 — once signed off)
dag::order_plan(solver.provider(), &solved)                        // Stage B 5-class DAG + D2 (DAG-05)
```

Notice the crucial monotonicity invariant: **Layer 2 runs before Layer 3** (so tightening or
reverting speculative rebuilds can eliminate unverified binpkgs or spurious version changes before
Layer 3 runs), while **Layer 3 resets `opt_constraints` without dropping `SolverCache` or
`soundness_*`**.

---

## 4. Pillar 4 — Portage D1–D10 Triage & Phased Implementation Waves

### 4.1 Underwater Portage Mechanisms (`D1`–`D10`)

| ID | Portage Mechanism | Disposition | Concrete Action / Design |
| --- | --- | --- | --- |
| **D1** | `packages_with_invalid_use_config` anti-downgrade guard (Gentoo bug #345979) | **`[recommended — pending final sign-off]`** | **Layer-4B post-SAT guard** (keeps fixed-USE CDCL clean): inspect selected candidates where a higher visible unbuilt ebuild in-slot failed *only* user-adjustable USE-deps (not `use.mask`/`use.force`/missing `IUSE`). Under `--autounmask=y`, refuse silent downgrade and emit `ConflictReport` with `package.use` `ConfigChange`; under `--autounmask=n`, keep fixed-USE solution with a loud `skipped_updates` warning. |
| **D2** | `_implicit_libc_deps` + `virtual/os-headers` ASAP + `sys-apps/portage` `RDEPEND` cycle shield | **MUST ADOPT (Wave 3)** | **Runtime safety:** dynamically resolve `virtual/os-headers` -> `virtual/libc` providers in Stage B `dag/graph.rs`, add implicit build-time ordering edges from post-`libc` builds to `libc`, and mark `sys-apps/portage` `RDEPEND` edges unrelaxable (`relax_tier = None`) since Mortis invokes Portage `ebuild`/`merge_helper.py` mid-wave. |
| **D3** | `complete_if_new_slot` on brand-new slot installs | **ADOPT (Wave 3)** | Extend `rdep_guard.rs` so brand-new slot installs (`libfoo:2` alongside installed `libfoo:1`) also trigger kept-VDB dependency scanning when `--rebuild-if-new-slot=y`. |
| **D4** | `_greedy_slots(..., blocker_lookahead=True)` on unslotted multi-slot root targets | **VERIFY & FORMALIZE (Wave 3)** | Add parity tests proving whether CDCL + `soft_requirements` already drops cross-slot-blocked older installed slots cleanly; document exact rule in `SEMANTICS.md`. |
| **D5** | 3-root cross-compilation (`BROOT` vs `ESYSROOT` vs `EROOT`) & `--root-deps` | **REJECT / DEFER** | Keep 2-root (`BROOT` read-only check vs `ROOT`); record explicitly in `COMPATIBILITY.md` §5 unless crossdev multi-root orchestration is scoped. |
| **D6** | 7-level inline autounmask escalation + mid-search USE-flip restarts | **FORMALIZE DIFFERENCE** | Keep Mortis's cleaner post-UNSAT CDCL proof-core autounmask (`SEMANTICS.md` §6); never clone mid-search mutation. |
| **D7** | `--ignore-soname-deps=n` (`DbapiProvidesIndex`) | **REJECT** | Non-default Portage feature; ELF safety is already guaranteed natively via `preserved-libs` + `depclean-lib-check` (`COMPATIBILITY.md` §5). |
| **D8** | ~15 niche CLI flags (`--nodeps`, `--quickpkg-direct`, `--onlydeps`, etc.) | **TRIAGE** | Explicitly reject unsafe/legacy flags (`--nodeps`, `--quickpkg-direct`, `--useoldpkg-atoms`, `--rebuild-if-new-{rev,ver}`) in `COMPATIBILITY.md` §5; defer benign additions (`--onlydeps`, `--update-if-installed`) until post-Wave 4 flag table cleanup. |
| **D9** | Path-as-target args (`.ebuild`, `/usr/bin/foo`) & bare-PN `acct-*`/`virtual` tie-break | **SPLIT** | Reject path-as-target in `COMPATIBILITY.md` §4/§5 (use `mortis belongs`); verify/adopt `acct-*`/`virtual` bare-PN deprioritization in `mortis-solver/src/target.rs` (Wave 3). |
| **D10** | Legacy EAPI < 4 `PROVIDE` virtuals | **REJECT** | Dead in `::gentoo`; log explicitly in `COMPATIBILITY.md` §5. |

### 4.2 Phased Implementation Waves (Wave 1 – Wave 5)

Every wave enforces `AGENTS.md` §4 (all prod `.rs` strictly `< 1,000` lines, subtraction-first,
no transitional shims, `docs/SEMANTICS.md` `RuleId` sync) and runs its listed `AGENTS.md` §5
verification gates before merge.

| Wave | Scope & Target Files | Live Bugs Fixed / Subtraction Goal | Mandatory Verification Gates (`AGENTS.md` §5) |
| --- | --- | --- | --- |
| **Wave 1**<br>*Foundation & Grammar SSoT* | Create `crates/mortis-store/src/sys/{mod,root_path,safe_fs,pgrp,env_scrub}.rs`; migrate `merge`, `solver`, `exec`, `mortis` callers; move 338L fast PMS validator from `binpkg_validate.rs` into `crates/mortis-pms/src/validate.rs`. | **Fixes `depclean_libs.rs:489` cross-root symlink escape**; deletes 3× `resolve_in_root`, 4× `safe_fs`, 5× env scrubbers; **net `-1,500..2,000L`**. | `fmt`, `clippy`, `doc`, `cargo test --workspace --locked`, `release-smoke`, parity `overlays-config`, `sync`, `depclean`, `merge --unroot always`. |
| **Wave 2**<br>*Snapshot IR, `PortageUniverse`, & `policy/`* | Make `load_repos*` strictly read-only; extract explicit cache-warm & binhost-refresh steps in Phase 0; introduce `ResolveSnapshot` + `--dump-snapshot` / `mortis replay` (with credential sanitization); create `mortis-solver/src/universe.rs` (`PortageUniverse`) and `policy/{visibility,disposition,routing,rank}.rs`; wire `depclean`/`why`/`deps_tree` onto `PortageUniverse`. | **Fixes 2 live `preferred_visible_subslot` drift bugs** (`candidates.rs:516,528`) and **2 live `depclean_dynamic.rs` drifts**; eliminates 6 VDB flags on `CandidateMeta` & hidden read-path disk writes. | All Wave 1 gates + parity `sat`, `matrix`, `tree`, `depclean` + offline snapshot-replay roundtrip & sanitization tests. |
| **Wave 3**<br>*Minimal 4-Layer Warm-`Solver` + D2/D3/D4/(D1)* | Refactor `provider/solve.rs` & `encode.rs` into the 4-layer warm-`Solver` (`ChoiceGroup::{AnyOf, MultiSlotAtom}`, `ForbidSolvables`, `KeptVdb => guard_deps`); delete Steps 2/3 & `rebuild_with_passes`; implement **D2** (`dag/graph.rs`), **D3** (`rdep_guard.rs`), **D4** verification + **D9** bare-PN check; implement **D1** Layer-4B guard once signed off; update `COMPATIBILITY.md` §5 for D5–D10. | Eliminates up to 16+8 full provider/cache rebuilds; closes `virtual/os-headers`->`virtual/libc` & `sys-apps/portage` cycle-safety gap; replaces brittle `depgraph.py:<line>` comments with `SEMANTICS.md` `RuleId`s. | Full `AGENTS.md` §5 suite (`fmt`, `clippy`, `doc`, `test`, Python unit tests, `check-cooldown`, `release-smoke`, ALL parity suites incl. `sat`, `matrix`, `tree`, `depclean`, `merge`, `binhost-merge`). |
| **Wave 4**<br>*Cordis `DurableTx`, CLI/Request Cleanup & Python Slim* | Add `<200L` `crates/mortis-kernel/src/tx.rs` (`DurableTx`) and migrate `mortis-merge/src/{transaction,transaction_unmerge}.rs`; group `ResolveRequest` into `#[serde(flatten)]` sub-policies (retiring legacy `autounmask_license`); unify `args_solver`/`default_opts`/`resume_opts` on `flag_defs.rs`; split 507L `--merge=portage` out of `merge_helper.py` into `portage_merge_fallback.py` + move `environment.bz2` extraction to Rust. | Compile-time enforcement of `AGENTS.md` §3 lock hierarchy & unlocked hooks; shrinks `merge_helper.py` `1,460L -> ~280L`; cuts CLI flag surgery from 6–8 files to 1–2 files; **net `-2,000+L`**. | Full `AGENTS.md` §5 suite + `py_compile` on all Python helpers + `merge` / `binhost-merge` parity under both `--merge=native` and `--merge=portage` + `--resume` CLI suite. |
| **Wave 5**<br>*Deferred / Conditional* | **Only when a real 2nd CI consumer exists** (e.g., LocezOS declarative `StrictPms` profile): introduce a small compile-time `SolverPolicyProfile` over `PortageUniverse` + `policy/` (disabling `--dynamic-deps`, binpkg ban loops, non-deep `rdep_guard`, `EMERGE_DEFAULT_OPTS`). | Explicitly avoids speculative "two-brain" untested boolean flags until a second profile runs in CI. | Dual-profile CI matrix (`PortageCompat` + `StrictPms`) + full `AGENTS.md` §5 suite. |

---

## 5. Non-Negotiable Anti-Rot Guardrails During Execution

1. **Strict 9-crate ceiling:** Zero new crates; OS safety lives in `mortis_store::sys`, fast PMS
   validation lives in `mortis-pms`, domain-free `DurableTx` lives in `mortis-kernel` (`<200L`).
2. **No ceremonial abstractions:** Use plain pure functions + enums + `#[derive(Ord)]` keys in
   `policy/` — never function-pointer gate arrays, dynamic plugins inside SAT, or a `trait SolvePass`.
3. **RuleId traceability (`SEMANTICS.md` gate):** Every Wave 2–4 solver or DAG change MUST link
   a stable `RuleId` (`PROJ-*`, `VIS-*`, `TRG-*`, `RANK-*`, `DEP-*`, `BLK-*`, `SOLVE-*`, `DAG-*`)
   and Portage symbol name (never ephemeral `depgraph.py:<line>` numbers).
4. **Net subtraction discipline:** Waves 1, 2, 3, and 4 each delete duplicated implementations and
   transitional wrappers in the same PR — never leaving parallel old/new code paths behind.
