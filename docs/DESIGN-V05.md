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
drag from rapid parity convergence (133k pure prod lines across 257 `.rs` files — excluding
test-named modules such as `args_tests_extra.rs`, 146.8k incl. inline `#[cfg(test)]`; 68 files in
the 800–999L band; 62% of the last 100 commits were parity patches):

| Rot Vector | Measured Baseline | Live Defects Caught |
| --- | --- | --- |
| **OS/FS/env duplication** | `resolve_in_root` 3×; `safe_fs` 4× (3,163L Rust + 285L Python); env scrubbers 5×+1 | **Active cross-root symlink escape** in `mortis-solver/src/depclean_libs.rs:489` (16L single-hop leaf check); 17-file `7ad1c6b` env fix |
| **Parallel PMS parser** | 338L zero-alloc PMS lexer/validator in `mortis-solver/src/provider/binpkg_validate.rs:387-724` | Duplicates `mortis-pms` grammar outside L0 |
| **Solver monolith & policy drift** | `provider/` 10,487L; `PortageProvider` 28 fields, `ProviderState` 18 caches, `CandidateMeta` 20 fields (6 VDB pref fields + `binpkg_no_equiv_ebuild`); 7 outer passes + 2 full rebuild loops in `solve.rs` (974L) | **2 live VDB-trigger drifts** (`candidates.rs::preferred_visible_subslot` vs `build_pkg_slot_candidates`); **2 live `depclean_dynamic.rs` drifts** (EAPI < 5 `IUSE_EFFECTIVE` & missing syntax checks) |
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
        sat["Stage A Warm-Universe Solver + Stage B DAG"]
        out["ResolveOutcome::{Ready, NeedsHydration, Conflict} | DepcleanPlan"]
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
2. **Zero disk/subprocess IO inside `mortis-solver`:** Move `@set` plugin expansion,
   `BrootResolver` loading, `UserPatchCache` scans, and `depclean_libs` ELF scans into snapshot
   assembly, and move `Manifest` + `!distdir.join(name).is_file()` download-size estimation
   (`crates/mortis-solver/src/dag/mod.rs:877-925`) to a **lightweight post-Phase-1 enrichment step
   over selected `Ebuild`s only** (avoiding eager full-tree `Manifest` scans across ~19k packages
   while keeping Phase 1 entrypoints `resolve(&ResolveSnapshot, &ResolveRequest) -> ResolveOutcome`
   and `depclean(&ResolveSnapshot, &DepcleanRequest) -> Result<DepcleanPlan, PlanError>` 100% pure).
3. **Explicit outer loops:** `pre-resolve` config regeneration (`mortis/src/startup.rs`),
   Stage 1/2 overlay hydration (`mortis-solver/src/hydrate.rs`), and `--autounmask-write`
   (`mortis/src/hook_exec/autounmask.rs`) remain explicit Phase-0 drivers wrapping Phase 1 via
   `ResolveOutcome`.

### 1.2 `ResolveSnapshot` IR & Offline `--dump-snapshot` / `mortis replay`

`ResolveSnapshot` lives in **L1 `mortis-store`** (which depends on L0 `mortis-pms` and
`mortis-plan` and owns `RepoIndex`/`VdbIndex`/`BinpkgIndex`), keeping the `L0 -> L1 -> L2` DAG
strictly acyclic; the two pure Phase-1 entrypoints (`resolve` and `depclean`), `ResolveOutcome`,
and the snapshot-bundle framing enum `SolveIntent` live in **L2 `mortis-solver`** (typed `Cpn`,
zero L0 bloat):

```rust
// crates/mortis-store/src/snapshot.rs (L1; in-memory IR backed by string-keyed `SnapshotWireDto`)
pub struct ResolveSnapshot {
    pub schema_version: u32,
    pub config: SnapshotConfig,              // normalized vars, profiles, rules, updates, sets (sanitized)
    pub repos: RepoIndex,                    // loaded metadata + pending UncachedEbuild list
    pub vdb: VdbIndex,                       // target EROOT /var/db/pkg
    pub broot_vdb: Option<VdbIndex>,         // host BROOT /var/db/pkg when ROOT != /
    pub binpkgs: BinpkgIndex,                // local $PKGDIR + cached remote binhosts
    pub user_patch_digests: BTreeMap<(Cpv, String), String>, // empty when /etc/portage/patches absent
    pub expanded_sets: BTreeMap<String, Vec<String>>,        // pre-expanded dynamic/owner/plugin @sets
}

// crates/mortis-solver/src/lib.rs (L2)
pub fn resolve(snap: &ResolveSnapshot, req: &ResolveRequest) -> ResolveOutcome;
pub fn depclean(snap: &ResolveSnapshot, req: &DepcleanRequest) -> Result<DepcleanPlan, PlanError>;

pub enum ResolveOutcome {
    Ready(Box<ResolvePlan>),
    NeedsHydration(BTreeSet<Cpn>),           // Stage 2 demand-driven overlay misses
    Conflict(Box<ConflictReport>),
}

/// Framing enum strictly for `--dump-snapshot` / `mortis replay` bundle serialization.
pub enum SolveIntent {
    Resolve(ResolveRequest),
    Depclean(DepcleanRequest),
}
```

- **Wire DTO & zero-dep invariants:** Never derive `serde_json` directly on non-string map keys
  (`(Cpv, String)`, `HashMap<Cpn, Vec<usize>>`) or derived lookup tables. Serialize a dedicated
  `SnapshotWireDto` in `mortis-store` using `Vec<...>` records and string keys, omitting derived
  `by_cpn` indexes (rebuilt deterministically on load). This keeps `mortis-pms` strictly
  **0 external deps** and reuses existing workspace `serde` / `serde_json` / `zstd` crates with
  **0 new entries in `Cargo.lock`**.
- **Fast-path preservation:** `user_patch_digests` preserves `mortis-store/src/packages_patches.rs`'s
  single-`read_dir` zero-traversal fast path when `<config_root>/etc/portage/patches` is absent or
  has no category directories, hashing only populated patch directories. Download sizes are
  populated post-Phase-1 on live runs and omitted/optional during offline `mortis replay`.
- **CLI workflow:** `mortis resolve --dump-snapshot <file.json.zst> ...` serializes
  `(SnapshotWireDto, SolveIntent)` right before Phase 1; `mortis replay <file.json.zst>` runs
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
| **`DurableTx` + `LockScope` (NEW, <200L)** | **`tx.rs`** | **HRTB `'s`-branded unlocked/locked-window typestate enforcing monotonic lock hierarchy, conditional rank advancement, unlocked hooks, and `DirectCommitToken`-gated direct-lock rename-before-unlock** | `mortis-merge/src/{transaction.rs, transaction_unmerge.rs, preserved.rs, protect.rs, elf/registry.rs}` |

Real `mortis-merge/src/transaction.rs` interleaves **5+ separate locked windows** with unlocked
external hooks (Step 0 `vdb` snapshot -> unlocked binpkg phases -> Step 1 `plib->vdb` preflight ->
unlocked `preinst` -> Steps 4–6 `confmem->plib->vdb` install -> Step 7 per-replaced-pkg unlocked
`prerm` + locked `confmem->vdb` diff-unlink + unlocked `postrm` -> Step 8a/8b locked
conditional-`plib->vdb` (`preserved.rs:265-275`) two-phase VDB commit -> Step 9 unlocked
`postinst` + optional `vdb` `#dir_mtime` re-consolidate + unlocked `env-update` -> Step 10 locked
`plib->vdb` `prune_unused_preserved`). Rather than a single linear pass, `mortis-kernel/src/tx.rs`
models **HRTB-branded repeatable locked windows** (`<200L`, zero external deps) where guards
cannot escape the closure and direct-locked files own their loaded data:

```rust
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

/// Invariant lifetime brand preventing any `LockScope` or lock guard from escaping `with_locked`.
type Brand<'s> = PhantomData<fn(&'s ()) -> &'s ()>;

/// Opaque zero-sized proof token constructible ONLY inside `DirectLock::commit_and_unlock`.
/// Required by `ConfMem::store_unlocked` and `PreservedLibRegistry::store_unlocked` so callers
/// holding `&T` via `Deref` cannot perform a mid-critical-section write outside unlock.
pub struct DirectCommitToken(());

/// Direct-locked resource owning `(data: T, guard: G)` (matching `ConfMem::load_locked` /
/// `PreservedLibRegistry::load_locked`). Because `DirectLock: Deref<Target = T>`, atomic
/// persistence requires the opaque `DirectCommitToken` minted solely by `commit_and_unlock`,
/// guaranteeing atomic rename occurs immediately before unlock.
#[must_use = "direct locks must exit via commit_and_unlock() or unchanged_unlock()"]
pub struct DirectLock<'s, T, G, const R: u8> { data: T, guard: G, _brand: Brand<'s> }
impl<'s, T, G, const R: u8> Deref for DirectLock<'s, T, G, R> {
    type Target = T;
    fn deref(&self) -> &T { &self.data }
}
impl<'s, T, G, const R: u8> DerefMut for DirectLock<'s, T, G, R> {
    fn deref_mut(&mut self) -> &mut T { &mut self.data }
}
impl<'s, T, G, const R: u8> DirectLock<'s, T, G, R> {
    pub fn commit_and_unlock<E>(
        self,
        store_atomic: impl FnOnce(&T, DirectCommitToken) -> Result<(), E>,
    ) -> Result<(), E> {
        let res = store_atomic(&self.data, DirectCommitToken(()));
        drop(self.guard); // strictly after atomic rename (AGENTS.md §3 & transaction.rs:514)
        res
    }
    pub fn unchanged_unlock(self) -> T { drop(self.guard); self.data }
}

/// Non-direct lock guard (e.g. `.portage_lockfile` on `vdb_dir`), branded to `'s`.
pub struct RankedLock<'s, G, const R: u8> { _guard: G, _brand: Brand<'s> }

/// Monotonic lock-rank token (`MAX_RANK` = highest lock rank acquired in this window).
pub struct LockScope<'s, const MAX_RANK: u8>(Brand<'s>);
impl<'s, const MAX_RANK: u8> LockScope<'s, MAX_RANK> {
    /// Advances the rank floor without locking (for conditional lock branches).
    pub fn advance<const R: u8>(self) -> LockScope<'s, R> {
        const { assert!(R > MAX_RANK, "lock hierarchy inversion") };
        LockScope(PhantomData)
    }
    /// Acquires a ranked lock with compile-time proof `R > MAX_RANK` (Rust 1.99 const assert).
    pub fn lock<const R: u8, G, E>(self, acquire: impl FnOnce() -> Result<G, E>)
        -> Result<(LockScope<'s, R>, RankedLock<'s, G, R>), E> {
        const { assert!(R > MAX_RANK, "lock hierarchy inversion") };
        Ok((LockScope(PhantomData), RankedLock { _guard: acquire()?, _brand: PhantomData }))
    }
    /// Acquires a direct-locked `(T, G)` resource with compile-time proof `R > MAX_RANK`.
    pub fn lock_direct<const R: u8, T, G, E>(self, acquire: impl FnOnce() -> Result<(T, G), E>)
        -> Result<(LockScope<'s, R>, DirectLock<'s, T, G, R>), E> {
        const { assert!(R > MAX_RANK, "lock hierarchy inversion") };
        let (data, guard) = acquire()?;
        Ok((LockScope(PhantomData), DirectLock { data, guard, _brand: PhantomData }))
    }
    /// Conditionally acquires a direct lock while advancing rank to `R` in both branches
    /// (supports `preserved.rs:265-275`: optional `PLIB(2)` before unconditional `VDB(3)`).
    pub fn lock_direct_if<const R: u8, T, G, E>(
        self,
        cond: bool,
        acquire: impl FnOnce() -> Result<(T, G), E>,
    ) -> Result<(LockScope<'s, R>, Option<DirectLock<'s, T, G, R>>), E> {
        const { assert!(R > MAX_RANK, "lock hierarchy inversion") };
        let locked = if cond {
            let (data, guard) = acquire()?;
            Some(DirectLock { data, guard, _brand: PhantomData })
        } else {
            None
        };
        Ok((LockScope(PhantomData), locked))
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
    /// Repeatable critical section: HRTB `'s` forbids returning or storing any guard in `R` or `Ctx`.
    pub fn with_locked<R, E>(
        &mut self,
        f: impl for<'s> FnOnce(LockScope<'s, 0>, &mut Ctx) -> Result<R, E>,
    ) -> Result<R, E> {
        f(LockScope(PhantomData), &mut self.ctx)
    }
}
```

In `mortis-merge`, domain ranks bind via zero-cost constants (`CONFMEM = 1`, `PLIB = 2`,
`VDB = 3`), and direct-locked stores require the opaque proof token
(`ConfMem::store_unlocked(&self, path, _tok: DirectCommitToken)` and
`PreservedLibRegistry::store_unlocked(&self, path, _tok: DirectCommitToken)`) so callers holding
`&T` through `Deref` cannot perform a mid-critical-section write outside `commit_and_unlock`.
Every `AGENTS.md` §3 rule becomes a **compile-time error**: acquiring `CONFMEM(1)` after `VDB(3)`
fails `const { assert!(1 > 3) }`; returning a lock guard or stashing it in `Ctx` fails HRTB `'s`
invariance; calling `tx.run_hook(...)` inside `with_locked` fails borrow checking; and Step 8a
(`preserved.rs:265-275`) calls `scope.lock_direct_if::<PLIB, ..>(need_plib, ...)?` ->
`scope2.lock::<VDB, ..>(...)?` ->
`plib.commit_and_unlock(|reg, tok| reg.store_unlocked(&reg_path, tok))?` **before** primary VDB
rename while `vdb` remains held, then drops `vdb` cleanly before Step 9 unlocked `pkg_postinst`.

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
     `sort_candidates` — **fixes both live drift bugs** (`candidates.rs::preferred_visible_subslot`
     vs `build_pkg_slot_candidates`: `==` vs `>=` on `same_ver_rebuild`, and missing `want_check &&`
     on `rebuilt_binpkg`).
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
   Each irreducible post-CDCL pass in `solve.rs` is a standalone, bounded pure function retaining
   a warm `PortageUniverse`: Layers 1–2 share one warm `Solver`, while rare Layer 3 verifiers
   reset only lightweight `SolverSession` (see Pillar 3) — zero shared mutable flags leaking
   between passes.

### 2.3 CLI, `ResolveRequest`, and Python Bridge Containment

- **Grouped `ResolveRequest` (`mortis-plan/src/request.rs`):** Group the 38 flat fields into
  five typed `#[serde(flatten)]` structs (`TraversalPolicy`, `BinpkgPolicy`, `RebuildPolicy`,
  `FilterPolicy`, `AutounmaskPolicy`) so `schema_version = 1` wire JSON stays backward-compatible
  while eliminating flat-struct bloat; retire legacy duplicate `autounmask_license` (deserialized
  as fallback into `AutounmaskPolicy::allow_license` during transition, removed from writers).
- **Extend Existing Flag Descriptor Table (`crates/mortis/src/flag_defs.rs`, 806L):**
  `flag_defs.rs` already owns the `FLAGS` table driving `flag_spec`/`flag_help`/`args`/`completions`.
  Extend it to also drive `args_solver`, `EMERGE_DEFAULT_OPTS` replay (`default_opts`), and
  `mtimedb["myopts"]` persistence (`resume_opts`), collapsing 8,391L across 16 files so a new
  option edits 1–2 files instead of 6–8 across 3 crates.
- **Python Bridge Slimming (Preserve Crate DAG!):** Do **not** merge L1 (`hydrate.rs`,
  `set_plugin.rs`), L3 (`merge_helper.py`), and L4 (`probe.py`) Python bridges — merging them
  would violate the `L1 -> L3 -> L4` DAG. Instead, inside L3 `mortis-exec`:
  1. Split the **507L cold-path `--merge=portage` backend** (`_cmd_merge_{ebuild,binpkg}`,
     `_cmd_unmerge`, `_cmd_finalize_wave` at `merge_helper.py:556-1062`) into a separate
     `portage_merge_fallback.py` loaded strictly when `--merge=portage`, legacy `.tbz2`, or
     `FEATURES=unmerge-backup`/`downgrade-backup` triggers, extracting the shared RPC/elog/fd-isolation
     preamble into a single `merge_common.py` concatenated at compile time so both helpers stay
     drift-free.
  2. Move `environment.bz2` decompression/staging and safe build-dir cleanup into pure-Rust
     `phase_env.rs` using `mortis_store::sys::safe_fs` + bundled `bzip2`, leaving
     `merge_helper.py` strictly owning `run-phase`, `elog-process`, and `env-update`.

---

## 3. Pillar 3 — Minimal 4-Layer Warm-Universe / Warm-`Solver` Topology

Direct analysis of `resolvo 0.13.0` (`solver/mod.rs:488-524`, `solver/cache.rs:18-48`,
`conflict.rs:196-335`) establishes two sharp design boundaries:
1. **Layers 1–2 (`Solver::solve` + optimization trials):** `Solver::solve(problem)` resets
   `SolverState` while **retaining `SolverCache<D>` intact**, so trial `PinBranches` constraints
   converge on ONE warm `Solver` with zero rebuilds and never leak into final `ConflictReport`s.
2. **Layer 3 (rare soundness verifiers — `<0.1%` unverified binpkgs & partial non-deep `rdep_guard`):**
   Injecting soundness rules into top-level `Problem::constraints` / `Problem::requirements` is
   **unsound in `resolvo`**: `Problem::constraints` emits `Root --[Constrains]--> banned` which
   trips `conflict/fixability.rs:176-184` (`hard_conflict = true` on `Root`, breaking
   `--autounmask-write`) and cannot undo cached `ForceRebuild`/`AnyOfGroup` in `SolverCache`;
   top-level `IF KeptVdb(K) => guard_deps` attributes UNSAT to `Root`, makes `Vdb(K)`'s deps a
   conjunctive `and_results` sibling of `AnyInSlot(K)` (poisoning `--autounmask-write`), and
   omits `solvable_typed_deps` (`dag/nomerge.rs`).
   **Clean resolution:** Hoist immutable **`PortageUniverse`** (~95% of current `rebuild_with_passes`
   cost: `UseEvaluator`, `ScopedUpdates`, `subslot_bindings`, `WorldMatcher`, `vdb_reverse_blockers`,
   `BrootResolver`) outside `SolverSession` (`Solver` + lightweight `ProviderState`). When rare
   Layer 3 fires, keep `PortageUniverse` warm and reset ONLY `SolverSession`!

Dissecting all 7 current steps in `provider/solve.rs` yields:

| Current Step (`solve.rs`) | First-Principles Verdict | Mathematical Reason / Proof | Target Layer |
| --- | --- | --- | --- |
| 1. `tighten_any_of` (Pass 1) | `MATHEMATICALLY_IRREDUCIBLE` | CDCL solves satisfiability, not lexicographic MaxSAT; VSIDS can pick `pos > 0` branch | **Layer 2A** (unified warm `Solver`) |
| 2. `tighten_multislot_unions` | **`CAN_COLLAPSE`** | Encode update-scoped multi-slot positive atoms as `ChoiceGroupKind::MultiSlotAtom(GroundedAtom)` (passing `owner_meta` into `encode_positive_atom` for finite `--deep=<N>` & `highest_matching_vdb_excluded_slot` gating; keyed by `(owner_sid, GroundedAtom)`, rendering `atom.to_string()`, `compare_candidates = false`). Eliminates `Requirement::Union` starvation in **1 pass**; residual drift merges into Layer 2A | Absorbed into Layer 0 + **Layer 2A** |
| 3. `tighten_any_of` (Pass 2) | **`CAN_ELIMINATE`** | Artifact of splitting Steps 1 & 2. In unified Layer 2A, split `tried_groups` into permanent **`unsat_groups`** (monotonic under added pins) vs progress-cleared **`evaded_groups`** (`!owner_kept` SAT trials cleared whenever another group commits a pin; bounded `<= 32`) | **Deleted** |
| 4. `prune_speculative_rebuilds` | `MATHEMATICALLY_IRREDUCIBLE` | True 2-level lexicographic objective (maximize `:=`/new-slot upgrades, then revert unneeded rebuilds); `Condition` cannot gate `favored` | **Layer 2B** (warm `Solver`) |
| 5. `find_unjustified_unequiv_binpkgs` (`MAX=16`) | **`CAN_COLLAPSE`** (warm universe) | Well-founded justification check is non-first-order (cycles); retaining `PortageUniverse` and resetting ONLY lightweight `SolverSession` avoids `Root` `Constrains` autounmask poisoning and stale `SolverCache` `ForceRebuild`/`AnyOfGroup` | **Layer 3A** (warm `PortageUniverse` / fresh `SolverSession`) |
| 6. `find_broken_kept_vdb_deps` (`MAX=8`) | `IRREDUCIBLE` loop / **`CAN_COLLAPSE`** universe rebuild | Lazy non-deep closed-world guard (`resolvo` lacks `Condition::Not` to exempt soft-blocked orphans); retaining `PortageUniverse` and resetting ONLY `SolverSession` keeps `Vdb(K)` owning its deps (`or_results` autounmask + `K` attribution + `nomerge`). **Also fixes live partial-`--emptytree` bug in `rdep_guard.rs:84`** (skip `complete_graph_vdb_idxs` ONLY when `!empty_tree`; under partial `--emptytree`, skip only expressions already in `complete_graph_guard_exprs[kept_idx]`) | **Layer 3B** (warm `PortageUniverse` / fresh `SolverSession`) |
| 7. Post-selection `REQUIRED_USE` | `MATHEMATICALLY_IRREDUCIBLE` | Upfront exclusion causes silent downgrades & `|| ()` hijacking and loses selected parent USE-lock context for autounmask | **Layer 4A** (0 re-solves) |

**Target Minimal Loop Topology (`crates/mortis-solver/src/provider/solve.rs`):**

```rust
// LAYER 0 (Once): Build immutable `PortageUniverse` (UseEvaluator, ScopedUpdates, subslot_bindings,
//                 WorldMatcher, vdb_reverse_blockers, BrootResolver) — NEVER rebuilt across passes!
let mut session_state = SoundnessState::default(); // banned_unequiv_binpkgs + complete_graph_vdb/exprs

let solved = loop {
    // Lightweight `SolverSession` borrows `&universe` + `&session_state` with fresh `SolverCache`.
    let (mut solver, base_reqs, soft_reqs) = SolverSession::new(&universe, &session_state, set_cache)?;

    // LAYER 1 — Base CDCL Satisfiability (warm SolverCache for Layers 1–2)
    let mut sol = solver.solve(
        Problem::new()
            .requirements(base_reqs.clone())
            .soft_requirements(soft_reqs.clone()),
    ).map_err(|e| build_conflict_report(e, &solver, &base_reqs))?;

    // LAYER 2 — Ephemeral Lexicographic Optimization on SAME warm Solver (0 rebuilds)
    let mut opt_constraints = Vec::new();
    // 2A: Unified `ChoiceGroupKind::{AnyOf, MultiSlotAtom}` tightening (`unsat_groups` permanent;
    //     `evaded_groups` cleared whenever any group commits a pin; <= MAX_CHOICE_TIGHTEN_PASSES)
    tighten_choice_groups(&mut solver, &base_reqs, &soft_reqs, &mut opt_constraints, &mut sol);
    // 2B: Revert unneeded speculative `:=` / `--rebuild-if-new-slot` rebuilds back to `Vdb` (<= 4)
    prune_speculative_rebuilds(&mut solver, &base_reqs, &soft_reqs, &mut opt_constraints, &mut sol);

    // LAYER 3 — Monotonic Soundness Verifiers (retain warm `PortageUniverse`, reset ONLY `SolverSession`)
    if let Some(unjustified) = find_unjustified_unequiv_binpkgs(solver.provider(), &sol) {
        check_budget(&mut binpkg_bans, MAX_BINPKG_BAN_PASSES)?; // fail closed
        session_state.banned_unequiv_binpkgs.extend(unjustified);
        continue; // clean `Candidates` + `AnyOfGroup`; zero `Root` `Constrains` autounmask poisoning
    }
    if let Some(broken_vdb) = find_broken_kept_vdb_deps(solver.provider(), &sol) {
        check_budget(&mut rdep_rounds, MAX_COMPLETE_GRAPH_PASSES)?; // fail closed
        session_state.record_broken_kept_vdb(broken_vdb); // per-expr dedup under partial --emptytree
        continue; // `Vdb(K)` owns its deps cleanly for `or_results` autounmask + `nomerge`
    }
    break solver.provider().finalize_solution(sol);
};

// LAYER 4 — Terminal Validation & Stage B DAG (0 re-solves)
check_post_select_required_use(&universe, &solved)?;               // 4A (VIS-10 / SOLVE-06)
check_invalid_use_downgrade_guard(&universe, &solved)?;            // 4B (D1 / SOLVE-07 — once signed off)
dag::order_plan(&universe, &solved)                                // Stage B 5-class DAG + D2 (DAG-05)
```

Notice the crucial monotonicity invariant: **Layer 2 runs before Layer 3** (so tightening or
reverting speculative rebuilds can eliminate unverified binpkgs or spurious version changes before
Layer 3 runs), while **Layer 3 resets only `SolverSession` without rebuilding `PortageUniverse`
or poisoning `ConflictReport` with synthetic `Root` edges**.

---

## 4. Pillar 4 — Portage D1–D10 Triage & Phased Implementation Waves

### 4.1 Underwater Portage Mechanisms (`D1`–`D10`)

| ID | Portage Mechanism | Disposition | Concrete Action / Design |
| --- | --- | --- | --- |
| **D1** | `packages_with_invalid_use_config` anti-downgrade guard (Gentoo bug #345979) | **`[recommended — pending final sign-off]`** | **Layer-4B post-SAT guard** (keeps fixed-USE CDCL clean): inspect selected candidates where a higher visible unbuilt ebuild in-slot failed *only* user-adjustable USE-deps (not `use.mask`/`use.force`/missing `IUSE`). Under `--autounmask=y`, refuse silent downgrade and emit `ConflictReport` with `package.use` `ConfigChange`; under `--autounmask=n`, keep fixed-USE solution with a loud `skipped_updates` warning. |
| **D2** | `_implicit_libc_deps` + `virtual/os-headers` ASAP + `sys-apps/portage` `RDEPEND` cycle shield | **MUST ADOPT (Wave 3)** | **Runtime safety:** dynamically resolve `virtual/os-headers` -> `virtual/libc` providers in Stage B `dag/graph.rs`, add implicit build-time ordering edges from post-`libc` builds to `libc`, and mark `sys-apps/portage` `RDEPEND` edges unrelaxable (`relax_tier = None`) since Mortis invokes Portage `ebuild`/`merge_helper.py` mid-wave. |
| **D3** | `complete_if_new_slot` on brand-new slot installs | **ADOPT (Wave 3)** | Extend `rdep_guard.rs` so brand-new slot installs (`libfoo:2` alongside installed `libfoo:1`) also trigger kept-VDB dependency scanning when `--rebuild-if-new-slot=y`. |
| **D4** | `_greedy_slots(..., blocker_lookahead=True)` on unslotted multi-slot root targets | **VERIFY & FORMALIZE (Wave 3)** | Add parity tests proving whether CDCL + `soft_requirements` already drops cross-slot-blocked older installed slots cleanly; document exact rule in `SEMANTICS.md`. |
| **D5** | 3-root cross-compilation (`BROOT` vs `ESYSROOT` vs `EROOT`) & `--root-deps` | **DEFERRED (Future Roadmap)** | Keep 2-root (`BROOT` read-only check vs `ROOT`) for v0.5; tracked as a future-release roadmap item in `docs/COMPATIBILITY.md` §5 (not a §5 rejection). |
| **D6** | 7-level inline autounmask escalation + mid-search USE-flip restarts | **FORMALIZE DIFFERENCE** | Keep Mortis's cleaner post-UNSAT CDCL proof-core autounmask (`SEMANTICS.md` §6); never clone mid-search mutation. |
| **D7** | `--ignore-soname-deps=n` (`DbapiProvidesIndex`) | **DEFERRED (Future Roadmap)** | Non-default Portage feature tracked for a future release in `docs/COMPATIBILITY.md` §5; ELF safety is already guaranteed natively via `preserved-libs` + `depclean-lib-check`. |
| **D8** | Niche CLI flags (`--nodeps`, `--onlydeps`, `--update-if-installed`, `--quickpkg-direct`, etc.) | **ALIGN WITH `COMPATIBILITY.md`** | `docs/COMPATIBILITY.md` §5 already lists `--nodeps`, `--onlydeps`, `--update-if-installed`, `--useoldpkg-atoms`, `--rebuild-if-new-{rev,ver}`, `--rebuild-if-unbuilt`, `--with-test-deps`, `--use-ebuild-visibility`, `--complete-graph-if-new-{ver,use}`, `--changed-deps-report`, etc. as intentionally omitted; add only missing `--quickpkg-direct` to §5. |
| **D9** | Path-as-target args (`.ebuild`, `/usr/bin/foo`) & bare-PN `acct-*`/`virtual` tie-break | **SPLIT** | Reject path-as-target in `COMPATIBILITY.md` §4/§5 (use `mortis belongs`); verify/adopt `acct-*`/`virtual` bare-PN deprioritization in `mortis-solver/src/target.rs` (Wave 3). |
| **D10** | Legacy EAPI < 4 `PROVIDE` virtuals | **REJECT** | Dead in `::gentoo`; log explicitly in `COMPATIBILITY.md` §5. |

### 4.2 Phased Implementation Waves (Wave 1 – Wave 5)

Every wave enforces `AGENTS.md` §4 (all prod `.rs` strictly `< 1,000` lines, subtraction-first,
no transitional shims, `docs/SEMANTICS.md` `RuleId` sync) and runs its listed `AGENTS.md` §5
verification gates before merge.

| Wave | Scope & Target Files | Live Bugs Fixed / Subtraction Goal | Mandatory Verification Gates (`AGENTS.md` §5) |
| --- | --- | --- | --- |
| **Wave 1**<br>*Foundation & Grammar SSoT* | Create `crates/mortis-store/src/sys/{mod,root_path,safe_fs,pgrp,env_scrub}.rs`; migrate `merge`, `solver`, `exec`, `mortis` callers; move 338L fast PMS validator from `binpkg_validate.rs` into `crates/mortis-pms/src/validate.rs`; sync `crates/mortis-pms/Cargo.toml:3` (`EAPI 0-8` -> `EAPI 0-9`). | **Fixes `depclean_libs.rs:489` cross-root symlink escape**; deletes 3× `resolve_in_root`, 4× `safe_fs`, 5× env scrubbers; **net `-1,500..2,000L`**. | `fmt`, `clippy`, `doc`, `cargo test --workspace --locked`, `release-smoke`, parity `overlays-config`, `sync`, `depclean`, `merge --unroot always`. |
| **Wave 2**<br>*Snapshot IR, `PortageUniverse`, & `policy/`* | Make `load_repos*` strictly read-only; extract explicit cache-warm & binhost-refresh steps in Phase 0; add `ResolveSnapshot` + string-keyed `SnapshotWireDto` (`mortis-pms` stays 0-dep, 0 new `Cargo.lock` crates, `packages_patches.rs` fast path preserved) + `--dump-snapshot` / `mortis replay`; move `Manifest`/`DISTDIR` download sizes to post-Phase-1 enrichment; create `mortis-solver/src/universe.rs` (`PortageUniverse`) and `policy/{visibility,disposition,routing,rank}.rs`; wire `depclean`/`why`/`deps_tree` onto `PortageUniverse`. | **Fixes 2 live VDB-trigger drift bugs** (`candidates.rs::preferred_visible_subslot` vs `build_pkg_slot_candidates`) and **2 live `depclean_dynamic.rs` drifts**; eliminates 6 VDB flags on `CandidateMeta` & hidden read-path disk writes. | All Wave 1 gates + parity `sat`, `matrix`, `tree`, `depclean` + offline snapshot-replay roundtrip & sanitization tests. |
| **Wave 3**<br>*Minimal 4-Layer Warm-Universe Solver + D2/D3/D4/(D1)* | Refactor `provider/solve.rs` & `encode.rs` into the 4-layer warm-`PortageUniverse` / fresh-`SolverSession` topology (`ChoiceGroupKind::{AnyOf, MultiSlotAtom}`, `owner_meta` gating, `unsat_groups` vs `evaded_groups`, deleting Steps 2/3 & full `PortageUniverse` rebuilds); **fix live partial-`--emptytree` bug in `rdep_guard.rs:84`**; implement **D2** (`dag/graph.rs`), **D3** (`rdep_guard.rs`), **D4** verification + **D9** bare-PN check; implement **D1** Layer-4B guard once signed off; add `--quickpkg-direct`, D9 path-as-target, and D10 `PROVIDE` to `COMPATIBILITY.md` §5 (keeping D5/D7 in roadmap). | Eliminates redundant `PortageUniverse` rebuilds across Layer 3 passes; fixes live partial-`--emptytree` `rdep_guard.rs:84` bug; closes `virtual/os-headers`->`virtual/libc` & `sys-apps/portage` cycle-safety gap; replaces brittle Portage line comments with `SEMANTICS.md` `RuleId`s. | Full `AGENTS.md` §5 suite (`fmt`, `clippy`, `doc`, `test`, Python unit tests, `check-cooldown`, `release-smoke`, ALL parity suites incl. `sat`, `matrix`, `tree`, `depclean`, `merge`, `binhost-merge`). |
| **Wave 4**<br>*Cordis `DurableTx`, CLI/Request Cleanup & Python Slim* | Add `<200L` HRTB-branded `crates/mortis-kernel/src/tx.rs` (`DurableTx`, `LockScope`, `DirectLock`, `DirectCommitToken`) and migrate `crates/mortis-merge/src/{transaction.rs, transaction_unmerge.rs, preserved.rs, protect.rs, elf/registry.rs}`; group `ResolveRequest` into `#[serde(flatten)]` sub-policies (retiring legacy `autounmask_license`); extend existing `crates/mortis/src/flag_defs.rs` to also drive `args_solver`/`default_opts`/`resume_opts`; split cold-path `--merge=portage` out of `merge_helper.py` into `portage_merge_fallback.py` with shared `merge_common.py` RPC preamble + move `environment.bz2` extraction to pure-Rust `phase_env.rs`. | Compile-time enforcement of `AGENTS.md` §3 lock hierarchy, non-escaping guards, unlocked hooks & direct-lock rename-before-unlock; separates `merge_common.py` + `merge_helper.py` + `portage_merge_fallback.py` without RPC duplication; cuts standard CLI flag surgery from 6–8 files to 3 files (`2` crates) and subtracts duplicated OS/FS/PMS/CLI parsers while adding `snapshot/`, D1/D2, `tx.rs`, and `phase_env.rs` capabilities (mechanically guarded by `scripts/check-arch.py`). | Full `AGENTS.md` §5 suite + `py_compile` on all Python helpers + `scripts/check-arch.py` + `merge` / `binhost-merge` parity under both `--merge=native` and `--merge=portage` + `--resume` CLI suite. |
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
