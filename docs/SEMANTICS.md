# mortis — Resolver & Execution Semantics

Canonical, permanent specification of `mortis`'s Portage-compatible semantic
contract across universe projection, dependency resolution, merge ordering, and
transactional execution. Links stable `RuleId`s across code and parity suites
(`scripts/parity_*.py`), eliminating ad-hoc per-bug patches and brittle Portage
line-number comments.

- **Scope:** Companion to [docs/ARCHITECTURE.md](ARCHITECTURE.md) (crate DAG &
  implementation layout), [docs/COMPATIBILITY.md](COMPATIBILITY.md) (user-facing
  contracts & §5 intentional rejections), [docs/HOOKS.md](HOOKS.md) (external
  lifecycle hook protocol), and [docs/DESIGN-V05.md](DESIGN-V05.md) (phased
  refactoring blueprint).
- **Status tags:** `[current]` = live on `main`; `[planned]` = locked-in design
  tracked in [docs/DESIGN-V05.md](DESIGN-V05.md) (not yet refactored on `main`);
  `[recommended]` = proposed semantic policy pending final sign-off.

## 1. End-to-End Spatiotemporal Pipeline & Transaction Boundary

`mortis` separates side-effectful preparation, pure planning, and imperative
per-package execution across **strictly 9 workspace crates** (no 10th crate;
OS/path/process safety primitives consolidate into `mortis_store::sys`
`[current]`):

```text
Phase 0 (Side-Effectful Prep)          Phase 1 (Pure Snapshot -> Plan)                Phase 2 (Imperative Wave)
─────────────────────────────          ───────────────────────────────                ─────────────────────────
CLI + EMERGE_DEFAULT_OPTS              resolve(&ResolveSnapshot, &ResolveRequest)     FetchUnits (EffectPlan)
 -> optional `upgrade --sync`           -> Stage A: CDCL SAT + warm-Universe loop      -> Parallel ebuild builds
 -> `pre-resolve` hooks                 -> Layer 4: Post-select validation                (4-gate admission + FIFO)
 -> explicit cache/binhost refresh      -> Stage B: 5-class DAG + Tarjan SCC           -> Serialized MergeTransaction
 -> outer NeedsHydration /              -> ResolveOutcome::{Ready, NeedsHydration,        Stage -> Unlocked/Locked Windows
    fixable-Conflict autounmask loop       Conflict} [current]                            (Hooks unlocked; LockScope<'s, RANK>
    (<= 8 `--autounmask-write` rounds) depclean(&ResolveSnapshot, &DepcleanRequest)        confmem->plib->vdb + 2-Phase Commit)
                                        -> DepcleanPlan [current]                      -> MtimeDb -> finalize_wave + `post-*`
```

- **`ResolveSnapshot` IR & `SolveIntent` `[current]`:** Hard read-only boundary
  between Phase 0 and Phase 1 via closed pure entrypoints
  `resolve(&ResolveSnapshot, &ResolveRequest) -> ResolveOutcome` and
  `depclean(&ResolveSnapshot, &DepcleanRequest) -> DepcleanPlan` — zero hidden
  write-on-read cache mutations (`repo-index-*.bin`, binhost HTTP refresh)
  during resolution; `SolveIntent = Resolve(ResolveRequest) |
  Depclean(DepcleanRequest)` frames `--dump-snapshot` / `mortis replay`
  bundles for deterministic offline replay.
- **`mortis-kernel` Cordis boundary `[current]`:** provides spatial pre-I/O
  `EffectPlan` collision checks (`mortis-solver/src/fetch_bridge.rs`,
  `mortis-fetch/src/effect.rs`, `mortis-exec/src/plan_dag.rs`), ephemeral LIFO
  `Journal` cleanup (staging temp files, FIFO pipe), CLI `Capabilities`/`weave`
  DI, and Cordis Option B compile-time two-phase persistence typestate
  (`mortis-kernel/src/tx.rs`, <200L, zero external deps, zero Portage types):
  repeatable unlocked/locked windows (`DurableTx<Ctx>` + invariant HRTB
  `'s`-branded `LockScope<'s, MAX_RANK>` with conditional
  `lock_direct_if`/`advance::<R>()` + data-owning `DirectLock<'s, T, G, R>`
  whose `commit_and_unlock` exclusively mints a single-use guard- and
  rank-bound opaque ZST `DirectCommitToken<'_, G, R>` required by
  `ConfMem::store_unlocked` (`G = ConfMemGuard`, module-private) and
  `PreservedLibRegistry::store_unlocked` (`G = PlibGuard`, module-private) so
  `Deref` blocks `store_unlocked` mid-critical-section and `G = ()` cannot
  forge commit proofs, paired with `unchanged_unlock`; standalone public
  `ConfMem::store` / `PreservedLibRegistry::store` are strictly for unlocked
  callers acquiring a fresh direct OFD lock). Typed rank-bound helpers in
  `mortis-merge/src/lock_rank.rs` (`lock_confmem`, `lock_plib`, `lock_plib_if`,
  `lock_vdb`) bind each lock acquisition to its fixed rank across
  `mortis-merge/src/{transaction,transaction_unmerge,preserved,protect,elf/registry}.rs`
  to enforce `AGENTS.md` §3 lock ordering (`CONFMEM(1) -> PLIB(2) -> VDB(3)`),
  atomic rename immediately before direct-lock release, and unlocked lifecycle
  hooks at compile time.

## 2. Universe Projection Pipeline (`PROJ-*`)

Precedence stack (`USE_ORDER` default `env:pkg:conf:defaults:pkginternal:features:repo:env.d`,
with `env.d` intentionally no-op per `COMPATIBILITY.md` §5):
`make.globals` -> cascading `make.profile` DAG (+ `/etc/portage/profile`) ->
`make.conf` (`*/*` `package.env` promoted into `conf`) -> `package.env` ->
`package.*` -> process `env` (+ CLI overrides).

| RuleId | Contract | Status & Owner |
| --- | --- | --- |
| `PROJ-01` | Chronological per-repo `profiles/updates` (`move`/`slotmove`) rewritten in-memory across VDB, binpkgs, user/profile `package.*`, targets, blockers, and `mortis-merge` replacing CPVs (preserving `physical_cpv` for disk lookups). | `[current]` unified at `PortageUniverse` (`mortis-solver/src/universe/mod.rs`), `mortis-store/src/{config,use_eval}/updates.rs`, `mortis-solver/src/updates.rs` |
| `PROJ-02` | `--dynamic-deps=y` (default): overlay live repo `*DEPEND`, `EAPI`, and `KEYWORDS` onto installed VDB packages while rewriting bound `:slot/subslot=` atoms **in-place** (never flattening `\|\| ( a:0/1= b )` disjunctions). | `[current]` `mortis-solver/src/universe/dynamic.rs` |
| `PROJ-03` | Recompute VDB/binpkg `iuse_effective = profile_iuse_effective ∪ explicit_IUSE ∪ (EAPI>=5 ? built_USE : ∅)`, ignoring stale on-disk `IUSE_EFFECTIVE`; pre-EAPI-5 implicit flags gated uniformly. | `[current]` single `PortageUniverse` helper (`mortis-solver/src/universe/mod.rs`) |
| `PROJ-04` | Cross-root (`ROOT != /`): load host `BROOT` VDB read-only per solve (zero process-global cache); honor `EPREFIX` / `PORTAGE_OVERRIDE_EPREFIX` `eroot()` consistently across store, solver, merge, and queries. | `[current]` `mortis-solver/src/provider/broot.rs`, `mortis-store/src/config/paths.rs` |
| `PROJ-05` | Single canonical `PortageUniverse` projection shared by SAT, `depclean`, `why`, `deps_tree`, and `doctor` (eliminating VDB-meta and visibility drift between SAT and `depclean`). | `[current]` `mortis-solver/src/policy/` + `mortis-solver/src/universe/` |

## 3. Candidate Visibility & Eligibility Table (`VIS-*`)

Evaluated lazily per touched candidate. `[current]` single pure
`policy::eval_visibility()` (`mortis-solver/src/policy/visibility.rs`), with
fast zero-alloc PMS validators consolidated in `mortis-pms/src/validate.rs`.

| RuleId | Applies To | Stage | Semantic Rule |
| --- | --- | --- | --- |
| `VIS-01` | Ebuild, Binpkg, VDB | `UpfrontExclude` | Supported EAPI `0–9` only (`layout.conf` `eapis-banned` is QA-only); EAPI 0 forbids `+`/`-` `IUSE` defaults. |
| `VIS-02` | Ebuild, Binpkg | `UpfrontExclude` | CLI/repo filters (`--exclude`, `--usepkg-{exclude,include}`, `--getbinpkg-{exclude,include}`, `--usepkg-exclude-live`, `--usepkgonly`). Exact overlap cancels with warning; VDB exempt from `--exclude`. |
| `VIS-03` | Ebuild, Binpkg, VDB | `UpfrontExclude` | `package.mask` / `package.unmask` (repo + profile + user cascade; `*/*` promotion). |
| `VIS-04` | Ebuild, Binpkg, VDB (SAT: `-G -u`; depclean: tier-2 `no_masks`) | `UpfrontExclude` | `ACCEPT_KEYWORDS` / `package.accept_keywords` (binpkg uses own `KEYWORDS`; VDB checked under `--usepkgonly -u` in SAT and tier-2 `no_masks` in `depclean`, with `PROJ-02` live overlay). |
| `VIS-05` | Ebuild, Binpkg, VDB | `UpfrontExclude` | `ACCEPT_LICENSE` (`@GROUP` + `\|\|` choice), `ACCEPT_PROPERTIES`, `ACCEPT_RESTRICT`. |
| `VIS-06` | Binpkg, VDB (SAT: `-G -u`; depclean: tier-2 `no_masks`) | `UpfrontExclude` | `CHOST` against `ACCEPT_CHOSTS` (default `[CHOST]`; VDB checked under `--usepkgonly -u` in SAT and tier-2 `no_masks` in `depclean`). |
| `VIS-07` | Ebuild, Binpkg, VDB | `UpfrontExclude` | Lazy PMS syntax & `IUSE_EFFECTIVE` membership check on `*DEPEND`, `LICENSE`, `PROPERTIES`, `RESTRICT`, `SRC_URI`, `REQUIRED_USE`. |
| `VIS-08` | Binpkg | `UpfrontExclude` | 5-tuple `(cpv, build_id, size, build_time, mtime)` local-shadows-remote; `--binpkg-respect-user-patches=y` SHA-256 check; `--changed-slot` slot drift; `--binpkg-respect-use` (`auto`); `--binpkg-changed-deps` (`auto`). |
| `VIS-09` | Binpkg (`-k`/`-g`) | `PostSolveVerify` | Atom-scoped `_equiv_ebuild_visible`: a binpkg with `binpkg_no_equiv_ebuild` is legal **iff** justified by a well-founded chain via an active atom having zero matching visible repo ebuilds (`SOLVE-04`). |
| `VIS-10` | Ebuild | `PostSelectGate` | **Deferred `REQUIRED_USE`:** NEVER excluded upfront (prevents silent downgrades and `\|\| ()` hijacking); validated on final selected `Ebuild`s with full incoming parent USE-dep lock context (`SOLVE-06`). |

## 4. VDB Disposition & Ranking Contract (`TRG-*`, `RANK-*`)

`[current]` single pure `policy::eval_vdb_disposition() -> VdbDisposition`
(`mortis-solver/src/policy/disposition.rs`) + `#[derive(Ord)]`
`CandidateRankKey` / `AnyOfBranchKey` (`mortis-solver/src/policy/rank.rs`),
with `binpkg_no_equiv_ebuild` kept on binpkg candidates (never conflated with
VDB disposition).

**`VdbDisposition` Precedence (`Keep` [hard shield] > `ForceExclude` > `Keep` [fallback / scope cutoff] > `PreferReplacement`):**
1. **`Keep` (hard shield):** CLI `--exclude` VDB exemption or partial `--emptytree`
   kept-VDB guard (`is_emptytree_guard`).
2. **`ForceExclude` (`ExclusionTag::ForceRebuild`):** `--emptytree` unconditionally
   (even when `!has_replacement`); `@preserved-rebuild` and unselective
   explicit/rebuild-set targets (`!is_selective()`) only when `has_replacement`.
3. **`Keep` (fallback / scope cutoff):** `!has_replacement`, beyond finite
   `--deep=<N>` (except active `:=` speculative triggers), or `!want_check`
   (`!is_root && !deep`) unless `TRG-09`.
4. **`PreferReplacement`** (composable `VdbTriggers` + `exact_origin: Option<SolvableId>` +
   `speculative` flag — multiple triggers may fire simultaneously, e.g. `--newrepo -u`
   combines `TRG-02` + `TRG-07` so a higher version still beats VDB if the preferred
   origin fails SAT; `beats_vdb` scope restricts which non-VDB candidates outrank VDB):

| RuleId | Trigger | Guard / Scope | `beats_vdb` Scope |
| --- | --- | --- | --- |
| `TRG-01` | Masked / invisible VDB (`[UD]`) | `want_check` (`hard_visible` fail always; `-u` missing equiv ebuild / `--usepkgonly` masks) | Any visible replacement (allows downgrade) |
| `TRG-02` | Repository origin switch (`--newrepo`) | `want_check`, `best.repo != installed.repo` (same-CPV only under `--usepkgonly`) | Exact preferred `SolvableId` only |
| `TRG-03` | USE / IUSE change (`-N` / `-U`) | `want_check`, `_reinstall_for_flags` non-empty | `ver >= installed` |
| `TRG-04` | Built-vs-live dep drift (`--changed-deps`) | `want_check`, `deps_changed_vs_ebuild` (strips bound `:=` & `virtual/libc`) | `ver >= installed` |
| `TRG-05` | Same-CPV slot/subslot change (`--changed-slot`) | `want_check`, live equiv ebuild `slot != installed` | `ver >= installed` (or new main slot) |
| `TRG-06` | `FEATURES="buildpkg-proactive"` | `-u && !usepkgonly`, wants binpkg, not `--buildpkg-exclude`, no valid binpkg | `ver >= installed` |
| `TRG-07` | Version upgrade (`-u`) | `want_check`, `top.ver > installed.ver` | `ver > installed` |
| `TRG-08` | Rebuilt binary (`--rebuilt-binaries`) | `want_check` (`auto` on `-uDK`/`-uDG` unlimited `--deep`), same-slot only: `bt != 0 && bt != vdb_bt` (no timestamp), or strictly `bt > vdb_bt && bt >= ts` with `--rebuilt-binaries-timestamp=<ts>` | Matching binpkg (`ver >= highest_visible_ebuild`) |
| `TRG-09` | Speculative `:=` sub-slot / `--rebuild-if-new-slot=y` | Pending sub-slot shift or unpinned higher main slot under `-uD`; **speculative** (reverted by `SOLVE-03` if dep held back) | `ver >= installed` |

- **`RANK-01` (Non-VDB replacement order, lower wins):**
  `binpkg_no_equiv_ebuild ASC` -> `version DESC` -> (if `--newrepo && !usepkgonly`:
  `repo_priority DESC`, `repo DESC`) -> `is_binpkg DESC` -> (binpkg tie-break:
  optional `use_mismatch ASC`, `build_time DESC`, `is_remote ASC`,
  `binrepo_priority DESC`, `build_id DESC`) -> `repo_priority DESC` -> `repo DESC`.
- **`RANK-02` (`\|\| ( ... )` branch ranking):**
  Standard mode follows Portage `dep_zapdeps` cohort promotion (`in_graph` /
  `installed_cpn` cohort promoting installed slots when `!want_update`, same-CPN
  upgrades without downgrades, and `in_graph` branches) -> binpkg -> viable
  non-blocking -> viable blocking-VDB -> unviable -> leftmost index. Under
  `--emptytree`, already-in-graph slots (`tier <= 3`) outrank rebuilding older
  standalone VDB slots (`tier 4`) per `COMPATIBILITY.md` §5.

## 5. Dependency-Class Routing & Blocker Semantics (`DEP-*`, `BLK-*`)

Single pure truth table `policy::route_dep_class` (`[current]`
`mortis-solver/src/policy/routing.rs`, shared across `resolvo_impl.rs`,
`broot.rs`, `depclean.rs`, `new_slot.rs`, and `rdep_guard.rs`):

| RuleId | `SolvableKind` | `DepClass` | Condition | Routing |
| --- | --- | --- | --- | --- |
| `DEP-01` | `Ebuild` / `Binpkg` | `BDEPEND`, `IDEPEND` | `cross_root == true` | `Ebuild`: `BDEPEND`, `IDEPEND` -> `CheckHostBroot` (`BrootUnsatisfied` if absent). `Binpkg`: `IDEPEND` -> `CheckHostBroot`; `BDEPEND` always `Drop` (even under `--with-bdeps=y`). |
| `DEP-02` | `Ebuild` / `Binpkg` | `DEPEND` | `cross_root && EAPI < 7` | `Ebuild`: `CheckHostBroot`; `Binpkg`: `Drop` (EAPI 7+ stays on target `ROOT`; 3-root `ESYSROOT` is a deferred roadmap item per §8). |
| `DEP-03` | `Ebuild` | All remaining active | Single-root or target-root | `FullRequire` (EAPI < 7 empty `\|\| ()` = true; EAPI 7+ = `__const__/empty-any-of`) |
| `DEP-04` | `Binpkg` | `IDEPEND`, `RDEPEND`, `PDEPEND` | `!cross_root` (`IDEPEND`) / always (`R`,`P`) | `FullRequire` (`IDEPEND` is NEVER dropped for binpkgs) |
| `DEP-05` | `Binpkg`, `Vdb` | `DEPEND`, `BDEPEND` | `include_vdb_bdeps` (`with_bdeps=y`, or `auto` on VDB when `!binpkgs && with_bdeps_auto!=n`) & target-root | `OptionalSatisfiable` (Portage `optional=True`: ignore build blockers, drop unresolvable historical deps) |
| `DEP-06` | `Vdb` | `RDEPEND`, `PDEPEND`, `IDEPEND` | `!deep` or beyond `--deep=<N>` | `VdbSubslotAndBlockers` (or `VdbSatisfiedOnly` / `FullRequire` when pulled by `rdep_guard` / `--complete-graph=y`); `FullRequire` when `deep_active` |

- **`BLK-01` Self-block exemption:** `!<cat/A-2` never blocks `A-2` in the same `(Cpn, Slot)`.
- **`BLK-02` Soft `!` vs Hard `!!`:** Soft blockers permit temporary file overlap (`Merge(new) -> Uninstall(old)`); hard blockers forbid overlap and enforce `Build(new) -> Uninstall(old) -> Merge(new)` under a `merge-wait` drain barrier.
- **`BLK-03` `ProtectedSlot` shield:** Non-VDB merges cannot auto-uninstall installed packages in `@system`, `@profile`, `@world` (unless superseded by another unblocked slot), matched by `!!`, or required by another kept VDB package.
- **`BLK-04` Global VDB reverse blockers:** Unconditional runtime blockers on *all* installed VDB packages are checked against newly merged candidates (Portage bug #128809) in both Stage A and Stage B.

## 6. Stage A SAT Encoding & Convergence State Machine (`SOLVE-*`)

**Core CDCL invariants (`[current]`):** (1) `NameKey::PkgSlot { cpn, slot }` with
`allow_multiple = false`, (2) fixed pre-evaluated USE per candidate, (3) synthetic
`AnyOfGroup` for asymmetric nested `\|\| ( ... )`, (4) lazy `resolvo::Condition`
(`NotSubslot` `And`/`Or`) for bound `:=` sub-slot consumers, (5) `ExclusionTag`
interned to `StringId` for exact UNSAT conflict proofs.

**Outer convergence topology (`[current]`):** `mortis-solver/src/provider/{session,solve}.rs`
splits immutable **`PortageUniverse`** + Layer-0 **`SolveEnv`** (`UseEvaluator`,
`ScopedUpdates`, `known_slots`, `subslot_bindings`, `WorldMatcher`,
`vdb_reverse_blockers`, `BrootResolver`, expanded root targets) from lightweight
**`SolverSession`** (`PortageProvider` + `Solver` + `ProviderState` caches) into
4 layers: Layers 1–2 run on **ONE warm `Solver` / `SolverCache`**, while rare
Layer-3 soundness verifiers keep `PortageUniverse`/`SolveEnv` 100% warm and reset
only `SolverSession` (avoiding `Root` `Constrains`/`and_results` autounmask
poisoning and stale `SolverCache` `ForceRebuild`/`AnyOfGroup` state):

| RuleId | Layer / Pass | Status & Bound | Semantic Invariant & Necessity |
| --- | --- | --- | --- |
| `SOLVE-01` | Layer 1: Base Sound Solve (`ChoiceGroupKind::{AnyOf, MultiSlotAtom(GroundedAtom)}`) | `[current]` unified `ChoiceGroup` | Encodes update-scoped multi-slot atoms (gated on `owner_meta` finite-`--deep` depth & `!highest_matching_vdb_excluded_slot`, keyed by `(owner_sid, GroundedAtom)`, displayed as `atom.to_string()`, `compare_candidates = false`) so `DecideQueue` cannot short-circuit on an older installed slot (eliminating separate `tighten_multislot_unions` + second `tighten_any_of`). Non-update mode keeps `Requirement::Union`. |
| `SOLVE-02` | Layer 2A: Unified Choice Tightening | `[current]` single `tighten_choice_groups` (<=32) | Irreducible: CDCL is satisfiability, not lexicographic MaxSAT; pins `PinBranches` in ephemeral `opt_constraints` on the warm `Solver`, guarding `owner_kept` and separating permanent `unsat_groups` from progress-cleared `evaded_groups`. |
| `SOLVE-03` | Layer 2B: Speculative Rebuild Pruning | `[current]` `prune_speculative_rebuilds` (<=4) | Irreducible 2-level objective on the warm `Solver`: maximize upstream `:=`/new-slot upgrades first, then pin unneeded speculative rebuilds back to `Vdb` to prune dead `BDEPEND`/`DEPEND`. |
| `SOLVE-04` | Layer 3A: Binpkg Justification Verifier (`VIS-09`) | `[current]` warm `PortageUniverse` + fresh `SolverSession` (<=16) | Well-founded reachability prevents cyclic self-justification and `{P: foo, Q: >=foo-2}` false UNSAT; resetting only `SolverSession` keeps `Candidates`/`AnyOfGroup`/`ConflictGraph` clean for `--autounmask-write`. |
| `SOLVE-05` | Layer 3B: Kept-VDB `rdep_guard` (`complete_if_new_{ver,use}` + `blocked_vdb_idxs`) | `[current]` warm `PortageUniverse` + fresh `SolverSession` + partial-`--emptytree` per-expr dedup (<=8) | Irreducible lazy non-deep closed-world soundness (`resolvo` has no `Condition::Not` to exempt soft-blocked orphans); mutually-exclusive new slots are guarded by `vdb_blockers + blocked_vdb_idxs` while non-mutually-exclusive `:=` new-slot migration is handled by `subslot_bindings + track_new_slots`; keeping `Vdb(K)` deps inside `get_dependencies` preserves `or_results([Vdb(K), Ebuild(K)])` autounmask, `K` attribution, and `nomerge` edges. |
| `SOLVE-06` | Layer 4A: Post-Selection `REQUIRED_USE` + Phase-0 Autounmask | `[current]` 0 re-solves (`REQUIRED_USE`); <=8 Phase-0 config-write rounds | Validates `VIS-10` on final selected `Ebuild`s with parent USE locks; on `Conflict::is_purely_fixable()`, Phase 0 invokes `config-writer` / `zz-mortis` with Mixed-UNSAT & contradiction guards (`docs/HOOKS.md`). |
| `SOLVE-07` | Layer 4B: `packages_with_invalid_use_config` Anti-Downgrade Guard (D1) | `[current]` (0 re-solves) | Keeps fixed-USE CDCL clean; post-SAT detects if a higher unbuilt ebuild failed *only* a user-adjustable USE-dep: under `--autounmask=y` refuses silent downgrade with `package.use` fix; under `--autounmask=n` keeps fixed-USE plan with loud `skipped_updates` warning. |

*(Multi-slot unslotted root blocker lookahead D4: `[current]` hard union +
per-slot `soft_requirements` ordered highest installed slot first: soft `!`
blockers cleanly drop blocked older installed slots (`[uninstall]`) and reverse
soft blockers hold older slots at VDB while upgrading higher slots; hard `!!`
blockers never auto-uninstall (`BLK-02`/`BLK-03`: unslotted `-u` holds back the
hard-blocking slot; explicit target on the blocking slot fails UNSAT `Blocker`).)*

## 7. Stage B Merge Ordering & Cycle-Breaking Table (`DAG-*`)

| RuleId | Contract | Status |
| --- | --- | --- |
| `DAG-01` | **7-tier `EdgeKind::relax_tier`:** Tier 1: `PDEPEND`, binpkg `BDEPEND`/`DEPEND`; Tier 2: `SoftBlocker`; Tier 3: VDB-sat `RDEPEND`; Tier 4: VDB-sat `BDEPEND`/`DEPEND`/`IDEPEND`/`RDEPEND(:=)`; Tier 5: non-VDB-sat `RDEPEND`; Tier 6: non-VDB-sat binpkg `RDEPEND(:=)`; Tier 7: running-root `sys-apps/portage` VDB-sat `RDEPEND`/`RDEPEND(:=)`. **Unbreakable (`None`):** `HardBlocker`, non-VDB-sat ebuild `BDEPEND`/`DEPEND`/`IDEPEND`/`RDEPEND(:=)`, running-root `sys-apps/portage` non-VDB-sat `RDEPEND`/`RDEPEND(:=)`. | `[current]` `mortis-solver/src/dag/mod.rs` |
| `DAG-02` | **Tarjan SCC + single-edge-per-SCC cut (D-15) + Kahn topo sort:** Emits strictly acyclic `PlannedDep` (`target_index < action_index`); prefers single minimum-tier edge cut per SCC. | `[current]` `mortis-solver/src/dag/graph.rs` |
| `DAG-03` | **Strict-cycle diagnostics:** On unbreakable build/hard-blocker/Portage-`RDEPEND` cycles, emits `ConflictReason::Cycle` with graph-verified `USE="..." mortis weave -1` toggles (<=3) and `-k`/`-g` binpkg bootstrap hints. | `[current]` `mortis-solver/src/dag/cycle_diag.rs` |
| `DAG-04` | **Hard-blocker & `merge-wait` execution invariant:** `HardBlocker` wires `Build(new) -> Uninstall(old) -> Merge(new)`; `merge-wait` drains `active_builds == 0` for `@system`, toolchain CPNs, and `HardBlocker` pairs. | `[current]` `mortis-exec/src/plan_dag.rs` |
| `DAG-05` | **Bootstrap toolchain & Portage runtime shield (D2):** Dynamically resolve `virtual/os-headers` -> `virtual/libc` providers from active merge graph + VDB fallback (honoring `profiles/updates` & active USE), order `os-headers` before `libc` (priority buckets + cycle-safe `L -> H` edge), inject post-topo-sort implicit buildtime `Depend` edges from subsequent `Ebuild`s to `libc` (`!cross_root`), and shield running-root `sys-apps/portage` `RDEPEND`s (protects mid-wave `ebuild`/`merge_helper.py` execution). | `[current]` `mortis-solver/src/dag/{toolchain,graph,mod}.rs` |

## 8. Portage Subsystem Ownership Map & No-Flag-Sprawl PR Gate

| Portage Symbol | `RuleId` | Mortis Owner | Parity & Test Suites |
| --- | --- | --- | --- |
| `create_depgraph_params`, `_frozen_depgraph_config` | `VIS-02` | `mortis-plan/src/request.rs`, `mortis-solver/src/provider/exclude.rs` | `scripts/parity_matrix.py` (`M*`) |
| `FakeVartree._apply_dynamic_deps`, `update_dbentry` | `PROJ-01..03`, `PROJ-05` | `mortis-solver/src/universe/{mod,dynamic}.rs`, `mortis-solver/src/updates.rs` | `scripts/parity_matrix.py`, `scripts/parity_overlays_config.py` (`C15`) |
| `Package._eval_visibility`, `depgraph._pkg_visibility_check`, `_equiv_ebuild_visible`, `_want_update_pkg`, `_reinstall_for_flags`, `_changed_deps` | `VIS-01..10`, `TRG-01..09`, `RANK-01` | `mortis-store/src/use_eval/`, `mortis-pms/src/validate.rs`, `mortis-solver/src/policy/{visibility,disposition,rank}.rs` | `scripts/parity_matrix.py` (`M100*`, `M101*`), `scripts/parity_eapi.py`, `scripts/parity_tree.py` |
| `dep_zapdeps`, `_greedy_slots` | `RANK-02`, `SOLVE-01..02` | `mortis-solver/src/provider/{encode,graph_bfs,session,solve}.rs` | `scripts/parity_matrix.py`, `mortis-solver/tests/{blockers_anyof,wave3_solver}.rs` |
| `_slot_operator_update_probe`, `_eliminate_rebuilds` | `TRG-09`, `SOLVE-03` | `mortis-solver/src/provider/{subslot,new_slot,solve}.rs` | `scripts/parity_matrix.py` (`M100b`), `mortis-solver/tests/sat_audit_parity.rs` |
| `_complete_graph` | `DEP-06`, `SOLVE-05` | `mortis-solver/src/provider/rdep_guard.rs` | `scripts/parity_matrix.py`, `mortis-solver/tests/solver_hardening.rs` |
| `_validate_blockers`, `BlockerDB` | `BLK-01..04` | `mortis-solver/src/provider/{encode,vdb_blockers}.rs`, `mortis-solver/src/dag/blocker_safety.rs` | `scripts/parity_matrix.py`, `mortis-solver/tests/blockers_anyof.rs` |
| `_serialize_tasks`, `_implicit_libc_deps`, `circular_dependency` | `DAG-01..05` | `mortis-solver/src/dag/{mod,graph,toolchain,cycle_diag}.rs`, `mortis-exec/src/plan_dag.rs` | `mortis-solver/tests/cycle_hints.rs`, `mortis-solver/tests/wave2_solver_dag.rs`, `mortis-solver/tests/wave3_dag_target.rs` |
| `_display_autounmask`, `slot_collision`, `packages_with_invalid_use_config` | `SOLVE-06..07` | `mortis-solver/src/conflict/{mod,invalid_use}.rs`, `mortis/src/hook_exec/` | `mortis-solver/tests/{autounmask,wave3_solver}.rs`, `scripts/parity_overlays_config.py` (`A01`) |
| `dblink.treewalk`, `PreservedLibsRegistry`, `ConfMem` | §1 Phase 2 | `mortis-merge/src/`, `mortis-exec/src/native_merge.rs` | `scripts/parity_merge_{torture,deep}.py`, `scripts/parity_binhost_merge.py` |

- **Intentionally omitted / rejected Portage internals** (`Backtracker`, `_solve_non_slot_operator_slot_conflicts`, `FakeVartree` `\|\|` flattening, overlapping `\|\| ()` DNF `minimize_slots` quirk, old-style `PROVIDE` [D10], path-as-target [D9], and omitted legacy CLI flags [D8, incl. `--quickpkg-direct`]) are tracked in [docs/COMPATIBILITY.md](COMPATIBILITY.md) §5 + `scripts/parity_non_goals.py`.
- **Deferred future-roadmap items** (not §5 rejections): 3-root `ESYSROOT` / `--sysroot` crossdev multi-root orchestration (D5) and opt-in `--ignore-soname-deps=n` binhost ABI SAT (D7), tracked in [docs/COMPATIBILITY.md](COMPATIBILITY.md) §5's operational roadmap.

### Mandatory "No-Flag-Sprawl" PR Review Gate

Before merging any Portage parity fix into `mortis-solver` or `mortis-store`:
1. **Place it in this spec first** under a stable `RuleId` (`PROJ-*`/`VIS-*`/`TRG-*`/`RANK-*`/`DEP-*`/`BLK-*`/`SOLVE-*`/`DAG-*`) — or explicitly reject it as a greedy-search artifact in [docs/COMPATIBILITY.md](COMPATIBILITY.md) §5.
2. **Quarantine complexity cleanly** across the 4 architectural seams: (i) *Gate Projection* (`PROJ-*`), (ii) *Pure `policy/` functions & `#[derive(Ord)]` rank keys* (`VIS-*`/`TRG-*`/`RANK-*`/`DEP-*`), (iii) *Effect-as-Return* (`ResolveOutcome`), (iv) *Isolated bounded passes* (`SOLVE-*`).
3. **Hard prohibitions:** Never add another ad-hoc boolean to `CandidateMeta` / `ProviderState` when an existing `VdbDisposition` / visibility / routing function owns it; never duplicate VDB/visibility logic between SAT and `depclean`; never cite brittle Portage line numbers (`depgraph.py:<line>`) in comments — cite stable Portage symbol names + `RuleId`.
