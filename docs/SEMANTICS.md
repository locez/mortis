# Resolver & Execution Semantics

Canonical rule reference for `mortis`'s Portage-compatible dependency solver
and DAG scheduler. Stable `RuleId`s (`PROJ-*`, `VIS-*`, `TRG-*`, `RANK-*`,
`DEP-*`, `BLK-*`, `SOLVE-*`, `DAG-*`) are cited across `mortis-solver` and
parity suites in place of brittle Portage source line numbers.

Companions: [ARCHITECTURE.md](ARCHITECTURE.md) (workspace overview, execution
pipeline, and lock-ordered merge transactions),
[COMPATIBILITY.md](COMPATIBILITY.md) (user-facing contracts and §5 non-goals),
and [HOOKS.md](HOOKS.md) (external lifecycle hooks).

## 1. Pure Solver Boundary

All dependency planning runs through two pure, zero-I/O entrypoints over an
immutable `ResolveSnapshot` (`mortis-solver/src/lib.rs`):

- `resolve(&ResolveSnapshot, &ResolveRequest) -> ResolveOutcome`
  (`Ready`, `NeedsHydration`, or `Conflict`)
- `depclean(&ResolveSnapshot, &DepcleanRequest) -> Result<DepcleanPlan, PlanError>`

Host I/O—config loading, optional `--sync`, `pre-resolve` hooks, binhost HTTP
refresh, demand-driven overlay hydration, `--autounmask-write` config edits
(capped at 8 rounds), and post-solve distfile size lookup—lives strictly outside
this boundary. `SolveIntent` frames `Resolve` / `Depclean` requests for offline
`--dump-snapshot` and `mortis replay`.

## 2. Universe Projection (`PROJ-*`)

Precedence follows Portage `USE_ORDER` (`env:pkg:conf:defaults:pkginternal:features:repo:env.d`,
with `env.d` intentionally a no-op per [COMPATIBILITY.md](COMPATIBILITY.md) §5):
`make.globals` -> cascading `make.profile` DAG (+ `/etc/portage/profile`) ->
`make.conf` -> `package.env` -> `package.*` -> process `env` and CLI overrides.

| RuleId | Contract | Owner |
| --- | --- | --- |
| `PROJ-01` | Apply per-repo `profiles/updates` (`move`/`slotmove`) chronologically in memory across VDB, binpkgs, `package.*`, targets, blockers, and merge replacements while keeping `physical_cpv` for disk lookups. | `universe/mod.rs`, `mortis-store/src/{config,use_eval}/updates.rs`, `mortis-solver/src/updates.rs` |
| `PROJ-02` | Under `--dynamic-deps=y` (default), overlay live repo `*DEPEND`, `EAPI`, and `KEYWORDS` onto installed VDB packages, substituting bound `:slot/subslot=` atoms in place without flattening `\|\| ( ... )`. | `universe/dynamic.rs` |
| `PROJ-03` | Recompute VDB/binpkg `iuse_effective = profile_iuse_effective ∪ explicit_IUSE ∪ (EAPI >= 5 ? built_USE : ∅)`, ignoring stale on-disk `IUSE_EFFECTIVE`; gate pre-EAPI-5 implicit flags uniformly. | `universe/mod.rs` |
| `PROJ-04` | Under `ROOT != /`, load host `BROOT` VDB read-only per solve (no global cache) and honor `EPREFIX` / `PORTAGE_OVERRIDE_EPREFIX` consistently across store, solver, merge, and queries. | `provider/broot.rs`, `mortis-store/src/config/paths.rs` |
| `PROJ-05` | Share one canonical `PortageUniverse` projection across SAT, `depclean`, `why`, `deps_tree`, and `doctor` so VDB metadata and visibility cannot drift. | `universe/`, `policy/` |

## 3. Candidate Visibility & Eligibility (`VIS-*`)

Evaluated lazily per touched candidate by `policy::eval_visibility()`
(`mortis-solver/src/policy/visibility.rs`), backed by zero-alloc PMS validators
in `mortis-pms/src/validate.rs`.

| RuleId | Applies To | Stage | Rule |
| --- | --- | --- | --- |
| `VIS-01` | Ebuild, Binpkg, VDB | Upfront | Supported EAPI `0–9` only (`layout.conf` `eapis-banned` is QA-only); EAPI 0 forbids `+`/`-` `IUSE` defaults. |
| `VIS-02` | Ebuild, Binpkg | Upfront | CLI/repo filters (`--exclude`, `--usepkg-{exclude,include}`, `--getbinpkg-{exclude,include}`, `--usepkg-exclude-live`, `--usepkgonly`). Exact overlap cancels with a warning; VDB is exempt from `--exclude`. |
| `VIS-03` | Ebuild, Binpkg, VDB | Upfront | `package.mask` / `package.unmask` cascade across repo, profile, and user config (`*/*` promoted). |
| `VIS-04` | Ebuild, Binpkg, VDB (`-G -u`; `depclean` tier-2) | Upfront | `ACCEPT_KEYWORDS` / `package.accept_keywords` (binpkgs use their own `KEYWORDS`; VDB checked under `--usepkgonly -u` and `depclean` tier-2 `no_masks`, with `PROJ-02` live overlay). |
| `VIS-05` | Ebuild, Binpkg, VDB | Upfront | `ACCEPT_LICENSE` (`@GROUP` expansion + `\|\|` choice), `ACCEPT_PROPERTIES`, `ACCEPT_RESTRICT`. |
| `VIS-06` | Binpkg, VDB (`-G -u`; `depclean` tier-2) | Upfront | `CHOST` against `ACCEPT_CHOSTS` (default `[CHOST]`; VDB checked under `--usepkgonly -u` and `depclean` tier-2 `no_masks`). |
| `VIS-07` | Ebuild, Binpkg, VDB | Upfront | Lazy PMS syntax and `IUSE_EFFECTIVE` membership check on `*DEPEND`, `LICENSE`, `PROPERTIES`, `RESTRICT`, `SRC_URI`, and `REQUIRED_USE`. |
| `VIS-08` | Binpkg | Upfront | Local shadows remote on `(cpv, build_id, size, build_time, mtime)`; enforces `--binpkg-respect-user-patches=y` SHA-256, `--changed-slot`, `--binpkg-respect-use` (`auto`), and `--binpkg-changed-deps` (`auto`). |
| `VIS-09` | Binpkg (`-k`/`-g`) | Post-solve | A binpkg without a matching visible repo ebuild (`binpkg_no_equiv_ebuild`) is valid only if justified by a well-founded chain through an active atom with zero matching visible ebuilds (`SOLVE-04`). |
| `VIS-10` | Ebuild | Post-select | Deferred `REQUIRED_USE`: never excluded upfront (avoids silent downgrades and `\|\| ()` distortion); checked on final selected ebuilds with full incoming USE-dep context (`SOLVE-06`). |

## 4. VDB Disposition & Ranking (`TRG-*`, `RANK-*`)

Computed by `policy::eval_vdb_disposition()` (`mortis-solver/src/policy/disposition.rs`)
and `#[derive(Ord)]` keys in `policy/rank.rs`. `binpkg_no_equiv_ebuild` stays on
binpkg candidate metadata and is never conflated with VDB disposition.

**`VdbDisposition` precedence** (`Keep` [hard shield] > `ForceExclude` > `Keep` [scope cutoff] > `PreferReplacement`):

1. **`Keep` (hard shield):** CLI `--exclude` VDB exemption or partial `--emptytree` kept-VDB guard.
2. **`ForceExclude` (`ForceRebuild`):** `--emptytree` unconditionally (even without a replacement); `@preserved-rebuild` and unselective explicit targets when a replacement exists.
3. **`Keep` (fallback / scope cutoff):** No replacement, beyond finite `--deep=<N>` (except active `TRG-09`), or outside update scope (`!is_root && !deep`) unless `TRG-09`.
4. **`PreferReplacement`:** Composable `VdbTriggers` plus optional `TRG-02` `exact_origin` (so e.g. `--newrepo -u` still allows a higher version if the preferred origin fails SAT). Each trigger restricts which replacements beat VDB:

| RuleId | Trigger | Guard / Scope | Replacement Beats VDB When |
| --- | --- | --- | --- |
| `TRG-01` | Masked / invisible VDB (`[UD]`) | In scope (`hard_visible` fail always; `-u` missing equiv ebuild / `--usepkgonly` masks) | Any visible replacement (allows downgrade) |
| `TRG-02` | Repository switch (`--newrepo`) | In scope, `best.repo != installed.repo` (same CPV only under `--usepkgonly`) | Exact preferred candidate only |
| `TRG-03` | USE / IUSE change (`-N` / `-U`) | In scope, effective flag or IUSE set changed | `ver >= installed` |
| `TRG-04` | Built-vs-live dep drift (`--changed-deps`) | In scope, runtime deps differ from live ebuild (ignoring bound `:=` & `virtual/libc`) | `ver >= installed` |
| `TRG-05` | Same-CPV slot/sub-slot change (`--changed-slot`) | In scope, live equiv ebuild `slot != installed` | `ver >= installed` (or new main slot) |
| `TRG-06` | `FEATURES="buildpkg-proactive"` | `-u && !usepkgonly`, wants binpkg, not `--buildpkg-exclude`, no valid binpkg | `ver >= installed` |
| `TRG-07` | Version upgrade (`-u`) | In scope, `top.ver > installed.ver` | `ver > installed` |
| `TRG-08` | Rebuilt binary (`--rebuilt-binaries`) | In scope (`auto` on `-uDK`/`-uDG` unlimited `--deep`), same slot only: `bt != 0 && bt != vdb_bt`, or `bt > vdb_bt && bt >= ts` with `--rebuilt-binaries-timestamp` | Matching binpkg with `ver >= highest_visible_ebuild` |
| `TRG-09` | Speculative `:=` sub-slot or `--rebuild-if-new-slot=y` | Pending sub-slot shift or unpinned higher main slot under `-uD`; reverted by `SOLVE-03` if upstream stays put | `ver >= installed` |

- **`RANK-01` (Non-VDB replacement order, lower wins):**
  `binpkg_no_equiv_ebuild ASC` -> `version DESC` -> (if `--newrepo && !usepkgonly`:
  `repo_priority DESC`, `repo DESC`) -> `is_binpkg DESC` -> (binpkg tie-break:
  optional `use_mismatch ASC`, `build_time DESC`, `is_remote ASC`,
  `binrepo_priority DESC`, `build_id DESC`) -> `repo_priority DESC` -> `repo DESC`.
- **`RANK-02` (`\|\| ( ... )` branch ranking):**
  Matches Portage `dep_zapdeps` cohort promotion (promoting installed slots when
  not updating, same-CPN upgrades without downgrades, and already-in-graph
  branches) -> binpkg -> viable non-blocking -> viable blocking-VDB -> unviable
  -> leftmost index. Under `--emptytree`, already-in-graph slots outrank
  rebuilding older standalone VDB slots per [COMPATIBILITY.md](COMPATIBILITY.md) §5.

## 5. Dependency-Class Routing & Blockers (`DEP-*`, `BLK-*`)

Single pure truth table `policy::route_dep_class` (`mortis-solver/src/policy/routing.rs`),
shared by SAT, `BROOT`, `depclean`, new-slot tracking, and `rdep_guard`:

| RuleId | Kind | DepClass | Condition | Routing |
| --- | --- | --- | --- | --- |
| `DEP-01` | `Ebuild` / `Binpkg` | `BDEPEND`, `IDEPEND` | `cross_root == true` | `Ebuild`: check host `BROOT` (`BrootUnsatisfied` if absent). `Binpkg`: check host `BROOT` for `IDEPEND`; always `Drop` `BDEPEND`. |
| `DEP-02` | `Ebuild` / `Binpkg` | `DEPEND` | `cross_root && EAPI < 7` | `Ebuild`: check host `BROOT`; `Binpkg`: `Drop`. (EAPI 7+ stays on target `ROOT`.) |
| `DEP-03` | `Ebuild` | Remaining active | Single-root or target-root | `FullRequire` (EAPI < 7 empty `\|\| ()` is true; EAPI 7+ is unsatisfiable). |
| `DEP-04` | `Binpkg` | `IDEPEND`, `RDEPEND`, `PDEPEND` | `!cross_root` (`IDEPEND`) / always (`R`, `P`) | `FullRequire` (`IDEPEND` is never dropped for binpkgs). |
| `DEP-05` | `Binpkg`, `Vdb` | `DEPEND`, `BDEPEND` | `with_bdeps=y`, or `auto` on VDB when `!binpkgs` | `OptionalSatisfiable` (ignore build blockers; drop unresolvable historical deps). |
| `DEP-06` | `Vdb` | `RDEPEND`, `PDEPEND`, `IDEPEND` | `!deep` or beyond `--deep=<N>` | `VdbSubslotAndBlockers` (or `VdbSatisfiedOnly` / `FullRequire` when pulled by `rdep_guard` or `--complete-graph=y`); `FullRequire` when deep-active. |

- **`BLK-01` Self-block exemption:** `!<cat/A-2` never blocks `A-2` in the same `(Cpn, Slot)`.
- **`BLK-02` Soft `!` vs hard `!!`:** Soft blockers permit temporary file overlap (`Merge(new) -> Uninstall(old)`); hard blockers forbid overlap and force `Build(new) -> Uninstall(old) -> Merge(new)` across a `merge-wait` barrier.
- **`BLK-03` Protected-slot shield:** Non-VDB merges never auto-uninstall packages in `@system`, `@profile`, `@world` (unless superseded by another unblocked slot), matched by `!!`, or required by another kept VDB package.
- **`BLK-04` Global VDB reverse blockers:** Unconditional runtime blockers on all installed VDB packages are checked against newly merged candidates (Portage bug #128809) in both Stage A and Stage B.

## 6. Stage A Solver Convergence (`SOLVE-*`)

Core CDCL encoding: `(Cpn, Slot)` names with `allow_multiple = false`, fixed
USE per candidate, synthetic `ChoiceGroup` for asymmetric nested `\|\| ( ... )`
and update-scoped multi-slot atoms, lazy `resolvo::Condition` for bound `:=`
sub-slot consumers, and interned `ExclusionTag` conflict reasons.

`provider/{session,solve}.rs` separates immutable `PortageUniverse` + `SolveEnv`
from lightweight `SolverSession`. Layers 1–2 reuse one warm `Solver`; rare
Layer-3 soundness passes keep `PortageUniverse`/`SolveEnv` warm and reset only
`SolverSession` so synthetic constraints never poison `--autounmask-write`.

| RuleId | Layer / Pass | Bound | Invariant |
| --- | --- | --- | --- |
| `SOLVE-01` | Layer 1: Base CDCL solve | 1 pass | Update-scoped multi-slot atoms encode as `ChoiceGroupKind::MultiSlotAtom` (respecting finite `--deep=<N>` and excluded highest VDB slots) so CDCL cannot short-circuit on an older installed slot. Non-update mode uses `Requirement::Union`. |
| `SOLVE-02` | Layer 2A: Choice tightening | `<= 32` | Warm `Solver` pins `ChoiceGroup` branches toward Portage preference order, verifying the owning package stays selected and separating permanent UNSAT prefixes from progress-cleared evasions. |
| `SOLVE-03` | Layer 2B: Speculative rebuild pruning | `<= 4` | Warm `Solver` reverts unneeded `TRG-09` speculative rebuilds back to installed `Vdb` once upstream `:=` / new-slot moves settle, pruning dead build deps. |
| `SOLVE-04` | Layer 3A: Binpkg justification (`VIS-09`) | `<= 16` | Verifies well-founded reachability for `binpkg_no_equiv_ebuild` candidates (preventing cyclic self-justification); bans unjustified binpkgs and resets only `SolverSession`. |
| `SOLVE-05` | Layer 3B: Kept-VDB `rdep_guard` | `<= 8` | Detects kept VDB packages whose runtime deps broke under non-deep updates or blocker removals (`--complete-graph` / partial `--emptytree` per-expr dedup) and pulls them into a fresh `SolverSession`. |
| `SOLVE-06` | Layer 4A: Post-selection `REQUIRED_USE` & autounmask | `0` re-solves (`<= 8` Phase-0 rounds) | Validates `VIS-10` on final selected ebuilds with parent USE-dep locks; on purely fixable conflicts, Phase 0 invokes `config-writer` / `zz-mortis` with Mixed-UNSAT and contradiction guards. |
| `SOLVE-07` | Layer 4B: Invalid-USE anti-downgrade guard | `0` re-solves | Detects when a higher visible unbuilt ebuild failed *only* user-adjustable USE-deps: under `--autounmask=y` refuses silent downgrade with a `package.use` fix; under `--autounmask=n` keeps the plan with a `skipped_updates` warning. |

*(Unslotted multi-slot root targets order per-slot soft requirements highest
installed slot first: soft `!` blockers cleanly uninstall blocked older slots,
reverse soft blockers hold older slots at VDB, and hard `!!` blockers hold back
or fail UNSAT rather than auto-uninstalling.)*

## 7. Stage B Merge Ordering & Cycle Breaking (`DAG-*`)

| RuleId | Contract | Owner |
| --- | --- | --- |
| `DAG-01` | **7-tier `EdgeKind::relax_tier`:** Breaks cycles strictly from lowest to highest tier (see breakdown below); hard blockers, unsatisfied build deps, and running Portage runtime deps are never broken. | `dag/mod.rs` |
| `DAG-02` | **Tarjan SCC + single-edge cut + Kahn topo sort:** Cuts one minimum-impact edge per SCC and emits strictly acyclic `PlannedDep` indices (`target_index < action_index`). | `dag/graph.rs` |
| `DAG-03` | **Strict-cycle diagnostics:** On unbreakable cycles, emits `ConflictReason::Cycle` with graph-verified `USE="..." mortis weave -1` toggles (up to 3) and `-k`/`-g` binpkg bootstrap hints. | `dag/cycle_diag.rs` |
| `DAG-04` | **Hard-blocker & `merge-wait` execution:** Wires `Build(new) -> Uninstall(old) -> Merge(new)` for `HardBlocker` and drains `active_builds == 0` for `@system`, toolchains, and hard-blocker pairs. | `mortis-exec/src/plan_dag.rs` |
| `DAG-05` | **Toolchain & Portage runtime shield:** Resolves `virtual/os-headers` -> `virtual/libc` providers dynamically, orders `os-headers` before `libc`, injects implicit build edges from subsequent source builds to `libc` (`!cross_root`), and keeps running-root `sys-apps/portage` `RDEPEND`s unbreakable. | `dag/{toolchain,graph,mod}.rs` |

**`DAG-01` relaxation order:**
1. `PDEPEND`, binpkg `BDEPEND`/`DEPEND`
2. `SoftBlocker`
3. VDB-satisfied `RDEPEND`
4. VDB-satisfied `BDEPEND`/`DEPEND`/`IDEPEND`/`RDEPEND(:=)`
5. Unsatisfied `RDEPEND`
6. Unsatisfied binpkg `RDEPEND(:=)`
7. Running-root `sys-apps/portage` VDB-satisfied `RDEPEND`/`RDEPEND(:=)`
- **Unbreakable:** `HardBlocker`, unsatisfied ebuild `BDEPEND`/`DEPEND`/`IDEPEND`/`RDEPEND(:=)`, and running-root `sys-apps/portage` unsatisfied `RDEPEND`/`RDEPEND(:=)`.

## 8. Portage Subsystem Ownership Map & Guardrails

| Portage Symbol | `RuleId` | Mortis Owner | Parity Suites |
| --- | --- | --- | --- |
| `create_depgraph_params`, `_frozen_depgraph_config` | `VIS-02` | `mortis-plan/src/request.rs`, `provider/exclude.rs` | `parity_matrix.py` |
| `FakeVartree._apply_dynamic_deps`, `update_dbentry` | `PROJ-01..03`, `PROJ-05` | `universe/{mod,dynamic}.rs`, `updates.rs` | `parity_matrix.py`, `parity_overlays_config.py` |
| `Package._eval_visibility`, `_pkg_visibility_check`, `_equiv_ebuild_visible` | `VIS-01..10` | `mortis-store/src/use_eval/`, `mortis-pms/src/validate.rs`, `policy/visibility.rs` | `parity_matrix.py`, `parity_eapi.py`, `parity_tree.py` |
| `_want_update_pkg`, `_reinstall_for_flags`, `_changed_deps` | `TRG-01..09`, `RANK-01` | `policy/{disposition,rank}.rs` | `parity_matrix.py`, `parity_tree.py` |
| `dep_zapdeps`, `_greedy_slots` | `RANK-02`, `SOLVE-01..02` | `provider/{encode,graph_bfs,session,solve}.rs` | `parity_matrix.py`, `tests/{blockers_anyof,wave3_solver}.rs` |
| `_slot_operator_update_probe`, `_eliminate_rebuilds` | `TRG-09`, `SOLVE-03` | `provider/{subslot,new_slot,solve}.rs` | `parity_matrix.py`, `tests/sat_audit_parity.rs` |
| `_complete_graph` | `DEP-06`, `SOLVE-05` | `provider/rdep_guard.rs` | `parity_matrix.py`, `tests/solver_hardening.rs` |
| `_validate_blockers`, `BlockerDB` | `BLK-01..04` | `provider/{encode,vdb_blockers}.rs`, `dag/blocker_safety.rs` | `parity_matrix.py`, `tests/blockers_anyof.rs` |
| `_serialize_tasks`, `_implicit_libc_deps`, `circular_dependency` | `DAG-01..05` | `dag/{mod,graph,toolchain,cycle_diag}.rs`, `mortis-exec/src/plan_dag.rs` | `tests/{cycle_hints,wave2_solver_dag,wave3_dag_target}.rs` |
| `_display_autounmask`, `slot_collision`, `packages_with_invalid_use_config` | `SOLVE-06..07` | `conflict/{mod,invalid_use}.rs`, `mortis/src/hook_exec/` | `tests/{autounmask,wave3_solver}.rs`, `parity_overlays_config.py` |
| `dblink.treewalk`, `PreservedLibsRegistry`, `ConfMem` | Merge phase | `mortis-merge/src/`, `mortis-exec/src/native_merge.rs` | `parity_merge_{torture,deep}.py`, `parity_binhost_merge.py` |

Intentionally omitted Portage quirks (e.g., `FakeVartree` `||` flattening,
legacy `PROVIDE`, path-as-target) live in [COMPATIBILITY.md](COMPATIBILITY.md)
§5; Portage's `--backtrack` (`Backtracker`) is replaced by complete CDCL SAT
([COMPATIBILITY.md](COMPATIBILITY.md) §4); and deferred roadmap items (3-root
`ESYSROOT`, `--ignore-soname-deps=n`) are tracked in
[COMPATIBILITY.md](COMPATIBILITY.md) §2.

### Solver PR Guardrails

1. Map every Portage parity fix to a `RuleId` in this document—or reject it as
   a non-goal in [COMPATIBILITY.md](COMPATIBILITY.md) §5.
2. Keep logic in its canonical module: projection (`universe/`), pure policy
   (`policy/`), typed return outcomes (`ResolveOutcome`), or bounded Stage A/B
   passes.
3. Hard prohibitions:
   - Never add ad-hoc booleans to `CandidateMeta`/`ProviderState` when
     `VdbDisposition`, visibility, or routing owns the decision.
   - Never duplicate VDB or visibility checks between SAT and `depclean`.
   - Cite stable Portage symbol names + `RuleId` instead of `depgraph.py:<line>`.
