//! Stage A: `resolvo` Lazy CDCL [`DependencyProvider`] + [`Interner`] enforcing
//! all five Day-1 PMS invariants, plus post-solve VSIDS preference tightening
//! and speculative-rebuild pruning.

mod candidates;
mod encode;
mod graph_bfs;
mod resolvo_impl;

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use mortis_pms::{Blocker, Cpn, Cpv, DepAtom, Slot, SlotDep, parse_dep_expr};
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::packages::BinpkgIndex;
use mortis_store::use_eval::{EffectiveUse, UseEvaluator};
use mortis_store::vdb::{VdbIndex, VdbPkg};
use resolvo::{
    Candidates, Condition, ConditionalRequirement, DenseIndex, NameId, Problem, Requirement,
    SolvableId, Solver, StringId, UnsolvableOrCancelled, VersionSetId,
};

use mortis_plan::ResolveRequest;

use self::encode::{
    collect_bound_atoms_in_exprs, collect_vdb_reverse_blockers, expand_chosen_branch_item,
};
use crate::depclean_dynamic::{SubstitutedDeps, substitute_live_pkg_deps};
use crate::diagnostics::WorldMatcher;
use crate::intern::{BranchItem, InternArena, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, ExclusionTag, GroundedAtom, ground_dep_expr};
use crate::sets::{ExpandedSet, SetExpansionCache, expand_set, set_reinstalls_when_unselective};
use crate::target::TargetError;

/// Loaded Portage store snapshot passed into Stage A / Stage B / `NativePlanSource`.
#[derive(Debug)]
pub struct SolverData {
    /// Loaded Portage configuration, profiles, sets, mirrors, and user rules.
    pub config: PortageConfig,
    /// Repository ebuild metadata index (`md5-cache` + `/var/cache/edb/dep`).
    pub repos: RepoIndex,
    /// Installed `/var/db/pkg` VDB index.
    pub vdb: VdbIndex,
    /// Local `$PKGDIR` + cached remote binhost `Packages` index.
    pub binpkgs: BinpkgIndex,
}

/// Pre-evaluated metadata cached per `SolvableId` (fixed USE, visibility, rank).
#[derive(Debug, Clone)]
pub(crate) struct CandidateMeta {
    /// Package CPV.
    pub(crate) cpv: Cpv,
    /// Full `SLOT[/SUBSLOT]`.
    pub(crate) slot: Slot,
    /// Owning repository name (or empty for unknown VDB repo).
    pub(crate) repo: String,
    /// Fixed effective USE flags (`enabled`, `iuse`, `iuse_effective`, `forced`, `masked`).
    pub(crate) eff_use: EffectiveUse,
    /// Explicit `IUSE` normalized against current profile `IUSE_EFFECTIVE` (for `-N`/`-U`).
    pub(crate) norm_iuse: BTreeSet<String>,
    /// Exclusion reason, if rejected upfront (`Candidates::excluded`).
    pub(crate) excluded: Option<ExclusionTag>,
    /// True if this is a VDB candidate.
    pub(crate) is_vdb: bool,
    /// True if this is a binary package candidate.
    pub(crate) is_binpkg: bool,
    /// True if VDB was demoted ONLY due to a speculative sub-slot trigger.
    pub(crate) speculative_subslot_rebuild: bool,
    /// True if VDB had a USE (`-N`/`-U`) or `--changed-slot` same-version rebuild trigger.
    pub(crate) same_ver_rebuild_preferred: bool,
    /// True if a rebuilt binpkg (`BUILD_TIME != installed BUILD_TIME`) is preferred over VDB.
    pub(crate) rebuilt_binpkg_preferred: bool,
    /// True if a strictly higher version is preferred over VDB (`-u`).
    pub(crate) upgrade_ver_preferred: bool,
    /// Repository priority (higher preferred).
    pub(crate) repo_priority: i32,
    /// `BUILD_TIME` (for binpkg tie-breaking).
    pub(crate) build_time: u64,
    /// `BUILD_ID` (for multi-instance binpkg tie-breaking).
    pub(crate) build_id: Option<u64>,
    /// `true` if remote binpkg, `false` if local.
    pub(crate) is_remote: bool,
    /// Number of USE flags differing from current config (for binpkg tie-breaking).
    pub(crate) binpkg_use_mismatch: usize,
}

/// Result of running Stage A SAT resolution.
#[derive(Debug)]
pub(crate) struct SolveOutput {
    /// Selected non-synthetic solvables (`Vdb`, `Binpkg`, `Ebuild`).
    pub(crate) selected: Vec<SolvableId>,
    /// Effective USE & metadata per selected solvable.
    pub(crate) metas: HashMap<SolvableId, Rc<CandidateMeta>>,
    /// Exact Stage-A-resolved dependencies (following ONLY chosen `AnyOf` branches)
    /// for each selected merge solvable (`Ebuild`/`Binpkg`).
    pub(crate) resolved_deps: HashMap<SolvableId, Vec<(DepClass, GroundedAtom)>>,
    /// `(Cpn, Slot)` pairs rebuilt due to a broken bound `:=` sub-slot dep.
    pub(crate) subslot_rebuilds: HashSet<(Cpn, String)>,
    /// Warnings collected during Stage A.
    pub(crate) warnings: Vec<String>,
}

/// Bound sub-slot dependency extracted from an installed VDB package.
#[derive(Debug, Clone)]
pub(crate) struct VdbSubslotBinding {
    pub(crate) vdb_idx: usize,
    pub(crate) vdb_cpn: Cpn,
    pub(crate) vdb_slot: String,
    pub(crate) dep_cpn: Cpn,
    pub(crate) dep_slot: String,
    pub(crate) bound_subslot: String,
}

/// Unconditional runtime blocker declared by an installed VDB package.
#[derive(Debug, Clone)]
pub(crate) struct VdbReverseBlocker {
    pub(crate) vdb_idx: usize,
    pub(crate) atom: GroundedAtom,
}

#[derive(Debug)]
pub(super) struct ProviderState {
    pub(super) arena: InternArena,
    /// Cached `get_candidates` results for `PkgSlot` names.
    pub(super) slot_candidates: HashMap<NameId, Candidates<SolvableId>>,
    /// Per-solvable evaluated metadata (`Vdb`, `Binpkg`, `Ebuild`).
    pub(super) meta: HashMap<SolvableId, Rc<CandidateMeta>>,
    /// Cached `CandidateMeta` by `repo_idx` (avoids re-evaluating USE/visibility).
    pub(super) repo_meta_cache: HashMap<usize, Rc<CandidateMeta>>,
    /// Cached `CandidateMeta` by `vdb_idx`.
    pub(super) vdb_meta_cache: HashMap<usize, Rc<CandidateMeta>>,
    /// Cached `CandidateMeta` by `binpkg_idx`.
    pub(super) binpkg_meta_cache: HashMap<usize, Rc<CandidateMeta>>,
    /// Known slots per `Cpn` across VDB, Repo, and Binpkg.
    pub(super) known_slots: HashMap<Cpn, Vec<String>>,
    /// Cached preference-ordered slots per `Cpn` for unslotted `Requirement::Union`.
    pub(super) ranked_slots_cache: HashMap<Cpn, Vec<String>>,
    /// Best visible candidate's effective subslot per `(Cpn, Slot)` when upgrading.
    pub(super) preferred_subslot_cache: HashMap<(Cpn, String), Option<String>>,
    /// Typed dependencies (`DepClass`, `BranchItem`) recorded during `get_dependencies`
    /// for `Ebuild` and `Binpkg` solvables so Stage B follows ONLY chosen `AnyOf` branches.
    pub(super) solvable_typed_deps: HashMap<SolvableId, Vec<(DepClass, BranchItem)>>,
    /// Non-fatal warnings collected while parsing/solving.
    pub(super) warnings: Vec<String>,
    /// Uncached overlay `Cpn`s touched during candidate/slot resolution (Stage 2).
    pub(super) missed_uncached_cpns: BTreeSet<Cpn>,
    /// Lazily computed unconditional merge-graph slots and their preferred
    /// candidate metadata (used by `score_any_of_branch` to prefer already-pulled
    /// `|| ( ... )` alternatives under fresh installs and `--emptytree`).
    pub(super) required_graph_slots: Option<HashMap<(Cpn, String), Rc<CandidateMeta>>>,
}

/// Result of Stage A + Stage B resolution (`OrderedPlan` or `ConflictReport` plus timings).
pub(crate) type SolveOutcome =
    Result<(crate::dag::OrderedPlan, u64, u64), (mortis_plan::ConflictReport, u64, u64)>;

/// Lazy CDCL `resolvo` provider implementing all 5 Day-1 PMS invariants.
#[derive(Debug)]
pub(crate) struct PortageProvider<'a> {
    pub(super) data: &'a SolverData,
    pub(crate) request: &'a ResolveRequest,
    pub(super) evaluator: UseEvaluator,
    pub(super) repo_priorities: HashMap<String, i32>,
    pub(super) binrepo_priorities: HashMap<String, i32>,
    pub(super) provided_cpvs: Vec<Cpv>,
    /// `(Cpn, Slot)` pairs from explicit CLI atoms or rebuild/dynamic/plugin
    /// `@sets` that reinstall when Portage `selective` mode is off.
    pub(super) reinstall_target_slots: HashSet<(Cpn, String)>,
    /// `(Cpn, Slot)` pairs in root targets (sets + explicit atoms).
    pub(crate) root_target_slots: HashSet<(Cpn, String)>,
    /// `(Cpn, Slot)` pairs forced by `@preserved-rebuild`.
    pub(super) preserved_slots: HashSet<(Cpn, String)>,
    /// Installed VDB bound sub-slot deps where repos contain another sub-slot.
    pub(crate) subslot_bindings: Vec<VdbSubslotBinding>,
    /// Lookup from `vdb_idx` to indices in `subslot_bindings`.
    pub(crate) vdb_bindings_by_idx: HashMap<usize, Vec<usize>>,
    /// Protected `@system`/`@profile`/`@world_sets`/`@selected` + explicit CLI matcher.
    pub(crate) world: WorldMatcher,
    /// Installed VDB unconditional runtime blockers indexed by blocked `Cpn`.
    pub(crate) vdb_reverse_blockers: HashMap<Cpn, Vec<VdbReverseBlocker>>,
    /// Installed `virtual/libc` provider `Cpn`s (for Portage `strip_libc_deps` in `--binpkg-changed-deps`).
    pub(super) libc_cpns: HashSet<Cpn>,
    /// Interior-mutable interning and evaluation caches (single-threaded solver).
    pub(super) state: RefCell<ProviderState>,
}

impl<'a> PortageProvider<'a> {
    /// Constructs a new lazy provider for `data` and `request`.
    pub(crate) fn new(data: &'a SolverData, request: &'a ResolveRequest) -> Self {
        let evaluator = UseEvaluator::new(&data.config);
        let repo_priorities = data
            .config
            .repos
            .iter()
            .map(|r| (r.name.clone(), r.priority))
            .collect();
        let binrepo_priorities = data
            .config
            .binrepos
            .iter()
            .map(|b| (b.name.clone(), b.priority))
            .collect();
        let provided_cpvs = data
            .config
            .package_provided
            .iter()
            .filter_map(|s| s.parse::<Cpv>().ok())
            .collect();

        let mut slot_sets: HashMap<Cpn, BTreeSet<String>> = HashMap::new();
        for p in &data.vdb.packages {
            slot_sets
                .entry(p.cpn.clone())
                .or_default()
                .insert(p.slot.slot.clone());
        }
        for p in &data.repos.packages {
            slot_sets
                .entry(p.cpn.clone())
                .or_default()
                .insert(p.slot.slot.clone());
        }
        for p in &data.binpkgs.packages {
            slot_sets
                .entry(p.cpn.clone())
                .or_default()
                .insert(p.slot.slot.clone());
        }
        let known_slots = slot_sets
            .into_iter()
            .map(|(cpn, set)| (cpn, set.into_iter().collect()))
            .collect();

        let (subslot_bindings, vdb_bindings_by_idx) = collect_subslot_bindings(data);
        let world = WorldMatcher::from_config(&data.config, &data.vdb, request.oneshot);
        let vdb_reverse_blockers =
            collect_vdb_reverse_blockers(data, &evaluator, request.dynamic_deps);
        let libc_cpns = collect_installed_libc_cpns(&data.vdb);
        let mut arena = InternArena::default();
        arena.host_arch = host_arch_from_config(&data.config).map(str::to_owned);

        Self {
            data,
            request,
            evaluator,
            repo_priorities,
            binrepo_priorities,
            provided_cpvs,
            reinstall_target_slots: HashSet::new(),
            root_target_slots: HashSet::new(),
            preserved_slots: HashSet::new(),
            subslot_bindings,
            vdb_bindings_by_idx,
            world,
            vdb_reverse_blockers,
            libc_cpns,
            state: RefCell::new(ProviderState {
                arena,
                slot_candidates: HashMap::new(),
                meta: HashMap::new(),
                repo_meta_cache: HashMap::new(),
                vdb_meta_cache: HashMap::new(),
                binpkg_meta_cache: HashMap::new(),
                known_slots,
                ranked_slots_cache: HashMap::new(),
                preferred_subslot_cache: HashMap::new(),
                solvable_typed_deps: HashMap::new(),
                warnings: Vec::new(),
                missed_uncached_cpns: BTreeSet::new(),
                required_graph_slots: None,
            }),
        }
    }

    /// Returns `true` when Portage's `selective` mode is active (`-n`, `-u`,
    /// `-N`, `-U`, or `--changed-slot`), suppressing unconditional same-version
    /// reinstalls of already-installed root targets (both atoms and `@sets`).
    pub(super) fn is_selective(&self) -> bool {
        self.request.noreplace
            || self.request.update
            || self.request.newuse
            || self.request.changed_use
            || self.request.changed_slot
    }

    /// Expands `request.targets` into root `resolvo` requirements + lazy
    /// sub-slot `:=` rebuild triggers.
    pub(crate) fn build_root_requirements(
        &mut self,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Result<Vec<ConditionalRequirement>, TargetError> {
        let mut root_atoms: Vec<(DepAtom, bool)> = Vec::new();
        let mut seen_warnings: HashSet<String> = HashSet::new();

        for raw in &self.request.targets {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(set_name) = trimmed.strip_prefix('@') {
                let mut visited = HashSet::new();
                let mut expanded = ExpandedSet::default();
                expand_set(
                    &self.data.config,
                    &self.data.vdb,
                    set_name,
                    &mut visited,
                    set_cache,
                    &mut expanded,
                )?;
                self.preserved_slots.extend(expanded.preserved_slots);
                for w in expanded.warnings {
                    if seen_warnings.insert(w.clone()) {
                        self.state.borrow_mut().warnings.push(w);
                    }
                }
                let reinstall = set_reinstalls_when_unselective(set_name);
                for atom in expanded.atoms {
                    root_atoms.push((atom, reinstall));
                }
            } else {
                let atom = self.parse_target_atom(trimmed)?;
                self.world.push_explicit(atom.clone());
                root_atoms.push((atom, true));
            }
        }

        for (atom, reinstall) in &root_atoms {
            if atom.blocker.is_blocker() || self.is_provided(atom) {
                continue;
            }
            let slots = self.matching_slots_for_atom(atom);
            for s in slots {
                self.root_target_slots.insert((atom.cpn.clone(), s.clone()));
                if *reinstall {
                    self.reinstall_target_slots.insert((atom.cpn.clone(), s));
                }
            }
        }

        let mut reqs = Vec::new();
        let empty_use = BTreeSet::new();
        for (atom, _) in &root_atoms {
            if self.is_provided(atom) {
                continue;
            }
            let grounded = GroundedAtom::from_dep_atom(atom, &empty_use);
            if grounded.blocker.is_blocker() {
                continue;
            }
            let req = self.encode_positive_atom(&grounded);
            reqs.push(ConditionalRequirement::from(req));
        }

        // Lazy ConditionalRequirements for installed VDB packages whose bound `:=`
        // sub-slot dep could break when a target upgrades its sub-slot.
        let bindings = self.subslot_bindings.clone();
        for b in bindings {
            if self
                .root_target_slots
                .contains(&(b.vdb_cpn.clone(), b.vdb_slot.clone()))
            {
                continue;
            }
            if self.dep_blocks_vdb(&b.dep_cpn, &b.dep_slot, &b.bound_subslot, b.vdb_idx) {
                continue;
            }
            let mut st = self.state.borrow_mut();
            let dep_name = st
                .arena
                .intern_pkg_slot(b.dep_cpn.clone(), b.dep_slot.clone());
            let vdb_name = st
                .arena
                .intern_pkg_slot(b.vdb_cpn.clone(), b.vdb_slot.clone());
            let cond_vs = st.arena.intern_vs(VersionSetKey::NotSubslot {
                name: dep_name,
                excluded_subslot: b.bound_subslot.clone(),
            });
            let cond_id = st.arena.intern_condition(Condition::Requirement(cond_vs));
            let target_vs = st
                .arena
                .intern_vs(VersionSetKey::AnyInSlot { name: vdb_name });
            reqs.push(Requirement::Single(target_vs).with_condition(cond_id));
        }

        Ok(reqs)
    }

    /// Runs Stage A SAT solve (with VSIDS tightening & speculative-rebuild pruning)
    /// followed by Stage B DAG ordering, returning the result paired with any
    /// uncached overlay `Cpn`s touched during resolution (for Stage 2 hydration).
    pub(crate) fn solve_and_order(
        mut self,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> (SolveOutcome, BTreeSet<Cpn>) {
        let t_solve = std::time::Instant::now();
        let reqs = match self.build_root_requirements(set_cache) {
            Ok(r) => r,
            Err(err) => {
                let report = err.into_conflict_report();
                let missed = self.take_missed_uncached();
                return (
                    Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                    missed,
                );
            }
        };

        let mut solver = Solver::new(self);
        let initial = match solver.solve(Problem::new().requirements(reqs.clone())) {
            Ok(sol) => sol,
            Err(UnsolvableOrCancelled::Unsolvable(conflict)) => {
                let report = crate::conflict::build_conflict_report(&conflict, &solver);
                let missed = solver.provider().take_missed_uncached();
                return (
                    Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                    missed,
                );
            }
            Err(UnsolvableOrCancelled::Cancelled(_)) => {
                let report = mortis_plan::ConflictReport {
                    reason: mortis_plan::ConflictReason::Unsatisfiable,
                    summary: "resolution cancelled".to_owned(),
                    explanation: String::new(),
                    hints: Vec::new(),
                    config_fixes: Vec::new(),
                };
                let missed = solver.provider().take_missed_uncached();
                return (
                    Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                    missed,
                );
            }
        };

        // Invariant 3: bounded post-solve preference-tightening check against CDCL VSIDS drift.
        let mut solution = initial;
        let mut pinned_constraints: Vec<VersionSetId> = Vec::new();
        let mut tried_groups: HashSet<u32> = HashSet::new();
        const MAX_TIGHTEN_PASSES: usize = 8;
        for _ in 0..MAX_TIGHTEN_PASSES {
            let Some((gid, pin_vs)) = solver
                .provider()
                .find_tightenable_any_of(&solution, &tried_groups)
            else {
                break;
            };
            tried_groups.insert(gid);
            let mut trial = pinned_constraints.clone();
            trial.push(pin_vs);
            if let Ok(better) = solver.solve(
                Problem::new()
                    .requirements(reqs.clone())
                    .constraints(trial.clone()),
            ) {
                pinned_constraints = trial;
                solution = better;
            }
        }

        // Re-solve with unnecessary speculative sub-slot rebuilds pinned back to VDB
        // so transitive BDEPEND/DEPEND pulled solely by the reverted Ebuild are pruned!
        const MAX_SPECULATIVE_REVERT_PASSES: usize = 4;
        for _ in 0..MAX_SPECULATIVE_REVERT_PASSES {
            let revert_pins = solver
                .provider()
                .find_unneeded_speculative_rebuild_pins(&solution);
            if revert_pins.is_empty() {
                break;
            }
            let mut trial = pinned_constraints.clone();
            trial.extend(revert_pins);
            if let Ok(pruned) = solver.solve(
                Problem::new()
                    .requirements(reqs.clone())
                    .constraints(trial.clone()),
            ) {
                pinned_constraints = trial;
                solution = pruned;
            } else {
                break;
            }
        }

        let solved = solver.provider().finalize_solution(solution);
        let solve_ms = t_solve.elapsed().as_millis() as u64;

        let t_order = std::time::Instant::now();
        let ordered_res = match crate::dag::order_plan(solver.provider(), &solved) {
            Ok(ordered) => Ok((ordered, solve_ms, t_order.elapsed().as_millis() as u64)),
            Err(cycle) => Err((cycle, solve_ms, t_order.elapsed().as_millis() as u64)),
        };
        let missed = solver.provider().take_missed_uncached();
        (ordered_res, missed)
    }

    /// Returns the structured [`ExclusionTag`] for a `StringId`, if any.
    pub(crate) fn exclusion_tag(&self, id: StringId) -> Option<ExclusionTag> {
        self.state
            .borrow()
            .arena
            .exclusions
            .get(id.to_index())
            .map(|(t, _)| t.clone())
    }

    /// Returns a cloned [`VersionSetKey`] for conflict inspection.
    pub(crate) fn version_set_key(&self, id: VersionSetId) -> Option<VersionSetKey> {
        self.state
            .borrow()
            .arena
            .version_sets
            .get(id.to_index())
            .cloned()
    }

    /// Returns the [`SolvableEntry`] for `id`.
    pub(crate) fn solvable_entry(&self, id: SolvableId) -> SolvableEntry {
        self.state.borrow().arena.solvables[id.to_index()].clone()
    }

    /// Returns cached [`CandidateMeta`] for a non-synthetic solvable, if any.
    pub(crate) fn solvable_meta(&self, id: SolvableId) -> Option<Rc<CandidateMeta>> {
        self.state.borrow().meta.get(&id).cloned()
    }

    /// Returns the host `ARCH` derived from `ARCH` or `ACCEPT_KEYWORDS`.
    pub(crate) fn host_arch(&self) -> Option<&str> {
        host_arch_from_config(&self.data.config)
    }

    /// Returns all known `Cpn`s across VDB, repos, binpkgs, and uncached overlays.
    pub(crate) fn all_known_cpns(&self) -> Vec<Cpn> {
        let mut set: BTreeSet<Cpn> = self.state.borrow().known_slots.keys().cloned().collect();
        set.extend(self.data.repos.uncached_by_cpn.keys().cloned());
        set.into_iter().collect()
    }

    /// Returns `true` if `cpn` has any known candidate in VDB, repos, binpkgs,
    /// or uncached overlays.
    pub(crate) fn has_any_candidate_for_cpn(&self, cpn: &Cpn) -> bool {
        self.state.borrow().known_slots.contains_key(cpn) || self.data.repos.has_uncached(cpn)
    }

    /// Returns the highest-version non-excluded candidate CPV matching `atom`
    /// when USE dependencies are ignored (used for concrete `package.use` fixes).
    pub(crate) fn best_candidate_ignoring_use(
        &self,
        name: NameId,
        atom: &GroundedAtom,
    ) -> Option<Cpv> {
        let st = self.state.borrow();
        let cands = st.slot_candidates.get(&name)?;
        cands
            .candidates
            .iter()
            .filter_map(|sid| st.meta.get(sid))
            .filter(|m| {
                m.excluded.is_none()
                    && atom.matches_cpv(&m.cpv)
                    && atom.matches_slot(&m.slot)
                    && atom.matches_repo((!m.repo.is_empty()).then_some(m.repo.as_str()))
            })
            .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
            .map(|m| m.cpv.clone())
    }

    /// Returns `true` if `name` has at least one candidate matching `atom` when
    /// USE dependencies are ignored (used to classify `UseConflict` vs `Missing`).
    pub(crate) fn has_candidate_ignoring_use(&self, name: NameId, atom: &GroundedAtom) -> bool {
        let st = self.state.borrow();
        let Some(cands) = st.slot_candidates.get(&name) else {
            return false;
        };
        cands.candidates.iter().any(|sid| {
            st.meta.get(sid).is_some_and(|m| {
                m.excluded.is_none()
                    && atom.matches_cpv(&m.cpv)
                    && atom.matches_slot(&m.slot)
                    && atom.matches_repo((!m.repo.is_empty()).then_some(m.repo.as_str()))
            })
        })
    }

    /// Returns `true` if `name` has any non-excluded candidate at all.
    pub(crate) fn has_candidate_in_slot(&self, name: NameId) -> bool {
        let st = self.state.borrow();
        st.slot_candidates.get(&name).is_some_and(|c| {
            c.candidates
                .iter()
                .any(|sid| st.meta.get(sid).is_some_and(|m| m.excluded.is_none()))
        })
    }

    /// Accesses the loaded `SolverData`.
    pub(crate) fn data(&self) -> &'a SolverData {
        self.data
    }

    /// Accesses the pre-indexed `UseEvaluator`.
    pub(crate) fn evaluator(&self) -> &UseEvaluator {
        &self.evaluator
    }

    /// Accesses the pre-indexed `@system`/`@profile`/`@world` matcher.
    pub(crate) fn world(&self) -> &WorldMatcher {
        &self.world
    }

    /// Returns the owning protected set label (`@system`, `@profile`,
    /// `@<world_set> (@world)`, or `@selected (@world)`) if installed VDB
    /// package `vdb_idx` belongs to a protected set.
    pub(crate) fn vdb_protected_set_label(&self, vdb_idx: usize) -> Option<String> {
        let vdb = &self.data.vdb.packages[vdb_idx];
        self.world.protected_set_label(
            &vdb.cpv,
            &vdb.slot,
            (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
        )
    }

    /// Lazily substitutes live repository cache dependencies onto `vdb` when
    /// `--dynamic-deps=y` is enabled, preserving built `:=` sub-slot atoms.
    pub(crate) fn dynamic_vdb_deps(&self, vdb: &VdbPkg) -> Option<SubstitutedDeps> {
        if !self.request.dynamic_deps {
            return None;
        }
        self.data
            .repos
            .find(
                &vdb.cpv,
                (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
            )
            .and_then(|live| substitute_live_pkg_deps(vdb, live))
    }

    pub(super) fn binpkgs_enabled(&self) -> bool {
        self.request.usepkg
            || self.request.getbinpkg
            || self.request.usepkgonly
            || self.data.config.features.contains("getbinpkg")
    }

    pub(super) fn remote_binpkgs_enabled(&self) -> bool {
        self.request.getbinpkg || self.data.config.features.contains("getbinpkg")
    }

    pub(super) fn binpkg_respect_use(&self) -> bool {
        self.request
            .binpkg_respect_use
            .unwrap_or(!self.request.usepkgonly)
    }

    /// True when binary packages must match current USE config (Portage
    /// `depgraph.py:8263-8302`: `reinstall_use or (not installed and respect_use)`).
    pub(super) fn should_check_binpkg_use(&self) -> bool {
        self.request.newuse || self.request.changed_use || self.binpkg_respect_use()
    }

    /// True when rebuilt binary packages (`BUILD_TIME != installed BUILD_TIME`)
    /// should replace installed packages (Portage `create_depgraph_params.py:178-186`:
    /// explicit `--rebuilt-binaries=y`, or automatic under `-uDK`/`-uDG`).
    pub(super) fn rebuilt_binaries_enabled(&self) -> bool {
        self.request
            .rebuilt_binaries
            .unwrap_or(self.request.usepkgonly && self.request.update && self.request.deep)
    }

    /// True when binary packages with outdated dependencies vs live ebuilds
    /// should be ignored (Portage `create_depgraph_params.py:188-196`:
    /// explicit `--binpkg-changed-deps`, or automatic unless `--usepkgonly`).
    pub(super) fn binpkg_changed_deps_enabled(&self) -> bool {
        self.request
            .binpkg_changed_deps
            .unwrap_or(!self.request.usepkgonly)
    }

    fn find_tightenable_any_of(
        &self,
        solution: &[SolvableId],
        tried_groups: &HashSet<u32>,
    ) -> Option<(u32, VersionSetId)> {
        let mut st = self.state.borrow_mut();
        for &sid in solution {
            let SolvableEntry::AnyOfBranch { group_id, .. } = st.arena.solvables[sid.to_index()]
            else {
                continue;
            };
            if tried_groups.contains(&group_id) {
                continue;
            }
            let grp = &st.arena.any_of_groups[group_id as usize];
            if grp.ranked.is_empty() {
                continue;
            }
            let pos = grp.ranked.iter().position(|&b| b == sid).unwrap_or(0);
            if pos > 0 {
                let allowed = grp.ranked[..pos].to_vec();
                let name = grp.name;
                let vs = st
                    .arena
                    .intern_vs(VersionSetKey::PinBranches { name, allowed });
                return Some((group_id, vs));
            }
        }
        None
    }

    /// Finds any speculative sub-slot rebuilds whose bound `:=` deps turned out
    /// satisfied in `solution` (e.g. dep held back by an orphan) and returns
    /// constraints pinning those slots back to their installed `Vdb` solvable.
    fn find_unneeded_speculative_rebuild_pins(&self, solution: &[SolvableId]) -> Vec<VersionSetId> {
        let mut st = self.state.borrow_mut();
        let mut solved_subslots: HashMap<(Cpn, String), String> = HashMap::new();
        for &sid in solution {
            if let Some(m) = st.meta.get(&sid) {
                solved_subslots.insert(
                    (m.cpv.cpn(), m.slot.slot.clone()),
                    m.slot.effective_subslot().to_owned(),
                );
            }
        }

        let mut to_pin: Vec<(NameId, SolvableId)> = Vec::new();
        for &sid in solution {
            let Some(cur_meta) = st.meta.get(&sid) else {
                continue;
            };
            if cur_meta.is_vdb {
                continue;
            }
            let name_id = st.arena.solvables[sid.to_index()].name();
            let vdb_sid_opt = st.slot_candidates.get(&name_id).and_then(|c| {
                c.candidates
                    .iter()
                    .copied()
                    .find(|s| matches!(st.arena.solvables[s.to_index()], SolvableEntry::Vdb { .. }))
            });
            let Some(vdb_sid) = vdb_sid_opt else {
                continue;
            };
            let Some(vdb_meta) = st.meta.get(&vdb_sid) else {
                continue;
            };
            let SolvableEntry::Vdb { vdb_idx, .. } = st.arena.solvables[vdb_sid.to_index()] else {
                continue;
            };
            if !vdb_meta.speculative_subslot_rebuild
                || vdb_meta.excluded.is_some()
                || vdb_meta.same_ver_rebuild_preferred
                || cur_meta.cpv != vdb_meta.cpv
                || cur_meta.slot != vdb_meta.slot
            {
                continue;
            }
            let any_bound_broken = self.vdb_bindings_by_idx.get(&vdb_idx).is_some_and(|idxs| {
                idxs.iter().any(|&bi| {
                    let b = &self.subslot_bindings[bi];
                    solved_subslots
                        .get(&(b.dep_cpn.clone(), b.dep_slot.clone()))
                        .is_some_and(|ss| ss != &b.bound_subslot)
                })
            });
            if !any_bound_broken {
                to_pin.push((name_id, vdb_sid));
            }
        }

        to_pin
            .into_iter()
            .map(|(name, vdb_sid)| {
                st.arena.intern_vs(VersionSetKey::PinBranches {
                    name,
                    allowed: vec![vdb_sid],
                })
            })
            .collect()
    }

    fn finalize_solution(&self, raw: Vec<SolvableId>) -> SolveOutput {
        let st = self.state.borrow();
        let mut chosen_branch: HashMap<u32, SolvableId> = HashMap::new();
        let mut selected: Vec<SolvableId> = Vec::new();
        for sid in raw {
            match st.arena.solvables[sid.to_index()] {
                SolvableEntry::AnyOfBranch { group_id, .. } => {
                    chosen_branch.insert(group_id, sid);
                }
                _ => selected.push(sid),
            }
        }

        let mut solved_subslots: HashMap<(Cpn, String), String> = HashMap::new();
        for &sid in &selected {
            if let Some(m) = st.meta.get(&sid) {
                solved_subslots.insert(
                    (m.cpv.cpn(), m.slot.slot.clone()),
                    m.slot.effective_subslot().to_owned(),
                );
            }
        }

        let mut subslot_rebuilds: HashSet<(Cpn, String)> = HashSet::new();
        for &sid in &selected {
            let Some(cur_meta) = st.meta.get(&sid) else {
                continue;
            };
            if cur_meta.is_vdb {
                continue;
            }
            let cpn = cur_meta.cpv.cpn();
            let slot_name = cur_meta.slot.slot.clone();
            let name_id = st.arena.solvables[sid.to_index()].name();
            let vdb_sid_opt = st.slot_candidates.get(&name_id).and_then(|c| {
                c.candidates
                    .iter()
                    .copied()
                    .find(|s| matches!(st.arena.solvables[s.to_index()], SolvableEntry::Vdb { .. }))
            });
            let Some(vdb_sid) = vdb_sid_opt else {
                continue;
            };
            let Some(vdb_meta) = st.meta.get(&vdb_sid) else {
                continue;
            };
            let SolvableEntry::Vdb { vdb_idx, .. } = st.arena.solvables[vdb_sid.to_index()] else {
                continue;
            };

            let any_bound_broken = self.vdb_bindings_by_idx.get(&vdb_idx).is_some_and(|idxs| {
                idxs.iter().any(|&bi| {
                    let b = &self.subslot_bindings[bi];
                    solved_subslots
                        .get(&(b.dep_cpn.clone(), b.dep_slot.clone()))
                        .is_some_and(|ss| ss != &b.bound_subslot)
                })
            });

            if any_bound_broken && cur_meta.cpv == vdb_meta.cpv {
                subslot_rebuilds.insert((cpn, slot_name));
            }
        }

        let mut metas = HashMap::with_capacity(selected.len());
        let mut resolved_deps: HashMap<SolvableId, Vec<(DepClass, GroundedAtom)>> = HashMap::new();
        for &sid in &selected {
            if let Some(m) = st.meta.get(&sid) {
                metas.insert(sid, Rc::clone(m));
            }
            if let Some(typed) = st.solvable_typed_deps.get(&sid) {
                let mut flat = Vec::new();
                for (class, item) in typed {
                    expand_chosen_branch_item(&st.arena, &chosen_branch, *class, item, &mut flat);
                }
                resolved_deps.insert(sid, flat);
            }
        }

        SolveOutput {
            selected,
            metas,
            resolved_deps,
            subslot_rebuilds,
            warnings: st.warnings.clone(),
        }
    }
}

/// Derives the host `ARCH` (e.g. `"amd64"`, `"arm64"`) from `PortageConfig`
/// (`ARCH` first, falling back to the primary non-wildcard `ACCEPT_KEYWORDS` token).
pub(crate) fn host_arch_from_config(config: &PortageConfig) -> Option<&str> {
    if let Some(arch) = config.var("ARCH").map(str::trim).filter(|s| !s.is_empty()) {
        return Some(arch);
    }
    config.var("ACCEPT_KEYWORDS").and_then(|raw| {
        raw.split_whitespace()
            .filter(|t| !t.starts_with('-') && !matches!(*t, "*" | "~*" | "**"))
            .map(|t| t.trim_start_matches('~'))
            .find(|t| !t.is_empty())
    })
}

/// Extracts bound `:=` sub-slot dependencies from installed VDB packages when
/// repos or binpkgs contain at least one candidate with a different sub-slot.
fn collect_subslot_bindings(
    data: &SolverData,
) -> (Vec<VdbSubslotBinding>, HashMap<usize, Vec<usize>>) {
    let mut subslots_by_slot: HashMap<(Cpn, String), HashSet<String>> = HashMap::new();
    for p in &data.vdb.packages {
        subslots_by_slot
            .entry((p.cpn.clone(), p.slot.slot.clone()))
            .or_default()
            .insert(p.slot.effective_subslot().to_owned());
    }
    for p in &data.repos.packages {
        subslots_by_slot
            .entry((p.cpn.clone(), p.slot.slot.clone()))
            .or_default()
            .insert(p.slot.effective_subslot().to_owned());
    }
    for p in &data.binpkgs.packages {
        subslots_by_slot
            .entry((p.cpn.clone(), p.slot.slot.clone()))
            .or_default()
            .insert(p.slot.effective_subslot().to_owned());
    }

    let mut bindings = Vec::new();
    let mut by_idx: HashMap<usize, Vec<usize>> = HashMap::new();

    for (vdb_idx, vdb) in data.vdb.packages.iter().enumerate() {
        let mut seen: HashSet<(Cpn, String, String)> = HashSet::new();
        for raw in [&vdb.rdepend, &vdb.depend, &vdb.bdepend, &vdb.idepend] {
            if !raw.contains('=') || !raw.contains('/') {
                continue;
            }
            let Ok(expr) = parse_dep_expr(raw) else {
                continue;
            };
            let grounded = ground_dep_expr(&expr, &vdb.use_enabled);
            collect_bound_atoms_in_exprs(&grounded, &mut |atom| {
                if atom.blocker != Blocker::None {
                    return;
                }
                if let Some(SlotDep::SlotSubslotEqual(dep_slot, bound_ss)) = &atom.slot {
                    let key = (atom.cpn.clone(), dep_slot.clone());
                    let has_other_ss = subslots_by_slot
                        .get(&key)
                        .is_some_and(|set| set.iter().any(|s| s != bound_ss));
                    if has_other_ss
                        && seen.insert((atom.cpn.clone(), dep_slot.clone(), bound_ss.clone()))
                    {
                        let idx = bindings.len();
                        bindings.push(VdbSubslotBinding {
                            vdb_idx,
                            vdb_cpn: vdb.cpn.clone(),
                            vdb_slot: vdb.slot.slot.clone(),
                            dep_cpn: atom.cpn.clone(),
                            dep_slot: dep_slot.clone(),
                            bound_subslot: bound_ss.clone(),
                        });
                        by_idx.entry(vdb_idx).or_default().push(idx);
                    }
                }
            });
        }
    }

    (bindings, by_idx)
}

/// Collects installed `virtual/libc` provider `Cpn`s from VDB `RDEPEND`
/// (matching Portage `find_libc_deps(vartree.dbapi, realized=False)`).
fn collect_installed_libc_cpns(vdb: &VdbIndex) -> HashSet<Cpn> {
    let mut out = HashSet::new();
    let Ok(virt_libc) = "virtual/libc".parse::<Cpn>() else {
        return out;
    };
    let Some(idxs) = vdb.by_cpn.get(&virt_libc) else {
        return out;
    };
    for &vi in idxs {
        let pkg = &vdb.packages[vi];
        if let Ok(expr) = parse_dep_expr(&pkg.rdepend) {
            let grounded = ground_dep_expr(&expr, &pkg.use_enabled);
            collect_non_blocker_cpns(&grounded, &mut out);
        }
    }
    out
}

fn collect_non_blocker_cpns(exprs: &[crate::model::GroundedExpr], out: &mut HashSet<Cpn>) {
    for expr in exprs {
        match expr {
            crate::model::GroundedExpr::Atom(a) if !a.blocker.is_blocker() => {
                out.insert(a.cpn.clone());
            }
            crate::model::GroundedExpr::AllOf(v) | crate::model::GroundedExpr::AnyOf(v) => {
                collect_non_blocker_cpns(v, out);
            }
            crate::model::GroundedExpr::Atom(_) => {}
        }
    }
}
