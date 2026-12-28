//! Stage A: `resolvo` Lazy CDCL [`DependencyProvider`] + [`Interner`] enforcing
//! all five Day-1 PMS invariants, plus post-solve VSIDS preference tightening
//! and speculative-rebuild pruning.

mod candidates;
mod encode;
pub(crate) mod exclude;
mod graph_bfs;
mod rdep_guard;
mod resolvo_impl;
mod subslot;

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use mortis_pms::{Cpn, Cpv, DepAtom, Slot, SlotDep};
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::packages::BinpkgIndex;
use mortis_store::use_eval::{EffectiveUse, UseEvaluator};
use mortis_store::vdb::{VdbIndex, VdbPkg};
use resolvo::{
    Candidates, ConditionalRequirement, DenseIndex, NameId, Problem, Requirement, SolvableId,
    Solver, StringId, UnsolvableOrCancelled, VersionSetId,
};

use mortis_plan::ResolveRequest;

use self::encode::{collect_vdb_reverse_blockers, expand_chosen_branch_item};
use self::exclude::{ResolveFilters, accept_chosts_from_config};
pub(crate) use self::subslot::VdbSubslotBinding;
use self::subslot::{collect_installed_libc_cpns, collect_subslot_bindings};
use crate::depclean_dynamic::{SubstitutedDeps, substitute_live_pkg_deps};
use crate::diagnostics::WorldMatcher;
use crate::intern::{BranchItem, InternArena, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, ExclusionTag, GroundedAtom};
use crate::sets::{ExpandedSet, SetExpansionCache, expand_set, set_reinstalls_when_unselective};
use crate::target::TargetError;
use crate::updates::{
    binpkg_indices_for_effective_cpn, build_effective_binpkg_index, build_effective_vdb_index,
    canonical_vdb_idx, effective_binpkg_cpv_slot, effective_vdb_cpv_slot,
    vdb_indices_for_effective_cpn,
};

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
    /// Cached kept VDB dependents (`vdb_idx -> [(kept_idx, requiring exprs)]`)
    /// for non-deep soft-blocker protection.
    pub(super) vdb_kept_dependents_cache:
        HashMap<usize, Vec<(usize, Vec<crate::model::GroundedExpr>)>>,
}

/// Result of Stage A + Stage B resolution (`OrderedPlan` or `ConflictReport` plus timings).
pub(crate) type SolveOutcome =
    Result<(crate::dag::OrderedPlan, u64, u64), (mortis_plan::ConflictReport, u64, u64)>;

/// Lazy CDCL `resolvo` provider implementing all 5 Day-1 PMS invariants.
#[derive(Debug)]
pub(crate) struct PortageProvider<'a> {
    pub(super) data: &'a SolverData,
    pub(crate) request: &'a ResolveRequest,
    pub(crate) filters: ResolveFilters,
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
    /// Post-`profiles/updates` VDB lookup table (`None` when `config.updates` is empty).
    pub(super) vdb_effective_by_cpn: Option<HashMap<Cpn, Vec<usize>>>,
    /// Post-`profiles/updates` binpkg lookup table (`None` when `config.updates` is empty).
    pub(super) binpkg_effective_by_cpn: Option<HashMap<Cpn, Vec<usize>>>,
    /// Accepted `CHOST` regexes (`ACCEPT_CHOSTS`, defaulting to `[CHOST]`).
    pub(super) accept_chosts: Vec<String>,
    /// Installed VDB indices pulled into SAT by the post-solve kept-VDB
    /// reverse-dependency integrity guard (`complete_if_new_ver`/`complete_if_new_use`).
    pub(super) complete_graph_vdb_idxs: HashSet<usize>,
    /// Interior-mutable interning and evaluation caches (single-threaded solver).
    pub(super) state: RefCell<ProviderState>,
}

impl<'a> PortageProvider<'a> {
    /// Constructs a new lazy provider for `data`, `request`, and pre-validated `filters`.
    pub(crate) fn new(
        data: &'a SolverData,
        request: &'a ResolveRequest,
        filters: ResolveFilters,
    ) -> Self {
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
        let updates = &data.config.updates;
        let provided_cpvs: Vec<Cpv> = data
            .config
            .package_provided
            .iter()
            .filter_map(|s| s.parse::<Cpv>().ok())
            .map(|cpv| updates.rewrite_cpv(&cpv))
            .collect();
        let vdb_effective_by_cpn = build_effective_vdb_index(updates, &data.vdb);
        let binpkg_effective_by_cpn = build_effective_binpkg_index(updates, &data.binpkgs);
        let accept_chosts = accept_chosts_from_config(&data.config);

        let mut slot_sets: HashMap<Cpn, BTreeSet<String>> = HashMap::new();
        for p in &data.vdb.packages {
            let (eff_cpv, eff_slot) = effective_vdb_cpv_slot(updates, p);
            slot_sets
                .entry(eff_cpv.cpn())
                .or_default()
                .insert(eff_slot.slot);
        }
        for p in &data.repos.packages {
            slot_sets
                .entry(p.cpn.clone())
                .or_default()
                .insert(p.slot.slot.clone());
        }
        for p in &data.binpkgs.packages {
            let (eff_cpv, eff_slot) = effective_binpkg_cpv_slot(updates, p);
            slot_sets
                .entry(eff_cpv.cpn())
                .or_default()
                .insert(eff_slot.slot);
        }
        let known_slots = slot_sets
            .into_iter()
            .map(|(cpn, set)| (cpn, set.into_iter().collect()))
            .collect();

        let binpkgs_on = request.usepkg
            || request.getbinpkg
            || request.usepkgonly
            || data.config.features.contains("getbinpkg");
        let include_vdb_bdeps = request.with_bdeps.unwrap_or(!binpkgs_on);
        let (subslot_bindings, vdb_bindings_by_idx) = collect_subslot_bindings(
            data,
            &evaluator,
            &provided_cpvs,
            vdb_effective_by_cpn.as_ref(),
            include_vdb_bdeps,
        );
        let world = WorldMatcher::from_config(&data.config, &data.vdb, request.oneshot);
        let vdb_reverse_blockers =
            collect_vdb_reverse_blockers(data, &evaluator, request.dynamic_deps);
        let libc_cpns = collect_installed_libc_cpns(&data.vdb, updates);
        let mut arena = InternArena::default();
        arena.host_arch = host_arch_from_config(&data.config).map(str::to_owned);

        Self {
            data,
            request,
            filters,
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
            vdb_effective_by_cpn,
            binpkg_effective_by_cpn,
            accept_chosts,
            complete_graph_vdb_idxs: HashSet::new(),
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
                vdb_kept_dependents_cache: HashMap::new(),
            }),
        }
    }

    /// Returns VDB indices matching effective (post-`profiles/updates`) `cpn`.
    pub(crate) fn vdb_indices_for_cpn(&self, cpn: &Cpn) -> &[usize] {
        vdb_indices_for_effective_cpn(&self.data.vdb, self.vdb_effective_by_cpn.as_ref(), cpn)
    }

    /// Returns binpkg indices matching effective (post-`profiles/updates`) `cpn`.
    pub(crate) fn binpkg_indices_for_cpn(&self, cpn: &Cpn) -> &[usize] {
        binpkg_indices_for_effective_cpn(
            &self.data.binpkgs,
            self.binpkg_effective_by_cpn.as_ref(),
            cpn,
        )
    }

    /// Returns whether installed VDB build-time (`DEPEND`/`BDEPEND`) deps are
    /// tracked for sub-slot bindings and deep resolution.
    pub(crate) fn include_vdb_bdeps(&self) -> bool {
        self.request.with_bdeps.unwrap_or(!self.binpkgs_enabled())
    }

    fn rebuild_with_complete_graph(&self, complete_graph_vdb_idxs: HashSet<usize>) -> Self {
        let mut next = Self::new(self.data, self.request, self.filters.clone());
        next.complete_graph_vdb_idxs = complete_graph_vdb_idxs;
        next
    }

    /// Returns the single canonical VDB index for effective `(cpn, slot)`.
    pub(crate) fn canonical_vdb_idx_for_slot(&self, cpn: &Cpn, slot: &str) -> Option<usize> {
        canonical_vdb_idx(
            &self.data.vdb,
            &self.data.config.updates,
            self.vdb_effective_by_cpn.as_ref(),
            cpn,
            slot,
        )
    }

    /// Returns `true` when Portage's `selective` mode is active (`-n`, `-u`,
    /// `-N`, `-U`, or `--changed-slot`), suppressing unconditional same-version
    /// reinstalls of already-installed root targets (both atoms and `@sets`).
    pub(crate) fn is_selective(&self) -> bool {
        self.request.noreplace
            || self.request.update
            || self.request.newuse
            || self.request.changed_use
            || self.request.changed_slot
    }

    /// Expands `request.targets` into root `resolvo` requirements + soft slot
    /// requirements (for multi-slot unslotted `@world` targets) + lazy
    /// sub-slot `:=` rebuild triggers + complete-graph kept-VDB guards.
    pub(crate) fn build_root_requirements(
        &mut self,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Result<(Vec<ConditionalRequirement>, Vec<SolvableId>), TargetError> {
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
                if self.request.changed_slot
                    && atom.slot.as_ref().and_then(SlotDep::slot).is_none()
                    && let Some(vdb_idx) = self.canonical_vdb_idx_for_slot(&atom.cpn, &s)
                    && let Some(new_slot) = self.changed_main_slot_for_vdb(vdb_idx)
                {
                    self.root_target_slots
                        .insert((atom.cpn.clone(), new_slot.clone()));
                    if *reinstall {
                        self.reinstall_target_slots
                            .insert((atom.cpn.clone(), new_slot));
                    }
                }
                self.root_target_slots.insert((atom.cpn.clone(), s.clone()));
                if *reinstall {
                    self.reinstall_target_slots.insert((atom.cpn.clone(), s));
                }
            }
        }

        let mut reqs = Vec::new();
        let mut soft_reqs = Vec::new();
        let empty_use = BTreeSet::new();
        for (atom, _) in &root_atoms {
            if self.is_provided(atom) {
                continue;
            }
            let grounded = GroundedAtom::from_dep_atom(atom, &empty_use);
            if grounded.blocker.is_blocker() {
                continue;
            }
            self.encode_root_positive_atom(&grounded, &mut reqs, &mut soft_reqs);
        }

        // Pull kept installed VDB packages discovered by the reverse-dependency
        // integrity guard (`complete_if_new_ver`/`complete_if_new_use`) into SAT.
        if !self.complete_graph_vdb_idxs.is_empty() {
            let mut sorted_vdb: Vec<usize> = self.complete_graph_vdb_idxs.iter().copied().collect();
            sorted_vdb.sort_unstable();
            let updates = &self.data.config.updates;
            let mut st = self.state.borrow_mut();
            for vdb_idx in sorted_vdb {
                let (eff_cpv, eff_slot) =
                    effective_vdb_cpv_slot(updates, &self.data.vdb.packages[vdb_idx]);
                let name = st.arena.intern_pkg_slot(eff_cpv.cpn(), eff_slot.slot);
                let vs = st.arena.intern_vs(VersionSetKey::AnyInSlot { name });
                reqs.push(ConditionalRequirement::from(Requirement::Single(vs)));
            }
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
            if self.binding_dep_blocks_vdb(&b) {
                continue;
            }
            let Some(cond_id) = self.build_binding_condition(&b) else {
                continue;
            };
            let mut st = self.state.borrow_mut();
            let vdb_name = st
                .arena
                .intern_pkg_slot(b.vdb_cpn.clone(), b.vdb_slot.clone());
            let target_vs = st
                .arena
                .intern_vs(VersionSetKey::AnyInSlot { name: vdb_name });
            reqs.push(Requirement::Single(target_vs).with_condition(cond_id));
        }

        Ok((reqs, soft_reqs))
    }

    /// Runs Stage A SAT solve (with VSIDS tightening, speculative-rebuild
    /// pruning, and kept-VDB reverse-dep protection) followed by Stage B DAG
    /// ordering, returning the result paired with any uncached overlay `Cpn`s
    /// touched during resolution (for Stage 2 hydration).
    pub(crate) fn solve_and_order(
        self,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> (SolveOutcome, BTreeSet<Cpn>) {
        let t_solve = std::time::Instant::now();
        let mut complete_graph_vdb_idxs: HashSet<usize> = self.complete_graph_vdb_idxs.clone();
        let mut provider = self;
        let mut all_missed = BTreeSet::new();

        const MAX_COMPLETE_GRAPH_PASSES: usize = 8;
        for pass in 0..=MAX_COMPLETE_GRAPH_PASSES {
            let (reqs, soft_reqs) = match provider.build_root_requirements(set_cache) {
                Ok(r) => r,
                Err(err) => {
                    let report = err.into_conflict_report();
                    all_missed.extend(provider.take_missed_uncached());
                    return (
                        Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                        all_missed,
                    );
                }
            };

            let mut solver = Solver::new(provider);
            let initial = match solver.solve(
                Problem::new()
                    .requirements(reqs.clone())
                    .soft_requirements(soft_reqs.clone()),
            ) {
                Ok(sol) => sol,
                Err(UnsolvableOrCancelled::Unsolvable(conflict)) => {
                    let report = crate::conflict::build_conflict_report(&conflict, &solver, &reqs);
                    all_missed.extend(solver.provider().take_missed_uncached());
                    return (
                        Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                        all_missed,
                    );
                }
                Err(UnsolvableOrCancelled::Cancelled(_)) => {
                    let report = mortis_plan::ConflictReport {
                        reason: mortis_plan::ConflictReason::Unsatisfiable,
                        summary: "resolution cancelled".to_owned(),
                        explanation: String::new(),
                        hints: Vec::new(),
                        config_fixes: Vec::new(),
                        config_changes: Vec::new(),
                        has_unfixable_conjunctive: true,
                        withheld_license_conflict: false,
                        license_alternatives: Vec::new(),
                    };
                    all_missed.extend(solver.provider().take_missed_uncached());
                    return (
                        Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                        all_missed,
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
                        .constraints(trial.clone())
                        .soft_requirements(soft_reqs.clone()),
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
                        .constraints(trial.clone())
                        .soft_requirements(soft_reqs.clone()),
                ) {
                    pinned_constraints = trial;
                    solution = pruned;
                } else {
                    break;
                }
            }

            // Portage `complete_if_new_ver` / `complete_if_new_use` guard: if
            // in-slot version, slot, or USE/IUSE changes would break any kept
            // installed VDB package's runtime deps, pull those VDB packages
            // into SAT and re-solve with a clean SolverCache.
            if pass < MAX_COMPLETE_GRAPH_PASSES {
                let newly_broken = solver.provider().find_broken_kept_vdb_deps(&solution);
                if !newly_broken.is_empty() {
                    all_missed.extend(solver.provider().take_missed_uncached());
                    complete_graph_vdb_idxs.extend(newly_broken);
                    provider = solver
                        .provider()
                        .rebuild_with_complete_graph(complete_graph_vdb_idxs.clone());
                    continue;
                }
            }

            let solved = solver.provider().finalize_solution(solution);
            let solve_ms = t_solve.elapsed().as_millis() as u64;

            let t_order = std::time::Instant::now();
            let ordered_res = match crate::dag::order_plan(solver.provider(), &solved) {
                Ok(ordered) => Ok((ordered, solve_ms, t_order.elapsed().as_millis() as u64)),
                Err(cycle) => Err((*cycle, solve_ms, t_order.elapsed().as_millis() as u64)),
            };
            all_missed.extend(solver.provider().take_missed_uncached());
            return (ordered_res, all_missed);
        }
        unreachable!("complete-graph loop always returns on final pass")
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
        let (eff_cpv, eff_slot) = effective_vdb_cpv_slot(&self.data.config.updates, vdb);
        self.world.protected_set_label(
            &eff_cpv,
            &eff_slot,
            (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
        )
    }

    /// Lazily substitutes live repository cache dependencies onto `vdb` when
    /// `--dynamic-deps=y` is enabled, preserving built `:=` sub-slot atoms.
    pub(crate) fn dynamic_vdb_deps(&self, vdb: &VdbPkg) -> Option<SubstitutedDeps> {
        if !self.request.dynamic_deps {
            return None;
        }
        let (eff_cpv, _) = effective_vdb_cpv_slot(&self.data.config.updates, vdb);
        self.data
            .repos
            .find(
                &eff_cpv,
                (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
            )
            .and_then(|live| substitute_live_pkg_deps(vdb, live))
    }

    pub(crate) fn binpkgs_enabled(&self) -> bool {
        self.request.usepkg
            || self.request.getbinpkg
            || self.request.usepkgonly
            || self.data.config.features.contains("getbinpkg")
    }

    pub(crate) fn remote_binpkgs_enabled(&self) -> bool {
        self.request.getbinpkg || self.data.config.features.contains("getbinpkg")
    }

    pub(super) fn binpkg_respect_use(&self) -> bool {
        self.request
            .binpkg_respect_use
            .unwrap_or(!self.request.usepkgonly)
    }

    /// True when binary packages must match current USE config (Portage
    /// `depgraph.py:8263-8302`: `reinstall_use or (not installed and respect_use)`).
    pub(crate) fn should_check_binpkg_use(&self) -> bool {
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
    pub(crate) fn binpkg_changed_deps_enabled(&self) -> bool {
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
                idxs.iter()
                    .any(|&bi| self.subslot_bindings[bi].is_broken(&solved_subslots))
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
                idxs.iter()
                    .any(|&bi| self.subslot_bindings[bi].is_broken(&solved_subslots))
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
