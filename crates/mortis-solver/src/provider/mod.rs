//! Stage A: `resolvo` Lazy CDCL [`DependencyProvider`] + [`Interner`] enforcing
//! all five Day-1 PMS invariants, plus post-solve VSIDS preference tightening
//! and speculative-rebuild pruning.

mod binpkg_meta;
pub(crate) mod broot;
mod candidates;
mod encode;
pub(crate) mod exclude;
mod graph_bfs;
mod new_slot;
mod rdep_guard;
mod resolvo_impl;
mod solve;
mod subslot;
mod vdb_blockers;

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use mortis_pms::{Cpn, Cpv, DepAtom, Slot, SlotDep};
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::packages::BinpkgIndex;
use mortis_store::use_eval::{EffectiveUse, UseEvaluator};
use mortis_store::vdb::VdbIndex;
use resolvo::{
    Candidates, ConditionalRequirement, DenseIndex, NameId, Requirement, SolvableId, StringId,
    VersionSetId,
};

use mortis_plan::ResolveRequest;

use self::broot::BrootResolver;
use self::exclude::ResolveFilters;
pub(crate) use self::subslot::VdbSubslotBinding;
use self::subslot::{collect_installed_libc_cpns, collect_subslot_bindings};
use self::vdb_blockers::collect_vdb_reverse_blockers;
use crate::diagnostics::WorldMatcher;
use crate::intern::{BranchItem, InternArena, NameKey, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, ExclusionTag, GroundedAtom, GroundedExpr};
use crate::policy::disposition::VdbDisposition;
use crate::sets::{
    ExpandedSet, SetExpansionCache, expand_set_with_updates, set_reinstalls_when_unselective,
};
use crate::target::TargetError;
use crate::universe::{PortageUniverse, SubstitutedDeps};
use crate::updates::ScopedUpdates;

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
    /// Exclusion reason, if rejected upfront (`Candidates::excluded`).
    pub(crate) excluded: Option<ExclusionTag>,
    /// Deferred `REQUIRED_USE` failure (checked post-selection per Portage
    /// `_emerge/depgraph.py:3637-3645` rather than excluding candidates upfront).
    pub(crate) required_use_failure: Option<String>,
    /// True if this is a VDB candidate.
    pub(crate) is_vdb: bool,
    /// True if this is a binary package candidate.
    pub(crate) is_binpkg: bool,
    /// True for a binary package under `-k`/`-g` (`!usepkgonly`) whose exact
    /// equivalent repo ebuild is absent or masked/unkeyworded (`VIS-09`,
    /// Portage `_equiv_ebuild_visible == False`; kept strictly on binpkg
    /// metadata and never folded into [`VdbDisposition`]).
    pub(crate) binpkg_no_equiv_ebuild: bool,
    /// Canonical installed-VDB replacement disposition (`TRG-01..09`; always
    /// [`VdbDisposition::Keep`] for non-VDB candidates).
    pub(crate) vdb_disposition: VdbDisposition,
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
    /// Cached preference-ordered slots per `(Cpn, prefer_installed_slot)` for unslotted `Requirement::Union`.
    pub(super) ranked_slots_cache: HashMap<(Cpn, bool), Vec<String>>,
    /// Best visible candidate's effective subslot per `(Cpn, Slot)` when upgrading.
    pub(super) preferred_subslot_cache: HashMap<(Cpn, String), Option<String>>,
    /// Typed dependencies (`DepClass`, `BranchItem`) recorded during `get_dependencies`
    /// for `Ebuild` and `Binpkg` solvables so Stage B follows ONLY chosen `AnyOf` branches.
    pub(super) solvable_typed_deps: HashMap<SolvableId, Vec<(DepClass, BranchItem)>>,
    /// Non-fatal warnings collected while parsing/solving.
    pub(super) warnings: Vec<String>,
    /// Uncached overlay `Cpn`s touched during candidate/slot resolution (Stage 2).
    pub(super) missed_uncached_cpns: BTreeSet<Cpn>,
    /// Cached `Cpn`s with unvalidated `_md5_` digests touched during live runs.
    pub(super) missed_unvalidated_md5_cpns: BTreeSet<Cpn>,
    /// Lazily computed unconditional merge-graph slots and their preferred
    /// candidate metadata (used by `score_any_of_branch` to prefer already-pulled
    /// `|| ( ... )` alternatives under fresh installs and `--emptytree`).
    pub(super) required_graph_slots: Option<HashMap<(Cpn, String), Rc<CandidateMeta>>>,
    /// Cached kept VDB dependents (`vdb_idx -> [(kept_idx, requiring exprs)]`)
    /// for non-deep soft-blocker protection.
    pub(super) vdb_kept_dependents_cache:
        HashMap<usize, Vec<(usize, Vec<crate::model::GroundedExpr>)>>,
    /// Memoized `--rebuild-if-new-slot` reverse-dependency pin checks keyed by
    /// `(dep_cpn, old_slot, new_slot)` (`true` = an in-scope installed consumer
    /// pins `old_slot`, suppressing speculative new-slot rebuilds).
    pub(super) new_slot_pinned_cache: HashMap<(Cpn, String, String), bool>,
    /// Lazily computed finite `--deep=<N>` BFS depths of `(Cpn, Slot)` keys
    /// (only populated when `request.deep_limit` is set).
    pub(super) deep_limit_depths: Option<HashMap<(Cpn, String), usize>>,
}

/// Uncached and unvalidated `_md5_` `Cpn` sets touched during resolution.
#[derive(Debug, Default)]
pub(crate) struct MissedHydration {
    /// Touched `Cpn`s present in `repos.uncached_by_cpn` (triggers
    /// `ResolveOutcome::NeedsHydration` in pure Phase 1).
    pub(crate) uncached: BTreeSet<Cpn>,
    /// Touched `Cpn`s with unvalidated `_md5_` digests (used only by live
    /// Phase-0 `Engine::resolve_with_hydration` freshness checks).
    pub(crate) unvalidated_md5: BTreeSet<Cpn>,
}

impl MissedHydration {
    pub(super) fn extend_from(&mut self, (u, m): (BTreeSet<Cpn>, BTreeSet<Cpn>)) {
        self.uncached.extend(u);
        self.unvalidated_md5.extend(m);
    }

    pub(crate) fn combined(&self) -> BTreeSet<Cpn> {
        let mut out = self.uncached.clone();
        out.extend(self.unvalidated_md5.iter().cloned());
        out
    }
}

/// Result of Stage A + Stage B resolution (`OrderedPlan` or `ConflictReport` plus timings).
pub(crate) type SolveOutcome =
    Result<(crate::dag::OrderedPlan, u64, u64), (mortis_plan::ConflictReport, u64, u64)>;

/// Lazy CDCL `resolvo` provider implementing all 5 Day-1 PMS invariants over a
/// shared read-only [`PortageUniverse`] (`PROJ-01..05`).
#[derive(Debug)]
pub(crate) struct PortageProvider<'a> {
    pub(crate) universe: &'a PortageUniverse<'a>,
    pub(crate) request: &'a ResolveRequest,
    pub(crate) filters: ResolveFilters,
    /// `(Cpn, Slot)` pairs from explicit CLI atoms or rebuild/dynamic/plugin
    /// `@sets` that reinstall when Portage `selective` mode is off.
    pub(super) reinstall_target_slots: HashSet<(Cpn, String)>,
    /// `(Cpn, Slot)` pairs in root targets (sets + explicit atoms).
    pub(crate) root_target_slots: HashSet<(Cpn, String)>,
    /// Positive unslotted/`*` multi-slot root atoms eligible for post-solve tightening.
    pub(super) root_unslotted_atoms: Vec<GroundedAtom>,
    /// All positive non-provided root atoms (CLI + expanded `@sets`), used to
    /// validate atom-scoped `_equiv_ebuild_visible` justification on binpkgs.
    pub(super) root_positive_atoms: Vec<GroundedAtom>,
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
    /// Installed VDB indices pulled into SAT by the post-solve kept-VDB
    /// reverse-dependency integrity guard (`complete_if_new_ver`/`complete_if_new_use`).
    pub(super) complete_graph_vdb_idxs: HashSet<usize>,
    /// Specific broken runtime expressions per kept VDB guard (used under
    /// `--emptytree` partial targets so protecting a kept consumer constrains
    /// the broken dep without dragging unrelated deps into `--emptytree`).
    pub(super) complete_graph_guard_exprs: HashMap<usize, Vec<(DepClass, GroundedExpr)>>,
    /// Binary packages (`binpkg_idx`) with `binpkg_no_equiv_ebuild == true`
    /// that were selected only by atoms with visible repo ebuilds and banned
    /// for re-solve so CDCL picks a valid fallback or emits the real conflict.
    pub(super) banned_unequiv_binpkg_idxs: HashSet<usize>,
    /// Whether `--rebuild-if-new-slot` is active (Portage default `true`).
    pub(crate) rebuild_if_new_slot: bool,
    /// Interior-mutable interning and evaluation caches (single-threaded solver).
    pub(super) state: RefCell<ProviderState>,
}

impl<'a> PortageProvider<'a> {
    /// Constructs a new lazy provider borrowing a warm [`PortageUniverse`],
    /// `request`, pre-validated `filters`, and active `set_cache` (zero disk I/O).
    pub(crate) fn new(
        universe: &'a PortageUniverse<'a>,
        request: &'a ResolveRequest,
        filters: ResolveFilters,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Self {
        let mut slot_sets: HashMap<Cpn, BTreeSet<String>> = HashMap::new();
        for p in &universe.vdb.packages {
            let (eff_cpv, eff_slot) = universe.updates.effective_vdb_cpv_slot(p);
            slot_sets
                .entry(eff_cpv.cpn())
                .or_default()
                .insert(eff_slot.slot);
        }
        for p in &universe.repos.packages {
            slot_sets
                .entry(p.cpn.clone())
                .or_default()
                .insert(p.slot.slot.clone());
        }
        for p in &universe.binpkgs.packages {
            let (eff_cpv, eff_slot) = universe.updates.effective_binpkg_cpv_slot(p);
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
            || request.usepkgonly
            || request.remote_binpkgs_enabled(universe.config.features.contains("getbinpkg"));
        let include_vdb_bdeps = request
            .with_bdeps
            .unwrap_or(!binpkgs_on && request.with_bdeps_auto != Some(false));
        let cross_root = universe.is_cross_root();
        let rebuild_if_new_slot = request.rebuild_if_new_slot.unwrap_or(true);
        let track_new_slots = rebuild_if_new_slot && request.update && request.deep;
        let (subslot_bindings, vdb_bindings_by_idx) = if request.ignore_built_slot_operator_deps {
            Default::default()
        } else {
            collect_subslot_bindings(universe, include_vdb_bdeps, cross_root, track_new_slots)
        };
        let world = WorldMatcher::from_config(
            &universe.config,
            &universe.updates,
            universe.vdb,
            request.oneshot,
            set_cache,
        );
        let vdb_reverse_blockers =
            collect_vdb_reverse_blockers(universe, request.dynamic_deps, cross_root);
        let libc_cpns = collect_installed_libc_cpns(universe);
        let mut arena = InternArena::default();
        arena.host_arch = universe.host_arch.clone();

        Self {
            universe,
            request,
            filters,
            reinstall_target_slots: HashSet::new(),
            root_target_slots: HashSet::new(),
            root_unslotted_atoms: Vec::new(),
            root_positive_atoms: Vec::new(),
            preserved_slots: HashSet::new(),
            subslot_bindings,
            vdb_bindings_by_idx,
            world,
            vdb_reverse_blockers,
            libc_cpns,
            complete_graph_vdb_idxs: HashSet::new(),
            complete_graph_guard_exprs: HashMap::new(),
            banned_unequiv_binpkg_idxs: HashSet::new(),
            rebuild_if_new_slot,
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
                missed_unvalidated_md5_cpns: BTreeSet::new(),
                required_graph_slots: None,
                vdb_kept_dependents_cache: HashMap::new(),
                new_slot_pinned_cache: HashMap::new(),
                deep_limit_depths: None,
            }),
        }
    }

    /// Returns VDB indices matching effective (post-`profiles/updates`) `cpn`.
    pub(crate) fn vdb_indices_for_cpn(&self, cpn: &Cpn) -> &[usize] {
        self.universe.vdb_indices_for_cpn(cpn)
    }

    /// Returns binpkg indices matching effective (post-`profiles/updates`) `cpn`.
    pub(crate) fn binpkg_indices_for_cpn(&self, cpn: &Cpn) -> &[usize] {
        self.universe.binpkg_indices_for_cpn(cpn)
    }

    /// Returns whether installed VDB build-time (`DEPEND`/`BDEPEND`) deps are
    /// tracked for sub-slot bindings and deep resolution.
    pub(crate) fn include_vdb_bdeps(&self) -> bool {
        self.request
            .with_bdeps
            .unwrap_or(!self.binpkgs_enabled() && self.request.with_bdeps_auto != Some(false))
    }

    /// Returns `true` when cross-root (`ROOT != /`) build-host `BROOT` separation is active.
    pub(crate) fn is_cross_root(&self) -> bool {
        self.universe.is_cross_root()
    }

    /// Returns `true` when build-time `DEPEND` for an `eapi` package targets
    /// host `BROOT` (`ESYSROOT == BROOT` or EAPI 0–6 under cross-root).
    pub(crate) fn depend_targets_broot(&self, eapi: &str) -> bool {
        self.universe.is_cross_root() && broot::depend_targets_broot(&self.universe.config, eapi)
    }

    /// Accesses the active host `BROOT` resolver when cross-root mode is enabled.
    pub(crate) fn broot(&self) -> Option<&BrootResolver<'a>> {
        self.universe.broot()
    }

    /// Accesses the precomputed per-repository scoped `profiles/updates` index.
    pub(crate) fn updates(&self) -> &ScopedUpdates {
        &self.universe.updates
    }

    fn rebuild_with_passes(
        &self,
        complete_graph_vdb_idxs: HashSet<usize>,
        complete_graph_guard_exprs: HashMap<usize, Vec<(DepClass, GroundedExpr)>>,
        banned_unequiv_binpkg_idxs: HashSet<usize>,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Self {
        let mut next = Self::new(self.universe, self.request, self.filters.clone(), set_cache);
        next.complete_graph_vdb_idxs = complete_graph_vdb_idxs;
        next.complete_graph_guard_exprs = complete_graph_guard_exprs;
        next.banned_unequiv_binpkg_idxs = banned_unequiv_binpkg_idxs;
        next.rebuild_if_new_slot = self.rebuild_if_new_slot;
        next
    }

    /// Returns the single canonical VDB index for effective `(cpn, slot)`.
    pub(crate) fn canonical_vdb_idx_for_slot(&self, cpn: &Cpn, slot: &str) -> Option<usize> {
        self.universe.canonical_vdb_idx(cpn, slot)
    }

    /// Returns `true` when Portage's `selective` mode is active (`--selective=y`,
    /// or default when `-n`, `-u`, `-N`, `-U`, `--newrepo`, `--changed-slot`, or `--changed-deps`
    /// is enabled; overridden by explicit `--selective=n`).
    pub(crate) fn is_selective(&self) -> bool {
        if let Some(sel) = self.request.selective {
            return sel;
        }
        self.request.noreplace
            || self.request.update
            || self.request.newuse
            || self.request.newrepo
            || self.request.changed_use
            || self.request.changed_slot
            || self.request.changed_deps
    }

    /// Returns `true` if `atom` matches at least one installed VDB package,
    /// repository ebuild (when not `--usepkgonly`), enabled binary package, or
    /// uncached overlay CPN. Used for `@world`/`@selected` stale-atom skipping
    /// so genuinely missing atoms warn & continue while existing masked,
    /// unkeyworded, USE-conflicting, or `--exclude`d atoms still enter SAT.
    fn has_any_matching_root_candidate(&self, atom: &GroundedAtom) -> bool {
        self.record_missed_uncached(&atom.cpn);
        if self.universe.repos.has_uncached(&atom.cpn) {
            return true;
        }
        if self
            .vdb_indices_for_cpn(&atom.cpn)
            .iter()
            .any(|&vi| self.cached_vdb_meta(vi).matches_atom(atom))
        {
            return true;
        }
        if !self.request.usepkgonly
            && self.universe.repos.get(&atom.cpn).any(|p| {
                atom.matches_cpv(&p.cpv)
                    && atom.matches_slot(&p.slot)
                    && atom.matches_repo(Some(p.repo.as_str()))
            })
        {
            return true;
        }
        if self.binpkgs_enabled()
            && self.binpkg_indices_for_cpn(&atom.cpn).iter().any(|&bi| {
                let p = &self.universe.binpkgs.packages[bi];
                (!p.is_remote || self.remote_binpkgs_enabled())
                    && self.cached_binpkg_meta(bi).matches_atom_ignoring_use(atom)
            })
        {
            return true;
        }
        false
    }

    /// Expands `request.targets` into root `resolvo` requirements + soft slot
    /// requirements (for multi-slot unslotted `@world` targets) + lazy
    /// sub-slot `:=` rebuild triggers + complete-graph kept-VDB guards.
    pub(crate) fn build_root_requirements(
        &mut self,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Result<(Vec<ConditionalRequirement>, Vec<SolvableId>), TargetError> {
        let mut root_atoms: Vec<(DepAtom, bool, Option<&'static str>)> = Vec::new();
        let mut seen_warnings: HashSet<String> = HashSet::new();

        for raw in &self.request.targets {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(set_name) = trimmed.strip_prefix('@') {
                let mut visited = HashSet::new();
                let mut expanded = ExpandedSet::default();
                expand_set_with_updates(
                    &self.universe.config,
                    &self.universe.updates,
                    self.universe.vdb,
                    set_name,
                    &mut visited,
                    set_cache,
                    false,
                    &mut expanded,
                )?;
                self.preserved_slots.extend(expanded.preserved_slots);
                for w in expanded.warnings {
                    if seen_warnings.insert(w.clone()) {
                        self.state.borrow_mut().warnings.push(w);
                    }
                }
                let reinstall = set_reinstalls_when_unselective(set_name);
                let soft_missing_set = match set_name.trim() {
                    "world" => Some("@world"),
                    "selected" => Some("@selected"),
                    _ => None,
                };
                for atom in expanded.atoms {
                    root_atoms.push((atom, reinstall, soft_missing_set));
                }
            } else {
                let atom = self.parse_target_atom(trimmed)?;
                self.world.push_explicit(atom.clone());
                root_atoms.push((atom, true, None));
            }
        }

        // Portage `_emerge/depgraph.py:5559-5625, 11306-11386`: stale / missing
        // atoms in `@world` / `@selected` that match no VDB, repo, binpkg, or
        // uncached overlay emit a warning and are skipped instead of failing
        // the entire solve with UNSAT. Explicit CLI targets and other sets
        // remain hard requirements.
        let empty_use = BTreeSet::new();
        let mut active_root_atoms: Vec<(DepAtom, GroundedAtom, bool)> =
            Vec::with_capacity(root_atoms.len());
        for (atom, reinstall, soft_missing_set) in root_atoms {
            if atom.blocker.is_blocker() || self.is_provided(&atom) {
                continue;
            }
            let grounded = GroundedAtom::from_dep_atom(&atom, &empty_use);
            if let Some(set_label) = soft_missing_set
                && !self.has_any_matching_root_candidate(&grounded)
            {
                let warn = format!(
                    "ignoring missing/stale package '{grounded}' in {set_label} \
                     (no matching installed or available package; run 'mortis doctor' \
                     or 'emaint --check world' to clean /var/lib/portage/world)"
                );
                if seen_warnings.insert(warn.clone()) {
                    self.state.borrow_mut().warnings.push(warn);
                }
                continue;
            }
            active_root_atoms.push((atom, grounded, reinstall));
        }

        for (atom, _, reinstall) in &active_root_atoms {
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

        self.root_unslotted_atoms.clear();
        self.root_positive_atoms.clear();
        let mut reqs = Vec::new();
        let mut soft_reqs = Vec::new();
        for (_, grounded, _) in &active_root_atoms {
            self.root_positive_atoms.push(grounded.clone());
            if grounded.slot.as_ref().and_then(SlotDep::slot).is_none()
                && self
                    .state
                    .borrow()
                    .known_slots
                    .get(&grounded.cpn)
                    .is_some_and(|s| s.len() > 1)
            {
                self.root_unslotted_atoms.push(grounded.clone());
            }
            self.encode_root_positive_atom(grounded, &mut reqs, &mut soft_reqs);
        }

        // Pull kept installed VDB packages discovered by the reverse-dependency
        // integrity guard (`complete_if_new_ver`/`complete_if_new_use`) into SAT.
        // Under partial `--emptytree`, place guard slots ahead of targets so CDCL
        // decides the kept VDB consumer first and holds back the target version
        // rather than upgrading both (matching Portage `_complete_graph`).
        if !self.complete_graph_vdb_idxs.is_empty() {
            let mut sorted_vdb: Vec<usize> = self.complete_graph_vdb_idxs.iter().copied().collect();
            sorted_vdb.sort_unstable();
            let mut guard_reqs = Vec::with_capacity(sorted_vdb.len());
            {
                let mut st = self.state.borrow_mut();
                for vdb_idx in sorted_vdb {
                    let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vdb_idx);
                    let name = st.arena.intern_pkg_slot(eff_cpv.cpn(), eff_slot.slot);
                    let vs = st.arena.intern_vs(VersionSetKey::AnyInSlot { name });
                    guard_reqs.push(ConditionalRequirement::from(Requirement::Single(vs)));
                }
            }
            if self.request.empty_tree {
                guard_reqs.extend(reqs);
                reqs = guard_reqs;
            } else {
                reqs.extend(guard_reqs);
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

    /// Returns all cached candidate `SolvableId`s for slot `name`.
    pub(crate) fn slot_candidate_sids(&self, name: NameId) -> Vec<SolvableId> {
        self.state
            .borrow()
            .slot_candidates
            .get(&name)
            .map(|c| c.candidates.clone())
            .unwrap_or_default()
    }

    /// Returns the interned [`NameKey`] for `name`.
    pub(crate) fn name_key(&self, name: NameId) -> NameKey {
        self.state.borrow().arena.names[name.to_index()].clone()
    }

    /// Returns branch `SolvableId`s in leftmost order for `AnyOfGroup(gid)`.
    pub(crate) fn any_of_group_branches(&self, gid: u32) -> Vec<SolvableId> {
        self.state.borrow().arena.any_of_groups[gid as usize]
            .branches
            .clone()
    }

    /// Returns recorded typed direct dependencies for `sid`, if `get_dependencies` ran.
    pub(crate) fn solvable_typed_deps(
        &self,
        sid: SolvableId,
    ) -> Option<Vec<(DepClass, BranchItem)>> {
        self.state.borrow().solvable_typed_deps.get(&sid).cloned()
    }

    /// Returns the host `ARCH` derived from `ARCH` or `ACCEPT_KEYWORDS`.
    pub(crate) fn host_arch(&self) -> Option<&str> {
        self.universe.host_arch.as_deref()
    }

    /// Returns all known `Cpn`s across VDB, repos, binpkgs, and uncached overlays.
    pub(crate) fn all_known_cpns(&self) -> Vec<Cpn> {
        let mut set: BTreeSet<Cpn> = self.state.borrow().known_slots.keys().cloned().collect();
        set.extend(self.universe.repos.uncached_by_cpn.keys().cloned());
        set.into_iter().collect()
    }

    /// Returns `true` if `cpn` has any known candidate in VDB, repos, binpkgs,
    /// or uncached overlays.
    pub(crate) fn has_any_candidate_for_cpn(&self, cpn: &Cpn) -> bool {
        self.state.borrow().known_slots.contains_key(cpn) || self.universe.repos.has_uncached(cpn)
    }

    /// Accesses the shared [`PortageUniverse`].
    pub(crate) fn universe(&self) -> &'a PortageUniverse<'a> {
        self.universe
    }

    /// Accesses the pre-indexed `UseEvaluator`.
    pub(crate) fn evaluator(&self) -> &UseEvaluator {
        &self.universe.evaluator
    }

    /// Accesses the pre-indexed `@system`/`@profile`/`@world` matcher.
    pub(crate) fn world(&self) -> &WorldMatcher {
        &self.world
    }

    /// Returns the owning protected set label (`@system`, `@profile`,
    /// `@<world_set> (@world)`, or `@selected (@world)`) if installed VDB
    /// package `vdb_idx` belongs to a protected set.
    pub(crate) fn vdb_protected_set_label(&self, vdb_idx: usize) -> Option<String> {
        let vdb = &self.universe.vdb.packages[vdb_idx];
        let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vdb_idx);
        self.world.protected_set_label(
            &eff_cpv,
            &eff_slot,
            (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
        )
    }

    /// Lazily substitutes (and memoizes per `vdb_idx`) live repository cache
    /// dependencies onto `vdb_idx` when `--dynamic-deps=y` is enabled (`PROJ-02`).
    pub(crate) fn dynamic_vdb_deps(&self, vdb_idx: usize) -> Option<Rc<SubstitutedDeps>> {
        self.universe.dynamic_vdb_deps(vdb_idx)
    }

    pub(crate) fn binpkgs_enabled(&self) -> bool {
        self.request.usepkg || self.request.usepkgonly || self.remote_binpkgs_enabled()
    }

    pub(crate) fn remote_binpkgs_enabled(&self) -> bool {
        self.request
            .remote_binpkgs_enabled(self.universe.config.features.contains("getbinpkg"))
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
    /// explicit `--rebuilt-binaries=y`, or automatic under `-uDK`/`-uDG` with
    /// unlimited `--deep`).
    pub(super) fn rebuilt_binaries_enabled(&self) -> bool {
        self.request.rebuilt_binaries.unwrap_or(
            self.request.usepkgonly
                && self.request.update
                && self.request.deep
                && self.request.deep_limit.is_none(),
        )
    }

    /// True when binary packages with outdated dependencies vs live ebuilds
    /// should be ignored (Portage `create_depgraph_params.py:188-196`:
    /// explicit `--binpkg-changed-deps`, or automatic unless `--usepkgonly`).
    pub(crate) fn binpkg_changed_deps_enabled(&self) -> bool {
        self.request
            .binpkg_changed_deps
            .unwrap_or(!self.request.usepkgonly)
    }
}

/// Derives the host keyword architecture (e.g. `"amd64"`, `"amd64-linux"`)
/// from `PortageConfig`, matching Portage `getmaskingstatus.py:94-101`:
/// returns `ARCH` when it appears in `ACCEPT_KEYWORDS` (or when
/// `ACCEPT_KEYWORDS` has no concrete arch tokens), and otherwise falls back
/// to the first non-negated, non-wildcard `ACCEPT_KEYWORDS` token stripped of
/// leading `~` (e.g. Gentoo Prefix `ARCH="amd64"` +
/// `ACCEPT_KEYWORDS="amd64-linux"` -> `"amd64-linux"`).
pub(crate) fn host_arch_from_config(config: &PortageConfig) -> Option<&str> {
    let arch = config.var("ARCH").map(str::trim).filter(|s| !s.is_empty());
    let mut accept_tokens = config.var("ACCEPT_KEYWORDS").into_iter().flat_map(|raw| {
        raw.split_whitespace()
            .filter(|t| !t.starts_with('-') && !matches!(*t, "*" | "~*" | "**"))
    });
    let first = accept_tokens.next();
    if let Some(a) = arch
        && (first.is_none() || first == Some(a) || accept_tokens.any(|t| t == a))
    {
        return Some(a);
    }
    first
        .map(|t| t.trim_start_matches('~'))
        .filter(|t| !t.is_empty())
        .or(arch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use mortis_store::snapshot::{ResolveSnapshot, collect_user_patch_digests};

    use crate::sets::SetExpansionCache;
    use crate::universe::{PortageUniverse, UniverseOptions};

    #[test]
    fn h7_user_patch_digests_pure_phase1_lookup() {
        let dir =
            std::env::temp_dir().join(format!("mortis-h7-provider-test-{}", std::process::id()));
        let patch_dir = dir.join("etc/portage/patches/app-misc/foo");
        std::fs::create_dir_all(&patch_dir).unwrap();
        std::fs::write(patch_dir.join("01-fix.patch"), b"--- a\n+++ b\n").unwrap();

        let cpv: Cpv = "app-misc/foo-1.0".parse().unwrap();
        let pkg = mortis_store::packages::BinpkgEntry {
            cpn: cpv.cpn(),
            cpv: cpv.clone(),
            slot: "0".parse().unwrap(),
            build_id: None,
            build_time: 100,
            mtime: None,
            size: Some(1024),
            digests: mortis_plan::Digests::default(),
            path: std::path::PathBuf::from("app-misc/foo-1.0.gpkg.tar"),
            base_uri: None,
            cross_origin_uri: false,
            binhost: None,
            is_remote: false,
            verify_signature: None,
            chost: None,
            repo: "gentoo".into(),
            eapi: "8".into(),
            keywords: Vec::new(),
            iuse: Vec::new(),
            iuse_effective: None,
            use_enabled: BTreeSet::new(),
            rdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            depend: String::new(),
            bdepend: String::new(),
            license: String::new(),
            restrict: String::new(),
            properties: String::new(),
            defined_phases: Vec::new(),
        };
        let cfg = PortageConfig {
            config_root: dir.clone(),
            ..Default::default()
        };
        let binpkgs = BinpkgIndex::from_packages(vec![pkg]);
        let digests = collect_user_patch_digests(&cfg, &binpkgs);
        assert!(
            digests
                .get(&(cpv.clone(), "0".to_owned()))
                .is_some_and(|d| !d.is_empty())
        );

        let mut snap = ResolveSnapshot::new(
            cfg,
            RepoIndex::from_packages(Vec::new()),
            VdbIndex::from_packages(Vec::new()),
            None,
            binpkgs,
        );
        snap.user_patch_digests = digests;
        // Remove the on-disk patch directory to prove Phase 1 reads strictly from snapshot.
        let _ = std::fs::remove_dir_all(&dir);

        let universe = PortageUniverse::from_snapshot(&snap, UniverseOptions::default());
        let filters = ResolveFilters::default();
        let req_on = ResolveRequest {
            usepkg: true,
            ..Default::default()
        };
        let empty_sets = BTreeMap::new();
        let mut sc = SetExpansionCache::from_snapshot(&empty_sets, None, None);
        let p_on = PortageProvider::new(&universe, &req_on, filters, &mut sc);
        assert!(
            p_on.check_binpkg_user_patches(0, &cpv, "0", true).is_some(),
            "binpkg without matching USER_PATCHES must be excluded purely from snapshot digests"
        );
        assert!(
            p_on.check_binpkg_user_patches(0, &cpv, "0", false)
                .is_none(),
            "--binpkg-respect-user-patches=n disables exclusion"
        );
    }
}
