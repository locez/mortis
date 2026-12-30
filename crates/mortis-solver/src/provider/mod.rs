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
use std::sync::Arc;

use mortis_pms::{Cpn, Cpv, DepAtom, Slot, SlotDep};
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::packages::{BinpkgIndex, UserPatchCache, merge_packages_header_iuse_vars};
use mortis_store::use_eval::{EffectiveUse, UseEvaluator};
use mortis_store::vdb::VdbIndex;
use resolvo::{
    Candidates, ConditionalRequirement, DenseIndex, NameId, Requirement, SolvableId, StringId,
    VersionSetId,
};

use mortis_plan::ResolveRequest;

use self::broot::{BrootResolver, broot_eroot};
use self::exclude::{ResolveFilters, accept_chosts_from_config};
pub(crate) use self::subslot::VdbSubslotBinding;
use self::subslot::{collect_installed_libc_cpns, collect_subslot_bindings};
use self::vdb_blockers::collect_vdb_reverse_blockers;
use crate::depclean_dynamic::{SubstitutedDeps, substitute_live_pkg_deps};
use crate::diagnostics::WorldMatcher;
use crate::intern::{BranchItem, InternArena, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, ExclusionTag, GroundedAtom, GroundedExpr};
use crate::sets::{ExpandedSet, SetExpansionCache, expand_set, set_reinstalls_when_unselective};
use crate::target::TargetError;
use crate::updates::{
    ScopedUpdates, binpkg_indices_for_effective_cpn, build_effective_binpkg_index,
    build_effective_vdb_index, canonical_vdb_idx, vdb_indices_for_effective_cpn,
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
    /// Deferred `REQUIRED_USE` failure (checked post-selection per Portage
    /// `_emerge/depgraph.py:3637-3645` rather than excluding candidates upfront).
    pub(crate) required_use_failure: Option<String>,
    /// True if this is a VDB candidate.
    pub(crate) is_vdb: bool,
    /// True if this is a binary package candidate.
    pub(crate) is_binpkg: bool,
    /// True for a binary package under `-k`/`-g` (`!usepkgonly`) whose exact
    /// equivalent repo ebuild is absent or masked/unkeyworded (Portage
    /// `_equiv_ebuild_visible == False`; eligible only when no visible repo
    /// ebuild matches the queried atom).
    pub(crate) binpkg_no_equiv_ebuild: bool,
    /// True if VDB was demoted ONLY due to a speculative sub-slot trigger.
    pub(crate) speculative_subslot_rebuild: bool,
    /// True if VDB had a USE (`-N`/`-U`) or `--changed-slot` same-version rebuild trigger.
    pub(crate) same_ver_rebuild_preferred: bool,
    /// Only this chosen replacement may outrank the VDB on origin alone.
    pub(crate) repo_change_preferred: Option<SolvableId>,
    /// True if a rebuilt binpkg (`BUILD_TIME != installed BUILD_TIME`) is preferred over VDB.
    pub(crate) rebuilt_binpkg_preferred: bool,
    /// True if a strictly higher version is preferred over VDB (`-u`).
    pub(crate) upgrade_ver_preferred: bool,
    /// True if installed VDB failed visibility (`package.mask`, `LICENSE`,
    /// dropped `KEYWORDS`, or missing equiv ebuild under `-u`) and a visible
    /// replacement (including a downgrade `[UD]`) is preferred over VDB.
    pub(crate) masked_downgrade_preferred: bool,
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
    /// Lazily computed unconditional merge-graph slots and their preferred
    /// candidate metadata (used by `score_any_of_branch` to prefer already-pulled
    /// `|| ( ... )` alternatives under fresh installs and `--emptytree`).
    pub(super) required_graph_slots: Option<HashMap<(Cpn, String), Rc<CandidateMeta>>>,
    /// Cached kept VDB dependents (`vdb_idx -> [(kept_idx, requiring exprs)]`)
    /// for non-deep soft-blocker protection.
    pub(super) vdb_kept_dependents_cache:
        HashMap<usize, Vec<(usize, Vec<crate::model::GroundedExpr>)>>,
    /// Memoized `--dynamic-deps` live substitutions keyed by `vdb_idx`.
    pub(super) dynamic_vdb_deps_cache: HashMap<usize, Option<Rc<SubstitutedDeps>>>,
    /// Memoized `--rebuild-if-new-slot` reverse-dependency pin checks keyed by
    /// `(dep_cpn, old_slot, new_slot)` (`true` = an in-scope installed consumer
    /// pins `old_slot`, suppressing speculative new-slot rebuilds).
    pub(super) new_slot_pinned_cache: HashMap<(Cpn, String, String), bool>,
    /// `/etc/portage/patches` digests for `--binpkg-respect-user-patches`
    /// (`None` when binpkgs are off or `--binpkg-respect-user-patches=n`).
    // Read by the `binpkg_meta.rs` H7 check (w2-solver-binpkg); drop this
    // `allow` when that hook lands at Wave 2 integration.
    #[allow(dead_code)]
    pub(super) user_patches: Option<UserPatchCache>,
    /// Lazily computed finite `--deep=<N>` BFS depths of `(Cpn, Slot)` keys
    /// (only populated when `request.deep_limit` is set).
    pub(super) deep_limit_depths: Option<HashMap<(Cpn, String), usize>>,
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
    /// Per-repository scoped `profiles/updates` index (P-12).
    pub(crate) updates: ScopedUpdates,
    /// Host `BROOT` VDB resolver when `config.root != "/"` (D-03).
    pub(super) broot_vdb: Option<Arc<VdbIndex>>,
    pub(super) broot: Option<BrootResolver>,
    /// Post-`profiles/updates` VDB lookup table (`None` when `updates` is empty).
    pub(super) vdb_effective_by_cpn: Option<HashMap<Cpn, Vec<usize>>>,
    /// Post-`profiles/updates` binpkg lookup table (`None` when `updates` is empty).
    pub(super) binpkg_effective_by_cpn: Option<HashMap<Cpn, Vec<usize>>>,
    /// Accepted `CHOST` regexes (`ACCEPT_CHOSTS`, defaulting to `[CHOST]`).
    pub(super) accept_chosts: Vec<String>,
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
    /// Whether `--rebuild-if-new-slot` is active (Portage default `true`:
    /// `_emerge/create_depgraph_params.py:131-133`).
    pub(crate) rebuild_if_new_slot: bool,
    /// Interior-mutable interning and evaluation caches (single-threaded solver).
    pub(super) state: RefCell<ProviderState>,
}

impl<'a> PortageProvider<'a> {
    /// Constructs a new lazy provider for `data`, `request`, pre-validated
    /// `filters`, optional cross-root `broot_vdb`, and active `set_cache`.
    pub(crate) fn new(
        data: &'a SolverData,
        request: &'a ResolveRequest,
        filters: ResolveFilters,
        broot_vdb: Option<Arc<VdbIndex>>,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Self {
        // `--usepkgonly` propagates binhost `Packages` header implicit IUSE /
        // `USE_EXPAND*` / `ARCH` into config defaults (Portage
        // `actions.py:2990-2994`, `bintree.py:2340-2359` `_propagate_config`).
        let (evaluator, host_arch) =
            if request.usepkgonly && !data.binpkgs.propagated_header.is_empty() {
                let mut config = data.config.clone();
                merge_packages_header_iuse_vars(&data.binpkgs.propagated_header, &mut config.vars);
                let arch = host_arch_from_config(&config).map(str::to_owned);
                (UseEvaluator::new(&config), arch)
            } else {
                (
                    UseEvaluator::new(&data.config),
                    host_arch_from_config(&data.config).map(str::to_owned),
                )
            };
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
        let updates = ScopedUpdates::from_config(&data.config);
        let global_updates = updates.for_repo(None);
        let provided_cpvs: Vec<Cpv> = data
            .config
            .package_provided
            .iter()
            .filter_map(|s| s.parse::<Cpv>().ok())
            .map(|cpv| global_updates.rewrite_cpv(&cpv))
            .collect();
        let vdb_effective_by_cpn = build_effective_vdb_index(&updates, &data.vdb);
        let binpkg_effective_by_cpn = build_effective_binpkg_index(&updates, &data.binpkgs);
        let accept_chosts = accept_chosts_from_config(&data.config);

        let mut slot_sets: HashMap<Cpn, BTreeSet<String>> = HashMap::new();
        for p in &data.vdb.packages {
            let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(p);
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
            let (eff_cpv, eff_slot) = updates.effective_binpkg_cpv_slot(p);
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
            || request.remote_binpkgs_enabled(data.config.features.contains("getbinpkg"));
        let include_vdb_bdeps = request
            .with_bdeps
            .unwrap_or(!binpkgs_on && request.with_bdeps_auto != Some(false));
        let cross_root = broot_vdb.is_some();
        let rebuild_if_new_slot = request.rebuild_if_new_slot.unwrap_or(true);
        let track_new_slots = rebuild_if_new_slot && request.update && request.deep;
        let (subslot_bindings, vdb_bindings_by_idx) = if request.ignore_built_slot_operator_deps {
            Default::default()
        } else {
            collect_subslot_bindings(
                data,
                &updates,
                &evaluator,
                &provided_cpvs,
                vdb_effective_by_cpn.as_ref(),
                include_vdb_bdeps,
                cross_root,
                track_new_slots,
            )
        };
        let user_patches = (binpkgs_on && request.binpkg_respect_user_patches != Some(false))
            .then(|| UserPatchCache::from_config(&data.config));
        let world = WorldMatcher::from_config(
            &data.config,
            &updates,
            &data.vdb,
            request.oneshot,
            set_cache,
        );
        let vdb_reverse_blockers = collect_vdb_reverse_blockers(
            data,
            &updates,
            &evaluator,
            request.dynamic_deps,
            cross_root,
        );
        let libc_cpns = collect_installed_libc_cpns(&data.vdb, &updates);
        let broot = broot_vdb
            .as_ref()
            .map(|v| BrootResolver::new(broot_eroot(&data.config), Arc::clone(v), &updates));
        let mut arena = InternArena::default();
        arena.host_arch = host_arch;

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
            root_unslotted_atoms: Vec::new(),
            root_positive_atoms: Vec::new(),
            preserved_slots: HashSet::new(),
            subslot_bindings,
            vdb_bindings_by_idx,
            world,
            vdb_reverse_blockers,
            libc_cpns,
            updates,
            broot_vdb,
            broot,
            vdb_effective_by_cpn,
            binpkg_effective_by_cpn,
            accept_chosts,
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
                required_graph_slots: None,
                vdb_kept_dependents_cache: HashMap::new(),
                dynamic_vdb_deps_cache: HashMap::new(),
                new_slot_pinned_cache: HashMap::new(),
                user_patches,
                deep_limit_depths: None,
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
        self.request
            .with_bdeps
            .unwrap_or(!self.binpkgs_enabled() && self.request.with_bdeps_auto != Some(false))
    }

    /// Returns `true` when cross-root (`ROOT != /`) build-host `BROOT` separation is active.
    pub(crate) fn is_cross_root(&self) -> bool {
        self.broot.is_some()
    }

    /// Returns `true` when build-time `DEPEND` for an `eapi` package targets
    /// host `BROOT` (`ESYSROOT == BROOT` or EAPI 0–6 under cross-root).
    pub(crate) fn depend_targets_broot(&self, eapi: &str) -> bool {
        self.broot.is_some() && broot::depend_targets_broot(&self.data.config, eapi)
    }

    /// Accesses the active host `BROOT` resolver when cross-root mode is enabled.
    pub(crate) fn broot(&self) -> Option<&BrootResolver> {
        self.broot.as_ref()
    }

    /// Accesses the precomputed per-repository scoped `profiles/updates` index.
    pub(crate) fn updates(&self) -> &ScopedUpdates {
        &self.updates
    }

    fn rebuild_with_passes(
        &self,
        complete_graph_vdb_idxs: HashSet<usize>,
        complete_graph_guard_exprs: HashMap<usize, Vec<(DepClass, GroundedExpr)>>,
        banned_unequiv_binpkg_idxs: HashSet<usize>,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Self {
        let mut next = Self::new(
            self.data,
            self.request,
            self.filters.clone(),
            self.broot_vdb.clone(),
            set_cache,
        );
        next.complete_graph_vdb_idxs = complete_graph_vdb_idxs;
        next.complete_graph_guard_exprs = complete_graph_guard_exprs;
        next.banned_unequiv_binpkg_idxs = banned_unequiv_binpkg_idxs;
        next.rebuild_if_new_slot = self.rebuild_if_new_slot;
        next
    }

    /// Returns the single canonical VDB index for effective `(cpn, slot)`.
    pub(crate) fn canonical_vdb_idx_for_slot(&self, cpn: &Cpn, slot: &str) -> Option<usize> {
        canonical_vdb_idx(
            &self.data.vdb,
            &self.updates,
            self.vdb_effective_by_cpn.as_ref(),
            cpn,
            slot,
        )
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
        if self.data.repos.has_uncached(&atom.cpn) {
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
            && self.data.repos.get(&atom.cpn).any(|p| {
                atom.matches_cpv(&p.cpv)
                    && atom.matches_slot(&p.slot)
                    && atom.matches_repo(Some(p.repo.as_str()))
            })
        {
            return true;
        }
        if self.binpkgs_enabled()
            && self.binpkg_indices_for_cpn(&atom.cpn).iter().any(|&bi| {
                let p = &self.data.binpkgs.packages[bi];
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
                expand_set(
                    &self.data.config,
                    &self.data.vdb,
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
                    let (eff_cpv, eff_slot) = self
                        .updates
                        .effective_vdb_cpv_slot(&self.data.vdb.packages[vdb_idx]);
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
        let (eff_cpv, eff_slot) = self.updates.effective_vdb_cpv_slot(vdb);
        self.world.protected_set_label(
            &eff_cpv,
            &eff_slot,
            (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
        )
    }

    /// Lazily substitutes (and memoizes per `vdb_idx`) live repository cache
    /// dependencies onto `vdb_idx` when `--dynamic-deps=y` is enabled,
    /// preserving built `:=` sub-slot atoms.
    pub(crate) fn dynamic_vdb_deps(&self, vdb_idx: usize) -> Option<Rc<SubstitutedDeps>> {
        if !self.request.dynamic_deps {
            return None;
        }
        if let Some(cached) = self.state.borrow().dynamic_vdb_deps_cache.get(&vdb_idx) {
            return cached.clone();
        }
        let vdb = &self.data.vdb.packages[vdb_idx];
        let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
        let (eff_cpv, _) = self.updates.effective_vdb_cpv_slot(vdb);
        let computed = self
            .data
            .repos
            .find(&eff_cpv, vdb_repo)
            .and_then(|live| substitute_live_pkg_deps(vdb, live, self.updates.for_repo(vdb_repo)))
            .map(Rc::new);
        self.state
            .borrow_mut()
            .dynamic_vdb_deps_cache
            .insert(vdb_idx, computed.clone());
        computed
    }

    pub(crate) fn binpkgs_enabled(&self) -> bool {
        self.request.usepkg || self.request.usepkgonly || self.remote_binpkgs_enabled()
    }

    pub(crate) fn remote_binpkgs_enabled(&self) -> bool {
        self.request
            .remote_binpkgs_enabled(self.data.config.features.contains("getbinpkg"))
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
    use crate::sets::SetExpansionCache;

    #[test]
    fn h7_user_patch_cache_gating_and_digest() {
        let dir =
            std::env::temp_dir().join(format!("mortis-h7-provider-test-{}", std::process::id()));
        let patch_dir = dir.join("etc/portage/patches/app-misc/foo");
        std::fs::create_dir_all(&patch_dir).unwrap();
        std::fs::write(patch_dir.join("01-fix.patch"), b"--- a\n+++ b\n").unwrap();

        let data = SolverData {
            config: PortageConfig {
                config_root: dir.clone(),
                ..Default::default()
            },
            repos: RepoIndex::from_packages(Vec::new()),
            vdb: VdbIndex::from_packages(Vec::new()),
            binpkgs: BinpkgIndex::from_packages(Vec::new()),
        };
        let cpv: Cpv = "app-misc/foo-1.0".parse().unwrap();
        let filters = ResolveFilters::default();

        // Binpkgs off -> None (zero syscalls).
        let req_off = ResolveRequest::default();
        let mut sc = SetExpansionCache::new(&mortis_store::config::PortageSetExpander);
        let p_off = PortageProvider::new(&data, &req_off, filters.clone(), None, &mut sc);
        assert!(p_off.state.borrow().user_patches.is_none());

        // Binpkgs on + explicit `--binpkg-respect-user-patches=n` -> None (zero syscalls).
        let req_no = ResolveRequest {
            usepkg: true,
            binpkg_respect_user_patches: Some(false),
            ..Default::default()
        };
        let p_no = PortageProvider::new(&data, &req_no, filters.clone(), None, &mut sc);
        assert!(p_no.state.borrow().user_patches.is_none());

        // Binpkgs on + default (`None`) -> populated once and returns patch digest.
        let req_on = ResolveRequest {
            usepkg: true,
            ..Default::default()
        };
        let p_on = PortageProvider::new(&data, &req_on, filters, None, &mut sc);
        let digest = p_on
            .state
            .borrow_mut()
            .user_patches
            .as_mut()
            .expect("user_patches populated when binpkgs enabled")
            .digest(&cpv, "0")
            .to_owned();
        assert!(!digest.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
