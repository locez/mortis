//! Layer-0 immutable solve environment ([`SolveEnv`]) and Layer-3 monotonic
//! soundness state ([`SoundnessState`]) separating warm universe setup from
//! lightweight per-pass [`super::PortageProvider`] / `resolvo::Solver` sessions
//! (`SOLVE-03`, `SOLVE-04`, `SOLVE-05`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use mortis_plan::ResolveRequest;
use mortis_pms::{Cpn, Cpv, DepAtom, Slot, SlotDep};
use mortis_store::use_eval::{PkgMeta, UseEvaluator};

use super::VdbReverseBlocker;
use super::broot::{self, BrootResolver};
use super::exclude::ResolveFilters;
use super::subslot::{VdbSubslotBinding, collect_installed_libc_cpns, collect_subslot_bindings};
use super::vdb_blockers::collect_vdb_reverse_blockers;
use crate::diagnostics::WorldMatcher;
use crate::model::{DepClass, GroundedAtom, GroundedExpr};
use crate::policy::visibility::{
    EbuildVisibilityInput, VisibilityCtx, VisibilityMode, VisibilityTarget, eval_visibility,
};
use crate::sets::{
    ExpandedSet, SetExpansionCache, expand_set_with_updates, set_reinstalls_when_unselective,
};
use crate::target::{TargetError, resolve_solver_target};
use crate::universe::{PortageUniverse, SubstitutedDeps};
use crate::updates::ScopedUpdates;

/// Monotonic Layer-3 soundness state persisted across lightweight
/// `SolverSession` resets (`SOLVE-04`, `SOLVE-05`) while [`SolveEnv`] and
/// [`PortageUniverse`] remain warm.
#[derive(Debug, Default, Clone)]
pub(crate) struct SoundnessState {
    /// Binary packages (`binpkg_idx`) with `binpkg_no_equiv_ebuild == true`
    /// banned after failing well-founded atom justification (`VIS-09`, `SOLVE-04`).
    pub(crate) banned_unequiv_binpkg_idxs: HashSet<usize>,
    /// Installed VDB indices pulled into SAT by the kept-VDB reverse-dependency
    /// integrity guard (`SOLVE-05`, Portage `_complete_graph`).
    pub(crate) complete_graph_vdb_idxs: HashSet<usize>,
    /// Specific broken runtime expressions per kept VDB guard under partial
    /// `--emptytree` (`SOLVE-05`, deduplicated per `vdb_idx`).
    pub(crate) complete_graph_guard_exprs: HashMap<usize, Vec<(DepClass, GroundedExpr)>>,
}

impl SoundnessState {
    /// Records newly discovered broken runtime expressions for kept VDB
    /// packages, deduplicating `(DepClass, GroundedExpr)` per `vdb_idx` so
    /// partial `--emptytree` multi-round scans converge cleanly (`SOLVE-05`).
    pub(crate) fn record_broken_kept_vdb(
        &mut self,
        newly_broken: Vec<(usize, Vec<(DepClass, GroundedExpr)>)>,
    ) {
        for (vdb_idx, exprs) in newly_broken {
            self.complete_graph_vdb_idxs.insert(vdb_idx);
            let entry = self.complete_graph_guard_exprs.entry(vdb_idx).or_default();
            for item in exprs {
                if !entry.contains(&item) {
                    entry.push(item);
                }
            }
        }
    }
}

/// Immutable Layer-0 solve environment computed ONCE per resolve over a warm
/// [`PortageUniverse`] (`SOLVE-03`, `SOLVE-04`, `SOLVE-05`).
///
/// Never rebuilt across Layer-2 tightening/pruning or Layer-3 soundness passes.
#[derive(Debug)]
pub(crate) struct SolveEnv<'a> {
    pub(crate) universe: &'a PortageUniverse<'a>,
    pub(crate) request: &'a ResolveRequest,
    pub(crate) filters: ResolveFilters,
    /// Known slots per `Cpn` across VDB, Repo, and Binpkg.
    pub(crate) known_slots: HashMap<Cpn, Vec<String>>,
    /// `(Cpn, Slot)` pairs from explicit CLI atoms or rebuild/dynamic/plugin
    /// `@sets` that reinstall when Portage `selective` mode is off.
    pub(crate) reinstall_target_slots: HashSet<(Cpn, String)>,
    /// `(Cpn, Slot)` pairs in root targets (sets + explicit atoms).
    pub(crate) root_target_slots: HashSet<(Cpn, String)>,
    /// All active positive non-provided root atoms (CLI + expanded `@sets`).
    pub(crate) root_positive_atoms: Vec<GroundedAtom>,
    /// `(Cpn, Slot)` pairs forced by `@preserved-rebuild`.
    pub(crate) preserved_slots: HashSet<(Cpn, String)>,
    /// Installed VDB bound sub-slot deps where repos contain another sub-slot
    /// or eligible higher-version main slot.
    pub(crate) subslot_bindings: Vec<VdbSubslotBinding>,
    /// Lookup from `vdb_idx` to indices in `subslot_bindings`.
    pub(crate) vdb_bindings_by_idx: HashMap<usize, Vec<usize>>,
    /// Protected `@system`/`@profile`/`@world_sets`/`@selected` + explicit CLI matcher.
    pub(crate) world: WorldMatcher,
    /// Installed VDB unconditional runtime blockers indexed by blocked `Cpn` (`BLK-04`).
    pub(crate) vdb_reverse_blockers: HashMap<Cpn, Vec<VdbReverseBlocker>>,
    /// Installed `virtual/libc` provider `Cpn`s (Portage `strip_libc_deps`).
    pub(crate) libc_cpns: HashSet<Cpn>,
    /// Whether `--rebuild-if-new-slot` is active (Portage default `true`).
    pub(crate) rebuild_if_new_slot: bool,
    /// Warnings emitted once during Layer-0 root target/set expansion.
    pub(crate) init_warnings: Vec<String>,
    /// Uncached overlay `Cpn`s touched during Layer-0 target expansion.
    pub(crate) init_missed_uncached: BTreeSet<Cpn>,
    /// Cached `Cpn`s with unvalidated `_md5_` digests touched during Layer-0.
    pub(crate) init_missed_unvalidated_md5: BTreeSet<Cpn>,
}

impl<'a> SolveEnv<'a> {
    /// Builds the immutable Layer-0 solve environment once from `universe`,
    /// `request`, `filters`, and `set_cache` (zero disk/network/subprocess I/O).
    pub(crate) fn build(
        universe: &'a PortageUniverse<'a>,
        request: &'a ResolveRequest,
        filters: ResolveFilters,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Result<Self, TargetError> {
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
        let known_slots: HashMap<Cpn, Vec<String>> = slot_sets
            .into_iter()
            .map(|(cpn, set)| (cpn, set.into_iter().collect()))
            .collect();

        let binpkgs_on = request.binpkg.usepkg
            || request.binpkg.usepkgonly
            || request.remote_binpkgs_enabled(universe.config.features.contains("getbinpkg"));
        let include_vdb_bdeps = request
            .graph
            .with_bdeps
            .unwrap_or(!binpkgs_on && request.graph.with_bdeps_auto != Some(false));
        let cross_root = universe.is_cross_root();
        let rebuild_if_new_slot = request.upgrade.rebuild_if_new_slot.unwrap_or(true);
        let track_new_slots = rebuild_if_new_slot && request.upgrade.update && request.upgrade.deep;
        let (subslot_bindings, vdb_bindings_by_idx) =
            if request.upgrade.ignore_built_slot_operator_deps {
                Default::default()
            } else {
                collect_subslot_bindings(universe, include_vdb_bdeps, cross_root, track_new_slots)
            };
        let world = WorldMatcher::from_config(
            &universe.config,
            &universe.updates,
            universe.vdb,
            request.selection.oneshot,
            set_cache,
        );
        let vdb_reverse_blockers =
            collect_vdb_reverse_blockers(universe, request.graph.dynamic_deps, cross_root);
        let libc_cpns = collect_installed_libc_cpns(universe);

        let mut env = Self {
            universe,
            request,
            filters,
            known_slots,
            reinstall_target_slots: HashSet::new(),
            root_target_slots: HashSet::new(),
            root_positive_atoms: Vec::new(),
            preserved_slots: HashSet::new(),
            subslot_bindings,
            vdb_bindings_by_idx,
            world,
            vdb_reverse_blockers,
            libc_cpns,
            rebuild_if_new_slot,
            init_warnings: Vec::new(),
            init_missed_uncached: BTreeSet::new(),
            init_missed_unvalidated_md5: BTreeSet::new(),
        };
        env.expand_root_targets(set_cache)?;
        Ok(env)
    }

    fn expand_root_targets(
        &mut self,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Result<(), TargetError> {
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
                        self.init_warnings.push(w);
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

        // Portage `depgraph._resolve` (`_missing_args`): stale / missing atoms
        // in `@world` / `@selected` that match no VDB, repo, binpkg, or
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
                    self.init_warnings.push(warn);
                }
                continue;
            }
            active_root_atoms.push((atom, grounded, reinstall));
        }

        for (atom, _, reinstall) in &active_root_atoms {
            let slots = self.matching_slots_for_root_atom(atom);
            for s in slots {
                if self.request.upgrade.changed_slot
                    && atom.slot.as_ref().and_then(SlotDep::slot).is_none()
                    && let Some(vdb_idx) = self.canonical_vdb_idx_for_slot(&atom.cpn, &s)
                    && let Some(new_slot) = self.changed_main_slot_for_vdb_env(vdb_idx)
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

        self.root_positive_atoms = active_root_atoms
            .into_iter()
            .map(|(_, grounded, _)| grounded)
            .collect();
        Ok(())
    }

    fn record_init_missed(&mut self, cpn: &Cpn) {
        if self.universe.repos.has_uncached(cpn) {
            self.init_missed_uncached.insert(cpn.clone());
        }
        if self.universe.repos.has_unvalidated_md5(cpn) {
            self.init_missed_unvalidated_md5.insert(cpn.clone());
        }
    }

    fn has_any_matching_root_candidate(&mut self, atom: &GroundedAtom) -> bool {
        self.record_init_missed(&atom.cpn);
        if self.universe.repos.has_uncached(&atom.cpn) {
            return true;
        }
        if self.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
            let p = &self.universe.vdb.packages[vi];
            let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vi);
            let built = self.universe.effective_vdb_use(vi);
            atom.matches_full(
                &eff_cpv,
                &eff_slot,
                (!p.repo.is_empty()).then_some(p.repo.as_str()),
                &built.iuse_effective,
                &built.enabled,
            )
        }) {
            return true;
        }
        if !self.request.binpkg.usepkgonly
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
                let (eff_cpv, eff_slot) = self.universe.updates.effective_binpkg_cpv_slot(p);
                (!p.is_remote || self.remote_binpkgs_enabled())
                    && atom.matches_cpv(&eff_cpv)
                    && atom.matches_slot(&eff_slot)
                    && atom.matches_repo((!p.repo.is_empty()).then_some(p.repo.as_str()))
            })
        {
            return true;
        }
        false
    }

    fn matching_slots_for_root_atom(&mut self, atom: &DepAtom) -> Vec<String> {
        self.record_init_missed(&atom.cpn);
        if let Some(exact) = atom.slot.as_ref().and_then(SlotDep::slot) {
            return vec![exact.to_owned()];
        }
        let all = self
            .known_slots
            .get(&atom.cpn)
            .cloned()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["0".to_owned()]);
        if atom.op.is_none() && atom.repo.is_none() {
            return all;
        }
        let filtered: Vec<String> = all
            .iter()
            .filter(|s| {
                self.universe.repos.get(&atom.cpn).any(|p| {
                    p.slot.slot == **s && atom.matches_pkg(&p.cpv, Some(&p.slot), Some(&p.repo))
                }) || self.binpkg_indices_for_cpn(&atom.cpn).iter().any(|&bi| {
                    let p = &self.universe.binpkgs.packages[bi];
                    let (eff_cpv, eff_slot) = self.universe.updates.effective_binpkg_cpv_slot(p);
                    eff_slot.slot == **s
                        && atom.matches_pkg(
                            &eff_cpv,
                            Some(&eff_slot),
                            (!p.repo.is_empty()).then_some(p.repo.as_str()),
                        )
                }) || self.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
                    let p = &self.universe.vdb.packages[vi];
                    let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vi);
                    eff_slot.slot == **s
                        && atom.matches_pkg(
                            &eff_cpv,
                            Some(&eff_slot),
                            (!p.repo.is_empty()).then_some(p.repo.as_str()),
                        )
                })
            })
            .cloned()
            .collect();
        if filtered.is_empty() { all } else { filtered }
    }

    fn changed_main_slot_for_vdb_env(&self, vdb_idx: usize) -> Option<String> {
        if !self.request.upgrade.changed_slot || self.is_vdb_cli_excluded(vdb_idx) {
            return None;
        }
        let vdb = &self.universe.vdb.packages[vdb_idx];
        let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vdb_idx);
        let vis_ctx = self.visibility_ctx();
        let eb_slot = self.same_cpv_visible_slot_with(&eff_cpv, &vdb.repo, |ri| {
            let pkg = &self.universe.repos.packages[ri];
            let pm = PkgMeta::from(pkg);
            let eff_use = self.universe.evaluator.eval_use(&pm);
            eval_visibility(
                &vis_ctx,
                VisibilityTarget::Ebuild(EbuildVisibilityInput {
                    pkg,
                    pkg_meta: pm,
                    iuse_effective: &eff_use.iuse_effective,
                    enabled: &eff_use.enabled,
                }),
                VisibilityMode::Sat,
            )
            .into_parts()
            .0
            .is_none()
        })?;
        (eb_slot.slot != eff_slot.slot).then_some(eb_slot.slot)
    }

    /// Returns the `Slot` of the equivalent repository ebuild with the exact
    /// same CPV as `cpv` (preferring `installed_repo`), checking visibility via
    /// `is_visible(repo_idx)` (`TRG-05`, Portage `depgraph._changed_slot` ->
    /// `_equiv_ebuild`).
    pub(super) fn same_cpv_visible_slot_with(
        &self,
        cpv: &Cpv,
        installed_repo: &str,
        mut is_visible: impl FnMut(usize) -> bool,
    ) -> Option<Slot> {
        let cpn = cpv.cpn();
        if self.request.binpkg.usepkgonly {
            let repo_opt = (!installed_repo.is_empty()).then_some(installed_repo);
            return self
                .universe
                .repos
                .find(cpv, repo_opt)
                .or_else(|| self.universe.repos.find(cpv, None))
                .map(|eb| eb.slot.clone());
        }
        let idxs = self.universe.repos.by_cpn.get(&cpn)?;
        let mut fallback: Option<Slot> = None;
        for &ri in idxs {
            let pkg = &self.universe.repos.packages[ri];
            if pkg.cpv != *cpv || !is_visible(ri) {
                continue;
            }
            if !installed_repo.is_empty() && pkg.repo == installed_repo {
                return Some(pkg.slot.clone());
            }
            if fallback.is_none() {
                fallback = Some(pkg.slot.clone());
            }
        }
        fallback
    }

    /// Parses and rewrites one CLI target atom against `profiles/updates` (`PROJ-01`).
    pub(crate) fn parse_target_atom(&self, raw: &str) -> Result<DepAtom, TargetError> {
        let atom = resolve_solver_target(
            self.universe.repos,
            self.universe.vdb,
            self.universe.binpkgs,
            &self.universe.updates,
            self.known_slots.keys(),
            raw,
        )?;
        Ok(self
            .universe
            .updates
            .rewrite_root_atom(self.universe.vdb, &atom))
    }

    pub(super) fn is_provided(&self, atom: &DepAtom) -> bool {
        self.universe
            .provided_cpvs
            .iter()
            .any(|cpv| atom.matches_cpv(cpv))
    }

    pub(crate) fn is_grounded_provided(&self, atom: &GroundedAtom) -> bool {
        self.universe
            .provided_cpvs
            .iter()
            .any(|cpv| atom.matches_cpv(cpv))
    }

    /// Returns `true` if installed VDB package `vdb_idx` matches `--exclude`
    /// (`VIS-02`, Portage `depgraph._want_update_pkg` / `_select_pkg_highest_available_imp`).
    pub(crate) fn is_vdb_cli_excluded(&self, vdb_idx: usize) -> bool {
        let vdb = &self.universe.vdb.packages[vdb_idx];
        let repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
        if self
            .filters
            .match_exclude(&vdb.cpv, Some(&vdb.slot), repo)
            .is_some()
        {
            return true;
        }
        let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vdb_idx);
        self.filters
            .match_exclude(&eff_cpv, Some(&eff_slot), repo)
            .is_some()
    }

    /// Constructs the shared stateless [`VisibilityCtx`] for [`eval_visibility`] (`VIS-01..10`).
    pub(super) fn visibility_ctx(&self) -> VisibilityCtx<'_> {
        VisibilityCtx {
            evaluator: &self.universe.evaluator,
            filters: Some(&self.filters),
            accept_chosts: &self.universe.accept_chosts,
            usepkgonly: self.request.binpkg.usepkgonly,
            changed_slot: self.request.upgrade.changed_slot,
            check_binpkg_use: self.should_check_binpkg_use(),
            check_binpkg_changed_deps: self.binpkg_changed_deps_enabled(),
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
    /// tracked for sub-slot bindings and deep resolution (`DEP-05`).
    pub(crate) fn include_vdb_bdeps(&self) -> bool {
        self.request
            .graph
            .with_bdeps
            .unwrap_or(!self.binpkgs_enabled() && self.request.graph.with_bdeps_auto != Some(false))
    }

    /// Returns `true` when cross-root (`ROOT != /`) build-host `BROOT` separation is active.
    pub(crate) fn is_cross_root(&self) -> bool {
        self.universe.is_cross_root()
    }

    /// Returns `true` when build-time `DEPEND` for an `eapi` package targets
    /// host `BROOT` (`DEP-02`).
    pub(crate) fn depend_targets_broot(&self, eapi: &str) -> bool {
        self.universe.is_cross_root() && broot::depend_targets_broot(&self.universe.config, eapi)
    }

    /// Accesses the active host `BROOT` resolver when cross-root mode is enabled (`PROJ-04`).
    pub(crate) fn broot(&self) -> Option<&BrootResolver<'a>> {
        self.universe.broot()
    }

    /// Accesses the precomputed per-repository scoped `profiles/updates` index (`PROJ-01`).
    pub(crate) fn updates(&self) -> &ScopedUpdates {
        &self.universe.updates
    }

    /// Returns the single canonical VDB index for effective `(cpn, slot)`.
    pub(crate) fn canonical_vdb_idx_for_slot(&self, cpn: &Cpn, slot: &str) -> Option<usize> {
        self.universe.canonical_vdb_idx(cpn, slot)
    }

    /// Returns `true` when Portage's `selective` mode is active.
    pub(crate) fn is_selective(&self) -> bool {
        if let Some(sel) = self.request.selection.selective {
            return sel;
        }
        self.request.selection.noreplace
            || self.request.upgrade.update
            || self.request.upgrade.newuse
            || self.request.upgrade.newrepo
            || self.request.upgrade.changed_use
            || self.request.upgrade.changed_slot
            || self.request.upgrade.changed_deps
    }

    /// Returns the host `ARCH` derived from `ARCH` or `ACCEPT_KEYWORDS`.
    pub(crate) fn host_arch(&self) -> Option<&str> {
        self.universe.host_arch.as_deref()
    }

    /// Returns all known `Cpn`s across VDB, repos, binpkgs, and uncached overlays.
    pub(crate) fn all_known_cpns(&self) -> Vec<Cpn> {
        let mut set: BTreeSet<Cpn> = self.known_slots.keys().cloned().collect();
        set.extend(self.universe.repos.uncached_by_cpn.keys().cloned());
        set.into_iter().collect()
    }

    /// Returns `true` if `cpn` has any known candidate in VDB, repos, binpkgs,
    /// or uncached overlays.
    pub(crate) fn has_any_candidate_for_cpn(&self, cpn: &Cpn) -> bool {
        self.known_slots.contains_key(cpn) || self.universe.repos.has_uncached(cpn)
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

    /// Returns the owning protected set label if installed VDB package
    /// `vdb_idx` belongs to a protected set (`BLK-03`).
    pub(crate) fn vdb_protected_set_label(&self, vdb_idx: usize) -> Option<String> {
        let vdb = &self.universe.vdb.packages[vdb_idx];
        let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vdb_idx);
        self.world.protected_set_label(
            &eff_cpv,
            &eff_slot,
            (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
        )
    }

    /// Lazily substitutes live repository cache dependencies onto `vdb_idx` (`PROJ-02`).
    pub(crate) fn dynamic_vdb_deps(&self, vdb_idx: usize) -> Option<Rc<SubstitutedDeps>> {
        self.universe.dynamic_vdb_deps(vdb_idx)
    }

    pub(crate) fn binpkgs_enabled(&self) -> bool {
        self.request.binpkg.usepkg
            || self.request.binpkg.usepkgonly
            || self.remote_binpkgs_enabled()
    }

    pub(crate) fn remote_binpkgs_enabled(&self) -> bool {
        self.request
            .remote_binpkgs_enabled(self.universe.config.features.contains("getbinpkg"))
    }

    pub(super) fn binpkg_respect_use(&self) -> bool {
        self.request
            .binpkg
            .binpkg_respect_use
            .unwrap_or(!self.request.binpkg.usepkgonly)
    }

    /// True when binary packages must match current USE config (`VIS-08`,
    /// Portage `depgraph._select_pkg_highest_available_imp`).
    pub(crate) fn should_check_binpkg_use(&self) -> bool {
        self.request.upgrade.newuse || self.request.upgrade.changed_use || self.binpkg_respect_use()
    }

    /// True when rebuilt binary packages should replace installed packages
    /// (`TRG-08`, Portage `create_depgraph_params`).
    pub(super) fn rebuilt_binaries_enabled(&self) -> bool {
        self.request.binpkg.rebuilt_binaries.unwrap_or(
            self.request.binpkg.usepkgonly
                && self.request.upgrade.update
                && self.request.upgrade.deep
                && self.request.upgrade.deep_limit.is_none(),
        )
    }

    /// True when binary packages with outdated dependencies vs live ebuilds
    /// should be ignored (`VIS-08`, Portage `create_depgraph_params`).
    pub(crate) fn binpkg_changed_deps_enabled(&self) -> bool {
        self.request
            .binpkg
            .binpkg_changed_deps
            .unwrap_or(!self.request.binpkg.usepkgonly)
    }
}
