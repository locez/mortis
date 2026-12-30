//! `resolvo::Interner` and `resolvo::DependencyProvider` trait implementations
//! for [`PortageProvider`].

use mortis_pms::parse_dep_expr;
use resolvo::{
    Candidates, Condition, ConditionId, ConditionalRequirement, DenseIndex, Dependencies,
    DependencyProvider, HintDependenciesAvailable, Interner, KnownDependencies, NameId, SolvableId,
    SolverCache, StringId, VersionSetId, VersionSetUnionId,
};

use super::{CandidateMeta, PortageProvider};
use crate::intern::{BranchItem, NameKey, OwnedDisplay, SolvableEntry, VersionSetKey};
use crate::model::{
    DepClass, ExclusionTag, GroundedAtom, GroundedExpr, ground_dep_expr, ground_dep_expr_for_eapi,
};
use crate::updates::rewrite_dep_expr;

impl Interner for PortageProvider<'_> {
    type NameId = NameId;
    type SolvableId = SolvableId;

    fn display_solvable(&self, solvable: Self::SolvableId) -> impl std::fmt::Display + '_ {
        let st = self.state.borrow();
        let text = match &st.arena.solvables[solvable.to_index()] {
            SolvableEntry::Vdb { vdb_idx, .. } => {
                let p = &self.data.vdb.packages[*vdb_idx];
                format!("{}:{} [installed]", p.cpv, p.slot)
            }
            SolvableEntry::Binpkg { binpkg_idx, .. } => {
                let p = &self.data.binpkgs.packages[*binpkg_idx];
                let bid = p.build_id.map(|b| format!("-{b}")).unwrap_or_default();
                format!("{}{bid}:{} [binpkg]", p.cpv, p.slot)
            }
            SolvableEntry::Ebuild { repo_idx, .. } => {
                let p = &self.data.repos.packages[*repo_idx];
                format!("{}:{}::{}", p.cpv, p.slot, p.repo)
            }
            SolvableEntry::AnyOfBranch { label, .. } => label.clone(),
        };
        OwnedDisplay(text)
    }

    fn display_name(&self, name: Self::NameId) -> impl std::fmt::Display + '_ {
        OwnedDisplay(self.state.borrow().arena.format_name(name))
    }

    fn display_version_set(&self, version_set: VersionSetId) -> impl std::fmt::Display + '_ {
        OwnedDisplay(self.state.borrow().arena.format_version_set(version_set))
    }

    fn display_string(&self, string_id: StringId) -> impl std::fmt::Display + '_ {
        let text = self
            .state
            .borrow()
            .arena
            .exclusions
            .get(string_id.to_index())
            .map(|(_, s)| s.clone())
            .unwrap_or_default();
        OwnedDisplay(text)
    }

    fn version_set_name(&self, version_set: VersionSetId) -> Self::NameId {
        self.state.borrow().arena.version_sets[version_set.to_index()].name()
    }

    fn solvable_name(&self, solvable: Self::SolvableId) -> Self::NameId {
        self.state.borrow().arena.solvables[solvable.to_index()].name()
    }

    fn version_sets_in_union(
        &self,
        version_set_union: VersionSetUnionId,
    ) -> impl Iterator<Item = VersionSetId> {
        self.state.borrow().arena.unions[version_set_union.to_index()]
            .clone()
            .into_iter()
    }

    fn resolve_condition(&self, condition: ConditionId) -> Condition {
        self.state.borrow().arena.conditions[condition.to_index()].clone()
    }
}

impl DependencyProvider for PortageProvider<'_> {
    async fn filter_candidates(
        &self,
        candidates: &[Self::SolvableId],
        version_set: VersionSetId,
        inverse: bool,
    ) -> Vec<Self::SolvableId> {
        let key = self.state.borrow().arena.version_sets[version_set.to_index()].clone();
        let st = self.state.borrow();
        candidates
            .iter()
            .copied()
            .filter(|&sid| {
                let matches = match &key {
                    VersionSetKey::Atom { atom, .. } => st.meta.get(&sid).is_some_and(|m| {
                        m.matches_atom(atom) && self.binary_matches_origin(atom, m)
                    }),
                    VersionSetKey::Blocker {
                        atom, exempt_self, ..
                    } => {
                        *exempt_self == Some(sid)
                            || !st.meta.get(&sid).is_some_and(|m| m.matches_atom(atom))
                    }
                    VersionSetKey::AnyOfAll { .. }
                    | VersionSetKey::AnyInSlot { .. }
                    | VersionSetKey::ProtectedSlot { .. } => true,
                    VersionSetKey::NotSubslot {
                        excluded_subslot, ..
                    } => st
                        .meta
                        .get(&sid)
                        .is_some_and(|m| m.slot.effective_subslot() != excluded_subslot.as_str()),
                    VersionSetKey::PinBranches { allowed, .. } => allowed.contains(&sid),
                };
                matches != inverse
            })
            .collect()
    }

    async fn get_candidates(&self, name: Self::NameId) -> Option<Candidates<Self::SolvableId>> {
        let key = self.state.borrow().arena.names[name.to_index()].clone();
        match key {
            NameKey::PkgSlot { cpn, slot } => {
                self.record_missed_uncached(&cpn);
                if let Some(cached) = self.state.borrow().slot_candidates.get(&name).cloned() {
                    return Some(cached);
                }
                let mut built = self.build_pkg_slot_candidates(name, &cpn, &slot);
                // Finite `--deep=<N>` (Portage `depgraph.py:3822, 7387-7402`):
                // packages beyond depth N are still satisfied if pulled by a
                // merging parent, but must not receive deep upgrade/rebuild
                // preferences over an already-installed VDB candidate.
                if self.request.deep_limit.is_some()
                    && !self.request.empty_tree
                    && !self.slot_within_deep_limit(&cpn, &slot)
                {
                    let mut st = self.state.borrow_mut();
                    if let Some(vdb_sid) = built
                        .candidates
                        .iter()
                        .copied()
                        .find(|s| st.meta.get(s).is_some_and(|m| m.is_vdb))
                        && let Some(m) = st.meta.get(&vdb_sid)
                        && m.excluded.is_none()
                        && !m.speculative_subslot_rebuild
                    {
                        let mut adjusted = (**m).clone();
                        adjusted.upgrade_ver_preferred = false;
                        adjusted.same_ver_rebuild_preferred = false;
                        adjusted.repo_change_preferred = None;
                        adjusted.masked_downgrade_preferred = false;
                        adjusted.rebuilt_binpkg_preferred = false;
                        st.meta.insert(vdb_sid, std::rc::Rc::new(adjusted));
                        built.favored = Some(vdb_sid);
                    }
                }
                self.state
                    .borrow_mut()
                    .slot_candidates
                    .insert(name, built.clone());
                Some(built)
            }
            NameKey::AnyOfGroup(gid) => {
                let branches: Vec<(SolvableId, Option<SolvableId>, Vec<BranchItem>, usize)> = {
                    let st = self.state.borrow();
                    st.arena.any_of_groups[gid as usize]
                        .branches
                        .iter()
                        .filter_map(|&sid| match &st.arena.solvables[sid.to_index()] {
                            SolvableEntry::AnyOfBranch {
                                owner_sid,
                                items,
                                branch_idx,
                                ..
                            } => Some((sid, *owner_sid, items.clone(), *branch_idx)),
                            _ => None,
                        })
                        .collect()
                };
                let ranked = self.rank_any_of_branches(&branches);
                let favored = ranked.first().copied();
                self.state.borrow_mut().arena.any_of_groups[gid as usize].ranked = ranked.clone();
                Some(Candidates {
                    candidates: ranked,
                    favored,
                    locked: None,
                    hint_dependencies_available: HintDependenciesAvailable::All,
                    excluded: Vec::new(),
                    allow_multiple: false,
                })
            }
        }
    }

    async fn sort_candidates(
        &self,
        _solver: &SolverCache<Self>,
        solvables: &mut [Self::SolvableId],
    ) {
        if solvables.len() <= 1 {
            return;
        }
        let first_name = self.solvable_name(solvables[0]);
        let key = self.state.borrow().arena.names[first_name.to_index()].clone();
        match key {
            NameKey::AnyOfGroup(gid) => {
                let ranked = self.state.borrow().arena.any_of_groups[gid as usize]
                    .ranked
                    .clone();
                solvables
                    .sort_by_key(|sid| ranked.iter().position(|b| b == sid).unwrap_or(usize::MAX));
            }
            NameKey::PkgSlot { .. } => {
                let st = self.state.borrow();
                let vdb_meta_opt: Option<&CandidateMeta> =
                    st.slot_candidates.get(&first_name).and_then(|c| {
                        c.candidates
                            .iter()
                            .find_map(|s| st.meta.get(s).map(|m| m.as_ref()).filter(|m| m.is_vdb))
                    });
                let has_verified_non_vdb = st.slot_candidates.get(&first_name).is_some_and(|c| {
                    c.candidates.iter().any(|s| {
                        st.meta.get(s).is_some_and(|m| {
                            !m.is_vdb && m.excluded.is_none() && !m.binpkg_no_equiv_ebuild
                        })
                    })
                });
                let installed_repo = vdb_meta_opt.map(|m| m.repo.as_str());
                let highest_visible_ebuild_ver = if !self.request.usepkgonly
                    && vdb_meta_opt.is_some_and(|vm| vm.rebuilt_binpkg_preferred)
                {
                    solvables
                        .iter()
                        .copied()
                        .filter_map(|s| st.meta.get(&s))
                        .filter(|m| !m.is_vdb && !m.is_binpkg && m.excluded.is_none())
                        .map(|m| &m.cpv.version)
                        .max()
                } else {
                    None
                };

                solvables.sort_by(|a, b| {
                    let (Some(ma), Some(mb)) = (st.meta.get(a), st.meta.get(b)) else {
                        return std::cmp::Ordering::Equal;
                    };
                    let bucket = |sid: SolvableId, m: &CandidateMeta| -> u8 {
                        if m.excluded.is_some() {
                            return 3;
                        }
                        if has_verified_non_vdb && m.binpkg_no_equiv_ebuild {
                            return 2;
                        }
                        let Some(vm) = vdb_meta_opt else {
                            return 0;
                        };
                        let any_pref = vm.repo_change_preferred.is_some()
                            || vm.same_ver_rebuild_preferred
                            || vm.speculative_subslot_rebuild
                            || vm.upgrade_ver_preferred
                            || vm.rebuilt_binpkg_preferred
                            || vm.masked_downgrade_preferred;
                        if !any_pref {
                            // No upgrade/rebuild requested: keep VDB first.
                            return if m.is_vdb { 0 } else { 1 };
                        }
                        if m.is_vdb {
                            return 1;
                        }
                        // If the preferred switch fails SAT, no other origin
                        // or older version inherits its priority over the VDB.
                        let beats_vdb = vm.masked_downgrade_preferred
                            || vm.repo_change_preferred == Some(sid)
                            || ((vm.same_ver_rebuild_preferred || vm.speculative_subslot_rebuild)
                                && m.cpv.version >= vm.cpv.version)
                            || (vm.upgrade_ver_preferred && m.cpv.version > vm.cpv.version)
                            || (vm.rebuilt_binpkg_preferred
                                && m.is_binpkg
                                && m.build_time != 0
                                && m.build_time != vm.build_time
                                && highest_visible_ebuild_ver
                                    .is_none_or(|ev| m.cpv.version >= *ev));
                        if beats_vdb { 0 } else { 2 }
                    };
                    bucket(*a, ma)
                        .cmp(&bucket(*b, mb))
                        .then_with(|| self.cmp_replacement(ma, mb, installed_repo))
                });
            }
        }
    }

    async fn get_dependencies(&self, solvable: Self::SolvableId) -> Dependencies {
        let entry = self.state.borrow().arena.solvables[solvable.to_index()].clone();
        let mut reqs = Vec::new();
        let mut constrains = Vec::new();

        match entry {
            SolvableEntry::AnyOfBranch {
                items, owner_sid, ..
            } => {
                let owner_meta = owner_sid.and_then(|o| self.state.borrow().meta.get(&o).cloned());
                for item in &items {
                    match item {
                        BranchItem::Atom(atom) => {
                            if atom.blocker.is_blocker() {
                                if let Some(osid) = owner_sid {
                                    self.encode_blocker_with_protection(
                                        atom,
                                        osid,
                                        owner_meta.as_deref(),
                                        &mut reqs,
                                        &mut constrains,
                                    );
                                }
                            } else if !self.is_grounded_provided(atom) {
                                reqs.push(ConditionalRequirement::from(
                                    self.encode_positive_atom(atom, owner_sid.is_none()),
                                ));
                            }
                        }
                        BranchItem::AnyOf(sub_gid) => {
                            let sub_name =
                                self.state.borrow().arena.any_of_groups[*sub_gid as usize].name;
                            let vs = self
                                .state
                                .borrow_mut()
                                .arena
                                .intern_vs(VersionSetKey::AnyOfAll { name: sub_name });
                            reqs.push(ConditionalRequirement::from(vs));
                        }
                    }
                }
            }
            SolvableEntry::Vdb { vdb_idx, .. } => {
                let vdb = &self.data.vdb.packages[vdb_idx];
                let meta = self.state.borrow().meta.get(&solvable).cloned();
                let enabled = meta
                    .as_ref()
                    .map(|m| m.eff_use.enabled.clone())
                    .unwrap_or_else(|| vdb.use_enabled.clone());

                let live_sub = self.dynamic_vdb_deps(vdb_idx);
                let (rdepend, idepend, pdepend, depend, bdepend) = match &live_sub {
                    Some(sub) => (
                        sub.rdepend.as_str(),
                        sub.idepend.as_str(),
                        sub.pdepend.as_str(),
                        sub.depend.as_str(),
                        sub.bdepend.as_str(),
                    ),
                    None => (
                        vdb.rdepend.as_str(),
                        vdb.idepend.as_str(),
                        vdb.pdepend.as_str(),
                        vdb.depend.as_str(),
                        vdb.bdepend.as_str(),
                    ),
                };

                let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
                let vdb_updates = self.updates.for_repo(vdb_repo);
                let cross_root = self.is_cross_root();
                let dep_is_broot = self.depend_targets_broot(&vdb.eapi);
                let mut typed = Vec::new();
                if self.request.empty_tree
                    && let Some(guard_exprs) = self.complete_graph_guard_exprs.get(&vdb_idx)
                {
                    // Kept VDB package pulled by `rdep_guard` under partial
                    // `--emptytree`: encode only its broken runtime deps so
                    // unrelated deps are not pulled into `--emptytree` rebuilds.
                    for (class, expr) in guard_exprs {
                        self.encode_grounded_exprs(
                            std::slice::from_ref(expr),
                            solvable,
                            meta.as_deref(),
                            &mut reqs,
                            &mut constrains,
                            Some((*class, &mut typed)),
                        );
                    }
                } else if (!self.request.deep || !self.vdb_within_deep_limit(vdb_idx))
                    && !self.request.empty_tree
                {
                    // Non-deep cutoff (or beyond finite `--deep=<N>`, Portage
                    // `depgraph.py:3834`): never expand transitive VDB RDEPEND/IDEPEND/PDEPEND
                    // or VDB DEPEND/BDEPEND unless this VDB package was pulled in by
                    // the kept-VDB reverse-dependency integrity guard (`complete_if_new_ver`/
                    // `complete_if_new_use` / `--complete-graph`). Otherwise keep only tracked
                    // VDB-satisfied bound `:=` sub-slot constraints (respecting `include_vdb_bdeps`)
                    // and unconditional runtime blockers (`constrains` only), while still
                    // validating effective `*DEPEND` syntax lazily on touched VDB solvables
                    // (Portage `_emerge/Package.py:345-359, 447-448, 503-504`).
                    let expand_runtime = self.complete_graph_vdb_idxs.contains(&vdb_idx);
                    let binding_idxs = self.vdb_bindings_by_idx.get(&vdb_idx);
                    let include_bdeps = self.include_vdb_bdeps();
                    let fields: [(DepClass, &str, bool, bool, bool); 5] = [
                        (DepClass::Rdepend, rdepend, true, expand_runtime, true),
                        (DepClass::Pdepend, pdepend, true, expand_runtime, true),
                        (
                            DepClass::Idepend,
                            idepend,
                            !cross_root,
                            !cross_root && expand_runtime,
                            !cross_root,
                        ),
                        (
                            DepClass::Depend,
                            depend,
                            false,
                            false,
                            include_bdeps && !dep_is_broot,
                        ),
                        (
                            DepClass::Bdepend,
                            bdepend,
                            false,
                            false,
                            include_bdeps && !cross_root,
                        ),
                    ];
                    for (class, raw, check_blockers, full_vdb_sat, track_bindings) in fields {
                        if raw.trim().is_empty() {
                            continue;
                        }
                        let mut expr = match parse_dep_expr(raw) {
                            Ok(expr) => expr,
                            Err(e) => {
                                let sid = self.state.borrow_mut().arena.intern_exclusion(
                                    ExclusionTag::InvalidMetadata {
                                        detail: format!(
                                            "VDB {} {} deps: {e}",
                                            vdb.cpv,
                                            class.as_str()
                                        ),
                                    },
                                );
                                return Dependencies::Unknown(sid);
                            }
                        };
                        let want_bindings = track_bindings
                            && binding_idxs.is_some()
                            && raw.contains('=')
                            && raw.contains('/');
                        let want_blockers = check_blockers && raw.contains('!');
                        if !full_vdb_sat && !want_bindings && !want_blockers {
                            continue;
                        }
                        self.rewrite_built_dep_expr(vdb_updates, &mut expr);
                        let grounded = ground_dep_expr(&expr, &enabled);
                        if full_vdb_sat {
                            let filtered = if self.request.complete_graph == Some(true) {
                                grounded
                            } else {
                                self.filter_vdb_satisfied_exprs(&grounded)
                            };
                            self.encode_grounded_exprs(
                                &filtered,
                                solvable,
                                meta.as_deref(),
                                &mut reqs,
                                &mut constrains,
                                Some((class, &mut typed)),
                            );
                        } else {
                            if let Some(bidxs) = binding_idxs.filter(|_| want_bindings) {
                                self.encode_non_deep_vdb_subslot_constraints(
                                    &grounded,
                                    solvable,
                                    meta.as_deref(),
                                    bidxs,
                                    &mut reqs,
                                    &mut constrains,
                                );
                            }
                            if want_blockers {
                                collect_unconditional_blockers(&grounded, &mut |atom| {
                                    constrains.extend(self.encode_blocker_atom(
                                        atom,
                                        solvable,
                                        meta.as_deref(),
                                    ));
                                });
                            }
                        }
                    }
                } else {
                    let include_bdeps = self.include_vdb_bdeps();
                    // Portage marks VDB DEPEND/BDEPEND `optional=True` under both
                    // `bdeps="auto"` and `bdeps="y"` (`_emerge/depgraph.py:4211,4292,4302`):
                    // resolve against VDB/visible repos/binpkgs, ignore build-time blockers,
                    // and skip unresolvable historical build deps without failing UNSAT.
                    let dep_strings: [(DepClass, &str, bool, bool); 5] = [
                        (DepClass::Rdepend, rdepend, false, true),
                        (DepClass::Pdepend, pdepend, false, true),
                        (DepClass::Idepend, idepend, false, !cross_root),
                        (
                            DepClass::Depend,
                            depend,
                            true,
                            include_bdeps && !dep_is_broot,
                        ),
                        (
                            DepClass::Bdepend,
                            bdepend,
                            true,
                            include_bdeps && !cross_root,
                        ),
                    ];

                    for (class, raw, optional_bdep, active) in dep_strings {
                        if raw.trim().is_empty() {
                            continue;
                        }
                        let mut expr = match parse_dep_expr(raw) {
                            Ok(expr) => expr,
                            Err(e) => {
                                let sid = self.state.borrow_mut().arena.intern_exclusion(
                                    ExclusionTag::InvalidMetadata {
                                        detail: format!(
                                            "VDB {} {} deps: {e}",
                                            vdb.cpv,
                                            class.as_str()
                                        ),
                                    },
                                );
                                return Dependencies::Unknown(sid);
                            }
                        };
                        if !active {
                            continue;
                        }
                        self.rewrite_built_dep_expr(vdb_updates, &mut expr);
                        let grounded = ground_dep_expr(&expr, &enabled);
                        if optional_bdep {
                            let filtered = self.filter_satisfiable_bdep_exprs(&grounded);
                            self.encode_grounded_exprs(
                                &filtered,
                                solvable,
                                meta.as_deref(),
                                &mut reqs,
                                &mut constrains,
                                Some((class, &mut typed)),
                            );
                        } else {
                            self.encode_grounded_exprs(
                                &grounded,
                                solvable,
                                meta.as_deref(),
                                &mut reqs,
                                &mut constrains,
                                Some((class, &mut typed)),
                            );
                        }
                    }
                }
                if !typed.is_empty() {
                    self.state
                        .borrow_mut()
                        .solvable_typed_deps
                        .insert(solvable, typed);
                }
            }
            SolvableEntry::Binpkg { binpkg_idx, .. } => {
                // Invariant 2: Binpkg strictly requires IDEPEND + RDEPEND + PDEPEND;
                // when `--with-bdeps=y` (`include_vdb_bdeps()`), Portage (`depgraph.py:4210-4219`,
                // `pkg.built == True`) also pulls DEPEND/BDEPEND as `optional=True`.
                let pkg = &self.data.binpkgs.packages[binpkg_idx];
                let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
                let pkg_updates = self.updates.for_repo(pkg_repo);
                let meta = self.state.borrow().meta.get(&solvable).cloned();
                let enabled = meta
                    .as_ref()
                    .map(|m| m.eff_use.enabled.clone())
                    .unwrap_or_else(|| pkg.use_enabled.clone());
                let cross_root = self.is_cross_root();
                let dep_is_broot = self.depend_targets_broot(&pkg.eapi);
                let mut dep_strings: Vec<(DepClass, &str, bool)> = vec![
                    (DepClass::Idepend, pkg.idepend.as_str(), false),
                    (DepClass::Rdepend, pkg.rdepend.as_str(), false),
                    (DepClass::Pdepend, pkg.pdepend.as_str(), false),
                ];
                if self.include_vdb_bdeps() {
                    if !dep_is_broot {
                        dep_strings.push((DepClass::Depend, pkg.depend.as_str(), true));
                    }
                    if !cross_root {
                        dep_strings.push((DepClass::Bdepend, pkg.bdepend.as_str(), true));
                    }
                }
                let mut typed = Vec::new();
                for (class, raw, optional_bdep) in dep_strings {
                    if raw.trim().is_empty() {
                        continue;
                    }
                    match parse_dep_expr(raw) {
                        Ok(mut expr) => {
                            self.rewrite_built_dep_expr(pkg_updates, &mut expr);
                            let grounded = ground_dep_expr_for_eapi(&expr, &enabled, &pkg.eapi);
                            if optional_bdep {
                                let filtered = self.filter_satisfiable_bdep_exprs(&grounded);
                                self.encode_grounded_exprs(
                                    &filtered,
                                    solvable,
                                    meta.as_deref(),
                                    &mut reqs,
                                    &mut constrains,
                                    Some((class, &mut typed)),
                                );
                                continue;
                            }
                            // D-03: In cross-root mode, IDEPEND runs on host BROOT.
                            if class == DepClass::Idepend
                                && let Some(broot) = &self.broot
                            {
                                if let Some(missing) = broot.first_unsatisfied(
                                    &grounded,
                                    &self.updates,
                                    &self.evaluator,
                                ) {
                                    let sid = self.state.borrow_mut().arena.intern_exclusion(
                                        ExclusionTag::BrootUnsatisfied {
                                            dep_class: class.as_str(),
                                            expr: missing,
                                            broot: broot.broot_path().display().to_string(),
                                        },
                                    );
                                    return Dependencies::Unknown(sid);
                                }
                                continue;
                            }
                            self.encode_grounded_exprs(
                                &grounded,
                                solvable,
                                meta.as_deref(),
                                &mut reqs,
                                &mut constrains,
                                Some((class, &mut typed)),
                            );
                        }
                        Err(e) => {
                            if optional_bdep {
                                self.state.borrow_mut().warnings.push(format!(
                                    "binpkg {} has unparseable optional {} string: {e}",
                                    pkg.cpv,
                                    class.as_str()
                                ));
                                continue;
                            }
                            let sid = self.state.borrow_mut().arena.intern_exclusion(
                                ExclusionTag::InvalidMetadata {
                                    detail: format!("binpkg {} deps: {e}", pkg.cpv),
                                },
                            );
                            return Dependencies::Unknown(sid);
                        }
                    }
                }
                if let Some(m) = meta.as_deref() {
                    self.encode_reverse_vdb_blockers(solvable, m, &mut reqs);
                }
                self.state
                    .borrow_mut()
                    .solvable_typed_deps
                    .insert(solvable, typed);
            }
            SolvableEntry::Ebuild { repo_idx, .. } => {
                // Invariant 2: Source Ebuild requires all 5 dep classes!
                let pkg = &self.data.repos.packages[repo_idx];
                let pkg_updates = self.updates.for_repo(Some(pkg.repo.as_str()));
                let meta = self.state.borrow().meta.get(&solvable).cloned();
                let enabled = meta
                    .as_ref()
                    .map(|m| m.eff_use.enabled.clone())
                    .unwrap_or_default();
                let mut typed = Vec::new();
                for (class, raw) in [
                    (DepClass::Bdepend, pkg.bdepend.as_str()),
                    (DepClass::Depend, pkg.depend.as_str()),
                    (DepClass::Idepend, pkg.idepend.as_str()),
                    (DepClass::Rdepend, pkg.rdepend.as_str()),
                    (DepClass::Pdepend, pkg.pdepend.as_str()),
                ] {
                    if raw.trim().is_empty() {
                        continue;
                    }
                    match parse_dep_expr(raw) {
                        Ok(mut expr) => {
                            rewrite_dep_expr(pkg_updates, &mut expr);
                            let grounded = ground_dep_expr_for_eapi(&expr, &enabled, &pkg.eapi);
                            // D-03 / H13: In cross-root mode, resolve BDEPEND/IDEPEND
                            // (and EAPI 0–6 DEPEND) against host BROOT VDB instead of
                            // merging build tools into target ROOT.
                            let route_to_broot =
                                matches!(class, DepClass::Bdepend | DepClass::Idepend)
                                    || (class == DepClass::Depend
                                        && self.depend_targets_broot(&pkg.eapi));
                            if route_to_broot && let Some(broot) = &self.broot {
                                if let Some(missing) = broot.first_unsatisfied(
                                    &grounded,
                                    &self.updates,
                                    &self.evaluator,
                                ) {
                                    let sid = self.state.borrow_mut().arena.intern_exclusion(
                                        ExclusionTag::BrootUnsatisfied {
                                            dep_class: class.as_str(),
                                            expr: missing,
                                            broot: broot.broot_path().display().to_string(),
                                        },
                                    );
                                    return Dependencies::Unknown(sid);
                                }
                                continue;
                            }
                            self.encode_grounded_exprs(
                                &grounded,
                                solvable,
                                meta.as_deref(),
                                &mut reqs,
                                &mut constrains,
                                Some((class, &mut typed)),
                            );
                        }
                        Err(e) => {
                            let sid = self.state.borrow_mut().arena.intern_exclusion(
                                ExclusionTag::InvalidMetadata {
                                    detail: format!("ebuild {} deps: {e}", pkg.cpv),
                                },
                            );
                            return Dependencies::Unknown(sid);
                        }
                    }
                }
                if let Some(m) = meta.as_deref() {
                    self.encode_reverse_vdb_blockers(solvable, m, &mut reqs);
                }
                self.state
                    .borrow_mut()
                    .solvable_typed_deps
                    .insert(solvable, typed);
            }
        }

        Dependencies::Known(KnownDependencies {
            requirements: reqs,
            constrains,
        })
    }
}

fn collect_unconditional_blockers(exprs: &[GroundedExpr], f: &mut impl FnMut(&GroundedAtom)) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if a.blocker.is_blocker() => f(a),
            GroundedExpr::AllOf(v) => collect_unconditional_blockers(v, f),
            GroundedExpr::Atom(_) | GroundedExpr::AnyOf(_) => {}
        }
    }
}
