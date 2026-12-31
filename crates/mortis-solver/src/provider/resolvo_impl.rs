//! `resolvo::Interner` and `resolvo::DependencyProvider` trait implementations
//! for [`PortageProvider`].

use std::cmp::Reverse;
use std::collections::HashSet;

use mortis_pms::parse_dep_expr;
use resolvo::{
    Candidates, Condition, ConditionId, ConditionalRequirement, DenseIndex, Dependencies,
    DependencyProvider, HintDependenciesAvailable, Interner, KnownDependencies, NameId, SolvableId,
    SolverCache, StringId, VersionSetId, VersionSetUnionId,
};

use super::{CandidateMeta, PortageProvider};
use crate::intern::{
    BranchItem, ChoiceGroupKind, NameKey, OwnedDisplay, SolvableEntry, VersionSetKey,
};
use crate::model::{
    DepClass, ExclusionTag, GroundedAtom, GroundedExpr, ground_dep_expr, ground_dep_expr_for_eapi,
};
use crate::policy::disposition::BeatsVdbQuery;
use crate::policy::rank::{MultislotAtomRankKey, SlotCandidateRankKey, classify_candidate_bucket};
use crate::policy::routing::{
    DepRouteCtx, DepRouting, SolvableKind, parse_eapi_num, route_dep_class,
};
use crate::updates::rewrite_dep_expr;

type AnyOfBranchSpec = (SolvableId, Option<SolvableId>, Vec<BranchItem>, usize);

impl Interner for PortageProvider<'_> {
    type NameId = NameId;
    type SolvableId = SolvableId;

    fn display_solvable(&self, solvable: Self::SolvableId) -> impl std::fmt::Display + '_ {
        let st = self.state.borrow();
        let text = match &st.arena.solvables[solvable.to_index()] {
            SolvableEntry::Vdb { vdb_idx, .. } => {
                let p = &self.universe.vdb.packages[*vdb_idx];
                format!("{}:{} [installed]", p.cpv, p.slot)
            }
            SolvableEntry::Binpkg { binpkg_idx, .. } => {
                let p = &self.universe.binpkgs.packages[*binpkg_idx];
                let bid = p.build_id.map(|b| format!("-{b}")).unwrap_or_default();
                format!("{}{bid}:{} [binpkg]", p.cpv, p.slot)
            }
            SolvableEntry::Ebuild { repo_idx, .. } => {
                let p = &self.universe.repos.packages[*repo_idx];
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
                let built = self.build_pkg_slot_candidates(name, &cpn, &slot);
                self.state
                    .borrow_mut()
                    .slot_candidates
                    .insert(name, built.clone());
                Some(built)
            }
            NameKey::AnyOfGroup(gid) => {
                let (kind, branches): (ChoiceGroupKind, Vec<AnyOfBranchSpec>) = {
                    let st = self.state.borrow();
                    let grp = &st.arena.any_of_groups[gid as usize];
                    let list = grp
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
                        .collect();
                    (grp.kind.clone(), list)
                };
                let ranked = match &kind {
                    ChoiceGroupKind::AnyOf => self.rank_any_of_branches(&branches),
                    ChoiceGroupKind::MultiSlotAtom(atom) => {
                        self.rank_multislot_branches(atom, &branches)
                    }
                };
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
                let highest_visible_ebuild_ver =
                    self.highest_visible_ebuild_for_rebuilt(&st, solvables, vdb_meta_opt);

                solvables.sort_by(|a, b| {
                    let (Some(ma), Some(mb)) = (st.meta.get(a), st.meta.get(b)) else {
                        return std::cmp::Ordering::Equal;
                    };
                    let bucket_for = |sid: SolvableId, m: &CandidateMeta| {
                        let beats_query = vdb_meta_opt.map(|vm| BeatsVdbQuery {
                            cand_sid: Some(sid),
                            cand_version: &m.cpv.version,
                            cand_is_binpkg: m.is_binpkg,
                            cand_build_time: m.build_time,
                            vdb_version: &vm.cpv.version,
                            vdb_build_time: vm.build_time,
                            highest_visible_ebuild: highest_visible_ebuild_ver,
                            rebuilt_binaries_timestamp: self
                                .request
                                .binpkg
                                .rebuilt_binaries_timestamp,
                        });
                        classify_candidate_bucket(
                            m.excluded.is_some(),
                            m.is_vdb,
                            m.binpkg_no_equiv_ebuild,
                            has_verified_non_vdb,
                            vdb_meta_opt.map(|vm| &vm.vdb_disposition),
                            beats_query.as_ref(),
                        )
                    };
                    let ka = SlotCandidateRankKey {
                        bucket: bucket_for(*a, ma),
                        replacement: self.candidate_rank_key(ma),
                    };
                    let kb = SlotCandidateRankKey {
                        bucket: bucket_for(*b, mb),
                        replacement: self.candidate_rank_key(mb),
                    };
                    ka.cmp(&kb)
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
                // Pass this `AnyOfBranch`'s own `SolvableId` as `owner_sid` for
                // non-root branches so Layer 2A `owner_kept` prevents flipping
                // an outer `|| ()` branch to evade tightening, while passing
                // the owning real package's `CandidateMeta` for finite `--deep=<N>` gating.
                let branch_owner_sid = owner_sid.map(|_| solvable);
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
                                reqs.push(ConditionalRequirement::from(self.encode_positive_atom(
                                    atom,
                                    branch_owner_sid,
                                    owner_meta.as_deref(),
                                )));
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
                let vdb = &self.universe.vdb.packages[vdb_idx];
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
                let vdb_updates = self.universe.updates.for_repo(vdb_repo);
                let cross_root = self.is_cross_root();
                let eapi_num = parse_eapi_num(&self.universe.vdb_effective_eapi(vdb_idx));
                let mut typed = Vec::new();
                if self.request.upgrade.empty_tree
                    && let Some(guard_exprs) =
                        self.soundness.complete_graph_guard_exprs.get(&vdb_idx)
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
                } else {
                    // DEP-05 / DEP-06: unified VDB dependency routing via `route_dep_class`,
                    // validating effective `*DEPEND` syntax lazily on touched VDB solvables
                    // (Portage `Package._validate_metadata`).
                    let deep_active = self.request.upgrade.empty_tree
                        || (self.request.upgrade.deep && self.vdb_within_deep_limit(vdb_idx));
                    let in_complete_graph =
                        self.soundness.complete_graph_vdb_idxs.contains(&vdb_idx);
                    let full_complete_graph = self.request.graph.complete_graph == Some(true);
                    let include_vdb_bdeps = self.include_vdb_bdeps();
                    let binding_idxs = self.vdb_bindings_by_idx.get(&vdb_idx);

                    for (class, raw) in [
                        (DepClass::Rdepend, rdepend),
                        (DepClass::Pdepend, pdepend),
                        (DepClass::Idepend, idepend),
                        (DepClass::Depend, depend),
                        (DepClass::Bdepend, bdepend),
                    ] {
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
                        let routing = route_dep_class(DepRouteCtx {
                            kind: SolvableKind::Vdb,
                            class,
                            eapi_num,
                            cross_root,
                            include_vdb_bdeps,
                            deep_active,
                            in_complete_graph,
                            full_complete_graph,
                            removal_action: false,
                        });
                        match routing {
                            DepRouting::Drop | DepRouting::CheckHostBroot => continue,
                            DepRouting::VdbSubslotOnly => {
                                let want_bindings = binding_idxs.is_some()
                                    && raw.contains('=')
                                    && raw.contains('/');
                                if !want_bindings {
                                    continue;
                                }
                                self.rewrite_built_dep_expr(vdb_updates, &mut expr);
                                let grounded = ground_dep_expr(&expr, &enabled);
                                if let Some(bidxs) = binding_idxs {
                                    self.encode_non_deep_vdb_subslot_constraints(
                                        &grounded,
                                        solvable,
                                        meta.as_deref(),
                                        bidxs,
                                        &mut reqs,
                                        &mut constrains,
                                    );
                                }
                            }
                            DepRouting::VdbSubslotAndBlockers => {
                                let want_bindings = binding_idxs.is_some()
                                    && raw.contains('=')
                                    && raw.contains('/');
                                let want_blockers = raw.contains('!');
                                if !want_bindings && !want_blockers {
                                    continue;
                                }
                                self.rewrite_built_dep_expr(vdb_updates, &mut expr);
                                let grounded = ground_dep_expr(&expr, &enabled);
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
                            DepRouting::VdbSatisfiedOnly => {
                                self.rewrite_built_dep_expr(vdb_updates, &mut expr);
                                let grounded = ground_dep_expr(&expr, &enabled);
                                let filtered = self.filter_vdb_satisfied_exprs(&grounded);
                                self.encode_grounded_exprs(
                                    &filtered,
                                    solvable,
                                    meta.as_deref(),
                                    &mut reqs,
                                    &mut constrains,
                                    Some((class, &mut typed)),
                                );
                            }
                            DepRouting::OptionalSatisfiable => {
                                self.rewrite_built_dep_expr(vdb_updates, &mut expr);
                                let grounded = ground_dep_expr(&expr, &enabled);
                                let filtered = self.filter_satisfiable_bdep_exprs(&grounded);
                                self.encode_grounded_exprs(
                                    &filtered,
                                    solvable,
                                    meta.as_deref(),
                                    &mut reqs,
                                    &mut constrains,
                                    Some((class, &mut typed)),
                                );
                            }
                            DepRouting::FullRequire => {
                                self.rewrite_built_dep_expr(vdb_updates, &mut expr);
                                let grounded = ground_dep_expr(&expr, &enabled);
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
                }
                if !typed.is_empty() {
                    self.state
                        .borrow_mut()
                        .solvable_typed_deps
                        .insert(solvable, typed);
                }
            }
            SolvableEntry::Binpkg { binpkg_idx, .. } => {
                // DEP-01 / DEP-02 / DEP-04 / DEP-05: unified binpkg routing via `route_dep_class`.
                let pkg = &self.universe.binpkgs.packages[binpkg_idx];
                let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
                let pkg_updates = self.universe.updates.for_repo(pkg_repo);
                let meta = self.state.borrow().meta.get(&solvable).cloned();
                let enabled = meta
                    .as_ref()
                    .map(|m| m.eff_use.enabled.clone())
                    .unwrap_or_else(|| pkg.use_enabled.clone());
                let cross_root = self.is_cross_root();
                let include_vdb_bdeps = self.include_vdb_bdeps();
                let eapi_num = parse_eapi_num(&pkg.eapi);
                let mut typed = Vec::new();
                for (class, raw) in [
                    (DepClass::Idepend, pkg.idepend.as_str()),
                    (DepClass::Rdepend, pkg.rdepend.as_str()),
                    (DepClass::Pdepend, pkg.pdepend.as_str()),
                    (DepClass::Depend, pkg.depend.as_str()),
                    (DepClass::Bdepend, pkg.bdepend.as_str()),
                ] {
                    if raw.trim().is_empty() {
                        continue;
                    }
                    let routing = route_dep_class(DepRouteCtx {
                        kind: SolvableKind::Binpkg,
                        class,
                        eapi_num,
                        cross_root,
                        include_vdb_bdeps,
                        deep_active: false,
                        in_complete_graph: false,
                        full_complete_graph: false,
                        removal_action: false,
                    });
                    if routing == DepRouting::Drop {
                        continue;
                    }
                    let optional_bdep = routing == DepRouting::OptionalSatisfiable;
                    match parse_dep_expr(raw) {
                        Ok(mut expr) => {
                            self.rewrite_built_dep_expr(pkg_updates, &mut expr);
                            let grounded = ground_dep_expr_for_eapi(&expr, &enabled, &pkg.eapi);
                            match routing {
                                DepRouting::OptionalSatisfiable => {
                                    let filtered = self.filter_satisfiable_bdep_exprs(&grounded);
                                    self.encode_grounded_exprs(
                                        &filtered,
                                        solvable,
                                        meta.as_deref(),
                                        &mut reqs,
                                        &mut constrains,
                                        Some((class, &mut typed)),
                                    );
                                }
                                DepRouting::CheckHostBroot => {
                                    let missing = match self.universe.broot() {
                                        Some(broot) => broot.first_unsatisfied(
                                            &grounded,
                                            &self.universe.updates,
                                            &self.universe.evaluator,
                                        ),
                                        None => {
                                            grounded.first().map(crate::model::format_grounded_expr)
                                        }
                                    };
                                    if let Some(missing) = missing {
                                        let broot_path = self.universe.broot().map_or_else(
                                            || self.universe.config.broot_eroot(),
                                            |b| b.broot_path().to_path_buf(),
                                        );
                                        let sid = self.state.borrow_mut().arena.intern_exclusion(
                                            ExclusionTag::BrootUnsatisfied {
                                                dep_class: class.as_str(),
                                                expr: missing,
                                                broot: broot_path.display().to_string(),
                                            },
                                        );
                                        return Dependencies::Unknown(sid);
                                    }
                                }
                                DepRouting::FullRequire => {
                                    self.encode_grounded_exprs(
                                        &grounded,
                                        solvable,
                                        meta.as_deref(),
                                        &mut reqs,
                                        &mut constrains,
                                        Some((class, &mut typed)),
                                    );
                                }
                                _ => {}
                            }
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
                // DEP-01 / DEP-02 / DEP-03: unified ebuild routing via `route_dep_class`.
                let pkg = &self.universe.repos.packages[repo_idx];
                let pkg_updates = self.universe.updates.for_repo(Some(pkg.repo.as_str()));
                let meta = self.state.borrow().meta.get(&solvable).cloned();
                let enabled = meta
                    .as_ref()
                    .map(|m| m.eff_use.enabled.clone())
                    .unwrap_or_default();
                let cross_root = self.is_cross_root();
                let eapi_num = parse_eapi_num(&pkg.eapi);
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
                    let routing = route_dep_class(DepRouteCtx {
                        kind: SolvableKind::Ebuild,
                        class,
                        eapi_num,
                        cross_root,
                        include_vdb_bdeps: false,
                        deep_active: false,
                        in_complete_graph: false,
                        full_complete_graph: false,
                        removal_action: false,
                    });
                    match parse_dep_expr(raw) {
                        Ok(mut expr) => {
                            rewrite_dep_expr(pkg_updates, &mut expr);
                            let grounded = ground_dep_expr_for_eapi(&expr, &enabled, &pkg.eapi);
                            if routing == DepRouting::CheckHostBroot {
                                let missing = match self.universe.broot() {
                                    Some(broot) => broot.first_unsatisfied(
                                        &grounded,
                                        &self.universe.updates,
                                        &self.universe.evaluator,
                                    ),
                                    None => {
                                        grounded.first().map(crate::model::format_grounded_expr)
                                    }
                                };
                                if let Some(missing) = missing {
                                    let broot_path = self.universe.broot().map_or_else(
                                        || self.universe.config.broot_eroot(),
                                        |b| b.broot_path().to_path_buf(),
                                    );
                                    let sid = self.state.borrow_mut().arena.intern_exclusion(
                                        ExclusionTag::BrootUnsatisfied {
                                            dep_class: class.as_str(),
                                            expr: missing,
                                            broot: broot_path.display().to_string(),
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

impl PortageProvider<'_> {
    /// Ranks branches of a [`ChoiceGroupKind::MultiSlotAtom`] group by
    /// [`MultislotAtomRankKey`] (`is_changed_target`, verified-viable vs
    /// unverified `binpkg_no_equiv_ebuild`, `slot_visible`, `best_ver` DESC,
    /// `slot` DESC), appending non-viable slots in original order so excluded
    /// candidates remain visible in UNSAT conflict reports (`SOLVE-01`).
    pub(super) fn rank_multislot_branches(
        &self,
        atom: &GroundedAtom,
        branches: &[(SolvableId, Option<SolvableId>, Vec<BranchItem>, usize)],
    ) -> Vec<SolvableId> {
        if branches.len() <= 1 {
            return branches.iter().map(|b| b.0).collect();
        }
        let is_root = branches[0].1.is_none();
        let mut changed_targets: HashSet<String> = HashSet::new();
        if self.request.upgrade.changed_slot {
            let vdb_slots: Vec<String> = self
                .vdb_indices_for_cpn(&atom.cpn)
                .iter()
                .map(|&vi| self.cached_vdb_meta(vi).slot.slot.clone())
                .collect();
            for s in vdb_slots {
                if let Some(vi) = self.canonical_vdb_idx_for_slot(&atom.cpn, &s)
                    && let Some(new_slot) = self.changed_main_slot_for_vdb(vi)
                {
                    changed_targets.insert(new_slot);
                }
            }
        }

        let prefer_installed = self.prefer_installed_slot_for_cpn(is_root, &atom.cpn);
        let mut viable: Vec<(MultislotAtomRankKey, SolvableId)> = Vec::new();
        let mut non_viable: Vec<(usize, SolvableId)> = Vec::new();

        for (sid, _, items, bidx) in branches {
            let slot_name = items.iter().find_map(|it| match it {
                BranchItem::Atom(a) => a.slot.as_ref().and_then(|sd| sd.slot()).map(str::to_owned),
                BranchItem::AnyOf(_) => None,
            });
            let Some(slot_name) = slot_name else {
                non_viable.push((*bidx, *sid));
                continue;
            };

            let mut verified_non_vdb_max: Option<mortis_pms::Version> = None;
            let mut unverified_binpkg_max: Option<mortis_pms::Version> = None;
            for (_, m) in self
                .visible_repo_candidates(&atom.cpn, Some(&slot_name))
                .filter(|(_, m)| m.matches_atom(atom))
                .chain(self.visible_binpkg_candidates_for_atom(atom, Some(&slot_name)))
            {
                let slot_max = if m.binpkg_no_equiv_ebuild {
                    &mut unverified_binpkg_max
                } else {
                    &mut verified_non_vdb_max
                };
                if slot_max.as_ref().is_none_or(|cur| m.cpv.version > *cur) {
                    *slot_max = Some(m.cpv.version.clone());
                }
            }
            let vdb_info = self
                .canonical_vdb_idx_for_slot(&atom.cpn, &slot_name)
                .filter(|&vi| !self.is_vdb_force_rebuilt(vi))
                .map(|vi| (vi, self.cached_vdb_meta(vi)))
                .filter(|(_, vm)| vm.matches_atom(atom));
            let vdb_visible = vdb_info.as_ref().is_some_and(|(vi, vm)| {
                self.is_vdb_cli_excluded(*vi)
                    || !self.vdb_needs_visible_replacement(*vi, vm, !prefer_installed)
            });
            let vdb_ver = vdb_info.map(|(_, vm)| vm.cpv.version.clone());

            let has_verified_viable = verified_non_vdb_max.is_some() || vdb_visible;
            let best_non_vdb = if verified_non_vdb_max.is_some() {
                verified_non_vdb_max
            } else {
                unverified_binpkg_max
            };
            let slot_visible = best_non_vdb.is_some() || vdb_visible;
            let best_ver = if best_non_vdb.is_some() && !vdb_visible {
                best_non_vdb
            } else {
                best_non_vdb.into_iter().chain(vdb_ver).max()
            };
            let Some(best_ver) = best_ver else {
                non_viable.push((*bidx, *sid));
                continue;
            };
            viable.push((
                MultislotAtomRankKey {
                    is_changed_target: Reverse(changed_targets.contains(&slot_name)),
                    has_verified_viable: Reverse(has_verified_viable),
                    slot_visible: Reverse(slot_visible),
                    best_ver: Reverse(best_ver),
                    slot: Reverse(slot_name),
                },
                *sid,
            ));
        }

        viable.sort_by(|a, b| a.0.cmp(&b.0));
        non_viable.sort_by_key(|(bidx, _)| *bidx);
        viable
            .into_iter()
            .map(|(_, sid)| sid)
            .chain(non_viable.into_iter().map(|(_, sid)| sid))
            .collect()
    }
}
