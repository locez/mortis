//! `resolvo::Interner` and `resolvo::DependencyProvider` trait implementations
//! for [`PortageProvider`].

use mortis_pms::{SlotDep, parse_dep_expr};
use resolvo::{
    Candidates, Condition, ConditionId, ConditionalRequirement, DenseIndex, Dependencies,
    DependencyProvider, HintDependenciesAvailable, Interner, KnownDependencies, NameId,
    Requirement, SolvableId, SolverCache, StringId, VersionSetId, VersionSetUnionId,
};

use super::encode::collect_bound_atoms_in_exprs;
use super::{CandidateMeta, PortageProvider};
use crate::intern::{BranchItem, NameKey, OwnedDisplay, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, ExclusionTag, GroundedAtom, GroundedExpr, ground_dep_expr};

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
                        atom.matches_full(
                            &m.cpv,
                            &m.slot,
                            (!m.repo.is_empty()).then_some(m.repo.as_str()),
                            &m.eff_use.iuse_effective,
                            &m.eff_use.enabled,
                        )
                    }),
                    VersionSetKey::Blocker {
                        atom, exempt_self, ..
                    } => {
                        if *exempt_self == Some(sid) {
                            true
                        } else {
                            !st.meta.get(&sid).is_some_and(|m| {
                                atom.matches_full(
                                    &m.cpv,
                                    &m.slot,
                                    (!m.repo.is_empty()).then_some(m.repo.as_str()),
                                    &m.eff_use.iuse_effective,
                                    &m.eff_use.enabled,
                                )
                            })
                        }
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
                let branches: Vec<(SolvableId, Vec<BranchItem>, usize)> = {
                    let st = self.state.borrow();
                    st.arena.any_of_groups[gid as usize]
                        .branches
                        .iter()
                        .filter_map(|&sid| match &st.arena.solvables[sid.to_index()] {
                            SolvableEntry::AnyOfBranch {
                                items, branch_idx, ..
                            } => Some((sid, items.clone(), *branch_idx)),
                            _ => None,
                        })
                        .collect()
                };
                let mut scored: Vec<((u8, usize), SolvableId)> = branches
                    .into_iter()
                    .map(|(sid, items, bidx)| (self.score_any_of_branch(&items, bidx), sid))
                    .collect();
                scored.sort_by_key(|(score, _)| *score);
                let ranked: Vec<SolvableId> = scored.into_iter().map(|(_, sid)| sid).collect();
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
                let installed_repo = vdb_meta_opt.map(|m| m.repo.as_str());

                solvables.sort_by(|a, b| {
                    let (Some(ma), Some(mb)) = (st.meta.get(a), st.meta.get(b)) else {
                        return std::cmp::Ordering::Equal;
                    };
                    let bucket = |m: &CandidateMeta| -> u8 {
                        if m.excluded.is_some() {
                            return 3;
                        }
                        let Some(vm) = vdb_meta_opt else {
                            return 0;
                        };
                        if vm.same_ver_rebuild_preferred || vm.speculative_subslot_rebuild {
                            // Prefer any visible replacement over VDB (VDB stays fallback).
                            if m.is_vdb { 2 } else { 0 }
                        } else if vm.upgrade_ver_preferred || vm.rebuilt_binpkg_preferred {
                            // Strictly higher versions (when upgrading) or rebuilt binpkgs
                            // (`BUILD_TIME != installed`) beat VDB; VDB beats same-version
                            // source ebuilds and unchanged/lower candidates on holdback.
                            if m.is_vdb {
                                1
                            } else if (vm.upgrade_ver_preferred && m.cpv.version > vm.cpv.version)
                                || (vm.rebuilt_binpkg_preferred
                                    && m.is_binpkg
                                    && m.cpv.version >= vm.cpv.version
                                    && m.build_time != 0
                                    && m.build_time != vm.build_time)
                            {
                                0
                            } else {
                                2
                            }
                        } else {
                            // No upgrade/rebuild requested: keep VDB first.
                            if m.is_vdb { 0 } else { 1 }
                        }
                    };
                    bucket(ma)
                        .cmp(&bucket(mb))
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
            SolvableEntry::AnyOfBranch { items, .. } => {
                for item in &items {
                    match item {
                        BranchItem::Atom(atom) => {
                            if atom.blocker.is_blocker() {
                                self.encode_blocker_with_protection(
                                    atom,
                                    solvable,
                                    None,
                                    &mut reqs,
                                    &mut constrains,
                                );
                            } else if !self.is_grounded_provided(atom) {
                                reqs.push(ConditionalRequirement::from(
                                    self.encode_positive_atom(atom),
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

                let live_sub = self.dynamic_vdb_deps(vdb);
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

                if !self.request.deep {
                    // Non-deep cutoff: never expand transitive VDB RDEPEND/IDEPEND/PDEPEND
                    // or VDB DEPEND/BDEPEND. Keep only tracked VDB-satisfied bound `:=`
                    // sub-slot constraints and unconditional runtime blockers (`constrains`
                    // only, so non-deep solves never pull unrelated VDB closures).
                    let binding_idxs = self.vdb_bindings_by_idx.get(&vdb_idx);
                    for (raw, check_blockers) in [
                        (rdepend, true),
                        (idepend, true),
                        (pdepend, true),
                        (depend, false),
                        (bdepend, false),
                    ] {
                        let want_bindings =
                            binding_idxs.is_some() && raw.contains('=') && raw.contains('/');
                        let want_blockers = check_blockers && raw.contains('!');
                        if !want_bindings && !want_blockers {
                            continue;
                        }
                        match parse_dep_expr(raw) {
                            Ok(expr) => {
                                let grounded = ground_dep_expr(&expr, &enabled);
                                if let Some(bidxs) = binding_idxs.filter(|_| want_bindings) {
                                    collect_bound_atoms_in_exprs(&grounded, &mut |atom| {
                                        if atom.blocker.is_blocker()
                                            || self.is_grounded_provided(atom)
                                        {
                                            return;
                                        }
                                        let Some(SlotDep::SlotSubslotEqual(dep_slot, bound_ss)) =
                                            &atom.slot
                                        else {
                                            return;
                                        };
                                        let tracked = bidxs.iter().any(|&bi| {
                                            let b = &self.subslot_bindings[bi];
                                            b.dep_cpn == atom.cpn
                                                && b.dep_slot == *dep_slot
                                                && b.bound_subslot == *bound_ss
                                        });
                                        if tracked && self.is_atom_satisfied_in_vdb(atom) {
                                            match self.encode_positive_atom(atom) {
                                                Requirement::Single(vs) => {
                                                    if !constrains.contains(&vs) {
                                                        constrains.push(vs);
                                                    }
                                                }
                                                Requirement::Union(u) => {
                                                    for vs in self.version_sets_in_union(u) {
                                                        if !constrains.contains(&vs) {
                                                            constrains.push(vs);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    });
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
                            Err(e) => {
                                self.state.borrow_mut().warnings.push(format!(
                                    "VDB {} has unparseable dep string: {e}",
                                    vdb.cpv
                                ));
                            }
                        }
                    }
                } else {
                    let mut dep_strings: Vec<(&str, bool)> =
                        vec![(rdepend, false), (idepend, false), (pdepend, false)];
                    match self.request.with_bdeps {
                        Some(true) => {
                            dep_strings.push((depend, false));
                            dep_strings.push((bdepend, false));
                        }
                        Some(false) => {}
                        None if !self.binpkgs_enabled() => {
                            dep_strings.push((depend, true));
                            dep_strings.push((bdepend, true));
                        }
                        None => {}
                    }

                    for (raw, optional_bdep) in dep_strings {
                        if raw.trim().is_empty() {
                            continue;
                        }
                        match parse_dep_expr(raw) {
                            Ok(expr) => {
                                let grounded = ground_dep_expr(&expr, &enabled);
                                if optional_bdep {
                                    let filtered = self.filter_vdb_satisfied_exprs(&grounded);
                                    self.encode_grounded_exprs(
                                        &filtered,
                                        solvable,
                                        meta.as_deref(),
                                        &mut reqs,
                                        &mut constrains,
                                        None,
                                    );
                                } else {
                                    self.encode_grounded_exprs(
                                        &grounded,
                                        solvable,
                                        meta.as_deref(),
                                        &mut reqs,
                                        &mut constrains,
                                        None,
                                    );
                                }
                            }
                            Err(e) => {
                                self.state.borrow_mut().warnings.push(format!(
                                    "VDB {} has unparseable dep string: {e}",
                                    vdb.cpv
                                ));
                            }
                        }
                    }
                }
            }
            SolvableEntry::Binpkg { binpkg_idx, .. } => {
                // Invariant 2: Binpkg requires IDEPEND + RDEPEND + PDEPEND ONLY!
                let pkg = &self.data.binpkgs.packages[binpkg_idx];
                let meta = self.state.borrow().meta.get(&solvable).cloned();
                let enabled = meta
                    .as_ref()
                    .map(|m| m.eff_use.enabled.clone())
                    .unwrap_or_else(|| pkg.use_enabled.clone());
                let mut typed = Vec::new();
                for (class, raw) in [
                    (DepClass::Idepend, pkg.idepend.as_str()),
                    (DepClass::Rdepend, pkg.rdepend.as_str()),
                    (DepClass::Pdepend, pkg.pdepend.as_str()),
                ] {
                    if raw.trim().is_empty() {
                        continue;
                    }
                    match parse_dep_expr(raw) {
                        Ok(expr) => {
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
                        Err(e) => {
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
                    self.encode_reverse_vdb_blockers(m, &mut reqs);
                }
                self.state
                    .borrow_mut()
                    .solvable_typed_deps
                    .insert(solvable, typed);
            }
            SolvableEntry::Ebuild { repo_idx, .. } => {
                // Invariant 2: Source Ebuild requires all 5 dep classes!
                let pkg = &self.data.repos.packages[repo_idx];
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
                        Ok(expr) => {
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
                    self.encode_reverse_vdb_blockers(m, &mut reqs);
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
