//! Bound `:=` sub-slot dependency tracking, disjunctive `|| ( a:0/1= b )`
//! preservation, lazy `Condition` construction, and installed `virtual/libc`
//! discovery.

use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_pms::{Blocker, Cpn, Cpv, DepAtom, DepExpr, SlotDep, Version, parse_dep_expr};
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbIndex, VdbPkg};
use resolvo::{
    Condition, ConditionId, ConditionalRequirement, Interner, LogicalOperator, Requirement,
    SolvableId, VersionSetId,
};

use super::broot::depend_targets_broot;
use super::{CandidateMeta, PortageProvider, SolverData};
use crate::intern::VersionSetKey;
use crate::model::{GroundedAtom, GroundedExpr, ground_dep_expr, ground_dep_expr_for_eapi};
use crate::updates::{
    IndexedUpdates, ScopedUpdates, canonical_vdb_idx, rewrite_dep_expr,
    vdb_indices_for_effective_cpn,
};

/// One concrete bound `:slot/subslot=` dependency atom on a target `(Cpn, Slot)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct BoundSubslotDep {
    pub(crate) dep_cpn: Cpn,
    pub(crate) dep_slot: String,
    pub(crate) bound_subslot: String,
    /// True when another sub-slot exists within the same main slot `(dep_cpn, dep_slot)`.
    pub(crate) has_other_subslot: bool,
    /// Higher-version main slots of `dep_cpn` (other than `dep_slot`) eligible
    /// under `--rebuild-if-new-slot=y` (populated only when active under `-uD`).
    pub(crate) higher_slots: Vec<String>,
}

/// Bound sub-slot constraint extracted from an installed VDB package.
///
/// - For top-level conjunctive `a:0/1=`, `branches` has 1 element `[ [a:0/1=] ]`.
/// - For disjunctive `|| ( a:0/1= b:0/1= )` where multiple VDB-satisfied
///   branches depend on changing sub-slots, `branches` holds one entry per
///   active VDB branch; the VDB package is invalidated only when EVERY branch
///   has at least one broken bound dependency.
#[derive(Debug, Clone)]
pub(crate) struct VdbSubslotBinding {
    pub(crate) vdb_idx: usize,
    pub(crate) vdb_cpn: Cpn,
    pub(crate) vdb_slot: String,
    pub(crate) branches: Vec<Vec<BoundSubslotDep>>,
}

impl VdbSubslotBinding {
    /// Returns `true` when every active branch has at least one bound dep whose
    /// solved sub-slot differs from `bound_subslot` or moved to a higher-version
    /// main slot under `--rebuild-if-new-slot=y`.
    pub(crate) fn is_broken(&self, solved_subslots: &HashMap<(Cpn, String), String>) -> bool {
        !self.branches.is_empty()
            && self.branches.iter().all(|br| {
                !br.is_empty()
                    && br.iter().any(|d| {
                        let same_slot_changed = d.has_other_subslot
                            && solved_subslots
                                .get(&(d.dep_cpn.clone(), d.dep_slot.clone()))
                                .is_some_and(|ss| ss != &d.bound_subslot);
                        let new_slot_selected = d.higher_slots.iter().any(|ns| {
                            solved_subslots.contains_key(&(d.dep_cpn.clone(), ns.clone()))
                        });
                        same_slot_changed || new_slot_selected
                    })
            })
    }

    /// Iterates every `BoundSubslotDep` referenced across all branches.
    pub(crate) fn all_deps(&self) -> impl Iterator<Item = &BoundSubslotDep> {
        self.branches.iter().flat_map(|br| br.iter())
    }
}

struct BindingScanCtx<'a> {
    data: &'a SolverData,
    updates: &'a ScopedUpdates,
    profile_iuse: &'a BTreeSet<String>,
    provided_cpvs: &'a [Cpv],
    vdb_effective_by_cpn: Option<&'a HashMap<Cpn, Vec<usize>>>,
    subslots_by_slot: &'a HashMap<(Cpn, String), HashSet<String>>,
    vdb_ver_by_slot: &'a HashMap<(Cpn, String), Version>,
    max_ver_by_cpn_slot: &'a HashMap<Cpn, HashMap<String, Version>>,
    track_new_slots: bool,
}

impl BindingScanCtx<'_> {
    fn has_other_subslot(&self, cpn: &Cpn, dep_slot: &str, bound_ss: &str) -> bool {
        self.subslots_by_slot
            .get(&(cpn.clone(), dep_slot.to_owned()))
            .is_some_and(|set| set.iter().any(|s| s != bound_ss))
    }

    /// Returns main slots of `cpn` (other than `dep_slot`) whose maximum known
    /// version strictly exceeds the installed VDB version in `(cpn, dep_slot)`.
    fn higher_main_slots(&self, cpn: &Cpn, dep_slot: &str) -> Vec<String> {
        if !self.track_new_slots {
            return Vec::new();
        }
        let Some(slots) = self.max_ver_by_cpn_slot.get(cpn) else {
            return Vec::new();
        };
        if slots.len() <= 1 {
            return Vec::new();
        }
        let Some(inst_ver) = self
            .vdb_ver_by_slot
            .get(&(cpn.clone(), dep_slot.to_owned()))
        else {
            return Vec::new();
        };
        let mut higher: Vec<(String, &Version)> = slots
            .iter()
            .filter(|(s, v)| s.as_str() != dep_slot && *v > inst_ver)
            .map(|(s, v)| (s.clone(), v))
            .collect();
        higher.sort_by(|a, b| b.1.cmp(a.1).then_with(|| b.0.cmp(&a.0)));
        higher.into_iter().map(|(s, _)| s).collect()
    }

    fn bound_dep_for_atom(&self, a: &GroundedAtom) -> Option<BoundSubslotDep> {
        if a.blocker != Blocker::None || self.is_provided(a) {
            return None;
        }
        let Some(SlotDep::SlotSubslotEqual(dep_slot, bound_ss)) = &a.slot else {
            return None;
        };
        let has_other_subslot = self.has_other_subslot(&a.cpn, dep_slot, bound_ss);
        let higher_slots = self.higher_main_slots(&a.cpn, dep_slot);
        (has_other_subslot || !higher_slots.is_empty()).then(|| BoundSubslotDep {
            dep_cpn: a.cpn.clone(),
            dep_slot: dep_slot.clone(),
            bound_subslot: bound_ss.clone(),
            has_other_subslot,
            higher_slots,
        })
    }

    fn is_provided(&self, atom: &GroundedAtom) -> bool {
        self.provided_cpvs.iter().any(|cpv| atom.matches_cpv(cpv))
    }

    fn atom_satisfied_in_vdb(&self, atom: &GroundedAtom) -> bool {
        if atom.blocker.is_blocker() || self.is_provided(atom) {
            return true;
        }
        vdb_indices_for_effective_cpn(&self.data.vdb, self.vdb_effective_by_cpn, &atom.cpn)
            .iter()
            .any(|&vi| {
                let p = &self.data.vdb.packages[vi];
                let (cpv, slot) = self.updates.effective_vdb_cpv_slot(p);
                let (eff_iuse, enabled) = built_vdb_use_sets(p, self.profile_iuse);
                atom.matches_full(
                    &cpv,
                    &slot,
                    (!p.repo.is_empty()).then_some(p.repo.as_str()),
                    &eff_iuse,
                    &enabled,
                )
            })
    }

    fn expr_satisfied_in_vdb(&self, expr: &GroundedExpr) -> bool {
        match expr {
            GroundedExpr::Atom(a) => self.atom_satisfied_in_vdb(a),
            GroundedExpr::AllOf(v) => v.iter().all(|e| self.expr_satisfied_in_vdb(e)),
            GroundedExpr::AnyOf(v) => v.iter().any(|e| self.expr_satisfied_in_vdb(e)),
        }
    }

    /// Returns `true` when `expr` is satisfied in VDB WITHOUT depending on any
    /// bound `:slot/subslot=` atom whose target slot has another sub-slot or
    /// higher-version main slot.
    fn expr_satisfied_stably_in_vdb(&self, expr: &GroundedExpr) -> bool {
        match expr {
            GroundedExpr::Atom(a) => {
                if a.blocker.is_blocker() || self.is_provided(a) {
                    return true;
                }
                if self.bound_dep_for_atom(a).is_some() {
                    return false;
                }
                self.atom_satisfied_in_vdb(a)
            }
            GroundedExpr::AllOf(v) => v.iter().all(|e| self.expr_satisfied_stably_in_vdb(e)),
            GroundedExpr::AnyOf(v) => v.iter().any(|e| self.expr_satisfied_stably_in_vdb(e)),
        }
    }

    fn collect_changing_deps_in_branch(&self, expr: &GroundedExpr, out: &mut Vec<BoundSubslotDep>) {
        match expr {
            GroundedExpr::Atom(a) => {
                if let Some(dep) = self.bound_dep_for_atom(a)
                    && self.atom_satisfied_in_vdb(a)
                    && !out.contains(&dep)
                {
                    out.push(dep);
                }
            }
            GroundedExpr::AllOf(items) => {
                for item in items {
                    self.collect_changing_deps_in_branch(item, out);
                }
            }
            GroundedExpr::AnyOf(subs) => {
                if subs.iter().any(|s| self.expr_satisfied_stably_in_vdb(s)) {
                    return;
                }
                let active: Vec<&GroundedExpr> = subs
                    .iter()
                    .filter(|s| self.expr_satisfied_in_vdb(s))
                    .collect();
                if active.len() == 1 {
                    self.collect_changing_deps_in_branch(active[0], out);
                }
            }
        }
    }

    fn collect_bindings_from_exprs(
        &self,
        exprs: &[GroundedExpr],
        out: &mut Vec<Vec<Vec<BoundSubslotDep>>>,
    ) {
        for expr in exprs {
            match expr {
                GroundedExpr::Atom(a) => {
                    if let Some(dep) = self.bound_dep_for_atom(a) {
                        out.push(vec![vec![dep]]);
                    }
                }
                GroundedExpr::AllOf(items) => self.collect_bindings_from_exprs(items, out),
                GroundedExpr::AnyOf(branches) => {
                    // Never promote bound atoms out of an `AnyOf` that already has a
                    // stable VDB-satisfied branch (e.g. `|| ( a:0/1= b )` with `b` installed).
                    if branches
                        .iter()
                        .any(|b| self.expr_satisfied_stably_in_vdb(b))
                    {
                        continue;
                    }
                    let active: Vec<&GroundedExpr> = branches
                        .iter()
                        .filter(|b| self.expr_satisfied_in_vdb(b))
                        .collect();
                    match active.len() {
                        0 => {}
                        1 => self.collect_bindings_from_exprs(&[active[0].clone()], out),
                        _ => {
                            let mut disj_branches = Vec::new();
                            let mut all_changing = true;
                            for br in active {
                                let mut deps = Vec::new();
                                self.collect_changing_deps_in_branch(br, &mut deps);
                                if deps.is_empty() {
                                    all_changing = false;
                                    break;
                                }
                                disj_branches.push(deps);
                            }
                            if all_changing && !disj_branches.is_empty() {
                                out.push(disj_branches);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn record_max_slot_ver(
    map: &mut HashMap<Cpn, HashMap<String, Version>>,
    cpn: Cpn,
    slot: String,
    ver: Version,
) {
    let entry = map.entry(cpn).or_default();
    match entry.get_mut(&slot) {
        Some(cur) if ver > *cur => *cur = ver,
        Some(_) => {}
        None => {
            entry.insert(slot, ver);
        }
    }
}

/// Extracts active bound `:=` sub-slot dependencies from canonical installed
/// VDB packages without flattening disjunctive `|| ( a:0/1= b )` expressions
/// into unconditional conjunctions.
#[allow(clippy::too_many_arguments)]
pub(super) fn collect_subslot_bindings(
    data: &SolverData,
    updates: &ScopedUpdates,
    evaluator: &UseEvaluator,
    provided_cpvs: &[Cpv],
    vdb_effective_by_cpn: Option<&HashMap<Cpn, Vec<usize>>>,
    include_vdb_bdeps: bool,
    cross_root: bool,
    track_new_slots: bool,
) -> (Vec<VdbSubslotBinding>, HashMap<usize, Vec<usize>>) {
    let mut subslots_by_slot: HashMap<(Cpn, String), HashSet<String>> = HashMap::new();
    let mut vdb_ver_by_slot: HashMap<(Cpn, String), Version> = HashMap::new();
    let mut max_ver_by_cpn_slot: HashMap<Cpn, HashMap<String, Version>> = HashMap::new();

    for (vdb_idx, p) in data.vdb.packages.iter().enumerate() {
        let (cpv, slot) = updates.effective_vdb_cpv_slot(p);
        let cpn = cpv.cpn();
        subslots_by_slot
            .entry((cpn.clone(), slot.slot.clone()))
            .or_default()
            .insert(slot.effective_subslot().to_owned());
        if track_new_slots {
            record_max_slot_ver(
                &mut max_ver_by_cpn_slot,
                cpn.clone(),
                slot.slot.clone(),
                cpv.version.clone(),
            );
            if canonical_vdb_idx(&data.vdb, updates, vdb_effective_by_cpn, &cpn, &slot.slot)
                == Some(vdb_idx)
            {
                vdb_ver_by_slot.insert((cpn, slot.slot), cpv.version);
            }
        }
    }
    for p in &data.repos.packages {
        subslots_by_slot
            .entry((p.cpn.clone(), p.slot.slot.clone()))
            .or_default()
            .insert(p.slot.effective_subslot().to_owned());
        if track_new_slots {
            record_max_slot_ver(
                &mut max_ver_by_cpn_slot,
                p.cpn.clone(),
                p.slot.slot.clone(),
                p.cpv.version.clone(),
            );
        }
    }
    for p in &data.binpkgs.packages {
        let (cpv, slot) = updates.effective_binpkg_cpv_slot(p);
        let cpn = cpv.cpn();
        subslots_by_slot
            .entry((cpn.clone(), slot.slot.clone()))
            .or_default()
            .insert(slot.effective_subslot().to_owned());
        if track_new_slots {
            record_max_slot_ver(&mut max_ver_by_cpn_slot, cpn, slot.slot, cpv.version);
        }
    }

    let profile_iuse = evaluator.profile_iuse_effective();
    let scan = BindingScanCtx {
        data,
        updates,
        profile_iuse,
        provided_cpvs,
        vdb_effective_by_cpn,
        subslots_by_slot: &subslots_by_slot,
        vdb_ver_by_slot: &vdb_ver_by_slot,
        max_ver_by_cpn_slot: &max_ver_by_cpn_slot,
        track_new_slots,
    };

    let mut bindings = Vec::new();
    let mut by_idx: HashMap<usize, Vec<usize>> = HashMap::new();

    for (vdb_idx, vdb) in data.vdb.packages.iter().enumerate() {
        let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(vdb);
        let eff_cpn = eff_cpv.cpn();
        if canonical_vdb_idx(
            &data.vdb,
            updates,
            vdb_effective_by_cpn,
            &eff_cpn,
            &eff_slot.slot,
        ) != Some(vdb_idx)
        {
            continue;
        }
        let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
        let vdb_updates = updates.for_repo(vdb_repo);
        let (_, enabled) = built_vdb_use_sets(vdb, profile_iuse);
        let mut seen: HashSet<Vec<Vec<BoundSubslotDep>>> = HashSet::new();
        let mut raws = vec![&vdb.rdepend, &vdb.pdepend];
        if !cross_root {
            raws.push(&vdb.idepend);
        }
        if include_vdb_bdeps {
            if !depend_targets_broot(&data.config, &vdb.eapi) {
                raws.push(&vdb.depend);
            }
            if !cross_root {
                raws.push(&vdb.bdepend);
            }
        }
        for raw in raws {
            if !raw.contains('=') || !raw.contains('/') {
                continue;
            }
            let Ok(mut expr) = parse_dep_expr(raw) else {
                continue;
            };
            rewrite_dep_expr(vdb_updates, &mut expr);
            let grounded = ground_dep_expr(&expr, &enabled);
            let mut found = Vec::new();
            scan.collect_bindings_from_exprs(&grounded, &mut found);
            for branches in found {
                if seen.insert(branches.clone()) {
                    let idx = bindings.len();
                    bindings.push(VdbSubslotBinding {
                        vdb_idx,
                        vdb_cpn: eff_cpn.clone(),
                        vdb_slot: eff_slot.slot.clone(),
                        branches,
                    });
                    by_idx.entry(vdb_idx).or_default().push(idx);
                }
            }
        }
    }

    (bindings, by_idx)
}

/// Computes `(iuse_effective, enabled)` for an installed VDB package matching
/// Portage 3.0.83 (`portage/dbapi/vartree.py:80-105`, `dbapi/__init__.py:240-279`):
/// ignores stale on-disk `IUSE_EFFECTIVE` and unions explicit `IUSE`, current
/// profile `IUSE_EFFECTIVE`, and (for EAPI 5+) the built `USE` set.
pub(super) fn built_vdb_use_sets(
    vdb: &VdbPkg,
    profile_iuse: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut eff_iuse: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
    eff_iuse.extend(profile_iuse.iter().cloned());
    if vdb.eapi.parse::<u32>().unwrap_or(0) >= 5 {
        eff_iuse.extend(vdb.use_enabled.iter().cloned());
    }
    let enabled: BTreeSet<String> = vdb
        .use_enabled
        .iter()
        .filter(|f| eff_iuse.contains(*f))
        .cloned()
        .collect();
    (eff_iuse, enabled)
}

impl PortageProvider<'_> {
    /// Applies `profiles/updates` to a built (VDB/binpkg) dependency expression
    /// and, under `--ignore-built-slot-operator-deps=y`, drops recorded built
    /// `:slot/subslot=` parts (Portage `dep/_slot_operator.py:50-58`,
    /// `depgraph.py:6048-6053`).
    pub(super) fn rewrite_built_dep_expr(
        &self,
        updates: &IndexedUpdates,
        expr: &mut DepExpr<DepAtom>,
    ) {
        rewrite_dep_expr(updates, expr);
        if self.request.ignore_built_slot_operator_deps {
            strip_built_slot_operator_deps(expr);
        }
    }

    /// Builds a lazy `resolvo::ConditionId` that fires iff every active branch
    /// of `binding` has at least one same-slot bound dep whose sub-slot changes.
    pub(super) fn build_binding_condition(
        &self,
        binding: &VdbSubslotBinding,
    ) -> Option<ConditionId> {
        let mut st = self.state.borrow_mut();
        let mut branch_conds = Vec::with_capacity(binding.branches.len());
        for br in &binding.branches {
            let mut dep_cond: Option<ConditionId> = None;
            for dep in br {
                if !dep.has_other_subslot {
                    continue;
                }
                let dep_name = st
                    .arena
                    .intern_pkg_slot(dep.dep_cpn.clone(), dep.dep_slot.clone());
                let cond_vs = st.arena.intern_vs(VersionSetKey::NotSubslot {
                    name: dep_name,
                    excluded_subslot: dep.bound_subslot.clone(),
                });
                let cid = st.arena.intern_condition(Condition::Requirement(cond_vs));
                dep_cond = Some(match dep_cond {
                    None => cid,
                    Some(prev) => {
                        st.arena
                            .intern_condition(Condition::Binary(LogicalOperator::Or, prev, cid))
                    }
                });
            }
            branch_conds.push(dep_cond?);
        }

        let mut iter = branch_conds.into_iter();
        let mut combined = iter.next()?;
        for next in iter {
            combined =
                st.arena
                    .intern_condition(Condition::Binary(LogicalOperator::And, combined, next));
        }
        Some(combined)
    }

    pub(super) fn vdb_has_pending_subslot_upgrade(&self, vdb_idx: usize) -> bool {
        let Some(binding_idxs) = self.vdb_bindings_by_idx.get(&vdb_idx) else {
            return false;
        };
        let is_selective = self.is_selective();
        let want_new_slot = self.rebuild_if_new_slot
            && self.request.update
            && self.request.deep
            && self.vdb_within_deep_limit(vdb_idx);
        for &bi in binding_idxs {
            let b = &self.subslot_bindings[bi];
            if b.branches.is_empty() {
                continue;
            }
            let all_branches_pending = b.branches.iter().all(|br| {
                br.iter().any(|dep| {
                    let dep_key = (dep.dep_cpn.clone(), dep.dep_slot.clone());
                    let same_slot_pending = dep.has_other_subslot && {
                        let dep_will_upgrade = self.request.empty_tree
                            || (!is_selective && self.reinstall_target_slots.contains(&dep_key))
                            || ((self.request.update || self.request.newrepo)
                                && ((self.request.deep
                                    && self.slot_within_deep_limit(&dep.dep_cpn, &dep.dep_slot))
                                    || self.root_target_slots.contains(&dep_key)));
                        dep_will_upgrade
                            && self
                                .preferred_visible_subslot(&dep.dep_cpn, &dep.dep_slot)
                                .is_some_and(|pref_ss| pref_ss != dep.bound_subslot)
                    };
                    same_slot_pending
                        || (want_new_slot
                            && !dep.higher_slots.is_empty()
                            && self.vdb_can_rebuild_onto_new_slot(vdb_idx, dep))
                })
            });
            if all_branches_pending {
                return true;
            }
        }
        false
    }

    /// Returns `true` only when every branch's breaking sub-slot deps have at
    /// least one visible replacement and EVERY visible non-`old_ss` candidate
    /// (across repos and binpkgs) unconditionally blocks `binding.vdb_idx`.
    pub(super) fn binding_dep_blocks_vdb(&self, binding: &VdbSubslotBinding) -> bool {
        !binding.branches.is_empty()
            && binding.branches.iter().all(|br| {
                !br.is_empty()
                    && br.iter().all(|d| {
                        d.has_other_subslot
                            && self.dep_blocks_vdb(
                                &d.dep_cpn,
                                &d.dep_slot,
                                &d.bound_subslot,
                                binding.vdb_idx,
                            )
                    })
            })
    }

    pub(super) fn dep_blocks_vdb(
        &self,
        dep_cpn: &Cpn,
        dep_slot: &str,
        old_ss: &str,
        vdb_idx: usize,
    ) -> bool {
        let vdb_meta = self.cached_vdb_meta(vdb_idx);
        let mut saw_candidate = false;

        for (repo_idx, meta) in self.visible_repo_candidates(dep_cpn, Some(dep_slot)) {
            if meta.slot.effective_subslot() == old_ss {
                continue;
            }
            saw_candidate = true;
            let pkg = &self.data.repos.packages[repo_idx];
            let pkg_updates = self.updates.for_repo(Some(&pkg.repo));
            let blocks = [
                &pkg.bdepend,
                &pkg.depend,
                &pkg.idepend,
                &pkg.rdepend,
                &pkg.pdepend,
            ]
            .into_iter()
            .any(|raw| {
                raw.contains('!')
                    && parse_dep_expr(raw).is_ok_and(|mut expr| {
                        rewrite_dep_expr(pkg_updates, &mut expr);
                        let grounded =
                            ground_dep_expr_for_eapi(&expr, &meta.eff_use.enabled, &pkg.eapi);
                        exprs_block_meta(&grounded, &vdb_meta)
                    })
            });
            if !blocks {
                return false;
            }
        }

        for (binpkg_idx, meta) in self.visible_binpkg_candidates(dep_cpn, Some(dep_slot)) {
            if meta.slot.effective_subslot() == old_ss {
                continue;
            }
            saw_candidate = true;
            let pkg = &self.data.binpkgs.packages[binpkg_idx];
            let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
            let pkg_updates = self.updates.for_repo(pkg_repo);
            let blocks = [&pkg.idepend, &pkg.rdepend, &pkg.pdepend]
                .into_iter()
                .any(|raw| {
                    raw.contains('!')
                        && parse_dep_expr(raw).is_ok_and(|mut expr| {
                            rewrite_dep_expr(pkg_updates, &mut expr);
                            let grounded =
                                ground_dep_expr_for_eapi(&expr, &meta.eff_use.enabled, &pkg.eapi);
                            exprs_block_meta(&grounded, &vdb_meta)
                        })
                });
            if !blocks {
                return false;
            }
        }

        saw_candidate
    }

    fn is_tracked_bound_atom(&self, atom: &GroundedAtom, bidxs: &[usize]) -> bool {
        if atom.blocker.is_blocker() || self.is_grounded_provided(atom) {
            return false;
        }
        let Some(SlotDep::SlotSubslotEqual(dep_slot, bound_ss)) = &atom.slot else {
            return false;
        };
        bidxs.iter().any(|&bi| {
            self.subslot_bindings[bi].all_deps().any(|d| {
                d.has_other_subslot
                    && d.dep_cpn == atom.cpn
                    && d.dep_slot == *dep_slot
                    && d.bound_subslot == *bound_ss
            })
        })
    }

    fn expr_has_tracked_bound_atom(&self, expr: &GroundedExpr, bidxs: &[usize]) -> bool {
        match expr {
            GroundedExpr::Atom(a) => self.is_tracked_bound_atom(a, bidxs),
            GroundedExpr::AllOf(v) | GroundedExpr::AnyOf(v) => {
                v.iter().any(|e| self.expr_has_tracked_bound_atom(e, bidxs))
            }
        }
    }

    fn is_expr_vdb_satisfied_without_tracked(&self, expr: &GroundedExpr, bidxs: &[usize]) -> bool {
        match expr {
            GroundedExpr::Atom(a) => {
                if a.blocker.is_blocker() || self.is_grounded_provided(a) {
                    return true;
                }
                if self.is_tracked_bound_atom(a, bidxs) {
                    return false;
                }
                self.has_matching_vdb(a, false)
            }
            GroundedExpr::AllOf(v) => v
                .iter()
                .all(|e| self.is_expr_vdb_satisfied_without_tracked(e, bidxs)),
            GroundedExpr::AnyOf(v) => v
                .iter()
                .any(|e| self.is_expr_vdb_satisfied_without_tracked(e, bidxs)),
        }
    }

    /// Emits non-deep VDB bound `:=` sub-slot constraints while preserving
    /// disjunctive `|| ( a:0/1= b )` semantics instead of flattening `AnyOf`
    /// into unconditional `constrains`.
    pub(super) fn encode_non_deep_vdb_subslot_constraints(
        &self,
        exprs: &[GroundedExpr],
        owner_sid: SolvableId,
        owner_meta: Option<&CandidateMeta>,
        bidxs: &[usize],
        reqs: &mut Vec<ConditionalRequirement>,
        constrains: &mut Vec<VersionSetId>,
    ) {
        for expr in exprs {
            match expr {
                GroundedExpr::Atom(atom) => {
                    if self.is_tracked_bound_atom(atom, bidxs) && self.has_matching_vdb(atom, false)
                    {
                        match self.encode_positive_atom(atom, false) {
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
                }
                GroundedExpr::AllOf(inner) => {
                    self.encode_non_deep_vdb_subslot_constraints(
                        inner, owner_sid, owner_meta, bidxs, reqs, constrains,
                    );
                }
                GroundedExpr::AnyOf(branches) => {
                    if !branches
                        .iter()
                        .any(|b| self.expr_has_tracked_bound_atom(b, bidxs))
                    {
                        continue;
                    }
                    if branches
                        .iter()
                        .any(|b| self.is_expr_vdb_satisfied_without_tracked(b, bidxs))
                    {
                        continue;
                    }
                    let active: Vec<GroundedExpr> = branches
                        .iter()
                        .filter(|b| self.is_expr_satisfied_in_vdb(b))
                        .cloned()
                        .collect();
                    match active.len() {
                        0 => {}
                        1 => self.encode_non_deep_vdb_subslot_constraints(
                            &active, owner_sid, owner_meta, bidxs, reqs, constrains,
                        ),
                        _ => {
                            let disj = [GroundedExpr::AnyOf(active)];
                            self.encode_grounded_exprs(
                                &disj, owner_sid, owner_meta, reqs, constrains, None,
                            );
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn strip_built_slot_operator_deps(expr: &mut DepExpr<DepAtom>) {
    match expr {
        DepExpr::Item(atom) => {
            if matches!(atom.slot, Some(SlotDep::SlotSubslotEqual(..))) {
                atom.slot = None;
            }
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) | DepExpr::UseCond { body: items, .. } => {
            items.iter_mut().for_each(strip_built_slot_operator_deps);
        }
    }
}

fn exprs_block_meta(exprs: &[GroundedExpr], target: &CandidateMeta) -> bool {
    exprs.iter().any(|g| match g {
        GroundedExpr::Atom(a) => a.blocker.is_blocker() && target.matches_atom(a),
        GroundedExpr::AllOf(v) => exprs_block_meta(v, target),
        GroundedExpr::AnyOf(_) => false,
    })
}

/// Collects installed `virtual/libc` provider `Cpn`s from VDB `RDEPEND`
/// (matching Portage `find_libc_deps(vartree.dbapi, realized=False)`).
pub(super) fn collect_installed_libc_cpns(vdb: &VdbIndex, updates: &ScopedUpdates) -> HashSet<Cpn> {
    let mut out = HashSet::new();
    let Ok(virt_libc) = "virtual/libc".parse::<Cpn>() else {
        return out;
    };
    let Some(idxs) = vdb.by_cpn.get(&virt_libc) else {
        return out;
    };
    for &vi in idxs {
        let pkg = &vdb.packages[vi];
        let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        if let Ok(mut expr) = parse_dep_expr(&pkg.rdepend) {
            rewrite_dep_expr(updates.for_repo(pkg_repo), &mut expr);
            let grounded = ground_dep_expr(&expr, &pkg.use_enabled);
            collect_non_blocker_cpns(&grounded, &mut out);
        }
    }
    out
}

fn collect_non_blocker_cpns(exprs: &[GroundedExpr], out: &mut HashSet<Cpn>) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if !a.blocker.is_blocker() => {
                out.insert(a.cpn.clone());
            }
            GroundedExpr::AllOf(v) | GroundedExpr::AnyOf(v) => {
                collect_non_blocker_cpns(v, out);
            }
            GroundedExpr::Atom(_) => {}
        }
    }
}
