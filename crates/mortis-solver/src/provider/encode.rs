//! Target set expansion, slot resolution, and encoding of grounded PMS
//! expressions into `resolvo` requirements, unions, blockers, and `AnyOf` groups.

use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_pms::{Blocker, Cpn, Cpv, DepAtom, SlotDep, parse_dep_expr};
use mortis_store::use_eval::UseEvaluator;
use resolvo::{ConditionalRequirement, DenseIndex, NameId, Requirement, SolvableId, VersionSetId};

use super::{CandidateMeta, PortageProvider, SolverData, VdbReverseBlocker};
use crate::depclean_dynamic::substitute_live_pkg_deps;
use crate::intern::{BranchItem, InternArena, NameKey, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::target::{TargetError, format_set_did_you_mean, resolve_solver_target};

impl PortageProvider<'_> {
    pub(super) fn expand_set(
        &mut self,
        name: &str,
        visited: &mut HashSet<String>,
        out: &mut Vec<(DepAtom, bool)>,
    ) -> Result<(), TargetError> {
        if !visited.insert(name.to_owned()) {
            return Ok(());
        }
        let has_world_preserved = self
            .data
            .config
            .sets
            .world_sets
            .iter()
            .any(|s| s == "preserved-rebuild");
        let sets = &self.data.config.sets;
        match name {
            "world" => {
                for raw in sets.world_atoms() {
                    if let Ok(atom) = raw.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
                if has_world_preserved {
                    self.expand_set("preserved-rebuild", visited, out)?;
                }
            }
            "system" => {
                for raw in &sets.system {
                    if let Ok(atom) = raw.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
            }
            "profile" => {
                for raw in &sets.profile {
                    if let Ok(atom) = raw.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
            }
            "selected" => {
                for raw in &sets.selected {
                    if let Ok(atom) = raw.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
                if has_world_preserved {
                    self.expand_set("preserved-rebuild", visited, out)?;
                }
            }
            "installed" => {
                for pkg in &self.data.vdb.packages {
                    let s = format!("{}:{}", pkg.cpn, pkg.slot.slot);
                    if let Ok(atom) = s.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
            }
            "preserved-rebuild" => {
                if let Some(err) = &sets.preserved_rebuild_error {
                    self.state.borrow_mut().warnings.push(err.clone());
                }
                for entry in &sets.preserved_rebuild {
                    if let Ok(cpv) = entry.cpv.parse::<Cpv>() {
                        let slot = self
                            .data
                            .vdb
                            .find(&cpv)
                            .map(|v| v.slot.slot.clone())
                            .unwrap_or_else(|| "0".to_owned());
                        self.preserved_slots.insert((cpv.cpn(), slot.clone()));
                        let s = format!("{}:{slot}", cpv.cpn());
                        if let Ok(atom) = s.parse::<DepAtom>() {
                            out.push((atom, false));
                        }
                    }
                }
            }
            other => {
                if let Some(entries) = sets.custom.get(other).cloned() {
                    for raw in entries {
                        let t = raw.trim();
                        if let Some(sub) = t.strip_prefix('@') {
                            self.expand_set(sub, visited, out)?;
                        } else if let Ok(atom) = t.parse::<DepAtom>() {
                            out.push((atom, false));
                        }
                    }
                } else {
                    let mut hints = Vec::new();
                    if let Some(dym) = format_set_did_you_mean(&self.data.config, other) {
                        hints.push(dym);
                    }
                    return Err(TargetError {
                        summary: format!("unknown package set '@{other}'"),
                        explanation: String::new(),
                        hints,
                    });
                }
            }
        }
        Ok(())
    }

    pub(crate) fn parse_target_atom(&self, raw: &str) -> Result<DepAtom, TargetError> {
        let st = self.state.borrow();
        resolve_solver_target(self.data, st.known_slots.keys(), raw)
    }

    pub(super) fn is_provided(&self, atom: &DepAtom) -> bool {
        self.provided_cpvs.iter().any(|cpv| atom.matches_cpv(cpv))
    }

    pub(crate) fn is_grounded_provided(&self, atom: &GroundedAtom) -> bool {
        self.provided_cpvs.iter().any(|cpv| atom.matches_cpv(cpv))
    }

    /// Returns slots for `atom` filtered to slots with at least one candidate
    /// matching `atom`'s version/slot/repo (falling back to all matching slots
    /// if none exist), preventing versioned unslotted targets like
    /// `=sys-devel/gcc-14.2` from marking unrelated installed slots.
    pub(super) fn matching_slots_for_atom(&self, atom: &DepAtom) -> Vec<String> {
        let all = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
        if atom.slot.as_ref().and_then(SlotDep::slot).is_some()
            || (atom.op.is_none() && atom.repo.is_none())
        {
            return all;
        }
        let filtered: Vec<String> = all
            .iter()
            .filter(|s| {
                self.data.repos.get(&atom.cpn).any(|p| {
                    p.slot.slot == **s && atom.matches_pkg(&p.cpv, Some(&p.slot), Some(&p.repo))
                }) || self.data.binpkgs.get(&atom.cpn).any(|p| {
                    p.slot.slot == **s
                        && atom.matches_pkg(
                            &p.cpv,
                            Some(&p.slot),
                            (!p.repo.is_empty()).then_some(p.repo.as_str()),
                        )
                }) || self.data.vdb.get(&atom.cpn).any(|p| {
                    p.slot.slot == **s
                        && atom.matches_pkg(
                            &p.cpv,
                            Some(&p.slot),
                            (!p.repo.is_empty()).then_some(p.repo.as_str()),
                        )
                })
            })
            .cloned()
            .collect();
        if filtered.is_empty() { all } else { filtered }
    }

    pub(super) fn record_missed_uncached(&self, cpn: &Cpn) {
        if self.data.repos.has_uncached(cpn) {
            self.state
                .borrow_mut()
                .missed_uncached_cpns
                .insert(cpn.clone());
        }
    }

    pub(super) fn take_missed_uncached(&self) -> BTreeSet<Cpn> {
        std::mem::take(&mut self.state.borrow_mut().missed_uncached_cpns)
    }

    pub(super) fn matching_slots_for_cpn(
        &self,
        cpn: &Cpn,
        slot_dep: Option<&SlotDep>,
    ) -> Vec<String> {
        self.record_missed_uncached(cpn);
        if let Some(exact_slot) = slot_dep.and_then(SlotDep::slot) {
            return vec![exact_slot.to_owned()];
        }
        if let Some(cached) = self.state.borrow().ranked_slots_cache.get(cpn) {
            return cached.clone();
        }
        let slots = self
            .state
            .borrow()
            .known_slots
            .get(cpn)
            .cloned()
            .unwrap_or_default();
        if slots.is_empty() {
            return vec!["0".to_owned()];
        }
        let mut ranked: Vec<(bool, Option<mortis_pms::Version>, String)> = slots
            .into_iter()
            .map(|s| {
                let has_vdb = self.data.vdb.get(cpn).any(|v| v.slot.slot == s);
                let max_ver = self
                    .data
                    .repos
                    .get(cpn)
                    .filter(|p| p.slot.slot == s)
                    .map(|p| p.cpv.version.clone())
                    .chain(
                        self.data
                            .binpkgs
                            .get(cpn)
                            .filter(|p| p.slot.slot == s)
                            .map(|p| p.cpv.version.clone()),
                    )
                    .chain(
                        self.data
                            .vdb
                            .get(cpn)
                            .filter(|p| p.slot.slot == s)
                            .map(|p| p.cpv.version.clone()),
                    )
                    .max();
                (has_vdb, max_ver, s)
            })
            .collect();
        let prefer_installed_slot = !self.request.update && !self.request.empty_tree;
        ranked.sort_by(|a, b| {
            let inst_ord = if prefer_installed_slot {
                b.0.cmp(&a.0)
            } else {
                std::cmp::Ordering::Equal
            };
            inst_ord
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });
        let ordered: Vec<String> = ranked.into_iter().map(|(_, _, s)| s).collect();
        self.state
            .borrow_mut()
            .ranked_slots_cache
            .insert(cpn.clone(), ordered.clone());
        ordered
    }

    pub(super) fn encode_positive_atom(&self, atom: &GroundedAtom) -> Requirement {
        let slots = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
        let mut st = self.state.borrow_mut();
        if slots.len() == 1 {
            let name = st
                .arena
                .intern_pkg_slot(atom.cpn.clone(), slots.into_iter().next().unwrap());
            let vs = st.arena.intern_vs(VersionSetKey::Atom {
                name,
                atom: atom.clone(),
            });
            Requirement::Single(vs)
        } else {
            let sets: Vec<VersionSetId> = slots
                .into_iter()
                .map(|s| {
                    let name = st.arena.intern_pkg_slot(atom.cpn.clone(), s);
                    st.arena.intern_vs(VersionSetKey::Atom {
                        name,
                        atom: atom.clone(),
                    })
                })
                .collect();
            Requirement::Union(st.arena.intern_union(sets))
        }
    }

    pub(super) fn encode_blocker_atom(
        &self,
        atom: &GroundedAtom,
        owner_sid: SolvableId,
        owner_meta: Option<&CandidateMeta>,
    ) -> Vec<VersionSetId> {
        let slots = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
        let mut st = self.state.borrow_mut();
        let mut out = Vec::with_capacity(slots.len());
        for s in slots {
            let name = st.arena.intern_pkg_slot(atom.cpn.clone(), s.clone());
            // Invariant 4: self-block exemption (`!<cat/A-2` never blocks `A-2`).
            let exempt_self = owner_meta.and_then(|om| {
                let same_slot = om.cpv.cpn() == atom.cpn && om.slot.slot == s;
                let matches_self = same_slot
                    && atom.matches_full(
                        &om.cpv,
                        &om.slot,
                        (!om.repo.is_empty()).then_some(om.repo.as_str()),
                        &om.eff_use.iuse_effective,
                        &om.eff_use.enabled,
                    );
                matches_self.then_some(owner_sid)
            });
            let vs = st.arena.intern_vs(VersionSetKey::Blocker {
                name,
                atom: atom.clone(),
                exempt_self,
            });
            out.push(vs);
        }
        out
    }

    /// Encodes a blocker atom into `constrains` and, for non-VDB owners, emits
    /// `ProtectedSlot` requirements for any matching installed VDB package that
    /// is protected (`@system`/`@profile`/`@world_sets`/`@selected`) or matched
    /// by a hard (`!!`) blocker, so SAT either replaces it in-slot or rejects
    /// with UNSAT `ConflictReason::Blocker` instead of allowing silent uninstall.
    pub(super) fn encode_blocker_with_protection(
        &self,
        atom: &GroundedAtom,
        owner_sid: SolvableId,
        owner_meta: Option<&CandidateMeta>,
        reqs: &mut Vec<ConditionalRequirement>,
        constrains: &mut Vec<VersionSetId>,
    ) {
        constrains.extend(self.encode_blocker_atom(atom, owner_sid, owner_meta));

        let is_vdb_owner = matches!(
            self.state.borrow().arena.solvables[owner_sid.to_index()],
            SolvableEntry::Vdb { .. }
        );
        if is_vdb_owner {
            return;
        }
        let Some(vdb_idxs) = self.data.vdb.by_cpn.get(&atom.cpn) else {
            return;
        };

        let mut protected: Vec<(Cpn, String, String)> = Vec::new();
        for &vdb_idx in vdb_idxs {
            let m = self.cached_vdb_meta(vdb_idx);
            if !atom.matches_full(
                &m.cpv,
                &m.slot,
                (!m.repo.is_empty()).then_some(m.repo.as_str()),
                &m.eff_use.iuse_effective,
                &m.eff_use.enabled,
            ) {
                continue;
            }
            if owner_meta
                .is_some_and(|om| om.cpv.cpn() == m.cpv.cpn() && om.slot.slot == m.slot.slot)
            {
                continue;
            }
            let reason = if let Some(set_label) = self.vdb_protected_set_label(vdb_idx) {
                format!("protected by {set_label}")
            } else if atom.blocker == Blocker::Hard {
                "hard blocker cannot auto-uninstall".to_owned()
            } else {
                continue;
            };
            protected.push((m.cpv.cpn(), m.slot.slot.clone(), reason));
        }

        if protected.is_empty() {
            return;
        }
        let mut st = self.state.borrow_mut();
        for (cpn, slot, reason) in protected {
            let name = st.arena.intern_pkg_slot(cpn, slot);
            let vs = st
                .arena
                .intern_vs(VersionSetKey::ProtectedSlot { name, reason });
            reqs.push(ConditionalRequirement::from(Requirement::Single(vs)));
        }
    }

    /// Emits `ProtectedSlot` requirements when a mergeable candidate (`Ebuild`
    /// or `Binpkg`) is matched by a reverse runtime blocker from a protected or
    /// hard-blocking installed VDB package, forcing SAT to upgrade/replace that
    /// VDB slot or prove UNSAT `ConflictReason::Blocker`.
    pub(super) fn encode_reverse_vdb_blockers(
        &self,
        owner_meta: &CandidateMeta,
        reqs: &mut Vec<ConditionalRequirement>,
    ) {
        let owner_cpn = owner_meta.cpv.cpn();
        let Some(revs) = self.vdb_reverse_blockers.get(&owner_cpn) else {
            return;
        };
        let owner_repo = (!owner_meta.repo.is_empty()).then_some(owner_meta.repo.as_str());
        let mut protected: Vec<(Cpn, String, String)> = Vec::new();
        for rev in revs {
            let vdb = &self.data.vdb.packages[rev.vdb_idx];
            if vdb.cpn == owner_cpn && vdb.slot.slot == owner_meta.slot.slot {
                continue;
            }
            if !rev.atom.matches_full(
                &owner_meta.cpv,
                &owner_meta.slot,
                owner_repo,
                &owner_meta.eff_use.iuse_effective,
                &owner_meta.eff_use.enabled,
            ) {
                continue;
            }
            let reason = if let Some(set_label) = self.vdb_protected_set_label(rev.vdb_idx) {
                format!("protected by {set_label}")
            } else if rev.atom.blocker == Blocker::Hard {
                "hard blocker cannot auto-uninstall".to_owned()
            } else {
                continue;
            };
            protected.push((vdb.cpn.clone(), vdb.slot.slot.clone(), reason));
        }
        if protected.is_empty() {
            return;
        }
        let mut st = self.state.borrow_mut();
        for (cpn, slot, reason) in protected {
            let name = st.arena.intern_pkg_slot(cpn, slot);
            let vs = st
                .arena
                .intern_vs(VersionSetKey::ProtectedSlot { name, reason });
            reqs.push(ConditionalRequirement::from(Requirement::Single(vs)));
        }
    }

    pub(super) fn encode_grounded_exprs(
        &self,
        exprs: &[GroundedExpr],
        owner_sid: SolvableId,
        owner_meta: Option<&CandidateMeta>,
        reqs: &mut Vec<ConditionalRequirement>,
        constrains: &mut Vec<VersionSetId>,
        mut typed_out: Option<(DepClass, &mut Vec<(DepClass, BranchItem)>)>,
    ) {
        for expr in exprs {
            match expr {
                GroundedExpr::Atom(atom) => {
                    if let Some((class, ref mut out)) = typed_out {
                        out.push((class, BranchItem::Atom(atom.clone())));
                    }
                    if atom.blocker.is_blocker() {
                        self.encode_blocker_with_protection(
                            atom, owner_sid, owner_meta, reqs, constrains,
                        );
                    } else if !self.is_grounded_provided(atom) {
                        reqs.push(ConditionalRequirement::from(
                            self.encode_positive_atom(atom),
                        ));
                    }
                }
                GroundedExpr::AllOf(inner) => {
                    let reborrowed = typed_out.as_mut().map(|(c, v)| (*c, &mut **v));
                    self.encode_grounded_exprs(
                        inner, owner_sid, owner_meta, reqs, constrains, reborrowed,
                    );
                }
                GroundedExpr::AnyOf(branches) => {
                    if let Some(group_name) = self.intern_any_of_group(branches) {
                        if let Some((class, ref mut out)) = typed_out {
                            let NameKey::AnyOfGroup(gid) =
                                self.state.borrow().arena.names[group_name.to_index()]
                            else {
                                unreachable!();
                            };
                            out.push((class, BranchItem::AnyOf(gid)));
                        }
                        let vs = self
                            .state
                            .borrow_mut()
                            .arena
                            .intern_vs(VersionSetKey::AnyOfAll { name: group_name });
                        reqs.push(ConditionalRequirement::from(vs));
                    }
                }
            }
        }
    }

    fn intern_any_of_group(&self, branches: &[GroundedExpr]) -> Option<NameId> {
        let mut built: Vec<(Vec<BranchItem>, String)> = Vec::new();
        for branch in branches {
            let mut items = Vec::new();
            let mut labels = Vec::new();
            self.collect_branch_items(branch, &mut items, &mut labels);
            if items.is_empty() {
                return None;
            }
            let label = if labels.len() == 1 {
                labels.pop().unwrap()
            } else {
                format!("({})", labels.join(" + "))
            };
            built.push((items, label));
        }
        if built.is_empty() {
            return None;
        }
        let (_, name) = self.state.borrow_mut().arena.alloc_any_of(built);
        Some(name)
    }

    fn collect_branch_items(
        &self,
        expr: &GroundedExpr,
        items: &mut Vec<BranchItem>,
        labels: &mut Vec<String>,
    ) {
        match expr {
            GroundedExpr::Atom(atom) => {
                if !atom.blocker.is_blocker() && self.is_grounded_provided(atom) {
                    return;
                }
                labels.push(atom.to_string());
                items.push(BranchItem::Atom(atom.clone()));
            }
            GroundedExpr::AllOf(inner) => {
                for e in inner {
                    self.collect_branch_items(e, items, labels);
                }
            }
            GroundedExpr::AnyOf(sub) => {
                if let Some(sub_name) = self.intern_any_of_group(sub) {
                    let (gid, lbl) = {
                        let st = self.state.borrow();
                        let NameKey::AnyOfGroup(g) = st.arena.names[sub_name.to_index()] else {
                            unreachable!();
                        };
                        (g, st.arena.any_of_groups[g as usize].label.clone())
                    };
                    labels.push(lbl);
                    items.push(BranchItem::AnyOf(gid));
                }
            }
        }
    }

    /// Returns `true` if at least one currently installed VDB package matches `atom`.
    pub(super) fn is_atom_satisfied_in_vdb(&self, atom: &GroundedAtom) -> bool {
        self.data.vdb.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
            idxs.iter().any(|&vi| {
                let m = self.cached_vdb_meta(vi);
                atom.matches_full(
                    &m.cpv,
                    &m.slot,
                    (!m.repo.is_empty()).then_some(m.repo.as_str()),
                    &m.eff_use.iuse_effective,
                    &m.eff_use.enabled,
                )
            })
        })
    }

    /// Recursively checks whether a grounded dependency expression is currently
    /// satisfied in `self.data.vdb` alone (never falling back to `data.repos`).
    pub(super) fn is_expr_satisfied_in_vdb(&self, expr: &GroundedExpr) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => {
                if atom.blocker.is_blocker() || self.is_grounded_provided(atom) {
                    return true;
                }
                self.is_atom_satisfied_in_vdb(atom)
            }
            GroundedExpr::AllOf(v) => v.iter().all(|e| self.is_expr_satisfied_in_vdb(e)),
            GroundedExpr::AnyOf(v) => v.iter().any(|e| self.is_expr_satisfied_in_vdb(e)),
        }
    }

    /// Filters optional `--with-bdeps=auto` VDB build-time expressions down to
    /// only those currently satisfied in VDB, evaluating top-level `AllOf`
    /// children independently so installed build tools stay in the solve graph
    /// without resurrecting uninstalled or stale historical `BDEPEND`s.
    pub(super) fn filter_vdb_satisfied_exprs(&self, exprs: &[GroundedExpr]) -> Vec<GroundedExpr> {
        let mut out = Vec::new();
        for expr in exprs {
            match expr {
                GroundedExpr::AllOf(inner) => {
                    out.extend(self.filter_vdb_satisfied_exprs(inner));
                }
                GroundedExpr::Atom(_) | GroundedExpr::AnyOf(_) => {
                    if self.is_expr_satisfied_in_vdb(expr) {
                        out.push(expr.clone());
                    }
                }
            }
        }
        out
    }
}

pub(super) fn expand_chosen_branch_item(
    arena: &InternArena,
    chosen: &HashMap<u32, SolvableId>,
    class: DepClass,
    item: &BranchItem,
    out: &mut Vec<(DepClass, GroundedAtom)>,
) {
    match item {
        BranchItem::Atom(a) => out.push((class, (**a).clone())),
        BranchItem::AnyOf(gid) => {
            if let Some(&branch_sid) = chosen.get(gid)
                && let SolvableEntry::AnyOfBranch { items, .. } =
                    &arena.solvables[branch_sid.to_index()]
            {
                for sub in items {
                    expand_chosen_branch_item(arena, chosen, class, sub, out);
                }
            }
        }
    }
}

pub(super) fn collect_bound_atoms_in_exprs(
    exprs: &[GroundedExpr],
    f: &mut impl FnMut(&GroundedAtom),
) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) => f(a),
            GroundedExpr::AllOf(v) | GroundedExpr::AnyOf(v) => collect_bound_atoms_in_exprs(v, f),
        }
    }
}

/// Collects unconditional runtime blocker atoms (`RDEPEND`/`IDEPEND`/`PDEPEND`)
/// declared by installed VDB packages, indexed by the blocked `Cpn`.
pub(super) fn collect_vdb_reverse_blockers(
    data: &SolverData,
    evaluator: &UseEvaluator,
    dynamic_deps: bool,
) -> HashMap<Cpn, Vec<VdbReverseBlocker>> {
    let mut by_cpn: HashMap<Cpn, Vec<VdbReverseBlocker>> = HashMap::new();
    let profile_iuse = evaluator.profile_iuse_effective();

    for (vdb_idx, vdb) in data.vdb.packages.iter().enumerate() {
        let has_vdb_bang =
            vdb.rdepend.contains('!') || vdb.idepend.contains('!') || vdb.pdepend.contains('!');
        let live_sub = if dynamic_deps {
            data.repos
                .find(
                    &vdb.cpv,
                    (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
                )
                .filter(|live| {
                    has_vdb_bang
                        || live.rdepend.contains('!')
                        || live.idepend.contains('!')
                        || live.pdepend.contains('!')
                })
                .and_then(|live| substitute_live_pkg_deps(vdb, live))
        } else {
            None
        };
        let (rdepend, idepend, pdepend) = match &live_sub {
            Some(sub) => (
                sub.rdepend.as_str(),
                sub.idepend.as_str(),
                sub.pdepend.as_str(),
            ),
            None => (
                vdb.rdepend.as_str(),
                vdb.idepend.as_str(),
                vdb.pdepend.as_str(),
            ),
        };
        if !rdepend.contains('!') && !idepend.contains('!') && !pdepend.contains('!') {
            continue;
        }
        let mut eff_iuse = vdb.iuse_effective.clone().unwrap_or_else(|| {
            let mut s: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
            s.extend(profile_iuse.iter().cloned());
            s
        });
        for e in &vdb.iuse {
            eff_iuse.insert(e.flag.clone());
        }
        let enabled: BTreeSet<String> = vdb
            .use_enabled
            .iter()
            .filter(|f| eff_iuse.contains(*f))
            .cloned()
            .collect();
        for raw in [rdepend, idepend, pdepend] {
            if !raw.contains('!') {
                continue;
            }
            if let Ok(expr) = parse_dep_expr(raw) {
                let grounded = ground_dep_expr(&expr, &enabled);
                collect_unconditional_vdb_blockers(&grounded, vdb_idx, &mut by_cpn);
            }
        }
    }
    by_cpn
}

fn collect_unconditional_vdb_blockers(
    exprs: &[GroundedExpr],
    vdb_idx: usize,
    by_cpn: &mut HashMap<Cpn, Vec<VdbReverseBlocker>>,
) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if a.blocker.is_blocker() => {
                by_cpn
                    .entry(a.cpn.clone())
                    .or_default()
                    .push(VdbReverseBlocker {
                        vdb_idx,
                        atom: (**a).clone(),
                    });
            }
            GroundedExpr::AllOf(v) => collect_unconditional_vdb_blockers(v, vdb_idx, by_cpn),
            GroundedExpr::Atom(_) | GroundedExpr::AnyOf(_) => {}
        }
    }
}
