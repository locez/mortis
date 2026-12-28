//! Slot resolution and encoding of grounded PMS expressions into `resolvo`
//! requirements, unions, blockers, and `AnyOf` groups.

use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_pms::{Blocker, Cpn, DepAtom, SlotDep, parse_dep_expr};
use mortis_store::use_eval::UseEvaluator;
use resolvo::{ConditionalRequirement, DenseIndex, NameId, Requirement, SolvableId, VersionSetId};

use super::{CandidateMeta, PortageProvider, SolverData, VdbReverseBlocker};
use crate::depclean_dynamic::substitute_live_pkg_deps;
use crate::intern::{BranchItem, InternArena, NameKey, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::target::{TargetError, resolve_solver_target};
use crate::updates::{
    effective_binpkg_cpv_slot, effective_vdb_cpv_slot, rewrite_dep_atom, rewrite_dep_expr,
};

impl PortageProvider<'_> {
    pub(crate) fn parse_target_atom(&self, raw: &str) -> Result<DepAtom, TargetError> {
        let st = self.state.borrow();
        let atom = resolve_solver_target(self.data, st.known_slots.keys(), raw)?;
        Ok(rewrite_dep_atom(&self.data.config.updates, &atom))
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
                }) || self.binpkg_indices_for_cpn(&atom.cpn).iter().any(|&bi| {
                    let p = &self.data.binpkgs.packages[bi];
                    let (eff_cpv, eff_slot) =
                        effective_binpkg_cpv_slot(&self.data.config.updates, p);
                    eff_slot.slot == **s
                        && atom.matches_pkg(
                            &eff_cpv,
                            Some(&eff_slot),
                            (!p.repo.is_empty()).then_some(p.repo.as_str()),
                        )
                }) || self.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
                    let m = self.cached_vdb_meta(vi);
                    m.slot.slot == **s && atom.matches_pkg(&m.cpv, Some(&m.slot), m.repo_opt())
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
        let mut superseded_slots: HashSet<String> = HashSet::new();
        let mut changed_slot_targets: HashSet<String> = HashSet::new();
        if self.request.changed_slot {
            for s in &slots {
                if let Some(vi) = self.canonical_vdb_idx_for_slot(cpn, s)
                    && let Some(new_slot) = self.changed_main_slot_for_vdb(vi)
                {
                    superseded_slots.insert(s.clone());
                    changed_slot_targets.insert(new_slot);
                }
            }
        }

        struct SlotRank {
            is_superseded: bool,
            is_changed_target: bool,
            has_viable: bool,
            has_vdb: bool,
            max_viable_ver: Option<mortis_pms::Version>,
            max_any_ver: Option<mortis_pms::Version>,
            slot: String,
        }

        let mut ranked: Vec<SlotRank> = slots
            .into_iter()
            .map(|slot| {
                let vdb_ver = self
                    .canonical_vdb_idx_for_slot(cpn, &slot)
                    .map(|vi| self.cached_vdb_meta(vi).cpv.version.clone());
                let has_vdb = vdb_ver.is_some();
                let visible_non_vdb_max = self
                    .visible_repo_candidates(cpn, Some(&slot))
                    .chain(self.visible_binpkg_candidates(cpn, Some(&slot)))
                    .map(|(_, m)| m.cpv.version.clone())
                    .max();
                let has_viable =
                    visible_non_vdb_max.is_some() || (has_vdb && !self.request.empty_tree);
                let max_viable_ver = if self.request.empty_tree {
                    visible_non_vdb_max
                } else {
                    visible_non_vdb_max.into_iter().chain(vdb_ver.clone()).max()
                };
                let max_any_ver = self
                    .data
                    .repos
                    .get(cpn)
                    .filter(|p| p.slot.slot == slot)
                    .map(|p| p.cpv.version.clone())
                    .chain(self.binpkg_indices_for_cpn(cpn).iter().filter_map(|&bi| {
                        let p = &self.data.binpkgs.packages[bi];
                        let (eff_cpv, eff_slot) =
                            effective_binpkg_cpv_slot(&self.data.config.updates, p);
                        (eff_slot.slot == slot).then_some(eff_cpv.version)
                    }))
                    .chain(vdb_ver)
                    .max();
                let is_superseded = superseded_slots.contains(&slot);
                let is_changed_target = changed_slot_targets.contains(&slot);
                SlotRank {
                    is_superseded,
                    is_changed_target,
                    has_viable,
                    has_vdb,
                    max_viable_ver,
                    max_any_ver,
                    slot,
                }
            })
            .collect();
        let prefer_installed_slot = !self.request.update && !self.request.empty_tree;
        ranked.sort_by(|a, b| {
            a.is_superseded
                .cmp(&b.is_superseded)
                .then_with(|| b.is_changed_target.cmp(&a.is_changed_target))
                .then_with(|| b.has_viable.cmp(&a.has_viable))
                .then_with(|| {
                    if prefer_installed_slot {
                        b.has_vdb.cmp(&a.has_vdb)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| b.max_viable_ver.cmp(&a.max_viable_ver))
                .then_with(|| b.max_any_ver.cmp(&a.max_any_ver))
                .then_with(|| b.slot.cmp(&a.slot))
        });
        let ordered: Vec<String> = ranked.into_iter().map(|r| r.slot).collect();
        self.state
            .borrow_mut()
            .ranked_slots_cache
            .insert(cpn.clone(), ordered.clone());
        ordered
    }

    /// Encodes a positive root target atom (`@world`/`@system`/`@profile`/CLI):
    /// for unslotted atoms under `-u`/`-e`/`-N`/`-U`/`--changed-slot`, keeps
    /// the true unslotted union as the hard requirement (allowing newer slots
    /// like `gcc:15` to be installed) while registering each active installed
    /// slot as a soft requirement so all unblocked installed slots upgrade
    /// without hard-pinning obsolete or soft-blocked slots.
    pub(super) fn encode_root_positive_atom(
        &self,
        atom: &GroundedAtom,
        reqs: &mut Vec<ConditionalRequirement>,
        soft_reqs: &mut Vec<SolvableId>,
    ) {
        let multi_slot_mode = self.request.update
            || self.request.empty_tree
            || self.request.newuse
            || self.request.changed_use
            || self.request.changed_slot;
        if multi_slot_mode && atom.slot.as_ref().and_then(SlotDep::slot).is_none() {
            let ranked = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
            let mut target_slots: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            let mut remapped_any = false;
            let mut installed_match_count = 0usize;

            for s in &ranked {
                let Some(vi) = self.canonical_vdb_idx_for_slot(&atom.cpn, s) else {
                    continue;
                };
                if !self.cached_vdb_meta(vi).matches_atom(atom) {
                    continue;
                }
                installed_match_count += 1;
                if self.request.changed_slot
                    && let Some(new_slot) = self.changed_main_slot_for_vdb(vi)
                    && self.slot_has_visible_match(&atom.cpn, &new_slot, atom)
                {
                    remapped_any = true;
                    if seen.insert(new_slot.clone()) {
                        target_slots.push(new_slot);
                    }
                    continue;
                }
                if seen.insert(s.clone()) {
                    target_slots.push(s.clone());
                }
            }

            if remapped_any && installed_match_count <= 1 && !target_slots.is_empty() {
                let mut st = self.state.borrow_mut();
                for s in target_slots {
                    let name = st.arena.intern_pkg_slot(atom.cpn.clone(), s);
                    let vs = st.arena.intern_vs(VersionSetKey::Atom {
                        name,
                        atom: atom.clone(),
                    });
                    reqs.push(ConditionalRequirement::from(Requirement::Single(vs)));
                }
                return;
            }

            if installed_match_count > 1 && !target_slots.is_empty() {
                // Hard requirement: at least one matching slot (ranked with
                // newest visible slot first under `-u`, e.g. `gcc:15`).
                let hard_req = self.encode_positive_atom(atom);
                reqs.push(ConditionalRequirement::from(hard_req));

                // Soft requirements: upgrade/rebuild every unblocked installed
                // slot without hard-pinning obsolete/blocked slots.
                let mut st = self.state.borrow_mut();
                for s in target_slots {
                    let mut slot_atom = atom.clone();
                    slot_atom.slot = Some(SlotDep::Exact(s, None));
                    let label = slot_atom.to_string();
                    let (gid, _) = st.arena.alloc_any_of(
                        None,
                        vec![(vec![BranchItem::Atom(Box::new(slot_atom))], label)],
                    );
                    if let Some(&branch_sid) = st.arena.any_of_groups[gid as usize].branches.first()
                    {
                        soft_reqs.push(branch_sid);
                    }
                }
                return;
            }
        }

        let req = self.encode_positive_atom(atom);
        reqs.push(ConditionalRequirement::from(req));
    }

    pub(super) fn encode_positive_atom(&self, atom: &GroundedAtom) -> Requirement {
        let mut slots = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
        if self.request.changed_slot && atom.slot.as_ref().and_then(SlotDep::slot).is_none() {
            let mut drop_slots: HashSet<String> = HashSet::new();
            for s in &slots {
                let in_scope = self.request.deep
                    || self
                        .root_target_slots
                        .contains(&(atom.cpn.clone(), s.clone()));
                if !in_scope {
                    continue;
                }
                if let Some(vi) = self.canonical_vdb_idx_for_slot(&atom.cpn, s)
                    && let Some(new_slot) = self.changed_main_slot_for_vdb(vi)
                    && self.slot_has_visible_match(&atom.cpn, &new_slot, atom)
                {
                    drop_slots.insert(s.clone());
                }
            }
            if !drop_slots.is_empty() && drop_slots.len() < slots.len() {
                slots.retain(|s| !drop_slots.contains(s));
            }
        }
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
                let matches_self = same_slot && om.matches_atom(atom);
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
        let vdb_idxs = self.vdb_indices_for_cpn(&atom.cpn);
        if vdb_idxs.is_empty() {
            return;
        }

        let mut protected: Vec<(Cpn, String, String)> = Vec::new();
        for &vdb_idx in vdb_idxs {
            let m = self.cached_vdb_meta(vdb_idx);
            if !m.matches_atom(atom) {
                continue;
            }
            if owner_meta
                .is_some_and(|om| om.cpv.cpn() == m.cpv.cpn() && om.slot.slot == m.slot.slot)
            {
                continue;
            }
            let reason = if let Some(set_label) =
                self.vdb_protected_set_label_for_blocker(vdb_idx, atom, owner_meta)
            {
                format!("protected by {set_label}")
            } else if atom.blocker == Blocker::Hard {
                "hard blocker cannot auto-uninstall".to_owned()
            } else if let Some(dep_reason) = self.vdb_required_by_kept_label(vdb_idx, owner_meta) {
                dep_reason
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
    /// or `Binpkg`) is matched by a reverse runtime blocker from an installed
    /// VDB package that is protected (`@world`), hard-blocking (`!!`), or
    /// required by another kept installed package — forcing SAT to upgrade or
    /// replace that VDB slot instead of failing later in Stage B.
    pub(super) fn encode_reverse_vdb_blockers(
        &self,
        owner_meta: &CandidateMeta,
        reqs: &mut Vec<ConditionalRequirement>,
    ) {
        let owner_cpn = owner_meta.cpv.cpn();
        let Some(revs) = self.vdb_reverse_blockers.get(&owner_cpn) else {
            return;
        };
        let mut protected: Vec<(Cpn, String, String)> = Vec::new();
        for rev in revs {
            let vdb_meta = self.cached_vdb_meta(rev.vdb_idx);
            let vdb_cpn = vdb_meta.cpv.cpn();
            if vdb_cpn == owner_cpn && vdb_meta.slot.slot == owner_meta.slot.slot {
                continue;
            }
            if !owner_meta.matches_atom(&rev.atom) {
                continue;
            }
            let reason = if let Some(set_label) =
                self.vdb_protected_set_label_for_blocker(rev.vdb_idx, &rev.atom, Some(owner_meta))
            {
                format!("protected by {set_label}")
            } else if rev.atom.blocker == Blocker::Hard {
                "hard blocker cannot auto-uninstall".to_owned()
            } else if let Some(dep_reason) =
                self.vdb_required_by_kept_label(rev.vdb_idx, Some(owner_meta))
            {
                dep_reason
            } else {
                continue;
            };
            protected.push((vdb_cpn, vdb_meta.slot.slot.clone(), reason));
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

    /// Returns `Some("required by installed <cpv>")` when another kept VDB
    /// package depends on `vdb_idx` at runtime (`RDEPEND`/`IDEPEND`/`PDEPEND`)
    /// and installing `owner_meta` would not itself satisfy that expression
    /// (e.g. `|| ( old-alt new-alt )`), so non-deep soft blockers pull `vdb_idx`
    /// into SAT for upgrade rather than aborting in Stage B `verify_no_kept_vdb_broken`.
    fn vdb_required_by_kept_label(
        &self,
        vdb_idx: usize,
        owner_meta: Option<&CandidateMeta>,
    ) -> Option<String> {
        let dependents = self.cached_vdb_kept_dependents(vdb_idx);
        let owner_cpn = owner_meta.map(|om| om.cpv.cpn());
        for (kept_idx, needed_exprs) in dependents {
            let kept_meta = self.cached_vdb_meta(kept_idx);
            if let (Some(om), Some(ocpn)) = (owner_meta, owner_cpn.as_ref()) {
                if kept_meta.cpv.cpn() == *ocpn && kept_meta.slot.slot == om.slot.slot {
                    continue;
                }
                if self.vdb_reverse_blockers.get(ocpn).is_some_and(|revs| {
                    revs.iter()
                        .any(|r| r.vdb_idx == kept_idx && om.matches_atom(&r.atom))
                }) {
                    continue;
                }
            }
            if needed_exprs
                .iter()
                .any(|g| !self.is_expr_satisfied_with_swap(g, vdb_idx, owner_meta))
            {
                return Some(format!(
                    "required by installed {}",
                    self.data.vdb.packages[kept_idx].cpv
                ));
            }
        }
        None
    }

    fn cached_vdb_kept_dependents(&self, vdb_idx: usize) -> Vec<(usize, Vec<GroundedExpr>)> {
        if let Some(cached) = self.state.borrow().vdb_kept_dependents_cache.get(&vdb_idx) {
            return cached.clone();
        }
        let target_meta = self.cached_vdb_meta(vdb_idx);
        let target_cpn = target_meta.cpv.cpn();
        let target_raw_pkg = self.data.vdb.packages[vdb_idx].cpn.package.as_str();
        let target_eff_pkg = target_cpn.package.as_str();
        let updates = &self.data.config.updates;

        let mut dependents = Vec::new();
        for (kept_idx, kept) in self.data.vdb.packages.iter().enumerate() {
            if kept_idx == vdb_idx {
                continue;
            }
            let kept_meta = self.cached_vdb_meta(kept_idx);
            if kept_meta.cpv.cpn() == target_cpn && kept_meta.slot.slot == target_meta.slot.slot {
                continue;
            }
            let live_sub = self.dynamic_vdb_deps(kept);
            let (rdepend, idepend, pdepend) = match &live_sub {
                Some(sub) => (
                    sub.rdepend.as_str(),
                    sub.idepend.as_str(),
                    sub.pdepend.as_str(),
                ),
                None => (
                    kept.rdepend.as_str(),
                    kept.idepend.as_str(),
                    kept.pdepend.as_str(),
                ),
            };
            let mentions = [rdepend, idepend, pdepend]
                .iter()
                .any(|raw| raw.contains(target_eff_pkg) || raw.contains(target_raw_pkg));
            if !mentions {
                continue;
            }
            let mut needed_exprs = Vec::new();
            for raw in [rdepend, idepend, pdepend] {
                if raw.trim().is_empty() {
                    continue;
                }
                let Ok(mut expr) = parse_dep_expr(raw) else {
                    continue;
                };
                rewrite_dep_expr(updates, &mut expr);
                let grounded = ground_dep_expr(&expr, &kept_meta.eff_use.enabled);
                for g in grounded {
                    if self.is_expr_satisfied_in_vdb(&g)
                        && !self.is_expr_satisfied_with_swap(&g, vdb_idx, None)
                    {
                        needed_exprs.push(g);
                    }
                }
            }
            if !needed_exprs.is_empty() {
                dependents.push((kept_idx, needed_exprs));
            }
        }
        self.state
            .borrow_mut()
            .vdb_kept_dependents_cache
            .insert(vdb_idx, dependents.clone());
        dependents
    }

    fn is_expr_satisfied_with_swap(
        &self,
        expr: &GroundedExpr,
        excluded_vdb_idx: usize,
        added_owner: Option<&CandidateMeta>,
    ) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => {
                if atom.blocker.is_blocker() || self.is_grounded_provided(atom) {
                    return true;
                }
                if added_owner.is_some_and(|om| om.matches_atom(atom)) {
                    return true;
                }
                self.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
                    vi != excluded_vdb_idx && self.cached_vdb_meta(vi).matches_atom(atom)
                })
            }
            GroundedExpr::AllOf(v) => v
                .iter()
                .all(|e| self.is_expr_satisfied_with_swap(e, excluded_vdb_idx, added_owner)),
            GroundedExpr::AnyOf(v) => v
                .iter()
                .any(|e| self.is_expr_satisfied_with_swap(e, excluded_vdb_idx, added_owner)),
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
                    if let Some(group_name) = self.intern_any_of_group(owner_sid, branches) {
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

    fn intern_any_of_group(
        &self,
        owner_sid: SolvableId,
        branches: &[GroundedExpr],
    ) -> Option<NameId> {
        let mut built: Vec<(Vec<BranchItem>, String)> = Vec::new();
        for branch in branches {
            let mut items = Vec::new();
            let mut labels = Vec::new();
            self.collect_branch_items(owner_sid, branch, &mut items, &mut labels);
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
        let (_, name) = self
            .state
            .borrow_mut()
            .arena
            .alloc_any_of(Some(owner_sid), built);
        Some(name)
    }

    /// Like [`Self::vdb_protected_set_label`], but exempts an obsolete slot of
    /// an unslotted `@world`/`@system` entry when another unblocked installed
    /// slot (or `owner_meta` itself) already satisfies every matching protected
    /// atom.
    fn vdb_protected_set_label_for_blocker(
        &self,
        vdb_idx: usize,
        blocker_atom: &GroundedAtom,
        owner_meta: Option<&CandidateMeta>,
    ) -> Option<String> {
        let m = self.cached_vdb_meta(vdb_idx);
        let eff_cpn = m.cpv.cpn();
        let mut others: Vec<std::rc::Rc<CandidateMeta>> = Vec::new();
        for &other_vi in self.vdb_indices_for_cpn(&eff_cpn) {
            if other_vi == vdb_idx {
                continue;
            }
            let om = self.cached_vdb_meta(other_vi);
            if om.slot.slot != m.slot.slot && !om.matches_atom(blocker_atom) {
                others.push(om);
            }
        }
        let owner_extra = owner_meta.filter(|om| {
            om.cpv.cpn() == eff_cpn && om.slot.slot != m.slot.slot && !om.matches_atom(blocker_atom)
        });
        let iter = others
            .iter()
            .map(|om| (&om.cpv, &om.slot, om.repo_opt()))
            .chain(
                owner_extra
                    .into_iter()
                    .map(|om| (&om.cpv, &om.slot, om.repo_opt())),
            );
        self.world
            .protected_set_label_unless_superseded(&m.cpv, &m.slot, m.repo_opt(), iter)
    }

    fn collect_branch_items(
        &self,
        owner_sid: SolvableId,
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
                    self.collect_branch_items(owner_sid, e, items, labels);
                }
            }
            GroundedExpr::AnyOf(sub) => {
                if let Some(sub_name) = self.intern_any_of_group(owner_sid, sub) {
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

    /// Recursively checks whether a grounded dependency expression is currently
    /// satisfied in `self.data.vdb` alone (never falling back to `data.repos`).
    pub(super) fn is_expr_satisfied_in_vdb(&self, expr: &GroundedExpr) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => {
                if atom.blocker.is_blocker() || self.is_grounded_provided(atom) {
                    return true;
                }
                self.has_matching_vdb(atom, false)
            }
            GroundedExpr::AllOf(v) => v.iter().all(|e| self.is_expr_satisfied_in_vdb(e)),
            GroundedExpr::AnyOf(v) => v.iter().any(|e| self.is_expr_satisfied_in_vdb(e)),
        }
    }

    /// Filters VDB expressions down to those currently satisfied in VDB alone
    /// (used for non-deep kept-VDB reverse-dependency expansion).
    pub(crate) fn filter_vdb_satisfied_exprs(&self, exprs: &[GroundedExpr]) -> Vec<GroundedExpr> {
        let mut out = Vec::new();
        for expr in exprs {
            match expr {
                GroundedExpr::AllOf(inner) => out.extend(self.filter_vdb_satisfied_exprs(inner)),
                _ if self.is_expr_satisfied_in_vdb(expr) => out.push(expr.clone()),
                _ => {}
            }
        }
        out
    }

    /// Returns `true` if positive `atom` can be satisfied by `package.provided`,
    /// an installed VDB package (unless `--emptytree`), a visible binpkg, or a
    /// visible repo ebuild. Records uncached overlay hits for Stage 2 hydration.
    pub(super) fn is_atom_satisfiable_for_bdep(&self, atom: &GroundedAtom) -> bool {
        if self.is_grounded_provided(atom) {
            return true;
        }
        self.record_missed_uncached(&atom.cpn);
        self.has_matching_vdb(atom, self.request.empty_tree)
            || self
                .visible_binpkg_candidates(&atom.cpn, None)
                .any(|(_, m)| m.matches_atom(atom))
            || self
                .visible_repo_candidates(&atom.cpn, None)
                .any(|(_, m)| m.matches_atom(atom))
    }

    /// Filters optional build-time (`DEPEND`/`BDEPEND`) expressions of an
    /// installed VDB package (Portage `depgraph.py:4211,4292,4302,4546`):
    /// ignores build-time blockers, keeps atoms and `AnyOf` branches satisfiable
    /// in VDB/binpkgs/repos, and drops unresolvable historical build deps.
    pub(crate) fn filter_satisfiable_bdep_exprs(
        &self,
        exprs: &[GroundedExpr],
    ) -> Vec<GroundedExpr> {
        let mut out = Vec::new();
        for expr in exprs {
            match expr {
                GroundedExpr::AllOf(inner) => out.extend(self.filter_satisfiable_bdep_exprs(inner)),
                _ => out.extend(self.filter_satisfiable_bdep_branch(expr)),
            }
        }
        out
    }

    fn filter_satisfiable_bdep_branch(&self, expr: &GroundedExpr) -> Option<GroundedExpr> {
        match expr {
            GroundedExpr::Atom(a) => (!a.blocker.is_blocker()
                && self.is_atom_satisfiable_for_bdep(a))
            .then(|| expr.clone()),
            GroundedExpr::AllOf(inner) => {
                let mut kept = Vec::with_capacity(inner.len());
                for item in inner {
                    if !is_blocker_only(item) {
                        kept.push(self.filter_satisfiable_bdep_branch(item)?);
                    }
                }
                match kept.len() {
                    0 => None,
                    1 => kept.pop(),
                    _ => Some(GroundedExpr::AllOf(kept)),
                }
            }
            GroundedExpr::AnyOf(branches) => {
                let mut kept: Vec<_> = branches
                    .iter()
                    .filter_map(|b| self.filter_satisfiable_bdep_branch(b))
                    .collect();
                match kept.len() {
                    0 => None,
                    1 => kept.pop(),
                    _ => Some(GroundedExpr::AnyOf(kept)),
                }
            }
        }
    }
}

fn is_blocker_only(expr: &GroundedExpr) -> bool {
    match expr {
        GroundedExpr::Atom(a) => a.blocker.is_blocker(),
        GroundedExpr::AllOf(v) | GroundedExpr::AnyOf(v) => {
            !v.is_empty() && v.iter().all(is_blocker_only)
        }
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

/// Collects unconditional runtime blocker atoms (`RDEPEND`/`IDEPEND`/`PDEPEND`)
/// declared by installed VDB packages, indexed by the blocked `Cpn`.
pub(super) fn collect_vdb_reverse_blockers(
    data: &SolverData,
    evaluator: &UseEvaluator,
    dynamic_deps: bool,
) -> HashMap<Cpn, Vec<VdbReverseBlocker>> {
    let mut by_cpn: HashMap<Cpn, Vec<VdbReverseBlocker>> = HashMap::new();
    let profile_iuse = evaluator.profile_iuse_effective();
    let updates = &data.config.updates;

    for (vdb_idx, vdb) in data.vdb.packages.iter().enumerate() {
        let has_vdb_bang =
            vdb.rdepend.contains('!') || vdb.idepend.contains('!') || vdb.pdepend.contains('!');
        let live_sub = if dynamic_deps {
            let (eff_cpv, _) = effective_vdb_cpv_slot(updates, vdb);
            data.repos
                .find(
                    &eff_cpv,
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
            if let Ok(mut expr) = parse_dep_expr(raw) {
                rewrite_dep_expr(updates, &mut expr);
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
