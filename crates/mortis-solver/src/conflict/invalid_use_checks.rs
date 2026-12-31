//! Kept-VDB holdback and direct-dependency / blocker eligibility checks for
//! Layer-4B D1 (`SOLVE-07`, split from `conflict/invalid_use.rs`).

use std::collections::{HashMap, HashSet};

use mortis_pms::{Blocker, Cpn, SlotDep, parse_dep_expr};
use resolvo::SolvableId;

use super::invalid_use::InvalidUseCtx;
use crate::model::{
    DepClass, GroundedAtom, GroundedExpr, ground_dep_expr, ground_dep_expr_for_eapi,
};
use crate::policy::routing::{
    DepRouteCtx, DepRouting, SolvableKind, parse_eapi_num, route_dep_class,
};
use crate::provider::CandidateMeta;
use crate::updates::rewrite_dep_expr;

struct UpgradeTarget<'a> {
    cpn: &'a Cpn,
    slot: &'a str,
    cur_meta: &'a CandidateMeta,
    h_post_meta: &'a CandidateMeta,
    can_rebuild_subslot: bool,
}

impl InvalidUseCtx<'_> {
    /// Returns `true` if `cand` is blocked by an active blocker from another
    /// selected solvable or an unreplaced kept-VDB reverse blocker (`BLK-04`),
    /// treating `(h_post_meta.cpn, h_post_meta.slot)` as replaced by `H`.
    pub(super) fn is_blocked_by_active_or_vdb(
        &self,
        cur_sid: SolvableId,
        h_post_meta: &CandidateMeta,
        cand: &CandidateMeta,
    ) -> bool {
        let cpn = cand.cpv.cpn();
        let slot = cand.slot.slot.as_str();
        let cand_slot_sid = self
            .selected_by_slot
            .get(&(cpn.clone(), slot.to_owned()))
            .map(|(sid, _)| *sid);
        if self.active_blockers.iter().any(|(bsid, b)| {
            *bsid != cur_sid && cand_slot_sid != Some(*bsid) && cand.matches_atom(b)
        }) {
            return true;
        }
        if let Some(revs) = self.provider.vdb_reverse_blockers.get(&cpn) {
            let h_cpn = h_post_meta.cpv.cpn();
            let h_slot = h_post_meta.slot.slot.as_str();
            for rev in revs {
                let vm = self.provider.cached_vdb_meta(rev.vdb_idx);
                let vkey = (vm.cpv.cpn(), vm.slot.slot.clone());
                if vkey.0 == cpn && vkey.1 == slot {
                    continue;
                }
                let replaced = (vkey.0 == h_cpn && vkey.1 == h_slot)
                    || self
                        .selected_by_slot
                        .get(&vkey)
                        .is_some_and(|(_, m)| !m.is_vdb);
                if !replaced && cand.matches_atom(&rev.atom) {
                    return true;
                }
            }
        }
        false
    }

    pub(super) fn has_kept_vdb_holdback(
        &self,
        cur_meta: &CandidateMeta,
        h_post_meta: &CandidateMeta,
    ) -> bool {
        let provider = self.provider;
        let cpn = h_post_meta.cpv.cpn();
        let slot = h_post_meta.slot.slot.as_str();

        // (a) Kept-VDB bound `:=` sub-slot holdbacks (e.g. orphaned, excluded, or
        //     non-rebuildable VDB consumer binding `cur_meta`'s sub-slot). Track
        //     consumers whose repo/binpkg replacement IS verified to accept
        //     `h_post_meta` so Part (b) does not falsely reject rebuildable `:=`
        //     consumers on sub-slot-bumped libraries (`PROJ-02`, `SOLVE-07`).
        let mut rebuildable_subslot_vdbs: HashSet<usize> = HashSet::new();
        if h_post_meta.slot.effective_subslot() != cur_meta.slot.effective_subslot() {
            let mut hypothetical_subslots: HashMap<(Cpn, String), String> = self
                .selected_by_slot
                .iter()
                .map(|(k, (_, m))| (k.clone(), m.slot.effective_subslot().to_owned()))
                .collect();
            hypothetical_subslots.insert(
                (cpn.clone(), slot.to_owned()),
                h_post_meta.slot.effective_subslot().to_owned(),
            );
            for b in &provider.subslot_bindings {
                if !b.all_deps().any(|d| {
                    d.dep_cpn == cpn
                        && d.dep_slot == slot
                        && d.bound_subslot != h_post_meta.slot.effective_subslot()
                }) {
                    continue;
                }
                if !b.is_broken(&hypothetical_subslots) {
                    continue;
                }
                let owner_key = (b.vdb_cpn.clone(), b.vdb_slot.clone());
                if self
                    .selected_by_slot
                    .get(&owner_key)
                    .is_some_and(|(_, m)| !m.is_vdb)
                {
                    continue;
                }
                if provider.vdb_replacement_accepts_candidate(b.vdb_idx, h_post_meta) {
                    rebuildable_subslot_vdbs.insert(b.vdb_idx);
                } else {
                    return true;
                }
            }
        }

        // (b) Kept VDB packages whose runtime deps were not fully expanded in
        //     `resolved_deps` (including partially guarded kept VDBs under
        //     `--emptytree`) and would be broken by replacing `cur_meta` with
        //     `h_post_meta` (checking full version, slot, USE-deps, blockers,
        //     and `AnyOf` disjunctions, exempting ONLY bound `:=` sub-slot bumps
        //     on consumers verified rebuildable onto `h_post_meta` in Part (a)).
        let pkg_names: Vec<String> = provider
            .updates()
            .reverse_move_aliases(&cpn)
            .into_iter()
            .map(|c| c.package)
            .collect();
        let cross_root = provider.is_cross_root();
        let mut checked_vdb: HashSet<usize> = HashSet::new();
        for (vdb_idx, vdb) in provider.universe().vdb.packages.iter().enumerate() {
            let vm = provider.cached_vdb_meta(vdb_idx);
            let vkey = (vm.cpv.cpn(), vm.slot.slot.clone());
            if vkey.0 == cpn && vkey.1 == slot {
                continue;
            }
            let partial_emptytree_guard = provider.request.upgrade.empty_tree
                && provider
                    .soundness
                    .complete_graph_guard_exprs
                    .contains_key(&vdb_idx);
            if let Some((osid, om)) = self.selected_by_slot.get(&vkey)
                && (!om.is_vdb
                    || (self.resolved_deps.contains_key(osid) && !partial_emptytree_guard))
            {
                continue;
            }
            if !checked_vdb.insert(vdb_idx) {
                continue;
            }
            let live_sub = provider.dynamic_vdb_deps(vdb_idx);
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
            let idep = if cross_root { "" } else { idepend };
            let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
            let vdb_updates = provider.updates().for_repo(vdb_repo);
            let target = UpgradeTarget {
                cpn: &cpn,
                slot,
                cur_meta,
                h_post_meta,
                can_rebuild_subslot: rebuildable_subslot_vdbs.contains(&vdb_idx),
            };
            for raw in [rdepend, idep, pdepend] {
                if !pkg_names.iter().any(|p| raw.contains(p.as_str())) {
                    continue;
                }
                let Ok(mut expr) = parse_dep_expr(raw) else {
                    continue;
                };
                rewrite_dep_expr(vdb_updates, &mut expr);
                let grounded = ground_dep_expr(&expr, &vm.eff_use.enabled);
                if self.exprs_broken_by_upgrade(&grounded, &target) {
                    return true;
                }
            }
        }
        false
    }

    fn exprs_broken_by_upgrade(&self, exprs: &[GroundedExpr], target: &UpgradeTarget<'_>) -> bool {
        for expr in exprs {
            match expr {
                GroundedExpr::AllOf(v) => {
                    if self.exprs_broken_by_upgrade(v, target) {
                        return true;
                    }
                }
                GroundedExpr::Atom(atom) if atom.cpn == *target.cpn => {
                    if atom.blocker.is_blocker() {
                        if target.h_post_meta.matches_atom(atom) {
                            return true;
                        }
                    } else if target.cur_meta.matches_atom(atom)
                        && !atom_accepts_upgrade(
                            atom,
                            target.slot,
                            target.h_post_meta,
                            target.can_rebuild_subslot,
                        )
                    {
                        return true;
                    }
                }
                GroundedExpr::AnyOf(branches) => {
                    let sat_before = branches.iter().any(|b| {
                        self.expr_satisfied_with_slot_meta(
                            b,
                            target.cpn,
                            target.slot,
                            target.cur_meta,
                            false,
                        )
                    });
                    let sat_after = branches.iter().any(|b| {
                        self.expr_satisfied_with_slot_meta(
                            b,
                            target.cpn,
                            target.slot,
                            target.h_post_meta,
                            target.can_rebuild_subslot,
                        )
                    });
                    if sat_before && !sat_after {
                        return true;
                    }
                }
                GroundedExpr::Atom(_) => {}
            }
        }
        false
    }

    fn expr_satisfied_with_slot_meta(
        &self,
        expr: &GroundedExpr,
        target_cpn: &Cpn,
        target_slot: &str,
        slot_meta: &CandidateMeta,
        can_rebuild_subslot: bool,
    ) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => {
                if self.provider.is_grounded_provided(atom) {
                    return true;
                }
                if atom.blocker.is_blocker() {
                    if atom.cpn == *target_cpn && slot_meta.matches_atom(atom) {
                        return false;
                    }
                    return true;
                }
                if atom.cpn == *target_cpn
                    && atom_accepts_upgrade(atom, target_slot, slot_meta, can_rebuild_subslot)
                {
                    return true;
                }
                if self.selected_by_slot.iter().any(|((cpn, s), (_, m))| {
                    *cpn == atom.cpn
                        && !(*cpn == *target_cpn && s == target_slot)
                        && m.matches_atom(atom)
                }) {
                    return true;
                }
                self.provider
                    .vdb_indices_for_cpn(&atom.cpn)
                    .iter()
                    .any(|&vi| {
                        let vm = self.provider.cached_vdb_meta(vi);
                        let vkey = (vm.cpv.cpn(), vm.slot.slot.clone());
                        !(vkey.0 == *target_cpn && vkey.1 == target_slot)
                            && !self.selected_by_slot.contains_key(&vkey)
                            && vm.matches_atom(atom)
                    })
            }
            GroundedExpr::AllOf(v) => v.iter().all(|e| {
                self.expr_satisfied_with_slot_meta(
                    e,
                    target_cpn,
                    target_slot,
                    slot_meta,
                    can_rebuild_subslot,
                )
            }),
            GroundedExpr::AnyOf(v) => v.iter().any(|e| {
                self.expr_satisfied_with_slot_meta(
                    e,
                    target_cpn,
                    target_slot,
                    slot_meta,
                    can_rebuild_subslot,
                )
            }),
        }
    }

    pub(super) fn direct_deps_and_blockers_ok(
        &self,
        repo_idx: usize,
        cur_sid: SolvableId,
        h_post_meta: &CandidateMeta,
    ) -> bool {
        let provider = self.provider;
        let pkg = &provider.universe().repos.packages[repo_idx];
        let pkg_updates = provider.updates().for_repo(Some(pkg.repo.as_str()));
        let cross_root = provider.is_cross_root();
        let eapi_num = parse_eapi_num(&pkg.eapi);
        let enabled = &h_post_meta.eff_use.enabled;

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
            let Ok(mut expr) = parse_dep_expr(raw) else {
                return false;
            };
            rewrite_dep_expr(pkg_updates, &mut expr);
            let grounded = ground_dep_expr_for_eapi(&expr, enabled, &pkg.eapi);
            match routing {
                DepRouting::CheckHostBroot => {
                    let missing = match provider.broot() {
                        Some(broot) => broot.first_unsatisfied(
                            &grounded,
                            provider.updates(),
                            provider.evaluator(),
                        ),
                        None => grounded.first().map(crate::model::format_grounded_expr),
                    };
                    if missing.is_some() {
                        return false;
                    }
                }
                DepRouting::FullRequire
                    if !grounded
                        .iter()
                        .all(|g| self.grounded_dep_satisfiable(g, cur_sid, h_post_meta)) =>
                {
                    return false;
                }
                _ => {}
            }
        }
        true
    }

    fn grounded_dep_satisfiable(
        &self,
        expr: &GroundedExpr,
        cur_sid: SolvableId,
        h_post_meta: &CandidateMeta,
    ) -> bool {
        let provider = self.provider;
        match expr {
            GroundedExpr::AllOf(v) => v
                .iter()
                .all(|e| self.grounded_dep_satisfiable(e, cur_sid, h_post_meta)),
            GroundedExpr::AnyOf(branches) => branches
                .iter()
                .any(|b| self.grounded_dep_satisfiable(b, cur_sid, h_post_meta)),
            GroundedExpr::Atom(atom) => {
                if provider.is_grounded_provided(atom) {
                    return true;
                }
                if atom.blocker.is_blocker() {
                    return !self.forward_blocker_conflicts(atom, cur_sid, h_post_meta);
                }

                let h_cpn = h_post_meta.cpv.cpn();
                let h_slot = h_post_meta.slot.slot.as_str();
                if atom.cpn == h_cpn {
                    if h_post_meta.matches_atom(atom) {
                        return true;
                    }
                    let locks_h_slot = atom.slot.as_ref().and_then(SlotDep::slot) == Some(h_slot)
                        || provider
                            .known_slots
                            .get(&atom.cpn)
                            .is_some_and(|s| s.len() == 1);
                    if locks_h_slot {
                        return false;
                    }
                }

                if self.selected_by_cpn.get(&atom.cpn).is_some_and(|list| {
                    list.iter().any(|(osid, m)| {
                        *osid != cur_sid
                            && !(m.cpv.cpn() == h_cpn && m.slot.slot == h_slot)
                            && m.matches_atom(atom)
                    })
                }) {
                    return true;
                }

                // Collect active sibling constraints per currently selected slot
                // of `atom.cpn` so multi-slot unslotted atoms (e.g. `=bar-1.5`
                // landing in `:1`) respect sibling pins on that candidate's slot.
                let mut sibling_by_slot: HashMap<&str, Vec<&GroundedAtom>> = HashMap::new();
                if let Some(sel_list) = self.selected_by_cpn.get(&atom.cpn) {
                    for (sel_sid, sel_meta) in sel_list {
                        let atoms: Vec<&GroundedAtom> = self
                            .active_pos_atoms
                            .iter()
                            .filter(|(psid, _, a)| {
                                *psid != Some(cur_sid)
                                    && *psid != Some(*sel_sid)
                                    && a.cpn == atom.cpn
                                    && sel_meta.matches_atom(a)
                                    && (a.slot.as_ref().and_then(SlotDep::slot).is_some()
                                        || !sel_list.iter().any(|(osid, om)| {
                                            *osid != *sel_sid && om.matches_atom(a)
                                        }))
                            })
                            .map(|(_, _, a)| a)
                            .collect();
                        if !atoms.is_empty() {
                            sibling_by_slot.insert(sel_meta.slot.slot.as_str(), atoms);
                        }
                    }
                }

                let slot_filter = atom.slot.as_ref().and_then(SlotDep::slot);
                let compatible = |m: &CandidateMeta| {
                    !(m.cpv.cpn() == h_cpn && m.slot.slot == h_slot)
                        && m.matches_atom(atom)
                        && !self.is_blocked_by_active_or_vdb(cur_sid, h_post_meta, m)
                        && sibling_by_slot
                            .get(m.slot.slot.as_str())
                            .is_none_or(|sas| sas.iter().all(|sa| m.matches_atom(sa)))
                };
                let atom_has_vis_ebuild = provider.atom_has_visible_ebuild(atom);
                provider
                    .visible_repo_candidates(&atom.cpn, slot_filter)
                    .any(|(_, m)| m.required_use_failure.is_none() && compatible(&m))
                    || provider
                        .visible_binpkg_candidates_for_atom(atom, slot_filter)
                        .any(|(_, m)| {
                            (!m.binpkg_no_equiv_ebuild || !atom_has_vis_ebuild) && compatible(&m)
                        })
                    || provider.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
                        !provider.is_vdb_force_rebuilt(vi) && {
                            let vm = provider.cached_vdb_meta(vi);
                            slot_filter.is_none_or(|s| vm.slot.slot == s) && compatible(&vm)
                        }
                    })
            }
        }
    }

    fn forward_blocker_conflicts(
        &self,
        atom: &GroundedAtom,
        cur_sid: SolvableId,
        h_post_meta: &CandidateMeta,
    ) -> bool {
        let provider = self.provider;
        let h_cpn = h_post_meta.cpv.cpn();
        if let Some(list) = self.selected_by_cpn.get(&atom.cpn)
            && list.iter().any(|(osid, om)| {
                *osid != cur_sid
                    && !(om.cpv.cpn() == h_cpn && om.slot.slot == h_post_meta.slot.slot)
                    && om.matches_atom(atom)
            })
        {
            return true;
        }
        for &vi in provider.vdb_indices_for_cpn(&atom.cpn) {
            let vm = provider.cached_vdb_meta(vi);
            if vm.cpv.cpn() == h_cpn && vm.slot.slot == h_post_meta.slot.slot {
                continue;
            }
            if !vm.matches_atom(atom) {
                continue;
            }
            if atom.blocker == Blocker::Hard
                || provider
                    .vdb_protected_set_label_for_blocker(vi, atom, Some(h_post_meta))
                    .is_some()
                || provider
                    .vdb_required_by_kept_label(vi, None, Some(h_post_meta))
                    .is_some()
            {
                return true;
            }
        }
        false
    }
}

fn atom_accepts_upgrade(
    atom: &GroundedAtom,
    slot: &str,
    h_post_meta: &CandidateMeta,
    can_rebuild_subslot: bool,
) -> bool {
    if h_post_meta.matches_atom(atom) {
        return true;
    }
    if can_rebuild_subslot
        && let Some(SlotDep::SlotSubslotEqual(dep_slot, _)) = &atom.slot
        && dep_slot == slot
    {
        let mut stripped = atom.clone();
        stripped.slot = Some(SlotDep::Exact(dep_slot.clone(), None));
        return h_post_meta.matches_atom(&stripped);
    }
    false
}
