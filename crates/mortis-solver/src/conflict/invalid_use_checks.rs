//! Kept-VDB holdback and direct-dependency / blocker eligibility checks for
//! Layer-4B D1 (`SOLVE-07`, split from `conflict/invalid_use.rs`).

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use mortis_pms::{Blocker, Cpn, SlotDep, parse_dep_expr};
use resolvo::SolvableId;

use crate::model::{
    DepClass, GroundedAtom, GroundedExpr, ground_dep_expr, ground_dep_expr_for_eapi,
};
use crate::policy::routing::{
    DepRouteCtx, DepRouting, SolvableKind, parse_eapi_num, route_dep_class,
};
use crate::provider::{CandidateMeta, PortageProvider};
use crate::updates::rewrite_dep_expr;

pub(super) fn has_kept_vdb_holdback(
    provider: &PortageProvider<'_>,
    cur_meta: &CandidateMeta,
    h_post_meta: &CandidateMeta,
    selected_by_slot: &HashMap<(Cpn, String), (SolvableId, Rc<CandidateMeta>)>,
    resolved_deps: &HashMap<SolvableId, Vec<(DepClass, GroundedAtom)>>,
) -> bool {
    let cpn = h_post_meta.cpv.cpn();
    let slot = h_post_meta.slot.slot.as_str();

    // (a) Kept-VDB bound `:=` sub-slot holdbacks (e.g. orphaned, excluded, or
    //     non-rebuildable VDB consumer binding `cur_meta`'s sub-slot). Track
    //     consumers whose repo/binpkg replacement IS verified to accept
    //     `h_post_meta` so Part (b) does not falsely reject rebuildable `:=`
    //     consumers on sub-slot-bumped libraries (`PROJ-02`, `SOLVE-07`).
    let mut rebuildable_subslot_vdbs: HashSet<usize> = HashSet::new();
    if h_post_meta.slot.effective_subslot() != cur_meta.slot.effective_subslot() {
        let mut hypothetical_subslots: HashMap<(Cpn, String), String> = selected_by_slot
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
            if selected_by_slot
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

    // (b) Kept VDB packages whose runtime deps were not already expanded in
    //     `resolved_deps` and would be broken by replacing `cur_meta` with
    //     `h_post_meta` (checking full version, slot, USE-deps, blockers, and
    //     `AnyOf` disjunctions, exempting ONLY bound `:=` sub-slot bumps on
    //     consumers verified rebuildable onto `h_post_meta` in Part (a)).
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
        if let Some((osid, om)) = selected_by_slot.get(&vkey)
            && (!om.is_vdb || resolved_deps.contains_key(osid))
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
        let can_rebuild_subslot = rebuildable_subslot_vdbs.contains(&vdb_idx);
        for raw in [rdepend, idep, pdepend] {
            if !pkg_names.iter().any(|p| raw.contains(p.as_str())) {
                continue;
            }
            let Ok(mut expr) = parse_dep_expr(raw) else {
                continue;
            };
            rewrite_dep_expr(vdb_updates, &mut expr);
            let grounded = ground_dep_expr(&expr, &vm.eff_use.enabled);
            if exprs_broken_by_upgrade(
                provider,
                &grounded,
                &cpn,
                slot,
                cur_meta,
                h_post_meta,
                can_rebuild_subslot,
                selected_by_slot,
            ) {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn exprs_broken_by_upgrade(
    provider: &PortageProvider<'_>,
    exprs: &[GroundedExpr],
    cpn: &Cpn,
    slot: &str,
    cur_meta: &CandidateMeta,
    h_post_meta: &CandidateMeta,
    can_rebuild_subslot: bool,
    selected_by_slot: &HashMap<(Cpn, String), (SolvableId, Rc<CandidateMeta>)>,
) -> bool {
    for expr in exprs {
        match expr {
            GroundedExpr::AllOf(v) => {
                if exprs_broken_by_upgrade(
                    provider,
                    v,
                    cpn,
                    slot,
                    cur_meta,
                    h_post_meta,
                    can_rebuild_subslot,
                    selected_by_slot,
                ) {
                    return true;
                }
            }
            GroundedExpr::Atom(atom) if atom.cpn == *cpn => {
                if atom.blocker.is_blocker() {
                    if h_post_meta.matches_atom(atom) {
                        return true;
                    }
                } else if cur_meta.matches_atom(atom)
                    && !atom_accepts_upgrade(atom, slot, h_post_meta, can_rebuild_subslot)
                {
                    return true;
                }
            }
            GroundedExpr::AnyOf(branches) => {
                let sat_before = branches.iter().any(|b| {
                    expr_satisfied_with_slot_meta(
                        provider,
                        b,
                        cpn,
                        slot,
                        cur_meta,
                        false,
                        selected_by_slot,
                    )
                });
                let sat_after = branches.iter().any(|b| {
                    expr_satisfied_with_slot_meta(
                        provider,
                        b,
                        cpn,
                        slot,
                        h_post_meta,
                        can_rebuild_subslot,
                        selected_by_slot,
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

fn expr_satisfied_with_slot_meta(
    provider: &PortageProvider<'_>,
    expr: &GroundedExpr,
    target_cpn: &Cpn,
    target_slot: &str,
    slot_meta: &CandidateMeta,
    can_rebuild_subslot: bool,
    selected_by_slot: &HashMap<(Cpn, String), (SolvableId, Rc<CandidateMeta>)>,
) -> bool {
    match expr {
        GroundedExpr::Atom(atom) => {
            if provider.is_grounded_provided(atom) {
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
            if selected_by_slot.iter().any(|((cpn, s), (_, m))| {
                *cpn == atom.cpn
                    && !(*cpn == *target_cpn && s == target_slot)
                    && m.matches_atom(atom)
            }) {
                return true;
            }
            provider.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
                let vm = provider.cached_vdb_meta(vi);
                let vkey = (vm.cpv.cpn(), vm.slot.slot.clone());
                !(vkey.0 == *target_cpn && vkey.1 == target_slot)
                    && !selected_by_slot.contains_key(&vkey)
                    && vm.matches_atom(atom)
            })
        }
        GroundedExpr::AllOf(v) => v.iter().all(|e| {
            expr_satisfied_with_slot_meta(
                provider,
                e,
                target_cpn,
                target_slot,
                slot_meta,
                can_rebuild_subslot,
                selected_by_slot,
            )
        }),
        GroundedExpr::AnyOf(v) => v.iter().any(|e| {
            expr_satisfied_with_slot_meta(
                provider,
                e,
                target_cpn,
                target_slot,
                slot_meta,
                can_rebuild_subslot,
                selected_by_slot,
            )
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn direct_deps_and_blockers_ok(
    provider: &PortageProvider<'_>,
    repo_idx: usize,
    cur_sid: SolvableId,
    h_post_meta: &CandidateMeta,
    selected_by_slot: &HashMap<(Cpn, String), (SolvableId, Rc<CandidateMeta>)>,
    selected_by_cpn: &HashMap<Cpn, Vec<(SolvableId, Rc<CandidateMeta>)>>,
    active_pos_atoms: &[(Option<SolvableId>, String, GroundedAtom)],
) -> bool {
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
                    Some(broot) => {
                        broot.first_unsatisfied(&grounded, provider.updates(), provider.evaluator())
                    }
                    None => grounded.first().map(crate::model::format_grounded_expr),
                };
                if missing.is_some() {
                    return false;
                }
            }
            DepRouting::FullRequire
                if !grounded.iter().all(|g| {
                    grounded_dep_satisfiable(
                        provider,
                        g,
                        cur_sid,
                        h_post_meta,
                        selected_by_slot,
                        selected_by_cpn,
                        active_pos_atoms,
                    )
                }) =>
            {
                return false;
            }
            _ => {}
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn grounded_dep_satisfiable(
    provider: &PortageProvider<'_>,
    expr: &GroundedExpr,
    cur_sid: SolvableId,
    h_post_meta: &CandidateMeta,
    selected_by_slot: &HashMap<(Cpn, String), (SolvableId, Rc<CandidateMeta>)>,
    selected_by_cpn: &HashMap<Cpn, Vec<(SolvableId, Rc<CandidateMeta>)>>,
    active_pos_atoms: &[(Option<SolvableId>, String, GroundedAtom)],
) -> bool {
    match expr {
        GroundedExpr::AllOf(v) => v.iter().all(|e| {
            grounded_dep_satisfiable(
                provider,
                e,
                cur_sid,
                h_post_meta,
                selected_by_slot,
                selected_by_cpn,
                active_pos_atoms,
            )
        }),
        GroundedExpr::AnyOf(branches) => branches.iter().any(|b| {
            grounded_dep_satisfiable(
                provider,
                b,
                cur_sid,
                h_post_meta,
                selected_by_slot,
                selected_by_cpn,
                active_pos_atoms,
            )
        }),
        GroundedExpr::Atom(atom) => {
            if provider.is_grounded_provided(atom) {
                return true;
            }
            if atom.blocker.is_blocker() {
                return !forward_blocker_conflicts(
                    provider,
                    atom,
                    cur_sid,
                    h_post_meta,
                    selected_by_cpn,
                );
            }
            if atom.cpn == h_post_meta.cpv.cpn() && atom.matches_slot(&h_post_meta.slot) {
                return h_post_meta.matches_atom(atom);
            }
            if selected_by_cpn
                .get(&atom.cpn)
                .is_some_and(|list| list.iter().any(|(_, m)| m.matches_atom(atom)))
            {
                return true;
            }
            let single_target_slot = atom
                .slot
                .as_ref()
                .and_then(SlotDep::slot)
                .map(str::to_owned)
                .or_else(|| {
                    provider
                        .known_slots
                        .get(&atom.cpn)
                        .filter(|s| s.len() == 1)
                        .map(|s| s[0].clone())
                });
            let sibling_slot_atoms: Vec<&GroundedAtom> = single_target_slot
                .as_ref()
                .and_then(|s| selected_by_slot.get(&(atom.cpn.clone(), s.clone())))
                .map(|(sel_sid, sel_meta)| {
                    active_pos_atoms
                        .iter()
                        .filter(|(psid, _, a)| {
                            *psid != Some(cur_sid)
                                && *psid != Some(*sel_sid)
                                && a.cpn == atom.cpn
                                && sel_meta.matches_atom(a)
                        })
                        .map(|(_, _, a)| a)
                        .collect()
                })
                .unwrap_or_default();
            let slot_filter = single_target_slot.as_deref();
            let compatible = |m: &CandidateMeta| {
                m.matches_atom(atom) && sibling_slot_atoms.iter().all(|sa| m.matches_atom(sa))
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
    provider: &PortageProvider<'_>,
    atom: &GroundedAtom,
    cur_sid: SolvableId,
    h_post_meta: &CandidateMeta,
    selected_by_cpn: &HashMap<Cpn, Vec<(SolvableId, Rc<CandidateMeta>)>>,
) -> bool {
    let h_cpn = h_post_meta.cpv.cpn();
    if let Some(list) = selected_by_cpn.get(&atom.cpn)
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
