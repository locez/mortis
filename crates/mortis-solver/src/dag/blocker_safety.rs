//! Defense-in-depth Stage B safety gates for blocker-induced uninstalls:
//! refuses to auto-uninstall `@system`/`@profile`/`@world_sets`/`@selected`
//! packages, refuses to auto-uninstall hard-blocked (`!!`) packages, and
//! verifies that soft-blocker orphan uninstalls never break kept installed
//! runtime dependencies.

use std::collections::{BTreeSet, HashMap};

use mortis_plan::{BlockerKind, ConflictReason, ConflictReport};
use mortis_pms::{Cpn, Cpv, Slot, parse_dep_expr};
use resolvo::SolvableId;

use super::{ActionNode, vdb_effective_iuse};
use crate::intern::SolvableEntry;
use crate::model::{GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::provider::{CandidateMeta, PortageProvider};
use crate::updates::rewrite_dep_expr;

/// Defense-in-depth safety gate before emitting `ActionKind::Uninstall` for an
/// unreplaced installed VDB package:
/// 1. Refuses to auto-uninstall any package in `@system`, `@profile`,
///    `@world_sets`, or `@selected` (`@world`) unless another surviving or
///    planned slot satisfies every matching protected atom.
/// 2. Refuses to auto-uninstall any package matched by a hard (`!!`) blocker.
pub(super) fn validate_blocker_uninstall(
    provider: &PortageProvider<'_>,
    vdb_idx: usize,
    owner_cpv: &str,
    atom: &GroundedAtom,
    bkind: BlockerKind,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
    uninstall_by_vdb: &HashMap<usize, usize>,
) -> Result<(), Box<ConflictReport>> {
    let data = provider.universe();
    let vdb = &data.vdb.packages[vdb_idx];
    let (eff_cpv, eff_slot) = provider.updates().effective_vdb_cpv_slot(vdb);
    let eff_cpn = eff_cpv.cpn();

    let mut survivors: Vec<(Cpv, Slot, Option<String>)> = Vec::new();
    for ((cpn, slot), (_, _, meta)) in solved_by_slot {
        if *cpn == eff_cpn && *slot != eff_slot.slot {
            survivors.push((
                meta.cpv.clone(),
                meta.slot.clone(),
                meta.repo_opt().map(str::to_owned),
            ));
        }
    }
    for &other_vi in provider.vdb_indices_for_cpn(&eff_cpn) {
        if other_vi == vdb_idx || uninstall_by_vdb.contains_key(&other_vi) {
            continue;
        }
        let other = &data.vdb.packages[other_vi];
        let (ocpv, oslot) = provider.updates().effective_vdb_cpv_slot(other);
        if oslot.slot == eff_slot.slot
            || solved_by_slot.contains_key(&(ocpv.cpn(), oslot.slot.clone()))
        {
            continue;
        }
        let other_iuse = vdb_effective_iuse(provider, other);
        let orepo = (!other.repo.is_empty()).then_some(other.repo.as_str());
        if atom.matches_full(&ocpv, &oslot, orepo, &other_iuse, &other.use_enabled) {
            continue;
        }
        survivors.push((ocpv, oslot, orepo.map(str::to_owned)));
    }

    let protected_label = provider.world().protected_set_label_unless_superseded(
        &eff_cpv,
        &eff_slot,
        (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
        survivors.iter().map(|(c, s, r)| (c, s, r.as_deref())),
    );
    if let Some(set_label) = protected_label {
        return Err(Box::new(ConflictReport {
            reason: ConflictReason::Blocker,
            summary: format!(
                "blocker conflict: {atom} blocks installed {} ({set_label})",
                vdb.cpv
            ),
            explanation: format!(
                "{owner_cpv} declares blocker {atom}, which conflicts with installed {} protected by {set_label}",
                vdb.cpv
            ),
            hints: vec![format!(
                "Refusing to auto-uninstall {} because it belongs to {set_label}",
                vdb.cpv
            )],
            config_fixes: Vec::new(),
            config_changes: Vec::new(),
            has_unfixable_conjunctive: true,
            withheld_license_conflict: false,
            license_alternatives: Vec::new(),
        }));
    }
    if bkind == BlockerKind::Hard {
        return Err(Box::new(ConflictReport {
            reason: ConflictReason::Blocker,
            summary: format!(
                "blocker conflict: hard blocker {atom} conflicts with installed {}",
                vdb.cpv
            ),
            explanation: format!(
                "{owner_cpv} declares hard blocker {atom}, which cannot auto-uninstall installed {}",
                vdb.cpv
            ),
            hints: vec![format!(
                "Unmerge {} manually or upgrade it to an unblocked version before installing {owner_cpv}",
                vdb.cpv
            )],
            config_fixes: Vec::new(),
            config_changes: Vec::new(),
            has_unfixable_conjunctive: true,
            withheld_license_conflict: false,
            license_alternatives: Vec::new(),
        }));
    }
    Ok(())
}

/// Verifies that soft-blocker auto-uninstalls do not break active runtime
/// dependencies (`RDEPEND`/`IDEPEND`/`PDEPEND`) of any kept installed package.
pub(super) fn verify_no_kept_vdb_broken(
    provider: &PortageProvider<'_>,
    merge_nodes: &[ActionNode],
    slot_to_node: &HashMap<(Cpn, String), usize>,
    uninstall_by_vdb: &HashMap<usize, usize>,
    uninstall_causes: &HashMap<usize, (String, GroundedAtom)>,
) -> Result<(), Box<ConflictReport>> {
    let data = provider.universe();
    let uninstalled_pkg_names: Vec<String> = {
        let mut names = BTreeSet::new();
        for &vi in uninstall_by_vdb.keys() {
            let p = &data.vdb.packages[vi];
            let (eff_cpv, _) = provider.updates().effective_vdb_cpv_slot(p);
            names.insert(p.cpn.package.clone());
            for alias in provider.updates().reverse_move_aliases(&eff_cpv.cpn()) {
                names.insert(alias.package);
            }
        }
        names.into_iter().collect()
    };

    let cross_root = provider.is_cross_root();
    for (kept_idx, kept) in data.vdb.packages.iter().enumerate() {
        let (eff_kept_cpv, eff_kept_slot) = provider.updates().effective_vdb_cpv_slot(kept);
        if uninstall_by_vdb.contains_key(&kept_idx)
            || slot_to_node.contains_key(&(eff_kept_cpv.cpn(), eff_kept_slot.slot))
        {
            continue;
        }
        let live_sub = provider.dynamic_vdb_deps(kept_idx);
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
        let idep = if cross_root { "" } else { idepend };
        let kept_repo = (!kept.repo.is_empty()).then_some(kept.repo.as_str());
        let kept_updates = provider.updates().for_repo(kept_repo);
        let mentions_any = uninstalled_pkg_names.iter().any(|pkg| {
            [rdepend, idep, pdepend]
                .iter()
                .any(|raw| raw.contains(pkg.as_str()))
        });
        if !mentions_any {
            continue;
        }
        let eff_iuse = vdb_effective_iuse(provider, kept);
        let enabled: BTreeSet<String> = kept
            .use_enabled
            .iter()
            .filter(|f| eff_iuse.contains(*f))
            .cloned()
            .collect();
        for raw in [rdepend, idep, pdepend] {
            if raw.trim().is_empty() {
                continue;
            }
            let Ok(mut expr) = parse_dep_expr(raw) else {
                continue;
            };
            rewrite_dep_expr(kept_updates, &mut expr);
            let grounded = ground_dep_expr(&expr, &enabled);
            for g in &grounded {
                if expr_needs_uninstalled_vdb(
                    provider,
                    g,
                    merge_nodes,
                    slot_to_node,
                    uninstall_by_vdb,
                ) && let Some(broken_vi) =
                    find_uninstalled_vdb_in_expr(provider, g, uninstall_by_vdb)
                {
                    let broken = &data.vdb.packages[broken_vi];
                    let (owner_cpv, atom) = &uninstall_causes[&broken_vi];
                    return Err(Box::new(ConflictReport {
                        reason: ConflictReason::Blocker,
                        summary: format!(
                            "blocker conflict: {atom} would break installed {}",
                            kept.cpv
                        ),
                        explanation: format!(
                            "{owner_cpv} declares blocker {atom}, but installed {} is required by kept package {}",
                            broken.cpv, kept.cpv
                        ),
                        hints: vec![format!(
                            "Refusing to auto-uninstall {} because {} depends on it",
                            broken.cpv, kept.cpv
                        )],
                        config_fixes: Vec::new(),
                        config_changes: Vec::new(),
                        has_unfixable_conjunctive: true,
                        withheld_license_conflict: false,
                        license_alternatives: Vec::new(),
                    }));
                }
            }
        }
    }
    Ok(())
}

fn expr_needs_uninstalled_vdb(
    provider: &PortageProvider<'_>,
    expr: &GroundedExpr,
    merge_nodes: &[ActionNode],
    slot_to_node: &HashMap<(Cpn, String), usize>,
    uninstall_by_vdb: &HashMap<usize, usize>,
) -> bool {
    let sat_now = expr_satisfied_post_plan(provider, expr, merge_nodes, slot_to_node, None);
    let sat_after = expr_satisfied_post_plan(
        provider,
        expr,
        merge_nodes,
        slot_to_node,
        Some(uninstall_by_vdb),
    );
    sat_now && !sat_after
}

fn expr_satisfied_post_plan(
    provider: &PortageProvider<'_>,
    expr: &GroundedExpr,
    merge_nodes: &[ActionNode],
    slot_to_node: &HashMap<(Cpn, String), usize>,
    excluded_vdb: Option<&HashMap<usize, usize>>,
) -> bool {
    match expr {
        GroundedExpr::Atom(atom) => {
            if atom.blocker.is_blocker() || provider.is_grounded_provided(atom) {
                return true;
            }
            if merge_nodes.iter().any(|n| {
                n.cpn == atom.cpn
                    && atom.matches_full(
                        &n.cpv,
                        &n.slot,
                        (!n.repo.is_empty()).then_some(n.repo.as_str()),
                        &n.iuse_effective,
                        &n.eff_use,
                    )
            }) {
                return true;
            }
            let data = provider.universe();
            let idxs = provider.vdb_indices_for_cpn(&atom.cpn);
            idxs.iter().any(|&vi| {
                if excluded_vdb.is_some_and(|ex| ex.contains_key(&vi)) {
                    return false;
                }
                let v = &data.vdb.packages[vi];
                let (eff_cpv, eff_slot) = provider.updates().effective_vdb_cpv_slot(v);
                if slot_to_node.contains_key(&(eff_cpv.cpn(), eff_slot.slot.clone())) {
                    return false;
                }
                let eff_iuse = vdb_effective_iuse(provider, v);
                atom.matches_full(
                    &eff_cpv,
                    &eff_slot,
                    (!v.repo.is_empty()).then_some(v.repo.as_str()),
                    &eff_iuse,
                    &v.use_enabled,
                )
            })
        }
        GroundedExpr::AllOf(v) => v.iter().all(|e| {
            expr_satisfied_post_plan(provider, e, merge_nodes, slot_to_node, excluded_vdb)
        }),
        GroundedExpr::AnyOf(v) => v.iter().any(|e| {
            expr_satisfied_post_plan(provider, e, merge_nodes, slot_to_node, excluded_vdb)
        }),
    }
}

fn find_uninstalled_vdb_in_expr(
    provider: &PortageProvider<'_>,
    expr: &GroundedExpr,
    uninstall_by_vdb: &HashMap<usize, usize>,
) -> Option<usize> {
    match expr {
        GroundedExpr::Atom(atom) => {
            if atom.blocker.is_blocker() {
                return None;
            }
            let data = provider.universe();
            provider
                .vdb_indices_for_cpn(&atom.cpn)
                .iter()
                .copied()
                .find(|&vi| {
                    if !uninstall_by_vdb.contains_key(&vi) {
                        return false;
                    }
                    let v = &data.vdb.packages[vi];
                    let (eff_cpv, eff_slot) = provider.updates().effective_vdb_cpv_slot(v);
                    let eff_iuse = vdb_effective_iuse(provider, v);
                    atom.matches_full(
                        &eff_cpv,
                        &eff_slot,
                        (!v.repo.is_empty()).then_some(v.repo.as_str()),
                        &eff_iuse,
                        &v.use_enabled,
                    )
                })
        }
        GroundedExpr::AllOf(v) | GroundedExpr::AnyOf(v) => v
            .iter()
            .find_map(|e| find_uninstalled_vdb_in_expr(provider, e, uninstall_by_vdb)),
    }
}
