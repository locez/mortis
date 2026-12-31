//! Speculative sub-slot rebuild pruning (`SOLVE-03`), built slot-operator
//! stripping, and installed `virtual/libc` discovery split from `subslot.rs`.

use std::collections::{HashMap, HashSet};

use mortis_pms::{Cpn, DepAtom, DepExpr, SlotDep, parse_dep_expr};
use resolvo::{DenseIndex, NameId, SolvableId, VersionSetId};

use crate::intern::VersionSetKey;
use crate::model::{DepClass, GroundedAtom, GroundedExpr, ground_dep_expr_for_eapi};
use crate::policy::disposition::BeatsVdbQuery;
use crate::provider::encode::expand_chosen_branch_item;
use crate::provider::{PortageProvider, SolvableEntry};
use crate::universe::PortageUniverse;
use crate::updates::rewrite_dep_expr;

impl PortageProvider<'_> {
    /// Finds any speculative sub-slot rebuilds whose bound `:=` deps turned out
    /// satisfied in `solution` (e.g. dep held back by an orphan) and returns
    /// constraints pinning those slots back to their installed `Vdb` solvable.
    pub(in crate::provider) fn find_unneeded_speculative_rebuild_pins(
        &self,
        solution: &[SolvableId],
    ) -> Vec<VersionSetId> {
        let mut st = self.state.borrow_mut();
        let mut solved_subslots: HashMap<(Cpn, String), String> = HashMap::new();
        let mut chosen_branch: HashMap<u32, SolvableId> = HashMap::new();
        for &sid in solution {
            if let Some(m) = st.meta.get(&sid) {
                solved_subslots.insert(
                    (m.cpv.cpn(), m.slot.slot.clone()),
                    m.slot.effective_subslot().to_owned(),
                );
            }
            if let SolvableEntry::AnyOfBranch { group_id, .. } = st.arena.solvables[sid.to_index()]
            {
                chosen_branch.insert(group_id, sid);
            }
        }
        // Align `highest_visible_ebuild_for_rebuilt` with `sort_candidates`'s
        // active positive-atom filtering from `solution`.
        let mut active_atoms_by_cpn: HashMap<Cpn, Vec<GroundedAtom>> = HashMap::new();
        for atom in &self.root_positive_atoms {
            if !atom.blocker.is_blocker() {
                active_atoms_by_cpn
                    .entry(atom.cpn.clone())
                    .or_default()
                    .push(atom.clone());
            }
        }
        for &sid in solution {
            if let Some(typed) = st.solvable_typed_deps.get(&sid) {
                let mut flat = Vec::new();
                for (class, item) in typed {
                    expand_chosen_branch_item(&st.arena, &chosen_branch, *class, item, &mut flat);
                }
                for (_, atom) in flat {
                    if !atom.blocker.is_blocker() {
                        active_atoms_by_cpn
                            .entry(atom.cpn.clone())
                            .or_default()
                            .push(atom);
                    }
                }
            }
        }

        let mut to_pin: Vec<(NameId, SolvableId)> = Vec::new();
        for &sid in solution {
            let Some(cur_meta) = st.meta.get(&sid) else {
                continue;
            };
            if cur_meta.is_vdb {
                continue;
            }
            let name_id = st.arena.solvables[sid.to_index()].name();
            let Some(slot_cands) = st.slot_candidates.get(&name_id) else {
                continue;
            };
            let Some(vdb_sid) =
                slot_cands.candidates.iter().copied().find(|s| {
                    matches!(st.arena.solvables[s.to_index()], SolvableEntry::Vdb { .. })
                })
            else {
                continue;
            };
            let Some(vdb_meta) = st.meta.get(&vdb_sid) else {
                continue;
            };
            let SolvableEntry::Vdb { vdb_idx, .. } = st.arena.solvables[vdb_sid.to_index()] else {
                continue;
            };
            let slot_atoms: Vec<&GroundedAtom> = active_atoms_by_cpn
                .get(&cur_meta.cpv.cpn())
                .map(|atoms| atoms.iter().filter(|a| cur_meta.matches_atom(a)).collect())
                .unwrap_or_default();
            // Never revert to VDB when any active positive atom satisfied by
            // `cur_meta` is NOT satisfied by `vdb_meta` (e.g. `>=consumer-2.0`
            // inside `|| ( >=consumer-2.0 fallback )` or a required USE dep).
            if !slot_atoms.iter().all(|a| vdb_meta.matches_atom(a)) {
                continue;
            }
            let filtered_cands: Vec<SolvableId>;
            let cands_for_rebuilt: &[SolvableId] =
                if vdb_meta.vdb_disposition.prefers_rebuilt_binpkg() && !slot_atoms.is_empty() {
                    filtered_cands = slot_cands
                        .candidates
                        .iter()
                        .copied()
                        .filter(|c| {
                            st.meta
                                .get(c)
                                .is_some_and(|m| slot_atoms.iter().all(|a| m.matches_atom(a)))
                        })
                        .collect();
                    &filtered_cands
                } else {
                    &slot_cands.candidates
                };
            let beats_query = BeatsVdbQuery {
                cand_sid: Some(sid),
                cand_version: &cur_meta.cpv.version,
                cand_is_binpkg: cur_meta.is_binpkg,
                cand_build_time: cur_meta.build_time,
                vdb_version: &vdb_meta.cpv.version,
                vdb_build_time: vdb_meta.build_time,
                highest_visible_ebuild: self.highest_visible_ebuild_for_rebuilt(
                    &st,
                    cands_for_rebuilt,
                    Some(vdb_meta),
                ),
                rebuilt_binaries_timestamp: self.request.binpkg.rebuilt_binaries_timestamp,
            };
            if vdb_meta.excluded.is_some()
                || !vdb_meta
                    .vdb_disposition
                    .is_only_speculative_for(&beats_query)
            {
                continue;
            }
            let any_bound_broken = self.vdb_bindings_by_idx.get(&vdb_idx).is_some_and(|idxs| {
                idxs.iter()
                    .any(|&bi| self.subslot_bindings[bi].is_broken(&solved_subslots))
            });
            if !any_bound_broken {
                to_pin.push((name_id, vdb_sid));
            }
        }

        to_pin
            .into_iter()
            .map(|(name, vdb_sid)| {
                st.arena.intern_vs(VersionSetKey::PinBranches {
                    name,
                    allowed: vec![vdb_sid],
                })
            })
            .collect()
    }
}

pub(in crate::provider) fn strip_built_slot_operator_deps(expr: &mut DepExpr<DepAtom>) {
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

/// Collects installed `virtual/libc` provider `Cpn`s from projected VDB
/// `RDEPEND` (matching Portage `find_libc_deps(vartree.dbapi, realized=False)`).
pub(in crate::provider) fn collect_installed_libc_cpns(
    universe: &PortageUniverse<'_>,
) -> HashSet<Cpn> {
    let mut out = HashSet::new();
    let Ok(virt_libc) = "virtual/libc".parse::<Cpn>() else {
        return out;
    };
    for &vi in universe.vdb_indices_for_cpn(&virt_libc) {
        let pkg = &universe.vdb.packages[vi];
        let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        let raw_rdepend = universe.vdb_effective_dep(vi, DepClass::Rdepend);
        if let Ok(mut expr) = parse_dep_expr(raw_rdepend.as_ref()) {
            rewrite_dep_expr(universe.updates.for_repo(pkg_repo), &mut expr);
            let eff_use = universe.effective_vdb_use(vi);
            let eff_eapi = universe.vdb_effective_eapi(vi);
            let grounded = ground_dep_expr_for_eapi(&expr, &eff_use.enabled, eff_eapi.as_ref());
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
