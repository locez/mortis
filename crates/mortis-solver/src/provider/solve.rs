//! Stage A minimal 4-layer warm-universe / warm-`Solver` orchestration
//! (`SOLVE-01..07`):
//! - Layer 0: immutable [`SolveEnv`] computed once over warm `PortageUniverse`.
//! - Layer 1: base CDCL satisfiability on a lightweight `SolverSession`.
//! - Layer 2A: unified `ChoiceGroupKind::{AnyOf, MultiSlotAtom}` tightening on
//!   the SAME warm `Solver` (permanent `unsat_groups` vs progress-cleared
//!   `evaded_groups`).
//! - Layer 2B: speculative sub-slot rebuild pruning on the SAME warm `Solver`.
//! - Layer 3A/3B: monotonic soundness verifiers (`VIS-09` binpkg justification,
//!   kept-VDB `rdep_guard`) retaining warm `SolveEnv` and resetting ONLY
//!   lightweight `SolverSession`.
//! - Layer 4A/4B: post-selection `REQUIRED_USE` (`VIS-10`, `SOLVE-06`) and D1
//!   `packages_with_invalid_use_config` anti-downgrade guard (`SOLVE-07`),
//!   followed by Stage B DAG ordering.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use mortis_pms::Cpn;
use resolvo::{
    ConditionalRequirement, DenseIndex, Problem, SolvableId, Solver, UnsolvableOrCancelled,
    VersionSetId,
};

use super::encode::expand_chosen_branch_item;
use super::{
    CandidateMeta, MissedHydration, PortageProvider, SolveEnv, SolveOutcome, SolveOutput,
    SoundnessState,
};
use crate::intern::{ChoiceGroupKind, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, GroundedAtom};

/// Runs Stage A 4-layer SAT resolution over warm Layer-0 `env` followed by
/// Stage B DAG ordering, returning the result paired with any uncached or
/// unvalidated-`_md5_` overlay `Cpn`s touched during resolution.
pub(crate) fn solve_and_order(env: &SolveEnv<'_>) -> (SolveOutcome, MissedHydration) {
    let t_solve = std::time::Instant::now();
    let mut soundness = SoundnessState::default();
    let mut all_missed = MissedHydration {
        uncached: env.init_missed_uncached.clone(),
        unvalidated_md5: env.init_missed_unvalidated_md5.clone(),
    };

    const MAX_COMPLETE_GRAPH_PASSES: usize = 8;
    const MAX_BINPKG_BAN_PASSES: usize = 16;
    let mut complete_graph_passes: usize = 0;
    let mut binpkg_ban_passes: usize = 0;

    loop {
        // Lightweight `SolverSession` borrows immutable `&env` + `&soundness`
        // with a fresh `ProviderState` and `SolverCache` (zero universe rebuilds).
        let provider = PortageProvider::new(env, &soundness);
        let (base_reqs, soft_reqs) = provider.build_session_root_requirements();
        let mut solver = Solver::new(provider);

        // LAYER 1 — Base CDCL Satisfiability (warm `SolverCache` shared across Layers 1–2).
        let mut solution = match solver.solve(
            Problem::new()
                .requirements(base_reqs.clone())
                .soft_requirements(soft_reqs.clone()),
        ) {
            Ok(sol) => sol,
            Err(UnsolvableOrCancelled::Unsolvable(conflict)) => {
                let report = crate::conflict::build_conflict_report(&conflict, &solver, &base_reqs);
                all_missed.extend_from(solver.provider().take_missed_uncached());
                return (
                    Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                    all_missed,
                );
            }
            Err(UnsolvableOrCancelled::Cancelled(_)) => {
                let report = mortis_plan::ConflictReport {
                    reason: mortis_plan::ConflictReason::Unsatisfiable,
                    summary: "resolution cancelled".to_owned(),
                    explanation: String::new(),
                    hints: Vec::new(),
                    config_fixes: Vec::new(),
                    config_changes: Vec::new(),
                    has_unfixable_conjunctive: true,
                    withheld_license_conflict: false,
                    license_alternatives: Vec::new(),
                };
                all_missed.extend_from(solver.provider().take_missed_uncached());
                return (
                    Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                    all_missed,
                );
            }
        };

        // LAYER 2 — Ephemeral Lexicographic Optimization on SAME warm `Solver` (0 rebuilds).
        let mut opt_constraints: Vec<VersionSetId> = Vec::new();
        // 2A (`SOLVE-02`): Unified `ChoiceGroupKind::{AnyOf, MultiSlotAtom}` tightening.
        tighten_choice_groups(
            &mut solver,
            &base_reqs,
            &soft_reqs,
            &mut opt_constraints,
            &mut solution,
        );
        // 2B (`SOLVE-03`): Revert unneeded speculative `:=` / new-slot rebuilds back to VDB.
        prune_speculative_rebuilds(
            &mut solver,
            &base_reqs,
            &soft_reqs,
            &mut opt_constraints,
            &mut solution,
        );

        // LAYER 3A (`VIS-09` / `SOLVE-04`): Atom-scoped `_equiv_ebuild_visible`
        // binpkg justification verifier (Portage `depgraph._select_pkg_highest_available_imp`).
        let unjustified_binpkgs = solver
            .provider()
            .find_unjustified_unequiv_binpkgs(&solution);
        if !unjustified_binpkgs.is_empty() {
            all_missed.extend_from(solver.provider().take_missed_uncached());
            if binpkg_ban_passes < MAX_BINPKG_BAN_PASSES {
                binpkg_ban_passes += 1;
                drop(solver);
                soundness
                    .banned_unequiv_binpkg_idxs
                    .extend(unjustified_binpkgs);
                continue;
            }
            let cpvs: Vec<String> = unjustified_binpkgs
                .iter()
                .map(|&bi| {
                    solver.provider().universe.binpkgs.packages[bi]
                        .cpv
                        .to_string()
                })
                .collect();
            let solve_ms = t_solve.elapsed().as_millis() as u64;
            return (
                Err((
                    mortis_plan::ConflictReport {
                        reason: mortis_plan::ConflictReason::Unsatisfiable,
                        summary: format!(
                            "unverified binpkg validation pass limit ({MAX_BINPKG_BAN_PASSES}) exceeded for {}",
                            cpvs.join(", ")
                        ),
                        explanation: format!(
                            "Refusing to fall back to binary package(s) without visible equivalent ebuilds: {}",
                            cpvs.join(", ")
                        ),
                        hints: vec![
                            "Pass --usepkgonly (-K/-G) or unmask/keyword the matching ebuild(s)"
                                .to_owned(),
                        ],
                        config_fixes: Vec::new(),
                        config_changes: Vec::new(),
                        has_unfixable_conjunctive: true,
                        withheld_license_conflict: false,
                        license_alternatives: Vec::new(),
                    },
                    solve_ms,
                    0,
                )),
                all_missed,
            );
        }

        // LAYER 3B (`SOLVE-05`, Portage `depgraph._complete_graph`): Kept-VDB
        // reverse-dependency integrity guard (`complete_if_new_{ver,use,slot}`).
        let newly_broken = solver.provider().find_broken_kept_vdb_deps(&solution);
        if !newly_broken.is_empty() {
            all_missed.extend_from(solver.provider().take_missed_uncached());
            if complete_graph_passes < MAX_COMPLETE_GRAPH_PASSES {
                complete_graph_passes += 1;
                drop(solver);
                soundness.record_broken_kept_vdb(newly_broken);
                continue;
            }
            let broken_cpvs: Vec<String> = newly_broken
                .iter()
                .map(|(vi, _)| solver.provider().universe.vdb.packages[*vi].cpv.to_string())
                .collect();
            let solve_ms = t_solve.elapsed().as_millis() as u64;
            return (
                Err((
                    mortis_plan::ConflictReport {
                        reason: mortis_plan::ConflictReason::Unsatisfiable,
                        summary: format!(
                            "complete-graph pass limit ({MAX_COMPLETE_GRAPH_PASSES}) exceeded with {} broken installed dependent(s)",
                            broken_cpvs.len()
                        ),
                        explanation: format!(
                            "Refusing to return a partial plan because installed package(s) still have broken runtime dependencies after {MAX_COMPLETE_GRAPH_PASSES} complete-graph passes: {}",
                            broken_cpvs.join(", ")
                        ),
                        hints: vec![
                            "Retry with -uD / --deep or --complete-graph=y to resolve the full installed dependency cascade".to_owned(),
                        ],
                        config_fixes: Vec::new(),
                        config_changes: Vec::new(),
                        has_unfixable_conjunctive: true,
                        withheld_license_conflict: false,
                        license_alternatives: Vec::new(),
                    },
                    solve_ms,
                    0,
                )),
                all_missed,
            );
        }

        let mut solved = solver.provider().finalize_solution(solution);
        let solve_ms = t_solve.elapsed().as_millis() as u64;

        // LAYER 4A (`VIS-10` / `SOLVE-06`, Portage `depgraph._check_required_use`):
        // post-selection `REQUIRED_USE` validation on final selected source ebuilds.
        let failing_required_use: Vec<(SolvableId, usize)> = solved
            .selected
            .iter()
            .filter_map(|&sid| {
                let SolvableEntry::Ebuild { repo_idx, .. } = solver.provider().solvable_entry(sid)
                else {
                    return None;
                };
                solved
                    .metas
                    .get(&sid)
                    .is_some_and(|m| m.required_use_failure.is_some())
                    .then_some((sid, repo_idx))
            })
            .collect();
        if !failing_required_use.is_empty() {
            let report = crate::conflict::build_required_use_conflict_report(
                solver.provider(),
                &solved,
                &failing_required_use,
            );
            all_missed.extend_from(solver.provider().take_missed_uncached());
            return (Err((report, solve_ms, 0)), all_missed);
        }

        // LAYER 4B (`SOLVE-07`, D1, Portage `packages_with_invalid_use_config` / bug #345979):
        // post-SAT anti-downgrade guard refusing silent downgrades when a higher
        // visible unbuilt ebuild in-slot failed solely user-adjustable USE-deps.
        if let Err(report) =
            crate::conflict::check_invalid_use_downgrade_guard(solver.provider(), &mut solved)
        {
            all_missed.extend_from(solver.provider().take_missed_uncached());
            return (Err((*report, solve_ms, 0)), all_missed);
        }

        let t_order = std::time::Instant::now();
        let ordered_res = match crate::dag::order_plan(solver.provider(), &solved) {
            Ok(ordered) => Ok((ordered, solve_ms, t_order.elapsed().as_millis() as u64)),
            Err(cycle) => Err((*cycle, solve_ms, t_order.elapsed().as_millis() as u64)),
        };
        all_missed.extend_from(solver.provider().take_missed_uncached());
        return (ordered_res, all_missed);
    }
}

impl PortageProvider<'_> {
    /// Returns `binpkg_idx`s of selected `binpkg_no_equiv_ebuild` binary
    /// packages not justified by any reachable active positive atom with
    /// `!self.atom_has_visible_ebuild(atom)` (`VIS-09`, `SOLVE-04`).
    fn find_unjustified_unequiv_binpkgs(&self, solution: &[SolvableId]) -> Vec<usize> {
        if self.request.binpkg.usepkgonly {
            return Vec::new();
        }
        let mut chosen_branch: HashMap<u32, SolvableId> = HashMap::new();
        let mut unequiv: Vec<(SolvableId, usize, Rc<CandidateMeta>)> = Vec::new();
        let mut justified: HashSet<SolvableId> = HashSet::new();
        let mut worklist: Vec<SolvableId> = Vec::new();

        {
            let st = self.state.borrow();
            for &sid in solution {
                match st.arena.solvables[sid.to_index()] {
                    SolvableEntry::AnyOfBranch { group_id, .. } => {
                        chosen_branch.insert(group_id, sid);
                    }
                    SolvableEntry::Binpkg { binpkg_idx, .. } => {
                        if let Some(m) = st.meta.get(&sid) {
                            if m.binpkg_no_equiv_ebuild {
                                unequiv.push((sid, binpkg_idx, Rc::clone(m)));
                            } else if justified.insert(sid) {
                                worklist.push(sid);
                            }
                        }
                    }
                    _ => {
                        if justified.insert(sid) {
                            worklist.push(sid);
                        }
                    }
                }
            }
        }

        if unequiv.is_empty() {
            return Vec::new();
        }

        let justify_by_atom = |atom: &GroundedAtom,
                               justified: &mut HashSet<SolvableId>,
                               worklist: &mut Vec<SolvableId>| {
            if atom.blocker.is_blocker() || self.is_grounded_provided(atom) {
                return;
            }
            let matching: Vec<SolvableId> = unequiv
                .iter()
                .filter(|(sid, _, m)| !justified.contains(sid) && m.matches_atom(atom))
                .map(|(sid, _, _)| *sid)
                .collect();
            if !matching.is_empty() && !self.atom_has_visible_ebuild(atom) {
                for sid in matching {
                    if justified.insert(sid) {
                        worklist.push(sid);
                    }
                }
            }
        };

        for atom in &self.root_positive_atoms {
            justify_by_atom(atom, &mut justified, &mut worklist);
        }

        while let Some(sid) = worklist.pop() {
            let flat = {
                let st = self.state.borrow();
                let Some(typed) = st.solvable_typed_deps.get(&sid) else {
                    continue;
                };
                let mut atoms = Vec::new();
                for (class, item) in typed {
                    expand_chosen_branch_item(&st.arena, &chosen_branch, *class, item, &mut atoms);
                }
                atoms
            };
            for (_, atom) in &flat {
                justify_by_atom(atom, &mut justified, &mut worklist);
            }
        }

        unequiv
            .into_iter()
            .filter(|(sid, _, _)| !justified.contains(sid))
            .map(|(_, binpkg_idx, _)| binpkg_idx)
            .collect()
    }

    /// Finds the next tightenable `ChoiceGroupKind::{AnyOf, MultiSlotAtom}`
    /// branch in `solution` with `pos > 0` (`SOLVE-02`), deprioritizing
    /// `MultiSlotAtom` groups sharing an atom that already returned UNSAT on
    /// another group so shared blocked atoms cannot starve unrelated groups.
    fn find_tightenable_choice(
        &self,
        solution: &[SolvableId],
        unsat_prefix_len: &HashMap<u32, usize>,
        evaded_groups: &HashSet<u32>,
        deprioritized_multislot_atoms: &HashSet<GroundedAtom>,
    ) -> Option<ChoiceGroupTrial> {
        let mut st = self.state.borrow_mut();
        let mut fallback: Option<(u32, Option<SolvableId>, usize, Option<GroundedAtom>)> = None;

        for &sid in solution {
            let SolvableEntry::AnyOfBranch {
                owner_sid,
                group_id,
                ..
            } = st.arena.solvables[sid.to_index()]
            else {
                continue;
            };
            if evaded_groups.contains(&group_id) {
                continue;
            }
            let grp = &st.arena.any_of_groups[group_id as usize];
            if grp.ranked.is_empty() {
                continue;
            }
            let pos = grp.ranked.iter().position(|&b| b == sid).unwrap_or(0);
            if pos == 0 || unsat_prefix_len.get(&group_id).is_some_and(|&k| pos <= k) {
                continue;
            }
            let multislot_atom = match &grp.kind {
                ChoiceGroupKind::MultiSlotAtom(atom) => Some((**atom).clone()),
                ChoiceGroupKind::AnyOf => None,
            };
            if let Some(ref atom) = multislot_atom
                && deprioritized_multislot_atoms.contains(atom)
            {
                if fallback.is_none() {
                    fallback = Some((group_id, owner_sid, pos, multislot_atom));
                }
                continue;
            }
            let allowed = grp.ranked[..pos].to_vec();
            let name = grp.name;
            let pin_vs = st
                .arena
                .intern_vs(VersionSetKey::PinBranches { name, allowed });
            return Some(ChoiceGroupTrial {
                gid: group_id,
                owner_sid,
                pin_vs,
                prev_pos: pos,
                multislot_atom,
            });
        }

        let (gid, owner_sid, prev_pos, multislot_atom) = fallback?;
        let grp = &st.arena.any_of_groups[gid as usize];
        let allowed = grp.ranked[..prev_pos].to_vec();
        let name = grp.name;
        let pin_vs = st
            .arena
            .intern_vs(VersionSetKey::PinBranches { name, allowed });
        Some(ChoiceGroupTrial {
            gid,
            owner_sid,
            pin_vs,
            prev_pos,
            multislot_atom,
        })
    }

    fn choice_group_chosen_pos(&self, solution: &[SolvableId], gid: u32) -> Option<usize> {
        let st = self.state.borrow();
        let grp = st.arena.any_of_groups.get(gid as usize)?;
        for &sid in solution {
            if matches!(
                st.arena.solvables[sid.to_index()],
                SolvableEntry::AnyOfBranch { group_id, .. } if group_id == gid
            ) {
                return grp.ranked.iter().position(|&b| b == sid);
            }
        }
        None
    }

    fn finalize_solution(&self, raw: Vec<SolvableId>) -> SolveOutput {
        let st = self.state.borrow();
        let mut chosen_branch: HashMap<u32, SolvableId> = HashMap::new();
        let mut selected: Vec<SolvableId> = Vec::new();
        for sid in raw {
            match st.arena.solvables[sid.to_index()] {
                SolvableEntry::AnyOfBranch { group_id, .. } => {
                    chosen_branch.insert(group_id, sid);
                }
                _ => selected.push(sid),
            }
        }

        let mut solved_subslots: HashMap<(Cpn, String), String> = HashMap::new();
        for &sid in &selected {
            if let Some(m) = st.meta.get(&sid) {
                solved_subslots.insert(
                    (m.cpv.cpn(), m.slot.slot.clone()),
                    m.slot.effective_subslot().to_owned(),
                );
            }
        }

        let mut subslot_rebuilds: HashSet<(Cpn, String)> = HashSet::new();
        for &sid in &selected {
            let Some(cur_meta) = st.meta.get(&sid) else {
                continue;
            };
            if cur_meta.is_vdb {
                continue;
            }
            let cpn = cur_meta.cpv.cpn();
            let slot_name = cur_meta.slot.slot.clone();
            let name_id = st.arena.solvables[sid.to_index()].name();
            let vdb_sid_opt = st.slot_candidates.get(&name_id).and_then(|c| {
                c.candidates
                    .iter()
                    .copied()
                    .find(|s| matches!(st.arena.solvables[s.to_index()], SolvableEntry::Vdb { .. }))
            });
            let Some(vdb_sid) = vdb_sid_opt else {
                continue;
            };
            let Some(vdb_meta) = st.meta.get(&vdb_sid) else {
                continue;
            };
            let SolvableEntry::Vdb { vdb_idx, .. } = st.arena.solvables[vdb_sid.to_index()] else {
                continue;
            };

            let any_bound_broken = self.vdb_bindings_by_idx.get(&vdb_idx).is_some_and(|idxs| {
                idxs.iter()
                    .any(|&bi| self.subslot_bindings[bi].is_broken(&solved_subslots))
            });

            if any_bound_broken && cur_meta.cpv == vdb_meta.cpv {
                subslot_rebuilds.insert((cpn, slot_name));
            }
        }

        let mut metas = HashMap::with_capacity(selected.len());
        let mut resolved_deps: HashMap<SolvableId, Vec<(DepClass, GroundedAtom)>> = HashMap::new();
        for &sid in &selected {
            if let Some(m) = st.meta.get(&sid) {
                metas.insert(sid, Rc::clone(m));
            }
            if let Some(typed) = st.solvable_typed_deps.get(&sid) {
                let mut flat = Vec::new();
                for (class, item) in typed {
                    expand_chosen_branch_item(&st.arena, &chosen_branch, *class, item, &mut flat);
                }
                resolved_deps.insert(sid, flat);
            }
        }

        SolveOutput {
            selected,
            metas,
            resolved_deps,
            subslot_rebuilds,
            warnings: st.warnings.clone(),
            invalid_use_skipped: Vec::new(),
        }
    }
}

struct ChoiceGroupTrial {
    gid: u32,
    owner_sid: Option<SolvableId>,
    pin_vs: VersionSetId,
    prev_pos: usize,
    multislot_atom: Option<GroundedAtom>,
}

/// Layer 2A (`SOLVE-02`): unified bounded preference tightening over both
/// `ChoiceGroupKind::AnyOf` and `ChoiceGroupKind::MultiSlotAtom` groups on the
/// warm `Solver`.
///
/// Splits exhausted groups into permanent monotonic `unsat_prefix_len`
/// (`gid -> max prefix length k` proven UNSAT: since `pinned_constraints` only
/// grows, any `pos <= k` has `ranked[..pos] ⊆ ranked[..k]` and stays UNSAT,
/// while a later drift to `pos > k` remains tightenable) and progress-cleared
/// `evaded_groups` (inserted on `!owner_kept` or non-progressing SAT trials and
/// cleared whenever ANY group commits a tightening pin).
fn tighten_choice_groups(
    solver: &mut Solver<PortageProvider<'_>>,
    reqs: &[ConditionalRequirement],
    soft_reqs: &[SolvableId],
    pinned_constraints: &mut Vec<VersionSetId>,
    solution: &mut Vec<SolvableId>,
) {
    const MAX_CHOICE_TIGHTEN_PASSES: usize = 32;
    let mut unsat_prefix_len: HashMap<u32, usize> = HashMap::new();
    let mut evaded_groups: HashSet<u32> = HashSet::new();
    let mut deprioritized_multislot_atoms: HashSet<GroundedAtom> = HashSet::new();

    for _ in 0..MAX_CHOICE_TIGHTEN_PASSES {
        let Some(ChoiceGroupTrial {
            gid,
            owner_sid,
            pin_vs,
            prev_pos,
            multislot_atom,
        }) = solver.provider().find_tightenable_choice(
            solution,
            &unsat_prefix_len,
            &evaded_groups,
            &deprioritized_multislot_atoms,
        )
        else {
            break;
        };
        let mut trial = pinned_constraints.clone();
        trial.push(pin_vs);
        if let Ok(better) = solver.solve(
            Problem::new()
                .requirements(reqs.to_vec())
                .constraints(trial.clone())
                .soft_requirements(soft_reqs.to_vec()),
        ) {
            // Reject trials where CDCL evaded `PinBranches` by dropping or
            // reverting `owner_sid` instead of tightening the choice group.
            let owner_kept = owner_sid.is_none_or(|osid| better.contains(&osid));
            let new_pos = solver.provider().choice_group_chosen_pos(&better, gid);
            if owner_kept && new_pos.is_some_and(|p| p < prev_pos) {
                *pinned_constraints = trial;
                *solution = better;
                evaded_groups.clear();
            } else {
                evaded_groups.insert(gid);
            }
        } else {
            unsat_prefix_len
                .entry(gid)
                .and_modify(|k| *k = (*k).max(prev_pos))
                .or_insert(prev_pos);
            if let Some(atom) = multislot_atom {
                deprioritized_multislot_atoms.insert(atom);
            }
        }
    }
}

/// Layer 2B (`SOLVE-03`): reverts unneeded speculative sub-slot / new-slot
/// rebuilds back to installed `Vdb` on the warm `Solver` so dead transitive
/// build deps are pruned.
fn prune_speculative_rebuilds(
    solver: &mut Solver<PortageProvider<'_>>,
    reqs: &[ConditionalRequirement],
    soft_reqs: &[SolvableId],
    pinned_constraints: &mut Vec<VersionSetId>,
    solution: &mut Vec<SolvableId>,
) {
    const MAX_SPECULATIVE_REVERT_PASSES: usize = 4;
    for _ in 0..MAX_SPECULATIVE_REVERT_PASSES {
        let revert_pins = solver
            .provider()
            .find_unneeded_speculative_rebuild_pins(solution);
        if revert_pins.is_empty() {
            break;
        }
        let mut trial = pinned_constraints.clone();
        trial.extend(revert_pins.iter().copied());
        if let Ok(pruned) = solver.solve(
            Problem::new()
                .requirements(reqs.to_vec())
                .constraints(trial.clone())
                .soft_requirements(soft_reqs.to_vec()),
        ) {
            *pinned_constraints = trial;
            *solution = pruned;
            continue;
        }
        // Batch UNSAT fallback: try pins individually so one un-revertible pin
        // cannot poison unrelated genuinely unneeded speculative reverts.
        let mut any_reverted = false;
        if revert_pins.len() > 1 {
            for pin in revert_pins {
                let mut single = pinned_constraints.clone();
                single.push(pin);
                if let Ok(pruned) = solver.solve(
                    Problem::new()
                        .requirements(reqs.to_vec())
                        .constraints(single.clone())
                        .soft_requirements(soft_reqs.to_vec()),
                ) {
                    *pinned_constraints = single;
                    *solution = pruned;
                    any_reverted = true;
                }
            }
        }
        if !any_reverted {
            break;
        }
    }
}

#[cfg(test)]
#[path = "solve_tests.rs"]
mod tests;
