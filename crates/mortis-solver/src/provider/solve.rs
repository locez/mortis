//! Stage A SAT solve orchestration, bounded VSIDS `|| ( )` preference
//! tightening, speculative sub-slot rebuild pruning, complete-graph VDB guard
//! iteration, and solution finalization.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use mortis_pms::Cpn;
use resolvo::{
    DenseIndex, NameId, Problem, SolvableId, Solver, UnsolvableOrCancelled, VersionSetId,
};

use super::encode::expand_chosen_branch_item;
use super::{PortageProvider, SolveOutcome, SolveOutput};
use crate::intern::{SolvableEntry, VersionSetKey};
use crate::model::{DepClass, GroundedAtom};
use crate::sets::SetExpansionCache;

impl PortageProvider<'_> {
    /// Runs Stage A SAT solve (with VSIDS tightening, speculative-rebuild
    /// pruning, and kept-VDB reverse-dep protection) followed by Stage B DAG
    /// ordering, returning the result paired with any uncached overlay `Cpn`s
    /// touched during resolution (for Stage 2 hydration).
    pub(crate) fn solve_and_order(
        self,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> (SolveOutcome, BTreeSet<Cpn>) {
        let t_solve = std::time::Instant::now();
        let mut complete_graph_vdb_idxs: HashSet<usize> = self.complete_graph_vdb_idxs.clone();
        let mut provider = self;
        let mut all_missed = BTreeSet::new();

        const MAX_COMPLETE_GRAPH_PASSES: usize = 8;
        for pass in 0..=MAX_COMPLETE_GRAPH_PASSES {
            let (reqs, soft_reqs) = match provider.build_root_requirements(set_cache) {
                Ok(r) => r,
                Err(err) => {
                    let report = err.into_conflict_report();
                    all_missed.extend(provider.take_missed_uncached());
                    return (
                        Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                        all_missed,
                    );
                }
            };

            let mut solver = Solver::new(provider);
            let initial = match solver.solve(
                Problem::new()
                    .requirements(reqs.clone())
                    .soft_requirements(soft_reqs.clone()),
            ) {
                Ok(sol) => sol,
                Err(UnsolvableOrCancelled::Unsolvable(conflict)) => {
                    let report = crate::conflict::build_conflict_report(&conflict, &solver, &reqs);
                    all_missed.extend(solver.provider().take_missed_uncached());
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
                    all_missed.extend(solver.provider().take_missed_uncached());
                    return (
                        Err((report, t_solve.elapsed().as_millis() as u64, 0)),
                        all_missed,
                    );
                }
            };

            // Invariant 3: bounded post-solve preference-tightening check against CDCL VSIDS drift.
            // D-14: mark `gid` exhausted only when tightened to `pos == 0` (or
            // no progress) or when the trial is UNSAT.
            let mut solution = initial;
            let mut pinned_constraints: Vec<VersionSetId> = Vec::new();
            let mut tried_groups: HashSet<u32> = HashSet::new();
            const MAX_TIGHTEN_PASSES: usize = 16;
            for _ in 0..MAX_TIGHTEN_PASSES {
                let Some((gid, pin_vs, prev_pos)) = solver
                    .provider()
                    .find_tightenable_any_of(&solution, &tried_groups)
                else {
                    break;
                };
                let mut trial = pinned_constraints.clone();
                trial.push(pin_vs);
                if let Ok(better) = solver.solve(
                    Problem::new()
                        .requirements(reqs.clone())
                        .constraints(trial.clone())
                        .soft_requirements(soft_reqs.clone()),
                ) {
                    let new_pos = solver.provider().any_of_chosen_pos(&better, gid);
                    pinned_constraints = trial;
                    solution = better;
                    if new_pos == Some(0) || new_pos.is_none_or(|p| p >= prev_pos) {
                        tried_groups.insert(gid);
                    }
                } else {
                    tried_groups.insert(gid);
                }
            }

            // Re-solve with unnecessary speculative sub-slot rebuilds pinned back to VDB
            // so transitive BDEPEND/DEPEND pulled solely by the reverted Ebuild are pruned!
            const MAX_SPECULATIVE_REVERT_PASSES: usize = 4;
            for _ in 0..MAX_SPECULATIVE_REVERT_PASSES {
                let revert_pins = solver
                    .provider()
                    .find_unneeded_speculative_rebuild_pins(&solution);
                if revert_pins.is_empty() {
                    break;
                }
                let mut trial = pinned_constraints.clone();
                trial.extend(revert_pins);
                if let Ok(pruned) = solver.solve(
                    Problem::new()
                        .requirements(reqs.clone())
                        .constraints(trial.clone())
                        .soft_requirements(soft_reqs.clone()),
                ) {
                    pinned_constraints = trial;
                    solution = pruned;
                } else {
                    break;
                }
            }

            // Portage `complete_if_new_ver` / `complete_if_new_use` / `--complete-graph`
            // guard: if planned changes would break any kept installed VDB package's
            // runtime deps, pull those VDB packages into SAT and re-solve. Fail closed
            // if `MAX_COMPLETE_GRAPH_PASSES` still leaves broken kept VDB deps (D-14).
            let newly_broken = solver.provider().find_broken_kept_vdb_deps(&solution);
            if !newly_broken.is_empty() {
                all_missed.extend(solver.provider().take_missed_uncached());
                if pass < MAX_COMPLETE_GRAPH_PASSES {
                    complete_graph_vdb_idxs.extend(newly_broken);
                    provider = solver
                        .provider()
                        .rebuild_with_complete_graph(complete_graph_vdb_idxs.clone(), set_cache);
                    continue;
                }
                let broken_cpvs: Vec<String> = newly_broken
                    .iter()
                    .map(|&vi| solver.provider().data.vdb.packages[vi].cpv.to_string())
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

            let solved = solver.provider().finalize_solution(solution);
            let solve_ms = t_solve.elapsed().as_millis() as u64;

            let t_order = std::time::Instant::now();
            let ordered_res = match crate::dag::order_plan(solver.provider(), &solved) {
                Ok(ordered) => Ok((ordered, solve_ms, t_order.elapsed().as_millis() as u64)),
                Err(cycle) => Err((*cycle, solve_ms, t_order.elapsed().as_millis() as u64)),
            };
            all_missed.extend(solver.provider().take_missed_uncached());
            return (ordered_res, all_missed);
        }
        unreachable!("complete-graph loop always returns on final pass")
    }

    fn find_tightenable_any_of(
        &self,
        solution: &[SolvableId],
        tried_groups: &HashSet<u32>,
    ) -> Option<(u32, VersionSetId, usize)> {
        let mut st = self.state.borrow_mut();
        for &sid in solution {
            let SolvableEntry::AnyOfBranch { group_id, .. } = st.arena.solvables[sid.to_index()]
            else {
                continue;
            };
            if tried_groups.contains(&group_id) {
                continue;
            }
            let grp = &st.arena.any_of_groups[group_id as usize];
            if grp.ranked.is_empty() {
                continue;
            }
            let pos = grp.ranked.iter().position(|&b| b == sid).unwrap_or(0);
            if pos > 0 {
                let allowed = grp.ranked[..pos].to_vec();
                let name = grp.name;
                let vs = st
                    .arena
                    .intern_vs(VersionSetKey::PinBranches { name, allowed });
                return Some((group_id, vs, pos));
            }
        }
        None
    }

    fn any_of_chosen_pos(&self, solution: &[SolvableId], gid: u32) -> Option<usize> {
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

    /// Finds any speculative sub-slot rebuilds whose bound `:=` deps turned out
    /// satisfied in `solution` (e.g. dep held back by an orphan) and returns
    /// constraints pinning those slots back to their installed `Vdb` solvable.
    fn find_unneeded_speculative_rebuild_pins(&self, solution: &[SolvableId]) -> Vec<VersionSetId> {
        let mut st = self.state.borrow_mut();
        let mut solved_subslots: HashMap<(Cpn, String), String> = HashMap::new();
        for &sid in solution {
            if let Some(m) = st.meta.get(&sid) {
                solved_subslots.insert(
                    (m.cpv.cpn(), m.slot.slot.clone()),
                    m.slot.effective_subslot().to_owned(),
                );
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
            if !vdb_meta.speculative_subslot_rebuild
                || vdb_meta.excluded.is_some()
                || vdb_meta.same_ver_rebuild_preferred
                || cur_meta.cpv != vdb_meta.cpv
                || !cur_meta.slot.same_effective(&vdb_meta.slot)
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
        }
    }
}
