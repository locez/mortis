//! Stage A SAT solve orchestration, bounded VSIDS `|| ( )` preference
//! tightening, speculative sub-slot rebuild pruning, complete-graph VDB guard
//! iteration, and solution finalization.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use mortis_pms::{Cpn, SlotDep, Version};
use resolvo::{
    Condition, ConditionalRequirement, DenseIndex, NameId, Problem, SolvableId, Solver,
    UnsolvableOrCancelled, VersionSetId,
};

use super::encode::expand_chosen_branch_item;
use super::{CandidateMeta, PortageProvider, SolveOutcome, SolveOutput};
use crate::intern::{SolvableEntry, VersionSetKey};
use crate::model::{DepClass, GroundedAtom, GroundedExpr};
use crate::sets::SetExpansionCache;

/// One tightenable unslotted/`*` multi-slot `Requirement::Union` candidate
/// whose currently selected slot can be upgraded to a higher-ranked slot.
struct MultislotUnionTrial {
    parent_sid: Option<SolvableId>,
    atom: GroundedAtom,
    viable_slots: Vec<String>,
    untried_prefix: Vec<String>,
    prev_pos: usize,
    trial_req: ConditionalRequirement,
}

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
        let mut complete_graph_guard_exprs: HashMap<usize, Vec<(DepClass, GroundedExpr)>> =
            self.complete_graph_guard_exprs.clone();
        let mut banned_unequiv_binpkg_idxs: HashSet<usize> =
            self.banned_unequiv_binpkg_idxs.clone();
        let mut provider = self;
        let mut all_missed = BTreeSet::new();

        const MAX_COMPLETE_GRAPH_PASSES: usize = 8;
        const MAX_BINPKG_BAN_PASSES: usize = 16;
        let mut complete_graph_passes: usize = 0;
        let mut binpkg_ban_passes: usize = 0;
        loop {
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

            // Invariant 3: bounded post-solve preference-tightening against CDCL
            // VSIDS / decision-order drift (`|| ( )` groups and multi-slot unions)
            // plus speculative sub-slot rebuild pruning.
            let mut effective_reqs = reqs.clone();
            let mut solution = initial;
            let mut pinned_constraints: Vec<VersionSetId> = Vec::new();
            let mut tried_groups: HashSet<u32> = HashSet::new();

            tighten_any_of(
                &mut solver,
                &effective_reqs,
                &soft_reqs,
                &mut pinned_constraints,
                &mut tried_groups,
                &mut solution,
            );
            if tighten_multislot_unions(
                &mut solver,
                &mut effective_reqs,
                &soft_reqs,
                &pinned_constraints,
                &mut solution,
            ) {
                tighten_any_of(
                    &mut solver,
                    &effective_reqs,
                    &soft_reqs,
                    &mut pinned_constraints,
                    &mut tried_groups,
                    &mut solution,
                );
            }
            // Run speculative sub-slot rebuild pruning only AFTER multislot
            // unions and post-multislot `|| ()` tightening have settled so
            // consumers are never prematurely pinned to VDB.
            prune_speculative_rebuilds(
                &mut solver,
                &effective_reqs,
                &soft_reqs,
                &mut pinned_constraints,
                &mut solution,
            );

            // Atom-scoped `_equiv_ebuild_visible` enforcement (`_emerge/depgraph.py:8059-8076`):
            // under `-k`/`-g` (`!usepkgonly`), a `binpkg_no_equiv_ebuild` candidate
            // may be selected only if at least one reachable active positive atom
            // matches it AND has zero matching visible repo ebuilds. Otherwise ban
            // the unrequested binpkg and re-solve so CDCL picks a valid alternative
            // or emits the real conflict report.
            let unjustified_binpkgs = solver
                .provider()
                .find_unjustified_unequiv_binpkgs(&solution);
            if !unjustified_binpkgs.is_empty() {
                all_missed.extend(solver.provider().take_missed_uncached());
                if binpkg_ban_passes < MAX_BINPKG_BAN_PASSES {
                    binpkg_ban_passes += 1;
                    banned_unequiv_binpkg_idxs.extend(unjustified_binpkgs);
                    provider = solver.provider().rebuild_with_passes(
                        complete_graph_vdb_idxs.clone(),
                        complete_graph_guard_exprs.clone(),
                        banned_unequiv_binpkg_idxs.clone(),
                        set_cache,
                    );
                    continue;
                }
                let cpvs: Vec<String> = unjustified_binpkgs
                    .iter()
                    .map(|&bi| solver.provider().data.binpkgs.packages[bi].cpv.to_string())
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

            // Portage `complete_if_new_ver` / `complete_if_new_use` / `--complete-graph`
            // guard: if planned changes would break any kept installed VDB package's
            // runtime deps, pull those VDB packages into SAT and re-solve. Fail closed
            // if `MAX_COMPLETE_GRAPH_PASSES` still leaves broken kept VDB deps (D-14).
            let newly_broken = solver.provider().find_broken_kept_vdb_deps(&solution);
            if !newly_broken.is_empty() {
                all_missed.extend(solver.provider().take_missed_uncached());
                if complete_graph_passes < MAX_COMPLETE_GRAPH_PASSES {
                    complete_graph_passes += 1;
                    for (vdb_idx, exprs) in newly_broken {
                        complete_graph_vdb_idxs.insert(vdb_idx);
                        complete_graph_guard_exprs
                            .entry(vdb_idx)
                            .or_default()
                            .extend(exprs);
                    }
                    provider = solver.provider().rebuild_with_passes(
                        complete_graph_vdb_idxs.clone(),
                        complete_graph_guard_exprs.clone(),
                        banned_unequiv_binpkg_idxs.clone(),
                        set_cache,
                    );
                    continue;
                }
                let broken_cpvs: Vec<String> = newly_broken
                    .iter()
                    .map(|(vi, _)| solver.provider().data.vdb.packages[*vi].cpv.to_string())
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

            // Post-selection `REQUIRED_USE` validation (Portage
            // `_emerge/depgraph.py:3637-3668`): check selected source ebuilds
            // after package selection and `|| ( ... )` choices settle.
            let failing_required_use: Vec<(SolvableId, usize)> = solved
                .selected
                .iter()
                .filter_map(|&sid| {
                    let SolvableEntry::Ebuild { repo_idx, .. } =
                        solver.provider().solvable_entry(sid)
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
                all_missed.extend(solver.provider().take_missed_uncached());
                return (Err((report, solve_ms, 0)), all_missed);
            }

            let t_order = std::time::Instant::now();
            let ordered_res = match crate::dag::order_plan(solver.provider(), &solved) {
                Ok(ordered) => Ok((ordered, solve_ms, t_order.elapsed().as_millis() as u64)),
                Err(cycle) => Err((*cycle, solve_ms, t_order.elapsed().as_millis() as u64)),
            };
            all_missed.extend(solver.provider().take_missed_uncached());
            return (ordered_res, all_missed);
        }
    }

    /// Returns `binpkg_idx`s of selected `binpkg_no_equiv_ebuild` binary
    /// packages not justified by any reachable active positive atom with
    /// `!self.atom_has_visible_ebuild(atom)`. Fixed-point reachability from
    /// root targets and already-justified solvables prevents cycles of
    /// unverified binpkgs from self-justifying.
    fn find_unjustified_unequiv_binpkgs(&self, solution: &[SolvableId]) -> Vec<usize> {
        if self.request.usepkgonly {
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

    fn find_tightenable_any_of(
        &self,
        solution: &[SolvableId],
        tried_groups: &HashSet<u32>,
    ) -> Option<(u32, Option<SolvableId>, VersionSetId, usize)> {
        let mut st = self.state.borrow_mut();
        for &sid in solution {
            let SolvableEntry::AnyOfBranch {
                owner_sid,
                group_id,
                ..
            } = st.arena.solvables[sid.to_index()]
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
                return Some((group_id, owner_sid, vs, pos));
            }
        }
        None
    }

    /// Finds one unslotted/`*` positive multi-slot atom in `solution` (root or
    /// selected solvable dependency) whose `Requirement::Union` was satisfied
    /// only by a lower-ranked slot (e.g. pre-decided `automake:1.19`) even
    /// though a higher-ranked viable slot (e.g. `automake:1.20`) is available
    /// under Portage `_want_update_pkg` (`depgraph.py:8203-8213, 8525`).
    fn find_tightenable_multislot_union(
        &self,
        solution: &[SolvableId],
        tried_slots: &HashSet<(GroundedAtom, String)>,
    ) -> Option<MultislotUnionTrial> {
        let tighten_root = self.request.update || self.request.empty_tree;
        let tighten_dep = self.request.empty_tree || (self.request.update && self.request.deep);
        if !tighten_root && !tighten_dep {
            return None;
        }

        let mut chosen_branch: HashMap<u32, SolvableId> = HashMap::new();
        let mut selected_by_cpn: HashMap<Cpn, Vec<(String, Rc<CandidateMeta>)>> = HashMap::new();
        {
            let st = self.state.borrow();
            for &sid in solution {
                match st.arena.solvables[sid.to_index()] {
                    SolvableEntry::AnyOfBranch { group_id, .. } => {
                        chosen_branch.insert(group_id, sid);
                    }
                    _ => {
                        if let Some(m) = st.meta.get(&sid) {
                            selected_by_cpn
                                .entry(m.cpv.cpn())
                                .or_default()
                                .push((m.slot.slot.clone(), Rc::clone(m)));
                        }
                    }
                }
            }
        }

        let mut candidates: Vec<(Option<SolvableId>, GroundedAtom)> = Vec::new();
        let mut seen: HashSet<(bool, GroundedAtom)> = HashSet::new();
        if tighten_root {
            for atom in &self.root_unslotted_atoms {
                if seen.insert((true, atom.clone())) {
                    candidates.push((None, atom.clone()));
                }
            }
        }
        if tighten_dep {
            let deep_limit = (!self.request.empty_tree)
                .then_some(self.request.deep_limit)
                .flatten();
            if deep_limit.is_some() {
                self.ensure_deep_limit_depths();
            }
            let st = self.state.borrow();
            let mut flat = Vec::new();
            for &sid in solution {
                if matches!(
                    st.arena.solvables[sid.to_index()],
                    SolvableEntry::AnyOfBranch { .. }
                ) {
                    continue;
                }
                if let Some(limit) = deep_limit
                    && let Some(m) = st.meta.get(&sid)
                {
                    let parent_depth = st
                        .deep_limit_depths
                        .as_ref()
                        .and_then(|d| d.get(&(m.cpv.cpn(), m.slot.slot.clone())).copied());
                    if !parent_depth.is_some_and(|d| d < limit) {
                        continue;
                    }
                }
                let Some(typed) = st.solvable_typed_deps.get(&sid) else {
                    continue;
                };
                flat.clear();
                for (class, item) in typed {
                    expand_chosen_branch_item(&st.arena, &chosen_branch, *class, item, &mut flat);
                }
                for (_, atom) in flat.drain(..) {
                    if atom.blocker.is_blocker()
                        || atom.slot.as_ref().and_then(SlotDep::slot).is_some()
                        || self.is_grounded_provided(&atom)
                        || !st
                            .known_slots
                            .get(&atom.cpn)
                            .is_some_and(|slots| slots.len() > 1)
                    {
                        continue;
                    }
                    if seen.insert((false, atom.clone())) {
                        candidates.push((Some(sid), atom));
                    }
                }
            }
        }

        for (parent_sid, atom) in candidates {
            let is_root = parent_sid.is_none();
            if !is_root && self.highest_matching_vdb_excluded_slot(&atom).is_some() {
                continue;
            }
            let viable_slots = self.viable_slots_for_multislot_atom(&atom, is_root);
            if viable_slots.len() <= 1 {
                continue;
            }
            let Some(cur_pos) = best_matching_slot_pos(&selected_by_cpn, &atom, &viable_slots)
            else {
                continue;
            };
            if cur_pos == 0 {
                continue;
            }
            let untried_prefix: Vec<String> = viable_slots[..cur_pos]
                .iter()
                .filter(|s| !tried_slots.contains(&(atom.clone(), (*s).clone())))
                .cloned()
                .collect();
            if untried_prefix.is_empty() {
                continue;
            }
            let trial_req = self.build_multislot_trial_req(parent_sid, &atom, &untried_prefix);
            return Some(MultislotUnionTrial {
                parent_sid,
                atom,
                viable_slots,
                untried_prefix,
                prev_pos: cur_pos,
                trial_req,
            });
        }
        None
    }

    /// Ranks slots with at least one viable non-excluded candidate matching
    /// `atom` by `--changed-slot` target priority, highest matching candidate
    /// version DESC (keeping newer installed VDB slots above older binpkgs),
    /// and slot name DESC.
    fn viable_slots_for_multislot_atom(&self, atom: &GroundedAtom, is_root: bool) -> Vec<String> {
        let mut changed_targets: HashSet<String> = HashSet::new();
        if self.request.changed_slot {
            // Inspect canonical VDB slots BEFORE `effective_slots_for_atom`
            // drops superseded old slots so `--changed-slot` targets retain
            // priority matching `matching_slots_for_cpn`.
            let vdb_slots: Vec<String> = self
                .vdb_indices_for_cpn(&atom.cpn)
                .iter()
                .map(|&vi| self.cached_vdb_meta(vi).slot.slot.clone())
                .collect();
            for s in vdb_slots {
                if let Some(vi) = self.canonical_vdb_idx_for_slot(&atom.cpn, &s)
                    && let Some(new_slot) = self.changed_main_slot_for_vdb(vi)
                {
                    changed_targets.insert(new_slot);
                }
            }
        }

        let slots = self.effective_slots_for_atom(atom, is_root);
        let prefer_installed = self.prefer_installed_slot_for_cpn(is_root, &atom.cpn);
        let mut ranked: Vec<(bool, bool, Version, String)> = Vec::new();
        for s in slots {
            let best_non_vdb = self
                .visible_repo_candidates(&atom.cpn, Some(&s))
                .filter(|(_, m)| m.matches_atom(atom))
                .chain(self.visible_binpkg_candidates_for_atom(atom, Some(&s)))
                .map(|(_, m)| m.cpv.version.clone())
                .max();
            let vdb_info = self
                .canonical_vdb_idx_for_slot(&atom.cpn, &s)
                .filter(|&vi| !self.is_vdb_force_rebuilt(vi))
                .map(|vi| (vi, self.cached_vdb_meta(vi)))
                .filter(|(_, vm)| vm.matches_atom(atom));
            let vdb_visible = vdb_info.as_ref().is_some_and(|(vi, vm)| {
                self.is_vdb_cli_excluded(*vi)
                    || !self.vdb_needs_visible_replacement(*vi, vm, !prefer_installed)
            });
            let vdb_ver = vdb_info.map(|(_, vm)| vm.cpv.version.clone());
            let slot_visible = best_non_vdb.is_some() || vdb_visible;
            let best_ver = if best_non_vdb.is_some() && !vdb_visible {
                best_non_vdb
            } else {
                best_non_vdb.into_iter().chain(vdb_ver).max()
            };
            let Some(best_ver) = best_ver else {
                continue;
            };
            ranked.push((changed_targets.contains(&s), slot_visible, best_ver, s));
        }
        ranked.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
        });
        ranked.into_iter().map(|(_, _, _, s)| s).collect()
    }

    fn build_multislot_trial_req(
        &self,
        parent_sid: Option<SolvableId>,
        atom: &GroundedAtom,
        slots: &[String],
    ) -> ConditionalRequirement {
        let req = self.intern_atom_slots_req(atom, slots);
        match parent_sid {
            None => ConditionalRequirement::from(req),
            Some(psid) => {
                let mut st = self.state.borrow_mut();
                let parent_name = st.arena.solvables[psid.to_index()].name();
                let cond_vs = st.arena.intern_vs(VersionSetKey::PinBranches {
                    name: parent_name,
                    allowed: vec![psid],
                });
                let cond_id = st.arena.intern_condition(Condition::Requirement(cond_vs));
                req.with_condition(cond_id)
            }
        }
    }

    fn solution_best_slot_pos(
        &self,
        solution: &[SolvableId],
        atom: &GroundedAtom,
        viable_slots: &[String],
    ) -> Option<usize> {
        let st = self.state.borrow();
        solution
            .iter()
            .filter_map(|sid| st.meta.get(sid))
            .filter(|m| m.cpv.cpn() == atom.cpn && m.matches_atom(atom))
            .filter_map(|m| viable_slots.iter().position(|s| s == &m.slot.slot))
            .min()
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
                || vdb_meta.repo_change_preferred.is_some()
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

fn best_matching_slot_pos(
    selected_by_cpn: &HashMap<Cpn, Vec<(String, Rc<CandidateMeta>)>>,
    atom: &GroundedAtom,
    viable_slots: &[String],
) -> Option<usize> {
    let selected = selected_by_cpn.get(&atom.cpn)?;
    selected
        .iter()
        .filter(|(_, m)| m.matches_atom(atom))
        .filter_map(|(slot, _)| viable_slots.iter().position(|s| s == slot))
        .min()
}

fn tighten_any_of(
    solver: &mut Solver<PortageProvider<'_>>,
    reqs: &[ConditionalRequirement],
    soft_reqs: &[SolvableId],
    pinned_constraints: &mut Vec<VersionSetId>,
    tried_groups: &mut HashSet<u32>,
    solution: &mut Vec<SolvableId>,
) {
    // D-14: mark `gid` exhausted only when tightened to `pos == 0` (or
    // no progress) or when the trial is UNSAT.
    const MAX_TIGHTEN_PASSES: usize = 16;
    for _ in 0..MAX_TIGHTEN_PASSES {
        let Some((gid, owner_sid, pin_vs, prev_pos)) = solver
            .provider()
            .find_tightenable_any_of(solution, tried_groups)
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
            // reverting `owner_sid` instead of tightening the `|| ( )` choice.
            let owner_kept = owner_sid.is_none_or(|osid| better.contains(&osid));
            let new_pos = solver.provider().any_of_chosen_pos(&better, gid);
            if owner_kept && new_pos.is_some_and(|p| p < prev_pos) {
                *pinned_constraints = trial;
                *solution = better;
                if new_pos == Some(0) {
                    tried_groups.insert(gid);
                }
            } else {
                tried_groups.insert(gid);
            }
        } else {
            tried_groups.insert(gid);
        }
    }
}

fn prune_speculative_rebuilds(
    solver: &mut Solver<PortageProvider<'_>>,
    reqs: &[ConditionalRequirement],
    soft_reqs: &[SolvableId],
    pinned_constraints: &mut Vec<VersionSetId>,
    solution: &mut Vec<SolvableId>,
) {
    // Re-solve with unnecessary speculative sub-slot rebuilds pinned back to VDB
    // so transitive BDEPEND/DEPEND pulled solely by the reverted Ebuild are pruned.
    const MAX_SPECULATIVE_REVERT_PASSES: usize = 4;
    for _ in 0..MAX_SPECULATIVE_REVERT_PASSES {
        let revert_pins = solver
            .provider()
            .find_unneeded_speculative_rebuild_pins(solution);
        if revert_pins.is_empty() {
            break;
        }
        let mut trial = pinned_constraints.clone();
        trial.extend(revert_pins);
        if let Ok(pruned) = solver.solve(
            Problem::new()
                .requirements(reqs.to_vec())
                .constraints(trial.clone())
                .soft_requirements(soft_reqs.to_vec()),
        ) {
            *pinned_constraints = trial;
            *solution = pruned;
        } else {
            break;
        }
    }
}

fn tighten_multislot_unions(
    solver: &mut Solver<PortageProvider<'_>>,
    effective_reqs: &mut Vec<ConditionalRequirement>,
    soft_reqs: &[SolvableId],
    pinned_constraints: &[VersionSetId],
    solution: &mut Vec<SolvableId>,
) -> bool {
    const MAX_UNION_TIGHTEN_PASSES: usize = 16;
    let mut tried_slots: HashSet<(GroundedAtom, String)> = HashSet::new();
    let mut changed = false;

    for _ in 0..MAX_UNION_TIGHTEN_PASSES {
        let Some(trial_spec) = solver
            .provider()
            .find_tightenable_multislot_union(solution, &tried_slots)
        else {
            break;
        };
        let mut trial_reqs = effective_reqs.clone();
        trial_reqs.push(trial_spec.trial_req);
        let accepted = match solver.solve(
            Problem::new()
                .requirements(trial_reqs.clone())
                .constraints(pinned_constraints.to_vec())
                .soft_requirements(soft_reqs.to_vec()),
        ) {
            Ok(better) => {
                // Reject trials where CDCL evaded the parent condition by
                // dropping or downgrading `parent_sid` instead of upgrading the slot.
                let parent_kept = trial_spec
                    .parent_sid
                    .is_none_or(|psid| better.contains(&psid));
                let new_pos = solver.provider().solution_best_slot_pos(
                    &better,
                    &trial_spec.atom,
                    &trial_spec.viable_slots,
                );
                if parent_kept && new_pos.is_some_and(|p| p < trial_spec.prev_pos) {
                    *effective_reqs = trial_reqs;
                    *solution = better;
                    changed = true;
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };
        if !accepted {
            for s in trial_spec.untried_prefix {
                tried_slots.insert((trial_spec.atom.clone(), s));
            }
        }
    }
    changed
}
