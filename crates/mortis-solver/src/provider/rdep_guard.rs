//! Post-solve kept-VDB reverse-dependency integrity guard (`SOLVE-05`,
//! Portage `depgraph._complete_graph`: `--complete-graph-if-new-ver=y`,
//! `--complete-graph-if-new-use=y`, and D3 `complete_if_new_slot` gated on
//! `--rebuild-if-new-slot=y`).
//!
//! Whenever a solve plans an in-slot version, slot/subslot, USE/IUSE change,
//! or (under `--rebuild-if-new-slot=y`) a brand-new slot install alongside an
//! already-installed slot, scans kept installed VDB packages whose
//! initially-VDB-satisfied runtime dependencies (`RDEPEND`/`IDEPEND`/`PDEPEND`)
//! would become unsatisfied by the planned changes (including blocked old VDB
//! slots) and returns their VDB indices so SAT pulls them into the solve graph.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use mortis_pms::{Cpn, parse_dep_expr};
use resolvo::{DenseIndex, SolvableId};

use super::encode::expand_chosen_branch_item;
use super::{CandidateMeta, PortageProvider};
use crate::intern::SolvableEntry;
use crate::model::{DepClass, GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::policy::routing::{DepRouteCtx, SolvableKind, parse_eapi_num, route_dep_class};
use crate::updates::rewrite_dep_expr;

struct SolutionSnapshot {
    solved_by_slot: HashMap<(Cpn, String), Rc<CandidateMeta>>,
    merge_metas: Vec<Rc<CandidateMeta>>,
    merge_blockers: Vec<(Cpn, String, GroundedAtom)>,
}

impl PortageProvider<'_> {
    /// Returns installed VDB indices (and their newly broken runtime expressions)
    /// whose runtime dependencies would be broken by planned changes in `solution`
    /// (`SOLVE-05`, Portage `depgraph._complete_graph`).
    ///
    /// Honors `request.complete_graph` and `rebuild_if_new_slot` (D3):
    /// - `Some(false)`: disables the complete-graph guard.
    /// - `None`: Portage default (`complete_if_new_ver` + `complete_if_new_use`
    ///   + `complete_if_new_slot` when `--rebuild-if-new-slot=y`).
    /// - `Some(true)`: scans all kept VDB packages even without changes.
    pub(super) fn find_broken_kept_vdb_deps(
        &self,
        solution: &[SolvableId],
    ) -> Vec<(usize, Vec<(DepClass, GroundedExpr)>)> {
        let targets_cover_world = self.request.deep
            && self
                .request
                .targets
                .iter()
                .any(|t| matches!(t.trim(), "@world" | "world"));
        if self.request.complete_graph == Some(false) {
            return Vec::new();
        }
        let full_complete_graph = self.request.complete_graph == Some(true);

        let SolutionSnapshot {
            solved_by_slot,
            merge_metas,
            merge_blockers,
        } = self.snapshot_solution_state(solution);
        let mut changed_pkgs: HashSet<String> = HashSet::new();
        let mut replaced_slots: HashSet<(Cpn, String)> = HashSet::new();

        for meta in &merge_metas {
            let cpn = meta.cpv.cpn();
            let key = (cpn.clone(), meta.slot.slot.clone());
            replaced_slots.insert(key);
            if let Some(vdb_idx) = self.canonical_vdb_idx_for_slot(&cpn, &meta.slot.slot) {
                let vdb_meta = self.cached_vdb_meta(vdb_idx);
                let changed = meta.cpv.version != vdb_meta.cpv.version
                    || !meta.slot.same_effective(&vdb_meta.slot)
                    || explicit_use_changed(meta, &vdb_meta);
                if changed {
                    for alias in self.universe.updates.reverse_move_aliases(&cpn) {
                        changed_pkgs.insert(alias.package);
                    }
                    changed_pkgs.insert(self.universe.vdb.packages[vdb_idx].cpn.package.clone());
                }
            } else if self.rebuild_if_new_slot && !self.vdb_indices_for_cpn(&cpn).is_empty() {
                // D3 (`SOLVE-05`, Portage `depgraph._complete_graph`
                // `complete_if_new_slot`): brand-new slot installed alongside an
                // already-installed slot (e.g. `libfoo:2` alongside `libfoo:1`).
                for alias in self.universe.updates.reverse_move_aliases(&cpn) {
                    changed_pkgs.insert(alias.package);
                }
                for &vi in self.vdb_indices_for_cpn(&cpn) {
                    changed_pkgs.insert(self.universe.vdb.packages[vi].cpn.package.clone());
                }
            }
        }

        // Precompute installed VDB packages matched by a blocker of a planned
        // merge (or reverse-blocking a planned merge): they will be uninstalled,
        // so they are both skipped as kept packages and excluded from satisfying
        // other kept VDB packages' post-solve runtime dependencies.
        let mut blocked_vdb_idxs: HashSet<usize> = HashSet::new();
        for (vi, vdb_pkg) in self.universe.vdb.packages.iter().enumerate() {
            let vm = self.cached_vdb_meta(vi);
            let vcpn = vm.cpv.cpn();
            let key = (vcpn.clone(), vm.slot.slot.clone());
            if !replaced_slots.contains(&key)
                && self.is_vdb_blocked_by_merges(vi, &vm, &merge_metas, &merge_blockers)
            {
                blocked_vdb_idxs.insert(vi);
                // Record blocked VDB package names/aliases so kept dependents
                // of any uninstalled VDB package are scanned post-solve.
                for alias in self.universe.updates.reverse_move_aliases(&vcpn) {
                    changed_pkgs.insert(alias.package);
                }
                changed_pkgs.insert(vdb_pkg.cpn.package.clone());
            }
        }

        // Fast-path: under `-D @world`, skip full kept-VDB scanning unless a
        // planned merge blocks/uninstalls an installed VDB package (which could
        // still have non-`@world` kept dependents).
        if targets_cover_world && blocked_vdb_idxs.is_empty() {
            return Vec::new();
        }
        if !full_complete_graph && changed_pkgs.is_empty() {
            return Vec::new();
        }

        let cross_root = self.is_cross_root();
        let mut broken = Vec::new();
        for (kept_idx, kept) in self.universe.vdb.packages.iter().enumerate() {
            // Under partial `--emptytree`, a kept guard only encoded previously
            // discovered broken exprs, so re-scan it on subsequent rounds and
            // skip only already-recorded `(class, expr)` pairs (`SOLVE-05`).
            if !self.request.empty_tree
                && self.soundness.complete_graph_vdb_idxs.contains(&kept_idx)
            {
                continue;
            }
            let kept_meta = self.cached_vdb_meta(kept_idx);
            let kept_cpn = kept_meta.cpv.cpn();
            let kept_key = (kept_cpn.clone(), kept_meta.slot.slot.clone());
            if replaced_slots.contains(&kept_key) {
                continue;
            }
            if self.request.deep
                && solved_by_slot.contains_key(&kept_key)
                && !(self.request.empty_tree
                    && self
                        .soundness
                        .complete_graph_guard_exprs
                        .contains_key(&kept_idx))
            {
                continue;
            }
            if blocked_vdb_idxs.contains(&kept_idx) {
                continue;
            }

            let live_sub = self.dynamic_vdb_deps(kept_idx);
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
            let kept_repo = (!kept.repo.is_empty()).then_some(kept.repo.as_str());
            let kept_updates = self.universe.updates.for_repo(kept_repo);
            let eapi_num = parse_eapi_num(&kept.eapi);
            let all_fields = [
                (DepClass::Rdepend, rdepend),
                (DepClass::Idepend, idepend),
                (DepClass::Pdepend, pdepend),
            ];
            let fields: Vec<(DepClass, &str)> = all_fields
                .into_iter()
                .filter(|&(class, _)| {
                    route_dep_class(DepRouteCtx {
                        kind: SolvableKind::Vdb,
                        class,
                        eapi_num,
                        cross_root,
                        include_vdb_bdeps: false,
                        deep_active: true,
                        in_complete_graph: false,
                        full_complete_graph: false,
                        removal_action: false,
                    })
                    .is_target_root()
                })
                .collect();
            if !full_complete_graph {
                let mentions_changed = fields
                    .iter()
                    .any(|(_, raw)| changed_pkgs.iter().any(|pkg| raw.contains(pkg.as_str())));
                if !mentions_changed {
                    continue;
                }
            }
            if self.request.dynamic_deps {
                self.record_missed_uncached(&kept_cpn);
            }

            let already_recorded = self.soundness.complete_graph_guard_exprs.get(&kept_idx);
            let mut broken_exprs: Vec<(DepClass, GroundedExpr)> = Vec::new();
            for &(class, raw) in &fields {
                if raw.trim().is_empty() {
                    continue;
                }
                let Ok(mut expr) = parse_dep_expr(raw) else {
                    continue;
                };
                rewrite_dep_expr(kept_updates, &mut expr);
                let grounded = ground_dep_expr(&expr, &kept_meta.eff_use.enabled);
                self.collect_broken_exprs_post_solve(
                    class,
                    &grounded,
                    &merge_metas,
                    &replaced_slots,
                    &blocked_vdb_idxs,
                    full_complete_graph,
                    &mut broken_exprs,
                );
            }
            if let Some(prev) = already_recorded {
                broken_exprs.retain(|item| !prev.contains(item));
            }
            if !broken_exprs.is_empty() {
                broken.push((kept_idx, broken_exprs));
            }
        }
        broken
    }

    fn snapshot_solution_state(&self, solution: &[SolvableId]) -> SolutionSnapshot {
        let st = self.state.borrow();
        let mut chosen_branch: HashMap<u32, SolvableId> = HashMap::new();
        let mut solved_by_slot: HashMap<(Cpn, String), Rc<CandidateMeta>> = HashMap::new();
        let mut merge_sids: Vec<(SolvableId, Rc<CandidateMeta>)> = Vec::new();

        for &sid in solution {
            match st.arena.solvables[sid.to_index()] {
                SolvableEntry::AnyOfBranch { group_id, .. } => {
                    chosen_branch.insert(group_id, sid);
                }
                _ => {
                    if let Some(meta) = st.meta.get(&sid) {
                        let key = (meta.cpv.cpn(), meta.slot.slot.clone());
                        solved_by_slot.insert(key, Rc::clone(meta));
                        if !meta.is_vdb {
                            merge_sids.push((sid, Rc::clone(meta)));
                        }
                    }
                }
            }
        }

        let mut merge_blockers = Vec::new();
        let mut merge_metas = Vec::with_capacity(merge_sids.len());
        for (sid, meta) in merge_sids {
            if let Some(typed) = st.solvable_typed_deps.get(&sid) {
                let mut flat = Vec::new();
                for (class, item) in typed {
                    expand_chosen_branch_item(&st.arena, &chosen_branch, *class, item, &mut flat);
                }
                let owner_cpn = meta.cpv.cpn();
                let owner_slot = meta.slot.slot.clone();
                for (_, atom) in flat {
                    if atom.blocker.is_blocker() {
                        merge_blockers.push((owner_cpn.clone(), owner_slot.clone(), atom));
                    }
                }
            }
            merge_metas.push(meta);
        }

        SolutionSnapshot {
            solved_by_slot,
            merge_metas,
            merge_blockers,
        }
    }

    fn is_vdb_blocked_by_merges(
        &self,
        vdb_idx: usize,
        vdb_meta: &CandidateMeta,
        merge_metas: &[Rc<CandidateMeta>],
        merge_blockers: &[(Cpn, String, GroundedAtom)],
    ) -> bool {
        let vdb_cpn = vdb_meta.cpv.cpn();
        if merge_blockers.iter().any(|(ocpn, oslot, atom)| {
            !(*ocpn == vdb_cpn && *oslot == vdb_meta.slot.slot) && vdb_meta.matches_atom(atom)
        }) {
            return true;
        }
        merge_metas.iter().any(|m| {
            let mcpn = m.cpv.cpn();
            !(mcpn == vdb_cpn && m.slot.slot == vdb_meta.slot.slot)
                && self.vdb_reverse_blockers.get(&mcpn).is_some_and(|revs| {
                    revs.iter()
                        .any(|r| r.vdb_idx == vdb_idx && m.matches_atom(&r.atom))
                })
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_broken_exprs_post_solve(
        &self,
        class: DepClass,
        exprs: &[GroundedExpr],
        merge_metas: &[Rc<CandidateMeta>],
        replaced_slots: &HashSet<(Cpn, String)>,
        blocked_vdb_idxs: &HashSet<usize>,
        full_complete_graph: bool,
        out: &mut Vec<(DepClass, GroundedExpr)>,
    ) {
        for expr in exprs {
            match expr {
                GroundedExpr::AllOf(inner) => {
                    self.collect_broken_exprs_post_solve(
                        class,
                        inner,
                        merge_metas,
                        replaced_slots,
                        blocked_vdb_idxs,
                        full_complete_graph,
                        out,
                    );
                }
                GroundedExpr::Atom(_) | GroundedExpr::AnyOf(_) => {
                    let needs_check = full_complete_graph || self.is_expr_satisfied_in_vdb(expr);
                    if needs_check
                        && !self.is_expr_satisfied_post_solve(
                            expr,
                            merge_metas,
                            replaced_slots,
                            blocked_vdb_idxs,
                        )
                    {
                        let pair = (class, expr.clone());
                        if !out.contains(&pair) {
                            out.push(pair);
                        }
                    }
                }
            }
        }
    }

    fn is_expr_satisfied_post_solve(
        &self,
        expr: &GroundedExpr,
        merge_metas: &[Rc<CandidateMeta>],
        replaced_slots: &HashSet<(Cpn, String)>,
        blocked_vdb_idxs: &HashSet<usize>,
    ) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => {
                if atom.blocker.is_blocker() || self.is_grounded_provided(atom) {
                    return true;
                }
                if merge_metas
                    .iter()
                    .any(|m| m.cpv.cpn() == atom.cpn && m.matches_atom(atom))
                {
                    return true;
                }
                self.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
                    if blocked_vdb_idxs.contains(&vi) {
                        return false;
                    }
                    let vm = self.cached_vdb_meta(vi);
                    !replaced_slots.contains(&(vm.cpv.cpn(), vm.slot.slot.clone()))
                        && vm.matches_atom(atom)
                })
            }
            GroundedExpr::AllOf(v) => v.iter().all(|e| {
                self.is_expr_satisfied_post_solve(e, merge_metas, replaced_slots, blocked_vdb_idxs)
            }),
            GroundedExpr::AnyOf(v) => v.iter().any(|e| {
                self.is_expr_satisfied_post_solve(e, merge_metas, replaced_slots, blocked_vdb_idxs)
            }),
        }
    }
}

/// Matches Portage `depgraph._complete_graph` (`complete_if_new_use`, `SOLVE-05`):
/// compares strictly explicit `IUSE` and `(USE & explicit IUSE)` so implicit
/// profile flags never trigger spurious complete-graph scans.
fn explicit_use_changed(a: &CandidateMeta, b: &CandidateMeta) -> bool {
    a.eff_use.iuse != b.eff_use.iuse
        || a.eff_use
            .iuse
            .iter()
            .any(|f| a.eff_use.enabled.contains(f) != b.eff_use.enabled.contains(f))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use mortis_store::use_eval::EffectiveUse;

    use super::*;

    fn meta_with_use(explicit: &[&str], eff: &[&str], enabled: &[&str]) -> CandidateMeta {
        let to_set = |items: &[&str]| {
            items
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<BTreeSet<_>>()
        };
        CandidateMeta {
            cpv: "app-misc/foo-1.0".parse().unwrap(),
            slot: "0".parse().unwrap(),
            repo: "gentoo".into(),
            eff_use: EffectiveUse {
                enabled: to_set(enabled),
                iuse: to_set(explicit),
                iuse_effective: to_set(eff),
                forced: BTreeSet::new(),
                masked: BTreeSet::new(),
            },
            excluded: None,
            required_use_failure: None,
            is_vdb: false,
            is_binpkg: false,
            binpkg_no_equiv_ebuild: false,
            vdb_disposition: crate::policy::disposition::VdbDisposition::Keep,
            repo_priority: 0,
            build_time: 0,
            build_id: None,
            is_remote: false,
            binpkg_use_mismatch: 0,
        }
    }

    #[test]
    fn m1_explicit_use_changed_ignores_implicit_profile_flags() {
        let old = meta_with_use(
            &["ssl"],
            &["ssl", "amd64", "retired_implicit"],
            &["ssl", "amd64", "retired_implicit"],
        );
        let new_same_explicit = meta_with_use(
            &["ssl"],
            &["ssl", "amd64", "new_implicit"],
            &["ssl", "amd64", "new_implicit"],
        );
        assert!(!explicit_use_changed(&new_same_explicit, &old));

        let new_flipped_explicit = meta_with_use(&["ssl"], &["ssl", "amd64"], &["amd64"]);
        assert!(explicit_use_changed(&new_flipped_explicit, &old));

        let new_added_iuse = meta_with_use(&["ssl", "doc"], &["ssl", "doc", "amd64"], &["ssl"]);
        assert!(explicit_use_changed(&new_added_iuse, &old));
    }
}
