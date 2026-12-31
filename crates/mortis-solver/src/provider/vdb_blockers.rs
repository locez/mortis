//! Installed VDB reverse-blocker indexing and kept-VDB dependent lookup
//! (split from `provider/encode.rs` to keep modules lean and cohesive).

use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_pms::{Blocker, Cpn, SlotDep, parse_dep_expr};
use resolvo::{DenseIndex, SolvableId};

use super::{CandidateMeta, PortageProvider, VdbReverseBlocker};
use crate::intern::SolvableEntry;
use crate::model::{
    DepClass, GroundedAtom, GroundedExpr, ground_dep_expr, ground_dep_expr_for_eapi,
};
use crate::policy::routing::{DepRouteCtx, SolvableKind, parse_eapi_num, route_dep_class};
use crate::policy::visibility::eapi_is_supported;
use crate::universe::PortageUniverse;
use crate::updates::rewrite_dep_expr;

impl PortageProvider<'_> {
    /// Returns `Some("required by installed <cpv>")` when another kept VDB
    /// package depends on `vdb_idx` at runtime (`RDEPEND`/`IDEPEND`/`PDEPEND`)
    /// and installing `owner_meta` would not itself satisfy that expression
    /// (e.g. `|| ( old-alt new-alt )`), so non-deep soft blockers pull `vdb_idx`
    /// into SAT for upgrade rather than aborting in Stage B `verify_no_kept_vdb_broken`.
    pub(crate) fn vdb_required_by_kept_label(
        &self,
        vdb_idx: usize,
        owner_sid: Option<SolvableId>,
        owner_meta: Option<&CandidateMeta>,
    ) -> Option<String> {
        let mut visiting = HashSet::new();
        visiting.insert(vdb_idx);
        let owner_blockers = owner_sid.map(|sid| self.owner_unconditional_blockers(sid));
        self.vdb_required_by_kept_label_inner(
            vdb_idx,
            owner_meta,
            owner_blockers.as_deref(),
            &mut visiting,
        )
    }

    fn vdb_required_by_kept_label_inner(
        &self,
        vdb_idx: usize,
        owner_meta: Option<&CandidateMeta>,
        owner_blockers: Option<&[GroundedAtom]>,
        visiting: &mut HashSet<usize>,
    ) -> Option<String> {
        let dependents = self.cached_vdb_kept_dependents(vdb_idx);
        let vdb_cpn = self.cached_vdb_meta(vdb_idx).cpv.cpn();
        let owner_cpn = owner_meta.map(|om| om.cpv.cpn());
        for (kept_idx, needed_exprs) in dependents {
            if visiting.contains(&kept_idx) {
                continue;
            }
            let kept_meta = self.cached_vdb_meta(kept_idx);
            let kept_cpn = kept_meta.cpv.cpn();
            let kept_key = (kept_cpn.clone(), kept_meta.slot.slot.clone());
            let deep_in_scope = self.request.upgrade.empty_tree
                || (self.request.upgrade.deep && self.vdb_within_deep_limit(kept_idx));
            // Exempt `kept_idx` from static `ProtectedSlot(vdb_idx)` ONLY when:
            // 1. `kept_idx` is unconditionally in SAT with active runtime deps
            //    (root target in deep/emptytree scope whose slot unconditionally
            //    enters SAT — single known slot or explicit slot pin, NOT an
            //    unslotted multi-slot root target where `encode.rs` only enters
            //    the new slot — or already pulled by Layer-3B
            //    `complete_graph_vdb_idxs` outside `--emptytree`), OR
            // 2. Same-CPN new-slot rebuild (`TRG-09`, `BLK-03`, `SOLVE-05`):
            //    `owner_meta` is a replacement slot of `vdb_cpn`,
            //    `--rebuild-if-new-slot=y`, `--complete-graph` is not disabled,
            //    `deep_in_scope`, AND `kept_idx` has a verified visible same-slot
            //    replacement accepting `owner_meta` (with Layer-3B `rdep_guard`
            //    always checking `blocked_vdb_idxs` post-solve as safety net).
            let root_slot_unconditional = self.root_target_slots.contains(&kept_key)
                && (self
                    .known_slots
                    .get(&kept_cpn)
                    .is_some_and(|s| s.len() == 1)
                    || self.root_positive_atoms.iter().any(|a| {
                        a.cpn == kept_cpn
                            && a.slot.as_ref().and_then(SlotDep::slot) == Some(kept_key.1.as_str())
                    }));
            let unconditionally_in_sat = (root_slot_unconditional && deep_in_scope)
                || (!self.request.upgrade.empty_tree
                    && self.soundness.complete_graph_vdb_idxs.contains(&kept_idx));
            let same_cpn_rebuildable_new_slot = deep_in_scope
                && self.rebuild_if_new_slot
                && self.request.graph.complete_graph != Some(false)
                && owner_cpn.as_ref() == Some(&vdb_cpn)
                && owner_meta
                    .is_some_and(|om| self.vdb_replacement_accepts_candidate(kept_idx, om));
            if self.vdb_indices_for_cpn(&kept_cpn).len() == 1
                && (unconditionally_in_sat || same_cpn_rebuildable_new_slot)
            {
                continue;
            }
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
                if let Some(blockers) = owner_blockers {
                    let mut matching_soft: Option<&GroundedAtom> = None;
                    let mut matching_hard = false;
                    for b in blockers {
                        if kept_meta.matches_atom(b) {
                            if b.blocker == Blocker::Hard {
                                matching_hard = true;
                                break;
                            }
                            if matching_soft.is_none() {
                                matching_soft = Some(b);
                            }
                        }
                    }
                    if !matching_hard
                        && let Some(soft_atom) = matching_soft
                        && self
                            .vdb_protected_set_label_for_blocker(kept_idx, soft_atom, owner_meta)
                            .is_none()
                    {
                        visiting.insert(kept_idx);
                        let kept_is_protected = self
                            .vdb_required_by_kept_label_inner(
                                kept_idx,
                                owner_meta,
                                owner_blockers,
                                visiting,
                            )
                            .is_some();
                        visiting.remove(&kept_idx);
                        if !kept_is_protected {
                            continue;
                        }
                    }
                }
            }
            if needed_exprs
                .iter()
                .any(|g| !self.is_expr_satisfied_with_swap(g, vdb_idx, owner_meta))
            {
                return Some(format!(
                    "required by installed {}",
                    self.universe.vdb.packages[kept_idx].cpv
                ));
            }
        }
        None
    }

    fn owner_unconditional_blockers(&self, owner_sid: SolvableId) -> Vec<GroundedAtom> {
        let entry = self.state.borrow().arena.solvables[owner_sid.to_index()].clone();
        let meta = self.state.borrow().meta.get(&owner_sid).cloned();
        let cross_root = self.is_cross_root();
        let (kind, eapi, repo, fields): (SolvableKind, &str, Option<&str>, [(DepClass, &str); 5]) =
            match entry {
                SolvableEntry::Ebuild { repo_idx, .. } => {
                    let p = &self.universe.repos.packages[repo_idx];
                    (
                        SolvableKind::Ebuild,
                        &p.eapi,
                        Some(p.repo.as_str()),
                        [
                            (DepClass::Depend, p.depend.as_str()),
                            (DepClass::Rdepend, p.rdepend.as_str()),
                            (DepClass::Pdepend, p.pdepend.as_str()),
                            (DepClass::Bdepend, p.bdepend.as_str()),
                            (DepClass::Idepend, p.idepend.as_str()),
                        ],
                    )
                }
                SolvableEntry::Binpkg { binpkg_idx, .. } => {
                    let p = &self.universe.binpkgs.packages[binpkg_idx];
                    (
                        SolvableKind::Binpkg,
                        &p.eapi,
                        (!p.repo.is_empty()).then_some(p.repo.as_str()),
                        [
                            (DepClass::Rdepend, p.rdepend.as_str()),
                            (DepClass::Pdepend, p.pdepend.as_str()),
                            (DepClass::Idepend, p.idepend.as_str()),
                            (DepClass::Depend, ""),
                            (DepClass::Bdepend, ""),
                        ],
                    )
                }
                _ => return Vec::new(),
            };
        let eapi_num = parse_eapi_num(eapi);
        let enabled = meta
            .as_ref()
            .map(|m| m.eff_use.enabled.clone())
            .unwrap_or_default();
        let updates = self.universe.updates.for_repo(repo);
        let mut out = Vec::new();
        for (class, raw) in fields {
            if !raw.contains('!') {
                continue;
            }
            if !route_dep_class(DepRouteCtx {
                kind,
                class,
                eapi_num,
                cross_root,
                include_vdb_bdeps: false,
                deep_active: false,
                in_complete_graph: false,
                full_complete_graph: false,
                removal_action: false,
            })
            .is_target_root()
            {
                continue;
            }
            if let Ok(mut expr) = parse_dep_expr(raw) {
                rewrite_dep_expr(updates, &mut expr);
                let grounded = ground_dep_expr_for_eapi(&expr, &enabled, eapi);
                collect_unconditional_blocker_atoms(&grounded, &mut out);
            }
        }
        out
    }

    fn cached_vdb_kept_dependents(&self, vdb_idx: usize) -> Vec<(usize, Vec<GroundedExpr>)> {
        if let Some(cached) = self.state.borrow().vdb_kept_dependents_cache.get(&vdb_idx) {
            return cached.clone();
        }
        let target_meta = self.cached_vdb_meta(vdb_idx);
        let target_cpn = target_meta.cpv.cpn();
        let target_aliases: Vec<String> = {
            let mut names: BTreeSet<String> = self
                .universe
                .updates
                .reverse_move_aliases(&target_cpn)
                .into_iter()
                .map(|c| c.package)
                .collect();
            names.insert(self.universe.vdb.packages[vdb_idx].cpn.package.clone());
            names.into_iter().collect()
        };

        let mut dependents = Vec::new();
        for (kept_idx, kept) in self.universe.vdb.packages.iter().enumerate() {
            if kept_idx == vdb_idx {
                continue;
            }
            let kept_meta = self.cached_vdb_meta(kept_idx);
            if kept_meta.cpv.cpn() == target_cpn && kept_meta.slot.slot == target_meta.slot.slot {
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
            let idep = if self.is_cross_root() { "" } else { idepend };
            let kept_repo = (!kept.repo.is_empty()).then_some(kept.repo.as_str());
            let kept_updates = self.universe.updates.for_repo(kept_repo);
            let mentions = target_aliases.iter().any(|pkg| {
                [rdepend, idep, pdepend]
                    .iter()
                    .any(|raw| raw.contains(pkg.as_str()))
            });
            if !mentions {
                continue;
            }
            let mut needed_exprs = Vec::new();
            for raw in [rdepend, idep, pdepend] {
                if raw.trim().is_empty() {
                    continue;
                }
                let Ok(mut expr) = parse_dep_expr(raw) else {
                    continue;
                };
                rewrite_dep_expr(kept_updates, &mut expr);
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
}

/// Collects unconditional runtime blocker atoms (`RDEPEND`/`IDEPEND`/`PDEPEND`)
/// declared by installed VDB packages, indexed by the blocked `Cpn` (`BLK-04`).
pub(super) fn collect_vdb_reverse_blockers(
    universe: &PortageUniverse<'_>,
    dynamic_deps: bool,
    cross_root: bool,
) -> HashMap<Cpn, Vec<VdbReverseBlocker>> {
    let mut by_cpn: HashMap<Cpn, Vec<VdbReverseBlocker>> = HashMap::new();

    for (vdb_idx, vdb) in universe.vdb.packages.iter().enumerate() {
        let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
        let vdb_updates = universe.updates.for_repo(vdb_repo);
        let has_vdb_bang = vdb.rdepend.contains('!')
            || (!cross_root && vdb.idepend.contains('!'))
            || vdb.pdepend.contains('!');
        // Fast path: blockers never carry `:=` slot-op bindings, so reading the
        // live ebuild's runtime dep fields directly avoids full 5-field `DepExpr`
        // parsing/rewriting in `substitute_live_pkg_deps` across all installed VDB pkgs.
        let (rdepend, idepend, pdepend) = if dynamic_deps && vdb_repo.is_some() {
            let (eff_cpv, _) = universe.effective_vdb_cpv_slot(vdb_idx);
            match universe.repos.find(&eff_cpv, vdb_repo) {
                Some(live) if eapi_is_supported(&vdb.eapi) && eapi_is_supported(&live.eapi) => (
                    live.rdepend.as_str(),
                    live.idepend.as_str(),
                    live.pdepend.as_str(),
                ),
                _ if has_vdb_bang => (
                    vdb.rdepend.as_str(),
                    vdb.idepend.as_str(),
                    vdb.pdepend.as_str(),
                ),
                _ => continue,
            }
        } else if has_vdb_bang {
            (
                vdb.rdepend.as_str(),
                vdb.idepend.as_str(),
                vdb.pdepend.as_str(),
            )
        } else {
            continue;
        };
        let idep = if cross_root { "" } else { idepend };
        if !rdepend.contains('!') && !idep.contains('!') && !pdepend.contains('!') {
            continue;
        }
        let vdb_use = universe.effective_vdb_use(vdb_idx);
        for raw in [rdepend, idep, pdepend] {
            if !raw.contains('!') {
                continue;
            }
            if let Ok(mut expr) = parse_dep_expr(raw) {
                rewrite_dep_expr(vdb_updates, &mut expr);
                let grounded = ground_dep_expr(&expr, &vdb_use.enabled);
                collect_unconditional_vdb_blockers(&grounded, vdb_idx, &mut by_cpn);
            }
        }
    }
    by_cpn
}

fn collect_unconditional_blocker_atoms(exprs: &[GroundedExpr], out: &mut Vec<GroundedAtom>) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if a.blocker.is_blocker() => out.push((**a).clone()),
            GroundedExpr::AllOf(v) => collect_unconditional_blocker_atoms(v, out),
            GroundedExpr::Atom(_) | GroundedExpr::AnyOf(_) => {}
        }
    }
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
