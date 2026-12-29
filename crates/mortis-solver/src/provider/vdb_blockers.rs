//! Installed VDB reverse-blocker indexing and kept-VDB dependent lookup
//! (split from `provider/encode.rs` to keep modules lean and cohesive).

use std::collections::{BTreeSet, HashMap};

use mortis_pms::{Cpn, parse_dep_expr};
use mortis_store::use_eval::UseEvaluator;

use super::{CandidateMeta, PortageProvider, SolverData, VdbReverseBlocker};
use crate::depclean_dynamic::eapi_is_supported;
use crate::model::{GroundedExpr, ground_dep_expr};
use crate::updates::{ScopedUpdates, rewrite_dep_expr};

impl PortageProvider<'_> {
    /// Returns `Some("required by installed <cpv>")` when another kept VDB
    /// package depends on `vdb_idx` at runtime (`RDEPEND`/`IDEPEND`/`PDEPEND`)
    /// and installing `owner_meta` would not itself satisfy that expression
    /// (e.g. `|| ( old-alt new-alt )`), so non-deep soft blockers pull `vdb_idx`
    /// into SAT for upgrade rather than aborting in Stage B `verify_no_kept_vdb_broken`.
    pub(super) fn vdb_required_by_kept_label(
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
        let target_aliases: Vec<String> = {
            let mut names: BTreeSet<String> = self
                .updates
                .reverse_move_aliases(&target_cpn)
                .into_iter()
                .map(|c| c.package)
                .collect();
            names.insert(self.data.vdb.packages[vdb_idx].cpn.package.clone());
            names.into_iter().collect()
        };

        let mut dependents = Vec::new();
        for (kept_idx, kept) in self.data.vdb.packages.iter().enumerate() {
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
            let kept_updates = self.updates.for_repo(kept_repo);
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
/// declared by installed VDB packages, indexed by the blocked `Cpn`.
pub(super) fn collect_vdb_reverse_blockers(
    data: &SolverData,
    updates: &ScopedUpdates,
    evaluator: &UseEvaluator,
    dynamic_deps: bool,
    cross_root: bool,
) -> HashMap<Cpn, Vec<VdbReverseBlocker>> {
    let mut by_cpn: HashMap<Cpn, Vec<VdbReverseBlocker>> = HashMap::new();
    let profile_iuse = evaluator.profile_iuse_effective();

    for (vdb_idx, vdb) in data.vdb.packages.iter().enumerate() {
        let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
        let vdb_updates = updates.for_repo(vdb_repo);
        let has_vdb_bang = vdb.rdepend.contains('!')
            || (!cross_root && vdb.idepend.contains('!'))
            || vdb.pdepend.contains('!');
        // Fast path: blockers never carry `:=` slot-op bindings, so reading the
        // live ebuild's runtime dep fields directly avoids full 5-field `DepExpr`
        // parsing/rewriting in `substitute_live_pkg_deps` across all 1,300+ VDB pkgs.
        let (rdepend, idepend, pdepend) = if dynamic_deps {
            let (eff_cpv, _) = updates.effective_vdb_cpv_slot(vdb);
            match data.repos.find(&eff_cpv, vdb_repo) {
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
        for raw in [rdepend, idep, pdepend] {
            if !raw.contains('!') {
                continue;
            }
            if let Ok(mut expr) = parse_dep_expr(raw) {
                rewrite_dep_expr(vdb_updates, &mut expr);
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
