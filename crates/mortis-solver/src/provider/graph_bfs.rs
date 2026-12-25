//! Lightweight bounded BFS over unconditional (non-`AnyOf`) dependency edges
//! from root targets, pre-computing already-pulled merge-graph slots so
//! `score_any_of_branch` prefers `|| ( ... )` branches already satisfied in the
//! graph (critical for fresh installs and `--emptytree`).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

use mortis_pms::{Cpn, SlotDep, parse_dep_expr};

use super::{CandidateMeta, PortageProvider};
use crate::model::{GroundedAtom, GroundedExpr, ground_dep_expr};

const MAX_REQUIRED_GRAPH_SLOTS: usize = 8192;

enum BfsCandidate {
    Vdb {
        vdb_idx: usize,
        meta: Rc<CandidateMeta>,
    },
    Binpkg {
        binpkg_idx: usize,
        meta: Rc<CandidateMeta>,
    },
    Ebuild {
        repo_idx: usize,
        meta: Rc<CandidateMeta>,
    },
}

impl BfsCandidate {
    fn meta(&self) -> &Rc<CandidateMeta> {
        match self {
            Self::Vdb { meta, .. } | Self::Binpkg { meta, .. } | Self::Ebuild { meta, .. } => meta,
        }
    }
}

impl PortageProvider<'_> {
    /// Lazily computes the set of `(Cpn, Slot)` pairs unconditionally pulled
    /// into the merge graph from `root_target_slots` (following non-`AnyOf`
    /// edges of each preferred candidate), mapped to that slot's preferred
    /// [`CandidateMeta`].
    pub(super) fn ensure_required_graph_slots(&self) {
        if self.state.borrow().required_graph_slots.is_some() {
            return;
        }
        let mut required: HashMap<(Cpn, String), Rc<CandidateMeta>> = HashMap::new();
        let mut queue: VecDeque<BfsCandidate> = VecDeque::new();
        let mut roots: Vec<(Cpn, String)> = self.root_target_slots.iter().cloned().collect();
        roots.sort();
        for key in roots {
            if required.len() >= MAX_REQUIRED_GRAPH_SLOTS {
                break;
            }
            if let Some(cand) = self.preferred_bfs_candidate(&key.0, &key.1) {
                required.insert(key, Rc::clone(cand.meta()));
                queue.push_back(cand);
            }
        }

        let mut atoms = Vec::new();
        while let Some(cand) = queue.pop_front() {
            atoms.clear();
            self.collect_bfs_unconditional_atoms(&cand, &mut atoms);
            for atom in &atoms {
                if self.is_grounded_provided(atom) {
                    continue;
                }
                let Some(dep_slot) = self.best_bfs_slot_for_atom(atom) else {
                    continue;
                };
                let dep_key = (atom.cpn.clone(), dep_slot);
                if required.contains_key(&dep_key) {
                    continue;
                }
                if required.len() >= MAX_REQUIRED_GRAPH_SLOTS {
                    break;
                }
                if let Some(dep_cand) = self.preferred_bfs_candidate(&dep_key.0, &dep_key.1) {
                    required.insert(dep_key, Rc::clone(dep_cand.meta()));
                    queue.push_back(dep_cand);
                }
            }
        }

        self.state.borrow_mut().required_graph_slots = Some(required);
    }

    pub(super) fn matches_required_graph_slot(
        &self,
        atom: &GroundedAtom,
        slots: &[String],
    ) -> bool {
        let st = self.state.borrow();
        let Some(req_map) = st.required_graph_slots.as_ref() else {
            return false;
        };
        slots.iter().any(|s| {
            req_map
                .get(&(atom.cpn.clone(), s.clone()))
                .is_some_and(|m| {
                    m.excluded.is_none()
                        && atom.matches_full(
                            &m.cpv,
                            &m.slot,
                            (!m.repo.is_empty()).then_some(m.repo.as_str()),
                            &m.eff_use.iuse_effective,
                            &m.eff_use.enabled,
                        )
                })
        })
    }

    fn preferred_bfs_candidate(&self, cpn: &Cpn, slot: &str) -> Option<BfsCandidate> {
        let vdb_opt = self.data.vdb.by_cpn.get(cpn).and_then(|idxs| {
            idxs.iter()
                .copied()
                .find(|&vi| self.data.vdb.packages[vi].slot.slot == slot)
                .map(|vi| (vi, self.cached_vdb_meta(vi)))
        });
        let installed_repo = vdb_opt.as_ref().map(|(_, m)| m.repo.as_str());

        let slot_key = (cpn.clone(), slot.to_owned());
        let is_root = self.root_target_slots.contains(&slot_key);
        let is_explicit = self.explicit_target_slots.contains(&slot_key);
        let is_preserved = self.preserved_slots.contains(&slot_key);
        let want_check = is_root || self.request.deep;

        if !self.request.empty_tree
            && let Some((vdb_idx, vdb_meta)) = &vdb_opt
        {
            let force_rebuild = is_preserved
                || (is_explicit
                    && !self.request.noreplace
                    && !self.request.update
                    && !self.request.newuse
                    && !self.request.changed_use
                    && !self.request.changed_slot);
            if !force_rebuild && !(want_check && self.request.update) {
                return Some(BfsCandidate::Vdb {
                    vdb_idx: *vdb_idx,
                    meta: Rc::clone(vdb_meta),
                });
            }
            let best_repl = self.best_visible_bfs_replacement(cpn, slot, installed_repo);
            if !force_rebuild {
                let upgrade = best_repl
                    .as_ref()
                    .is_some_and(|r| r.meta().cpv.version > vdb_meta.cpv.version);
                if !upgrade {
                    return Some(BfsCandidate::Vdb {
                        vdb_idx: *vdb_idx,
                        meta: Rc::clone(vdb_meta),
                    });
                }
            }
            return best_repl.or_else(|| {
                Some(BfsCandidate::Vdb {
                    vdb_idx: *vdb_idx,
                    meta: Rc::clone(vdb_meta),
                })
            });
        }

        self.best_visible_bfs_replacement(cpn, slot, installed_repo)
    }

    fn best_visible_bfs_replacement(
        &self,
        cpn: &Cpn,
        slot: &str,
        installed_repo: Option<&str>,
    ) -> Option<BfsCandidate> {
        let mut best: Option<BfsCandidate> = None;
        if self.binpkgs_enabled()
            && let Some(idxs) = self.data.binpkgs.by_cpn.get(cpn)
        {
            for &binpkg_idx in idxs {
                let p = &self.data.binpkgs.packages[binpkg_idx];
                if p.slot.slot != slot || (p.is_remote && !self.remote_binpkgs_enabled()) {
                    continue;
                }
                let meta = self.cached_binpkg_meta(binpkg_idx);
                if meta.excluded.is_some() {
                    continue;
                }
                if best.as_ref().is_none_or(|cur| {
                    self.cmp_replacement(&meta, cur.meta(), installed_repo)
                        .is_lt()
                }) {
                    best = Some(BfsCandidate::Binpkg { binpkg_idx, meta });
                }
            }
        }
        if !self.request.usepkgonly
            && let Some(idxs) = self.data.repos.by_cpn.get(cpn)
        {
            for &repo_idx in idxs {
                if self.data.repos.packages[repo_idx].slot.slot != slot {
                    continue;
                }
                let meta = self.cached_repo_meta(repo_idx);
                if meta.excluded.is_some() {
                    continue;
                }
                if best.as_ref().is_none_or(|cur| {
                    self.cmp_replacement(&meta, cur.meta(), installed_repo)
                        .is_lt()
                }) {
                    best = Some(BfsCandidate::Ebuild { repo_idx, meta });
                }
            }
        }
        best
    }

    fn collect_bfs_unconditional_atoms(&self, cand: &BfsCandidate, out: &mut Vec<GroundedAtom>) {
        match cand {
            BfsCandidate::Vdb { vdb_idx, meta } => {
                if !self.request.deep {
                    return;
                }
                let vdb = &self.data.vdb.packages[*vdb_idx];
                let live_sub = self.dynamic_vdb_deps(vdb);
                let (rdepend, idepend, pdepend, depend, bdepend) = match &live_sub {
                    Some(sub) => (
                        sub.rdepend.as_str(),
                        sub.idepend.as_str(),
                        sub.pdepend.as_str(),
                        sub.depend.as_str(),
                        sub.bdepend.as_str(),
                    ),
                    None => (
                        vdb.rdepend.as_str(),
                        vdb.idepend.as_str(),
                        vdb.pdepend.as_str(),
                        vdb.depend.as_str(),
                        vdb.bdepend.as_str(),
                    ),
                };
                let mut raws = vec![rdepend, idepend, pdepend];
                if self.request.with_bdeps == Some(true) {
                    raws.push(depend);
                    raws.push(bdepend);
                }
                for raw in raws {
                    parse_unconditional_atoms_into(raw, &meta.eff_use.enabled, out);
                }
            }
            BfsCandidate::Binpkg { binpkg_idx, meta } => {
                let pkg = &self.data.binpkgs.packages[*binpkg_idx];
                for raw in [
                    pkg.idepend.as_str(),
                    pkg.rdepend.as_str(),
                    pkg.pdepend.as_str(),
                ] {
                    parse_unconditional_atoms_into(raw, &meta.eff_use.enabled, out);
                }
            }
            BfsCandidate::Ebuild { repo_idx, meta } => {
                let pkg = &self.data.repos.packages[*repo_idx];
                for raw in [
                    pkg.bdepend.as_str(),
                    pkg.depend.as_str(),
                    pkg.idepend.as_str(),
                    pkg.rdepend.as_str(),
                    pkg.pdepend.as_str(),
                ] {
                    parse_unconditional_atoms_into(raw, &meta.eff_use.enabled, out);
                }
            }
        }
    }

    fn best_bfs_slot_for_atom(&self, atom: &GroundedAtom) -> Option<String> {
        if let Some(exact) = atom.slot.as_ref().and_then(SlotDep::slot) {
            return Some(exact.to_owned());
        }
        let slots = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
        if slots.len() <= 1 {
            return slots.into_iter().next();
        }
        for s in &slots {
            if let Some(cand) = self.preferred_bfs_candidate(&atom.cpn, s) {
                let m = cand.meta();
                if atom.matches_full(
                    &m.cpv,
                    &m.slot,
                    (!m.repo.is_empty()).then_some(m.repo.as_str()),
                    &m.eff_use.iuse_effective,
                    &m.eff_use.enabled,
                ) {
                    return Some(s.clone());
                }
            }
        }
        slots.into_iter().next()
    }
}

fn parse_unconditional_atoms_into(
    raw: &str,
    enabled: &BTreeSet<String>,
    out: &mut Vec<GroundedAtom>,
) {
    if raw.trim().is_empty() {
        return;
    }
    if let Ok(expr) = parse_dep_expr(raw) {
        let grounded = ground_dep_expr(&expr, enabled);
        collect_unconditional_positive_atoms(&grounded, out);
    }
}

fn collect_unconditional_positive_atoms(exprs: &[GroundedExpr], out: &mut Vec<GroundedAtom>) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if !a.blocker.is_blocker() => out.push((**a).clone()),
            GroundedExpr::AllOf(v) => collect_unconditional_positive_atoms(v, out),
            GroundedExpr::Atom(_) | GroundedExpr::AnyOf(_) => {}
        }
    }
}
