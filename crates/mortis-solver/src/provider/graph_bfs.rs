//! Lightweight bounded BFS over unconditional (non-`AnyOf`) dependency edges
//! from root targets, pre-computing already-pulled merge-graph slots so
//! `score_any_of_branch` prefers `|| ( ... )` branches already satisfied in the
//! graph (critical for fresh installs and `--emptytree`).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

use mortis_pms::{Cpn, SlotDep, Version, parse_dep_expr};
use resolvo::{DenseIndex, SolvableId};

use super::{CandidateMeta, PortageProvider};
use crate::intern::{BranchItem, SolvableEntry};
use crate::model::{GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::updates::{IndexedUpdates, rewrite_dep_expr};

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
    /// Scores one `AnyOfBranch` by Portage precedence (lower tuple = preferred):
    /// 0: already satisfied by installed VDB AND already in root/merge graph
    ///    (without blocking another installed VDB pkg)
    /// 1: already satisfied by installed VDB (orphan VDB, without blocking
    ///    another installed VDB pkg)
    /// 2: root target
    /// 3: already unconditionally pulled in merge graph
    /// 4: upgradable installed `(Cpn, Slot)` provider (D-17)
    /// 5: binpkg (when `-k/-g`)
    /// 6: viable positive branch
    /// 7: viable branch containing a blocker matching another installed VDB package (D-17)
    /// 8: unviable
    pub(super) fn score_any_of_branch(
        &self,
        owner_sid: Option<SolvableId>,
        items: &[BranchItem],
        branch_idx: usize,
    ) -> (u8, usize) {
        self.ensure_required_graph_slots();
        let owner_meta = owner_sid.and_then(|o| self.state.borrow().meta.get(&o).cloned());

        let mut all_vdb_in_graph = true;
        let mut all_vdb = true;
        let mut all_root_targeted = true;
        let mut all_in_graph = true;
        let mut all_upgradable_vdb = true;
        let mut all_binpkg = self.binpkgs_enabled();
        let mut all_viable = true;
        let mut blocks_installed_vdb = false;

        for item in items {
            match item {
                BranchItem::Atom(atom) => {
                    if atom.blocker.is_blocker() {
                        let hits_other_vdb =
                            self.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
                                let vm = self.cached_vdb_meta(vi);
                                let same_slot_self = owner_meta.as_ref().is_some_and(|om| {
                                    om.cpv.cpn() == vm.cpv.cpn() && om.slot.slot == vm.slot.slot
                                });
                                !same_slot_self && vm.matches_atom(atom)
                            });
                        if hits_other_vdb {
                            blocks_installed_vdb = true;
                            all_vdb_in_graph = false;
                            all_vdb = false;
                            all_root_targeted = false;
                            all_in_graph = false;
                            all_upgradable_vdb = false;
                            all_binpkg = false;
                        }
                        continue;
                    }
                    // Under `--emptytree` (`docs/COMPATIBILITY.md` §5), skip force-rebuilt VDB
                    // entries so an already-in-graph slot (Tier 3) beats redundantly rebuilding
                    // an older installed slot, while Tier 4 still preserves standalone VDB slots.
                    let vdb_hit = self.has_matching_vdb(atom, self.request.empty_tree);
                    if !vdb_hit {
                        all_vdb = false;
                    }
                    let b_hit = self
                        .visible_binpkg_candidates_for_atom(atom, None)
                        .next()
                        .is_some();
                    if all_binpkg && !vdb_hit && !b_hit {
                        all_binpkg = false;
                    }
                    let viable = vdb_hit
                        || b_hit
                        || self
                            .visible_repo_candidates(&atom.cpn, None)
                            .any(|(_, m)| m.matches_atom(atom));
                    if !viable {
                        all_viable = false;
                    }
                    let slots = self.matching_slots_for_cpn(
                        &atom.cpn,
                        atom.slot.as_ref(),
                        self.prefer_installed_slot(false),
                    );
                    let is_root_target_slot = slots.iter().any(|s| {
                        self.root_target_slots
                            .contains(&(atom.cpn.clone(), s.clone()))
                    });
                    let matches_graph_slot = self.matches_required_graph_slot(atom, &slots);
                    let vdb_in_root_slot = vdb_hit
                        && slots.iter().any(|s| {
                            self.root_target_slots
                                .contains(&(atom.cpn.clone(), s.clone()))
                                && self
                                    .canonical_vdb_idx_for_slot(&atom.cpn, s)
                                    .is_some_and(|vi| {
                                        (!self.request.empty_tree || !self.is_vdb_force_rebuilt(vi))
                                            && self.cached_vdb_meta(vi).matches_atom(atom)
                                    })
                        });
                    if !(vdb_hit && (vdb_in_root_slot || matches_graph_slot)) {
                        all_vdb_in_graph = false;
                    }
                    let root_hit = vdb_hit || (viable && is_root_target_slot);
                    if !root_hit {
                        all_root_targeted = false;
                    }
                    let graph_hit = root_hit || matches_graph_slot;
                    if !graph_hit {
                        all_in_graph = false;
                    }
                    let upgradable_vdb_hit = graph_hit
                        || (viable
                            && slots.iter().any(|s| {
                                self.canonical_vdb_idx_for_slot(&atom.cpn, s)
                                    .is_some_and(|vi| {
                                        let vm = self.cached_vdb_meta(vi);
                                        !self.is_vdb_cli_excluded(vi)
                                            && self
                                                .visible_repo_candidates(&atom.cpn, Some(s))
                                                .filter(|(_, m)| m.matches_atom(atom))
                                                .chain(self.visible_binpkg_candidates_for_atom(
                                                    atom,
                                                    Some(s),
                                                ))
                                                .any(|(_, m)| m.cpv.version >= vm.cpv.version)
                                    })
                            }));
                    if !upgradable_vdb_hit {
                        all_upgradable_vdb = false;
                    }
                }
                BranchItem::AnyOf(sub_gid) => {
                    let sub_branches = self.any_of_sub_branches(*sub_gid);
                    let best_tier = sub_branches
                        .iter()
                        .map(|(own, it, bi)| self.score_any_of_branch(*own, it, *bi).0)
                        .min()
                        .unwrap_or(8);
                    if best_tier > 0 {
                        all_vdb_in_graph = false;
                    }
                    if best_tier > 1 {
                        all_vdb = false;
                    }
                    if best_tier > 2 {
                        all_root_targeted = false;
                    }
                    if best_tier > 3 {
                        all_in_graph = false;
                    }
                    if best_tier > 4 {
                        all_upgradable_vdb = false;
                    }
                    if best_tier > 5 {
                        all_binpkg = false;
                    }
                    if best_tier == 7 {
                        blocks_installed_vdb = true;
                    }
                    if best_tier > 7 {
                        all_viable = false;
                    }
                }
            }
        }

        let tier = if all_vdb_in_graph {
            0
        } else if all_vdb {
            1
        } else if all_root_targeted {
            2
        } else if all_in_graph {
            3
        } else if all_upgradable_vdb {
            4
        } else if all_binpkg {
            5
        } else if all_viable && !blocks_installed_vdb {
            6
        } else if all_viable {
            7
        } else {
            8
        };
        (tier, branch_idx)
    }

    /// Ranks all sibling branches of one `|| ( ... )` group by Portage
    /// `dep_zapdeps` precedence (`portage/dep/dep_check.py:378-380, 581-617,
    /// 694-703, 765-810`). Outside `--emptytree` (which preserves §5's
    /// already-in-graph tier preference), already-in-graph (`tier <= 3`) and
    /// CPN-installed viable non-blocking branches share the top cohort
    /// (`preferred_in_graph` = `preferred_installed` = `preferred_any_slot`),
    /// promoting installed-slot branches over new-slot branches when
    /// `!want_update`, promoting higher-version same-CPN upgrades, and
    /// preferring already-in-graph branches without downgrading.
    pub(super) fn rank_any_of_branches(
        &self,
        branches: &[(SolvableId, Option<SolvableId>, Vec<BranchItem>, usize)],
    ) -> Vec<SolvableId> {
        if branches.len() <= 1 {
            return branches.iter().map(|b| b.0).collect();
        }
        let owner_sid = branches[0].1;
        let is_root = owner_sid.is_none();
        if self.request.empty_tree {
            let mut scored: Vec<((u8, usize), SolvableId)> = branches
                .iter()
                .map(|(sid, own, items, bidx)| (self.score_any_of_branch(*own, items, *bidx), *sid))
                .collect();
            scored.sort_by_key(|(score, _)| *score);
            return scored.into_iter().map(|(_, sid)| sid).collect();
        }
        let want_update = if is_root {
            self.request.update
        } else {
            self.request.update && self.request.deep
        };

        struct CohortEntry {
            sid: SolvableId,
            all_in_graph: bool,
            all_installed_slots: bool,
            cp_best_ver: HashMap<Cpn, Version>,
        }

        let mut cohort: Vec<CohortEntry> = Vec::new();
        let mut rest: Vec<((u8, usize), SolvableId)> = Vec::new();

        for (sid, own, items, bidx) in branches {
            let (tier, _) = self.score_any_of_branch(*own, items, *bidx);
            if tier <= 6 {
                let mut cp_best_ver = HashMap::new();
                let mut all_cpn_installed = true;
                let mut all_installed_slots = true;
                let mut saw_installed_cpn = false;
                self.inspect_branch_cp_info(
                    items,
                    is_root,
                    &mut cp_best_ver,
                    &mut all_cpn_installed,
                    &mut all_installed_slots,
                    &mut saw_installed_cpn,
                );
                let in_cpn_cohort = tier <= 3 || (all_cpn_installed && saw_installed_cpn);
                if in_cpn_cohort {
                    cohort.push(CohortEntry {
                        sid: *sid,
                        all_in_graph: matches!(tier, 0 | 2 | 3),
                        all_installed_slots: all_cpn_installed && all_installed_slots,
                        cp_best_ver,
                    });
                    continue;
                }
            }
            rest.push(((tier, *bidx), *sid));
        }

        // Portage `dep_check.py:765-810`: pairwise promotion within the
        // `preferred_in_graph`/`preferred_installed`/`preferred_any_slot` cohort.
        for idx in 1..cohort.len() {
            let mut promote_to = None;
            for j in 0..idx {
                let c1 = &cohort[idx];
                let c2 = &cohort[j];
                if c1.all_installed_slots && !c2.all_installed_slots && !want_update {
                    promote_to = Some(j);
                    break;
                }
                let mut has_upgrade = false;
                let mut has_downgrade = false;
                for (cpn, v1) in &c1.cp_best_ver {
                    if let Some(v2) = c2.cp_best_ver.get(cpn) {
                        match v1.cmp(v2) {
                            std::cmp::Ordering::Greater => has_upgrade = true,
                            std::cmp::Ordering::Less => has_downgrade = true,
                            std::cmp::Ordering::Equal => {}
                        }
                    }
                }
                let prefer_upgrade = has_upgrade && !has_downgrade;
                let prefer_in_graph = c1.all_in_graph
                    && !c2.all_in_graph
                    && !(c2.all_installed_slots && !c1.all_installed_slots && !want_update)
                    && !(has_downgrade && !has_upgrade);
                if prefer_upgrade || prefer_in_graph {
                    promote_to = Some(j);
                    break;
                }
            }
            if let Some(j) = promote_to {
                let entry = cohort.remove(idx);
                cohort.insert(j, entry);
            }
        }

        rest.sort_by_key(|(score, _)| *score);
        cohort
            .into_iter()
            .map(|e| e.sid)
            .chain(rest.into_iter().map(|(_, sid)| sid))
            .collect()
    }

    fn inspect_branch_cp_info(
        &self,
        items: &[BranchItem],
        is_root: bool,
        cp_best_ver: &mut HashMap<Cpn, Version>,
        all_cpn_installed: &mut bool,
        all_installed_slots: &mut bool,
        saw_installed_cpn: &mut bool,
    ) {
        for item in items {
            match item {
                BranchItem::Atom(atom) => {
                    if atom.blocker.is_blocker() || self.is_grounded_provided(atom) {
                        continue;
                    }
                    let vdb_idxs = self.vdb_indices_for_cpn(&atom.cpn);
                    if vdb_idxs.is_empty() {
                        if atom.cpn.category != "virtual" {
                            *all_cpn_installed = false;
                            *all_installed_slots = false;
                        }
                    } else {
                        *saw_installed_cpn = true;
                        if atom.cpn.category != "virtual" {
                            let chosen_slot =
                                if let Some(exact) = atom.slot.as_ref().and_then(SlotDep::slot) {
                                    Some(exact.to_owned())
                                } else {
                                    self.matching_slots_for_cpn(
                                        &atom.cpn,
                                        atom.slot.as_ref(),
                                        self.prefer_installed_slot(is_root),
                                    )
                                    .into_iter()
                                    .find(|s| {
                                        self.canonical_vdb_idx_for_slot(&atom.cpn, s).is_some_and(
                                            |vi| {
                                                !self.is_vdb_force_rebuilt(vi)
                                                    && self.cached_vdb_meta(vi).matches_atom(atom)
                                            },
                                        ) || self.slot_has_visible_match(&atom.cpn, s, atom)
                                    })
                                };
                            if !chosen_slot.is_some_and(|s| {
                                self.canonical_vdb_idx_for_slot(&atom.cpn, &s).is_some()
                            }) {
                                *all_installed_slots = false;
                            }
                        }
                    }
                    let best_ver = self
                        .visible_repo_candidates(&atom.cpn, None)
                        .filter(|(_, m)| m.matches_atom(atom))
                        .chain(self.visible_binpkg_candidates_for_atom(atom, None))
                        .map(|(_, m)| m.cpv.version.clone())
                        .chain(
                            vdb_idxs
                                .iter()
                                .copied()
                                .filter(|&vi| !self.is_vdb_force_rebuilt(vi))
                                .map(|vi| self.cached_vdb_meta(vi))
                                .filter(|m| m.matches_atom(atom))
                                .map(|m| m.cpv.version.clone()),
                        )
                        .max();
                    if let Some(ver) = best_ver {
                        cp_best_ver
                            .entry(atom.cpn.clone())
                            .and_modify(|cur| {
                                if ver > *cur {
                                    *cur = ver.clone();
                                }
                            })
                            .or_insert(ver);
                    }
                }
                BranchItem::AnyOf(sub_gid) => {
                    let sub_branches = self.any_of_sub_branches(*sub_gid);
                    if let Some((_, best_items, _)) = sub_branches
                        .into_iter()
                        .min_by_key(|(own, it, bi)| self.score_any_of_branch(*own, it, *bi))
                    {
                        self.inspect_branch_cp_info(
                            &best_items,
                            is_root,
                            cp_best_ver,
                            all_cpn_installed,
                            all_installed_slots,
                            saw_installed_cpn,
                        );
                    }
                }
            }
        }
    }

    fn any_of_sub_branches(&self, gid: u32) -> Vec<(Option<SolvableId>, Vec<BranchItem>, usize)> {
        let st = self.state.borrow();
        st.arena.any_of_groups[gid as usize]
            .branches
            .iter()
            .filter_map(|&sid| match &st.arena.solvables[sid.to_index()] {
                SolvableEntry::AnyOfBranch {
                    owner_sid,
                    items,
                    branch_idx,
                    ..
                } => Some((*owner_sid, items.clone(), *branch_idx)),
                _ => None,
            })
            .collect()
    }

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
                .is_some_and(|m| m.excluded.is_none() && m.matches_atom(atom))
        })
    }

    fn preferred_bfs_candidate(&self, cpn: &Cpn, slot: &str) -> Option<BfsCandidate> {
        let vdb_opt = self
            .canonical_vdb_idx_for_slot(cpn, slot)
            .map(|vi| (vi, self.cached_vdb_meta(vi)));
        let installed_repo = vdb_opt.as_ref().map(|(_, m)| m.repo.as_str());

        let slot_key = (cpn.clone(), slot.to_owned());
        let is_root = self.root_target_slots.contains(&slot_key);
        let is_reinstall_target = self.reinstall_target_slots.contains(&slot_key);
        let is_preserved = self.preserved_slots.contains(&slot_key);
        let want_check = is_root || self.request.deep;

        if let Some((vdb_idx, vdb_meta)) = &vdb_opt {
            if self.is_vdb_cli_excluded(*vdb_idx) {
                return Some(BfsCandidate::Vdb {
                    vdb_idx: *vdb_idx,
                    meta: Rc::clone(vdb_meta),
                });
            }
            if !self.request.empty_tree {
                let force_rebuild = is_preserved || (is_reinstall_target && !self.is_selective());
                let masked_downgrade = want_check
                    && self.vdb_needs_visible_replacement(*vdb_idx, vdb_meta, self.request.update);
                if !force_rebuild
                    && !masked_downgrade
                    && !(want_check && (self.request.update || self.request.newrepo))
                {
                    return Some(BfsCandidate::Vdb {
                        vdb_idx: *vdb_idx,
                        meta: Rc::clone(vdb_meta),
                    });
                }
                let best_repl = self.best_visible_bfs_replacement(cpn, slot, installed_repo);
                if !force_rebuild && !masked_downgrade {
                    let upgrade = best_repl.as_ref().is_some_and(|r| {
                        (self.request.update && r.meta().cpv.version > vdb_meta.cpv.version)
                            || self.repo_change(vdb_meta, r.meta())
                    });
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
        let candidates = self
            .visible_binpkg_candidates(cpn, Some(slot))
            .map(|(binpkg_idx, meta)| BfsCandidate::Binpkg { binpkg_idx, meta })
            .chain(
                self.visible_repo_candidates(cpn, Some(slot))
                    .map(|(repo_idx, meta)| BfsCandidate::Ebuild { repo_idx, meta }),
            );
        for cand in candidates {
            if best.as_ref().is_none_or(|cur| {
                self.cmp_replacement(cand.meta(), cur.meta(), installed_repo)
                    .is_lt()
            }) {
                best = Some(cand);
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
                let live_sub = self.dynamic_vdb_deps(*vdb_idx);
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
                let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
                let vdb_updates = self.updates.for_repo(vdb_repo);
                let cross_root = self.is_cross_root();
                for raw in [rdepend, pdepend] {
                    parse_unconditional_atoms_into(
                        raw,
                        &meta.eff_use.enabled,
                        Some(vdb_updates),
                        out,
                    );
                }
                if !cross_root {
                    parse_unconditional_atoms_into(
                        idepend,
                        &meta.eff_use.enabled,
                        Some(vdb_updates),
                        out,
                    );
                }
                if self.include_vdb_bdeps() {
                    self.collect_optional_bdep_atoms(
                        depend,
                        bdepend,
                        &meta.eff_use.enabled,
                        Some(vdb_updates),
                        out,
                    );
                }
            }
            BfsCandidate::Binpkg { binpkg_idx, meta } => {
                let pkg = &self.data.binpkgs.packages[*binpkg_idx];
                let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
                let pkg_updates = self.updates.for_repo(pkg_repo);
                for raw in [pkg.rdepend.as_str(), pkg.pdepend.as_str()] {
                    parse_unconditional_atoms_into(
                        raw,
                        &meta.eff_use.enabled,
                        Some(pkg_updates),
                        out,
                    );
                }
                if !self.is_cross_root() {
                    parse_unconditional_atoms_into(
                        pkg.idepend.as_str(),
                        &meta.eff_use.enabled,
                        Some(pkg_updates),
                        out,
                    );
                }
                if self.include_vdb_bdeps() {
                    self.collect_optional_bdep_atoms(
                        pkg.depend.as_str(),
                        pkg.bdepend.as_str(),
                        &meta.eff_use.enabled,
                        Some(pkg_updates),
                        out,
                    );
                }
            }
            BfsCandidate::Ebuild { repo_idx, meta } => {
                let pkg = &self.data.repos.packages[*repo_idx];
                let pkg_updates = self.updates.for_repo(Some(pkg.repo.as_str()));
                for raw in [
                    pkg.depend.as_str(),
                    pkg.rdepend.as_str(),
                    pkg.pdepend.as_str(),
                ] {
                    parse_unconditional_atoms_into(
                        raw,
                        &meta.eff_use.enabled,
                        Some(pkg_updates),
                        out,
                    );
                }
                if !self.is_cross_root() {
                    for raw in [pkg.bdepend.as_str(), pkg.idepend.as_str()] {
                        parse_unconditional_atoms_into(
                            raw,
                            &meta.eff_use.enabled,
                            Some(pkg_updates),
                            out,
                        );
                    }
                }
            }
        }
    }

    fn collect_optional_bdep_atoms(
        &self,
        depend: &str,
        bdepend: &str,
        enabled: &BTreeSet<String>,
        updates: Option<&IndexedUpdates>,
        out: &mut Vec<GroundedAtom>,
    ) {
        let start = out.len();
        parse_unconditional_atoms_into(depend, enabled, updates, out);
        if !self.is_cross_root() {
            parse_unconditional_atoms_into(bdepend, enabled, updates, out);
        }
        let mut keep_idx = start;
        for i in start..out.len() {
            if self.is_atom_satisfiable_for_bdep(&out[i]) {
                out.swap(keep_idx, i);
                keep_idx += 1;
            }
        }
        out.truncate(keep_idx);
    }

    fn best_bfs_slot_for_atom(&self, atom: &GroundedAtom) -> Option<String> {
        if let Some(exact) = atom.slot.as_ref().and_then(SlotDep::slot) {
            return Some(exact.to_owned());
        }
        let slots = self.matching_slots_for_cpn(
            &atom.cpn,
            atom.slot.as_ref(),
            self.prefer_installed_slot(false),
        );
        if slots.len() <= 1 {
            return slots.into_iter().next();
        }
        for s in &slots {
            if let Some(cand) = self.preferred_bfs_candidate(&atom.cpn, s)
                && cand.meta().matches_atom(atom)
            {
                return Some(s.clone());
            }
        }
        slots.into_iter().next()
    }
}

fn parse_unconditional_atoms_into(
    raw: &str,
    enabled: &BTreeSet<String>,
    updates: Option<&IndexedUpdates>,
    out: &mut Vec<GroundedAtom>,
) {
    if raw.trim().is_empty() {
        return;
    }
    if let Ok(mut expr) = parse_dep_expr(raw) {
        if let Some(u) = updates {
            rewrite_dep_expr(u, &mut expr);
        }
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
