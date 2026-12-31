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
use crate::model::{DepClass, GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::policy::rank::{
    AnyOfBranchKey, AnyOfBranchTier, AnyOfCohortEntry, promote_any_of_cohort,
};
use crate::policy::routing::{
    DepRouteCtx, DepRouting, SolvableKind, parse_eapi_num, route_dep_class,
};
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
    /// Scores one `AnyOfBranch` into a derived [`AnyOfBranchKey`] (`RANK-02`,
    /// lower key wins).
    pub(super) fn score_any_of_branch(
        &self,
        owner_sid: Option<SolvableId>,
        items: &[BranchItem],
        branch_idx: usize,
    ) -> AnyOfBranchKey {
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
                    let vdb_hit = self.has_matching_vdb(atom, self.request.upgrade.empty_tree);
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
                                        (!self.request.upgrade.empty_tree
                                            || !self.is_vdb_force_rebuilt(vi))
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
                        .map(|(own, it, bi)| self.score_any_of_branch(*own, it, *bi).tier)
                        .min()
                        .unwrap_or(AnyOfBranchTier::Unviable);
                    if best_tier > AnyOfBranchTier::VdbInGraph {
                        all_vdb_in_graph = false;
                    }
                    if best_tier > AnyOfBranchTier::Vdb {
                        all_vdb = false;
                    }
                    if best_tier > AnyOfBranchTier::RootTarget {
                        all_root_targeted = false;
                    }
                    if best_tier > AnyOfBranchTier::InGraph {
                        all_in_graph = false;
                    }
                    if best_tier > AnyOfBranchTier::UpgradableVdb {
                        all_upgradable_vdb = false;
                    }
                    if best_tier > AnyOfBranchTier::Binpkg {
                        all_binpkg = false;
                    }
                    if best_tier == AnyOfBranchTier::ViableBlockingVdb {
                        blocks_installed_vdb = true;
                    }
                    if best_tier > AnyOfBranchTier::ViableBlockingVdb {
                        all_viable = false;
                    }
                }
            }
        }

        let tier = if all_vdb_in_graph {
            AnyOfBranchTier::VdbInGraph
        } else if all_vdb {
            AnyOfBranchTier::Vdb
        } else if all_root_targeted {
            AnyOfBranchTier::RootTarget
        } else if all_in_graph {
            AnyOfBranchTier::InGraph
        } else if all_upgradable_vdb {
            AnyOfBranchTier::UpgradableVdb
        } else if all_binpkg {
            AnyOfBranchTier::Binpkg
        } else if all_viable && !blocks_installed_vdb {
            AnyOfBranchTier::Viable
        } else if all_viable {
            AnyOfBranchTier::ViableBlockingVdb
        } else {
            AnyOfBranchTier::Unviable
        };
        AnyOfBranchKey { tier, branch_idx }
    }

    /// Ranks all sibling branches of one `|| ( ... )` group by Portage
    /// `dep_zapdeps` precedence (`RANK-02`). Outside `--emptytree` (which
    /// preserves `COMPATIBILITY.md` §5's already-in-graph tier preference),
    /// already-in-graph (`tier <= InGraph`) and CPN-installed viable
    /// non-blocking branches share the top cohort promoted via
    /// [`promote_any_of_cohort`].
    pub(super) fn rank_any_of_branches(
        &self,
        branches: &[(SolvableId, Option<SolvableId>, Vec<BranchItem>, usize)],
    ) -> Vec<SolvableId> {
        if branches.len() <= 1 {
            return branches.iter().map(|b| b.0).collect();
        }
        let owner_sid = branches[0].1;
        let is_root = owner_sid.is_none();
        if self.request.upgrade.empty_tree {
            let mut scored: Vec<(AnyOfBranchKey, SolvableId)> = branches
                .iter()
                .map(|(sid, own, items, bidx)| (self.score_any_of_branch(*own, items, *bidx), *sid))
                .collect();
            scored.sort_by_key(|(score, _)| *score);
            return scored.into_iter().map(|(_, sid)| sid).collect();
        }
        let want_update = if is_root {
            self.request.upgrade.update
        } else {
            self.request.upgrade.update && self.request.upgrade.deep
        };

        let mut cohort: Vec<AnyOfCohortEntry> = Vec::new();
        let mut rest: Vec<(AnyOfBranchKey, SolvableId)> = Vec::new();

        for (sid, own, items, bidx) in branches {
            let key = self.score_any_of_branch(*own, items, *bidx);
            if key.tier <= AnyOfBranchTier::Viable {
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
                let in_cpn_cohort = key.tier <= AnyOfBranchTier::InGraph
                    || (all_cpn_installed && saw_installed_cpn);
                if in_cpn_cohort {
                    cohort.push(AnyOfCohortEntry {
                        sid: *sid,
                        all_in_graph: key.tier.is_in_graph(),
                        all_installed_slots: all_cpn_installed && all_installed_slots,
                        cp_best_ver,
                    });
                    continue;
                }
            }
            rest.push((key, *sid));
        }

        promote_any_of_cohort(&mut cohort, want_update);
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
            self.collect_bfs_unconditional_atoms(&cand, false, &mut atoms);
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
        let within_deep = self.request.upgrade.deep && self.slot_within_deep_limit(cpn, slot);
        self.preferred_bfs_candidate_with_scope(cpn, slot, within_deep)
    }

    fn preferred_bfs_candidate_with_scope(
        &self,
        cpn: &Cpn,
        slot: &str,
        deep_in_scope: bool,
    ) -> Option<BfsCandidate> {
        let vdb_opt = self
            .canonical_vdb_idx_for_slot(cpn, slot)
            .map(|vi| (vi, self.cached_vdb_meta(vi)));

        let slot_key = (cpn.clone(), slot.to_owned());
        let is_root = self.root_target_slots.contains(&slot_key);
        let is_reinstall_target = self.reinstall_target_slots.contains(&slot_key);
        let is_preserved = self.preserved_slots.contains(&slot_key);
        let want_check = is_root || deep_in_scope;

        if let Some((vdb_idx, vdb_meta)) = &vdb_opt {
            if self.is_vdb_cli_excluded(*vdb_idx) {
                return Some(BfsCandidate::Vdb {
                    vdb_idx: *vdb_idx,
                    meta: Rc::clone(vdb_meta),
                });
            }
            if !self.request.upgrade.empty_tree {
                let force_rebuild = is_preserved || (is_reinstall_target && !self.is_selective());
                let masked_downgrade = want_check
                    && self.vdb_needs_visible_replacement(
                        *vdb_idx,
                        vdb_meta,
                        self.request.upgrade.update,
                    );
                if !force_rebuild
                    && !masked_downgrade
                    && !(want_check
                        && (self.request.upgrade.update || self.request.upgrade.newrepo))
                {
                    return Some(BfsCandidate::Vdb {
                        vdb_idx: *vdb_idx,
                        meta: Rc::clone(vdb_meta),
                    });
                }
                let best_repl = self.best_visible_bfs_replacement(cpn, slot);
                if !force_rebuild && !masked_downgrade {
                    let upgrade = best_repl.as_ref().is_some_and(|r| {
                        (self.request.upgrade.update && r.meta().cpv.version > vdb_meta.cpv.version)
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

        self.best_visible_bfs_replacement(cpn, slot)
    }

    fn best_visible_bfs_replacement(&self, cpn: &Cpn, slot: &str) -> Option<BfsCandidate> {
        let mut best: Option<BfsCandidate> = None;
        let candidates = self
            .visible_binpkg_candidates(cpn, Some(slot))
            .map(|(binpkg_idx, meta)| BfsCandidate::Binpkg { binpkg_idx, meta })
            .chain(
                self.visible_repo_candidates(cpn, Some(slot))
                    .map(|(repo_idx, meta)| BfsCandidate::Ebuild { repo_idx, meta }),
            );
        for cand in candidates {
            if best
                .as_ref()
                .is_none_or(|cur| self.cmp_replacement(cand.meta(), cur.meta()).is_lt())
            {
                best = Some(cand);
            }
        }
        best
    }

    /// Collects positive atoms of `cand`'s active deps. `depth_scan` (finite
    /// `--deep=<N>` depth BFS) also follows `|| ( ... )` alternatives and skips
    /// the installed-package recursion gate.
    fn collect_bfs_unconditional_atoms(
        &self,
        cand: &BfsCandidate,
        depth_scan: bool,
        out: &mut Vec<GroundedAtom>,
    ) {
        let cross_root = self.is_cross_root();
        let enabled = &cand.meta().eff_use.enabled;
        let strip_built_slots = self.request.upgrade.ignore_built_slot_operator_deps
            && matches!(cand, BfsCandidate::Vdb { .. } | BfsCandidate::Binpkg { .. });
        let parse = |raw: &str, updates: &IndexedUpdates, out: &mut Vec<GroundedAtom>| {
            parse_unconditional_atoms_into(
                raw,
                enabled,
                updates,
                depth_scan,
                strip_built_slots,
                out,
            );
        };
        let include_vdb_bdeps = self.include_vdb_bdeps();
        let live_sub;
        let (kind, eapi_num, updates, fields): (
            SolvableKind,
            u32,
            &IndexedUpdates,
            [(DepClass, &str); 5],
        ) = match cand {
            BfsCandidate::Vdb { vdb_idx, .. } => {
                if !depth_scan
                    && (!self.request.upgrade.deep || !self.vdb_within_deep_limit(*vdb_idx))
                {
                    return;
                }
                let vdb = &self.universe.vdb.packages[*vdb_idx];
                live_sub = self.dynamic_vdb_deps(*vdb_idx);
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
                (
                    SolvableKind::Vdb,
                    parse_eapi_num(&self.universe.vdb_effective_eapi(*vdb_idx)),
                    self.universe.updates.for_repo(vdb_repo),
                    [
                        (DepClass::Rdepend, rdepend),
                        (DepClass::Pdepend, pdepend),
                        (DepClass::Idepend, idepend),
                        (DepClass::Depend, depend),
                        (DepClass::Bdepend, bdepend),
                    ],
                )
            }
            BfsCandidate::Binpkg { binpkg_idx, .. } => {
                let pkg = &self.universe.binpkgs.packages[*binpkg_idx];
                let updates = self
                    .universe
                    .updates
                    .for_repo((!pkg.repo.is_empty()).then_some(pkg.repo.as_str()));
                (
                    SolvableKind::Binpkg,
                    parse_eapi_num(&pkg.eapi),
                    updates,
                    [
                        (DepClass::Rdepend, pkg.rdepend.as_str()),
                        (DepClass::Pdepend, pkg.pdepend.as_str()),
                        (DepClass::Idepend, pkg.idepend.as_str()),
                        (DepClass::Depend, pkg.depend.as_str()),
                        (DepClass::Bdepend, pkg.bdepend.as_str()),
                    ],
                )
            }
            BfsCandidate::Ebuild { repo_idx, .. } => {
                let pkg = &self.universe.repos.packages[*repo_idx];
                let updates = self.universe.updates.for_repo(Some(pkg.repo.as_str()));
                (
                    SolvableKind::Ebuild,
                    parse_eapi_num(&pkg.eapi),
                    updates,
                    [
                        (DepClass::Depend, pkg.depend.as_str()),
                        (DepClass::Rdepend, pkg.rdepend.as_str()),
                        (DepClass::Pdepend, pkg.pdepend.as_str()),
                        (DepClass::Bdepend, pkg.bdepend.as_str()),
                        (DepClass::Idepend, pkg.idepend.as_str()),
                    ],
                )
            }
        };

        for (class, raw) in fields {
            let routing = route_dep_class(DepRouteCtx {
                kind,
                class,
                eapi_num,
                cross_root,
                include_vdb_bdeps,
                deep_active: true,
                in_complete_graph: false,
                full_complete_graph: false,
                removal_action: false,
            });
            match routing {
                DepRouting::FullRequire => parse(raw, updates, out),
                DepRouting::OptionalSatisfiable => {
                    let start = out.len();
                    parse(raw, updates, out);
                    let mut keep_idx = start;
                    for i in start..out.len() {
                        if self.is_atom_satisfiable_for_bdep(&out[i]) {
                            out.swap(keep_idx, i);
                            keep_idx += 1;
                        }
                    }
                    out.truncate(keep_idx);
                }
                _ => {}
            }
        }
    }

    fn best_bfs_slot_for_atom(&self, atom: &GroundedAtom) -> Option<String> {
        self.best_bfs_slot_for_atom_with_scope(atom, None)
    }

    fn best_bfs_slot_for_atom_with_scope(
        &self,
        atom: &GroundedAtom,
        deep_in_scope_override: Option<bool>,
    ) -> Option<String> {
        if let Some(exact) = atom.slot.as_ref().and_then(SlotDep::slot) {
            return Some(exact.to_owned());
        }
        let slots = self.matching_slots_for_cpn(
            &atom.cpn,
            atom.slot.as_ref(),
            match deep_in_scope_override {
                Some(in_scope) => {
                    !self.request.upgrade.empty_tree && !(self.request.upgrade.update && in_scope)
                }
                None => self.prefer_installed_slot(false),
            },
        );
        if slots.len() <= 1 {
            return slots.into_iter().next();
        }
        for s in &slots {
            let cand = match deep_in_scope_override {
                Some(in_scope) => self.preferred_bfs_candidate_with_scope(&atom.cpn, s, in_scope),
                None => self.preferred_bfs_candidate(&atom.cpn, s),
            };
            if let Some(cand) = cand
                && cand.meta().matches_atom(atom)
            {
                return Some(s.clone());
            }
        }
        slots.into_iter().next()
    }

    pub(super) fn ensure_deep_limit_depths(&self) {
        let Some(limit) = self.request.upgrade.deep_limit else {
            return;
        };
        if self.state.borrow().deep_limit_depths.is_none() {
            let depths = self.compute_deep_limit_depths(limit);
            self.state.borrow_mut().deep_limit_depths = Some(depths);
        }
    }

    /// Returns the BFS depth of `(cpn, slot)` when `deep_limit` is set and
    /// `depth <= limit`.
    pub(crate) fn deep_limit_slot_depth(&self, cpn: &Cpn, slot: &str) -> Option<usize> {
        self.ensure_deep_limit_depths();
        self.state
            .borrow()
            .deep_limit_depths
            .as_ref()
            .and_then(|m| m.get(&(cpn.clone(), slot.to_owned())).copied())
    }

    /// Whether `(cpn, slot)` is within finite `--deep=<N>` upgrade/check scope
    /// (`depth <= N`; always `true` when `deep_limit` is unset or `--emptytree`).
    pub(crate) fn slot_within_deep_limit(&self, cpn: &Cpn, slot: &str) -> bool {
        if self.request.upgrade.deep_limit.is_none() || self.request.upgrade.empty_tree {
            return true;
        }
        self.deep_limit_slot_depth(cpn, slot).is_some()
    }

    /// Whether any known slot of `cpn` is within finite `--deep=<N>` scope.
    pub(crate) fn cpn_within_deep_limit(&self, cpn: &Cpn) -> bool {
        if self.request.upgrade.deep_limit.is_none() || self.request.upgrade.empty_tree {
            return true;
        }
        self.ensure_deep_limit_depths();
        let st = self.state.borrow();
        let Some(depths) = st.deep_limit_depths.as_ref() else {
            return true;
        };
        self.known_slots.get(cpn).is_some_and(|slots| {
            slots
                .iter()
                .any(|s| depths.contains_key(&(cpn.clone(), s.clone())))
        })
    }

    /// Whether installed VDB package `vdb_idx` recurses within finite
    /// `--deep=<N>` (`true` when `deep_limit` is unset; `DEP-06`, Portage
    /// `depgraph._want_update_pkg`): an installed package at depth `d` from
    /// the arguments recurses only when `d + 1 <= N`.
    pub(crate) fn vdb_within_deep_limit(&self, vdb_idx: usize) -> bool {
        let Some(limit) = self.request.upgrade.deep_limit else {
            return true;
        };
        let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vdb_idx);
        self.deep_limit_slot_depth(&eff_cpv.cpn(), &eff_slot.slot)
            .is_some_and(|d| d < limit)
    }

    /// Breadth-first depths of `(Cpn, Slot)` keys reachable from root targets
    /// (following every positive edge of each preferred candidate), recording
    /// every key within `depth <= limit`.
    fn compute_deep_limit_depths(&self, limit: usize) -> HashMap<(Cpn, String), usize> {
        let mut depths: HashMap<(Cpn, String), usize> = HashMap::new();
        let mut queue: VecDeque<((Cpn, String), usize)> = VecDeque::new();
        let mut roots: Vec<(Cpn, String)> = self.root_target_slots.iter().cloned().collect();
        roots.sort();
        for key in roots {
            depths.insert(key.clone(), 0);
            if limit > 0 {
                queue.push_back((key, 0));
            }
        }
        let mut atoms = Vec::new();
        while let Some((key, depth)) = queue.pop_front() {
            if depth >= limit || depths.len() >= MAX_REQUIRED_GRAPH_SLOTS {
                continue;
            }
            let Some(cand) = self.preferred_bfs_candidate_with_scope(&key.0, &key.1, true) else {
                continue;
            };
            atoms.clear();
            self.collect_bfs_unconditional_atoms(&cand, true, &mut atoms);
            let next_depth = depth + 1;
            for atom in &atoms {
                if self.is_grounded_provided(atom) {
                    continue;
                }
                let Some(slot) = self.best_bfs_slot_for_atom_with_scope(atom, Some(true)) else {
                    continue;
                };
                let dep_key = (atom.cpn.clone(), slot);
                if !depths.contains_key(&dep_key) {
                    depths.insert(dep_key.clone(), next_depth);
                    if next_depth < limit {
                        queue.push_back((dep_key, next_depth));
                    }
                }
            }
        }
        depths
    }
}

fn parse_unconditional_atoms_into(
    raw: &str,
    enabled: &BTreeSet<String>,
    updates: &IndexedUpdates,
    any_of: bool,
    strip_built_slots: bool,
    out: &mut Vec<GroundedAtom>,
) {
    if raw.trim().is_empty() {
        return;
    }
    if let Ok(mut expr) = parse_dep_expr(raw) {
        rewrite_dep_expr(updates, &mut expr);
        if strip_built_slots {
            super::subslot::strip_built_slot_operator_deps(&mut expr);
        }
        let grounded = ground_dep_expr(&expr, enabled);
        collect_unconditional_positive_atoms(&grounded, any_of, out);
    }
}

/// Collects positive atoms outside `|| ( ... )` groups (or inside them too
/// when `any_of` is set).
fn collect_unconditional_positive_atoms(
    exprs: &[GroundedExpr],
    any_of: bool,
    out: &mut Vec<GroundedAtom>,
) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if !a.blocker.is_blocker() => out.push((**a).clone()),
            GroundedExpr::AllOf(v) => collect_unconditional_positive_atoms(v, any_of, out),
            GroundedExpr::AnyOf(v) if any_of => {
                collect_unconditional_positive_atoms(v, any_of, out);
            }
            GroundedExpr::Atom(_) | GroundedExpr::AnyOf(_) => {}
        }
    }
}
