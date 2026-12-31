//! Slot resolution and encoding of grounded PMS expressions into `resolvo`
//! requirements, unions, blockers, and `AnyOf` groups.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_pms::{Blocker, Cpn, SlotDep};
use resolvo::{ConditionalRequirement, DenseIndex, NameId, Requirement, SolvableId, VersionSetId};

use super::{CandidateMeta, PortageProvider};
use crate::intern::{BranchItem, InternArena, NameKey, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, GroundedAtom, GroundedExpr};
use crate::policy::rank::SlotRankKey;

impl PortageProvider<'_> {
    pub(super) fn record_missed_uncached(&self, cpn: &Cpn) {
        let uncached = self.universe.repos.has_uncached(cpn);
        let unvalidated = self.universe.repos.has_unvalidated_md5(cpn);
        if uncached || unvalidated {
            let mut st = self.state.borrow_mut();
            if uncached {
                st.missed_uncached_cpns.insert(cpn.clone());
            }
            if unvalidated {
                st.missed_unvalidated_md5_cpns.insert(cpn.clone());
            }
        }
    }

    pub(super) fn take_missed_uncached(&self) -> (BTreeSet<Cpn>, BTreeSet<Cpn>) {
        let mut st = self.state.borrow_mut();
        (
            std::mem::take(&mut st.missed_uncached_cpns),
            std::mem::take(&mut st.missed_unvalidated_md5_cpns),
        )
    }

    /// Whether unslotted/`*` slot ranking prefers already-installed slots over
    /// uninstalled higher-version slots (matching Portage `_want_update_pkg`).
    pub(super) fn prefer_installed_slot(&self, is_root: bool) -> bool {
        if self.request.upgrade.empty_tree {
            return false;
        }
        if is_root {
            !self.request.upgrade.update
        } else {
            !(self.request.upgrade.update && self.request.upgrade.deep)
        }
    }

    pub(super) fn prefer_installed_slot_for_cpn(&self, is_root: bool, cpn: &Cpn) -> bool {
        if is_root || self.request.upgrade.deep_limit.is_none() {
            return self.prefer_installed_slot(is_root);
        }
        if self.request.upgrade.empty_tree {
            return false;
        }
        !(self.request.upgrade.update
            && self.request.upgrade.deep
            && self.cpn_within_deep_limit(cpn))
    }

    pub(super) fn matching_slots_for_cpn(
        &self,
        cpn: &Cpn,
        slot_dep: Option<&SlotDep>,
        prefer_installed_slot: bool,
    ) -> Vec<String> {
        self.record_missed_uncached(cpn);
        if let Some(exact_slot) = slot_dep.and_then(SlotDep::slot) {
            return vec![exact_slot.to_owned()];
        }
        let cache_key = (cpn.clone(), prefer_installed_slot);
        if let Some(cached) = self.state.borrow().ranked_slots_cache.get(&cache_key) {
            return cached.clone();
        }
        let slots = self.known_slots.get(cpn).cloned().unwrap_or_default();
        if slots.is_empty() {
            return vec!["0".to_owned()];
        }
        let mut superseded_slots: HashSet<String> = HashSet::new();
        let mut changed_slot_targets: HashSet<String> = HashSet::new();
        if self.request.upgrade.changed_slot {
            for s in &slots {
                if let Some(vi) = self.canonical_vdb_idx_for_slot(cpn, s)
                    && let Some(new_slot) = self.changed_main_slot_for_vdb(vi)
                {
                    superseded_slots.insert(s.clone());
                    changed_slot_targets.insert(new_slot);
                }
            }
        }

        let mut ranked: Vec<SlotRankKey> = slots
            .into_iter()
            .map(|slot| {
                let vdb_info = self
                    .canonical_vdb_idx_for_slot(cpn, &slot)
                    .map(|vi| (vi, self.cached_vdb_meta(vi)));
                let vdb_ver = vdb_info.as_ref().map(|(_, m)| m.cpv.version.clone());
                let vdb_viable = vdb_info.as_ref().is_some_and(|(vi, m)| {
                    !self.request.upgrade.empty_tree
                        && (self.is_vdb_cli_excluded(*vi)
                            || !self.vdb_needs_visible_replacement(*vi, m, !prefer_installed_slot))
                });
                let has_vdb = vdb_viable;
                let mut verified_non_vdb_max: Option<mortis_pms::Version> = None;
                let mut unverified_binpkg_max: Option<mortis_pms::Version> = None;
                for (_, m) in self
                    .visible_repo_candidates(cpn, Some(&slot))
                    .chain(self.visible_binpkg_candidates(cpn, Some(&slot)))
                {
                    let slot_max = if m.binpkg_no_equiv_ebuild {
                        &mut unverified_binpkg_max
                    } else {
                        &mut verified_non_vdb_max
                    };
                    if slot_max.as_ref().is_none_or(|cur| m.cpv.version > *cur) {
                        *slot_max = Some(m.cpv.version.clone());
                    }
                }
                let has_verified_viable = verified_non_vdb_max.is_some() || vdb_viable;
                let has_viable = has_verified_viable || unverified_binpkg_max.is_some();
                let non_vdb_max = if has_verified_viable {
                    verified_non_vdb_max
                } else {
                    unverified_binpkg_max
                };
                let max_viable_ver = if vdb_viable {
                    non_vdb_max.into_iter().chain(vdb_ver.clone()).max()
                } else {
                    non_vdb_max
                };
                let max_any_ver = self
                    .universe
                    .repos
                    .get(cpn)
                    .filter(|p| p.slot.slot == slot)
                    .map(|p| p.cpv.version.clone())
                    .chain(self.binpkg_indices_for_cpn(cpn).iter().filter_map(|&bi| {
                        let p = &self.universe.binpkgs.packages[bi];
                        let (eff_cpv, eff_slot) =
                            self.universe.updates.effective_binpkg_cpv_slot(p);
                        (eff_slot.slot == slot).then_some(eff_cpv.version)
                    }))
                    .chain(vdb_ver)
                    .max();
                SlotRankKey {
                    is_superseded: superseded_slots.contains(&slot),
                    is_changed_target: Reverse(changed_slot_targets.contains(&slot)),
                    has_verified_viable: Reverse(has_verified_viable),
                    has_viable: Reverse(has_viable),
                    prefer_installed_vdb: Reverse(prefer_installed_slot && has_vdb),
                    max_viable_ver: Reverse(max_viable_ver),
                    max_any_ver: Reverse(max_any_ver),
                    slot: Reverse(slot),
                }
            })
            .collect();
        ranked.sort();
        let ordered: Vec<String> = ranked.into_iter().map(|r| r.slot.0).collect();
        self.state
            .borrow_mut()
            .ranked_slots_cache
            .insert(cache_key, ordered.clone());
        ordered
    }

    /// Encodes a positive root target atom (`@world`/`@system`/`@profile`/CLI):
    /// for unslotted atoms under `-u`/`-e`/`-N`/`-U`/`--changed-slot`, keeps
    /// the true unslotted union as the hard requirement (allowing newer slots
    /// like `gcc:15` to be installed) while registering each active installed
    /// slot as a soft requirement so all unblocked installed slots upgrade
    /// without hard-pinning obsolete or soft-blocked slots.
    pub(super) fn encode_root_positive_atom(
        &self,
        atom: &GroundedAtom,
        reqs: &mut Vec<ConditionalRequirement>,
        soft_reqs: &mut Vec<SolvableId>,
    ) {
        let multi_slot_mode = self.request.upgrade.update
            || self.request.upgrade.empty_tree
            || self.request.upgrade.newuse
            || self.request.upgrade.changed_use
            || self.request.upgrade.changed_slot
            || self.request.upgrade.changed_deps;
        if multi_slot_mode && atom.slot.as_ref().and_then(SlotDep::slot).is_none() {
            let ranked = self.matching_slots_for_cpn(
                &atom.cpn,
                atom.slot.as_ref(),
                self.prefer_installed_slot(true),
            );
            let mut target_slots: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            let mut remapped_any = false;
            let mut installed_match_count = 0usize;

            for s in &ranked {
                let Some(vi) = self.canonical_vdb_idx_for_slot(&atom.cpn, s) else {
                    continue;
                };
                if !self.cached_vdb_meta(vi).matches_atom(atom) {
                    continue;
                }
                installed_match_count += 1;
                if self.request.upgrade.changed_slot
                    && let Some(new_slot) = self.changed_main_slot_for_vdb(vi)
                    && self.slot_has_visible_match(&atom.cpn, &new_slot, atom)
                {
                    remapped_any = true;
                    if seen.insert(new_slot.clone()) {
                        target_slots.push(new_slot);
                    }
                    continue;
                }
                if seen.insert(s.clone()) {
                    target_slots.push(s.clone());
                }
            }

            if remapped_any && installed_match_count <= 1 && !target_slots.is_empty() {
                let mut st = self.state.borrow_mut();
                for s in target_slots {
                    let name = st.arena.intern_pkg_slot(atom.cpn.clone(), s);
                    let vs = st.arena.intern_vs(VersionSetKey::Atom {
                        name,
                        atom: atom.clone(),
                    });
                    reqs.push(ConditionalRequirement::from(Requirement::Single(vs)));
                }
                return;
            }

            // Only emit installed-slot soft requirements when multiple matching
            // slots are already installed (`installed_match_count > 1`). When a
            // single installed slot is superseded by a newly added repo slot
            // under unslotted `@world`, match Portage 3.0.83 by installing only
            // `[NS]` instead of wastefully upgrading the superseded older slot.
            if installed_match_count > 1 && !target_slots.is_empty() {
                // Hard requirement: at least one matching slot (ranked with
                // newest visible slot first under `-u`, e.g. `gcc:15`).
                let hard_req = self.encode_positive_atom(atom, None, None);
                reqs.push(ConditionalRequirement::from(hard_req));

                // Soft requirements: upgrade/rebuild every unblocked installed
                // slot without hard-pinning obsolete/blocked slots.
                let mut st = self.state.borrow_mut();
                for s in target_slots {
                    let mut slot_atom = atom.clone();
                    slot_atom.slot = Some(SlotDep::Exact(s, None));
                    let label = slot_atom.to_string();
                    let (gid, _) = st.arena.alloc_any_of(
                        None,
                        vec![(vec![BranchItem::Atom(Box::new(slot_atom))], label)],
                    );
                    if let Some(&branch_sid) = st.arena.any_of_groups[gid as usize].branches.first()
                    {
                        soft_reqs.push(branch_sid);
                    }
                }
                return;
            }
        }

        let req = self.encode_positive_atom(atom, None, None);
        reqs.push(ConditionalRequirement::from(req));
    }

    /// If the highest-version installed VDB package matching `atom` is exempt
    /// via `--exclude`, returns its slot (Portage `_want_update_pkg == False`
    /// keeps that installed slot for non-root dependencies).
    pub(super) fn highest_matching_vdb_excluded_slot(&self, atom: &GroundedAtom) -> Option<String> {
        let (vi, meta) = self
            .vdb_indices_for_cpn(&atom.cpn)
            .iter()
            .copied()
            .filter_map(|vi| {
                let m = self.cached_vdb_meta(vi);
                m.matches_atom(atom).then_some((vi, m))
            })
            .max_by(|a, b| a.1.cpv.version.cmp(&b.1.cpv.version))?;
        self.is_vdb_cli_excluded(vi).then(|| meta.slot.slot.clone())
    }

    /// Returns preference-ordered candidate slots for positive `atom` after
    /// applying `--changed-slot` supersession pruning and non-root `--exclude`
    /// installed-VDB preservation.
    pub(super) fn effective_slots_for_atom(
        &self,
        atom: &GroundedAtom,
        is_root: bool,
    ) -> Vec<String> {
        let mut slots = self.matching_slots_for_cpn(
            &atom.cpn,
            atom.slot.as_ref(),
            self.prefer_installed_slot_for_cpn(is_root, &atom.cpn),
        );
        // In selective mode the highest visible ebuild can pull in a new
        // slot only when it changes the installed package's origin.
        if self.request.upgrade.newrepo
            && !self.request.upgrade.update
            && !self.request.binpkg.usepkgonly
            && (is_root || (self.request.upgrade.deep && self.cpn_within_deep_limit(&atom.cpn)))
            && slots.len() > 1
            && let Some(best) = self.best_newrepo_ebuild(atom)
            && let Some((vi, installed)) = self
                .vdb_indices_for_cpn(&atom.cpn)
                .iter()
                .copied()
                .map(|vi| (vi, self.cached_vdb_meta(vi)))
                .filter(|(_, m)| m.matches_atom(atom))
                .max_by(|(_, a), (_, b)| a.cpv.version.cmp(&b.cpv.version))
            && !self.is_vdb_cli_excluded(vi)
            && best.repo != installed.repo
            && let Some(pos) = slots.iter().position(|s| *s == best.slot.slot)
        {
            slots[..=pos].rotate_right(1);
        }
        if self.request.upgrade.changed_slot && atom.slot.as_ref().and_then(SlotDep::slot).is_none()
        {
            let mut drop_slots: HashSet<String> = HashSet::new();
            for s in &slots {
                let in_scope = (self.request.upgrade.deep
                    && self.slot_within_deep_limit(&atom.cpn, s))
                    || self
                        .root_target_slots
                        .contains(&(atom.cpn.clone(), s.clone()));
                if !in_scope {
                    continue;
                }
                if let Some(vi) = self.canonical_vdb_idx_for_slot(&atom.cpn, s)
                    && let Some(new_slot) = self.changed_main_slot_for_vdb(vi)
                    && self.slot_has_visible_match(&atom.cpn, &new_slot, atom)
                {
                    drop_slots.insert(s.clone());
                }
            }
            if !drop_slots.is_empty() && drop_slots.len() < slots.len() {
                slots.retain(|s| !drop_slots.contains(s));
            }
        }
        if !is_root
            && slots.len() > 1
            && let Some(excl_slot) = self.highest_matching_vdb_excluded_slot(atom)
            && let Some(pos) = slots.iter().position(|s| s == &excl_slot)
            && pos > 0
        {
            let s = slots.remove(pos);
            slots.insert(0, s);
        }
        slots
    }

    pub(super) fn intern_atom_slots_req(
        &self,
        atom: &GroundedAtom,
        slots: &[String],
    ) -> Requirement {
        let mut st = self.state.borrow_mut();
        if slots.len() == 1 {
            let name = st.arena.intern_pkg_slot(atom.cpn.clone(), slots[0].clone());
            let vs = st.arena.intern_vs(VersionSetKey::Atom {
                name,
                atom: atom.clone(),
            });
            Requirement::Single(vs)
        } else {
            let sets: Vec<VersionSetId> = slots
                .iter()
                .map(|s| {
                    let name = st.arena.intern_pkg_slot(atom.cpn.clone(), s.clone());
                    st.arena.intern_vs(VersionSetKey::Atom {
                        name,
                        atom: atom.clone(),
                    })
                })
                .collect();
            Requirement::Union(st.arena.intern_union(sets))
        }
    }

    /// Returns `true` if `slot` has at least one candidate (VDB, repo, or
    /// enabled binpkg, ignoring visibility & USE) matching `atom`'s CPV/slot/repo.
    fn slot_has_any_cpv_repo_match(&self, atom: &GroundedAtom, slot: &str) -> bool {
        self.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
            let m = self.cached_vdb_meta(vi);
            m.slot.slot == slot && m.matches_atom_ignoring_use(atom)
        }) || self.universe.repos.get(&atom.cpn).any(|p| {
            p.slot.slot == slot
                && atom.matches_cpv(&p.cpv)
                && atom.matches_slot(&p.slot)
                && atom.matches_repo(Some(p.repo.as_str()))
        }) || (self.binpkgs_enabled()
            && self.binpkg_indices_for_cpn(&atom.cpn).iter().any(|&bi| {
                let p = &self.universe.binpkgs.packages[bi];
                if p.is_remote && !self.remote_binpkgs_enabled() {
                    return false;
                }
                let (eff_cpv, eff_slot) = self.universe.updates.effective_binpkg_cpv_slot(p);
                eff_slot.slot == slot
                    && atom.matches_cpv(&eff_cpv)
                    && atom.matches_slot(&eff_slot)
                    && atom.matches_repo((!p.repo.is_empty()).then_some(p.repo.as_str()))
            }))
    }

    /// Encodes a positive grounded dependency atom into a `resolvo`
    /// [`Requirement`].
    ///
    /// Under update-scoped multi-slot resolution (`SOLVE-01`), emits a unified
    /// `ChoiceGroupKind::MultiSlotAtom` so `DecideQueue` cannot short-circuit on
    /// an older installed slot and Layer 2A can tighten any VSIDS drift.
    /// Non-update mode and all other cases keep `Requirement::Union` /
    /// `Requirement::Single`.
    pub(super) fn encode_positive_atom(
        &self,
        atom: &GroundedAtom,
        owner_sid: Option<SolvableId>,
        owner_meta: Option<&CandidateMeta>,
    ) -> Requirement {
        let is_root = owner_sid.is_none();
        let slots = self.effective_slots_for_atom(atom, is_root);
        let update_scoped = if is_root {
            self.request.upgrade.update || self.request.upgrade.empty_tree
        } else {
            self.request.upgrade.empty_tree
                || (self.request.upgrade.update && self.request.upgrade.deep)
        };
        let within_deep_limit = if is_root || self.request.upgrade.empty_tree {
            true
        } else if let Some(limit) = self.request.upgrade.deep_limit {
            owner_meta.is_some_and(|m| {
                self.deep_limit_slot_depth(&m.cpv.cpn(), &m.slot.slot)
                    .is_some_and(|d| d < limit)
            })
        } else {
            true
        };
        if slots.len() > 1
            && atom.slot.as_ref().and_then(SlotDep::slot).is_none()
            && update_scoped
            && within_deep_limit
            && (is_root || self.highest_matching_vdb_excluded_slot(atom).is_none())
        {
            // Restrict versioned/repo-pinned atoms to candidate-bearing slots
            // so empty slots never emit phantom `UnresolvedDependency` hints.
            let candidate_slots: Vec<String> = if atom.op.is_some() || atom.repo.is_some() {
                slots
                    .iter()
                    .filter(|s| self.slot_has_any_cpv_repo_match(atom, s))
                    .cloned()
                    .collect()
            } else {
                slots.clone()
            };
            if candidate_slots.len() == 1 {
                return self.intern_atom_slots_req(atom, &candidate_slots);
            }
            if candidate_slots.len() > 1 {
                let mut st = self.state.borrow_mut();
                let (_, group_name) =
                    st.arena
                        .alloc_multislot_atom(owner_sid, atom.clone(), &candidate_slots);
                let vs = st
                    .arena
                    .intern_vs(VersionSetKey::AnyOfAll { name: group_name });
                return Requirement::Single(vs);
            }
        }
        self.intern_atom_slots_req(atom, &slots)
    }

    pub(super) fn encode_blocker_atom(
        &self,
        atom: &GroundedAtom,
        owner_sid: SolvableId,
        owner_meta: Option<&CandidateMeta>,
    ) -> Vec<VersionSetId> {
        let slots = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref(), false);
        let mut st = self.state.borrow_mut();
        let mut out = Vec::with_capacity(slots.len());
        for s in slots {
            let name = st.arena.intern_pkg_slot(atom.cpn.clone(), s.clone());
            // Invariant 4: self-block exemption (`!<cat/A-2` never blocks `A-2`).
            let exempt_self = owner_meta.and_then(|om| {
                let same_slot = om.cpv.cpn() == atom.cpn && om.slot.slot == s;
                let matches_self = same_slot && om.matches_atom(atom);
                matches_self.then_some(owner_sid)
            });
            let vs = st.arena.intern_vs(VersionSetKey::Blocker {
                name,
                atom: atom.clone(),
                exempt_self,
            });
            out.push(vs);
        }
        out
    }

    /// Encodes a blocker atom into `constrains` and, for non-VDB owners, emits
    /// `ProtectedSlot` requirements for any matching installed VDB package that
    /// is protected (`@system`/`@profile`/`@world_sets`/`@selected`) or matched
    /// by a hard (`!!`) blocker, so SAT either replaces it in-slot or rejects
    /// with UNSAT `ConflictReason::Blocker` instead of allowing silent uninstall.
    pub(super) fn encode_blocker_with_protection(
        &self,
        atom: &GroundedAtom,
        owner_sid: SolvableId,
        owner_meta: Option<&CandidateMeta>,
        reqs: &mut Vec<ConditionalRequirement>,
        constrains: &mut Vec<VersionSetId>,
    ) {
        constrains.extend(self.encode_blocker_atom(atom, owner_sid, owner_meta));

        let is_vdb_owner = matches!(
            self.state.borrow().arena.solvables[owner_sid.to_index()],
            SolvableEntry::Vdb { .. }
        );
        if is_vdb_owner {
            return;
        }
        let vdb_idxs = self.vdb_indices_for_cpn(&atom.cpn);
        if vdb_idxs.is_empty() {
            return;
        }

        let mut protected: Vec<(Cpn, String, String)> = Vec::new();
        for &vdb_idx in vdb_idxs {
            let m = self.cached_vdb_meta(vdb_idx);
            if !m.matches_atom(atom) {
                continue;
            }
            if owner_meta
                .is_some_and(|om| om.cpv.cpn() == m.cpv.cpn() && om.slot.slot == m.slot.slot)
            {
                continue;
            }
            let reason = if let Some(set_label) =
                self.vdb_protected_set_label_for_blocker(vdb_idx, atom, owner_meta)
            {
                format!("protected by {set_label}")
            } else if atom.blocker == Blocker::Hard {
                "hard blocker cannot auto-uninstall".to_owned()
            } else if let Some(dep_reason) =
                self.vdb_required_by_kept_label(vdb_idx, Some(owner_sid), owner_meta)
            {
                dep_reason
            } else {
                continue;
            };
            protected.push((m.cpv.cpn(), m.slot.slot.clone(), reason));
        }

        if protected.is_empty() {
            return;
        }
        let mut st = self.state.borrow_mut();
        for (cpn, slot, reason) in protected {
            let name = st.arena.intern_pkg_slot(cpn, slot);
            let vs = st
                .arena
                .intern_vs(VersionSetKey::ProtectedSlot { name, reason });
            reqs.push(ConditionalRequirement::from(Requirement::Single(vs)));
        }
    }

    /// Emits `ProtectedSlot` requirements when a mergeable candidate (`Ebuild`
    /// or `Binpkg`) is matched by a reverse runtime blocker from an installed
    /// VDB package that is protected (`@world`), hard-blocking (`!!`), or
    /// required by another kept installed package — forcing SAT to upgrade or
    /// replace that VDB slot instead of failing later in Stage B.
    pub(super) fn encode_reverse_vdb_blockers(
        &self,
        owner_sid: SolvableId,
        owner_meta: &CandidateMeta,
        reqs: &mut Vec<ConditionalRequirement>,
    ) {
        let owner_cpn = owner_meta.cpv.cpn();
        let Some(revs) = self.vdb_reverse_blockers.get(&owner_cpn) else {
            return;
        };
        let mut protected: Vec<(Cpn, String, String)> = Vec::new();
        for rev in revs {
            let vdb_meta = self.cached_vdb_meta(rev.vdb_idx);
            let vdb_cpn = vdb_meta.cpv.cpn();
            if vdb_cpn == owner_cpn && vdb_meta.slot.slot == owner_meta.slot.slot {
                continue;
            }
            if !owner_meta.matches_atom(&rev.atom) {
                continue;
            }
            let reason = if let Some(set_label) =
                self.vdb_protected_set_label_for_blocker(rev.vdb_idx, &rev.atom, Some(owner_meta))
            {
                format!("protected by {set_label}")
            } else if rev.atom.blocker == Blocker::Hard {
                "hard blocker cannot auto-uninstall".to_owned()
            } else if let Some(dep_reason) =
                self.vdb_required_by_kept_label(rev.vdb_idx, Some(owner_sid), Some(owner_meta))
            {
                dep_reason
            } else {
                continue;
            };
            protected.push((vdb_cpn, vdb_meta.slot.slot.clone(), reason));
        }
        if protected.is_empty() {
            return;
        }
        let mut st = self.state.borrow_mut();
        for (cpn, slot, reason) in protected {
            let name = st.arena.intern_pkg_slot(cpn, slot);
            let vs = st
                .arena
                .intern_vs(VersionSetKey::ProtectedSlot { name, reason });
            reqs.push(ConditionalRequirement::from(Requirement::Single(vs)));
        }
    }

    pub(super) fn encode_grounded_exprs(
        &self,
        exprs: &[GroundedExpr],
        owner_sid: SolvableId,
        owner_meta: Option<&CandidateMeta>,
        reqs: &mut Vec<ConditionalRequirement>,
        constrains: &mut Vec<VersionSetId>,
        mut typed_out: Option<(DepClass, &mut Vec<(DepClass, BranchItem)>)>,
    ) {
        for expr in exprs {
            match expr {
                GroundedExpr::Atom(atom) => {
                    if let Some((class, ref mut out)) = typed_out {
                        out.push((class, BranchItem::Atom(atom.clone())));
                    }
                    if atom.blocker.is_blocker() {
                        self.encode_blocker_with_protection(
                            atom, owner_sid, owner_meta, reqs, constrains,
                        );
                    } else if !self.is_grounded_provided(atom) {
                        reqs.push(ConditionalRequirement::from(self.encode_positive_atom(
                            atom,
                            Some(owner_sid),
                            owner_meta,
                        )));
                    }
                }
                GroundedExpr::AllOf(inner) => {
                    let reborrowed = typed_out.as_mut().map(|(c, v)| (*c, &mut **v));
                    self.encode_grounded_exprs(
                        inner, owner_sid, owner_meta, reqs, constrains, reborrowed,
                    );
                }
                GroundedExpr::AnyOf(branches) => {
                    if let Some(group_name) = self.intern_any_of_group(owner_sid, branches) {
                        if let Some((class, ref mut out)) = typed_out {
                            let NameKey::AnyOfGroup(gid) =
                                self.state.borrow().arena.names[group_name.to_index()]
                            else {
                                unreachable!();
                            };
                            out.push((class, BranchItem::AnyOf(gid)));
                        }
                        let vs = self
                            .state
                            .borrow_mut()
                            .arena
                            .intern_vs(VersionSetKey::AnyOfAll { name: group_name });
                        reqs.push(ConditionalRequirement::from(vs));
                    }
                }
            }
        }
    }

    fn intern_any_of_group(
        &self,
        owner_sid: SolvableId,
        branches: &[GroundedExpr],
    ) -> Option<NameId> {
        let mut built: Vec<(Vec<BranchItem>, String)> = Vec::new();
        for branch in branches {
            let mut items = Vec::new();
            let mut labels = Vec::new();
            self.collect_branch_items(owner_sid, branch, &mut items, &mut labels);
            if items.is_empty() {
                return None;
            }
            let label = if labels.len() == 1 {
                labels.pop().unwrap()
            } else {
                format!("({})", labels.join(" + "))
            };
            built.push((items, label));
        }
        if built.is_empty() {
            return None;
        }
        let (_, name) = self
            .state
            .borrow_mut()
            .arena
            .alloc_any_of(Some(owner_sid), built);
        Some(name)
    }

    /// Like [`Self::vdb_protected_set_label`], but exempts an obsolete slot of
    /// an unslotted `@world`/`@system` entry when another unblocked installed
    /// slot (or `owner_meta` itself) already satisfies every matching protected
    /// atom.
    pub(crate) fn vdb_protected_set_label_for_blocker(
        &self,
        vdb_idx: usize,
        blocker_atom: &GroundedAtom,
        owner_meta: Option<&CandidateMeta>,
    ) -> Option<String> {
        let m = self.cached_vdb_meta(vdb_idx);
        let eff_cpn = m.cpv.cpn();
        let mut others: Vec<std::rc::Rc<CandidateMeta>> = Vec::new();
        for &other_vi in self.vdb_indices_for_cpn(&eff_cpn) {
            if other_vi == vdb_idx {
                continue;
            }
            let om = self.cached_vdb_meta(other_vi);
            if om.slot.slot != m.slot.slot && !om.matches_atom(blocker_atom) {
                others.push(om);
            }
        }
        let owner_extra = owner_meta.filter(|om| {
            om.cpv.cpn() == eff_cpn && om.slot.slot != m.slot.slot && !om.matches_atom(blocker_atom)
        });
        let iter = others
            .iter()
            .map(|om| (&om.cpv, &om.slot, om.repo_opt()))
            .chain(
                owner_extra
                    .into_iter()
                    .map(|om| (&om.cpv, &om.slot, om.repo_opt())),
            );
        self.world
            .protected_set_label_unless_superseded(&m.cpv, &m.slot, m.repo_opt(), iter)
    }

    fn collect_branch_items(
        &self,
        owner_sid: SolvableId,
        expr: &GroundedExpr,
        items: &mut Vec<BranchItem>,
        labels: &mut Vec<String>,
    ) {
        match expr {
            GroundedExpr::Atom(atom) => {
                if !atom.blocker.is_blocker() && self.is_grounded_provided(atom) {
                    return;
                }
                labels.push(atom.to_string());
                items.push(BranchItem::Atom(atom.clone()));
            }
            GroundedExpr::AllOf(inner) => {
                for e in inner {
                    self.collect_branch_items(owner_sid, e, items, labels);
                }
            }
            GroundedExpr::AnyOf(sub) => {
                if let Some(sub_name) = self.intern_any_of_group(owner_sid, sub) {
                    let (gid, lbl) = {
                        let st = self.state.borrow();
                        let NameKey::AnyOfGroup(g) = st.arena.names[sub_name.to_index()] else {
                            unreachable!();
                        };
                        (g, st.arena.any_of_groups[g as usize].label.clone())
                    };
                    labels.push(lbl);
                    items.push(BranchItem::AnyOf(gid));
                }
            }
        }
    }

    /// Recursively checks whether a grounded dependency expression is currently
    /// satisfied in `self.universe.vdb` alone (never falling back to
    /// `self.universe.repos`).
    pub(super) fn is_expr_satisfied_in_vdb(&self, expr: &GroundedExpr) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => {
                if atom.blocker.is_blocker() || self.is_grounded_provided(atom) {
                    return true;
                }
                self.has_matching_vdb(atom, false)
            }
            GroundedExpr::AllOf(v) => v.iter().all(|e| self.is_expr_satisfied_in_vdb(e)),
            GroundedExpr::AnyOf(v) => v.iter().any(|e| self.is_expr_satisfied_in_vdb(e)),
        }
    }

    /// Filters VDB expressions down to those currently satisfied in VDB alone
    /// (used for non-deep kept-VDB reverse-dependency expansion).
    pub(crate) fn filter_vdb_satisfied_exprs(&self, exprs: &[GroundedExpr]) -> Vec<GroundedExpr> {
        let mut out = Vec::new();
        for expr in exprs {
            match expr {
                GroundedExpr::AllOf(inner) => out.extend(self.filter_vdb_satisfied_exprs(inner)),
                _ if self.is_expr_satisfied_in_vdb(expr) => out.push(expr.clone()),
                _ => {}
            }
        }
        out
    }

    /// Returns `true` if positive `atom` can be satisfied by `package.provided`,
    /// an installed VDB package (unless `--emptytree`), a visible binpkg, or a
    /// visible repo ebuild. Records uncached overlay hits for Stage 2 hydration.
    pub(super) fn is_atom_satisfiable_for_bdep(&self, atom: &GroundedAtom) -> bool {
        if self.is_grounded_provided(atom) {
            return true;
        }
        self.record_missed_uncached(&atom.cpn);
        self.has_matching_vdb(atom, self.request.upgrade.empty_tree)
            || self
                .visible_repo_candidates(&atom.cpn, None)
                .any(|(_, m)| m.matches_atom(atom))
            || self
                .visible_binpkg_candidates_for_atom(atom, None)
                .next()
                .is_some()
    }

    /// Filters optional build-time (`DEPEND`/`BDEPEND`) expressions of an
    /// installed VDB package (`DEP-05`, Portage `depgraph._add_pkg_deps`):
    /// ignores build-time blockers, keeps atoms and `AnyOf` branches satisfiable
    /// in VDB/binpkgs/repos, and drops unresolvable historical build deps.
    pub(crate) fn filter_satisfiable_bdep_exprs(
        &self,
        exprs: &[GroundedExpr],
    ) -> Vec<GroundedExpr> {
        let mut out = Vec::new();
        for expr in exprs {
            match expr {
                GroundedExpr::AllOf(inner) => out.extend(self.filter_satisfiable_bdep_exprs(inner)),
                _ => out.extend(self.filter_satisfiable_bdep_branch(expr)),
            }
        }
        out
    }

    fn filter_satisfiable_bdep_branch(&self, expr: &GroundedExpr) -> Option<GroundedExpr> {
        match expr {
            GroundedExpr::Atom(a) => (!a.blocker.is_blocker()
                && self.is_atom_satisfiable_for_bdep(a))
            .then(|| expr.clone()),
            GroundedExpr::AllOf(inner) => {
                let mut kept = Vec::with_capacity(inner.len());
                for item in inner {
                    if !is_blocker_only(item) {
                        kept.push(self.filter_satisfiable_bdep_branch(item)?);
                    }
                }
                match kept.len() {
                    0 => None,
                    1 => kept.pop(),
                    _ => Some(GroundedExpr::AllOf(kept)),
                }
            }
            GroundedExpr::AnyOf(branches) => {
                let mut kept: Vec<_> = branches
                    .iter()
                    .filter_map(|b| self.filter_satisfiable_bdep_branch(b))
                    .collect();
                match kept.len() {
                    0 => None,
                    1 => kept.pop(),
                    _ => Some(GroundedExpr::AnyOf(kept)),
                }
            }
        }
    }
}

fn is_blocker_only(expr: &GroundedExpr) -> bool {
    match expr {
        GroundedExpr::Atom(a) => a.blocker.is_blocker(),
        GroundedExpr::AllOf(v) | GroundedExpr::AnyOf(v) => {
            !v.is_empty() && v.iter().all(is_blocker_only)
        }
    }
}

pub(super) fn expand_chosen_branch_item(
    arena: &InternArena,
    chosen: &HashMap<u32, SolvableId>,
    class: DepClass,
    item: &BranchItem,
    out: &mut Vec<(DepClass, GroundedAtom)>,
) {
    match item {
        BranchItem::Atom(a) => out.push((class, (**a).clone())),
        BranchItem::AnyOf(gid) => {
            if let Some(&branch_sid) = chosen.get(gid)
                && let SolvableEntry::AnyOfBranch { items, .. } =
                    &arena.solvables[branch_sid.to_index()]
            {
                for sub in items {
                    expand_chosen_branch_item(arena, chosen, class, sub, out);
                }
            }
        }
    }
}
