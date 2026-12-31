//! Upfront candidate evaluation, visibility filtering, ranking, sub-slot
//! trigger detection, and `|| ( )` branch scoring.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::rc::Rc;

use mortis_pms::{Cpn, Cpv, Slot};
use mortis_store::use_eval::{EffectiveUse, PkgMeta};
use resolvo::{Candidates, DenseIndex, HintDependenciesAvailable, NameId, SolvableId, StringId};

use super::{CandidateMeta, PortageProvider};
use crate::intern::SolvableEntry;
use crate::model::{GroundedAtom, reinstall_for_flags};
use crate::policy::disposition::{
    BeatsVdbQuery, VdbDisposition, VdbDispositionCtx, VdbForceCtx, binpkg_matches_rebuilt_time,
    eval_vdb_disposition, eval_vdb_force_exclude,
};
use crate::policy::rank::{CandidateRankInput, CandidateRankKey, CandidateRankPolicy};
use crate::policy::visibility::{
    EbuildVisibilityInput, VisibilityCtx, VisibilityMode, VisibilityTarget, eval_visibility,
};

impl CandidateMeta {
    /// Returns `Some(repo)` when this candidate has a non-empty repository name.
    pub(crate) fn repo_opt(&self) -> Option<&str> {
        (!self.repo.is_empty()).then_some(self.repo.as_str())
    }

    /// Returns `true` if this candidate satisfies `atom`'s CPV, slot, and repo
    /// constraints (ignoring USE dependencies).
    pub(crate) fn matches_atom_ignoring_use(&self, atom: &GroundedAtom) -> bool {
        atom.matches_cpv(&self.cpv)
            && atom.matches_slot(&self.slot)
            && atom.matches_repo(self.repo_opt())
    }

    /// Returns `true` if this candidate fully satisfies `atom` (CPV, slot,
    /// repo, and USE dependencies).
    pub(crate) fn matches_atom(&self, atom: &GroundedAtom) -> bool {
        self.matches_atom_ignoring_use(atom)
            && atom.matches_use(&self.eff_use.iuse_effective, &self.eff_use.enabled)
    }
}

impl<'a> PortageProvider<'a> {
    /// Iterates `(binpkg_idx, meta)` for visible, enabled binary packages of
    /// `cpn` (optionally restricted to `slot`).
    pub(crate) fn visible_binpkg_candidates<'s>(
        &'s self,
        cpn: &Cpn,
        slot: Option<&'s str>,
    ) -> impl Iterator<Item = (usize, Rc<CandidateMeta>)> + use<'s, 'a> {
        let idxs: &[usize] = if self.binpkgs_enabled() {
            self.binpkg_indices_for_cpn(cpn)
        } else {
            &[]
        };
        idxs.iter().copied().filter_map(move |bi| {
            if self.banned_unequiv_binpkg_idxs.contains(&bi) {
                return None;
            }
            let p = &self.universe.binpkgs.packages[bi];
            if p.is_remote
                && (!self.remote_binpkgs_enabled() || self.is_shadowed_by_local_binpkg(bi))
            {
                return None;
            }
            let (_, eff_slot) = self.universe.updates.effective_binpkg_cpv_slot(p);
            if slot.is_some_and(|s| eff_slot.slot != s) {
                return None;
            }
            let m = self.cached_binpkg_meta(bi);
            m.excluded.is_none().then_some((bi, m))
        })
    }

    /// Iterates `(repo_idx, meta)` for visible source ebuilds of `cpn`
    /// (empty under `--usepkgonly`; optionally restricted to `slot`).
    pub(crate) fn visible_repo_candidates<'s>(
        &'s self,
        cpn: &Cpn,
        slot: Option<&'s str>,
    ) -> impl Iterator<Item = (usize, Rc<CandidateMeta>)> + use<'s, 'a> {
        (!self.request.usepkgonly)
            .then(|| self.universe.repos.by_cpn.get(cpn))
            .flatten()
            .into_iter()
            .flat_map(|idxs| idxs.iter().copied())
            .filter_map(move |ri| {
                if slot.is_some_and(|s| self.universe.repos.packages[ri].slot.slot != s) {
                    return None;
                }
                let m = self.cached_repo_meta(ri);
                m.excluded.is_none().then_some((ri, m))
            })
    }

    /// Returns `true` if at least one installed VDB package matches `atom`
    /// (skipping force-rebuilt entries when `skip_force_rebuilt` is `true`).
    pub(crate) fn has_matching_vdb(&self, atom: &GroundedAtom, skip_force_rebuilt: bool) -> bool {
        self.vdb_indices_for_cpn(&atom.cpn).iter().any(|&vi| {
            (!skip_force_rebuilt || !self.is_vdb_force_rebuilt(vi))
                && self.cached_vdb_meta(vi).matches_atom(atom)
        })
    }

    /// Returns `true` if `atom` is matched by at least one visible repository
    /// ebuild (Portage `_emerge/depgraph.py:8062`: `matched_packages` non-empty
    /// after scanning `porttree`, which gates `_equiv_ebuild_visible`).
    pub(super) fn atom_has_visible_ebuild(&self, atom: &GroundedAtom) -> bool {
        self.visible_repo_candidates(&atom.cpn, None)
            .any(|(_, m)| m.matches_atom(atom))
    }

    /// Iterates visible binary packages matching `atom` (optionally restricted
    /// to `slot`), enforcing Portage's atom-scoped `_equiv_ebuild_visible` rule:
    /// binpkgs without a visible equivalent ebuild are skipped only when at
    /// least one visible repo ebuild already matches `atom`.
    pub(super) fn visible_binpkg_candidates_for_atom<'s>(
        &'s self,
        atom: &'s GroundedAtom,
        slot: Option<&'s str>,
    ) -> impl Iterator<Item = (usize, Rc<CandidateMeta>)> + use<'s, 'a> {
        let ebuild_matched = !self.request.usepkgonly && self.atom_has_visible_ebuild(atom);
        self.visible_binpkg_candidates(&atom.cpn, slot)
            .filter(move |(_, m)| {
                m.matches_atom(atom)
                    && (!ebuild_matched || !m.binpkg_no_equiv_ebuild)
                    && self.binary_matches_origin(atom, m)
            })
    }

    /// Compare a binary with the ebuild visible to this atom. A pinned
    /// repository or USE requirement can change the preferred origin.
    pub(super) fn binary_matches_origin(
        &self,
        atom: &GroundedAtom,
        binary: &CandidateMeta,
    ) -> bool {
        !self.request.newrepo
            || self.request.usepkgonly
            || !binary.is_binpkg
            || self
                .visible_repo_candidates(&atom.cpn, Some(&binary.slot.slot))
                .filter(|(_, m)| m.cpv == binary.cpv && m.matches_atom(atom))
                .min_by(|(_, a), (_, b)| self.cmp_replacement(a, b))
                .is_none_or(|(_, m)| m.repo == binary.repo)
    }

    /// Without a source ebuild, origin alone can trigger only a reinstall
    /// of the installed CPV. Other version changes need their own trigger.
    pub(super) fn repo_change(&self, installed: &CandidateMeta, best: &CandidateMeta) -> bool {
        if !self.request.newrepo
            || best.repo == installed.repo
            || ((self.request.usepkgonly || best.binpkg_no_equiv_ebuild)
                && best.cpv != installed.cpv)
        {
            return false;
        }
        // Without -u an unslotted root checks the best ebuild across slots
        // once, rather than rebuilding every installed slot separately.
        if !self.request.update
            && !self.request.usepkgonly
            && self
                .root_unslotted_atoms
                .iter()
                .any(|a| installed.matches_atom(a))
        {
            return self.root_positive_atoms.iter().any(|a| {
                installed.matches_atom(a)
                    && self
                        .best_newrepo_ebuild(a)
                        .is_some_and(|m| m.slot.slot == best.slot.slot && m.repo == best.repo)
            });
        }
        true
    }

    pub(super) fn best_newrepo_ebuild(&self, atom: &GroundedAtom) -> Option<Rc<CandidateMeta>> {
        self.visible_repo_candidates(&atom.cpn, None)
            .map(|(_, m)| m)
            .filter(|m| m.matches_atom(atom))
            .min_by(|a, b| self.cmp_replacement(a, b))
    }

    /// Returns `true` if `slot` has at least one visible non-VDB candidate
    /// matching `atom`.
    pub(super) fn slot_has_visible_match(
        &self,
        cpn: &Cpn,
        slot: &str,
        atom: &GroundedAtom,
    ) -> bool {
        self.visible_repo_candidates(cpn, Some(slot))
            .any(|(_, m)| m.matches_atom(atom))
            || self
                .visible_binpkg_candidates_for_atom(atom, Some(slot))
                .next()
                .is_some()
    }

    /// Returns the `Slot` of the equivalent repository ebuild with the exact
    /// same CPV as `cpv` (preferring `installed_repo`), matching Portage
    /// `_emerge/depgraph.py:3262-3267, 7420-7425` (`_changed_slot` -> `_equiv_ebuild`).
    pub(super) fn same_cpv_visible_slot(&self, cpv: &Cpv, installed_repo: &str) -> Option<Slot> {
        let cpn = cpv.cpn();
        if self.request.usepkgonly {
            let repo_opt = (!installed_repo.is_empty()).then_some(installed_repo);
            return self
                .universe
                .repos
                .find(cpv, repo_opt)
                .or_else(|| self.universe.repos.find(cpv, None))
                .map(|eb| eb.slot.clone());
        }
        let mut fallback: Option<Slot> = None;
        for (_, m) in self.visible_repo_candidates(&cpn, None) {
            if m.cpv != *cpv {
                continue;
            }
            if !installed_repo.is_empty() && m.repo == installed_repo {
                return Some(m.slot.clone());
            }
            if fallback.is_none() {
                fallback = Some(m.slot.clone());
            }
        }
        fallback
    }

    /// Under `--changed-slot`, returns the target new main slot if installed
    /// `vdb_idx`'s exact equivalent CPV moved to a different main slot
    /// (matching Portage `_emerge/depgraph.py:3262-3267`: `_equiv_ebuild(pkg)
    /// is not None and (ebuild.slot, ebuild.sub_slot) != (pkg.slot, pkg.sub_slot)`).
    pub(super) fn changed_main_slot_for_vdb(&self, vdb_idx: usize) -> Option<String> {
        if !self.request.changed_slot || self.is_vdb_cli_excluded(vdb_idx) {
            return None;
        }
        let vdb_meta = self.cached_vdb_meta(vdb_idx);
        let old_slot = vdb_meta.slot.slot.as_str();
        let eb_slot = self.same_cpv_visible_slot(&vdb_meta.cpv, &vdb_meta.repo)?;
        (eb_slot.slot != old_slot).then_some(eb_slot.slot)
    }

    pub(crate) fn cached_vdb_meta(&self, vdb_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().vdb_meta_cache.get(&vdb_idx) {
            return Rc::clone(m);
        }
        let vdb = &self.universe.vdb.packages[vdb_idx];
        let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vdb_idx);
        let built = self.universe.effective_vdb_use(vdb_idx);
        let meta = Rc::new(CandidateMeta {
            cpv: eff_cpv,
            slot: eff_slot,
            repo: vdb.repo.clone(),
            eff_use: EffectiveUse {
                enabled: built.enabled.clone(),
                iuse: built.iuse.clone(),
                iuse_effective: built.iuse_effective.clone(),
                forced: BTreeSet::new(),
                masked: BTreeSet::new(),
            },
            excluded: None,
            required_use_failure: None,
            is_vdb: true,
            is_binpkg: false,
            binpkg_no_equiv_ebuild: false,
            vdb_disposition: VdbDisposition::Keep,
            repo_priority: self
                .universe
                .repo_priorities
                .get(&vdb.repo)
                .copied()
                .unwrap_or(0),
            build_time: vdb.build_time,
            build_id: vdb.build_id,
            is_remote: false,
            binpkg_use_mismatch: 0,
        });
        self.state
            .borrow_mut()
            .vdb_meta_cache
            .insert(vdb_idx, Rc::clone(&meta));
        meta
    }

    /// Constructs the shared stateless [`VisibilityCtx`] for [`eval_visibility`]
    /// (`VIS-01..10`).
    pub(super) fn visibility_ctx(&self) -> VisibilityCtx<'_> {
        VisibilityCtx {
            evaluator: &self.universe.evaluator,
            filters: Some(&self.filters),
            accept_chosts: &self.universe.accept_chosts,
            usepkgonly: self.request.usepkgonly,
            changed_slot: self.request.changed_slot,
            check_binpkg_use: self.should_check_binpkg_use(),
            check_binpkg_changed_deps: self.binpkg_changed_deps_enabled(),
        }
    }

    pub(crate) fn cached_repo_meta(&self, repo_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().repo_meta_cache.get(&repo_idx) {
            return Rc::clone(m);
        }
        let pkg = &self.universe.repos.packages[repo_idx];
        let meta = PkgMeta::from(pkg);
        let eff_use = self.universe.evaluator.eval_use(&meta);
        let vis_ctx = self.visibility_ctx();
        let (excluded, required_use_failure) = eval_visibility(
            &vis_ctx,
            VisibilityTarget::Ebuild(EbuildVisibilityInput {
                pkg,
                pkg_meta: meta,
                iuse_effective: &eff_use.iuse_effective,
                enabled: &eff_use.enabled,
            }),
            VisibilityMode::Sat,
        )
        .into_parts();
        let cm = Rc::new(CandidateMeta {
            cpv: pkg.cpv.clone(),
            slot: pkg.slot.clone(),
            repo: pkg.repo.clone(),
            eff_use,
            excluded,
            required_use_failure,
            is_vdb: false,
            is_binpkg: false,
            binpkg_no_equiv_ebuild: false,
            vdb_disposition: VdbDisposition::Keep,
            repo_priority: self
                .universe
                .repo_priorities
                .get(&pkg.repo)
                .copied()
                .unwrap_or(0),
            build_time: 0,
            build_id: None,
            is_remote: false,
            binpkg_use_mismatch: 0,
        });
        self.state
            .borrow_mut()
            .repo_meta_cache
            .insert(repo_idx, Rc::clone(&cm));
        cm
    }

    /// Returns `true` if installed `vdb_idx` has a same-version rebuild trigger
    /// (`-N`/`-U`, `--changed-deps`, `--changed-slot` sub-slot change, or
    /// `FEATURES="buildpkg-proactive"`) that `top_meta` (`>= installed`) can
    /// satisfy.
    fn has_same_ver_rebuild_trigger(
        &self,
        vdb_idx: usize,
        vdb_meta: &CandidateMeta,
        top_meta: &CandidateMeta,
        equiv_cand: Option<&CandidateMeta>,
    ) -> bool {
        if top_meta.cpv.version < vdb_meta.cpv.version {
            return false;
        }
        if self.request.newuse || self.request.changed_use {
            let cur_eff: Cow<'_, EffectiveUse> = if let Some(em) = equiv_cand {
                Cow::Borrowed(&em.eff_use)
            } else {
                Cow::Owned(
                    self.universe
                        .evaluator
                        .eval_use(&PkgMeta::from(&self.universe.vdb.packages[vdb_idx])),
                )
            };
            let forced_or_masked: BTreeSet<String> =
                cur_eff.forced.union(&cur_eff.masked).cloned().collect();
            if !reinstall_for_flags(
                self.request.newuse,
                &forced_or_masked,
                &vdb_meta.eff_use.enabled,
                &vdb_meta.eff_use.iuse,
                &cur_eff.enabled,
                &cur_eff.iuse,
            )
            .is_empty()
            {
                return true;
            }
        }
        if self.request.changed_deps {
            let vdb_pkg = &self.universe.vdb.packages[vdb_idx];
            let live_eb = self
                .universe
                .repos
                .find(&vdb_meta.cpv, vdb_meta.repo_opt())
                .or_else(|| self.universe.repos.find(&vdb_meta.cpv, None));
            if let Some(eb) = live_eb
                && self.vdb_deps_differ(vdb_pkg, eb, &vdb_meta.eff_use.enabled)
            {
                return true;
            }
        }
        if self.request.changed_slot
            && let Some(eb_slot) = self.same_cpv_visible_slot(&vdb_meta.cpv, &vdb_meta.repo)
            && eb_slot.slot == vdb_meta.slot.slot
            && !eb_slot.same_effective(&vdb_meta.slot)
        {
            return true;
        }
        if self.vdb_needs_proactive_buildpkg(vdb_meta) {
            return true;
        }
        false
    }

    /// Returns the highest visible source-ebuild version among `visible_non_vdb`
    /// (`None` under `--usepkgonly`).
    fn max_visible_ebuild<'m>(
        &self,
        visible_non_vdb: impl IntoIterator<Item = &'m CandidateMeta>,
    ) -> Option<&'m mortis_pms::Version> {
        (!self.request.usepkgonly)
            .then(|| {
                visible_non_vdb
                    .into_iter()
                    .filter(|m| !m.is_binpkg)
                    .map(|m| &m.cpv.version)
                    .max()
            })
            .flatten()
    }

    /// Returns `true` when `--rebuilt-binaries` is enabled and any visible
    /// in-slot binary package satisfies `TRG-08` (`build_time` predicate, plus
    /// `version >= max_visible_ebuild` when provided), independently of
    /// `top_meta.is_binpkg`.
    fn has_eligible_rebuilt_binpkg<'m>(
        &self,
        vdb_meta: &CandidateMeta,
        visible_non_vdb: impl IntoIterator<Item = &'m CandidateMeta>,
        max_visible_ebuild: Option<&mortis_pms::Version>,
    ) -> bool {
        self.rebuilt_binaries_enabled()
            && visible_non_vdb.into_iter().any(|m| {
                m.is_binpkg
                    && binpkg_matches_rebuilt_time(
                        m.build_time,
                        vdb_meta.build_time,
                        self.request.rebuilt_binaries_timestamp,
                    )
                    && max_visible_ebuild.is_none_or(|ev| m.cpv.version >= *ev)
            })
    }

    /// Builds the single shared [`VdbDispositionCtx`] evaluated by
    /// [`eval_vdb_disposition`] for both `preferred_visible_subslot` and
    /// `build_pkg_slot_candidates` (`TRG-01..09`), eliminating trigger drift
    /// between sub-slot probing and candidate construction.
    #[allow(clippy::too_many_arguments)]
    fn build_vdb_disposition_ctx(
        &self,
        slot_key: &(Cpn, String),
        vdb_idx: usize,
        vdb_meta: &CandidateMeta,
        top_replacement: Option<(SolvableId, &CandidateMeta)>,
        equiv_cand: Option<&CandidateMeta>,
        has_rebuilt_binpkg: bool,
        within_deep_limit: bool,
        check_speculative_subslot: bool,
    ) -> VdbDispositionCtx {
        let is_root = self.root_target_slots.contains(slot_key);
        let is_reinstall_target = self.reinstall_target_slots.contains(slot_key);
        let is_preserved = self.preserved_slots.contains(slot_key);
        let want_check = is_root || self.request.deep;
        let vdb_cli_excluded = self.is_vdb_cli_excluded(vdb_idx);
        let is_emptytree_guard =
            self.request.empty_tree && self.complete_graph_vdb_idxs.contains(&vdb_idx) && !is_root;

        let force = VdbForceCtx {
            vdb_cli_excluded,
            is_emptytree_guard,
            empty_tree: self.request.empty_tree,
            is_preserved,
            is_reinstall_target,
            is_selective: self.is_selective(),
            has_replacement: top_replacement.is_some(),
        };

        let Some((top_sid, top_meta)) = top_replacement else {
            return VdbDispositionCtx {
                force,
                want_check,
                within_deep_limit,
                can_rebuild: false,
                masked_downgrade: false,
                exact_origin: None,
                same_ver_rebuild: false,
                upgrade_ver: false,
                rebuilt_binpkg: false,
                speculative_subslot: false,
            };
        };

        let in_check_scope = want_check && within_deep_limit;
        let can_rebuild = top_meta.cpv.version >= vdb_meta.cpv.version;
        let same_ver_rebuild = in_check_scope
            && self.has_same_ver_rebuild_trigger(vdb_idx, vdb_meta, top_meta, equiv_cand);
        let upgrade_ver =
            in_check_scope && self.request.update && top_meta.cpv.version > vdb_meta.cpv.version;
        let masked_downgrade = in_check_scope
            && self.vdb_needs_visible_replacement(vdb_idx, vdb_meta, self.request.update);
        let rebuilt_binpkg = in_check_scope && has_rebuilt_binpkg;
        let exact_origin =
            (in_check_scope && self.repo_change(vdb_meta, top_meta)).then_some(top_sid);
        let speculative_subslot =
            check_speculative_subslot && self.vdb_has_pending_subslot_upgrade(vdb_idx);

        VdbDispositionCtx {
            force,
            want_check,
            within_deep_limit,
            can_rebuild,
            masked_downgrade,
            exact_origin,
            same_ver_rebuild,
            upgrade_ver,
            rebuilt_binpkg,
            speculative_subslot,
        }
    }

    /// Returns `true` when non-VDB `cand_meta` (`cand_sid`) outranks installed
    /// `vdb_meta` under `disp` (`TRG-01..09`).
    fn candidate_beats_vdb(
        &self,
        disp: &VdbDisposition,
        vdb_meta: &CandidateMeta,
        cand_sid: SolvableId,
        cand_meta: &CandidateMeta,
        max_visible_ebuild: Option<&mortis_pms::Version>,
    ) -> bool {
        disp.beats_vdb(&BeatsVdbQuery {
            cand_sid: Some(cand_sid),
            cand_version: &cand_meta.cpv.version,
            cand_is_binpkg: cand_meta.is_binpkg,
            cand_build_time: cand_meta.build_time,
            vdb_version: &vdb_meta.cpv.version,
            vdb_build_time: vdb_meta.build_time,
            highest_visible_ebuild: max_visible_ebuild,
            rebuilt_binaries_timestamp: self.request.rebuilt_binaries_timestamp,
        })
    }

    /// Computes the effective sub-slot that `(cpn, slot)` is expected to settle
    /// on (`TRG-01..09`), reusing [`eval_vdb_disposition`] so sub-slot probing
    /// stays in lockstep with `build_pkg_slot_candidates`.
    pub(crate) fn preferred_visible_subslot(&self, cpn: &Cpn, slot: &str) -> Option<String> {
        let key = (cpn.clone(), slot.to_owned());
        if let Some(cached) = self.state.borrow().preferred_subslot_cache.get(&key) {
            return cached.clone();
        }
        let vdb_info = self
            .canonical_vdb_idx_for_slot(cpn, slot)
            .map(|vi| (vi, self.cached_vdb_meta(vi)));
        if let Some((vdb_idx, vdb_meta)) = &vdb_info
            && self.is_vdb_cli_excluded(*vdb_idx)
        {
            let res = Some(vdb_meta.slot.effective_subslot().to_owned());
            self.state
                .borrow_mut()
                .preferred_subslot_cache
                .insert(key, res.clone());
            return res;
        }

        let mut visible: Vec<Rc<CandidateMeta>> = self
            .visible_repo_candidates(cpn, Some(slot))
            .chain(self.visible_binpkg_candidates(cpn, Some(slot)))
            .map(|(_, m)| m)
            .collect();
        visible.sort_by(|a, b| self.cmp_replacement(a, b));
        let best = visible.first().cloned();
        let equiv_cand = vdb_info.as_ref().and_then(|(_, vm)| {
            visible
                .iter()
                .find(|m| m.cpv == vm.cpv && !m.is_binpkg)
                .or_else(|| visible.iter().find(|m| m.cpv == vm.cpv))
                .cloned()
        });

        let res = match (vdb_info, best) {
            (Some((vdb_idx, vdb_meta)), best_opt) => {
                let probe_sid = SolvableId::from_index(0);
                let within_deep = self.slot_within_deep_limit(cpn, slot);
                let max_ebuild = self.max_visible_ebuild(visible.iter().map(Rc::as_ref));
                let has_rebuilt = self.has_eligible_rebuilt_binpkg(
                    &vdb_meta,
                    visible.iter().map(Rc::as_ref),
                    max_ebuild,
                );
                let ctx = self.build_vdb_disposition_ctx(
                    &key,
                    vdb_idx,
                    &vdb_meta,
                    best_opt.as_deref().map(|b| (probe_sid, b)),
                    equiv_cand.as_deref(),
                    has_rebuilt,
                    within_deep,
                    false,
                );
                let disp = eval_vdb_disposition(&ctx);
                match disp {
                    VdbDisposition::Keep => Some(vdb_meta.slot.effective_subslot().to_owned()),
                    VdbDisposition::ForceExclude(_) => {
                        best_opt.map(|b| b.slot.effective_subslot().to_owned())
                    }
                    VdbDisposition::PreferReplacement { .. } => visible
                        .iter()
                        .enumerate()
                        .find(|(idx, m)| {
                            self.candidate_beats_vdb(
                                &disp,
                                &vdb_meta,
                                SolvableId::from_index(*idx),
                                m,
                                max_ebuild,
                            )
                        })
                        .map(|(_, m)| m.slot.effective_subslot().to_owned())
                        .or_else(|| Some(vdb_meta.slot.effective_subslot().to_owned())),
                }
            }
            (None, Some(best_meta)) => Some(best_meta.slot.effective_subslot().to_owned()),
            (None, None) => None,
        };
        self.state
            .borrow_mut()
            .preferred_subslot_cache
            .insert(key, res.clone());
        res
    }

    /// Returns the highest visible non-VDB, non-binpkg ebuild version among
    /// `solvables` when `!self.request.usepkgonly` and `vdb_meta` has an active
    /// `TRG-08` rebuilt-binpkg trigger (`None` otherwise).
    pub(super) fn highest_visible_ebuild_for_rebuilt<'s>(
        &self,
        st: &'s super::ProviderState,
        solvables: &[SolvableId],
        vdb_meta: Option<&CandidateMeta>,
    ) -> Option<&'s mortis_pms::Version> {
        if self.request.usepkgonly
            || !vdb_meta.is_some_and(|vm| vm.vdb_disposition.prefers_rebuilt_binpkg())
        {
            return None;
        }
        solvables
            .iter()
            .copied()
            .filter_map(|s| st.meta.get(&s))
            .filter(|m| !m.is_vdb && !m.is_binpkg && m.excluded.is_none())
            .map(|m| &m.cpv.version)
            .max()
    }

    pub(crate) fn build_pkg_slot_candidates(
        &self,
        name: NameId,
        cpn: &Cpn,
        slot: &str,
    ) -> Candidates<SolvableId> {
        let mut all_sids: Vec<SolvableId> = Vec::new();
        let mut excluded: Vec<(SolvableId, StringId)> = Vec::new();
        let mut vdb_info: Option<(SolvableId, usize, CandidateMeta)> = None;
        let mut visible_non_vdb: Vec<(SolvableId, Rc<CandidateMeta>)> = Vec::new();

        let slot_vdb_idxs: Vec<usize> = self
            .vdb_indices_for_cpn(cpn)
            .iter()
            .copied()
            .filter(|&vi| self.cached_vdb_meta(vi).slot.slot == slot)
            .collect();
        if slot_vdb_idxs.len() > 1 {
            let cpvs: Vec<String> = slot_vdb_idxs
                .iter()
                .map(|&vi| self.universe.vdb.packages[vi].cpv.to_string())
                .collect();
            self.state.borrow_mut().warnings.push(format!(
                "duplicate VDB entries in slot {cpn}:{slot} ({}); using highest version",
                cpvs.join(", ")
            ));
        }
        if let Some(vdb_idx) = self.canonical_vdb_idx_for_slot(cpn, slot) {
            let meta = (*self.cached_vdb_meta(vdb_idx)).clone();
            let sid = self
                .state
                .borrow_mut()
                .arena
                .alloc_solvable(SolvableEntry::Vdb { name, vdb_idx });
            all_sids.push(sid);
            vdb_info = Some((sid, vdb_idx, meta));
        }

        if self.binpkgs_enabled() {
            for &binpkg_idx in self.binpkg_indices_for_cpn(cpn) {
                if self.banned_unequiv_binpkg_idxs.contains(&binpkg_idx) {
                    continue;
                }
                let pkg = &self.universe.binpkgs.packages[binpkg_idx];
                if pkg.is_remote
                    && (!self.remote_binpkgs_enabled()
                        || self.is_shadowed_by_local_binpkg(binpkg_idx))
                {
                    continue;
                }
                let (_, eff_slot) = self.universe.updates.effective_binpkg_cpv_slot(pkg);
                if eff_slot.slot != slot {
                    continue;
                }
                let meta = self.cached_binpkg_meta(binpkg_idx);
                let mut st = self.state.borrow_mut();
                let sid = st
                    .arena
                    .alloc_solvable(SolvableEntry::Binpkg { name, binpkg_idx });
                if let Some(tag) = &meta.excluded {
                    let s_id = st.arena.intern_exclusion(tag.clone());
                    excluded.push((sid, s_id));
                } else {
                    visible_non_vdb.push((sid, Rc::clone(&meta)));
                }
                st.meta.insert(sid, meta);
                all_sids.push(sid);
            }
        }

        if let Some(idxs) = self.universe.repos.by_cpn.get(cpn) {
            for &repo_idx in idxs {
                if self.universe.repos.packages[repo_idx].slot.slot != slot {
                    continue;
                }
                let meta = self.cached_repo_meta(repo_idx);
                let mut st = self.state.borrow_mut();
                let sid = st
                    .arena
                    .alloc_solvable(SolvableEntry::Ebuild { name, repo_idx });
                if let Some(tag) = &meta.excluded {
                    let s_id = st.arena.intern_exclusion(tag.clone());
                    excluded.push((sid, s_id));
                } else {
                    visible_non_vdb.push((sid, Rc::clone(&meta)));
                }
                st.meta.insert(sid, meta);
                all_sids.push(sid);
            }
        }

        let slot_key = (cpn.clone(), slot.to_owned());
        visible_non_vdb.sort_by(|a, b| self.cmp_replacement(&a.1, &b.1));
        let top_replacement = visible_non_vdb.first().map(|(s, m)| (*s, Rc::clone(m)));

        let favored = if let Some((vdb_sid, vdb_idx, mut vdb_meta)) = vdb_info {
            let equiv = visible_non_vdb
                .iter()
                .find(|(_, m)| m.cpv == vdb_meta.cpv && !m.is_binpkg)
                .or_else(|| visible_non_vdb.iter().find(|(_, m)| m.cpv == vdb_meta.cpv))
                .map(|(_, m)| m.as_ref());
            let within_deep = self.slot_within_deep_limit(cpn, slot);
            let has_rebuilt = self.has_eligible_rebuilt_binpkg(
                &vdb_meta,
                visible_non_vdb.iter().map(|(_, m)| m.as_ref()),
                None,
            );
            let disp_ctx = self.build_vdb_disposition_ctx(
                &slot_key,
                vdb_idx,
                &vdb_meta,
                top_replacement.as_ref().map(|(s, m)| (*s, m.as_ref())),
                equiv,
                has_rebuilt,
                within_deep,
                true,
            );
            let disposition = eval_vdb_disposition(&disp_ctx);
            let fav = match &disposition {
                VdbDisposition::ForceExclude(tag) => {
                    let s_id = self.state.borrow_mut().arena.intern_exclusion(tag.clone());
                    excluded.push((vdb_sid, s_id));
                    vdb_meta.excluded = Some(tag.clone());
                    top_replacement.as_ref().map(|(s, _)| *s)
                }
                VdbDisposition::Keep => Some(vdb_sid),
                VdbDisposition::PreferReplacement { .. } => {
                    let max_vis_ebuild =
                        self.max_visible_ebuild(visible_non_vdb.iter().map(|(_, m)| m.as_ref()));
                    visible_non_vdb
                        .iter()
                        .find(|(s, m)| {
                            self.candidate_beats_vdb(&disposition, &vdb_meta, *s, m, max_vis_ebuild)
                        })
                        .map(|(s, _)| *s)
                }
            };
            vdb_meta.vdb_disposition = disposition;
            self.state
                .borrow_mut()
                .meta
                .insert(vdb_sid, Rc::new(vdb_meta));
            fav
        } else {
            top_replacement.map(|(s, _)| s)
        };

        Candidates {
            candidates: all_sids,
            favored,
            locked: None,
            hint_dependencies_available: HintDependenciesAvailable::None,
            excluded,
            allow_multiple: false,
        }
    }

    /// Constructs the derived [`CandidateRankKey`] for `meta` (`RANK-01`).
    pub(super) fn candidate_rank_key<'m>(&self, meta: &'m CandidateMeta) -> CandidateRankKey<'m> {
        let source_repo_priority = self
            .universe
            .repo_priorities
            .get(&meta.repo)
            .copied()
            .unwrap_or(0);
        CandidateRankKey::from_input(
            CandidateRankInput {
                binpkg_no_equiv_ebuild: meta.binpkg_no_equiv_ebuild,
                version: &meta.cpv.version,
                is_binpkg: meta.is_binpkg,
                repo: &meta.repo,
                repo_priority: meta.repo_priority,
                source_repo_priority,
                build_time: meta.build_time,
                build_id: meta.build_id,
                is_remote: meta.is_remote,
                binpkg_use_mismatch: meta.binpkg_use_mismatch,
            },
            CandidateRankPolicy {
                newrepo: self.request.newrepo,
                usepkgonly: self.request.usepkgonly,
                check_binpkg_use: self.should_check_binpkg_use(),
            },
        )
    }

    /// Ranking between two visible non-VDB candidates (`RANK-01`, lower wins).
    pub(super) fn cmp_replacement(
        &self,
        a: &CandidateMeta,
        b: &CandidateMeta,
    ) -> std::cmp::Ordering {
        self.candidate_rank_key(a).cmp(&self.candidate_rank_key(b))
    }

    /// Returns the highest-version non-excluded candidate CPV matching `atom`
    /// when USE dependencies are ignored (used for concrete `package.use` fixes).
    pub(crate) fn best_candidate_ignoring_use(
        &self,
        name: NameId,
        atom: &GroundedAtom,
    ) -> Option<Cpv> {
        let st = self.state.borrow();
        let cands = st.slot_candidates.get(&name)?;
        cands
            .candidates
            .iter()
            .filter_map(|sid| st.meta.get(sid))
            .filter(|m| m.excluded.is_none() && m.matches_atom_ignoring_use(atom))
            .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
            .map(|m| m.cpv.clone())
    }

    /// Returns `true` if `name` has at least one candidate matching `atom` when
    /// USE dependencies are ignored (used to classify `UseConflict` vs `Missing`).
    pub(crate) fn has_candidate_ignoring_use(&self, name: NameId, atom: &GroundedAtom) -> bool {
        self.best_candidate_ignoring_use(name, atom).is_some()
    }

    /// Returns `true` if `name` has any non-excluded candidate at all.
    pub(crate) fn has_candidate_in_slot(&self, name: NameId) -> bool {
        let st = self.state.borrow();
        st.slot_candidates.get(&name).is_some_and(|c| {
            c.candidates
                .iter()
                .any(|sid| st.meta.get(sid).is_some_and(|m| m.excluded.is_none()))
        })
    }

    /// Returns `true` if installed VDB package `vdb_idx` would be excluded as
    /// `ForceRebuild` (`TRG-01..09`, Level 1–2 precedence).
    pub(crate) fn is_vdb_force_rebuilt(&self, vdb_idx: usize) -> bool {
        let vdb_cli_excluded = self.is_vdb_cli_excluded(vdb_idx);
        if vdb_cli_excluded {
            return false;
        }
        let vdb_meta = self.cached_vdb_meta(vdb_idx);
        let cpn = vdb_meta.cpv.cpn();
        let key = (cpn.clone(), vdb_meta.slot.slot.clone());
        let is_root = self.root_target_slots.contains(&key);
        let is_emptytree_guard =
            self.request.empty_tree && self.complete_graph_vdb_idxs.contains(&vdb_idx) && !is_root;
        let is_preserved = self.preserved_slots.contains(&key);
        let is_reinstall_target = self.reinstall_target_slots.contains(&key);
        let is_selective = self.is_selective();
        let has_replacement = if self.request.empty_tree {
            // `--emptytree` forces exclusion unconditionally (`TRG-01..09` Level 2).
            false
        } else if is_preserved || (is_reinstall_target && !is_selective) {
            let slot = Some(vdb_meta.slot.slot.as_str());
            self.visible_repo_candidates(&cpn, slot).next().is_some()
                || self.visible_binpkg_candidates(&cpn, slot).next().is_some()
        } else {
            false
        };
        eval_vdb_force_exclude(&VdbForceCtx {
            vdb_cli_excluded,
            is_emptytree_guard,
            empty_tree: self.request.empty_tree,
            is_preserved,
            is_reinstall_target,
            is_selective,
            has_replacement,
        })
        .is_some()
    }
}

#[cfg(test)]
#[path = "candidates_tests.rs"]
mod tests;
