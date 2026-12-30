//! Upfront candidate evaluation, visibility filtering, ranking, sub-slot
//! trigger detection, and `|| ( )` branch scoring.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::rc::Rc;

use mortis_pms::{Cpn, Cpv, Slot};
use mortis_store::use_eval::{EffectiveUse, PkgMeta};
use resolvo::{Candidates, DenseIndex, HintDependenciesAvailable, NameId, SolvableId, StringId};

use super::{CandidateMeta, PortageProvider};
use crate::intern::{BranchItem, NameKey, SolvableEntry};
use crate::model::{DepClass, ExclusionTag, GroundedAtom, reinstall_for_flags};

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
            let p = &self.data.binpkgs.packages[bi];
            if p.is_remote
                && (!self.remote_binpkgs_enabled() || self.is_shadowed_by_local_binpkg(bi))
            {
                return None;
            }
            let (_, eff_slot) = self.updates.effective_binpkg_cpv_slot(p);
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
            .then(|| self.data.repos.by_cpn.get(cpn))
            .flatten()
            .into_iter()
            .flat_map(|idxs| idxs.iter().copied())
            .filter_map(move |ri| {
                if slot.is_some_and(|s| self.data.repos.packages[ri].slot.slot != s) {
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
                .min_by(|(_, a), (_, b)| self.cmp_replacement(a, b, None))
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
            .min_by(|a, b| self.cmp_replacement(a, b, None))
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
                .data
                .repos
                .find(cpv, repo_opt)
                .or_else(|| self.data.repos.find(cpv, None))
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

    /// Checks whether `eapi` is globally supported (EAPI 0–9). Note that
    /// `layout.conf` `eapis-banned` is QA-only in Portage (`repository/config.py:571`)
    /// and never masks candidates in SAT.
    pub(super) fn check_eapi_exclusion(&self, eapi: &str) -> Option<ExclusionTag> {
        let supported = matches!(
            eapi,
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
        );
        if !supported {
            return Some(ExclusionTag::InvalidMetadata {
                detail: format!("EAPI {eapi} is not supported"),
            });
        }
        None
    }

    pub(crate) fn cached_vdb_meta(&self, vdb_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().vdb_meta_cache.get(&vdb_idx) {
            return Rc::clone(m);
        }
        let vdb = &self.data.vdb.packages[vdb_idx];
        let (eff_cpv, eff_slot) = self.updates.effective_vdb_cpv_slot(vdb);
        let explicit: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
        let eapi_num = vdb.eapi.parse::<u32>().unwrap_or(0);
        // Portage `portage/dbapi/__init__.py:240-279`: SAT never reads on-disk
        // VDB `IUSE_EFFECTIVE`; EAPI >= 5 includes built `USE` in implicit IUSE.
        let mut raw_eff = self.evaluator.profile_iuse_effective().clone();
        raw_eff.extend(explicit.iter().cloned());
        if eapi_num >= 5 {
            raw_eff.extend(vdb.use_enabled.iter().cloned());
        }
        let enabled: BTreeSet<String> = if eapi_num >= 5 {
            vdb.use_enabled.clone()
        } else {
            vdb.use_enabled
                .iter()
                .filter(|f| raw_eff.contains(*f) || self.eapi_pre5_implicit_flag(f))
                .cloned()
                .collect()
        };
        let meta = Rc::new(CandidateMeta {
            cpv: eff_cpv,
            slot: eff_slot,
            repo: vdb.repo.clone(),
            eff_use: EffectiveUse {
                enabled,
                iuse: explicit,
                iuse_effective: raw_eff,
                forced: BTreeSet::new(),
                masked: BTreeSet::new(),
            },
            norm_iuse: BTreeSet::new(),
            excluded: None,
            required_use_failure: None,
            is_vdb: true,
            is_binpkg: false,
            binpkg_no_equiv_ebuild: false,
            speculative_subslot_rebuild: false,
            repo_change_preferred: None,
            same_ver_rebuild_preferred: false,
            rebuilt_binpkg_preferred: false,
            upgrade_ver_preferred: false,
            masked_downgrade_preferred: false,
            repo_priority: self.repo_priorities.get(&vdb.repo).copied().unwrap_or(0),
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

    pub(crate) fn cached_repo_meta(&self, repo_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().repo_meta_cache.get(&repo_idx) {
            return Rc::clone(m);
        }
        let pkg = &self.data.repos.packages[repo_idx];
        let meta = PkgMeta::from(pkg);
        let eff_use = self.evaluator.eval_use(&meta);
        let eapi_num = pkg.eapi.parse::<u32>().unwrap_or(0);
        let mut required_use_failure = None;
        let excluded = if let Some(tag) = self.check_eapi_exclusion(&pkg.eapi) {
            Some(tag)
        } else if let Some(tag) = Self::check_iuse_defaults_eapi(&pkg.eapi, &pkg.iuse) {
            Some(tag)
        } else if let Some(tag) = self
            .filters
            .check_repo_exclusion(&pkg.cpv, &pkg.slot, &pkg.repo)
        {
            Some(tag)
        } else if self.request.usepkgonly {
            Some(ExclusionTag::UsepkgOnly)
        } else if let Some(mask) = self.evaluator.check_mask(&meta) {
            Some(ExclusionTag::Masked { atom: mask.atom })
        } else if let Err(kw) = self.evaluator.check_keywords(&meta) {
            Some(ExclusionTag::Keyword {
                missing: kw.missing_keywords,
            })
        } else if let Some(tag) = self.validate_misc_exprs(
            eapi_num,
            &eff_use.iuse_effective,
            &pkg.license,
            &pkg.properties,
            &pkg.restrict,
        ) {
            Some(tag)
        } else if let Err(lic) = self.evaluator.check_license(&meta, &eff_use.enabled) {
            Some(ExclusionTag::License {
                missing: lic.missing_licenses,
            })
        } else if let Err(prop) = self.evaluator.check_properties(&meta, &eff_use.enabled) {
            Some(ExclusionTag::Properties {
                missing: prop.missing_properties,
            })
        } else if let Err(rest) = self.evaluator.check_restrict(&meta, &eff_use.enabled) {
            Some(ExclusionTag::Restrict {
                missing: rest.missing_restrict,
            })
        } else if let Some(tag) = self.validate_dep_fields(
            &pkg.eapi,
            eapi_num,
            false,
            &eff_use.iuse_effective,
            [
                ("BDEPEND", pkg.bdepend.as_str()),
                ("DEPEND", pkg.depend.as_str()),
                ("IDEPEND", pkg.idepend.as_str()),
                ("PDEPEND", pkg.pdepend.as_str()),
                ("RDEPEND", pkg.rdepend.as_str()),
            ],
        ) {
            Some(tag)
        } else if let Some(tag) =
            self.validate_src_uri_fast(&pkg.src_uri, eapi_num, &eff_use.iuse_effective)
        {
            Some(tag)
        } else if !pkg.required_use.trim().is_empty() {
            match pkg.parse_required_use() {
                Ok(req_expr) => {
                    if let Some(tag) = self.validate_required_use_expr(
                        &req_expr,
                        &pkg.eapi,
                        eapi_num,
                        &eff_use.iuse_effective,
                    ) {
                        Some(tag)
                    } else {
                        // Defer REQUIRED_USE failures to post-selection checks
                        // (Portage `_emerge/depgraph.py:3637-3645`) so they never
                        // silently downgrade versions or skew `|| ()` choices.
                        if let Err(f) = self.evaluator.check_required_use(
                            &pkg.eapi,
                            &req_expr,
                            &pkg.required_use,
                            &eff_use.enabled,
                        ) {
                            required_use_failure = Some(f.expr);
                        }
                        None
                    }
                }
                Err(e) => Some(ExclusionTag::InvalidMetadata {
                    detail: format!("REQUIRED_USE: {e}"),
                }),
            }
        } else {
            None
        };
        let cm = Rc::new(CandidateMeta {
            cpv: pkg.cpv.clone(),
            slot: pkg.slot.clone(),
            repo: pkg.repo.clone(),
            eff_use,
            norm_iuse: BTreeSet::new(),
            excluded,
            required_use_failure,
            is_vdb: false,
            is_binpkg: false,
            binpkg_no_equiv_ebuild: false,
            speculative_subslot_rebuild: false,
            repo_change_preferred: None,
            same_ver_rebuild_preferred: false,
            rebuilt_binpkg_preferred: false,
            upgrade_ver_preferred: false,
            masked_downgrade_preferred: false,
            repo_priority: self.repo_priorities.get(&pkg.repo).copied().unwrap_or(0),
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
    /// (`-N`/`-U`, `--changed-deps`, or `--changed-slot` sub-slot change) that
    /// `top_meta` (`>= installed`) can satisfy.
    fn has_same_ver_rebuild_trigger(
        &self,
        vdb_idx: usize,
        vdb_meta: &CandidateMeta,
        top_meta: &CandidateMeta,
        equiv_cand: Option<&CandidateMeta>,
        want_check: bool,
    ) -> bool {
        if !want_check || top_meta.cpv.version < vdb_meta.cpv.version {
            return false;
        }
        if self.request.newuse || self.request.changed_use {
            // Wave 2: remove deprecated `CandidateMeta::norm_iuse` from `provider/mod.rs`.
            debug_assert!(vdb_meta.norm_iuse.is_empty());
            let cur_eff: Cow<'_, EffectiveUse> = if let Some(em) = equiv_cand {
                Cow::Borrowed(&em.eff_use)
            } else {
                Cow::Owned(
                    self.evaluator
                        .eval_use(&PkgMeta::from(&self.data.vdb.packages[vdb_idx])),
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
            let vdb_pkg = &self.data.vdb.packages[vdb_idx];
            let live_eb = self
                .data
                .repos
                .find(&vdb_meta.cpv, vdb_meta.repo_opt())
                .or_else(|| self.data.repos.find(&vdb_meta.cpv, None));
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
        false
    }

    /// Computes the effective sub-slot that `(cpn, slot)` is expected to settle
    /// on (used to detect pending `:=` rebuild triggers without falsely
    /// triggering speculative downgrades when installed VDB is newer than the
    /// highest visible candidate).
    pub(super) fn preferred_visible_subslot(&self, cpn: &Cpn, slot: &str) -> Option<String> {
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

        let installed_repo = vdb_info.as_ref().map(|(_, m)| m.repo.as_str());
        let mut best: Option<Rc<CandidateMeta>> = None;
        let mut equiv_cand: Option<Rc<CandidateMeta>> = None;
        for (_, m) in self
            .visible_repo_candidates(cpn, Some(slot))
            .chain(self.visible_binpkg_candidates(cpn, Some(slot)))
        {
            if let Some((_, vm)) = &vdb_info
                && m.cpv == vm.cpv
                && equiv_cand
                    .as_ref()
                    .is_none_or(|e| e.is_binpkg && !m.is_binpkg)
            {
                equiv_cand = Some(Rc::clone(&m));
            }
            if best
                .as_ref()
                .is_none_or(|cur| self.cmp_replacement(&m, cur, installed_repo).is_lt())
            {
                best = Some(m);
            }
        }

        let res = match (vdb_info, best) {
            (Some((vdb_idx, vdb_meta)), Some(best_meta)) => {
                let is_root = self.root_target_slots.contains(&key);
                let is_reinstall_target = self.reinstall_target_slots.contains(&key);
                let is_preserved = self.preserved_slots.contains(&key);
                let want_check = is_root || self.request.deep;
                let force_replace = self.request.empty_tree
                    || is_preserved
                    || (is_reinstall_target && !self.is_selective());
                let upgrade = want_check
                    && self.request.update
                    && best_meta.cpv.version > vdb_meta.cpv.version;
                let same_ver_rebuild = best_meta.cpv.version == vdb_meta.cpv.version
                    && self.has_same_ver_rebuild_trigger(
                        vdb_idx,
                        &vdb_meta,
                        &best_meta,
                        equiv_cand.as_deref(),
                        want_check,
                    );
                // `cmp_replacement` ranks by version desc first across both ebuilds
                // and binpkgs, so `best_meta.is_binpkg` guarantees no visible ebuild
                // has a strictly higher version (`highest_visible_ebuild <= best`).
                let rebuilt_binpkg = self.rebuilt_binaries_enabled()
                    && best_meta.is_binpkg
                    && best_meta.build_time != 0
                    && best_meta.build_time != vdb_meta.build_time;
                let masked_downgrade = want_check
                    && self.vdb_needs_visible_replacement(vdb_idx, &vdb_meta, self.request.update);
                let repo_change = want_check && self.repo_change(&vdb_meta, &best_meta);
                if force_replace
                    || upgrade
                    || masked_downgrade
                    || same_ver_rebuild
                    || repo_change
                    || rebuilt_binpkg
                {
                    Some(best_meta.slot.effective_subslot().to_owned())
                } else {
                    Some(vdb_meta.slot.effective_subslot().to_owned())
                }
            }
            (Some((_, vdb_meta)), None) => Some(vdb_meta.slot.effective_subslot().to_owned()),
            (None, Some(best_meta)) => Some(best_meta.slot.effective_subslot().to_owned()),
            (None, None) => None,
        };
        self.state
            .borrow_mut()
            .preferred_subslot_cache
            .insert(key, res.clone());
        res
    }

    pub(super) fn build_pkg_slot_candidates(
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
                .map(|&vi| self.data.vdb.packages[vi].cpv.to_string())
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
                let pkg = &self.data.binpkgs.packages[binpkg_idx];
                if pkg.is_remote
                    && (!self.remote_binpkgs_enabled()
                        || self.is_shadowed_by_local_binpkg(binpkg_idx))
                {
                    continue;
                }
                let (_, eff_slot) = self.updates.effective_binpkg_cpv_slot(pkg);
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

        if let Some(idxs) = self.data.repos.by_cpn.get(cpn) {
            for &repo_idx in idxs {
                if self.data.repos.packages[repo_idx].slot.slot != slot {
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
        let is_root = self.root_target_slots.contains(&slot_key);
        let is_reinstall_target = self.reinstall_target_slots.contains(&slot_key);
        let is_preserved = self.preserved_slots.contains(&slot_key);
        let want_check = is_root || self.request.deep;
        let has_replacement = !visible_non_vdb.is_empty();

        let installed_repo = vdb_info.as_ref().map(|(_, _, m)| m.repo.as_str());
        visible_non_vdb.sort_by(|a, b| self.cmp_replacement(&a.1, &b.1, installed_repo));
        let top_replacement = visible_non_vdb.first().map(|(s, m)| (*s, Rc::clone(m)));

        let favored = if let Some((vdb_sid, vdb_idx, mut vdb_meta)) = vdb_info {
            let vdb_cli_excluded = self.is_vdb_cli_excluded(vdb_idx);
            let is_emptytree_guard = self.request.empty_tree
                && self.complete_graph_vdb_idxs.contains(&vdb_idx)
                && !is_root;
            let vdb_excl = if vdb_cli_excluded || is_emptytree_guard {
                None
            } else if self.request.empty_tree {
                Some(ExclusionTag::ForceRebuild { why: "--emptytree" })
            } else if is_preserved && has_replacement {
                Some(ExclusionTag::ForceRebuild {
                    why: "@preserved-rebuild",
                })
            } else if is_reinstall_target && has_replacement && !self.is_selective() {
                Some(ExclusionTag::ForceRebuild {
                    why: "target without --noreplace",
                })
            } else {
                None
            };

            let fav = if let Some(tag) = vdb_excl {
                let s_id = self.state.borrow_mut().arena.intern_exclusion(tag.clone());
                excluded.push((vdb_sid, s_id));
                vdb_meta.excluded = Some(tag);
                top_replacement.as_ref().map(|(s, _)| *s)
            } else if vdb_cli_excluded || is_emptytree_guard || !has_replacement {
                Some(vdb_sid)
            } else {
                let (top_sid, top_meta) = top_replacement.as_ref().unwrap();
                let equiv = visible_non_vdb
                    .iter()
                    .find(|(_, m)| m.cpv == vdb_meta.cpv && !m.is_binpkg)
                    .or_else(|| visible_non_vdb.iter().find(|(_, m)| m.cpv == vdb_meta.cpv))
                    .map(|(_, m)| m.as_ref());
                let same_ver_rebuild = self
                    .has_same_ver_rebuild_trigger(vdb_idx, &vdb_meta, top_meta, equiv, want_check);

                let can_rebuild = top_meta.cpv.version >= vdb_meta.cpv.version;
                let higher_ver = want_check
                    && self.request.update
                    && top_meta.cpv.version > vdb_meta.cpv.version;
                let masked_downgrade = want_check
                    && self.vdb_needs_visible_replacement(vdb_idx, &vdb_meta, self.request.update);
                // Modern Portage `depgraph.py`: rebuilt binaries do NOT require
                // `built_pkg >= inst_pkg` (only no strictly higher visible ebuild,
                // guaranteed by `top_meta.is_binpkg`) and are NOT disabled by
                // `--noreplace`, only requiring `build_time != 0 && != inst`.
                let rebuilt_binpkg = want_check
                    && self.rebuilt_binaries_enabled()
                    && top_meta.is_binpkg
                    && top_meta.build_time != 0
                    && top_meta.build_time != vdb_meta.build_time;
                let stale_subslot = self.vdb_has_pending_subslot_upgrade(vdb_idx);

                let repo_change = want_check && self.repo_change(&vdb_meta, top_meta);
                if masked_downgrade {
                    vdb_meta.masked_downgrade_preferred = true;
                    vdb_meta.upgrade_ver_preferred = higher_ver;
                    vdb_meta.rebuilt_binpkg_preferred = rebuilt_binpkg;
                    Some(*top_sid)
                } else if repo_change || (same_ver_rebuild && can_rebuild) {
                    vdb_meta.repo_change_preferred = repo_change.then_some(*top_sid);
                    vdb_meta.same_ver_rebuild_preferred = same_ver_rebuild && can_rebuild;
                    vdb_meta.upgrade_ver_preferred = higher_ver;
                    vdb_meta.rebuilt_binpkg_preferred = rebuilt_binpkg;
                    Some(*top_sid)
                } else if higher_ver {
                    vdb_meta.upgrade_ver_preferred = true;
                    vdb_meta.rebuilt_binpkg_preferred = rebuilt_binpkg;
                    Some(*top_sid)
                } else if rebuilt_binpkg {
                    vdb_meta.rebuilt_binpkg_preferred = true;
                    Some(*top_sid)
                } else if stale_subslot && can_rebuild {
                    vdb_meta.speculative_subslot_rebuild = true;
                    Some(*top_sid)
                } else {
                    Some(vdb_sid)
                }
            };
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

    /// Ranking between two visible non-VDB candidates (lower `Ordering` = preferred).
    ///
    /// Follows Portage 3.0.83 `(version, repo_priority, repo)` DESC without
    /// installed-repo affinity (`depgraph.py:7161-7162, 8222-8375`):
    /// - When `!should_check_binpkg_use()` (`--binpkg-respect-use=n` or unset
    ///   under `-K`/`-G` without `-N`/`-U`), USE mismatch is ignored and newest
    ///   `build_time` wins.
    /// - Equal-`build_time` ties keep Mortis's deterministic `local > prio > build_id`
    ///   ordering rather than Portage's accidental reverse-insertion-order artifact.
    pub(super) fn cmp_replacement(
        &self,
        a: &CandidateMeta,
        b: &CandidateMeta,
        _installed_repo: Option<&str>,
    ) -> std::cmp::Ordering {
        a.binpkg_no_equiv_ebuild
            .cmp(&b.binpkg_no_equiv_ebuild)
            .then_with(|| b.cpv.version.cmp(&a.cpv.version))
            .then_with(|| {
                // Choose the ebuild origin before preferring a binary from
                // that origin. Binary host priority is a separate tie-breaker.
                if self.request.newrepo && !self.request.usepkgonly && !a.binpkg_no_equiv_ebuild {
                    let priority =
                        |m: &CandidateMeta| self.repo_priorities.get(&m.repo).copied().unwrap_or(0);
                    priority(b)
                        .cmp(&priority(a))
                        .then_with(|| b.repo.cmp(&a.repo))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| b.is_binpkg.cmp(&a.is_binpkg))
            .then_with(|| {
                if a.is_binpkg && b.is_binpkg {
                    let use_cmp = if self.should_check_binpkg_use() {
                        a.binpkg_use_mismatch.cmp(&b.binpkg_use_mismatch)
                    } else {
                        std::cmp::Ordering::Equal
                    };
                    use_cmp
                        .then_with(|| b.build_time.cmp(&a.build_time))
                        .then_with(|| a.is_remote.cmp(&b.is_remote))
                        .then_with(|| b.repo_priority.cmp(&a.repo_priority))
                        .then_with(|| b.build_id.cmp(&a.build_id))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| b.repo_priority.cmp(&a.repo_priority))
            .then_with(|| b.repo.cmp(&a.repo))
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

    /// Returns all cached candidate `SolvableId`s for slot `name`.
    pub(crate) fn slot_candidate_sids(&self, name: NameId) -> Vec<SolvableId> {
        self.state
            .borrow()
            .slot_candidates
            .get(&name)
            .map(|c| c.candidates.clone())
            .unwrap_or_default()
    }

    /// Returns the interned [`NameKey`] for `name`.
    pub(crate) fn name_key(&self, name: NameId) -> NameKey {
        self.state.borrow().arena.names[name.to_index()].clone()
    }

    /// Returns branch `SolvableId`s in leftmost order for `AnyOfGroup(gid)`.
    pub(crate) fn any_of_group_branches(&self, gid: u32) -> Vec<SolvableId> {
        self.state.borrow().arena.any_of_groups[gid as usize]
            .branches
            .clone()
    }

    /// Returns recorded typed direct dependencies for `sid`, if `get_dependencies` ran.
    pub(crate) fn solvable_typed_deps(
        &self,
        sid: SolvableId,
    ) -> Option<Vec<(DepClass, BranchItem)>> {
        self.state.borrow().solvable_typed_deps.get(&sid).cloned()
    }

    /// Returns `true` if installed VDB package `vdb_idx` would be excluded as
    /// `ForceRebuild` (`--emptytree`, `@preserved-rebuild`, or unselective
    /// target reinstall with an available visible replacement).
    pub(crate) fn is_vdb_force_rebuilt(&self, vdb_idx: usize) -> bool {
        if self.is_vdb_cli_excluded(vdb_idx) {
            return false;
        }
        let vdb_meta = self.cached_vdb_meta(vdb_idx);
        let cpn = vdb_meta.cpv.cpn();
        let key = (cpn.clone(), vdb_meta.slot.slot.clone());
        if self.request.empty_tree {
            return !(self.complete_graph_vdb_idxs.contains(&vdb_idx)
                && !self.root_target_slots.contains(&key));
        }
        let needs_replace = self.preserved_slots.contains(&key)
            || (self.reinstall_target_slots.contains(&key) && !self.is_selective());
        if !needs_replace {
            return false;
        }
        let slot = Some(vdb_meta.slot.slot.as_str());
        self.visible_repo_candidates(&cpn, slot).next().is_some()
            || self.visible_binpkg_candidates(&cpn, slot).next().is_some()
    }
}

#[cfg(test)]
#[path = "candidates_tests.rs"]
mod tests;
