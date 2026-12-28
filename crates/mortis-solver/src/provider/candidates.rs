//! Upfront candidate evaluation, visibility filtering, ranking, sub-slot
//! trigger detection, and `|| ( )` branch scoring.

use std::collections::BTreeSet;
use std::rc::Rc;

use mortis_pms::{Cpn, Cpv, Slot};
use mortis_store::use_eval::{EffectiveUse, PkgMeta};
use resolvo::{Candidates, DenseIndex, HintDependenciesAvailable, NameId, SolvableId, StringId};

use super::{CandidateMeta, PortageProvider};
use crate::intern::{BranchItem, NameKey, SolvableEntry};
use crate::model::{
    DepClass, ExclusionTag, GroundedAtom, deps_changed_vs_ebuild, eval_token_expr,
    reinstall_for_flags,
};
use crate::updates::effective_vdb_cpv_slot;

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
        self.binpkgs_enabled()
            .then(|| self.data.binpkgs.by_cpn.get(cpn))
            .flatten()
            .into_iter()
            .flat_map(|idxs| idxs.iter().copied())
            .filter_map(move |bi| {
                let p = &self.data.binpkgs.packages[bi];
                if slot.is_some_and(|s| p.slot.slot != s)
                    || (p.is_remote && !self.remote_binpkgs_enabled())
                {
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

    /// Returns `true` if `slot` has at least one visible non-VDB candidate
    /// matching `atom`.
    pub(super) fn slot_has_visible_match(
        &self,
        cpn: &Cpn,
        slot: &str,
        atom: &GroundedAtom,
    ) -> bool {
        self.visible_repo_candidates(cpn, Some(slot))
            .chain(self.visible_binpkg_candidates(cpn, Some(slot)))
            .any(|(_, m)| m.matches_atom(atom))
    }

    /// Returns the `Slot` of a visible repo/binpkg candidate with the exact same
    /// CPV as `cpv` (preferring `installed_repo`), if present.
    pub(super) fn same_cpv_visible_slot(&self, cpv: &Cpv, installed_repo: &str) -> Option<Slot> {
        let cpn = cpv.cpn();
        let mut fallback: Option<Slot> = None;
        for (_, m) in self
            .visible_repo_candidates(&cpn, None)
            .chain(self.visible_binpkg_candidates(&cpn, None))
        {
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
    /// `vdb_idx`'s exact CPV (or latest visible replacement when no visible
    /// `>= installed` candidate remains in the installed main slot) moved to a
    /// different main slot.
    pub(super) fn changed_main_slot_for_vdb(&self, vdb_idx: usize) -> Option<String> {
        if !self.request.changed_slot || self.is_vdb_cli_excluded(vdb_idx) {
            return None;
        }
        let vdb_meta = self.cached_vdb_meta(vdb_idx);
        let cpn = vdb_meta.cpv.cpn();
        let old_slot = vdb_meta.slot.slot.as_str();

        // 1. Exact CPV moved to a different main slot (e.g. `foo-1.0:0` -> `foo-1.0:1`).
        if let Some(eb_slot) = self.same_cpv_visible_slot(&vdb_meta.cpv, &vdb_meta.repo) {
            return (eb_slot.slot != old_slot).then_some(eb_slot.slot);
        }

        // 2. Installed CPV was dropped from repo: only treat as a main-slot move
        //    if the old slot has no visible `>= installed` candidate AND the
        //    highest visible candidate across all slots is `>= installed` in a
        //    different main slot.
        let old_slot_active = self
            .visible_repo_candidates(&cpn, Some(old_slot))
            .chain(self.visible_binpkg_candidates(&cpn, Some(old_slot)))
            .any(|(_, m)| m.cpv.version >= vdb_meta.cpv.version);
        if old_slot_active {
            return None;
        }

        let installed_repo = (!vdb_meta.repo.is_empty()).then_some(vdb_meta.repo.as_str());
        let best = self
            .visible_repo_candidates(&cpn, None)
            .chain(self.visible_binpkg_candidates(&cpn, None))
            .map(|(_, m)| m)
            .min_by(|a, b| self.cmp_replacement(a, b, installed_repo))?;
        (best.cpv.version >= vdb_meta.cpv.version && best.slot.slot != old_slot)
            .then_some(best.slot.slot.clone())
    }
    /// Computes normalized explicit-plus-profile `IUSE` for `-N`/`-U` parity
    /// without triggering false rebuilds on retired legacy VDB implicit flags.
    pub(super) fn normalize_iuse(&self, explicit_iuse: &BTreeSet<String>) -> BTreeSet<String> {
        let mut norm = self.evaluator.profile_iuse_effective().clone();
        norm.extend(explicit_iuse.iter().cloned());
        norm
    }

    fn check_eapi_exclusion(&self, eapi: &str, repo: Option<&str>) -> Option<ExclusionTag> {
        let supported = matches!(
            eapi,
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
        );
        if !supported {
            return Some(ExclusionTag::InvalidMetadata {
                detail: format!("EAPI {eapi} is not supported"),
            });
        }
        if let Some(repo_name) = repo
            && self
                .data
                .config
                .repos
                .iter()
                .any(|r| r.name == repo_name && r.eapis_banned.contains(eapi))
        {
            return Some(ExclusionTag::InvalidMetadata {
                detail: format!("EAPI {eapi} is banned by repository {repo_name}"),
            });
        }
        None
    }

    pub(crate) fn cached_vdb_meta(&self, vdb_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().vdb_meta_cache.get(&vdb_idx) {
            return Rc::clone(m);
        }
        let vdb = &self.data.vdb.packages[vdb_idx];
        let (eff_cpv, eff_slot) = effective_vdb_cpv_slot(&self.data.config.updates, vdb);
        let explicit: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
        let mut raw_eff = vdb.iuse_effective.clone().unwrap_or_else(|| {
            let mut s = explicit.clone();
            s.extend(self.evaluator.profile_iuse_effective().iter().cloned());
            if vdb.eapi.parse::<u32>().unwrap_or(0) >= 5 {
                s.extend(vdb.use_enabled.iter().cloned());
            }
            s
        });
        raw_eff.extend(explicit.iter().cloned());
        let enabled: BTreeSet<String> = vdb
            .use_enabled
            .iter()
            .filter(|f| raw_eff.contains(*f))
            .cloned()
            .collect();
        let norm_iuse = self.normalize_iuse(&explicit);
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
            norm_iuse,
            excluded: None,
            is_vdb: true,
            is_binpkg: false,
            speculative_subslot_rebuild: false,
            same_ver_rebuild_preferred: false,
            rebuilt_binpkg_preferred: false,
            upgrade_ver_preferred: false,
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
        let norm_iuse = self.normalize_iuse(&eff_use.iuse);
        let excluded = if let Some(tag) =
            self.check_eapi_exclusion(&pkg.eapi, Some(pkg.repo.as_str()))
        {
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
        } else if let Err(lic) = self.evaluator.check_license(&meta, &eff_use.enabled) {
            Some(ExclusionTag::License {
                missing: lic.missing_licenses,
            })
        } else if !pkg.required_use.trim().is_empty() {
            match pkg.parse_required_use() {
                Ok(req_expr) => self
                    .evaluator
                    .check_required_use(&pkg.eapi, &req_expr, &pkg.required_use, &eff_use.enabled)
                    .err()
                    .map(|f| ExclusionTag::RequiredUse { expr: f.expr }),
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
            norm_iuse,
            excluded,
            is_vdb: false,
            is_binpkg: false,
            speculative_subslot_rebuild: false,
            same_ver_rebuild_preferred: false,
            rebuilt_binpkg_preferred: false,
            upgrade_ver_preferred: false,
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

    pub(crate) fn cached_binpkg_meta(&self, binpkg_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().binpkg_meta_cache.get(&binpkg_idx) {
            return Rc::clone(m);
        }
        let pkg = &self.data.binpkgs.packages[binpkg_idx];
        let explicit: BTreeSet<String> = pkg.iuse.iter().map(|e| e.flag.clone()).collect();
        let mut raw_eff = pkg.iuse_effective.clone().unwrap_or_else(|| {
            let mut s = explicit.clone();
            s.extend(self.evaluator.profile_iuse_effective().iter().cloned());
            if pkg.eapi.parse::<u32>().unwrap_or(0) >= 5 {
                s.extend(pkg.use_enabled.iter().cloned());
            }
            s
        });
        raw_eff.extend(explicit.iter().cloned());
        let enabled: BTreeSet<String> = pkg
            .use_enabled
            .iter()
            .filter(|f| raw_eff.contains(*f))
            .cloned()
            .collect();
        let norm_iuse = self.normalize_iuse(&explicit);

        let meta = PkgMeta::from(pkg);
        let check_changed_deps = self.binpkg_changed_deps_enabled();
        let live_ebuild = (!self.request.usepkgonly || check_changed_deps)
            .then(|| {
                self.data
                    .repos
                    .find(
                        &pkg.cpv,
                        (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
                    )
                    .or_else(|| self.data.repos.find(&pkg.cpv, None))
            })
            .flatten();
        // Portage `depgraph.py:8305-8316`: under `--usepkgonly`, `porttree` is
        // not consulted (`myeb is None`, `cur_iuse = pkg.iuse.all`), so evaluate
        // desired USE from the binpkg's own metadata without failing on tree IUSE drift.
        let (desired, desired_norm_iuse) = if self.request.usepkgonly {
            (self.evaluator.eval_use(&meta), norm_iuse.clone())
        } else {
            let d = live_ebuild
                .map(|eb| self.evaluator.eval_use(&PkgMeta::from(eb)))
                .unwrap_or_else(|| self.evaluator.eval_use(&meta));
            let dn = self.normalize_iuse(&d.iuse);
            (d, dn)
        };

        let forced_or_masked: BTreeSet<String> =
            desired.forced.union(&desired.masked).cloned().collect();
        let respect_use = self.binpkg_respect_use();
        let newuse_mode = self.request.newuse || (respect_use && !self.request.changed_use);
        let use_diff = reinstall_for_flags(
            newuse_mode,
            &forced_or_masked,
            &enabled,
            &norm_iuse,
            &desired.enabled,
            &desired_norm_iuse,
        );
        let binpkg_use_mismatch = use_diff.len();

        let binpkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        let is_live = eval_token_expr(&pkg.properties, &enabled).contains("live");
        let excluded = if let Some(tag) = self.check_eapi_exclusion(&pkg.eapi, binpkg_repo) {
            Some(tag)
        } else if let Some(tag) = self.filters.check_binpkg_exclusion(
            &pkg.cpv,
            &pkg.slot,
            binpkg_repo,
            pkg.is_remote,
            is_live,
        ) {
            Some(tag)
        } else if let Some(mask) = self.evaluator.check_mask(&meta) {
            Some(ExclusionTag::Masked { atom: mask.atom })
        } else if let Err(kw) = self.evaluator.check_keywords(&meta) {
            Some(ExclusionTag::Keyword {
                missing: kw.missing_keywords,
            })
        } else if let Err(lic) = self.evaluator.check_license(&meta, &enabled) {
            Some(ExclusionTag::License {
                missing: lic.missing_licenses,
            })
        } else if self.should_check_binpkg_use() && !use_diff.is_empty() {
            Some(ExclusionTag::BinpkgUseMismatch { flags: use_diff })
        } else if check_changed_deps
            && live_ebuild.is_some_and(|eb| self.binpkg_deps_differ(pkg, eb, &enabled))
        {
            Some(ExclusionTag::BinpkgChangedDeps)
        } else {
            None
        };

        let prio = pkg
            .binhost
            .as_deref()
            .and_then(|b| self.binrepo_priorities.get(b).copied())
            .unwrap_or(if pkg.is_remote { 0 } else { 100 });

        let cm = Rc::new(CandidateMeta {
            cpv: pkg.cpv.clone(),
            slot: pkg.slot.clone(),
            repo: pkg.repo.clone(),
            eff_use: EffectiveUse {
                enabled,
                iuse: explicit,
                iuse_effective: raw_eff,
                forced: desired.forced,
                masked: desired.masked,
            },
            norm_iuse,
            excluded,
            is_vdb: false,
            is_binpkg: true,
            speculative_subslot_rebuild: false,
            same_ver_rebuild_preferred: false,
            rebuilt_binpkg_preferred: false,
            upgrade_ver_preferred: false,
            repo_priority: prio,
            build_time: pkg.build_time,
            build_id: pkg.build_id,
            is_remote: pkg.is_remote,
            binpkg_use_mismatch,
        });
        self.state
            .borrow_mut()
            .binpkg_meta_cache
            .insert(binpkg_idx, Rc::clone(&cm));
        cm
    }

    pub(crate) fn binpkg_deps_differ(
        &self,
        pkg: &mortis_store::packages::BinpkgEntry,
        ebuild: &mortis_store::cache::RepoPkg,
        enabled: &BTreeSet<String>,
    ) -> bool {
        if self.request.with_bdeps == Some(true) {
            deps_changed_vs_ebuild(
                &[
                    (&pkg.bdepend, &ebuild.bdepend),
                    (&pkg.depend, &ebuild.depend),
                    (&pkg.idepend, &ebuild.idepend),
                    (&pkg.pdepend, &ebuild.pdepend),
                    (&pkg.rdepend, &ebuild.rdepend),
                ],
                enabled,
                &self.libc_cpns,
            )
        } else {
            deps_changed_vs_ebuild(
                &[
                    (&pkg.idepend, &ebuild.idepend),
                    (&pkg.pdepend, &ebuild.pdepend),
                    (&pkg.rdepend, &ebuild.rdepend),
                ],
                enabled,
                &self.libc_cpns,
            )
        }
    }

    /// Computes the effective sub-slot of the preferred visible upgrade candidate
    /// for `(cpn, slot)` (used to detect pending `:=` rebuild triggers).
    pub(super) fn preferred_visible_subslot(&self, cpn: &Cpn, slot: &str) -> Option<String> {
        let key = (cpn.clone(), slot.to_owned());
        if let Some(cached) = self.state.borrow().preferred_subslot_cache.get(&key) {
            return cached.clone();
        }
        let mut best: Option<(mortis_pms::Version, String)> = None;
        for (_, m) in self
            .visible_repo_candidates(cpn, Some(slot))
            .chain(self.visible_binpkg_candidates(cpn, Some(slot)))
        {
            if best.as_ref().is_none_or(|(v, _)| m.cpv.version > *v) {
                best = Some((m.cpv.version.clone(), m.slot.effective_subslot().to_owned()));
            }
        }
        let res = best.map(|(_, ss)| ss);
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

        if self.binpkgs_enabled()
            && let Some(idxs) = self.data.binpkgs.by_cpn.get(cpn)
        {
            for &binpkg_idx in idxs {
                let pkg = &self.data.binpkgs.packages[binpkg_idx];
                if pkg.slot.slot != slot || (pkg.is_remote && !self.remote_binpkgs_enabled()) {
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
            let vdb_excl = if vdb_cli_excluded {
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
            } else if vdb_cli_excluded || !has_replacement {
                Some(vdb_sid)
            } else {
                let (top_sid, top_meta) = top_replacement.as_ref().unwrap();
                let mut use_rebuild = false;
                let mut slot_rebuild = false;

                if want_check && (self.request.newuse || self.request.changed_use) {
                    let equiv = visible_non_vdb
                        .iter()
                        .find(|(_, m)| m.cpv == vdb_meta.cpv && !m.is_binpkg)
                        .or_else(|| visible_non_vdb.iter().find(|(_, m)| m.cpv == vdb_meta.cpv));
                    let (cur_eff, cur_norm_iuse) = if let Some((_, em)) = equiv {
                        (em.eff_use.clone(), em.norm_iuse.clone())
                    } else {
                        let e = self
                            .evaluator
                            .eval_use(&PkgMeta::from(&self.data.vdb.packages[vdb_idx]));
                        let n = self.normalize_iuse(&e.iuse);
                        (e, n)
                    };
                    let forced_or_masked: BTreeSet<String> =
                        cur_eff.forced.union(&cur_eff.masked).cloned().collect();
                    let diff = reinstall_for_flags(
                        self.request.newuse,
                        &forced_or_masked,
                        &vdb_meta.eff_use.enabled,
                        &vdb_meta.norm_iuse,
                        &cur_eff.enabled,
                        &cur_norm_iuse,
                    );
                    if !diff.is_empty() {
                        use_rebuild = true;
                    }
                }

                if want_check
                    && self.request.changed_slot
                    && let Some(eb_slot) = self.same_cpv_visible_slot(&vdb_meta.cpv, &vdb_meta.repo)
                    && eb_slot.slot == vdb_meta.slot.slot
                    && eb_slot != vdb_meta.slot
                    && top_meta.cpv.version >= vdb_meta.cpv.version
                {
                    slot_rebuild = true;
                }

                let higher_ver = want_check
                    && self.request.update
                    && top_meta.cpv.version > vdb_meta.cpv.version;
                let rebuilt_binpkg = want_check
                    && self.rebuilt_binaries_enabled()
                    && !self.request.noreplace
                    && top_meta.is_binpkg
                    && top_meta.cpv.version >= vdb_meta.cpv.version
                    && top_meta.build_time != 0
                    && top_meta.build_time != vdb_meta.build_time;
                let stale_subslot = self.vdb_has_pending_subslot_upgrade(vdb_idx);

                if use_rebuild || slot_rebuild {
                    vdb_meta.same_ver_rebuild_preferred = true;
                    vdb_meta.upgrade_ver_preferred = higher_ver;
                    Some(*top_sid)
                } else if higher_ver {
                    vdb_meta.upgrade_ver_preferred = true;
                    vdb_meta.rebuilt_binpkg_preferred = rebuilt_binpkg;
                    Some(*top_sid)
                } else if rebuilt_binpkg {
                    vdb_meta.rebuilt_binpkg_preferred = true;
                    Some(*top_sid)
                } else if stale_subslot {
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
    pub(super) fn cmp_replacement(
        &self,
        a: &CandidateMeta,
        b: &CandidateMeta,
        installed_repo: Option<&str>,
    ) -> std::cmp::Ordering {
        b.cpv
            .version
            .cmp(&a.cpv.version)
            .then_with(|| b.is_binpkg.cmp(&a.is_binpkg))
            .then_with(|| a.is_remote.cmp(&b.is_remote))
            .then_with(|| {
                if a.is_binpkg && b.is_binpkg {
                    b.repo_priority
                        .cmp(&a.repo_priority)
                        .then_with(|| a.binpkg_use_mismatch.cmp(&b.binpkg_use_mismatch))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| b.build_time.cmp(&a.build_time))
            .then_with(|| b.build_id.cmp(&a.build_id))
            .then_with(|| {
                let a_aff = installed_repo.is_some_and(|r| !r.is_empty() && a.repo == r);
                let b_aff = installed_repo.is_some_and(|r| !r.is_empty() && b.repo == r);
                b_aff.cmp(&a_aff)
            })
            .then_with(|| b.repo_priority.cmp(&a.repo_priority))
            .then_with(|| {
                let main = self.data.config.main_repo.as_str();
                (b.repo == main).cmp(&(a.repo == main))
            })
            .then_with(|| a.repo.cmp(&b.repo))
    }

    /// Scores one `AnyOfBranch` by Portage precedence (lower tuple = preferred):
    /// installed VDB > root target > already unconditionally pulled in merge
    /// graph > binpkg (when `-k/-g`) > viable > leftmost.
    pub(super) fn score_any_of_branch(
        &self,
        items: &[BranchItem],
        branch_idx: usize,
    ) -> (u8, usize) {
        self.ensure_required_graph_slots();

        let mut all_vdb = true;
        let mut all_root_targeted = true;
        let mut all_in_graph = true;
        let mut all_binpkg = self.binpkgs_enabled();
        let mut all_viable = true;

        for item in items {
            match item {
                BranchItem::Atom(atom) => {
                    if atom.blocker.is_blocker() {
                        continue;
                    }
                    let vdb_hit = if self.request.empty_tree {
                        self.has_matching_vdb(atom, true)
                    } else {
                        self.has_matching_vdb(atom, false)
                    };
                    if !vdb_hit {
                        all_vdb = false;
                    }
                    let b_hit = self
                        .visible_binpkg_candidates(&atom.cpn, None)
                        .any(|(_, m)| m.matches_atom(atom));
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
                    let slots = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
                    let root_hit = vdb_hit
                        || (viable
                            && slots.iter().any(|s| {
                                self.root_target_slots
                                    .contains(&(atom.cpn.clone(), s.clone()))
                            }));
                    if !root_hit {
                        all_root_targeted = false;
                    }
                    let graph_hit = root_hit || self.matches_required_graph_slot(atom, &slots);
                    if !graph_hit {
                        all_in_graph = false;
                    }
                }
                BranchItem::AnyOf(sub_gid) => {
                    let sub_branches: Vec<(Vec<BranchItem>, usize)> = {
                        let st = self.state.borrow();
                        st.arena.any_of_groups[*sub_gid as usize]
                            .branches
                            .iter()
                            .filter_map(|&sid| match &st.arena.solvables[sid.to_index()] {
                                SolvableEntry::AnyOfBranch {
                                    items, branch_idx, ..
                                } => Some((items.clone(), *branch_idx)),
                                _ => None,
                            })
                            .collect()
                    };
                    let best_tier = sub_branches
                        .iter()
                        .map(|(it, bi)| self.score_any_of_branch(it, *bi).0)
                        .min()
                        .unwrap_or(5);
                    if best_tier > 0 {
                        all_vdb = false;
                    }
                    if best_tier > 1 {
                        all_root_targeted = false;
                    }
                    if best_tier > 2 {
                        all_in_graph = false;
                    }
                    if best_tier > 3 {
                        all_binpkg = false;
                    }
                    if best_tier > 4 {
                        all_viable = false;
                    }
                }
            }
        }

        let tier = if all_vdb {
            0
        } else if all_root_targeted {
            1
        } else if all_in_graph {
            2
        } else if all_binpkg {
            3
        } else if all_viable {
            4
        } else {
            5
        };
        (tier, branch_idx)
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
        if self.request.empty_tree {
            return true;
        }
        let vdb_meta = self.cached_vdb_meta(vdb_idx);
        let cpn = vdb_meta.cpv.cpn();
        let key = (cpn.clone(), vdb_meta.slot.slot.clone());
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
