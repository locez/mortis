//! Upfront candidate evaluation, visibility filtering, ranking, sub-slot
//! trigger detection, and `|| ( )` branch scoring.

use std::collections::BTreeSet;
use std::rc::Rc;

use mortis_pms::{Cpn, Cpv, parse_dep_expr};
use mortis_store::use_eval::{EffectiveUse, PkgMeta};
use resolvo::{Candidates, DenseIndex, HintDependenciesAvailable, NameId, SolvableId, StringId};

use super::{CandidateMeta, PortageProvider};
use crate::intern::{BranchItem, NameKey, SolvableEntry};
use crate::model::{
    DepClass, ExclusionTag, GroundedAtom, GroundedExpr, deps_changed_vs_ebuild, ground_dep_expr,
    reinstall_for_flags,
};

impl PortageProvider<'_> {
    /// Computes normalized explicit-plus-profile `IUSE` for `-N`/`-U` parity
    /// without triggering false rebuilds on retired legacy VDB implicit flags.
    pub(super) fn normalize_iuse(&self, explicit_iuse: &BTreeSet<String>) -> BTreeSet<String> {
        let mut norm = self.evaluator.profile_iuse_effective().clone();
        norm.extend(explicit_iuse.iter().cloned());
        norm
    }

    pub(crate) fn cached_vdb_meta(&self, vdb_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().vdb_meta_cache.get(&vdb_idx) {
            return Rc::clone(m);
        }
        let vdb = &self.data.vdb.packages[vdb_idx];
        let explicit: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
        let mut raw_eff = vdb.iuse_effective.clone().unwrap_or_else(|| {
            let mut s = explicit.clone();
            s.extend(self.evaluator.profile_iuse_effective().iter().cloned());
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
            cpv: vdb.cpv.clone(),
            slot: vdb.slot.clone(),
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
        let excluded = if self.request.usepkgonly {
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

        let excluded = if let Some(mask) = self.evaluator.check_mask(&meta) {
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
    fn preferred_visible_subslot(&self, cpn: &Cpn, slot: &str) -> Option<String> {
        let key = (cpn.clone(), slot.to_owned());
        if let Some(cached) = self.state.borrow().preferred_subslot_cache.get(&key) {
            return cached.clone();
        }
        let mut best: Option<(mortis_pms::Version, String)> = None;
        if !self.request.usepkgonly
            && let Some(idxs) = self.data.repos.by_cpn.get(cpn)
        {
            for &repo_idx in idxs {
                let p = &self.data.repos.packages[repo_idx];
                if p.slot.slot != slot {
                    continue;
                }
                if self.cached_repo_meta(repo_idx).excluded.is_some() {
                    continue;
                }
                if best.as_ref().is_none_or(|(v, _)| p.cpv.version > *v) {
                    best = Some((p.cpv.version.clone(), p.slot.effective_subslot().to_owned()));
                }
            }
        }
        if self.binpkgs_enabled()
            && let Some(idxs) = self.data.binpkgs.by_cpn.get(cpn)
        {
            for &binpkg_idx in idxs {
                let p = &self.data.binpkgs.packages[binpkg_idx];
                if p.slot.slot != slot || (p.is_remote && !self.remote_binpkgs_enabled()) {
                    continue;
                }
                if self.cached_binpkg_meta(binpkg_idx).excluded.is_some() {
                    continue;
                }
                if best.as_ref().is_none_or(|(v, _)| p.cpv.version > *v) {
                    best = Some((p.cpv.version.clone(), p.slot.effective_subslot().to_owned()));
                }
            }
        }
        let res = best.map(|(_, ss)| ss);
        self.state
            .borrow_mut()
            .preferred_subslot_cache
            .insert(key, res.clone());
        res
    }

    fn vdb_has_pending_subslot_upgrade(&self, vdb_idx: usize) -> bool {
        let Some(binding_idxs) = self.vdb_bindings_by_idx.get(&vdb_idx) else {
            return false;
        };
        let is_selective = self.is_selective();
        for &bi in binding_idxs {
            let b = &self.subslot_bindings[bi];
            let dep_key = (b.dep_cpn.clone(), b.dep_slot.clone());
            let dep_will_upgrade = self.request.empty_tree
                || (!is_selective && self.reinstall_target_slots.contains(&dep_key))
                || (self.request.update
                    && (self.request.deep || self.root_target_slots.contains(&dep_key)));
            if !dep_will_upgrade {
                continue;
            }
            if let Some(pref_ss) = self.preferred_visible_subslot(&b.dep_cpn, &b.dep_slot)
                && pref_ss != b.bound_subslot
            {
                return true;
            }
        }
        false
    }

    pub(super) fn dep_blocks_vdb(
        &self,
        dep_cpn: &Cpn,
        dep_slot: &str,
        old_ss: &str,
        vdb_idx: usize,
    ) -> bool {
        let vdb = &self.data.vdb.packages[vdb_idx];
        let Some(idxs) = self.data.repos.by_cpn.get(dep_cpn) else {
            return false;
        };
        for &repo_idx in idxs {
            let pkg = &self.data.repos.packages[repo_idx];
            if pkg.slot.slot != dep_slot || pkg.slot.effective_subslot() == old_ss {
                continue;
            }
            if !pkg.rdepend.contains('!') && !pkg.depend.contains('!') {
                continue;
            }
            let meta = self.cached_repo_meta(repo_idx);
            if meta.excluded.is_some() {
                continue;
            }
            for raw in [&pkg.rdepend, &pkg.depend] {
                if let Ok(expr) = parse_dep_expr(raw) {
                    for g in ground_dep_expr(&expr, &meta.eff_use.enabled) {
                        if let GroundedExpr::Atom(a) = g
                            && a.blocker.is_blocker()
                            && a.matches_cpv(&vdb.cpv)
                            && a.matches_slot(&vdb.slot)
                        {
                            return true;
                        }
                    }
                }
            }
        }
        false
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

        if let Some(idxs) = self.data.vdb.by_cpn.get(cpn) {
            for &vdb_idx in idxs {
                if self.data.vdb.packages[vdb_idx].slot.slot != slot {
                    continue;
                }
                let meta = (*self.cached_vdb_meta(vdb_idx)).clone();
                let sid = self
                    .state
                    .borrow_mut()
                    .arena
                    .alloc_solvable(SolvableEntry::Vdb { name, vdb_idx });
                all_sids.push(sid);
                vdb_info = Some((sid, vdb_idx, meta));
            }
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
            let vdb_excl = if self.request.empty_tree {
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
            } else if !has_replacement {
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
                    && let Some(eb) = self
                        .data
                        .repos
                        .find(
                            &vdb_meta.cpv,
                            (!vdb_meta.repo.is_empty()).then_some(vdb_meta.repo.as_str()),
                        )
                        .or_else(|| self.data.repos.find(&vdb_meta.cpv, None))
                    && eb.slot != vdb_meta.slot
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
                    let vdb_hit = !self.request.empty_tree
                        && self.data.vdb.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
                            idxs.iter().any(|&vi| {
                                let m = self.cached_vdb_meta(vi);
                                atom.matches_full(
                                    &m.cpv,
                                    &m.slot,
                                    (!m.repo.is_empty()).then_some(m.repo.as_str()),
                                    &m.eff_use.iuse_effective,
                                    &m.eff_use.enabled,
                                )
                            })
                        });
                    if !vdb_hit {
                        all_vdb = false;
                    }
                    let b_hit = self.binpkgs_enabled()
                        && self.data.binpkgs.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
                            idxs.iter().any(|&bi| {
                                let b = &self.data.binpkgs.packages[bi];
                                (!b.is_remote || self.remote_binpkgs_enabled()) && {
                                    let m = self.cached_binpkg_meta(bi);
                                    m.excluded.is_none()
                                        && atom.matches_full(
                                            &m.cpv,
                                            &m.slot,
                                            (!m.repo.is_empty()).then_some(m.repo.as_str()),
                                            &m.eff_use.iuse_effective,
                                            &m.eff_use.enabled,
                                        )
                                }
                            })
                        });
                    if all_binpkg && !vdb_hit && !b_hit {
                        all_binpkg = false;
                    }
                    let e_hit = if vdb_hit || b_hit {
                        true
                    } else {
                        !self.request.usepkgonly
                            && self.data.repos.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
                                idxs.iter().any(|&ri| {
                                    let m = self.cached_repo_meta(ri);
                                    m.excluded.is_none()
                                        && atom.matches_full(
                                            &m.cpv,
                                            &m.slot,
                                            Some(&m.repo),
                                            &m.eff_use.iuse_effective,
                                            &m.eff_use.enabled,
                                        )
                                })
                            })
                    };
                    let viable = vdb_hit || b_hit || e_hit;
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
            .filter(|m| {
                m.excluded.is_none()
                    && atom.matches_cpv(&m.cpv)
                    && atom.matches_slot(&m.slot)
                    && atom.matches_repo((!m.repo.is_empty()).then_some(m.repo.as_str()))
            })
            .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
            .map(|m| m.cpv.clone())
    }

    /// Returns `true` if `name` has at least one candidate matching `atom` when
    /// USE dependencies are ignored (used to classify `UseConflict` vs `Missing`).
    pub(crate) fn has_candidate_ignoring_use(&self, name: NameId, atom: &GroundedAtom) -> bool {
        let st = self.state.borrow();
        let Some(cands) = st.slot_candidates.get(&name) else {
            return false;
        };
        cands.candidates.iter().any(|sid| {
            st.meta.get(sid).is_some_and(|m| {
                m.excluded.is_none()
                    && atom.matches_cpv(&m.cpv)
                    && atom.matches_slot(&m.slot)
                    && atom.matches_repo((!m.repo.is_empty()).then_some(m.repo.as_str()))
            })
        })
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
        if self.request.empty_tree {
            return true;
        }
        let vdb = &self.data.vdb.packages[vdb_idx];
        let key = (vdb.cpn.clone(), vdb.slot.slot.clone());
        let needs_replace = self.preserved_slots.contains(&key)
            || (self.reinstall_target_slots.contains(&key) && !self.is_selective());
        if !needs_replace {
            return false;
        }
        let has_repo = !self.request.usepkgonly
            && self.data.repos.by_cpn.get(&vdb.cpn).is_some_and(|idxs| {
                idxs.iter().any(|&ri| {
                    self.data.repos.packages[ri].slot.slot == vdb.slot.slot
                        && self.cached_repo_meta(ri).excluded.is_none()
                })
            });
        let has_bin = self.binpkgs_enabled()
            && self.data.binpkgs.by_cpn.get(&vdb.cpn).is_some_and(|idxs| {
                idxs.iter().any(|&bi| {
                    let b = &self.data.binpkgs.packages[bi];
                    b.slot.slot == vdb.slot.slot
                        && (!b.is_remote || self.remote_binpkgs_enabled())
                        && self.cached_binpkg_meta(bi).excluded.is_none()
                })
            });
        has_repo || has_bin
    }
}
