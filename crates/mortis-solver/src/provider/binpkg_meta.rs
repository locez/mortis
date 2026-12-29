//! Binary-package metadata evaluation, equivalent-ebuild visibility parity,
//! and built-vs-live dependency drift checks (`--binpkg-changed-deps` and
//! `--changed-deps`).

use std::collections::BTreeSet;
use std::rc::Rc;

use mortis_pms::{Cpn, Cpv};
use mortis_store::use_eval::{EffectiveUse, PkgMeta};

use super::exclude::chost_matches_pattern;
use super::{CandidateMeta, PortageProvider};
use crate::model::{ExclusionTag, deps_changed_vs_ebuild, eval_token_expr, reinstall_for_flags};

impl PortageProvider<'_> {
    /// Portage `_equiv_ebuild_visible` parity under `-k`/`-g` (`!usepkgonly`):
    /// rejects binpkgs whose equivalent repo ebuild is masked/unkeyworded/
    /// unlicensed/banned, or whose version was treecleaned while the repo
    /// still provides visible ebuilds for `eff_cpn`.
    fn equiv_ebuild_exclusion(
        &self,
        eff_cpv: &Cpv,
        eff_cpn: &Cpn,
        binpkg_repo: Option<&str>,
    ) -> Option<ExclusionTag> {
        let repo_idxs = self.data.repos.by_cpn.get(eff_cpn)?;
        let is_vis = |ri: usize| {
            !matches!(
                self.cached_repo_meta(ri).excluded,
                Some(
                    ExclusionTag::Masked { .. }
                        | ExclusionTag::Keyword { .. }
                        | ExclusionTag::License { .. }
                        | ExclusionTag::Properties { .. }
                        | ExclusionTag::Restrict { .. }
                        | ExclusionTag::InvalidMetadata { .. }
                        | ExclusionTag::CliExclude { .. }
                )
            )
        };
        if let Some(repo) = binpkg_repo
            && let Some(&ri) = repo_idxs.iter().find(|&&ri| {
                let p = &self.data.repos.packages[ri];
                p.cpv == *eff_cpv && p.repo == repo
            })
        {
            return (!is_vis(ri))
                .then(|| self.cached_repo_meta(ri).excluded.clone())
                .flatten();
        }
        let mut exact_excl: Option<ExclusionTag> = None;
        let mut found_exact = false;
        for &ri in repo_idxs {
            if self.data.repos.packages[ri].cpv == *eff_cpv {
                found_exact = true;
                if is_vis(ri) {
                    return None;
                }
                if exact_excl.is_none() {
                    exact_excl = self.cached_repo_meta(ri).excluded.clone();
                }
            }
        }
        if found_exact {
            return exact_excl;
        }
        repo_idxs
            .iter()
            .copied()
            .any(is_vis)
            .then(|| ExclusionTag::BinpkgExcluded {
                reason: "equivalent ebuild is not available in repository".to_owned(),
            })
    }

    pub(crate) fn cached_binpkg_meta(&self, binpkg_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().binpkg_meta_cache.get(&binpkg_idx) {
            return Rc::clone(m);
        }
        let pkg = &self.data.binpkgs.packages[binpkg_idx];
        let (eff_cpv, eff_slot) = self.updates.effective_binpkg_cpv_slot(pkg);
        let eff_cpn = eff_cpv.cpn();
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

        let mut meta = PkgMeta::from(pkg);
        meta.cpv = &eff_cpv;
        meta.slot = &eff_slot;
        let binpkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        let check_changed_deps = self.binpkg_changed_deps_enabled();
        let live_ebuild = (!self.request.usepkgonly || check_changed_deps)
            .then(|| {
                self.data
                    .repos
                    .find(&eff_cpv, binpkg_repo)
                    .or_else(|| self.data.repos.find(&eff_cpv, None))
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

        let is_live = eval_token_expr(&pkg.properties, &enabled).contains("live");
        let kw_check = if pkg.keywords.is_empty()
            && let Some(eb) = live_ebuild
        {
            self.evaluator.check_keywords(&PkgMeta::from(eb))
        } else {
            self.evaluator.check_keywords(&meta)
        };
        let excluded = if let Some(tag) = self.check_eapi_exclusion(&pkg.eapi, binpkg_repo) {
            Some(tag)
        } else if let Some(tag) = self
            .filters
            .check_binpkg_exclusion(&eff_cpv, &eff_slot, binpkg_repo, pkg.is_remote, is_live)
            .or_else(|| {
                self.filters.check_binpkg_exclusion(
                    &pkg.cpv,
                    &pkg.slot,
                    binpkg_repo,
                    pkg.is_remote,
                    is_live,
                )
            })
        {
            Some(tag)
        } else if !self.accept_chosts.is_empty()
            && let Some(chost) = pkg
                .chost
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && !self
                .accept_chosts
                .iter()
                .any(|pat| chost_matches_pattern(chost, pat))
        {
            Some(ExclusionTag::ChostMismatch {
                chost: chost.to_owned(),
                accepted: self.accept_chosts.join(" "),
            })
        } else if !self.request.usepkgonly
            && self.request.changed_slot
            && let Some(eb) = live_ebuild
            && !eb.slot.same_effective(&eff_slot)
        {
            Some(ExclusionTag::BinpkgExcluded {
                reason: format!(
                    "binpkg slot {} differs from ebuild slot {} under --changed-slot",
                    eff_slot, eb.slot
                ),
            })
        } else if let Some(mask) = self.evaluator.check_mask(&meta) {
            Some(ExclusionTag::Masked { atom: mask.atom })
        } else if let Err(kw) = kw_check {
            Some(ExclusionTag::Keyword {
                missing: kw.missing_keywords,
            })
        } else if let Err(lic) = self.evaluator.check_license(&meta, &enabled) {
            Some(ExclusionTag::License {
                missing: lic.missing_licenses,
            })
        } else if let Err(prop) = self.evaluator.check_properties(&meta, &enabled) {
            Some(ExclusionTag::Properties {
                missing: prop.missing_properties,
            })
        } else if let Err(rest) = self.evaluator.check_restrict(&meta, &enabled) {
            Some(ExclusionTag::Restrict {
                missing: rest.missing_restrict,
            })
        } else if !self.request.usepkgonly
            && let Some(tag) = self.equiv_ebuild_exclusion(&eff_cpv, &eff_cpn, binpkg_repo)
        {
            Some(tag)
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
            .unwrap_or(0);

        let cm = Rc::new(CandidateMeta {
            cpv: eff_cpv,
            slot: eff_slot,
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

    fn built_deps_differ_from_ebuild(
        &self,
        built_repo: Option<&str>,
        built: [&str; 5],
        ebuild: &mortis_store::cache::RepoPkg,
        enabled: &BTreeSet<String>,
    ) -> bool {
        let updates = self.updates.for_repo(built_repo);
        if self.request.with_bdeps == Some(true) {
            deps_changed_vs_ebuild(
                &[
                    (built[0], &ebuild.bdepend),
                    (built[1], &ebuild.depend),
                    (built[2], &ebuild.idepend),
                    (built[3], &ebuild.pdepend),
                    (built[4], &ebuild.rdepend),
                ],
                enabled,
                &self.libc_cpns,
                updates,
            )
        } else {
            deps_changed_vs_ebuild(
                &[
                    (built[2], &ebuild.idepend),
                    (built[3], &ebuild.pdepend),
                    (built[4], &ebuild.rdepend),
                ],
                enabled,
                &self.libc_cpns,
                updates,
            )
        }
    }

    pub(crate) fn binpkg_deps_differ(
        &self,
        pkg: &mortis_store::packages::BinpkgEntry,
        ebuild: &mortis_store::cache::RepoPkg,
        enabled: &BTreeSet<String>,
    ) -> bool {
        self.built_deps_differ_from_ebuild(
            (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
            [
                &pkg.bdepend,
                &pkg.depend,
                &pkg.idepend,
                &pkg.pdepend,
                &pkg.rdepend,
            ],
            ebuild,
            enabled,
        )
    }

    pub(super) fn vdb_deps_differ(
        &self,
        vdb: &mortis_store::vdb::VdbPkg,
        ebuild: &mortis_store::cache::RepoPkg,
        enabled: &BTreeSet<String>,
    ) -> bool {
        self.built_deps_differ_from_ebuild(
            (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
            [
                &vdb.bdepend,
                &vdb.depend,
                &vdb.idepend,
                &vdb.pdepend,
                &vdb.rdepend,
            ],
            ebuild,
            enabled,
        )
    }
}
