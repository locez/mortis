//! Binary-package metadata evaluation, equivalent-ebuild visibility parity,
//! and built-vs-live dependency drift checks (`--binpkg-changed-deps` and
//! `--changed-deps`).

use std::collections::BTreeSet;
use std::rc::Rc;

use mortis_pms::{Cpn, Cpv};
use mortis_store::use_eval::{EffectiveUse, PkgMeta};

use super::{CandidateMeta, PortageProvider};
use crate::model::{ExclusionTag, deps_changed_vs_ebuild, eval_token_expr, reinstall_for_flags};
use crate::policy::disposition::VdbDisposition;
use crate::policy::routing::parse_eapi_num;
use crate::policy::visibility::{
    BinpkgVisibilityInput, VdbVisibilityInput, VisibilityMode, VisibilityTarget, eval_visibility,
};
use crate::universe::compute_built_use_sets;

impl PortageProvider<'_> {
    /// Returns `true` when remote binary package `binpkg_idx` is shadowed by a
    /// local `$PKGDIR` binary package matching Portage's full 5-tuple
    /// `(cpv, build_id, file_size, build_time, mtime)` (`VIS-08`, Portage
    /// `bintree.populate` / `Package._pkg_str`).
    pub(super) fn is_shadowed_by_local_binpkg(&self, binpkg_idx: usize) -> bool {
        let pkg = &self.universe.binpkgs.packages[binpkg_idx];
        if !pkg.is_remote {
            return false;
        }
        let (eff_cpv, _) = self.universe.updates.effective_binpkg_cpv_slot(pkg);
        let eff_cpn = eff_cpv.cpn();
        self.binpkg_indices_for_cpn(&eff_cpn).iter().any(|&other| {
            let op = &self.universe.binpkgs.packages[other];
            !op.is_remote
                && op.build_id == pkg.build_id
                && op.build_time == pkg.build_time
                && op.size == pkg.size
                && op.mtime == pkg.mtime
                && self.universe.updates.effective_binpkg_cpv_slot(op).0 == eff_cpv
        })
    }

    /// Evaluates Portage installed-package visibility (`VIS-01`, `VIS-03..06`,
    /// `TRG-01`, `Package._eval_visibility` & `depgraph._pkg_visibility_check`)
    /// and returns `true` when installed `vdb_idx` should be replaced by a
    /// visible candidate (including a downgrade `[UD]`):
    /// - Always when tier-1 `VisibilityMode::Sat` fails (`VIS-01` EAPI,
    ///   `VIS-03` `package.mask`, `VIS-05` `LICENSE` with `PROJ-02` dynamic EAPI).
    /// - Under `want_update` (`-u`): when `--usepkgonly` fails tier-2
    ///   `VisibilityMode::VdbNoMasks` (`VIS-06` `CHOST`, `VIS-04` `KEYWORDS`,
    ///   `VIS-05` `PROPERTIES`/`RESTRICT`), or otherwise when no visible
    ///   equivalent repo ebuild exists (unless an identical visible binpkg is
    ///   present under `-k`/`-g`).
    pub(super) fn vdb_needs_visible_replacement(
        &self,
        vdb_idx: usize,
        vdb_meta: &CandidateMeta,
        want_update: bool,
    ) -> bool {
        let vdb = &self.universe.vdb.packages[vdb_idx];
        let mut live_sub = vdb
            .license
            .contains("||")
            .then(|| self.dynamic_vdb_deps(vdb_idx))
            .flatten();
        let enabled = &vdb_meta.eff_use.enabled;
        let vis_ctx = self.visibility_ctx();
        let tier1_pm = PkgMeta {
            cpv: &vdb_meta.cpv,
            slot: &vdb_meta.slot,
            repo: vdb_meta.repo_opt(),
            eapi: live_sub
                .as_deref()
                .map_or(vdb.eapi.as_str(), |s| s.eapi.as_str()),
            keywords: &vdb.keywords,
            iuse: &vdb.iuse,
            restrict: &vdb.restrict,
            properties: &vdb.properties,
            license: &vdb.license,
            build_id: vdb.build_id,
        };
        if !eval_visibility(
            &vis_ctx,
            VisibilityTarget::Vdb(VdbVisibilityInput {
                pkg_meta: tier1_pm,
                raw_eapi: &vdb.eapi,
                chost: &vdb.chost,
                enabled,
            }),
            VisibilityMode::Sat,
        )
        .is_visible()
        {
            return true;
        }
        if !want_update {
            return false;
        }
        if self.request.binpkg.usepkgonly {
            if live_sub.is_none() {
                live_sub = self.dynamic_vdb_deps(vdb_idx);
            }
            let (eff_eapi, eff_keywords) = match live_sub.as_deref() {
                Some(sub) => (sub.eapi.as_str(), sub.keywords.as_slice()),
                None => (vdb.eapi.as_str(), vdb.keywords.as_slice()),
            };
            let dyn_pm = PkgMeta {
                cpv: &vdb_meta.cpv,
                slot: &vdb_meta.slot,
                repo: vdb_meta.repo_opt(),
                eapi: eff_eapi,
                keywords: eff_keywords,
                iuse: &vdb.iuse,
                restrict: &vdb.restrict,
                properties: &vdb.properties,
                license: &vdb.license,
                build_id: vdb.build_id,
            };
            return !eval_visibility(
                &vis_ctx,
                VisibilityTarget::Vdb(VdbVisibilityInput {
                    pkg_meta: dyn_pm,
                    raw_eapi: &vdb.eapi,
                    chost: &vdb.chost,
                    enabled,
                }),
                VisibilityMode::VdbNoMasks,
            )
            .is_visible();
        }
        if self.binpkgs_enabled() && vdb_meta.build_time != 0 {
            let cpn = vdb_meta.cpv.cpn();
            let identical_bin = self
                .visible_binpkg_candidates(&cpn, Some(&vdb_meta.slot.slot))
                .any(|(_, bm)| bm.cpv == vdb_meta.cpv && bm.build_time == vdb_meta.build_time);
            if identical_bin {
                return false;
            }
        }
        !self.has_visible_equiv_ebuild(&vdb_meta.cpv, &vdb_meta.cpv.cpn(), vdb_meta.repo_opt())
    }

    /// Portage `depgraph._equiv_ebuild_visible` parity (`VIS-09`): returns the
    /// repository index of an exact-CPV visible repository ebuild (checking
    /// `pkg_repo` first, then any repo if absent there).
    fn find_visible_equiv_ebuild(
        &self,
        eff_cpv: &Cpv,
        eff_cpn: &Cpn,
        pkg_repo: Option<&str>,
    ) -> Option<usize> {
        self.record_missed_uncached(eff_cpn);
        let repo_idxs = self.universe.repos.by_cpn.get(eff_cpn)?;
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
        if let Some(repo) = pkg_repo
            && let Some(&ri) = repo_idxs.iter().find(|&&ri| {
                let p = &self.universe.repos.packages[ri];
                p.cpv == *eff_cpv && p.repo == repo
            })
        {
            return is_vis(ri).then_some(ri);
        }
        repo_idxs
            .iter()
            .copied()
            .find(|&ri| self.universe.repos.packages[ri].cpv == *eff_cpv && is_vis(ri))
    }

    /// Portage `depgraph._equiv_ebuild_visible` parity (`VIS-09`): returns
    /// `true` when the built package (binpkg or installed VDB) has an exact-CPV
    /// visible repository ebuild (checking its own repo first, then any repo if
    /// absent there).
    pub(super) fn has_visible_equiv_ebuild(
        &self,
        eff_cpv: &Cpv,
        eff_cpn: &Cpn,
        pkg_repo: Option<&str>,
    ) -> bool {
        self.find_visible_equiv_ebuild(eff_cpv, eff_cpn, pkg_repo)
            .is_some()
    }

    /// Matches Portage `depgraph._select_pkg_highest_available_imp` (`TRG-06`,
    /// `FEATURES="buildpkg-proactive"`): returns `true` when `FEATURES` enables
    /// `buildpkg-proactive`, `-u` is active without `--usepkgonly`, the
    /// installed package's equivalent visible ebuild wants a binary package
    /// (`buildpkg`, or `buildsyspkg` on `@system`, honoring `buildpkg-live` and
    /// per-package `package.env` `FEATURES`), and no current matching binary
    /// package exists for that exact CPV.
    ///
    /// Fast path: exits after one `BTreeSet::contains` lookup when
    /// `buildpkg-proactive` is unset.
    pub(super) fn vdb_needs_proactive_buildpkg(&self, vdb_meta: &CandidateMeta) -> bool {
        if !self.request.upgrade.update
            || self.request.binpkg.usepkgonly
            || !self.universe.config.features.contains("buildpkg-proactive")
        {
            return false;
        }
        let cpn = vdb_meta.cpv.cpn();
        let Some(eb_idx) = self.find_visible_equiv_ebuild(&vdb_meta.cpv, &cpn, vdb_meta.repo_opt())
        else {
            return false;
        };
        let eb = &self.universe.repos.packages[eb_idx];
        let eb_meta = self.cached_repo_meta(eb_idx);
        if !self.ebuild_wants_binpkg(eb, &eb_meta) {
            return false;
        }
        if self
            .filters
            .is_buildpkg_excluded(&eb.cpv, &eb.slot, Some(eb.repo.as_str()))
        {
            return false;
        }
        !self
            .binpkg_indices_for_cpn(&cpn)
            .iter()
            .copied()
            .any(|bi| self.binpkg_satisfies_proactive(bi, eb, &eb_meta))
    }

    /// Matches Portage `Package.binpkg_wanted` / `syspkg_wanted` (`TRG-06`).
    fn ebuild_wants_binpkg(
        &self,
        eb: &mortis_store::cache::RepoPkg,
        eb_meta: &CandidateMeta,
    ) -> bool {
        let repo = Some(eb.repo.as_str());
        let feats = self
            .universe
            .config
            .pkg_features_for(&eb.cpv, Some(&eb.slot), repo);
        let wants = feats.contains("buildpkg")
            || (feats.contains("buildsyspkg") && self.world.is_in_system(&eb.cpv, &eb.slot, repo));
        if !wants {
            return false;
        }
        feats.contains("buildpkg-live")
            || !eval_token_expr(&eb.properties, &eb_meta.eff_use.enabled).contains("live")
    }

    /// Checks whether `binpkg_idx` already provides an up-to-date unmasked binary
    /// package for `eb` under `FEATURES="buildpkg-proactive"` (`TRG-06`).
    fn binpkg_satisfies_proactive(
        &self,
        binpkg_idx: usize,
        eb: &mortis_store::cache::RepoPkg,
        eb_meta: &CandidateMeta,
    ) -> bool {
        let pkg = &self.universe.binpkgs.packages[binpkg_idx];
        if pkg.is_remote && !self.remote_binpkgs_enabled() {
            return false;
        }
        let bm = self.cached_binpkg_meta(binpkg_idx);
        if bm.cpv != eb.cpv {
            return false;
        }
        if matches!(
            bm.excluded,
            Some(
                ExclusionTag::InvalidMetadata { .. }
                    | ExclusionTag::ChostMismatch { .. }
                    | ExclusionTag::Masked { .. }
                    | ExclusionTag::Keyword { .. }
                    | ExclusionTag::License { .. }
                    | ExclusionTag::Properties { .. }
                    | ExclusionTag::Restrict { .. }
                    | ExclusionTag::BinpkgUseMismatch { .. }
                    | ExclusionTag::BinpkgChangedDeps
            )
        ) {
            return false;
        }
        // Consumer-only filters (`--usepkg-exclude`, `--binpkg-respect-user-patches`)
        // short-circuit `cached_binpkg_meta` before mask/USE/changed_deps checks;
        // re-evaluate via `VisibilityMode::BinpkgProactive` (`VIS-01..08`) so
        // consumer filters neither hide masks nor cause infinite proactive rebuilds.
        if bm.excluded.is_some() {
            let mut meta = PkgMeta::from(pkg);
            meta.cpv = &bm.cpv;
            meta.slot = &bm.slot;
            let use_diff = if bm.binpkg_use_mismatch > 0 {
                vec!["use-mismatch".to_owned()]
            } else {
                Vec::new()
            };
            let check_deps_differ = || self.binpkg_deps_differ(pkg, eb, &bm.eff_use.enabled);
            let vis_ctx = self.visibility_ctx();
            if !eval_visibility(
                &vis_ctx,
                VisibilityTarget::Binpkg(BinpkgVisibilityInput {
                    pkg,
                    eff_cpv: &bm.cpv,
                    eff_slot: &bm.slot,
                    pkg_meta: meta,
                    iuse_effective: &bm.eff_use.iuse_effective,
                    enabled: &bm.eff_use.enabled,
                    is_live: false,
                    user_patches_exclusion: None,
                    live_ebuild_slot: Some(&eb.slot),
                    use_diff,
                    deps_differ: &check_deps_differ,
                }),
                VisibilityMode::BinpkgProactive,
            )
            .is_visible()
            {
                return false;
            }
        }
        if self.should_check_binpkg_use() && bm.repo != eb.repo {
            let forced_or_masked: BTreeSet<String> = eb_meta
                .eff_use
                .forced
                .union(&eb_meta.eff_use.masked)
                .cloned()
                .collect();
            let newuse_mode = self.request.upgrade.newuse
                || (self.binpkg_respect_use() && !self.request.upgrade.changed_use);
            if !reinstall_for_flags(
                newuse_mode,
                &forced_or_masked,
                &bm.eff_use.enabled,
                &bm.eff_use.iuse,
                &eb_meta.eff_use.enabled,
                &eb_meta.eff_use.iuse,
            )
            .is_empty()
            {
                return false;
            }
        }
        true
    }

    /// Checks `--binpkg-respect-user-patches` (`VIS-08`, zero disk I/O):
    /// compares the binpkg's recorded `USER_PATCHES` digest strictly against
    /// `snap.user_patch_digests` via [`PortageUniverse::user_patch_digest`].
    pub(crate) fn check_binpkg_user_patches(
        &self,
        binpkg_idx: usize,
        eff_cpv: &Cpv,
        eff_slot: &str,
        respect_user_patches: bool,
    ) -> Option<ExclusionTag> {
        if !respect_user_patches {
            return None;
        }
        let expected = self.universe.user_patch_digest(eff_cpv, eff_slot)?;
        let recorded = self.universe.binpkgs.user_patches(binpkg_idx).trim();
        if recorded.eq_ignore_ascii_case(expected) {
            return None;
        }
        let reason = if expected.is_empty() {
            "binpkg excluded by --binpkg-respect-user-patches (binpkg built with user patches, none active locally)".to_owned()
        } else if recorded.is_empty() {
            "binpkg excluded by --binpkg-respect-user-patches (active user patches present locally)"
                .to_owned()
        } else {
            "binpkg excluded by --binpkg-respect-user-patches (USER_PATCHES digest mismatch)"
                .to_owned()
        };
        Some(ExclusionTag::BinpkgExcluded { reason })
    }

    pub(crate) fn cached_binpkg_meta(&self, binpkg_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().binpkg_meta_cache.get(&binpkg_idx) {
            return Rc::clone(m);
        }
        let pkg = &self.universe.binpkgs.packages[binpkg_idx];
        let (eff_cpv, eff_slot) = self.universe.updates.effective_binpkg_cpv_slot(pkg);
        let eff_cpn = eff_cpv.cpn();
        let built = compute_built_use_sets(
            &self.universe.evaluator,
            parse_eapi_num(&pkg.eapi),
            &pkg.iuse,
            &pkg.use_enabled,
        );

        let mut meta = PkgMeta::from(pkg);
        meta.cpv = &eff_cpv;
        meta.slot = &eff_slot;
        let binpkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        let check_changed_deps = self.binpkg_changed_deps_enabled();
        let live_ebuild = (!self.request.binpkg.usepkgonly
            || check_changed_deps
            || self.request.upgrade.changed_slot)
            .then(|| {
                self.universe
                    .repos
                    .find(&eff_cpv, binpkg_repo)
                    .or_else(|| self.universe.repos.find(&eff_cpv, None))
            })
            .flatten();
        // Compare strictly explicit `IUSE`, and under `--usepkgonly` do not
        // consult `porttree` for `cur_iuse` (`VIS-08`).
        let desired = if self.request.binpkg.usepkgonly {
            self.universe.evaluator.eval_use(&meta)
        } else {
            live_ebuild
                .map(|eb| self.universe.evaluator.eval_use(&PkgMeta::from(eb)))
                .unwrap_or_else(|| self.universe.evaluator.eval_use(&meta))
        };
        let desired_iuse = if self.request.binpkg.usepkgonly {
            &built.iuse
        } else {
            &desired.iuse
        };

        let forced_or_masked: BTreeSet<String> =
            desired.forced.union(&desired.masked).cloned().collect();
        let respect_use = self.binpkg_respect_use();
        let newuse_mode =
            self.request.upgrade.newuse || (respect_use && !self.request.upgrade.changed_use);
        let use_diff = reinstall_for_flags(
            newuse_mode,
            &forced_or_masked,
            &built.enabled,
            &built.iuse,
            &desired.enabled,
            desired_iuse,
        );
        let binpkg_use_mismatch = use_diff.len();

        let is_live = eval_token_expr(&pkg.properties, &built.enabled).contains("live");
        let user_patches_exclusion = self.check_binpkg_user_patches(
            binpkg_idx,
            &eff_cpv,
            &eff_slot.slot,
            self.request
                .binpkg
                .binpkg_respect_user_patches
                .unwrap_or(true),
        );
        let check_deps_differ =
            || live_ebuild.is_some_and(|eb| self.binpkg_deps_differ(pkg, eb, &built.enabled));
        let vis_ctx = self.visibility_ctx();
        let (excluded, _) = eval_visibility(
            &vis_ctx,
            VisibilityTarget::Binpkg(BinpkgVisibilityInput {
                pkg,
                eff_cpv: &eff_cpv,
                eff_slot: &eff_slot,
                pkg_meta: meta,
                iuse_effective: &built.iuse_effective,
                enabled: &built.enabled,
                is_live,
                user_patches_exclusion,
                live_ebuild_slot: live_ebuild.map(|eb| &eb.slot),
                use_diff,
                deps_differ: &check_deps_differ,
            }),
            VisibilityMode::Sat,
        )
        .into_parts();

        let binpkg_no_equiv_ebuild = !self.request.binpkg.usepkgonly
            && !self.has_visible_equiv_ebuild(&eff_cpv, &eff_cpn, binpkg_repo);

        let prio = pkg
            .binhost
            .as_deref()
            .and_then(|b| self.universe.binrepo_priorities.get(b).copied())
            .unwrap_or(0);

        let cm = Rc::new(CandidateMeta {
            cpv: eff_cpv,
            slot: eff_slot,
            repo: pkg.repo.clone(),
            eff_use: EffectiveUse {
                enabled: built.enabled,
                iuse: built.iuse,
                iuse_effective: built.iuse_effective,
                forced: desired.forced,
                masked: desired.masked,
            },
            excluded,
            required_use_failure: None,
            is_vdb: false,
            is_binpkg: true,
            binpkg_no_equiv_ebuild,
            vdb_disposition: VdbDisposition::Keep,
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
        built_eapi: &str,
        built: [&str; 5],
        ebuild: &mortis_store::cache::RepoPkg,
        enabled: &BTreeSet<String>,
        check_bdeps: bool,
    ) -> bool {
        let updates = self.universe.updates.for_repo(built_repo);
        if check_bdeps {
            deps_changed_vs_ebuild(
                &[
                    (built[0], &ebuild.bdepend),
                    (built[1], &ebuild.depend),
                    (built[2], &ebuild.idepend),
                    (built[3], &ebuild.pdepend),
                    (built[4], &ebuild.rdepend),
                ],
                built_eapi,
                &ebuild.eapi,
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
                built_eapi,
                &ebuild.eapi,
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
        // Under `--usepkg`/`-k`/`-g` (including hypothetical `-k/-g` cycle-hint
        // probes), Portage `create_depgraph_params` (`VIS-08`, `DEP-05`) never sets
        // `bdeps = "auto"`, so binpkg dep drift checks DEPEND/BDEPEND only
        // when `--with-bdeps=y` is explicitly requested.
        self.built_deps_differ_from_ebuild(
            (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
            &pkg.eapi,
            [
                &pkg.bdepend,
                &pkg.depend,
                &pkg.idepend,
                &pkg.pdepend,
                &pkg.rdepend,
            ],
            ebuild,
            enabled,
            self.request.graph.with_bdeps == Some(true),
        )
    }

    pub(super) fn vdb_deps_differ(
        &self,
        vdb: &mortis_store::vdb::VdbPkg,
        ebuild: &mortis_store::cache::RepoPkg,
        enabled: &BTreeSet<String>,
    ) -> bool {
        // Portage `depgraph._changed_deps` + `create_depgraph_params` (`TRG-04`,
        // `DEP-05`): `--changed-deps` checks DEPEND/BDEPEND whenever effective
        // `bdeps` is `"y"` or `"auto"` (`include_vdb_bdeps()`).
        self.built_deps_differ_from_ebuild(
            (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
            &vdb.eapi,
            [
                &vdb.bdepend,
                &vdb.depend,
                &vdb.idepend,
                &vdb.pdepend,
                &vdb.rdepend,
            ],
            ebuild,
            enabled,
            self.include_vdb_bdeps(),
        )
    }
}

#[cfg(test)]
#[path = "binpkg_meta_tests.rs"]
mod tests;
