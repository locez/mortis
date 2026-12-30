//! Binary-package metadata evaluation, equivalent-ebuild visibility parity,
//! and built-vs-live dependency drift checks (`--binpkg-changed-deps` and
//! `--changed-deps`).

use std::collections::BTreeSet;
use std::rc::Rc;

use mortis_pms::{Cpn, Cpv};
use mortis_store::packages::UserPatchCache;
use mortis_store::use_eval::{EffectiveUse, PkgMeta};

#[path = "binpkg_validate.rs"]
mod validate;

use super::exclude::chost_matches_pattern;
use super::{CandidateMeta, PortageProvider};
use crate::model::{ExclusionTag, deps_changed_vs_ebuild, eval_token_expr, reinstall_for_flags};

impl PortageProvider<'_> {
    /// Returns `true` when remote binary package `binpkg_idx` is shadowed by a
    /// local `$PKGDIR` binary package matching Portage's full 5-tuple
    /// `(cpv, build_id, file_size, build_time, mtime)` (`bintree.py:1833-1836`,
    /// `virtual.py:55-58, 102-107`).
    pub(super) fn is_shadowed_by_local_binpkg(&self, binpkg_idx: usize) -> bool {
        let pkg = &self.data.binpkgs.packages[binpkg_idx];
        if !pkg.is_remote {
            return false;
        }
        let (eff_cpv, _) = self.updates.effective_binpkg_cpv_slot(pkg);
        let eff_cpn = eff_cpv.cpn();
        self.binpkg_indices_for_cpn(&eff_cpn).iter().any(|&other| {
            let op = &self.data.binpkgs.packages[other];
            !op.is_remote
                && op.build_id == pkg.build_id
                && op.build_time == pkg.build_time
                && op.size == pkg.size
                && op.mtime == pkg.mtime
                && self.updates.effective_binpkg_cpv_slot(op).0 == eff_cpv
        })
    }

    /// Returns `true` when `chost` is empty or accepted by `self.accept_chosts`
    /// (`portage/package/ebuild/config.py:_accept_chost`).
    fn chost_is_accepted(&self, chost: &str) -> bool {
        let chost = chost.trim();
        self.accept_chosts.is_empty()
            || chost.is_empty()
            || self
                .accept_chosts
                .iter()
                .any(|pat| chost_matches_pattern(chost, pat))
    }

    /// Evaluates Portage installed-package visibility (`_emerge/Package.py:450-451, 498-518`,
    /// `_emerge/depgraph.py:8035-8076`) and returns `true` when installed
    /// `vdb_idx` should be replaced by a visible candidate (including a
    /// downgrade `[UD]`):
    /// - Always when `_pkg_visibility_check` fails (`package.mask`, unaccepted
    ///   `LICENSE` honoring dynamic-deps overlaid `EAPI`, or unsupported EAPI).
    /// - Under `want_update` (`-u`): when `--usepkgonly` sees any VDB mask
    ///   (`CHOST`, `KEYWORDS` honoring dynamic-deps overlay, `PROPERTIES`, or
    ///   `RESTRICT`), or otherwise when no visible equivalent repo ebuild exists
    ///   (unless an identical visible binpkg is present under `-k`/`-g`).
    pub(super) fn vdb_needs_visible_replacement(
        &self,
        vdb_idx: usize,
        vdb_meta: &CandidateMeta,
        want_update: bool,
    ) -> bool {
        let vdb = &self.data.vdb.packages[vdb_idx];
        if !crate::depclean_dynamic::eapi_is_supported(&vdb.eapi) {
            return true;
        }
        let mut live_sub = vdb
            .license
            .contains("||")
            .then(|| self.dynamic_vdb_deps(vdb_idx))
            .flatten();
        let enabled = &vdb_meta.eff_use.enabled;
        let hard_visible = {
            let pm = PkgMeta {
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
            self.evaluator.check_mask(&pm).is_none()
                && self.evaluator.check_license(&pm, enabled).is_ok()
        };
        if !hard_visible {
            return true;
        }
        if !want_update {
            return false;
        }
        if self.request.usepkgonly {
            if !self.chost_is_accepted(&vdb.chost) {
                return true;
            }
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
            return self.evaluator.check_keywords(&dyn_pm).is_err()
                || self.evaluator.check_properties(&dyn_pm, enabled).is_err()
                || self.evaluator.check_restrict(&dyn_pm, enabled).is_err();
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

    /// Portage `_equiv_ebuild_visible` parity (`_emerge/depgraph.py:7427-7445`):
    /// returns the repository index of an exact-CPV visible repository ebuild
    /// (checking `pkg_repo` first, then any repo if absent there).
    fn find_visible_equiv_ebuild(
        &self,
        eff_cpv: &Cpv,
        eff_cpn: &Cpn,
        pkg_repo: Option<&str>,
    ) -> Option<usize> {
        self.record_missed_uncached(eff_cpn);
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
        if let Some(repo) = pkg_repo
            && let Some(&ri) = repo_idxs.iter().find(|&&ri| {
                let p = &self.data.repos.packages[ri];
                p.cpv == *eff_cpv && p.repo == repo
            })
        {
            return is_vis(ri).then_some(ri);
        }
        repo_idxs
            .iter()
            .copied()
            .find(|&ri| self.data.repos.packages[ri].cpv == *eff_cpv && is_vis(ri))
    }

    /// Portage `_equiv_ebuild_visible` parity (`_emerge/depgraph.py:7427-7445`):
    /// returns `true` when the built package (binpkg or installed VDB) has an
    /// exact-CPV visible repository ebuild (checking its own repo first, then
    /// any repo if absent there).
    pub(super) fn has_visible_equiv_ebuild(
        &self,
        eff_cpv: &Cpv,
        eff_cpn: &Cpn,
        pkg_repo: Option<&str>,
    ) -> bool {
        self.find_visible_equiv_ebuild(eff_cpv, eff_cpn, pkg_repo)
            .is_some()
    }

    /// Matches Portage `_emerge/depgraph.py:8081-8116` (`FEATURES="buildpkg-proactive"`):
    /// returns `true` when `FEATURES` enables `buildpkg-proactive`, `-u` is active
    /// without `--usepkgonly`, the installed package's equivalent visible ebuild
    /// wants a binary package (`buildpkg`, or `buildsyspkg` on `@system`, honoring
    /// `buildpkg-live` and per-package `package.env` `FEATURES`), and no current
    /// matching binary package exists for that exact CPV.
    ///
    /// Fast path: exits after one `BTreeSet::contains` lookup when
    /// `buildpkg-proactive` is unset.
    pub(super) fn vdb_needs_proactive_buildpkg(&self, vdb_meta: &CandidateMeta) -> bool {
        if !self.request.update
            || self.request.usepkgonly
            || !self.data.config.features.contains("buildpkg-proactive")
        {
            return false;
        }
        let cpn = vdb_meta.cpv.cpn();
        let Some(eb_idx) = self.find_visible_equiv_ebuild(&vdb_meta.cpv, &cpn, vdb_meta.repo_opt())
        else {
            return false;
        };
        let eb = &self.data.repos.packages[eb_idx];
        let eb_meta = self.cached_repo_meta(eb_idx);
        if !self.ebuild_wants_binpkg(eb, &eb_meta) {
            return false;
        }
        // Wave 2 integrator hook (M10 `--buildpkg-exclude`):
        // if self.filters.is_buildpkg_excluded(&eb.cpv, &eb.slot, Some(eb.repo.as_str())) {
        //     return false;
        // }
        !self
            .binpkg_indices_for_cpn(&cpn)
            .iter()
            .copied()
            .any(|bi| self.binpkg_satisfies_proactive(bi, eb, &eb_meta))
    }

    /// Matches Portage `_emerge/Package.py:626-653` (`binpkg_wanted` / `syspkg_wanted`).
    fn ebuild_wants_binpkg(
        &self,
        eb: &mortis_store::cache::RepoPkg,
        eb_meta: &CandidateMeta,
    ) -> bool {
        let repo = Some(eb.repo.as_str());
        let feats = self
            .data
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
    /// package for `eb` under `FEATURES="buildpkg-proactive"`
    /// (`_emerge/depgraph.py:8089-8116`).
    fn binpkg_satisfies_proactive(
        &self,
        binpkg_idx: usize,
        eb: &mortis_store::cache::RepoPkg,
        eb_meta: &CandidateMeta,
    ) -> bool {
        let pkg = &self.data.binpkgs.packages[binpkg_idx];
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
        // verify those directly so consumer filters neither hide masks nor cause
        // infinite proactive rebuilds.
        if bm.excluded.is_some() {
            if self.should_check_binpkg_use() && bm.binpkg_use_mismatch > 0 {
                return false;
            }
            if self.binpkg_changed_deps_enabled()
                && self.binpkg_deps_differ(pkg, eb, &bm.eff_use.enabled)
            {
                return false;
            }
            if !self.chost_is_accepted(pkg.chost.as_deref().unwrap_or("")) {
                return false;
            }
            let mut meta = PkgMeta::from(pkg);
            meta.cpv = &bm.cpv;
            meta.slot = &bm.slot;
            let enabled = &bm.eff_use.enabled;
            if self.evaluator.check_mask(&meta).is_some()
                || self.evaluator.check_keywords(&meta).is_err()
                || self.evaluator.check_license(&meta, enabled).is_err()
                || self.evaluator.check_properties(&meta, enabled).is_err()
                || self.evaluator.check_restrict(&meta, enabled).is_err()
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
            let newuse_mode =
                self.request.newuse || (self.binpkg_respect_use() && !self.request.changed_use);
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

    /// Checks `--binpkg-respect-user-patches` (Portage
    /// `_emerge/depgraph.py:7862-7864, 7956-7965`): excludes `binpkg_idx` when
    /// `respect_user_patches` is `true` and the binpkg's recorded `USER_PATCHES`
    /// digest differs from `cache.digest(eff_cpv, eff_slot)`.
    ///
    /// Never borrows `self.state`, so callers in `cached_binpkg_meta` can pass
    /// `&mut self.state.borrow_mut().user_patches` directly. When
    /// `/etc/portage/patches` is absent/empty and the binpkg has no
    /// `USER_PATCHES`, performs 0 syscalls and 0 heap allocations.
    #[allow(dead_code)] // Wave 2 integrator hook: wired in `cached_binpkg_meta` with `ProviderState::user_patches` + `request.binpkg_respect_user_patches`.
    pub(crate) fn check_binpkg_user_patches(
        &self,
        binpkg_idx: usize,
        eff_cpv: &Cpv,
        eff_slot: &str,
        cache: &mut UserPatchCache,
        respect_user_patches: bool,
    ) -> Option<ExclusionTag> {
        if !respect_user_patches {
            return None;
        }
        let expected = cache.digest(eff_cpv, eff_slot);
        let recorded = self.data.binpkgs.user_patches(binpkg_idx).trim();
        if recorded.eq_ignore_ascii_case(expected) {
            return None;
        }
        let no_local_patches = expected.is_empty();
        let reason = if no_local_patches {
            "binpkg excluded by --binpkg-respect-user-patches (binpkg built with user patches, none active locally)".to_owned()
        } else {
            let files = cache.patch_files(eff_cpv, eff_slot);
            if files.is_empty() {
                "binpkg excluded by --binpkg-respect-user-patches (USER_PATCHES digest mismatch)"
                    .to_owned()
            } else if recorded.is_empty() {
                format!(
                    "binpkg excluded by --binpkg-respect-user-patches (active user patches: {})",
                    files.join(", ")
                )
            } else {
                format!(
                    "binpkg excluded by --binpkg-respect-user-patches (USER_PATCHES digest differs from active patches: {})",
                    files.join(", ")
                )
            }
        };
        Some(ExclusionTag::BinpkgExcluded { reason })
    }

    pub(crate) fn cached_binpkg_meta(&self, binpkg_idx: usize) -> Rc<CandidateMeta> {
        if let Some(m) = self.state.borrow().binpkg_meta_cache.get(&binpkg_idx) {
            return Rc::clone(m);
        }
        let pkg = &self.data.binpkgs.packages[binpkg_idx];
        let (eff_cpv, eff_slot) = self.updates.effective_binpkg_cpv_slot(pkg);
        let eff_cpn = eff_cpv.cpn();
        let explicit: BTreeSet<String> = pkg.iuse.iter().map(|e| e.flag.clone()).collect();
        let eapi_num = pkg.eapi.parse::<u32>().unwrap_or(0);
        // Portage `portage/dbapi/__init__.py:240-279`: never read stale
        // `IUSE_EFFECTIVE`; built EAPI >= 5 includes `USE` in implicit IUSE
        // (bug #640318), while EAPI < 5 filters `USE` against implicit IUSE.
        let mut raw_eff = self.evaluator.profile_iuse_effective().clone();
        raw_eff.extend(explicit.iter().cloned());
        if eapi_num >= 5 {
            raw_eff.extend(pkg.use_enabled.iter().cloned());
        }
        let enabled: BTreeSet<String> = if eapi_num >= 5 {
            pkg.use_enabled.clone()
        } else {
            pkg.use_enabled
                .iter()
                .filter(|f| raw_eff.contains(*f) || self.eapi_pre5_implicit_flag(f))
                .cloned()
                .collect()
        };

        let mut meta = PkgMeta::from(pkg);
        meta.cpv = &eff_cpv;
        meta.slot = &eff_slot;
        let binpkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        let check_changed_deps = self.binpkg_changed_deps_enabled();
        let live_ebuild =
            (!self.request.usepkgonly || check_changed_deps || self.request.changed_slot)
                .then(|| {
                    self.data
                        .repos
                        .find(&eff_cpv, binpkg_repo)
                        .or_else(|| self.data.repos.find(&eff_cpv, None))
                })
                .flatten();
        // Portage `depgraph.py:8305-8318`: compare strictly explicit `IUSE`
        // (`pkg.iuse.all` vs `myeb.iuse.all`), and under `--usepkgonly` do not
        // consult `porttree` for `cur_iuse`.
        let desired = if self.request.usepkgonly {
            self.evaluator.eval_use(&meta)
        } else {
            live_ebuild
                .map(|eb| self.evaluator.eval_use(&PkgMeta::from(eb)))
                .unwrap_or_else(|| self.evaluator.eval_use(&meta))
        };
        let desired_iuse = if self.request.usepkgonly {
            &explicit
        } else {
            &desired.iuse
        };

        let forced_or_masked: BTreeSet<String> =
            desired.forced.union(&desired.masked).cloned().collect();
        let respect_use = self.binpkg_respect_use();
        let newuse_mode = self.request.newuse || (respect_use && !self.request.changed_use);
        let use_diff = reinstall_for_flags(
            newuse_mode,
            &forced_or_masked,
            &enabled,
            &explicit,
            &desired.enabled,
            desired_iuse,
        );
        let binpkg_use_mismatch = use_diff.len();

        let is_live = eval_token_expr(&pkg.properties, &enabled).contains("live");
        // Per Portage `_emerge/Package.py:459`: evaluate the binpkg's own
        // `KEYWORDS` without falling back to the live ebuild's `KEYWORDS`.
        let kw_check = self.evaluator.check_keywords(&meta);
        let excluded = if let Some(tag) = self.check_eapi_exclusion(&pkg.eapi) {
            Some(tag)
        } else if let Some(tag) = Self::check_iuse_defaults_eapi(&pkg.eapi, &pkg.iuse) {
            Some(tag)
        } else if let Some(tag) = self
            .filters
            .check_binpkg_exclusion(
                &eff_cpv,
                &eff_slot,
                binpkg_repo,
                pkg.binhost.as_deref(),
                pkg.is_remote,
                is_live,
            )
            .or_else(|| {
                self.filters.check_binpkg_exclusion(
                    &pkg.cpv,
                    &pkg.slot,
                    binpkg_repo,
                    pkg.binhost.as_deref(),
                    pkg.is_remote,
                    is_live,
                )
            })
        {
            Some(tag)
        // Wave 2 integrator hook (H7): uncomment once `ProviderState::user_patches`
        // and `ResolveRequest::binpkg_respect_user_patches` land from `w2-cli-opts`:
        // } else if let Some(tag) = self.check_binpkg_user_patches(
        //     binpkg_idx,
        //     &eff_cpv,
        //     &eff_slot.slot,
        //     &mut self.state.borrow_mut().user_patches,
        //     self.request.binpkg_respect_user_patches.unwrap_or(true),
        // ) {
        //     Some(tag)
        } else if let Some(chost) = pkg
            .chost
            .as_deref()
            .map(str::trim)
            .filter(|c| !self.chost_is_accepted(c))
        {
            Some(ExclusionTag::ChostMismatch {
                chost: chost.to_owned(),
                accepted: self.accept_chosts.join(" "),
            })
        } else if self.request.changed_slot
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
        } else if let Some(tag) = self.validate_misc_exprs(
            eapi_num,
            &raw_eff,
            &pkg.license,
            &pkg.properties,
            &pkg.restrict,
        ) {
            Some(tag)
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
        } else if let Some(tag) = self.validate_dep_fields(
            &pkg.eapi,
            eapi_num,
            true,
            &raw_eff,
            [
                ("BDEPEND", pkg.bdepend.as_str()),
                ("DEPEND", pkg.depend.as_str()),
                ("IDEPEND", pkg.idepend.as_str()),
                ("PDEPEND", pkg.pdepend.as_str()),
                ("RDEPEND", pkg.rdepend.as_str()),
            ],
        ) {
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

        let binpkg_no_equiv_ebuild = !self.request.usepkgonly
            && !self.has_visible_equiv_ebuild(&eff_cpv, &eff_cpn, binpkg_repo);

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
            norm_iuse: BTreeSet::new(),
            excluded,
            required_use_failure: None,
            is_vdb: false,
            is_binpkg: true,
            binpkg_no_equiv_ebuild,
            speculative_subslot_rebuild: false,
            repo_change_preferred: None,
            same_ver_rebuild_preferred: false,
            rebuilt_binpkg_preferred: false,
            upgrade_ver_preferred: false,
            masked_downgrade_preferred: false,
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
        let updates = self.updates.for_repo(built_repo);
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
        // probes), Portage `create_depgraph_params.py:100-103` never sets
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
            self.request.with_bdeps == Some(true),
        )
    }

    pub(super) fn vdb_deps_differ(
        &self,
        vdb: &mortis_store::vdb::VdbPkg,
        ebuild: &mortis_store::cache::RepoPkg,
        enabled: &BTreeSet<String>,
    ) -> bool {
        // Portage `_emerge/depgraph.py:3209-3212` + `create_depgraph_params.py:97-103`:
        // `--changed-deps` checks DEPEND/BDEPEND whenever effective `bdeps` is
        // `"y"` or `"auto"` (`include_vdb_bdeps()`).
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
