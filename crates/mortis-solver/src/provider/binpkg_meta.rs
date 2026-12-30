//! Binary-package metadata evaluation, equivalent-ebuild visibility parity,
//! and built-vs-live dependency drift checks (`--binpkg-changed-deps` and
//! `--changed-deps`).

use std::collections::BTreeSet;
use std::rc::Rc;

use mortis_pms::{
    Cpn, Cpv, DepAtom, DepExpr, IuseEntry, RequiredUseExpr, SlotDep, parse_dep_expr, parse_license,
    parse_restrict_or_properties, valid_use_flag,
};
use mortis_store::use_eval::{EffectiveUse, PkgMeta};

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

    /// Returns `true` when `flag` is an implicit pre-EAPI-5 flag (`ARCH`,
    /// `USE_EXPAND` prefix, `USE_EXPAND_UNPREFIXED`, `build`, `bootstrap`,
    /// `test`, or profile `IUSE_EFFECTIVE`). Only called on the rare EAPI < 5
    /// path when `flag` is absent from `iuse_effective`.
    pub(super) fn eapi_pre5_implicit_flag(&self, flag: &str) -> bool {
        if self.evaluator.profile_iuse_effective().contains(flag)
            || matches!(flag, "build" | "bootstrap" | "test")
            || self
                .data
                .config
                .var("ARCH")
                .is_some_and(|a| a.trim() == flag)
        {
            return true;
        }
        if let Some(expand) = self.data.config.var("USE_EXPAND")
            && expand.split_whitespace().any(|var| {
                flag.len() > var.len() + 1
                    && flag.as_bytes()[var.len()] == b'_'
                    && flag[..var.len()].eq_ignore_ascii_case(var)
            })
        {
            return true;
        }
        if let Some(unpref) = self.data.config.var("USE_EXPAND_UNPREFIXED")
            && unpref.split_whitespace().any(|var| {
                self.data
                    .config
                    .var(var)
                    .is_some_and(|vals| vals.split_whitespace().any(|v| v == flag))
            })
        {
            return true;
        }
        false
    }

    /// Matches Portage `_emerge/Package.py:163-168`: rejects `+`/`-` IUSE
    /// defaults on EAPI 0 unbuilt/binary candidates.
    pub(super) fn check_iuse_defaults_eapi(eapi: &str, iuse: &[IuseEntry]) -> Option<ExclusionTag> {
        if eapi == "0" && iuse.iter().any(|e| e.default.is_some()) {
            return Some(ExclusionTag::InvalidMetadata {
                detail: "EAPI 0 does not allow IUSE defaults".to_owned(),
            });
        }
        None
    }

    /// Validates `LICENSE`, `PROPERTIES`, and `RESTRICT` syntax and conditional
    /// USE flags lazily per candidate (`_emerge/Package.py:389-395`).
    pub(super) fn validate_misc_exprs(
        &self,
        eapi_num: u32,
        iuse_effective: &BTreeSet<String>,
        license: &str,
        properties: &str,
        restrict: &str,
    ) -> Option<ExclusionTag> {
        let valid = |flag: &str| {
            iuse_effective.contains(flag) || (eapi_num < 5 && self.eapi_pre5_implicit_flag(flag))
        };
        for (field, raw, allow_any_of) in [
            ("LICENSE", license, true),
            ("PROPERTIES", properties, false),
            ("RESTRICT", restrict, false),
        ] {
            if raw.trim().is_empty() {
                continue;
            }
            let parsed = if allow_any_of {
                parse_license(raw)
            } else {
                parse_restrict_or_properties(raw)
            };
            let expr = match parsed {
                Ok(e) => e,
                Err(e) => {
                    return Some(ExclusionTag::InvalidMetadata {
                        detail: format!("{field}: {e}"),
                    });
                }
            };
            if let Some(bad) = first_undeclared_cond_flag(&expr, &valid) {
                return Some(ExclusionTag::InvalidMetadata {
                    detail: format!("{field}: USE flag '{bad}' is not in IUSE"),
                });
            }
        }
        None
    }

    /// Validates `*DEPEND` syntax, EAPI atom rules, undeclared conditional USE
    /// flags, and unbuilt `:slot/sub=` operators (`_emerge/Package.py:356-383`).
    pub(super) fn validate_dep_fields(
        &self,
        eapi: &str,
        eapi_num: u32,
        is_built: bool,
        iuse_effective: &BTreeSet<String>,
        fields: [(&str, &str); 5],
    ) -> Option<ExclusionTag> {
        let valid = |flag: &str| {
            iuse_effective.contains(flag) || (eapi_num < 5 && self.eapi_pre5_implicit_flag(flag))
        };
        for (field, raw) in fields {
            if raw.trim().is_empty() {
                continue;
            }
            let expr = match parse_dep_expr(raw) {
                Ok(e) => e,
                Err(e) => {
                    return Some(ExclusionTag::InvalidMetadata {
                        detail: format!("{field}: {e}"),
                    });
                }
            };
            if let Some(detail) = validate_dep_expr_nodes(&expr, eapi, is_built, &valid) {
                return Some(ExclusionTag::InvalidMetadata {
                    detail: format!("{field}: {detail}"),
                });
            }
        }
        None
    }

    /// Validates `REQUIRED_USE` EAPI support (`>= 4`, `?? >= 5`) and declared
    /// flag references (`_emerge/Package.py:397-407`).
    pub(super) fn validate_required_use_expr(
        &self,
        expr: &RequiredUseExpr,
        eapi: &str,
        eapi_num: u32,
        iuse_effective: &BTreeSet<String>,
    ) -> Option<ExclusionTag> {
        if let Err(e) = expr.validate_eapi(eapi) {
            return Some(ExclusionTag::InvalidMetadata {
                detail: format!("REQUIRED_USE: {e}"),
            });
        }
        let valid = |flag: &str| {
            iuse_effective.contains(flag) || (eapi_num < 5 && self.eapi_pre5_implicit_flag(flag))
        };
        let mut stack = vec![expr];
        while let Some(node) = stack.pop() {
            match node {
                RequiredUseExpr::Flag { name, .. } => {
                    if !valid(name) {
                        return Some(ExclusionTag::InvalidMetadata {
                            detail: format!("REQUIRED_USE: USE flag '{name}' is not in IUSE"),
                        });
                    }
                }
                RequiredUseExpr::UseCond { flag, body, .. } => {
                    if !valid(flag) {
                        return Some(ExclusionTag::InvalidMetadata {
                            detail: format!("REQUIRED_USE: USE flag '{flag}' is not in IUSE"),
                        });
                    }
                    stack.extend(body.iter().rev());
                }
                RequiredUseExpr::AllOf(v)
                | RequiredUseExpr::AnyOf(v)
                | RequiredUseExpr::ExactlyOneOf(v)
                | RequiredUseExpr::AtMostOneOf(v) => stack.extend(v.iter().rev()),
            }
        }
        None
    }

    /// Zero-allocation linear validator for `SRC_URI` matching Portage
    /// `use_reduce(..., is_src_uri=True)` (`_emerge/Package.py:409-422`) without
    /// allocating `SrcUriEntry` structs for large Rust/Go crate lists.
    pub(super) fn validate_src_uri_fast(
        &self,
        raw: &str,
        eapi_num: u32,
        iuse_effective: &BTreeSet<String>,
    ) -> Option<ExclusionTag> {
        if raw.trim().is_empty() {
            return None;
        }
        let valid = |flag: &str| {
            iuse_effective.contains(flag) || (eapi_num < 5 && self.eapi_pre5_implicit_flag(flag))
        };
        let err = |msg: String| Some(ExclusionTag::InvalidMetadata { detail: msg });
        let mut depth: usize = 0;
        let mut need_bracket = false;
        let mut need_simple = false;
        let mut prev_open = false;
        for tok in raw.split_ascii_whitespace() {
            match tok {
                "(" => {
                    if need_simple {
                        return err("SRC_URI: expected filename after '->', got '('".into());
                    }
                    need_bracket = false;
                    prev_open = true;
                    depth += 1;
                }
                ")" => {
                    if need_bracket || need_simple || depth == 0 || prev_open {
                        return err("SRC_URI: malformed ')' group".into());
                    }
                    depth -= 1;
                    prev_open = false;
                }
                "||" => return err("SRC_URI: '||' is not allowed in SRC_URI".into()),
                "->" => {
                    if need_bracket || need_simple {
                        return err("SRC_URI: unexpected '->'".into());
                    }
                    if eapi_num < 2 {
                        return err("SRC_URI: '->' rename requires EAPI 2 or newer".into());
                    }
                    need_simple = true;
                    prev_open = false;
                }
                _ => {
                    if need_bracket {
                        return err(format!("SRC_URI: expected '(', got '{tok}'"));
                    }
                    if need_simple {
                        if tok.contains('/') {
                            return err(format!("SRC_URI: invalid rename filename '{tok}'"));
                        }
                        need_simple = false;
                        prev_open = false;
                    } else if tok.ends_with('?') && !tok.contains("://") {
                        let body = &tok[..tok.len() - 1];
                        let flag = body.strip_prefix('!').unwrap_or(body);
                        if !valid_use_flag(flag) || !valid(flag) {
                            return err(format!("SRC_URI: USE flag '{flag}' is not in IUSE"));
                        }
                        need_bracket = true;
                        prev_open = false;
                    } else {
                        if eapi_num < 8
                            && (tok.starts_with("fetch+") || tok.starts_with("mirror+"))
                            && tok.contains("://")
                        {
                            return err(
                                "SRC_URI: fetch+/mirror+ prefixes require EAPI 8 or newer".into()
                            );
                        }
                        prev_open = false;
                    }
                }
            }
        }
        if depth != 0 || need_bracket || need_simple {
            return err("SRC_URI: unterminated group or '->'".into());
        }
        None
    }

    /// Evaluates Portage installed-package visibility (`_emerge/Package.py:498`,
    /// `_emerge/depgraph.py:8035-8076`) and returns `true` when installed
    /// `vdb_idx` should be replaced by a visible candidate (including a
    /// downgrade `[UD]`):
    /// - Always when `_pkg_visibility_check` fails (`package.mask`, unaccepted
    ///   `LICENSE`, or unsupported EAPI).
    /// - Under `want_update` (`-u`): when `--usepkgonly` sees any VDB mask
    ///   (`KEYWORDS`/`PROPERTIES`/`RESTRICT`), or otherwise when no visible
    ///   equivalent repo ebuild exists (unless an identical visible binpkg is
    ///   present under `-k`/`-g`).
    pub(super) fn vdb_needs_visible_replacement(
        &self,
        vdb_idx: usize,
        vdb_meta: &CandidateMeta,
        want_update: bool,
    ) -> bool {
        let vdb = &self.data.vdb.packages[vdb_idx];
        let pm = PkgMeta {
            cpv: &vdb_meta.cpv,
            slot: &vdb_meta.slot,
            repo: vdb_meta.repo_opt(),
            eapi: &vdb.eapi,
            keywords: &vdb.keywords,
            iuse: &vdb.iuse,
            restrict: &vdb.restrict,
            properties: &vdb.properties,
            license: &vdb.license,
            build_id: vdb.build_id,
        };
        let enabled = &vdb_meta.eff_use.enabled;
        let hard_visible = crate::depclean_dynamic::eapi_is_supported(&vdb.eapi)
            && self.evaluator.check_mask(&pm).is_none()
            && self.evaluator.check_license(&pm, enabled).is_ok();
        if !hard_visible {
            return true;
        }
        if !want_update {
            return false;
        }
        if self.request.usepkgonly {
            return self.evaluator.check_keywords(&pm).is_err()
                || self.evaluator.check_properties(&pm, enabled).is_err()
                || self.evaluator.check_restrict(&pm, enabled).is_err();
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
    /// returns `true` when the built package (binpkg or installed VDB) has an
    /// exact-CPV visible repository ebuild (checking its own repo first, then
    /// any repo if absent there).
    pub(super) fn has_visible_equiv_ebuild(
        &self,
        eff_cpv: &Cpv,
        eff_cpn: &Cpn,
        pkg_repo: Option<&str>,
    ) -> bool {
        self.record_missed_uncached(eff_cpn);
        let Some(repo_idxs) = self.data.repos.by_cpn.get(eff_cpn) else {
            return false;
        };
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
            return is_vis(ri);
        }
        repo_idxs
            .iter()
            .copied()
            .any(|ri| self.data.repos.packages[ri].cpv == *eff_cpv && is_vis(ri))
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
        // Under `--usepkg`/`-k`/`-g` (including hypothetical `-k/-g` cycle-hint
        // probes), Portage `create_depgraph_params.py:100-103` never sets
        // `bdeps = "auto"`, so binpkg dep drift checks DEPEND/BDEPEND only
        // when `--with-bdeps=y` is explicitly requested.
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

fn first_undeclared_cond_flag<'a, T>(
    expr: &'a DepExpr<T>,
    valid_flag: &impl Fn(&str) -> bool,
) -> Option<&'a str> {
    let mut stack = vec![expr];
    while let Some(node) = stack.pop() {
        match node {
            DepExpr::Item(_) => {}
            DepExpr::AllOf(v) | DepExpr::AnyOf(v) => stack.extend(v.iter().rev()),
            DepExpr::UseCond { flag, body, .. } => {
                if !valid_flag(flag) {
                    return Some(flag.as_str());
                }
                stack.extend(body.iter().rev());
            }
        }
    }
    None
}

fn validate_dep_expr_nodes(
    expr: &DepExpr<DepAtom>,
    eapi: &str,
    is_built: bool,
    valid_flag: &impl Fn(&str) -> bool,
) -> Option<String> {
    let mut stack = vec![expr];
    while let Some(node) = stack.pop() {
        match node {
            DepExpr::AllOf(v) | DepExpr::AnyOf(v) => stack.extend(v.iter().rev()),
            DepExpr::UseCond { flag, body, .. } => {
                if !valid_flag(flag) {
                    return Some(format!("USE flag '{flag}' is not in IUSE"));
                }
                stack.extend(body.iter().rev());
            }
            DepExpr::Item(atom) => {
                if let Err(e) = atom.validate_eapi(eapi) {
                    return Some(e.to_string());
                }
                if !is_built
                    && atom
                        .slot
                        .as_ref()
                        .is_some_and(SlotDep::is_built_slot_operator)
                {
                    return Some(format!(
                        "built slot operator not allowed in unbuilt ebuild: {atom}"
                    ));
                }
                for u in &atom.use_deps {
                    if u.is_conditional() && !valid_flag(&u.flag) {
                        return Some(format!(
                            "conditional USE flag '{}' in {atom} is not in IUSE",
                            u.flag
                        ));
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
#[path = "binpkg_meta_tests.rs"]
mod tests;
