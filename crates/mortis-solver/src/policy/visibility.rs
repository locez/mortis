//! Pure candidate visibility & PMS metadata validation (`VIS-01..10`).
//!
//! Consolidates Portage `Package._eval_visibility`,
//! `depgraph._pkg_visibility_check`, `Package._validate_metadata`, and
//! `depclean` tier-1/tier-2 installed-package visibility into a single
//! stateless [`eval_visibility`] entrypoint shared by SAT and `depclean`.

use std::collections::BTreeSet;

use mortis_pms::validate::{fast_dep_expr_ok, fast_misc_expr_ok, fast_src_uri_ok};
use mortis_pms::{
    Cpv, DepAtom, DepExpr, IuseEntry, RequiredUseExpr, Slot, SlotDep, parse_dep_expr,
    parse_license, parse_restrict_or_properties, parse_src_uri,
};
use mortis_store::cache::RepoPkg;
use mortis_store::config::PortageConfig;
use mortis_store::packages::BinpkgEntry;
use mortis_store::use_eval::{PkgMeta, UseEvaluator};

use crate::model::ExclusionTag;
use crate::provider::exclude::{ResolveFilters, chost_matches_pattern};

/// Result of upfront candidate visibility evaluation (`VIS-01..10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VisibilityOutcome {
    /// Candidate passed upfront visibility (`VIS-01..08`).
    ///
    /// For ebuilds, `deferred_required_use` carries any unsatisfied
    /// `REQUIRED_USE` expression for post-selection checking (`VIS-10` /
    /// `SOLVE-06`), never excluding the candidate upfront.
    Visible {
        deferred_required_use: Option<String>,
    },
    /// Candidate failed upfront visibility (`Candidates::excluded`).
    Excluded(ExclusionTag),
}

impl VisibilityOutcome {
    /// Returns `true` when the candidate is visible upfront (`VIS-10` deferred
    /// `REQUIRED_USE` failures remain visible upfront).
    pub(crate) fn is_visible(&self) -> bool {
        matches!(self, Self::Visible { .. })
    }

    /// Splits the outcome into `(excluded, required_use_failure)` for
    /// `CandidateMeta`.
    pub(crate) fn into_parts(self) -> (Option<ExclusionTag>, Option<String>) {
        match self {
            Self::Visible {
                deferred_required_use,
            } => (None, deferred_required_use),
            Self::Excluded(tag) => (Some(tag), None),
        }
    }
}

/// Visibility mode shared across SAT and `depclean` (`VIS-01..10`, `PROJ-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VisibilityMode {
    /// Full SAT upfront visibility (`VIS-01..08`, deferred `VIS-10`).
    ///
    /// For VDB, evaluates tier-1 `_pkg_visibility_check` (`VIS-01` EAPI,
    /// `VIS-03` `package.mask`, `VIS-05` `LICENSE`).
    Sat,
    /// Installed-package tier-2 `not pkg.masks` check (`VIS-01`, `VIS-03`,
    /// `VIS-04` keywords, `VIS-05` license/properties/restrict, `VIS-06`
    /// `CHOST` vs `ACCEPT_CHOSTS`).
    ///
    /// Identical between SAT `--usepkgonly -u` VDB checks and `depclean`
    /// tier-2 `no_masks`.
    VdbNoMasks,
    /// Pure repository ebuild visibility without CLI `--exclude` /
    /// `--usepkgonly` filters (Portage `_equiv_ebuild_visible` / `depclean`
    /// repo check), enforcing `VIS-01`, `VIS-03`, `VIS-04`, `VIS-05`, and
    /// `VIS-07` syntax/IUSE validation.
    RepoVisibleOnly,
    /// Proactive binary-package check (`FEATURES="buildpkg-proactive"`),
    /// bypassing consumer-only CLI/user-patch filters while enforcing `VIS-01`,
    /// `VIS-03..08`.
    BinpkgProactive,
}

/// Read-only environment context for [`eval_visibility`].
pub(crate) struct VisibilityCtx<'a> {
    pub(crate) config: &'a PortageConfig,
    pub(crate) evaluator: &'a UseEvaluator,
    pub(crate) filters: Option<&'a ResolveFilters>,
    pub(crate) accept_chosts: &'a [String],
    pub(crate) usepkgonly: bool,
    pub(crate) changed_slot: bool,
    pub(crate) check_binpkg_use: bool,
    pub(crate) check_binpkg_changed_deps: bool,
}

/// Ebuild candidate inputs for [`eval_visibility`].
pub(crate) struct EbuildVisibilityInput<'a> {
    pub(crate) pkg: &'a RepoPkg,
    pub(crate) pkg_meta: PkgMeta<'a>,
    pub(crate) iuse_effective: &'a BTreeSet<String>,
    pub(crate) enabled: &'a BTreeSet<String>,
}

/// Binary-package candidate inputs for [`eval_visibility`].
pub(crate) struct BinpkgVisibilityInput<'a> {
    pub(crate) pkg: &'a BinpkgEntry,
    pub(crate) eff_cpv: &'a Cpv,
    pub(crate) eff_slot: &'a Slot,
    pub(crate) pkg_meta: PkgMeta<'a>,
    pub(crate) iuse_effective: &'a BTreeSet<String>,
    pub(crate) enabled: &'a BTreeSet<String>,
    pub(crate) is_live: bool,
    /// Pre-evaluated `--binpkg-respect-user-patches` exclusion (`VIS-08`),
    /// kept outside `eval_visibility` so visibility remains zero-I/O pure.
    pub(crate) user_patches_exclusion: Option<ExclusionTag>,
    /// Live equivalent ebuild slot for `--changed-slot` drift check (`VIS-08`).
    pub(crate) live_ebuild_slot: Option<&'a Slot>,
    /// Precomputed `_reinstall_for_flags` diff for `--binpkg-respect-use` (`VIS-08`).
    pub(crate) use_diff: Vec<String>,
    /// Whether built-vs-live deps differ under `--binpkg-changed-deps` (`VIS-08`).
    pub(crate) deps_differ: bool,
}

/// Installed-VDB candidate inputs for [`eval_visibility`].
pub(crate) struct VdbVisibilityInput<'a> {
    /// Pre-built `PkgMeta` carrying effective `(cpv, slot, repo)` and any
    /// `PROJ-02` dynamic-deps overlaid `eapi` / `keywords`.
    pub(crate) pkg_meta: PkgMeta<'a>,
    /// Raw VDB `EAPI` (checked under `VIS-01` before dynamic-deps overlay).
    pub(crate) raw_eapi: &'a str,
    /// Installed VDB `CHOST` (checked under `VIS-06` in `VdbNoMasks` mode).
    pub(crate) chost: &'a str,
    /// Effective enabled USE flags (`PROJ-03`).
    pub(crate) enabled: &'a BTreeSet<String>,
}

/// Candidate variant passed to [`eval_visibility`].
pub(crate) enum VisibilityTarget<'a> {
    Ebuild(EbuildVisibilityInput<'a>),
    Binpkg(BinpkgVisibilityInput<'a>),
    Vdb(VdbVisibilityInput<'a>),
}

/// Evaluates upfront candidate visibility (`VIS-01..10`) for an ebuild,
/// binary package, or installed VDB entry under `mode`.
pub(crate) fn eval_visibility(
    ctx: &VisibilityCtx<'_>,
    target: VisibilityTarget<'_>,
    mode: VisibilityMode,
) -> VisibilityOutcome {
    match target {
        VisibilityTarget::Ebuild(input) => eval_ebuild_visibility(ctx, &input, mode),
        VisibilityTarget::Binpkg(input) => eval_binpkg_visibility(ctx, input, mode),
        VisibilityTarget::Vdb(input) => eval_vdb_visibility(ctx, &input, mode),
    }
}

fn eval_ebuild_visibility(
    ctx: &VisibilityCtx<'_>,
    input: &EbuildVisibilityInput<'_>,
    mode: VisibilityMode,
) -> VisibilityOutcome {
    let pkg = input.pkg;
    let eapi_num = pkg.eapi.trim().parse::<u32>().unwrap_or(0);

    // VIS-01: supported EAPI 0-9 (layout.conf eapis-banned is QA-only) and
    // EAPI 0 forbids +/- IUSE defaults (Package._validate_metadata).
    if let Some(tag) = check_eapi_exclusion(&pkg.eapi) {
        return VisibilityOutcome::Excluded(tag);
    }
    if let Some(tag) = check_iuse_defaults_eapi(&pkg.eapi, &pkg.iuse) {
        return VisibilityOutcome::Excluded(tag);
    }

    // VIS-02: CLI/repo filters & --usepkgonly (SAT mode only).
    if mode == VisibilityMode::Sat {
        if let Some(filters) = ctx.filters
            && let Some(tag) = filters.check_repo_exclusion(&pkg.cpv, &pkg.slot, &pkg.repo)
        {
            return VisibilityOutcome::Excluded(tag);
        }
        if ctx.usepkgonly {
            return VisibilityOutcome::Excluded(ExclusionTag::UsepkgOnly);
        }
    }

    if let Some(tag) = check_common_masks_and_misc(
        ctx,
        &input.pkg_meta,
        eapi_num,
        input.iuse_effective,
        input.enabled,
        &pkg.license,
        &pkg.properties,
        &pkg.restrict,
    ) {
        return VisibilityOutcome::Excluded(tag);
    }

    // VIS-07: lazy PMS syntax, EAPI atom rules, and IUSE_EFFECTIVE checks on *DEPEND & SRC_URI.
    if let Some(tag) = validate_dep_fields(
        ctx.config,
        ctx.evaluator,
        &pkg.eapi,
        eapi_num,
        false,
        input.iuse_effective,
        [
            ("BDEPEND", pkg.bdepend.as_str()),
            ("DEPEND", pkg.depend.as_str()),
            ("IDEPEND", pkg.idepend.as_str()),
            ("PDEPEND", pkg.pdepend.as_str()),
            ("RDEPEND", pkg.rdepend.as_str()),
        ],
    ) {
        return VisibilityOutcome::Excluded(tag);
    }
    if let Some(tag) = validate_src_uri(
        ctx.config,
        ctx.evaluator,
        &pkg.src_uri,
        &pkg.eapi,
        eapi_num,
        input.iuse_effective,
    ) {
        return VisibilityOutcome::Excluded(tag);
    }

    // VIS-07 + VIS-10: validate REQUIRED_USE syntax/EAPI/IUSE upfront, but NEVER
    // exclude an ebuild upfront for unsatisfied REQUIRED_USE (Portage
    // depgraph._show_unsatisfied_dep / post-select REQUIRED_USE check).
    let mut deferred_required_use = None;
    if !pkg.required_use.trim().is_empty() {
        match pkg.parse_required_use() {
            Ok(req_expr) => {
                if let Some(tag) = validate_required_use_expr(
                    ctx.config,
                    ctx.evaluator,
                    &req_expr,
                    &pkg.eapi,
                    eapi_num,
                    input.iuse_effective,
                ) {
                    return VisibilityOutcome::Excluded(tag);
                }
                if let Err(f) = ctx.evaluator.check_required_use(
                    &pkg.eapi,
                    &req_expr,
                    &pkg.required_use,
                    input.enabled,
                ) {
                    deferred_required_use = Some(f.expr);
                }
            }
            Err(e) => {
                return VisibilityOutcome::Excluded(ExclusionTag::InvalidMetadata {
                    detail: format!("REQUIRED_USE: {e}"),
                });
            }
        }
    }

    VisibilityOutcome::Visible {
        deferred_required_use,
    }
}

fn eval_binpkg_visibility(
    ctx: &VisibilityCtx<'_>,
    input: BinpkgVisibilityInput<'_>,
    mode: VisibilityMode,
) -> VisibilityOutcome {
    let pkg = input.pkg;
    let eapi_num = pkg.eapi.trim().parse::<u32>().unwrap_or(0);
    let binpkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());

    // VIS-01: supported EAPI 0-9 & EAPI 0 IUSE defaults.
    if let Some(tag) = check_eapi_exclusion(&pkg.eapi) {
        return VisibilityOutcome::Excluded(tag);
    }
    if let Some(tag) = check_iuse_defaults_eapi(&pkg.eapi, &pkg.iuse) {
        return VisibilityOutcome::Excluded(tag);
    }

    // VIS-02 & consumer-only VIS-08 user-patches filter (skipped in BinpkgProactive).
    if mode == VisibilityMode::Sat {
        if let Some(filters) = ctx.filters
            && let Some(tag) = filters
                .check_binpkg_exclusion(
                    input.eff_cpv,
                    input.eff_slot,
                    binpkg_repo,
                    pkg.binhost.as_deref(),
                    pkg.is_remote,
                    input.is_live,
                )
                .or_else(|| {
                    filters.check_binpkg_exclusion(
                        &pkg.cpv,
                        &pkg.slot,
                        binpkg_repo,
                        pkg.binhost.as_deref(),
                        pkg.is_remote,
                        input.is_live,
                    )
                })
        {
            return VisibilityOutcome::Excluded(tag);
        }
        if let Some(tag) = input.user_patches_exclusion {
            return VisibilityOutcome::Excluded(tag);
        }
    }

    // VIS-06: CHOST against ACCEPT_CHOSTS.
    if let Some(chost) = pkg
        .chost
        .as_deref()
        .map(str::trim)
        .filter(|c| !chost_is_accepted(ctx.accept_chosts, c))
    {
        return VisibilityOutcome::Excluded(ExclusionTag::ChostMismatch {
            chost: chost.to_owned(),
            accepted: ctx.accept_chosts.join(" "),
        });
    }

    // VIS-08: --changed-slot slot drift vs live equivalent ebuild (SAT mode).
    if mode == VisibilityMode::Sat
        && ctx.changed_slot
        && let Some(eb_slot) = input.live_ebuild_slot
        && !eb_slot.same_effective(input.eff_slot)
    {
        return VisibilityOutcome::Excluded(ExclusionTag::BinpkgExcluded {
            reason: format!(
                "binpkg slot {} differs from ebuild slot {} under --changed-slot",
                input.eff_slot, eb_slot
            ),
        });
    }

    if let Some(tag) = check_common_masks_and_misc(
        ctx,
        &input.pkg_meta,
        eapi_num,
        input.iuse_effective,
        input.enabled,
        &pkg.license,
        &pkg.properties,
        &pkg.restrict,
    ) {
        return VisibilityOutcome::Excluded(tag);
    }

    // VIS-07: lazy PMS syntax & IUSE_EFFECTIVE validation on *DEPEND.
    if let Some(tag) = validate_dep_fields(
        ctx.config,
        ctx.evaluator,
        &pkg.eapi,
        eapi_num,
        true,
        input.iuse_effective,
        [
            ("BDEPEND", pkg.bdepend.as_str()),
            ("DEPEND", pkg.depend.as_str()),
            ("IDEPEND", pkg.idepend.as_str()),
            ("PDEPEND", pkg.pdepend.as_str()),
            ("RDEPEND", pkg.rdepend.as_str()),
        ],
    ) {
        return VisibilityOutcome::Excluded(tag);
    }

    // VIS-08: --binpkg-respect-use & --binpkg-changed-deps.
    if ctx.check_binpkg_use && !input.use_diff.is_empty() {
        return VisibilityOutcome::Excluded(ExclusionTag::BinpkgUseMismatch {
            flags: input.use_diff,
        });
    }
    if ctx.check_binpkg_changed_deps && input.deps_differ {
        return VisibilityOutcome::Excluded(ExclusionTag::BinpkgChangedDeps);
    }

    VisibilityOutcome::Visible {
        deferred_required_use: None,
    }
}

/// Shared `VIS-03` (`package.mask`), `VIS-04` (`KEYWORDS`), `VIS-07`
/// (`LICENSE`/`PROPERTIES`/`RESTRICT` syntax & IUSE), and `VIS-05`
/// (`ACCEPT_LICENSE`/`PROPERTIES`/`RESTRICT`) checks for ebuilds and binpkgs.
#[allow(clippy::too_many_arguments)]
fn check_common_masks_and_misc(
    ctx: &VisibilityCtx<'_>,
    pkg_meta: &PkgMeta<'_>,
    eapi_num: u32,
    iuse_effective: &BTreeSet<String>,
    enabled: &BTreeSet<String>,
    license: &str,
    properties: &str,
    restrict: &str,
) -> Option<ExclusionTag> {
    if let Some(mask) = ctx.evaluator.check_mask(pkg_meta) {
        return Some(ExclusionTag::Masked { atom: mask.atom });
    }
    if let Err(kw) = ctx.evaluator.check_keywords(pkg_meta) {
        return Some(ExclusionTag::Keyword {
            missing: kw.missing_keywords,
        });
    }
    if let Some(tag) = validate_misc_exprs(
        ctx.config,
        ctx.evaluator,
        eapi_num,
        iuse_effective,
        license,
        properties,
        restrict,
    ) {
        return Some(tag);
    }
    if let Err(lic) = ctx.evaluator.check_license(pkg_meta, enabled) {
        return Some(ExclusionTag::License {
            missing: lic.missing_licenses,
        });
    }
    if let Err(prop) = ctx.evaluator.check_properties(pkg_meta, enabled) {
        return Some(ExclusionTag::Properties {
            missing: prop.missing_properties,
        });
    }
    if let Err(rest) = ctx.evaluator.check_restrict(pkg_meta, enabled) {
        return Some(ExclusionTag::Restrict {
            missing: rest.missing_restrict,
        });
    }
    None
}

fn eval_vdb_visibility(
    ctx: &VisibilityCtx<'_>,
    input: &VdbVisibilityInput<'_>,
    mode: VisibilityMode,
) -> VisibilityOutcome {
    // VIS-01: supported EAPI 0-9.
    if let Some(tag) = check_eapi_exclusion(input.raw_eapi) {
        return VisibilityOutcome::Excluded(tag);
    }
    // VIS-03: package.mask / package.unmask.
    if let Some(mask) = ctx.evaluator.check_mask(&input.pkg_meta) {
        return VisibilityOutcome::Excluded(ExclusionTag::Masked { atom: mask.atom });
    }
    // VIS-05 (tier-1): ACCEPT_LICENSE.
    if let Err(lic) = ctx.evaluator.check_license(&input.pkg_meta, input.enabled) {
        return VisibilityOutcome::Excluded(ExclusionTag::License {
            missing: lic.missing_licenses,
        });
    }

    // Tier-2 `no_masks` (SAT `--usepkgonly -u` and `depclean` tier-2 `no_masks`):
    // additionally enforce VIS-06 CHOST, VIS-04 KEYWORDS, and VIS-05 PROPERTIES/RESTRICT.
    if mode == VisibilityMode::VdbNoMasks {
        let chost = input.chost.trim();
        if !chost_is_accepted(ctx.accept_chosts, chost) {
            return VisibilityOutcome::Excluded(ExclusionTag::ChostMismatch {
                chost: chost.to_owned(),
                accepted: ctx.accept_chosts.join(" "),
            });
        }
        if let Err(kw) = ctx.evaluator.check_keywords(&input.pkg_meta) {
            return VisibilityOutcome::Excluded(ExclusionTag::Keyword {
                missing: kw.missing_keywords,
            });
        }
        if let Err(prop) = ctx
            .evaluator
            .check_properties(&input.pkg_meta, input.enabled)
        {
            return VisibilityOutcome::Excluded(ExclusionTag::Properties {
                missing: prop.missing_properties,
            });
        }
        if let Err(rest) = ctx.evaluator.check_restrict(&input.pkg_meta, input.enabled) {
            return VisibilityOutcome::Excluded(ExclusionTag::Restrict {
                missing: rest.missing_restrict,
            });
        }
    }

    VisibilityOutcome::Visible {
        deferred_required_use: None,
    }
}

/// Returns `true` when `eapi` is a globally supported PMS EAPI (`0`..=`9`).
///
/// `VIS-01`: `layout.conf` `eapis-banned` is QA-only in Portage
/// (`RepoConfig.eapi_is_banned`) and never masks candidates in SAT/depclean.
pub(crate) fn eapi_is_supported(eapi: &str) -> bool {
    matches!(
        eapi.trim(),
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
    )
}

/// Returns `true` when `chost` is empty or accepted by `accept_chosts`
/// (`VIS-06`, Portage `config._accept_chost`).
pub(crate) fn chost_is_accepted(accept_chosts: &[String], chost: &str) -> bool {
    let chost = chost.trim();
    accept_chosts.is_empty()
        || chost.is_empty()
        || accept_chosts
            .iter()
            .any(|pat| chost_matches_pattern(chost, pat))
}

/// Returns `true` when `flag` is an implicit pre-EAPI-5 flag (`ARCH`,
/// `USE_EXPAND` prefix, `USE_EXPAND_UNPREFIXED`, `build`, `bootstrap`, `test`,
/// or profile `IUSE_EFFECTIVE`) (`PROJ-03`, `VIS-07`).
pub(crate) fn eapi_pre5_implicit_flag(
    config: &PortageConfig,
    evaluator: &UseEvaluator,
    flag: &str,
) -> bool {
    if evaluator.profile_iuse_effective().contains(flag)
        || matches!(flag, "build" | "bootstrap" | "test")
        || config.var("ARCH").is_some_and(|a| a.trim() == flag)
    {
        return true;
    }
    for expand_key in ["USE_EXPAND", "USE_EXPAND_HIDDEN"] {
        if let Some(expand) = config.var(expand_key)
            && expand.split_whitespace().any(|var| {
                flag.len() > var.len() + 1
                    && flag.as_bytes()[var.len()] == b'_'
                    && flag[..var.len()].eq_ignore_ascii_case(var)
            })
        {
            return true;
        }
    }
    if let Some(unpref) = config.var("USE_EXPAND_UNPREFIXED")
        && unpref.split_whitespace().any(|var| {
            config
                .var(var)
                .is_some_and(|vals| vals.split_whitespace().any(|v| v == flag))
        })
    {
        return true;
    }
    false
}

fn check_eapi_exclusion(eapi: &str) -> Option<ExclusionTag> {
    if !eapi_is_supported(eapi) {
        return Some(ExclusionTag::InvalidMetadata {
            detail: format!("EAPI {eapi} is not supported"),
        });
    }
    None
}

fn check_iuse_defaults_eapi(eapi: &str, iuse: &[IuseEntry]) -> Option<ExclusionTag> {
    if eapi.trim() == "0" && iuse.iter().any(|e| e.default.is_some()) {
        return Some(ExclusionTag::InvalidMetadata {
            detail: "EAPI 0 does not allow IUSE defaults".to_owned(),
        });
    }
    None
}

fn validate_misc_exprs(
    config: &PortageConfig,
    evaluator: &UseEvaluator,
    eapi_num: u32,
    iuse_effective: &BTreeSet<String>,
    license: &str,
    properties: &str,
    restrict: &str,
) -> Option<ExclusionTag> {
    let valid = |flag: &str| {
        iuse_effective.contains(flag)
            || (eapi_num < 5 && eapi_pre5_implicit_flag(config, evaluator, flag))
    };
    for (field, raw, allow_any_of) in [
        ("LICENSE", license, true),
        ("PROPERTIES", properties, false),
        ("RESTRICT", restrict, false),
    ] {
        if raw.trim().is_empty() {
            continue;
        }
        if fast_misc_expr_ok(raw, allow_any_of, &valid) {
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

fn validate_dep_fields(
    config: &PortageConfig,
    evaluator: &UseEvaluator,
    eapi: &str,
    eapi_num: u32,
    is_built: bool,
    iuse_effective: &BTreeSet<String>,
    fields: [(&str, &str); 5],
) -> Option<ExclusionTag> {
    let valid = |flag: &str| {
        iuse_effective.contains(flag)
            || (eapi_num < 5 && eapi_pre5_implicit_flag(config, evaluator, flag))
    };
    for (field, raw) in fields {
        if raw.trim().is_empty() {
            continue;
        }
        if eapi_num >= 5 && fast_dep_expr_ok(raw, is_built, &valid) {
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

fn validate_required_use_expr(
    config: &PortageConfig,
    evaluator: &UseEvaluator,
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
        iuse_effective.contains(flag)
            || (eapi_num < 5 && eapi_pre5_implicit_flag(config, evaluator, flag))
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

fn validate_src_uri(
    config: &PortageConfig,
    evaluator: &UseEvaluator,
    raw: &str,
    eapi: &str,
    eapi_num: u32,
    iuse_effective: &BTreeSet<String>,
) -> Option<ExclusionTag> {
    if raw.trim().is_empty() {
        return None;
    }
    let valid = |flag: &str| {
        iuse_effective.contains(flag)
            || (eapi_num < 5 && eapi_pre5_implicit_flag(config, evaluator, flag))
    };
    if fast_src_uri_ok(raw, eapi_num, &valid) {
        return None;
    }
    let expr = match parse_src_uri(raw) {
        Ok(e) => e,
        Err(e) => {
            return Some(ExclusionTag::InvalidMetadata {
                detail: format!("SRC_URI: {e}"),
            });
        }
    };
    if let Err(e) = expr.validate_eapi(eapi) {
        return Some(ExclusionTag::InvalidMetadata {
            detail: format!("SRC_URI: {e}"),
        });
    }
    if let Some(bad) = first_undeclared_cond_flag(&expr, &valid) {
        return Some(ExclusionTag::InvalidMetadata {
            detail: format!("SRC_URI: USE flag '{bad}' is not in IUSE"),
        });
    }
    None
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
