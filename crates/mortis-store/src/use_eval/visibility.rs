//! Package visibility checks: `package.mask`/`unmask`, `ACCEPT_KEYWORDS` +
//! `is_stable`, `ACCEPT_LICENSE` + `license_groups`, and `REQUIRED_USE`.

use std::collections::BTreeSet;

use mortis_pms::{RequiredUseExpr, parse_license};

use super::rules::{
    collect_license_names, eval_license_expr, eval_token_expr, missing_keywords, stack_atom_lists,
};
use super::{
    KeywordMismatch, LicenseMismatch, MaskInfo, PkgMeta, PropertiesMismatch, RequiredUseFailure,
    RestrictMismatch, UseEvaluator,
};

/// Portage `_emerge/resolver/output.py` mask/keyword status badge for a visible
/// package (`#` → `*` → `~` → none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeywordStatus {
    /// Accepted by global `ACCEPT_KEYWORDS` without unmasking.
    Accepted,
    /// Accepted via `package.accept_keywords` for a testing (`~arch`) keyword (`~`).
    Testing,
    /// Missing/foreign keyword accepted via `**` or `package.accept_keywords` (`*`).
    MissingKeyword,
    /// Matched `package.mask` and explicitly unmasked by `/etc/portage/package.unmask` (`#`).
    Unmasked,
}

impl UseEvaluator {
    fn raw_mask_atom(&self, pkg: &PkgMeta<'_>) -> Option<String> {
        self.effective_masks
            .matches(pkg)
            .into_iter()
            .last()
            .cloned()
    }

    /// Returns `Some(MaskInfo)` if `pkg` is masked by `package.mask` (repo,
    /// profile, or user) and not cancelled by `-atom` / `package.unmask`.
    pub fn check_mask(&self, pkg: &PkgMeta<'_>) -> Option<MaskInfo> {
        if !self.effective_unmasks.matches(pkg).is_empty() {
            return None;
        }
        self.raw_mask_atom(pkg).map(|atom| MaskInfo { atom })
    }

    /// Returns `true` when `pkg` matched a `package.mask` entry and was
    /// explicitly unmasked by `/etc/portage/package.unmask` (Portage `#` badge,
    /// matching `_emerge/Package.py::isHardMasked` on an unmasked package).
    pub fn was_unmasked(&self, pkg: &PkgMeta<'_>) -> bool {
        self.check_mask(pkg).is_none() && self.raw_mask_atom(pkg).is_some()
    }

    /// Returns `true` when `pkg` lacks any matching `arch` or `~arch` keyword
    /// under global `ACCEPT_KEYWORDS` (e.g. empty `KEYWORDS` accepted via `**`
    /// or foreign arch; Portage `*` badge, matching `Package.get_keyword_mask() == "missing"`).
    pub fn is_missing_keyword(&self, pkg: &PkgMeta<'_>) -> bool {
        self.raw_keyword_badge(pkg) == KeywordStatus::MissingKeyword
    }

    /// Returns `true` when `pkg` is unaccepted under global `ACCEPT_KEYWORDS`
    /// only because its matching keyword is testing (`~arch`), matching Portage
    /// `Package.get_keyword_mask() == "unstable"` (`~` badge).
    pub fn is_testing_keyword(&self, pkg: &PkgMeta<'_>) -> bool {
        self.raw_keyword_badge(pkg) == KeywordStatus::Testing
    }

    /// Computes Portage's exact priority badge (`#` → `*` → `~` → `Accepted`)
    /// matching `_emerge/resolver/output.py:132-147`.
    pub fn keyword_status(&self, pkg: &PkgMeta<'_>) -> KeywordStatus {
        if self.was_unmasked(pkg) {
            KeywordStatus::Unmasked
        } else {
            self.raw_keyword_badge(pkg)
        }
    }

    /// Effective ebuild `KEYWORDS` after stripping `-*` and stacking any
    /// matching `<profile>/package.keywords` rules (Portage `KeywordsManager.getKeywords`).
    fn effective_ebuild_keywords(&self, pkg: &PkgMeta<'_>) -> Vec<String> {
        let initial: Vec<String> = pkg
            .keywords
            .iter()
            .map(ToString::to_string)
            .filter(|k| k != "-*")
            .collect();
        if self.profile_ebuild_keywords.is_empty() {
            return initial;
        }
        let mut layers: Vec<&[String]> = vec![&initial];
        for tbl in &self.profile_ebuild_keywords {
            for rule in tbl.matches(pkg) {
                layers.push(rule.as_slice());
            }
        }
        stack_atom_lists(&layers, false)
    }

    fn raw_keyword_badge(&self, pkg: &PkgMeta<'_>) -> KeywordStatus {
        let global: BTreeSet<String> = self.global_accept_keywords.iter().cloned().collect();
        let mygroups = self.effective_ebuild_keywords(pkg);
        let missing = missing_keywords(&global, &mygroups);
        if missing.is_empty() {
            return KeywordStatus::Accepted;
        }
        if missing.iter().any(|k| k == "**") {
            return KeywordStatus::MissingKeyword;
        }
        if missing
            .iter()
            .any(|k| global.contains(k.trim_start_matches('~')))
        {
            KeywordStatus::Testing
        } else {
            KeywordStatus::MissingKeyword
        }
    }

    /// Checks whether `pkg`'s `KEYWORDS` are accepted by `ACCEPT_KEYWORDS` +
    /// `/etc/portage/package.accept_keywords`.
    pub fn check_keywords(&self, pkg: &PkgMeta<'_>) -> Result<(), KeywordMismatch> {
        let pgroups = self.accepted_keywords_for(pkg);
        let mygroups = self.effective_ebuild_keywords(pkg);
        let missing = missing_keywords(&pgroups, &mygroups);
        if missing.is_empty() {
            Ok(())
        } else {
            Err(KeywordMismatch {
                missing_keywords: missing,
            })
        }
    }

    /// Returns `true` when Portage considers `pkg` stable for `use.stable.mask`
    /// / `use.stable.force` (`KeywordsManager.isStable`).
    pub fn is_stable(&self, pkg: &PkgMeta<'_>) -> bool {
        let pgroups = self.accepted_keywords_for(pkg);
        let mygroups = self.effective_ebuild_keywords(pkg);
        if !missing_keywords(&pgroups, &mygroups).is_empty() {
            return false;
        }
        let unstable: Vec<String> = mygroups
            .iter()
            .map(|kw| {
                if kw.starts_with('~') {
                    kw.clone()
                } else {
                    format!("~{kw}")
                }
            })
            .collect();
        !missing_keywords(&pgroups, &unstable).is_empty()
    }

    /// Global `ACCEPT_LICENSE` tokens (defaults to `["*", "-@EULA"]` when unset).
    pub fn global_accept_license(&self) -> &[String] {
        &self.global_accept_license
    }

    /// Global `ACCEPT_PROPERTIES` tokens (defaults to `["*"]` when unset).
    pub fn global_accept_properties(&self) -> &[String] {
        &self.global_accept_properties
    }

    /// Global `ACCEPT_RESTRICT` tokens (defaults to `["*"]` when unset).
    pub fn global_accept_restrict(&self) -> &[String] {
        &self.global_accept_restrict
    }

    /// Expands a `profiles/license_groups` group name (with or without a leading
    /// `@`) into its effective set of license names, handling nested `@group`
    /// references, cycles, and nested negations (`-lic`, `-@sub`).
    pub fn expand_license_group(&self, group: &str) -> BTreeSet<String> {
        let name = group.strip_prefix('@').unwrap_or(group);
        let mut expanded = Vec::new();
        self.expand_one_license(&format!("@{name}"), &mut BTreeSet::new(), &mut expanded);
        let mut out = BTreeSet::new();
        for tok in expanded {
            if tok == "-*" {
                out.clear();
            } else if let Some(neg) = tok.strip_prefix('-') {
                out.remove(neg);
            } else {
                out.insert(tok);
            }
        }
        out
    }

    /// Computes the effective set of accepted license names for `pkg` from
    /// global `ACCEPT_LICENSE`, indexed `/etc/portage/package.license` matches,
    /// and `profiles/license_groups`, expanding `*` against `all_licenses`.
    pub fn accepted_licenses_for(
        &self,
        pkg: &PkgMeta<'_>,
        all_licenses: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut tokens = self.global_accept_license.clone();
        for rule in self.package_license.matches(pkg) {
            tokens.extend(rule.iter().cloned());
        }
        let mut accepted = BTreeSet::new();
        for tok in self.expand_license_tokens(&tokens) {
            if tok == "*" {
                accepted.extend(all_licenses.iter().cloned());
            } else if tok == "-*" {
                accepted.clear();
            } else if let Some(neg) = tok.strip_prefix('-') {
                accepted.remove(neg);
            } else {
                accepted.insert(tok);
            }
        }
        accepted
    }

    /// Evaluates `pkg.license` under `enabled_use` against `ACCEPT_LICENSE`,
    /// `/etc/portage/package.license`, and `profiles/license_groups`.
    pub fn check_license(
        &self,
        pkg: &PkgMeta<'_>,
        enabled_use: &BTreeSet<String>,
    ) -> Result<(), LicenseMismatch> {
        if pkg.license.trim().is_empty() {
            return Ok(());
        }
        let Ok(expr) = parse_license(pkg.license) else {
            return Err(LicenseMismatch {
                missing_licenses: vec![format!("invalid LICENSE: {}", pkg.license.trim())],
            });
        };
        let mut all_licenses = BTreeSet::new();
        collect_license_names(&expr, &mut all_licenses);
        let accepted = self.accepted_licenses_for(pkg, &all_licenses);

        let empty_true = matches!(pkg.eapi.trim(), "0" | "1" | "2" | "3" | "4" | "5" | "6");
        let mut missing = Vec::new();
        eval_license_expr(&expr, empty_true, enabled_use, &accepted, &mut missing);
        if missing.is_empty() {
            Ok(())
        } else {
            missing.sort();
            missing.dedup();
            Err(LicenseMismatch {
                missing_licenses: missing,
            })
        }
    }

    /// Computes the effective set of accepted `PROPERTIES` tokens for `pkg` from
    /// global `ACCEPT_PROPERTIES` and `/etc/portage/package.properties`,
    /// expanding `*` against `all_tokens`.
    pub fn accepted_properties_for(
        &self,
        pkg: &PkgMeta<'_>,
        all_tokens: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        eval_accept_tokens(
            &self.global_accept_properties,
            self.package_properties.matches(pkg),
            all_tokens,
        )
    }

    /// Evaluates `pkg.properties` under `enabled_use` against
    /// `ACCEPT_PROPERTIES` and `/etc/portage/package.properties` (Portage
    /// `_getMissingProperties`).
    pub fn check_properties(
        &self,
        pkg: &PkgMeta<'_>,
        enabled_use: &BTreeSet<String>,
    ) -> Result<(), PropertiesMismatch> {
        let raw = pkg.properties.trim();
        if raw.is_empty() {
            return Ok(());
        }
        if self.global_accept_properties.as_slice() == ["*"]
            && self.package_properties.is_empty()
            && !raw.contains(['(', ')', '|', '?'])
        {
            return Ok(());
        }
        let Ok(active) = eval_token_expr(raw, enabled_use) else {
            return Err(PropertiesMismatch {
                missing_properties: vec![format!("invalid PROPERTIES: {raw}")],
            });
        };
        if active.is_empty() {
            return Ok(());
        }
        let accepted = self.accepted_properties_for(pkg, &active);
        let missing: Vec<String> = active
            .into_iter()
            .filter(|tok| !accepted.contains(tok))
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(PropertiesMismatch {
                missing_properties: missing,
            })
        }
    }

    /// Computes the effective set of accepted `RESTRICT` tokens for `pkg` from
    /// global `ACCEPT_RESTRICT` and `/etc/portage/package.accept_restrict`,
    /// expanding `*` against `all_tokens`.
    pub fn accepted_restrict_for(
        &self,
        pkg: &PkgMeta<'_>,
        all_tokens: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        eval_accept_tokens(
            &self.global_accept_restrict,
            self.package_accept_restrict.matches(pkg),
            all_tokens,
        )
    }

    /// Evaluates `pkg.restrict` under `enabled_use` against `ACCEPT_RESTRICT`
    /// and `/etc/portage/package.accept_restrict` (Portage `_getMissingRestrict`).
    pub fn check_restrict(
        &self,
        pkg: &PkgMeta<'_>,
        enabled_use: &BTreeSet<String>,
    ) -> Result<(), RestrictMismatch> {
        let raw = pkg.restrict.trim();
        if raw.is_empty() {
            return Ok(());
        }
        if self.global_accept_restrict.as_slice() == ["*"]
            && self.package_accept_restrict.is_empty()
            && !raw.contains(['(', ')', '|', '?'])
        {
            return Ok(());
        }
        let Ok(active) = eval_token_expr(raw, enabled_use) else {
            return Err(RestrictMismatch {
                missing_restrict: vec![format!("invalid RESTRICT: {raw}")],
            });
        };
        if active.is_empty() {
            return Ok(());
        }
        let accepted = self.accepted_restrict_for(pkg, &active);
        let missing: Vec<String> = active
            .into_iter()
            .filter(|tok| !accepted.contains(tok))
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(RestrictMismatch {
                missing_restrict: missing,
            })
        }
    }

    /// Checks whether `enabled_use` satisfies `REQUIRED_USE`.
    pub fn check_required_use(
        &self,
        eapi: &str,
        expr: &RequiredUseExpr,
        raw: &str,
        enabled_use: &BTreeSet<String>,
    ) -> Result<(), RequiredUseFailure> {
        let empty_true = eapi.parse::<u32>().unwrap_or(0) <= 6;
        if expr.evaluate(empty_true, &mut |f| enabled_use.contains(f)) {
            Ok(())
        } else {
            Err(RequiredUseFailure {
                expr: raw.to_owned(),
            })
        }
    }

    pub(super) fn accepted_keywords_for(&self, pkg: &PkgMeta<'_>) -> BTreeSet<String> {
        // Per Portage `KeywordsManager.py:101-106,194-200,249-260,341-357`:
        // 1. Start with global `ACCEPT_KEYWORDS`.
        // 2. Apply `<profile>/package.accept_keywords` (per profile, ordered by
        //    atom specificity; bare atoms expand from global `ACCEPT_KEYWORDS`).
        // 3. Apply `/etc/portage/package.{keywords,accept_keywords}` (bare atoms
        //    expand from profile-defaults `ACCEPT_KEYWORDS`, falling back to
        //    global `ACCEPT_KEYWORDS` / `~ARCH` when defaults omit it).
        // 4. Re-apply process-env `ACCEPT_KEYWORDS` last (`_getEgroups`) so
        //    `ACCEPT_KEYWORDS="-~amd64"` or `"-* amd64"` overrides per-package
        //    accept rules (Portage bug #139600).
        let expand_bare = |base: &[String]| -> Vec<String> {
            let mut out: Vec<String> = base
                .iter()
                .filter(|k| !k.starts_with('~') && !k.starts_with('-') && !k.contains('*'))
                .map(|k| format!("~{k}"))
                .collect();
            if out.is_empty()
                && base.is_empty()
                && let Some(arch) = self.arch.as_deref().filter(|a| !a.is_empty())
            {
                out.push(format!("~{arch}"));
            }
            out
        };

        let mut all = self.global_accept_keywords.clone();
        let profile_defaults = expand_bare(&self.global_accept_keywords);
        for tbl in &self.profile_package_keywords {
            for kws in tbl.matches(pkg) {
                if kws.is_empty() {
                    all.extend(profile_defaults.iter().cloned());
                } else {
                    all.extend(kws.iter().cloned());
                }
            }
        }

        let user_base = if self.defaults_accept_keywords.is_empty() {
            &self.global_accept_keywords
        } else {
            &self.defaults_accept_keywords
        };
        let user_defaults = expand_bare(user_base);
        for kws in self.user_package_keywords.matches(pkg) {
            if kws.is_empty() {
                all.extend(user_defaults.iter().cloned());
            } else {
                all.extend(kws.iter().cloned());
            }
        }

        all.extend(self.env_accept_keywords.iter().cloned());

        let mut set = BTreeSet::new();
        for kw in all {
            if kw == "-*" {
                set.clear();
            } else if let Some(neg) = kw.strip_prefix('-') {
                set.remove(neg);
            } else {
                set.insert(kw);
            }
        }
        set
    }

    fn expand_license_tokens(&self, tokens: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for tok in tokens {
            self.expand_one_license(tok, &mut BTreeSet::new(), &mut out);
        }
        out
    }

    fn expand_one_license(&self, token: &str, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
        let (negated, rest) = match token.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, token),
        };
        let Some(group) = rest.strip_prefix('@') else {
            out.push(token.to_owned());
            return;
        };
        if !seen.insert(group.to_owned()) {
            return;
        }
        if let Some(members) = self.license_groups.get(group) {
            for m in members {
                if negated {
                    let flipped = match m.strip_prefix('-') {
                        Some(pos) => pos.to_owned(),
                        None => format!("-{m}"),
                    };
                    self.expand_one_license(&flipped, seen, out);
                } else {
                    self.expand_one_license(m, seen, out);
                }
            }
        }
        seen.remove(group);
    }
}

fn eval_accept_tokens(
    global: &[String],
    per_pkg: Vec<&Vec<String>>,
    all_tokens: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut accepted = BTreeSet::new();
    for tok in global
        .iter()
        .chain(per_pkg.into_iter().flat_map(|v| v.iter()))
    {
        if tok == "*" {
            accepted.extend(all_tokens.iter().cloned());
        } else if tok == "-*" {
            accepted.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            accepted.remove(neg);
        } else {
            accepted.insert(tok.clone());
        }
    }
    accepted
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::config::{PortageConfig, ProfileNode};
    use mortis_pms::{Cpv, Slot, parse_iuse, parse_keywords, parse_required_use};

    fn sample_config() -> PortageConfig {
        let mut p0 = ProfileNode {
            eapi: "8".into(),
            ..Default::default()
        };
        p0.make_defaults.insert("ARCH".into(), "amd64".into());
        p0.make_defaults
            .insert("USE".into(), "ssl nls -debug".into());
        p0.make_defaults
            .insert("USE_EXPAND".into(), "VIDEO_CARDS PYTHON_TARGETS".into());
        p0.make_defaults
            .insert("USE_EXPAND_IMPLICIT".into(), "ARCH".into());
        p0.make_defaults
            .insert("USE_EXPAND_UNPREFIXED".into(), "ARCH".into());
        p0.make_defaults
            .insert("USE_EXPAND_VALUES_ARCH".into(), "amd64 arm64".into());
        p0.make_defaults
            .insert("IUSE_IMPLICIT".into(), "abi_x86_64".into());
        p0.make_defaults
            .insert("VIDEO_CARDS".into(), "intel nouveau".into());
        p0.use_mask.push("masked_flag".into());
        p0.use_force.push("forced_flag".into());
        p0.use_stable_mask.push("stable_only_mask".into());
        p0.package_mask.push("=dev-libs/demo-9.9".into());

        let mut make_conf = BTreeMap::new();
        make_conf.insert("USE".into(), "wayland -nls".into());
        make_conf.insert("VIDEO_CARDS".into(), "amdgpu".into());

        let mut vars = p0.make_defaults.clone();
        vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
        vars.insert("ACCEPT_LICENSE".into(), "@FREE -@EULA".into());
        vars.insert("FEATURES".into(), "test".into());

        let mut license_groups = BTreeMap::new();
        license_groups.insert("FREE".into(), vec!["GPL-2".into(), "MIT".into()]);
        license_groups.insert("EULA".into(), vec!["NVIDIA".into()]);

        PortageConfig {
            vars,
            make_conf,
            profiles: vec![p0],
            user_package_use: vec![(
                "dev-libs/demo".into(),
                vec![
                    "masked_flag".into(),
                    "PYTHON_TARGETS:".into(),
                    "python3_14".into(),
                ],
            )],
            user_package_keywords: vec![("*/*::overlay".into(), vec!["~amd64".into()])],
            user_package_unmask: vec!["=dev-libs/demo-9.9".into()],
            license_groups,
            features: BTreeSet::from(["test".to_owned()]),
            ..Default::default()
        }
    }

    #[test]
    fn evaluates_use_order_expand_colon_mask_force_and_iuse_effective() {
        let cfg = sample_config();
        let eval = UseEvaluator::new(&cfg);
        let cpv: Cpv = "dev-libs/demo-1.0".parse().unwrap();
        let slot: Slot = "0".parse().unwrap();
        let kws = parse_keywords("amd64").unwrap();
        let iuse = parse_iuse(
            "+default_on -default_off ssl nls wayland masked_flag forced_flag stable_only_mask video_cards_intel video_cards_amdgpu python_targets_python3_14 test",
        )
        .unwrap();
        let pkg = PkgMeta {
            cpv: &cpv,
            slot: &slot,
            repo: Some("gentoo"),
            eapi: "8",
            keywords: &kws,
            iuse: &iuse,
            restrict: "!wayland? ( test )",
            properties: "",
            license: "MIT wayland? ( GPL-2 )",
        };

        let eff = eval.eval_use(&pkg);
        for want in [
            "default_on",
            "ssl",
            "wayland",
            "forced_flag",
            "video_cards_amdgpu",
            "python_targets_python3_14",
            "test",
            "amd64",
        ] {
            assert!(eff.enabled.contains(want), "expected {want} enabled");
        }
        for absent in [
            "nls",
            "video_cards_intel",
            "masked_flag",
            "stable_only_mask",
        ] {
            assert!(!eff.enabled.contains(absent), "expected {absent} disabled");
        }
        assert!(eff.iuse_effective.contains("abi_x86_64"));
        assert!(eff.iuse_effective.contains("amd64"));
        assert!(eff.forced.contains("forced_flag"));
        assert!(eff.masked.contains("masked_flag"));
        assert!(eval.check_license(&pkg, &eff.enabled).is_ok());

        let req = parse_required_use("wayland? ( ssl ) ^^ ( default_on nls )").unwrap();
        assert!(eval.check_required_use("8", &req, "", &eff.enabled).is_ok());
        let bad = parse_required_use("wayland? ( nls )").unwrap();
        assert!(
            eval.check_required_use("8", &bad, "wayland? ( nls )", &eff.enabled)
                .is_err()
        );
    }

    #[test]
    fn checks_masks_keywords_and_license_groups() {
        let cfg = sample_config();
        let eval = UseEvaluator::new(&cfg);
        let slot: Slot = "0".parse().unwrap();

        let cpv_unmasked: Cpv = "dev-libs/demo-9.9".parse().unwrap();
        let kws_testing = parse_keywords("~amd64").unwrap();
        let pkg_overlay = PkgMeta {
            cpv: &cpv_unmasked,
            slot: &slot,
            repo: Some("overlay"),
            eapi: "8",
            keywords: &kws_testing,
            iuse: &[],
            restrict: "",
            properties: "",
            license: "|| ( NVIDIA MIT )",
        };
        assert!(eval.check_mask(&pkg_overlay).is_none());
        assert!(eval.check_keywords(&pkg_overlay).is_ok());
        assert!(!eval.is_stable(&pkg_overlay));
        assert!(eval.check_license(&pkg_overlay, &BTreeSet::new()).is_ok());

        let pkg_gentoo = PkgMeta {
            repo: Some("gentoo"),
            license: "NVIDIA",
            ..pkg_overlay
        };
        assert!(eval.check_keywords(&pkg_gentoo).is_err());
        let lic_err = eval
            .check_license(&pkg_gentoo, &BTreeSet::new())
            .unwrap_err();
        assert_eq!(lic_err.missing_licenses, vec!["NVIDIA"]);
    }

    #[test]
    fn per_profile_stable_mask_interleaving_and_profile_keywords() {
        let mut base = ProfileNode {
            eapi: "8".into(),
            ..Default::default()
        };
        base.make_defaults.insert("ARCH".into(), "amd64".into());
        base.use_stable_mask.push("py315".into());
        base.package_use_mask
            .push(("dev-lang/python-exec".into(), vec!["-py315".into()]));
        base.package_use_force
            .push(("dev-lang/python-exec".into(), vec!["py315".into()]));
        base.use_stable_mask.push("cuda".into());

        let mut child = ProfileNode {
            eapi: "8".into(),
            ..Default::default()
        };
        child.use_mask.push("-cuda".into());
        child.make_defaults.insert("USE".into(), "cuda".into());
        child
            .package_accept_keywords
            .push(("app-misc/mixin-testing".into(), vec!["~amd64".into()]));

        let mut vars = BTreeMap::new();
        vars.insert("ARCH".into(), "amd64".into());
        vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
        let cfg = PortageConfig {
            vars,
            profiles: vec![base, child],
            ..Default::default()
        };
        let eval = UseEvaluator::new(&cfg);
        let slot: Slot = "0".parse().unwrap();
        let stable_kw = parse_keywords("amd64").unwrap();
        let testing_kw = parse_keywords("~amd64").unwrap();

        let py_cpv: Cpv = "dev-lang/python-exec-2.4".parse().unwrap();
        let py_iuse = parse_iuse("py315 cuda").unwrap();
        let py_pkg = PkgMeta {
            cpv: &py_cpv,
            slot: &slot,
            repo: Some("gentoo"),
            eapi: "8",
            keywords: &stable_kw,
            iuse: &py_iuse,
            restrict: "",
            properties: "",
            license: "",
        };
        let eff = eval.eval_use(&py_pkg);
        assert!(eff.enabled.contains("py315"));
        assert!(eff.enabled.contains("cuda"));

        let mix_cpv: Cpv = "app-misc/mixin-testing-1.0".parse().unwrap();
        let mix_pkg = PkgMeta {
            cpv: &mix_cpv,
            slot: &slot,
            repo: Some("gentoo"),
            eapi: "8",
            keywords: &testing_kw,
            iuse: &[],
            restrict: "",
            properties: "",
            license: "",
        };
        assert!(eval.check_keywords(&mix_pkg).is_ok());
    }

    #[test]
    fn package_use_overrides_package_env_and_process_env_overrides_both() {
        let mut cfg = sample_config();
        cfg.user_package_env
            .push(("dev-libs/demo".into(), vec!["penv.conf".into()]));
        cfg.env_files.insert(
            "penv.conf".into(),
            BTreeMap::from([("USE".into(), "from_penv -override_me".into())]),
        );
        cfg.user_package_use.push((
            "dev-libs/demo".into(),
            vec!["override_me".into(), "-proc_wins".into()],
        ));
        cfg.env_overrides.insert("USE".into(), "proc_wins".into());

        let eval = UseEvaluator::new(&cfg);
        let cpv: Cpv = "dev-libs/demo-1.0".parse().unwrap();
        let slot: Slot = "0".parse().unwrap();
        let kws = parse_keywords("amd64").unwrap();
        let iuse = parse_iuse("from_penv override_me proc_wins").unwrap();
        let pkg = PkgMeta {
            cpv: &cpv,
            slot: &slot,
            repo: Some("gentoo"),
            eapi: "8",
            keywords: &kws,
            iuse: &iuse,
            restrict: "",
            properties: "",
            license: "",
        };
        let eff = eval.eval_use(&pkg);
        assert!(eff.enabled.contains("from_penv"));
        assert!(
            eff.enabled.contains("override_me"),
            "package.use must beat package.env"
        );
        assert!(
            eff.enabled.contains("proc_wins"),
            "process env must beat package.use"
        );
    }

    #[test]
    fn keyword_status_distinguishes_unmasked_missing_testing_and_accepted() {
        let mut cfg = sample_config();
        // Profile `-atom` unmask (like ::gentoo default/linux unmasking libseccomp) must NOT trigger `#`.
        cfg.profiles[0]
            .package_mask
            .push("dev-libs/profile-cleared".into());
        cfg.profiles[0]
            .package_mask
            .push("-dev-libs/profile-cleared".into());
        cfg.user_package_keywords
            .push(("dev-libs/live".into(), vec!["**".into()]));
        cfg.user_package_keywords
            .push(("dev-libs/foreign".into(), vec!["arm64".into()]));

        let eval = UseEvaluator::new(&cfg);
        let slot: Slot = "0".parse().unwrap();
        let kw_stable = parse_keywords("amd64").unwrap();
        let kw_testing = parse_keywords("~amd64").unwrap();
        let kw_foreign = parse_keywords("arm64").unwrap();

        let c_unmasked: Cpv = "dev-libs/demo-9.9".parse().unwrap();
        let p_unmasked = PkgMeta {
            cpv: &c_unmasked,
            slot: &slot,
            repo: Some("overlay"),
            eapi: "8",
            keywords: &kw_testing,
            iuse: &[],
            restrict: "",
            properties: "",
            license: "",
        };
        assert!(eval.was_unmasked(&p_unmasked));
        assert_eq!(eval.keyword_status(&p_unmasked), KeywordStatus::Unmasked);

        let c_testing: Cpv = "dev-libs/demo-2.0".parse().unwrap();
        let p_testing = PkgMeta {
            cpv: &c_testing,
            ..p_unmasked
        };
        assert!(!eval.was_unmasked(&p_testing));
        assert!(eval.is_testing_keyword(&p_testing));
        assert!(!eval.is_missing_keyword(&p_testing));
        assert_eq!(eval.keyword_status(&p_testing), KeywordStatus::Testing);

        let c_live: Cpv = "dev-libs/live-9999".parse().unwrap();
        let p_live = PkgMeta {
            cpv: &c_live,
            keywords: &[],
            ..p_unmasked
        };
        assert!(eval.check_keywords(&p_live).is_ok());
        assert!(eval.is_missing_keyword(&p_live));
        assert_eq!(eval.keyword_status(&p_live), KeywordStatus::MissingKeyword);

        let c_foreign: Cpv = "dev-libs/foreign-1.0".parse().unwrap();
        let p_foreign = PkgMeta {
            cpv: &c_foreign,
            keywords: &kw_foreign,
            ..p_unmasked
        };
        assert!(eval.check_keywords(&p_foreign).is_ok());
        assert!(eval.is_missing_keyword(&p_foreign));
        assert_eq!(
            eval.keyword_status(&p_foreign),
            KeywordStatus::MissingKeyword
        );

        let c_cleared: Cpv = "dev-libs/profile-cleared-1.0".parse().unwrap();
        let p_cleared = PkgMeta {
            cpv: &c_cleared,
            keywords: &kw_stable,
            ..p_unmasked
        };
        assert!(!eval.was_unmasked(&p_cleared));
        assert_eq!(eval.keyword_status(&p_cleared), KeywordStatus::Accepted);
    }

    #[test]
    fn expand_license_group_handles_nested_negations_diamonds_and_cycles() {
        let mut cfg = sample_config();
        cfg.license_groups.insert(
            "COMMON".into(),
            vec!["MIT".into(), "BSD".into(), "DROP".into()],
        );
        cfg.license_groups
            .insert("LEFT".into(), vec!["@COMMON".into(), "Apache-2.0".into()]);
        cfg.license_groups
            .insert("EXCL".into(), vec!["@COMMON".into(), "-BSD".into()]);
        cfg.license_groups
            .insert("NET".into(), vec!["@LEFT".into(), "-@EXCL".into()]);
        cfg.license_groups
            .insert("CYC_A".into(), vec!["@CYC_B".into(), "GPL-3".into()]);
        cfg.license_groups
            .insert("CYC_B".into(), vec!["@CYC_A".into(), "LGPL-2".into()]);

        let eval = UseEvaluator::new(&cfg);
        assert_eq!(eval.global_accept_license(), &["@FREE", "-@EULA"]);

        // @LEFT expands MIT, BSD, DROP, Apache-2.0; -@EXCL negates MIT/BSD/DROP and
        // double-negates -BSD back into +BSD -> {Apache-2.0, BSD}.
        let expected_net: BTreeSet<String> = ["Apache-2.0", "BSD"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(eval.expand_license_group("NET"), expected_net);
        assert_eq!(eval.expand_license_group("@NET"), expected_net);

        let expected_cyc: BTreeSet<String> =
            ["GPL-3", "LGPL-2"].into_iter().map(str::to_owned).collect();
        assert_eq!(eval.expand_license_group("CYC_A"), expected_cyc);
        assert!(eval.expand_license_group("NONEXISTENT").is_empty());
    }

    #[test]
    fn accepted_licenses_for_applies_wildcards_package_license_and_negations() {
        let mut cfg = sample_config();
        cfg.vars
            .insert("ACCEPT_LICENSE".into(), "* -@EULA -GPL-2".into());
        cfg.user_package_license
            .push(("dev-libs/demo".into(), vec!["@EULA".into(), "-MIT".into()]));
        cfg.user_package_license
            .push(("=dev-libs/demo-2.0".into(), vec!["-*".into(), "MIT".into()]));

        let eval = UseEvaluator::new(&cfg);
        let slot: Slot = "0".parse().unwrap();
        let kws = parse_keywords("amd64").unwrap();
        let universe: BTreeSet<String> = ["GPL-2", "MIT", "NVIDIA", "Apache-2.0"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let c1: Cpv = "dev-libs/demo-1.0".parse().unwrap();
        let p1 = PkgMeta {
            cpv: &c1,
            slot: &slot,
            repo: Some("gentoo"),
            eapi: "8",
            keywords: &kws,
            iuse: &[],
            restrict: "",
            properties: "",
            license: "",
        };
        assert_eq!(
            eval.accepted_licenses_for(&p1, &universe),
            BTreeSet::from(["Apache-2.0".into(), "NVIDIA".into()])
        );

        let c2: Cpv = "dev-libs/demo-2.0".parse().unwrap();
        let p2 = PkgMeta { cpv: &c2, ..p1 };
        assert_eq!(
            eval.accepted_licenses_for(&p2, &universe),
            BTreeSet::from(["MIT".into()])
        );
    }
}
