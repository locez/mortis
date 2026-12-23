//! Package visibility checks: `package.mask`/`unmask`, `ACCEPT_KEYWORDS` +
//! `is_stable`, `ACCEPT_LICENSE` + `license_groups`, and `REQUIRED_USE`.

use std::collections::BTreeSet;

use mortis_pms::{RequiredUseExpr, parse_license};

use super::rules::{collect_license_names, eval_license_expr, missing_keywords};
use super::{
    KeywordMismatch, LicenseMismatch, MaskInfo, PkgMeta, RequiredUseFailure, UseEvaluator,
};

impl UseEvaluator {
    /// Returns `Some(MaskInfo)` if `pkg` is masked by `package.mask` (repo,
    /// profile, or user) and not cancelled by `-atom` / `package.unmask`.
    pub fn check_mask(&self, pkg: &PkgMeta<'_>) -> Option<MaskInfo> {
        if !self.user_package_unmask.matches(pkg).is_empty() {
            return None;
        }
        if let Some(atom) = self.user_package_mask.matches(pkg).into_iter().last() {
            return Some(MaskInfo { atom: atom.clone() });
        }
        let mut active: Option<String> = None;
        for rt in self.repo_chain(pkg.repo) {
            for entry in rt.package_mask.matches(pkg) {
                active = (!entry.negated).then(|| entry.raw.clone());
            }
            if !rt.package_unmask.matches(pkg).is_empty() {
                active = None;
            }
        }
        for entry in self.profile_package_mask.matches(pkg) {
            active = (!entry.negated).then(|| entry.raw.clone());
        }
        active.map(|atom| MaskInfo { atom })
    }

    /// Checks whether `pkg`'s `KEYWORDS` are accepted by `ACCEPT_KEYWORDS` +
    /// `/etc/portage/package.accept_keywords`.
    pub fn check_keywords(&self, pkg: &PkgMeta<'_>) -> Result<(), KeywordMismatch> {
        let pgroups = self.accepted_keywords_for(pkg);
        let mygroups: Vec<String> = pkg.keywords.iter().map(ToString::to_string).collect();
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
        let mygroups: Vec<String> = pkg.keywords.iter().map(ToString::to_string).collect();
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
            return Ok(());
        };
        let mut all_licenses = BTreeSet::new();
        collect_license_names(&expr, &mut all_licenses);

        let mut tokens = self.global_accept_license.clone();
        for rule in self.user_package_license.matches(pkg) {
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

        let mut missing = Vec::new();
        eval_license_expr(&expr, enabled_use, &accepted, &mut missing);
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
        let mut all = self.global_accept_keywords.clone();
        let defaults: Vec<String> = self
            .global_accept_keywords
            .iter()
            .filter(|k| !k.starts_with('~') && !k.starts_with('-'))
            .map(|k| format!("~{k}"))
            .collect();
        for kws in self
            .profile_package_keywords
            .matches(pkg)
            .into_iter()
            .chain(self.user_package_keywords.matches(pkg))
        {
            if kws.is_empty() {
                all.extend(defaults.iter().cloned());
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
}
