//! Unit tests for `use_eval::visibility`: USE evaluation order, masks,
//! `ACCEPT_KEYWORDS` + `check_keywords_with_extra_rule`, keyword badges, and
//! `ACCEPT_LICENSE` / `license_groups`.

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
        build_id: None,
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
        build_id: None,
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
        build_id: None,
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
        build_id: None,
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
        build_id: None,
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
        build_id: None,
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
fn check_keywords_with_extra_rule_honors_profile_defaults_and_env_override() {
    let mut cfg = sample_config();
    cfg.user_package_keywords.clear();
    cfg.profiles[0]
        .make_defaults
        .insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    // Profile `package.keywords` strips `amd64` and leaves `~amd64` on `dev-libs/prof-kw`.
    cfg.profiles[0].package_keywords.push((
        "dev-libs/prof-kw".into(),
        vec!["-amd64".into(), "~amd64".into()],
    ));

    let eval = UseEvaluator::new(&cfg);
    let slot: Slot = "0".parse().unwrap();
    let kw_testing = parse_keywords("~amd64").unwrap();
    let kw_arm64 = parse_keywords("~arm64").unwrap();
    let kw_stable = parse_keywords("amd64").unwrap();
    let kw_minus_star = parse_keywords("-* ~amd64").unwrap();

    let cpv_test: Cpv = "dev-libs/test-1.0".parse().unwrap();
    let pkg_testing = PkgMeta {
        cpv: &cpv_test,
        slot: &slot,
        repo: Some("gentoo"),
        eapi: "8",
        keywords: &kw_testing,
        iuse: &[],
        restrict: "",
        properties: "",
        license: "",
        build_id: None,
    };
    assert!(eval.check_keywords(&pkg_testing).is_err());
    assert!(
        eval.check_keywords_with_extra_rule(&pkg_testing, &["~amd64"])
            .is_ok()
    );
    // Bare rule (`&[]`) expands from profile defaults (`~amd64`).
    assert!(
        eval.check_keywords_with_extra_rule(&pkg_testing, &[])
            .is_ok()
    );

    let pkg_arm64 = PkgMeta {
        keywords: &kw_arm64,
        ..pkg_testing
    };
    assert!(
        eval.check_keywords_with_extra_rule(&pkg_arm64, &[])
            .is_err()
    );

    let pkg_live = PkgMeta {
        keywords: &[],
        ..pkg_testing
    };
    assert!(
        eval.check_keywords_with_extra_rule(&pkg_live, &["~amd64"])
            .is_err()
    );
    assert!(
        eval.check_keywords_with_extra_rule(&pkg_live, &["**"])
            .is_ok()
    );

    // `-*` in ebuild KEYWORDS is stripped before matching.
    let pkg_ms = PkgMeta {
        keywords: &kw_minus_star,
        ..pkg_testing
    };
    assert!(
        eval.check_keywords_with_extra_rule(&pkg_ms, &["~amd64"])
            .is_ok()
    );

    // Profile `package.keywords` adjustment is honored identically to `check_keywords`.
    let cpv_prof: Cpv = "dev-libs/prof-kw-1.0".parse().unwrap();
    let pkg_prof = PkgMeta {
        cpv: &cpv_prof,
        keywords: &kw_stable,
        ..pkg_testing
    };
    assert!(eval.check_keywords(&pkg_prof).is_err());
    assert!(
        eval.check_keywords_with_extra_rule(&pkg_prof, &["~amd64"])
            .is_ok()
    );

    // Process env `ACCEPT_KEYWORDS="-~amd64"` overrides even an extra user rule.
    cfg.env_overrides
        .insert("ACCEPT_KEYWORDS".into(), "-~amd64".into());
    let eval_env = UseEvaluator::new(&cfg);
    assert!(
        eval_env
            .check_keywords_with_extra_rule(&pkg_testing, &["~amd64"])
            .is_err()
    );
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

    // Per Portage `LicenseManager.py:100-107`, any `-`-prefixed element inside
    // `license_groups` (`-BSD` in `EXCL` and `-@EXCL` in `NET`) is skipped as
    // invalid, so `@NET` expands `@LEFT` = {Apache-2.0, BSD, DROP, MIT}.
    let expected_net: BTreeSet<String> = ["Apache-2.0", "BSD", "DROP", "MIT"]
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
        build_id: None,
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
