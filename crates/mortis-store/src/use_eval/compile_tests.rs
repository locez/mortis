//! Focused unit tests for `use_eval` compilation:
//! - Cross-cutting #1: in-memory `profiles/updates` (`move` / `slotmove`)
//!   rewriting on `/etc/portage/package.*` and `/etc/portage/profile/package.*`
//! - M14: profile-node EAPI atom validation (`verify_eapi=True`)
//! - Low #1: `USE_ORDER` `"globals"` layer & `<repo>/profiles/make.defaults`
//!   non-USE variables (`FEATURES`, `ALLOW_TEST`, `USE_EXPAND`, `USE_EXPAND_UNPREFIXED`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use mortis_pms::{
    Cpv, IuseEntry, Keyword, PackagePattern, PatternOptions, Slot, parse_iuse, parse_keywords,
};

use super::compile::pattern_valid_for_profile_eapi;
use super::{PkgMeta, UseEvaluator};
use crate::config::{PortageConfig, ProfileNode, RepoConfig, RepoProfileRules, RepoUpdates};

struct TestPkg {
    cpv: Cpv,
    slot: Slot,
    repo: String,
    eapi: String,
    keywords: Vec<Keyword>,
    iuse: Vec<IuseEntry>,
    restrict: String,
    properties: String,
    license: String,
}

impl TestPkg {
    fn new(cpv: &str, slot: &str, repo: &str, keywords: &str, iuse: &str) -> Self {
        Self {
            cpv: cpv.parse().unwrap(),
            slot: slot.parse().unwrap(),
            repo: repo.to_owned(),
            eapi: "8".to_owned(),
            keywords: parse_keywords(keywords).unwrap(),
            iuse: parse_iuse(iuse).unwrap(),
            restrict: String::new(),
            properties: String::new(),
            license: String::new(),
        }
    }

    fn meta(&self) -> PkgMeta<'_> {
        PkgMeta {
            cpv: &self.cpv,
            slot: &self.slot,
            repo: (!self.repo.is_empty()).then_some(self.repo.as_str()),
            eapi: &self.eapi,
            keywords: &self.keywords,
            iuse: &self.iuse,
            restrict: &self.restrict,
            properties: &self.properties,
            license: &self.license,
            build_id: None,
        }
    }
}

fn base_cfg() -> PortageConfig {
    let mut prof = ProfileNode {
        eapi: "8".into(),
        repo: Some("gentoo".into()),
        ..Default::default()
    };
    prof.make_defaults.insert("ARCH".into(), "amd64".into());
    prof.make_defaults
        .insert("ACCEPT_KEYWORDS".into(), "amd64".into());

    let mut vars = BTreeMap::new();
    vars.insert("ARCH".into(), "amd64".into());
    vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    vars.insert("ACCEPT_LICENSE".into(), "@FREE -@EULA".into());
    vars.insert("ACCEPT_PROPERTIES".into(), "* -interactive".into());
    vars.insert("ACCEPT_RESTRICT".into(), "* -fetch".into());

    let mut license_groups = BTreeMap::new();
    license_groups.insert("FREE".into(), vec!["MIT".into()]);
    license_groups.insert("EULA".into(), vec!["NVIDIA".into()]);

    PortageConfig {
        main_repo: "gentoo".into(),
        repos: vec![
            RepoConfig {
                name: "gentoo".into(),
                priority: -1000,
                ..Default::default()
            },
            RepoConfig {
                name: "ovl".into(),
                priority: 50,
                ..Default::default()
            },
        ],
        vars,
        profiles: vec![prof],
        license_groups,
        ..Default::default()
    }
}

#[test]
fn updates_rewrite_user_package_rules_for_chained_moves_and_slotmoves() {
    let mut cfg = base_cfg();
    let gentoo_updates = RepoUpdates {
        entries: RepoUpdates::parse_str(concat!(
            "move dev-libs/old-a dev-libs/mid-b\n",
            "slotmove dev-libs/mid-b 0 2\n",
            "move dev-libs/mid-b dev-libs/new-c\n",
            // Versioned slotmove MUST be ignored for config rules (Portage parity).
            "slotmove >=dev-libs/ver-slot-2.0 0 9\n",
        )),
    };
    cfg.updates = gentoo_updates.clone();
    cfg.repo_updates.insert("gentoo".into(), gentoo_updates);

    // Repo already uses the post-move name in its `package.mask`.
    cfg.repo_rules.push(RepoProfileRules {
        repo: "gentoo".into(),
        package_mask: vec!["dev-libs/new-c:2".into()],
        ..Default::default()
    });

    // User `/etc/portage/package.*` still references pre-move names & old slots.
    cfg.user_package_use
        .push((">=dev-libs/old-a-1.0:0".into(), vec!["foo".into()]));
    cfg.user_package_use
        .push(("dev-libs/ver-slot:0".into(), vec!["bar".into()]));
    cfg.user_package_mask.push("-dev-libs/old-a:0".into());
    cfg.user_package_mask.push("=dev-libs/old-a-9.9".into());
    cfg.user_package_unmask.push("=dev-libs/old-a-9.9".into());
    cfg.user_package_keywords
        .push(("dev-libs/old-a:0".into(), vec!["~amd64".into()]));
    cfg.user_package_license
        .push(("dev-libs/old-a:0".into(), vec!["NVIDIA".into()]));
    cfg.user_package_properties
        .push(("dev-libs/old-a:0".into(), vec!["interactive".into()]));
    cfg.user_package_accept_restrict
        .push(("dev-libs/old-a:0".into(), vec!["fetch".into()]));
    cfg.user_package_env
        .push(("dev-libs/old-a:0".into(), vec!["extra.conf".into()]));
    cfg.env_files.insert(
        "extra.conf".into(),
        BTreeMap::from([("USE".into(), "from_env".into())]),
    );

    let eval = UseEvaluator::new(&cfg);

    let mut pkg = TestPkg::new(
        "dev-libs/new-c-1.5",
        "2/2",
        "gentoo",
        "~amd64",
        "foo from_env",
    );
    pkg.license = "NVIDIA".into();
    pkg.properties = "interactive".into();
    pkg.restrict = "fetch".into();
    let m = pkg.meta();

    let eff = eval.eval_use(&m);
    assert!(eff.enabled.contains("foo"), "package.use move+slotmove");
    assert!(
        eff.enabled.contains("from_env"),
        "package.env move+slotmove"
    );
    assert!(
        eval.check_mask(&m).is_none(),
        "-dev-libs/old-a:0 must rewrite to -dev-libs/new-c:2 and cancel repo mask"
    );
    assert!(eval.check_keywords(&m).is_ok(), "package.accept_keywords");
    assert!(
        eval.check_license(&m, &eff.enabled).is_ok(),
        "package.license"
    );
    assert!(
        eval.check_properties(&m, &eff.enabled).is_ok(),
        "package.properties"
    );
    assert!(
        eval.check_restrict(&m, &eff.enabled).is_ok(),
        "package.accept_restrict"
    );

    // Mask + unmask on moved `=dev-libs/old-a-9.9` both translate to `=dev-libs/new-c-9.9`.
    let pkg99 = TestPkg::new("dev-libs/new-c-9.9", "2", "gentoo", "~amd64", "");
    assert!(eval.check_mask(&pkg99.meta()).is_none());
    assert!(eval.was_unmasked(&pkg99.meta()));

    // Versioned `slotmove >=dev-libs/ver-slot-2.0 0 9` must NOT rewrite `:0` to `:9`.
    let vs0 = TestPkg::new("dev-libs/ver-slot-2.5", "0", "gentoo", "amd64", "bar");
    let vs9 = TestPkg::new("dev-libs/ver-slot-2.5", "9", "gentoo", "amd64", "bar");
    assert!(eval.eval_use(&vs0.meta()).enabled.contains("bar"));
    assert!(!eval.eval_use(&vs9.meta()).enabled.contains("bar"));
}

#[test]
fn updates_respect_repo_scoping_and_user_profile_vs_repo_profile() {
    let mut cfg = base_cfg();
    let gentoo_upd = RepoUpdates {
        entries: RepoUpdates::parse_str("move dev-libs/moved-old dev-libs/moved-new\n"),
    };
    cfg.updates = gentoo_upd.clone();
    cfg.repo_updates.insert("gentoo".into(), gentoo_upd);

    // Repo profile rule MUST NOT be rewritten.
    cfg.profiles[0]
        .package_use_force
        .push(("dev-libs/moved-old".into(), vec!["repo_prof_only".into()]));

    // `/etc/portage/profile` WITHOUT explicit `eapi` (`user_config = true`) MUST be rewritten.
    let mut user_prof = ProfileNode {
        user_config: true,
        ..Default::default()
    };
    user_prof.package_use_mask.push((
        "dev-libs/moved-old".into(),
        vec!["masked_by_user_prof".into()],
    ));
    user_prof
        .package_accept_keywords
        .push(("dev-libs/moved-old".into(), vec!["~amd64".into()]));
    cfg.profiles.push(user_prof);

    // `/etc/portage/profile` WITH explicit `eapi` (`is_user_profile = true`,
    // `user_config = false`) MUST also be rewritten even with a sanitized path.
    let mut user_prof_eapi = ProfileNode {
        path: PathBuf::from("/profiles/2"),
        eapi: "8".into(),
        is_user_profile: true,
        user_config: false,
        ..Default::default()
    };
    user_prof_eapi.package_use.push((
        "dev-libs/moved-old".into(),
        vec!["from_eapi_user_prof".into()],
    ));
    cfg.profiles.push(user_prof_eapi);

    // Repo-qualified user rules: `::gentoo` rewrites, `::ovl` (no updates, no gentoo master) stays!
    cfg.user_package_use
        .push(("dev-libs/moved-old::gentoo".into(), vec!["g_flag".into()]));
    cfg.user_package_use
        .push(("dev-libs/moved-old::ovl".into(), vec!["o_flag".into()]));
    // Wildcards stay untouched.
    cfg.user_package_use
        .push(("dev-libs/moved-*".into(), vec!["wild_flag".into()]));

    let eval = UseEvaluator::new(&cfg);

    let pkg_new_g = TestPkg::new(
        "dev-libs/moved-new-1.0",
        "0",
        "gentoo",
        "~amd64",
        "repo_prof_only +masked_by_user_prof from_eapi_user_prof g_flag o_flag wild_flag",
    );
    let eff_g = eval.eval_use(&pkg_new_g.meta());
    assert!(
        !eff_g.enabled.contains("repo_prof_only"),
        "repo profile must not rewrite"
    );
    assert!(
        !eff_g.enabled.contains("masked_by_user_prof"),
        "/etc/portage/profile package.use.mask must rewrite"
    );
    assert!(
        eff_g.enabled.contains("from_eapi_user_prof"),
        "/etc/portage/profile with explicit eapi must rewrite"
    );
    assert!(eff_g.enabled.contains("g_flag"));
    assert!(
        !eff_g.enabled.contains("o_flag"),
        "unrelated ::ovl rule must not rewrite to moved-new"
    );
    assert!(eff_g.enabled.contains("wild_flag"));
    assert!(eval.check_keywords(&pkg_new_g.meta()).is_ok());

    // Unmoved `dev-libs/moved-old::ovl` still matches `dev-libs/moved-old::ovl`.
    let pkg_old_o = TestPkg::new(
        "dev-libs/moved-old-1.0",
        "0",
        "ovl",
        "amd64",
        "o_flag g_flag",
    );
    let eff_o = eval.eval_use(&pkg_old_o.meta());
    assert!(eff_o.enabled.contains("o_flag"));
    assert!(!eff_o.enabled.contains("g_flag"));
}

#[test]
fn profile_eapi_atom_validation_matches_portage_verify_eapi() {
    let opts = PatternOptions {
        allow_wildcard: false,
        allow_repo: true,
        allow_use: true,
        allow_build_id: true,
        allow_versioned_wildcard: false,
    };
    let check = |atom: &str, eapi: Option<&str>| {
        let pat = PackagePattern::parse_with_options(atom, opts).unwrap();
        pattern_valid_for_profile_eapi(&pat, eapi)
    };

    // Plain atom valid in every EAPI.
    for e in [
        None,
        Some(""),
        Some("0"),
        Some("1"),
        Some("2"),
        Some("4"),
        Some("5"),
        Some("8"),
    ] {
        assert!(check("cat/pkg", e), "plain atom for {e:?}");
    }
    // `:slot` requires EAPI >= 1.
    assert!(!check("cat/pkg:0", Some("0")));
    assert!(check("cat/pkg:0", Some("1")));
    assert!(check("cat/pkg:0", None));
    // Sub-slots and slot operators require EAPI >= 5.
    for atom in [
        "cat/pkg:0/1",
        "cat/pkg:=",
        "cat/pkg:0=",
        "cat/pkg:*",
        "cat/pkg:0/1=",
    ] {
        for e in ["0", "1", "2", "3", "4"] {
            assert!(!check(atom, Some(e)), "{atom} must fail in EAPI {e}");
        }
        assert!(check(atom, Some("5")), "{atom} must pass in EAPI 5");
        assert!(check(atom, None), "{atom} must pass for EAPI None");
    }
    // `[use]` requires EAPI >= 2; `(+)`/`(-)` defaults require EAPI >= 4.
    assert!(!check("cat/pkg[foo]", Some("0")));
    assert!(!check("cat/pkg[foo]", Some("1")));
    assert!(check("cat/pkg[foo]", Some("2")));
    assert!(!check("cat/pkg[foo(+)]", Some("2")));
    assert!(!check("cat/pkg[foo(-)]", Some("3")));
    assert!(check("cat/pkg[foo(+)]", Some("4")));
    assert!(check("cat/pkg[foo(-)]", Some("5")));

    // End-to-end profile compilation: EAPI 0 ignores `:0` in `package.mask`/`package.use`
    // and EAPI 4 ignores `:0/1` / `:=` in `package.use.force` & `package.accept_keywords`,
    // while `package.license` stays EAPI-exempt (`LicenseManager.py:42`).
    let mut cfg = base_cfg();
    let mut p0 = ProfileNode {
        eapi: "0".into(),
        repo: Some("gentoo".into()),
        ..Default::default()
    };
    p0.package_mask.push("dev-libs/a:0".into());
    p0.package_mask.push("dev-libs/b[foo]".into());
    p0.package_use
        .push(("dev-libs/a:0".into(), vec!["u0".into()]));

    let mut p4 = ProfileNode {
        eapi: "4".into(),
        repo: Some("gentoo".into()),
        ..Default::default()
    };
    p4.package_mask.push("dev-libs/c[foo(+)]".into());
    p4.package_use_force
        .push(("dev-libs/a:0/1".into(), vec!["u4sub".into()]));
    p4.package_use_force
        .push(("dev-libs/a:0".into(), vec!["u4slot".into()]));
    p4.package_accept_keywords
        .push(("dev-libs/a:=".into(), vec!["~amd64".into()]));
    p4.package_license
        .push(("dev-libs/a:0/1".into(), vec!["NVIDIA".into()]));

    cfg.profiles.push(p0);
    cfg.profiles.push(p4);

    let eval = UseEvaluator::new(&cfg);
    let mut pa = TestPkg::new(
        "dev-libs/a-1.0",
        "0/1",
        "gentoo",
        "~amd64",
        "u0 u4sub u4slot",
    );
    pa.license = "NVIDIA".into();
    let eff_a = eval.eval_use(&pa.meta());
    assert!(
        eval.check_mask(&pa.meta()).is_none(),
        "EAPI 0 must ignore :0 mask"
    );
    assert!(
        !eff_a.enabled.contains("u0"),
        "EAPI 0 must ignore :0 package.use"
    );
    assert!(
        !eff_a.enabled.contains("u4sub"),
        "EAPI 4 must ignore :0/1 package.use.force"
    );
    assert!(eff_a.enabled.contains("u4slot"), "EAPI 4 allows plain :0");
    assert!(
        eval.check_keywords(&pa.meta()).is_err(),
        "EAPI 4 must ignore := package.accept_keywords"
    );
    assert!(
        eval.check_license(&pa.meta(), &eff_a.enabled).is_ok(),
        "profile package.license uses verify_eapi=False"
    );

    let pb = TestPkg::new("dev-libs/b-1.0", "0", "gentoo", "amd64", "foo");
    assert!(
        eval.check_mask(&pb.meta()).is_none(),
        "EAPI 0 must ignore [foo] mask"
    );
    let pc = TestPkg::new("dev-libs/c-1.0", "0", "gentoo", "amd64", "foo");
    assert!(
        eval.check_mask(&pc.meta()).is_some(),
        "EAPI 4 allows [foo(+)] mask"
    );
}

#[test]
fn use_order_globals_and_repo_make_defaults_non_use_vars() {
    // 1. `USE_ORDER` containing `"globals"` applies `make.globals` `USE` at that layer;
    //    default `USE_ORDER` (omitting `"globals"`) ignores `make.globals` `USE`.
    let mut cfg = base_cfg();
    cfg.make_globals
        .insert("USE".into(), "from_globals overridden".into());
    cfg.make_conf.insert("USE".into(), "-overridden".into());

    let pkg = TestPkg::new(
        "dev-libs/g-1.0",
        "0",
        "gentoo",
        "amd64",
        "from_globals overridden",
    );
    let default_eff = UseEvaluator::new(&cfg).eval_use(&pkg.meta());
    assert!(!default_eff.enabled.contains("from_globals"));

    cfg.vars.insert(
        "USE_ORDER".into(),
        "env:pkg:conf:defaults:pkginternal:features:repo:globals".into(),
    );
    let globals_eff = UseEvaluator::new(&cfg).eval_use(&pkg.meta());
    assert!(globals_eff.enabled.contains("from_globals"));
    assert!(
        !globals_eff.enabled.contains("overridden"),
        "conf layer must override lower-precedence globals layer"
    );

    // 2. `<repo>/profiles/make.defaults` non-USE vars (`FEATURES="test"`, `ALLOW_TEST`,
    //    `USE_EXPAND`, `USE_EXPAND_UNPREFIXED`) apply to the repo and its direct-master
    //    children, while `make.conf` `FEATURES="-test"` overrides repo `FEATURES="test"`.
    let mut rcfg = base_cfg();
    rcfg.repos[1].masters = vec!["gentoo".into()];
    rcfg.repo_rules.push(RepoProfileRules {
        repo: "gentoo".into(),
        make_defaults: BTreeMap::from([
            ("FEATURES".into(), "test".into()),
            ("ALLOW_TEST".into(), "network".into()),
            ("USE_EXPAND".into(), "MY_EXP".into()),
            ("MY_EXP".into(), "foo".into()),
            ("USE_EXPAND_UNPREFIXED".into(), "MY_UNP".into()),
            ("MY_UNP".into(), "unp_flag".into()),
        ]),
        ..Default::default()
    });

    let eval_repo = UseEvaluator::new(&rcfg);
    let mut rpkg = TestPkg::new(
        "dev-libs/r-1.0",
        "0",
        "ovl",
        "amd64",
        "test my_exp_foo unp_flag",
    );
    rpkg.restrict = "test".into();
    rpkg.properties = "test_network".into();
    let rm = rpkg.meta();
    assert!(eval_repo.pkg_features(&rm).contains("test"));
    let reff = eval_repo.eval_use(&rm);
    assert_eq!(
        reff.enabled,
        BTreeSet::from([
            "my_exp_foo".to_owned(),
            "test".to_owned(),
            "unp_flag".to_owned(),
        ])
    );

    // `make.conf` `FEATURES="-test"` overrides `<repo>/profiles/make.defaults` `FEATURES="test"`.
    rcfg.make_conf.insert("FEATURES".into(), "-test".into());
    let eval_override = UseEvaluator::new(&rcfg);
    assert!(!eval_override.pkg_features(&rm).contains("test"));
    assert!(!eval_override.eval_use(&rm).enabled.contains("test"));
    assert!(eval_override.eval_use(&rm).enabled.contains("my_exp_foo"));
}

#[test]
fn repo_profile_eapi_atom_validation_ignores_higher_eapi_atoms() {
    let mut cfg = base_cfg();
    cfg.repos.push(RepoConfig {
        name: "eapi4".into(),
        priority: 10,
        ..Default::default()
    });
    cfg.repos.push(RepoConfig {
        name: "eapi5".into(),
        priority: 20,
        ..Default::default()
    });

    // EAPI 0 repo: `:slot` and `[use]` in `profiles/package.mask` and
    // `profiles/package.use` MUST be ignored, while plain atoms still apply.
    cfg.repo_rules.push(RepoProfileRules {
        repo: "gentoo".into(),
        eapi: "0".into(),
        package_mask: vec![
            "dev-libs/slot-only:0".into(),
            "dev-libs/use-only[foo]".into(),
            "dev-libs/plain-masked".into(),
        ],
        package_use: vec![
            ("dev-libs/slot-only:0".into(), vec!["u0".into()]),
            ("dev-libs/plain-masked".into(), vec!["uplain".into()]),
        ],
        ..Default::default()
    });

    // EAPI 4 repo: plain `:slot` and `[use(+)]` apply; sub-slots / `:=` are ignored.
    cfg.repo_rules.push(RepoProfileRules {
        repo: "eapi4".into(),
        eapi: "4".into(),
        package_mask: vec![
            "dev-libs/subslot-a:0/1".into(),
            "dev-libs/slot-ok:0".into(),
            "dev-libs/use-def[foo(+)]".into(),
        ],
        package_use_force: vec![
            ("dev-libs/subslot-a:=".into(), vec!["fsub".into()]),
            ("dev-libs/subslot-a:0".into(), vec!["fslot".into()]),
        ],
        ..Default::default()
    });

    // EAPI 5 repo: sub-slots and slot operators apply.
    cfg.repo_rules.push(RepoProfileRules {
        repo: "eapi5".into(),
        eapi: "5".into(),
        package_mask: vec!["dev-libs/subslot-a:0/1".into()],
        ..Default::default()
    });

    let eval = UseEvaluator::new(&cfg);

    let g_slot = TestPkg::new("dev-libs/slot-only-1.0", "0", "gentoo", "amd64", "u0");
    assert!(
        eval.check_mask(&g_slot.meta()).is_none(),
        "EAPI 0 repo profiles/package.mask must ignore :slot"
    );
    assert!(
        !eval.eval_use(&g_slot.meta()).enabled.contains("u0"),
        "EAPI 0 repo profiles/package.use must ignore :slot"
    );

    let g_use = TestPkg::new("dev-libs/use-only-1.0", "0", "gentoo", "amd64", "foo");
    assert!(
        eval.check_mask(&g_use.meta()).is_none(),
        "EAPI 0 repo profiles/package.mask must ignore [use]"
    );

    let g_plain = TestPkg::new(
        "dev-libs/plain-masked-1.0",
        "0",
        "gentoo",
        "amd64",
        "uplain",
    );
    assert!(eval.check_mask(&g_plain.meta()).is_some());
    assert!(eval.eval_use(&g_plain.meta()).enabled.contains("uplain"));

    let e4_sub = TestPkg::new(
        "dev-libs/subslot-a-1.0",
        "0/1",
        "eapi4",
        "amd64",
        "fsub fslot",
    );
    assert!(
        eval.check_mask(&e4_sub.meta()).is_none(),
        "EAPI 4 repo profiles/package.mask must ignore :0/1"
    );
    let e4_eff = eval.eval_use(&e4_sub.meta());
    assert!(
        !e4_eff.enabled.contains("fsub"),
        "EAPI 4 repo profiles/package.use.force must ignore :="
    );
    assert!(e4_eff.enabled.contains("fslot"), "EAPI 4 allows plain :0");

    let e4_slot = TestPkg::new("dev-libs/slot-ok-1.0", "0", "eapi4", "amd64", "");
    assert!(eval.check_mask(&e4_slot.meta()).is_some());
    let e4_def = TestPkg::new("dev-libs/use-def-1.0", "0", "eapi4", "amd64", "foo");
    assert!(eval.check_mask(&e4_def.meta()).is_some());

    let e5_sub = TestPkg::new("dev-libs/subslot-a-1.0", "0/1", "eapi5", "amd64", "");
    assert!(
        eval.check_mask(&e5_sub.meta()).is_some(),
        "EAPI 5 repo profiles/package.mask allows :0/1"
    );
}

#[test]
fn eapi_pre5_iuse_implicit_matches_portage_oracle_and_excludes_eapi5_nonhidden_and_test() {
    let mut cfg = base_cfg();
    cfg.vars
        .insert("PORTAGE_ARCHLIST".into(), "amd64 arm64 riscv".into());
    cfg.vars
        .insert("USE_EXPAND".into(), "VIDEO_CARDS ELIBC KERNEL".into());
    cfg.vars
        .insert("USE_EXPAND_HIDDEN".into(), "ELIBC KERNEL".into());
    cfg.vars
        .insert("USE_EXPAND_IMPLICIT".into(), "ABI_X86".into());
    cfg.vars
        .insert("USE_EXPAND_VALUES_ELIBC".into(), "glibc musl".into());
    cfg.vars
        .insert("USE_EXPAND_VALUES_ABI_X86".into(), "32 64".into());
    cfg.vars
        .insert("IUSE_IMPLICIT".into(), "abi_x86_64 eapi5_only".into());
    cfg.vars.insert("VIDEO_CARDS".into(), "amdgpu".into());
    cfg.vars.insert("KERNEL".into(), "linux".into());

    cfg.profiles[0]
        .use_force
        .extend(["forced_keep".into(), "forced_drop".into()]);
    cfg.profiles[0]
        .use_mask
        .extend(["masked_keep".into(), "masked_drop".into()]);
    cfg.profiles.push(ProfileNode {
        eapi: "8".into(),
        use_force: vec!["-forced_drop".into()],
        use_mask: vec!["-masked_drop".into()],
        ..Default::default()
    });

    let eval = UseEvaluator::new(&cfg);
    let pre5 = eval.eapi_pre5_iuse_implicit();

    for expected in [
        "amd64",
        "arm64",
        "riscv",
        "elibc_glibc",
        "elibc_musl",
        "kernel_linux",
        "forced_keep",
        "masked_keep",
        "build",
        "bootstrap",
    ] {
        assert!(
            pre5.contains(expected),
            "expected {expected:?} in eapi_pre5_iuse_implicit: {pre5:?}"
        );
        assert!(eval.is_eapi_pre5_iuse_implicit(expected));
    }

    // Arbitrary `USE_EXPAND_HIDDEN` prefix (`<var>_*`) matches predicate even if not in VALUES.
    assert!(eval.is_eapi_pre5_iuse_implicit("elibc_uclibc"));
    assert!(eval.is_eapi_pre5_iuse_implicit("kernel_FreeBSD"));

    // Cancelled force/mask, EAPI 5+ IUSE_IMPLICIT, non-hidden USE_EXPAND, and `"test"` MUST NOT match.
    for excluded in [
        "forced_drop",
        "masked_drop",
        "abi_x86_64",
        "eapi5_only",
        "video_cards_amdgpu",
        "test",
    ] {
        assert!(
            !pre5.contains(excluded),
            "{excluded:?} must NOT be in eapi_pre5_iuse_implicit"
        );
        assert!(
            !eval.is_eapi_pre5_iuse_implicit(excluded),
            "{excluded:?} must NOT match is_eapi_pre5_iuse_implicit"
        );
    }
}
