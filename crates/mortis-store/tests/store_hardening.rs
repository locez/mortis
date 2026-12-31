//! Integration regression tests for Stage 1 hardening fixes across
//! `UseEvaluator` precedence, mask/license/keyword visibility, overlay
//! `_eclasses_` cache freshness, snapshot invalidation & permissions, and
//! `EPREFIX` end-to-end loading.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::TempRoot;
use mortis_pms::{Cpv, Slot, parse_iuse, parse_keywords, parse_required_use};
use mortis_store::cache::{load_repo_pkgs_for_vdb, load_repos, warm_repo_snapshot};
use mortis_store::config::{
    BinrepoConfig, LoadOptions, PortageConfig, ProfileNode, RepoConfig, RepoProfileRules,
};
use mortis_store::digest::HashAlgo;
use mortis_store::packages::{edb_binhost_packages_path, load_binpkgs};
use mortis_store::sys::safe_fs::is_effective_root;
use mortis_store::use_eval::{PkgMeta, UseEvaluator};

fn make_pkg<'a>(
    cpv: &'a Cpv,
    slot: &'a Slot,
    repo: Option<&'a str>,
    keywords: &'a [mortis_pms::Keyword],
    iuse: &'a [mortis_pms::IuseEntry],
    license: &'a str,
) -> PkgMeta<'a> {
    PkgMeta {
        cpv,
        slot,
        repo,
        eapi: "8",
        keywords,
        iuse,
        restrict: "",
        properties: "",
        license,
        build_id: None,
    }
}

fn base_profile() -> ProfileNode {
    let mut p = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    p.make_defaults.insert("ARCH".into(), "amd64".into());
    p.make_defaults.insert(
        "USE_EXPAND".into(),
        "PYTHON_SINGLE_TARGET PYTHON_TARGETS VIDEO_CARDS ABI_X86".into(),
    );
    p.make_defaults
        .insert("USE_EXPAND_IMPLICIT".into(), "ARCH ABI_X86".into());
    p.make_defaults
        .insert("USE_EXPAND_UNPREFIXED".into(), "ARCH".into());
    p.make_defaults
        .insert("USE_EXPAND_VALUES_ARCH".into(), "amd64".into());
    p.make_defaults
        .insert("USE_EXPAND_VALUES_ABI_X86".into(), "32 64 x32".into());
    p
}

fn eval_flags(cfg: &PortageConfig, cpv_str: &str, iuse_str: &str) -> BTreeSet<String> {
    let eval = UseEvaluator::new(cfg);
    let cpv: Cpv = cpv_str.parse().unwrap();
    let slot: Slot = "0".parse().unwrap();
    let kws = parse_keywords("amd64").unwrap();
    let iuse = parse_iuse(iuse_str).unwrap();
    let pkg = make_pkg(&cpv, &slot, Some("gentoo"), &kws, &iuse, "MIT");
    eval.eval_use(&pkg).enabled
}

#[test]
fn use_eval_make_defaults_incremental_and_multilib_package_use() {
    // 1. Parent + child `make.defaults` USE_EXPAND is incremental (Portage config.py:2822-2860).
    let mut p0 = base_profile();
    p0.make_defaults
        .insert("PYTHON_SINGLE_TARGET".into(), "python3_12".into());
    // 5. Same `make.defaults`: USE_EXPAND runs BEFORE USE, so USE="-video_cards_amdgpu" wins.
    p0.make_defaults
        .insert("VIDEO_CARDS".into(), "amdgpu".into());
    p0.make_defaults
        .insert("USE".into(), "-video_cards_amdgpu".into());
    // 3. `profiles/features/multilib/package.use` sets abi_x86_32 + abi_x86_64 for libxcrypt.
    p0.package_use.push((
        "sys-libs/libxcrypt".into(),
        vec!["abi_x86_32".into(), "abi_x86_64".into()],
    ));
    p0.package_use.push((
        "virtual/libcrypt".into(),
        vec!["abi_x86_32".into(), "abi_x86_64".into()],
    ));
    p0.package_use.push((
        "dev-libs/demo".into(),
        vec![
            "from_parent_pkguse".into(),
            "overridden_by_conf".into(),
            "overridden_by_penv".into(),
        ],
    ));

    let mut child = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    child
        .make_defaults
        .insert("PYTHON_SINGLE_TARGET".into(), "python3_13".into());
    // Child `make.defaults` `ABI_X86="64"` MUST NOT wipe parent `package.use` `abi_x86_32`!
    child.make_defaults.insert("ABI_X86".into(), "64".into());
    child
        .make_defaults
        .insert("USE".into(), "-from_parent_pkguse".into());

    let mut vars = p0.make_defaults.clone();
    vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());

    let cfg = PortageConfig {
        vars: vars.clone(),
        make_conf: BTreeMap::from([("USE".into(), "-overridden_by_conf".into())]),
        profiles: vec![p0.clone(), child],
        user_package_env: vec![("dev-libs/demo".into(), vec!["neg.conf".into()])],
        env_files: BTreeMap::from([(
            "neg.conf".into(),
            BTreeMap::from([("USE".into(), "-overridden_by_penv".into())]),
        )]),
        ..Default::default()
    };

    let demo_iuse = "python_single_target_python3_12 python_single_target_python3_13 \
        video_cards_amdgpu from_parent_pkguse overridden_by_conf overridden_by_penv";
    let eff = eval_flags(&cfg, "dev-libs/demo-1.0", demo_iuse);
    // Case 1: incremental across parent + child `make.defaults`.
    assert!(eff.contains("python_single_target_python3_12"));
    assert!(eff.contains("python_single_target_python3_13"));
    // Case 5: `make.defaults` USE overrides same-file `make.defaults` USE_EXPAND.
    assert!(!eff.contains("video_cards_amdgpu"));
    // Profile `package.use` interleaved in `"defaults"`, overridden by child/conf/penv.
    assert!(!eff.contains("from_parent_pkguse"));
    assert!(!eff.contains("overridden_by_conf"));
    assert!(!eff.contains("overridden_by_penv"));

    // Case 3: `features/multilib/package.use` + child `make.defaults` `ABI_X86="64"`.
    for cpv in ["sys-libs/libxcrypt-4.5.2-r1", "virtual/libcrypt-2-r1"] {
        let abis = eval_flags(&cfg, cpv, "abi_x86_32 abi_x86_64");
        assert!(abis.contains("abi_x86_32"), "{cpv} lost abi_x86_32");
        assert!(abis.contains("abi_x86_64"), "{cpv} lost abi_x86_64");
    }

    // Case 4: `make.conf` `ABI_X86="64"` IS non-incremental and wipes `abi_x86_32`.
    let mut cfg_conf_abi = cfg.clone();
    cfg_conf_abi.make_conf.insert("ABI_X86".into(), "64".into());
    let conf_abis = eval_flags(
        &cfg_conf_abi,
        "sys-libs/libxcrypt-4.5.2-r1",
        "abi_x86_32 abi_x86_64",
    );
    assert!(!conf_abis.contains("abi_x86_32"));
    assert!(conf_abis.contains("abi_x86_64"));

    // Case 2: child `make.defaults` `-python3_12` or `-*` clears parent `PYTHON_SINGLE_TARGET`.
    let req = parse_required_use(
        "^^ ( python_single_target_python3_12 python_single_target_python3_13 )",
    )
    .unwrap();
    for child_val in ["-python3_12 python3_13", "-* python3_13"] {
        let mut neg_child = ProfileNode {
            eapi: "8".into(),
            ..Default::default()
        };
        neg_child
            .make_defaults
            .insert("PYTHON_SINGLE_TARGET".into(), child_val.into());
        let neg_cfg = PortageConfig {
            vars: vars.clone(),
            profiles: vec![p0.clone(), neg_child],
            ..Default::default()
        };
        let flags = eval_flags(
            &neg_cfg,
            "dev-libs/demo-1.0",
            "python_single_target_python3_12 python_single_target_python3_13",
        );
        assert!(!flags.contains("python_single_target_python3_12"));
        assert!(flags.contains("python_single_target_python3_13"));
        assert!(
            UseEvaluator::new(&neg_cfg)
                .check_required_use("8", &req, "", &flags)
                .is_ok()
        );
    }
}

#[test]
fn use_eval_conf_pkg_env_use_expand_order_and_stacking() {
    let mut p0 = base_profile();
    p0.make_defaults
        .insert("VIDEO_CARDS".into(), "nouveau".into());
    let mut vars = p0.make_defaults.clone();
    vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());

    // Cases 6 & 7: in `make.conf`, USE runs BEFORE non-incremental USE_EXPAND.
    let conf_cfg = PortageConfig {
        vars: vars.clone(),
        make_conf: BTreeMap::from([
            ("VIDEO_CARDS".into(), "amdgpu".into()),
            ("PYTHON_TARGETS".into(), "python3_13".into()),
            (
                "USE".into(),
                "-video_cards_amdgpu python_targets_python3_14".into(),
            ),
        ]),
        profiles: vec![p0.clone()],
        user_package_use: vec![(
            "dev-libs/demo".into(),
            vec!["abi_x86_*".into(), "-abi_x86_32".into()],
        )],
        ..Default::default()
    };
    // Test explicit `IUSE` wildcard expansion (`abi_x86_* -abi_x86_32` disables
    // `abi_x86_32`) AND Portage `config.py:2250-2263` implicit fallback when
    // zero explicit `abi_x86_*` flags exist.
    let iuse_explicit = "video_cards_nouveau video_cards_amdgpu video_cards_intel video_cards_radeon \
        python_targets_python3_13 python_targets_python3_14 abi_x86_32 abi_x86_64 abi_x86_x32 foo bar";
    let conf_flags = eval_flags(&conf_cfg, "dev-libs/demo-1.0", iuse_explicit);
    assert!(conf_flags.contains("video_cards_amdgpu"));
    assert!(!conf_flags.contains("video_cards_nouveau"));
    assert!(conf_flags.contains("python_targets_python3_13"));
    assert!(!conf_flags.contains("python_targets_python3_14"));
    assert!(conf_flags.contains("abi_x86_64"));
    assert!(conf_flags.contains("abi_x86_x32"));
    assert!(!conf_flags.contains("abi_x86_32"));
    let iuse = "video_cards_nouveau video_cards_amdgpu video_cards_intel video_cards_radeon \
        python_targets_python3_13 python_targets_python3_14 foo bar";
    let implicit_flags = eval_flags(&conf_cfg, "dev-libs/demo-1.0", iuse);
    assert!(implicit_flags.contains("abi_x86_32"));
    assert!(implicit_flags.contains("abi_x86_64"));
    assert!(implicit_flags.contains("abi_x86_x32"));

    // Invalid `-`/`+` tokens in non-incremental `make.conf` USE_EXPAND are ignored after wipe;
    // empty `VIDEO_CARDS=""` wipes prior values cleanly.
    let invalid_ops_cfg = PortageConfig {
        vars: vars.clone(),
        make_conf: BTreeMap::from([("VIDEO_CARDS".into(), "-amdgpu +radeon intel".into())]),
        profiles: vec![p0.clone()],
        ..Default::default()
    };
    let inv_flags = eval_flags(&invalid_ops_cfg, "dev-libs/demo-1.0", iuse);
    assert!(inv_flags.contains("video_cards_intel"));
    assert!(!inv_flags.contains("video_cards_nouveau"));
    assert!(!inv_flags.contains("video_cards_amdgpu"));
    assert!(!inv_flags.contains("video_cards_radeon"));

    let empty_vc_cfg = PortageConfig {
        vars: vars.clone(),
        make_conf: BTreeMap::from([("VIDEO_CARDS".into(), String::new())]),
        profiles: vec![p0.clone()],
        ..Default::default()
    };
    assert!(!eval_flags(&empty_vc_cfg, "dev-libs/demo-1.0", iuse).contains("video_cards_nouveau"));

    // Cases 8 & 9: `package.env` stacking (`e2` replaces `e1` for non-incremental `VIDEO_CARDS`),
    // `package.use` overrides `package.env` `USE`, `package.env` `USE_EXPAND` runs after `package.use`,
    // and process `env` overrides both `make.conf` and `pkg`.
    let mut pkg_cfg = PortageConfig {
        vars: vars.clone(),
        make_conf: BTreeMap::from([("VIDEO_CARDS".into(), "intel".into())]),
        profiles: vec![p0.clone()],
        user_package_env: vec![(
            "dev-libs/demo".into(),
            vec!["e1.conf".into(), "e2.conf".into()],
        )],
        env_files: BTreeMap::from([
            (
                "e1.conf".into(),
                BTreeMap::from([
                    ("USE".into(), "foo".into()),
                    ("VIDEO_CARDS".into(), "nouveau".into()),
                ]),
            ),
            (
                "e2.conf".into(),
                BTreeMap::from([("VIDEO_CARDS".into(), "amdgpu".into())]),
            ),
        ]),
        user_package_use: vec![(
            "dev-libs/demo".into(),
            vec!["-foo".into(), "-video_cards_amdgpu".into(), "bar".into()],
        )],
        ..Default::default()
    };
    let pkg_flags = eval_flags(&pkg_cfg, "dev-libs/demo-1.0", iuse);
    assert!(
        !pkg_flags.contains("foo"),
        "package.use must beat package.env USE"
    );
    assert!(pkg_flags.contains("bar"));
    assert!(
        pkg_flags.contains("video_cards_amdgpu"),
        "package.env USE_EXPAND must run after package.use"
    );
    assert!(!pkg_flags.contains("video_cards_nouveau"));
    assert!(!pkg_flags.contains("video_cards_intel"));

    pkg_cfg
        .env_overrides
        .insert("VIDEO_CARDS".into(), "intel".into());
    pkg_cfg.env_overrides.insert("USE".into(), "-bar".into());
    let env_flags = eval_flags(&pkg_cfg, "dev-libs/demo-1.0", iuse);
    assert!(env_flags.contains("video_cards_intel"));
    assert!(!env_flags.contains("video_cards_amdgpu"));
    assert!(!env_flags.contains("bar"), "env USE must beat package.use");

    // Incremental USE_EXPAND var in non-defaults layer supports `-tok`, `tok`, and `-*`.
    let mut inc_vars = vars;
    inc_vars.insert("USE_EXPAND".into(), "FEATURES".into());
    let mut inc_p0 = p0;
    inc_p0.make_defaults.insert("FEATURES".into(), "a b".into());
    let mut inc_cfg = PortageConfig {
        vars: inc_vars,
        make_conf: BTreeMap::from([("FEATURES".into(), "-a c".into())]),
        profiles: vec![inc_p0],
        ..Default::default()
    };
    let inc_iuse = "features_a features_b features_c features_d";
    let inc_mid = eval_flags(&inc_cfg, "dev-libs/demo-1.0", inc_iuse);
    assert!(!inc_mid.contains("features_a"));
    assert!(inc_mid.contains("features_b"));
    assert!(inc_mid.contains("features_c"));

    inc_cfg
        .env_overrides
        .insert("FEATURES".into(), "-* d".into());
    let inc_flags = eval_flags(&inc_cfg, "dev-libs/demo-1.0", inc_iuse);
    assert!(!inc_flags.contains("features_a"));
    assert!(!inc_flags.contains("features_b"));
    assert!(!inc_flags.contains("features_c"));
    assert!(inc_flags.contains("features_d"));
}

#[test]
fn visibility_exact_mask_negation_repo_scoped_direct_masters_license_and_keywords() {
    let mut p0 = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    p0.make_defaults.insert("ARCH".into(), "amd64".into());
    p0.make_defaults
        .insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    p0.package_mask.push(">=dev-libs/foo-2.0".into());
    p0.package_mask.push("=dev-libs/foo-2.1".into());

    let mut p1 = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    // Cancels ONLY `=dev-libs/foo-2.1`, leaving `>=dev-libs/foo-2.0` active!
    p1.package_mask.push("-=dev-libs/foo-2.1".into());

    let mut vars = BTreeMap::new();
    vars.insert("ARCH".into(), "amd64".into());
    // Note: `*` in ACCEPT_KEYWORDS must NOT cause bare package.accept_keywords to emit `~*`.
    vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    vars.insert("ACCEPT_LICENSE".into(), "*".into());

    let cfg = PortageConfig {
        vars,
        // Per Portage `KeywordsManager._getEgroups`, process-env ACCEPT_KEYWORDS
        // applies AFTER `package.accept_keywords`, so `-* amd64` overrides `~amd64`.
        env_overrides: BTreeMap::from([("ACCEPT_KEYWORDS".into(), "-* amd64".into())]),
        profiles: vec![p0, p1],
        repos: vec![
            RepoConfig {
                name: "gentoo".into(),
                priority: -1000,
                ..Default::default()
            },
            RepoConfig {
                name: "ov1".into(),
                masters: vec!["gentoo".into()],
                priority: 10,
                ..Default::default()
            },
            RepoConfig {
                name: "ov2".into(),
                masters: vec!["ov1".into()],
                priority: 20,
                ..Default::default()
            },
        ],
        repo_rules: vec![
            RepoProfileRules {
                repo: "gentoo".into(),
                use_mask: vec!["masked_in_gentoo".into()],
                ..Default::default()
            },
            RepoProfileRules {
                repo: "ov2".into(),
                // Scoped strictly to `::ov2` per Portage `MaskManager`.
                package_mask: vec!["=app-misc/cross-masked-1.0".into()],
                ..Default::default()
            },
        ],
        user_package_keywords: vec![
            ("dev-libs/env-test".into(), vec!["~amd64".into()]),
            ("dev-libs/bare-kw".into(), Vec::new()),
        ],
        ..Default::default()
    };

    let eval = UseEvaluator::new(&cfg);
    let slot: Slot = "0".parse().unwrap();
    let kw_amd64 = parse_keywords("amd64").unwrap();
    let kw_tilde_amd64 = parse_keywords("~amd64").unwrap();
    let kw_tilde_arm64 = parse_keywords("~arm64").unwrap();

    // 1. Exact `-atom` negation leaves `>=dev-libs/foo-2.0` active.
    let cpv_foo: Cpv = "dev-libs/foo-2.1".parse().unwrap();
    let pkg_foo = make_pkg(&cpv_foo, &slot, Some("gentoo"), &kw_amd64, &[], "MIT");
    assert_eq!(
        eval.check_mask(&pkg_foo).unwrap().atom,
        ">=dev-libs/foo-2.0"
    );

    // 2. Portage `MaskManager`: `<repo>/profiles/package.mask` is scoped to `::ov2`,
    //    so it masks `::ov2` WITHOUT leaking onto `::gentoo`.
    let cpv_cross: Cpv = "app-misc/cross-masked-1.0".parse().unwrap();
    let pkg_cross_gentoo = make_pkg(&cpv_cross, &slot, Some("gentoo"), &kw_amd64, &[], "MIT");
    assert!(eval.check_mask(&pkg_cross_gentoo).is_none());
    let pkg_cross_ov2 = make_pkg(&cpv_cross, &slot, Some("ov2"), &kw_amd64, &[], "MIT");
    assert_eq!(
        eval.check_mask(&pkg_cross_ov2).unwrap().atom,
        "=app-misc/cross-masked-1.0::ov2"
    );

    // 3. Direct-only `masters` (Portage `repository/config.py:1234-1296`):
    //    `ov1` (direct master `gentoo`) inherits `masked_in_gentoo`, while 2-hop
    //    `ov2 -> ov1 -> gentoo` does NOT inherit `gentoo`'s `use.mask`.
    let cpv_ov: Cpv = "app-misc/from-ov-1.0".parse().unwrap();
    let iuse_ov = parse_iuse("+masked_in_gentoo").unwrap();
    let pkg_ov1 = make_pkg(&cpv_ov, &slot, Some("ov1"), &kw_amd64, &iuse_ov, "MIT");
    let eff_ov1 = eval.eval_use(&pkg_ov1);
    assert!(!eff_ov1.enabled.contains("masked_in_gentoo"));
    assert!(eff_ov1.masked.contains("masked_in_gentoo"));
    let pkg_ov2 = make_pkg(&cpv_ov, &slot, Some("ov2"), &kw_amd64, &iuse_ov, "MIT");
    let eff_ov2 = eval.eval_use(&pkg_ov2);
    assert!(eff_ov2.enabled.contains("masked_in_gentoo"));
    assert!(!eff_ov2.masked.contains("masked_in_gentoo"));

    // 4. Unparseable LICENSE fails closed instead of returning Ok(()).
    let pkg_bad_lic = make_pkg(&cpv_foo, &slot, Some("gentoo"), &kw_amd64, &[], "GPL-2 (");
    assert!(eval.check_license(&pkg_bad_lic, &BTreeSet::new()).is_err());

    // 5. Process-env `ACCEPT_KEYWORDS="-* amd64"` overrides `user_package_keywords`
    //    (`~amd64`), matching Portage `KeywordsManager._getEgroups`.
    let cpv_env: Cpv = "dev-libs/env-test-1.0".parse().unwrap();
    let pkg_env = make_pkg(&cpv_env, &slot, Some("gentoo"), &kw_tilde_amd64, &[], "MIT");
    assert!(eval.check_keywords(&pkg_env).is_err());

    // 6. Without `-*` in process env, bare atom in `package.accept_keywords`
    //    defaults to ~amd64 (not ~arm64).
    let mut cfg_no_env = cfg.clone();
    cfg_no_env.env_overrides.clear();
    let eval_no_env = UseEvaluator::new(&cfg_no_env);
    let cpv_bare: Cpv = "dev-libs/bare-kw-1.0".parse().unwrap();
    let pkg_bare_amd64 = make_pkg(
        &cpv_bare,
        &slot,
        Some("gentoo"),
        &kw_tilde_amd64,
        &[],
        "MIT",
    );
    let pkg_bare_arm64 = make_pkg(
        &cpv_bare,
        &slot,
        Some("gentoo"),
        &kw_tilde_arm64,
        &[],
        "MIT",
    );
    assert!(eval_no_env.check_keywords(&pkg_bare_amd64).is_ok());
    assert!(eval_no_env.check_keywords(&pkg_bare_arm64).is_err());
}

#[test]
fn overlay_dep_cache_validates_direct_master_eclasses_and_eprefix() {
    let tmp = TempRoot::new("eclass-fresh");
    let gentoo = tmp.0.join("repos/gentoo");
    let mid = tmp.0.join("repos/mid");
    let overlay = tmp.0.join("repos/overlay");

    let eclass_v1 = "# python-r1 v1\n";
    let eclass_md5 = HashAlgo::Md5.hex_digest(eclass_v1.as_bytes());
    tmp.write("repos/gentoo/eclass/demo-ec.eclass", eclass_v1);
    fs::create_dir_all(&mid).unwrap();

    let ebuild_src = "EAPI=8\ninherit demo-ec\nSLOT=0\n";
    let ebuild_md5 = HashAlgo::Md5.hex_digest(ebuild_src.as_bytes());
    tmp.write(
        "repos/overlay/app-misc/ec-pkg/ec-pkg-1.0.ebuild",
        ebuild_src,
    );

    // Store /var/cache/edb/dep under EPREFIX (`/opt/pfx`) to verify EPREFIX wiring too!
    let dep_rel = format!(
        "opt/pfx/var/cache/edb/dep/{}/app-misc/ec-pkg-1.0",
        overlay.to_string_lossy().trim_start_matches('/')
    );
    tmp.write(
        &dep_rel,
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_={ebuild_md5}\n_eclasses_=demo-ec\t{eclass_md5}\n"
        ),
    );

    let cfg = PortageConfig {
        root: tmp.0.clone(),
        eprefix: "/opt/pfx".into(),
        repos: vec![
            RepoConfig {
                name: "gentoo".into(),
                location: gentoo,
                priority: -1000,
                ..Default::default()
            },
            RepoConfig {
                name: "mid".into(),
                location: mid,
                masters: vec!["gentoo".into()],
                priority: 10,
                ..Default::default()
            },
            RepoConfig {
                name: "overlay".into(),
                location: overlay,
                masters: vec!["gentoo".into(), "mid".into()],
                priority: 50,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    // Matching 2-tuple eclass MD5 (`md5-dict`) in direct master `gentoo` -> fresh!
    let fresh = load_repos(&cfg).unwrap();
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh.uncached_len(), 0);
    let q = vec![("app-misc/ec-pkg-1.0".parse().unwrap(), "overlay".to_owned())];
    assert_eq!(load_repo_pkgs_for_vdb(&cfg, &q, None).len(), 1);

    // Matching 3-tuple eclass MD5 (`flat_hash` `/var/cache/edb/dep`: name \t dir \t md5) -> fresh!
    let gentoo_eclass_dir = tmp.0.join("repos/gentoo/eclass");
    tmp.write(
        &dep_rel,
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_={ebuild_md5}\n_eclasses_=demo-ec\t{}\t{eclass_md5}\n",
            gentoo_eclass_dir.display()
        ),
    );
    let fresh_3tuple = load_repos(&cfg).unwrap();
    assert_eq!(fresh_3tuple.len(), 1);
    assert_eq!(fresh_3tuple.uncached_len(), 0);

    // Updating `::gentoo/eclass/demo-ec.eclass` invalidates overlay dep cache!
    tmp.write("repos/gentoo/eclass/demo-ec.eclass", "# python-r1 v2\n");
    let stale = load_repos(&cfg).unwrap();
    assert_eq!(stale.len(), 0);
    assert_eq!(stale.uncached_len(), 1);
    assert!(load_repo_pkgs_for_vdb(&cfg, &q, None).is_empty());

    // Direct-only `masters` check: removing `gentoo` from `overlay.masters`
    // (leaving 2-hop `overlay -> mid -> gentoo`) means `overlay` cannot resolve
    // `gentoo/eclass/demo-ec.eclass`, even after restoring v1!
    tmp.write("repos/gentoo/eclass/demo-ec.eclass", eclass_v1);
    let mut cfg_2hop = cfg.clone();
    cfg_2hop.repos[2].masters = vec!["mid".into()];
    let no_transitive = load_repos(&cfg_2hop).unwrap();
    assert_eq!(no_transitive.len(), 0);
    assert_eq!(no_transitive.uncached_len(), 1);
}

#[test]
fn hydrate_newer_than_vdb_hydrates_only_newer_installed_uncached_overlay_ebuilds() {
    use mortis_store::cache::{
        EbuildHydrator, HydrateOutput, RepoIndex, UncachedEbuild, parse_md5_cache_entry,
    };
    use mortis_store::vdb::load_vdb;
    use std::path::PathBuf;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct RecordingHydrator(Mutex<Vec<String>>);

    impl EbuildHydrator for RecordingHydrator {
        fn hydrate(
            &self,
            _config: &PortageConfig,
            items: &[UncachedEbuild],
        ) -> Result<HydrateOutput, mortis_store::StoreError> {
            let mut seen = self.0.lock().unwrap();
            let mut pkgs = Vec::new();
            for item in items {
                seen.push(item.cpv.to_string());
                pkgs.push(
                    parse_md5_cache_entry(
                        &item.cpv,
                        &item.repo,
                        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n",
                    )
                    .unwrap(),
                );
            }
            Ok(HydrateOutput {
                packages: pkgs,
                warnings: Vec::new(),
            })
        }
    }

    let tmp = TempRoot::new("hydrate-vdb");
    tmp.write("var/db/pkg/app-portage/mortis-0.4.0/EAPI", "8\n");
    tmp.write("var/db/pkg/app-portage/mortis-0.4.0/SLOT", "0\n");
    tmp.write("var/db/pkg/app-portage/mortis-0.4.0/repository", "locez\n");
    let vdb = load_vdb(&tmp.0).unwrap();

    let mut repos = RepoIndex::default();
    let older: Cpv = "app-portage/mortis-0.3.0".parse().unwrap();
    let newer: Cpv = "app-portage/mortis-0.4.1".parse().unwrap();
    let other: Cpv = "app-misc/uninstalled-2.0".parse().unwrap();
    for cpv in [older.clone(), newer.clone(), other.clone()] {
        let ebuild_path = PathBuf::from(format!(
            "/var/db/repos/locez/{}/{}/{}.ebuild",
            cpv.category,
            cpv.package,
            cpv.pf()
        ));
        repos
            .uncached_by_cpn
            .entry(cpv.cpn())
            .or_default()
            .push(UncachedEbuild {
                cpv,
                repo: "locez".into(),
                repo_location: PathBuf::from("/var/db/repos/locez"),
                ebuild_path,
            });
    }

    let hydrator = RecordingHydrator::default();
    repos.hydrate_newer_than_vdb(&PortageConfig::default(), &vdb, &hydrator);

    assert_eq!(
        *hydrator.0.lock().unwrap(),
        vec!["app-portage/mortis-0.4.1".to_owned()]
    );
    assert!(repos.find(&newer, Some("locez")).is_some());
    assert!(repos.find(&older, Some("locez")).is_none());
    assert!(repos.find(&other, Some("locez")).is_none());
    // Unhydrated older/uninstalled entries remain tracked in `uncached_by_cpn`.
    assert_eq!(repos.uncached_len(), 2);
}

#[test]
fn snapshot_invalidates_on_inplace_overwrite_git_index_volatile_eclass_and_chmods() {
    if is_effective_root() {
        return;
    }
    let tmp = TempRoot::new("snap-hardening");
    let repo_dir = tmp.0.join("repos/volatile-git");
    tmp.write(
        "repos/volatile-git/metadata/md5-cache/dev-libs/foo-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Original\n",
    );
    tmp.write("repos/volatile-git/eclass/my.eclass", "# v1\n");
    tmp.write("repos/volatile-git/.git/HEAD", "ref: refs/heads/main\n");
    tmp.write(
        "repos/volatile-git/.git/refs/heads/main",
        "1111111111111111111111111111111111111111\n",
    );
    tmp.write("repos/volatile-git/.git/index", "DIRC-v1");

    let repo = RepoConfig {
        name: "volatile-git".into(),
        location: repo_dir.clone(),
        volatile: Some(true),
        ..Default::default()
    };
    let cfg = PortageConfig {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        repos: vec![repo.clone()],
        ..Default::default()
    };

    assert!(warm_repo_snapshot(&tmp.0, &repo).unwrap());
    let cache_dir = tmp.0.join("var/cache/mortis");
    assert_eq!(
        fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
    let snap = fs::read_dir(&cache_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "bin"))
        .unwrap();
    assert_eq!(
        fs::metadata(&snap).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // 1. In-place overwrite (same path, no category dir mtime change) invalidates immediately.
    tmp.write(
        "repos/volatile-git/metadata/md5-cache/dev-libs/foo-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=InPlace2\n",
    );
    let after_inplace = load_repos(&cfg).unwrap();
    assert_eq!(after_inplace.packages[0].description, "InPlace2");
    assert!(warm_repo_snapshot(&tmp.0, &repo).unwrap());

    // 2. `.git/index` mutation invalidates snapshot on read (verified via chmod 000 on md5-cache file).
    let foo_path = tmp
        .0
        .join("repos/volatile-git/metadata/md5-cache/dev-libs/foo-1.0");
    tmp.write("repos/volatile-git/.git/index", "DIRC-v2-dirty");
    fs::set_permissions(&foo_path, fs::Permissions::from_mode(0o000)).unwrap();
    let miss_idx = load_repos(&cfg).unwrap();
    fs::set_permissions(&foo_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        !miss_idx.warnings.is_empty(),
        ".git/index edit must invalidate snapshot"
    );
    assert!(warm_repo_snapshot(&tmp.0, &repo).unwrap());

    // 3. Volatile repo `eclass/` edit invalidates snapshot.
    tmp.write("repos/volatile-git/eclass/my.eclass", "# v2 updated\n");
    fs::set_permissions(&foo_path, fs::Permissions::from_mode(0o000)).unwrap();
    let miss_eclass = load_repos(&cfg).unwrap();
    fs::set_permissions(&foo_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        !miss_eclass.warnings.is_empty(),
        "volatile eclass edit must invalidate snapshot"
    );
}

#[test]
fn load_binpkgs_reads_edb_binhost_under_eprefix() {
    let tmp = TempRoot::new("binpkgs-eprefix");
    let uri = "https://bin.example/pfx";
    let edb_cache = edb_binhost_packages_path(&tmp.0.join("opt/pfx"), uri);
    fs::create_dir_all(edb_cache.parent().unwrap()).unwrap();
    fs::write(
        &edb_cache,
        "VERSION: 0\n\nCPV: app-misc/pfx-bin-1.0\nSLOT: 0\nSIZE: 42\nSHA1: abcd\n",
    )
    .unwrap();

    let mut opts = LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };
    opts.env_overrides
        .insert("EPREFIX".into(), "/opt/pfx".into());
    let mut cfg = PortageConfig::load(&opts).unwrap();
    cfg.binrepos.push(BinrepoConfig {
        name: "pfx".into(),
        sync_uri: uri.into(),
        location: None,
        priority: 10,
        verify_signature: None,
        frozen: false,
        ..Default::default()
    });

    let idx = load_binpkgs(&cfg).unwrap();
    assert_eq!(idx.len(), 1);
    assert_eq!(idx.packages[0].cpv.to_string(), "app-misc/pfx-bin-1.0");
}

/// Live full-tree audit: parses every `md5-cache` ebuild in `/var/db/repos/gentoo`
/// (`DEPEND`, `RDEPEND`, `BDEPEND`, `IDEPEND`, `PDEPEND`, `REQUIRED_USE`, `LICENSE`,
/// `SRC_URI`) and verifies via Portage `use_reduce` that `mortis-pms` rejects zero
/// Portage-valid expressions across the entire 33,000+ package Gentoo tree.
#[test]
#[ignore = "requires live /var/db/repos/gentoo tree and Portage (run in parity CI / locally)"]
fn live_gentoo_full_tree_parse_audit() {
    use std::path::Path;
    use std::process::{Command, Stdio};

    let gentoo = Path::new("/var/db/repos/gentoo");
    assert!(
        gentoo.join("metadata/md5-cache").is_dir(),
        "missing /var/db/repos/gentoo/metadata/md5-cache"
    );
    let cfg = PortageConfig {
        repos: vec![RepoConfig {
            name: "gentoo".into(),
            location: gentoo.to_path_buf(),
            priority: -1000,
            ..Default::default()
        }],
        ..Default::default()
    };
    let idx = load_repos(&cfg).expect("load ::gentoo md5-cache");
    assert!(
        idx.len() > 10_000,
        "unexpectedly small gentoo repo: {}",
        idx.len()
    );

    let mut rejects: Vec<(String, String, &'static str, String, String)> = Vec::new();
    for pkg in &idx.packages {
        for (field, res) in [
            ("DEPEND", pkg.parse_depend().map(|_| ())),
            ("RDEPEND", pkg.parse_rdepend().map(|_| ())),
            ("BDEPEND", pkg.parse_bdepend().map(|_| ())),
            ("IDEPEND", pkg.parse_idepend().map(|_| ())),
            ("PDEPEND", pkg.parse_pdepend().map(|_| ())),
            ("REQUIRED_USE", pkg.parse_required_use().map(|_| ())),
            ("LICENSE", pkg.parse_license().map(|_| ())),
            ("SRC_URI", pkg.parse_src_uri().map(|_| ())),
        ] {
            if let Err(err) = res {
                let raw = match field {
                    "DEPEND" => &pkg.depend,
                    "RDEPEND" => &pkg.rdepend,
                    "BDEPEND" => &pkg.bdepend,
                    "IDEPEND" => &pkg.idepend,
                    "PDEPEND" => &pkg.pdepend,
                    "REQUIRED_USE" => &pkg.required_use,
                    "LICENSE" => &pkg.license,
                    "SRC_URI" => &pkg.src_uri,
                    _ => "",
                };
                rejects.push((
                    pkg.cpv.to_string(),
                    pkg.eapi.clone(),
                    field,
                    raw.to_owned(),
                    err.to_string(),
                ));
            }
        }
    }

    if rejects.is_empty() {
        return;
    }

    // Cross-check any mortis-pms parse failures against real Portage 3.0.83:
    // only fail if Portage accepts an expression that mortis-pms rejected.
    let py = r#"import sys, portage.dep
real_bugs = []
for rec in sys.stdin.read().split("\x00"):
    if not rec:
        continue
    cpv, eapi, field, merr, raw = rec.split("\x1f", 4)
    try:
        if field in ("DEPEND", "RDEPEND", "BDEPEND", "IDEPEND", "PDEPEND"):
            portage.dep.use_reduce(raw, eapi=eapi, is_valid_flag=lambda _: True, token_class=portage.dep.Atom)
        elif field == "REQUIRED_USE":
            portage.dep.use_reduce(raw, eapi=eapi, is_valid_flag=lambda _: True, opconvert=True)
        else:
            portage.dep.use_reduce(raw, eapi=eapi, is_valid_flag=lambda _: True)
        real_bugs.append(f"{cpv} (EAPI {eapi}) {field}: {merr} | raw={raw[:180]!r}")
    except Exception:
        pass
sys.stdout.write("\n".join(real_bugs))
"#;
    let mut payload = String::new();
    for (cpv, eapi, field, raw, merr) in &rejects {
        payload.push_str(cpv);
        payload.push('\x1f');
        payload.push_str(eapi);
        payload.push('\x1f');
        payload.push_str(field);
        payload.push('\x1f');
        payload.push_str(&merr.replace(['\x1f', '\0', '\n'], " "));
        payload.push('\x1f');
        payload.push_str(&raw.replace(['\x1f', '\0'], " "));
        payload.push('\0');
    }
    let mut child = Command::new("python3")
        .args(["-c", py])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 for Portage cross-check");
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), payload.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "portage cross-check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let real_bugs: Vec<&str> = stdout.lines().filter(|l| !l.is_empty()).collect();
    assert!(
        real_bugs.is_empty(),
        "mortis-pms rejected {} Portage-valid expressions in ::gentoo (showing up to 20):\n{}",
        real_bugs.len(),
        real_bugs[..real_bugs.len().min(20)].join("\n")
    );
}
