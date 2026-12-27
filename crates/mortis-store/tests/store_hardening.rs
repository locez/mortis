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
use mortis_store::hooks::is_effective_root;
use mortis_store::packages::{edb_binhost_packages_path, load_binpkgs};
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
    }
}

#[test]
fn use_eval_precedence_non_incremental_expand_same_layer_and_profile_package_use() {
    let mut parent = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    parent.make_defaults.insert("ARCH".into(), "amd64".into());
    parent.make_defaults.insert(
        "USE_EXPAND".into(),
        "PYTHON_SINGLE_TARGET PYTHON_TARGETS VIDEO_CARDS ABI_X86".into(),
    );
    parent
        .make_defaults
        .insert("USE_EXPAND_IMPLICIT".into(), "ABI_X86".into());
    parent
        .make_defaults
        .insert("USE_EXPAND_VALUES_ABI_X86".into(), "32 64 x32".into());
    parent
        .make_defaults
        .insert("PYTHON_SINGLE_TARGET".into(), "python3_12".into());
    parent
        .make_defaults
        .insert("VIDEO_CARDS".into(), "intel".into());
    parent.package_use.push((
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
    // Non-incremental USE_EXPAND MUST replace parent values (not union them).
    child
        .make_defaults
        .insert("PYTHON_SINGLE_TARGET".into(), "python3_13".into());
    // Child make.defaults MUST override parent profile package.use.
    child
        .make_defaults
        .insert("USE".into(), "-from_parent_pkguse".into());

    let mut make_conf = BTreeMap::new();
    // Same-layer USE_EXPAND runs BEFORE USE, so USE="-video_cards_amdgpu" disables it,
    // and USE="python_targets_python3_14" augments PYTHON_TARGETS="python3_13".
    make_conf.insert("VIDEO_CARDS".into(), "amdgpu".into());
    make_conf.insert("PYTHON_TARGETS".into(), "python3_13".into());
    make_conf.insert(
        "USE".into(),
        "-video_cards_amdgpu python_targets_python3_14 -overridden_by_conf".into(),
    );

    let mut vars = parent.make_defaults.clone();
    vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());

    let cfg = PortageConfig {
        vars,
        make_conf,
        profiles: vec![parent, child],
        user_package_env: vec![("dev-libs/demo".into(), vec!["neg.conf".into()])],
        env_files: BTreeMap::from([(
            "neg.conf".into(),
            BTreeMap::from([("USE".into(), "-overridden_by_penv".into())]),
        )]),
        // Wildcard for implicit IUSE_EFFECTIVE flags followed by explicit `-abi_x86_32`.
        user_package_use: vec![(
            "dev-libs/demo".into(),
            vec!["abi_x86_*".into(), "-abi_x86_32".into()],
        )],
        ..Default::default()
    };

    let eval = UseEvaluator::new(&cfg);
    let cpv: Cpv = "dev-libs/demo-1.0".parse().unwrap();
    let slot: Slot = "0".parse().unwrap();
    let kws = parse_keywords("amd64").unwrap();
    let iuse = parse_iuse(
        "python_single_target_python3_12 python_single_target_python3_13 \
         python_targets_python3_13 python_targets_python3_14 \
         video_cards_intel video_cards_amdgpu \
         from_parent_pkguse overridden_by_conf overridden_by_penv",
    )
    .unwrap();
    let pkg = make_pkg(&cpv, &slot, Some("gentoo"), &kws, &iuse, "MIT");
    let eff = eval.eval_use(&pkg);

    // 1. Non-incremental profile USE_EXPAND replaced parent cleanly (satisfies ^^).
    assert!(eff.enabled.contains("python_single_target_python3_13"));
    assert!(!eff.enabled.contains("python_single_target_python3_12"));
    let req = parse_required_use(
        "^^ ( python_single_target_python3_12 python_single_target_python3_13 )",
    )
    .unwrap();
    assert!(eval.check_required_use("8", &req, "", &eff.enabled).is_ok());

    // 2. Same-layer USE ran AFTER USE_EXPAND in make.conf.
    assert!(!eff.enabled.contains("video_cards_amdgpu"));
    assert!(!eff.enabled.contains("video_cards_intel"));
    assert!(eff.enabled.contains("python_targets_python3_13"));
    assert!(eff.enabled.contains("python_targets_python3_14"));

    // 3. Profile package.use ran inside "defaults" and was overridden by child, conf, and pkg.env.
    assert!(!eff.enabled.contains("from_parent_pkguse"));
    assert!(!eff.enabled.contains("overridden_by_conf"));
    assert!(!eff.enabled.contains("overridden_by_penv"));

    // 4. Implicit IUSE_EFFECTIVE wildcard expanded in order without re-enabling `-abi_x86_32`.
    assert!(eff.enabled.contains("abi_x86_64"));
    assert!(eff.enabled.contains("abi_x86_x32"));
    assert!(!eff.enabled.contains("abi_x86_32"));
}

#[test]
fn visibility_exact_mask_negation_cross_repo_transitive_masters_license_and_keywords() {
    let mut p0 = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    p0.make_defaults.insert("ARCH".into(), "amd64".into());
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
        // Env ACCEPT_KEYWORDS is already merged into vars; must NOT clobber user_package_keywords!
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
                // Cross-repo mask targeting a `::gentoo` package.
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

    // 2. Cross-repo `profiles/package.mask` from `ov2` masks a `::gentoo` package.
    let cpv_cross: Cpv = "app-misc/cross-masked-1.0".parse().unwrap();
    let pkg_cross = make_pkg(&cpv_cross, &slot, Some("gentoo"), &kw_amd64, &[], "MIT");
    assert_eq!(
        eval.check_mask(&pkg_cross).unwrap().atom,
        "=app-misc/cross-masked-1.0"
    );

    // 3. Transitive 2-hop masters (`ov2 -> ov1 -> gentoo`) applies gentoo `use.mask`.
    let cpv_ov2: Cpv = "app-misc/from-ov2-1.0".parse().unwrap();
    let iuse_ov2 = parse_iuse("+masked_in_gentoo").unwrap();
    let pkg_ov2 = make_pkg(&cpv_ov2, &slot, Some("ov2"), &kw_amd64, &iuse_ov2, "MIT");
    let eff_ov2 = eval.eval_use(&pkg_ov2);
    assert!(!eff_ov2.enabled.contains("masked_in_gentoo"));
    assert!(eff_ov2.masked.contains("masked_in_gentoo"));

    // 4. Unparseable LICENSE fails closed instead of returning Ok(()).
    let pkg_bad_lic = make_pkg(&cpv_foo, &slot, Some("gentoo"), &kw_amd64, &[], "GPL-2 (");
    assert!(eval.check_license(&pkg_bad_lic, &BTreeSet::new()).is_err());

    // 5. Env ACCEPT_KEYWORDS does not clobber user_package_keywords.
    let cpv_env: Cpv = "dev-libs/env-test-1.0".parse().unwrap();
    let pkg_env = make_pkg(&cpv_env, &slot, Some("gentoo"), &kw_tilde_amd64, &[], "MIT");
    assert!(eval.check_keywords(&pkg_env).is_ok());

    // 6. Bare atom in package.accept_keywords defaults to ~ARCH (~amd64), not ~arm64.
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
    assert!(eval.check_keywords(&pkg_bare_amd64).is_ok());
    assert!(eval.check_keywords(&pkg_bare_arm64).is_err());
}

#[test]
fn overlay_dep_cache_validates_transitive_master_eclasses_and_eprefix() {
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
                masters: vec!["mid".into()],
                priority: 50,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    // Matching eclass MD5 in transitive master `gentoo` -> cache is fresh!
    let fresh = load_repos(&cfg).unwrap();
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh.uncached_len(), 0);
    let q = vec![("app-misc/ec-pkg-1.0".parse().unwrap(), "overlay".to_owned())];
    assert_eq!(load_repo_pkgs_for_vdb(&cfg, &q).len(), 1);

    // Updating `::gentoo/eclass/demo-ec.eclass` invalidates overlay dep cache!
    tmp.write("repos/gentoo/eclass/demo-ec.eclass", "# python-r1 v2\n");
    let stale = load_repos(&cfg).unwrap();
    assert_eq!(stale.len(), 0);
    assert_eq!(stale.uncached_len(), 1);
    assert!(load_repo_pkgs_for_vdb(&cfg, &q).is_empty());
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

    // 2. `.git/index` mutation invalidates snapshot (new inode written).
    let ino_before_idx = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&snap).unwrap());
    tmp.write("repos/volatile-git/.git/index", "DIRC-v2-dirty");
    let _ = load_repos(&cfg).unwrap();
    let ino_after_idx = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&snap).unwrap());
    assert_ne!(
        ino_after_idx, ino_before_idx,
        ".git/index edit must invalidate snapshot"
    );

    // 3. Volatile repo `eclass/` edit invalidates snapshot.
    tmp.write("repos/volatile-git/eclass/my.eclass", "# v2 updated\n");
    let _ = load_repos(&cfg).unwrap();
    let ino_after_eclass = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&snap).unwrap());
    assert_ne!(
        ino_after_eclass, ino_after_idx,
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
    });

    let idx = load_binpkgs(&cfg).unwrap();
    assert_eq!(idx.len(), 1);
    assert_eq!(idx.packages[0].cpv.to_string(), "app-misc/pfx-bin-1.0");
}
