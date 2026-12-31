use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::{Digests, ResolveRequest};
use mortis_pms::{parse_iuse, parse_keywords};
use mortis_store::cache::{RepoIndex, RepoPkg, parse_md5_cache_entry};
use mortis_store::config::{PortageConfig, PortageSetExpander, ProfileNode};
use mortis_store::packages::{BinpkgEntry, BinpkgIndex};
use mortis_store::snapshot::collect_user_patch_digests;
use mortis_store::vdb::{VdbIndex, VdbPkg, load_vdb_pkg};

use crate::SolverData;
use crate::model::ExclusionTag;
use crate::provider::exclude::ResolveFilters;
use crate::provider::{PortageProvider, SolveEnv, SoundnessState};
use crate::sets::SetExpansionCache;
use crate::universe::{PortageUniverse, UniverseOptions};

fn make_universe<'a>(data: &'a SolverData, req: &ResolveRequest) -> PortageUniverse<'a> {
    PortageUniverse::from_parts(
        &data.config,
        &data.repos,
        &data.vdb,
        None,
        &data.binpkgs,
        None,
        None,
        UniverseOptions {
            propagate_binpkg_header: req.binpkg.usepkgonly,
            dynamic_deps: req.graph.dynamic_deps,
        },
    )
}

fn make_binpkg(cpv: &str, build_id: Option<u64>, keywords: &str) -> BinpkgEntry {
    let cpv: mortis_pms::Cpv = cpv.parse().unwrap();
    BinpkgEntry {
        cpn: cpv.cpn(),
        cpv,
        slot: "0".parse().unwrap(),
        build_id,
        build_time: 100,
        mtime: Some(1_700_000_000),
        size: Some(1024),
        digests: Digests::default(),
        path: PathBuf::from("app-misc/foo-1.0.gpkg.tar"),
        base_uri: None,
        cross_origin_uri: false,
        binhost: None,
        is_remote: false,
        verify_signature: None,
        chost: None,
        repo: "gentoo".into(),
        eapi: "8".into(),
        keywords: parse_keywords(keywords).unwrap(),
        iuse: Vec::new(),
        iuse_effective: None,
        use_enabled: BTreeSet::new(),
        rdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        depend: String::new(),
        bdepend: String::new(),
        license: String::new(),
        restrict: String::new(),
        properties: String::new(),
        defined_phases: Vec::new(),
    }
}

fn make_ebuild(cpv: &str) -> RepoPkg {
    let cpv: mortis_pms::Cpv = cpv.parse().unwrap();
    parse_md5_cache_entry(&cpv, "gentoo", "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n").unwrap()
}

fn make_vdb_with_fields(cpv: &str, extra: &[(&str, &str)]) -> VdbPkg {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let cpv: mortis_pms::Cpv = cpv.parse().unwrap();
    let root = std::env::temp_dir().join(format!(
        "mortis-bm-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let dir = root.join("var/db/pkg").join(&cpv.category).join(cpv.pf());
    std::fs::create_dir_all(&dir).unwrap();
    for (k, v) in [
        ("EAPI", "8\n"),
        ("SLOT", "0\n"),
        ("KEYWORDS", "amd64\n"),
        ("LICENSE", "MIT\n"),
        ("USE", "amd64\n"),
        ("COUNTER", "1\n"),
        ("BUILD_TIME", "1700000000\n"),
        ("repository", "gentoo\n"),
    ] {
        std::fs::write(dir.join(k), v).unwrap();
    }
    for &(k, v) in extra {
        std::fs::write(dir.join(k), format!("{v}\n")).unwrap();
    }
    let pkg = load_vdb_pkg(&root, &cpv).unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&root);
    pkg
}

fn base_config() -> PortageConfig {
    let mut p = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    p.make_defaults.insert("ARCH".into(), "amd64".into());
    p.make_defaults
        .insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    PortageConfig {
        vars: BTreeMap::from([
            ("ARCH".into(), "amd64".into()),
            ("ACCEPT_KEYWORDS".into(), "amd64".into()),
            ("ACCEPT_LICENSE".into(), "*".into()),
            ("ACCEPT_PROPERTIES".into(), "*".into()),
            ("ACCEPT_RESTRICT".into(), "*".into()),
        ]),
        profiles: vec![p],
        ..Default::default()
    }
}

#[test]
fn r2_mask2_binpkg_build_id_mask_excludes_only_matching_build() {
    let mut cfg = base_config();
    cfg.user_package_mask.push("=app-misc/foo-1.0-2".into());
    let data = SolverData {
        config: cfg,
        vdb: VdbIndex::default(),
        repos: RepoIndex::default(),
        binpkgs: BinpkgIndex::from_packages(vec![
            make_binpkg("app-misc/foo-1.0", Some(1), "amd64"),
            make_binpkg("app-misc/foo-1.0", Some(2), "amd64"),
        ]),
    };
    let req = ResolveRequest {
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            usepkgonly: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni = make_universe(&data, &req);
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);
    assert!(provider.cached_binpkg_meta(0).excluded.is_none());
    assert!(matches!(
        provider.cached_binpkg_meta(1).excluded,
        Some(ExclusionTag::Masked { ref atom }) if atom == "=app-misc/foo-1.0-2"
    ));
}

#[test]
fn r2_binpkg1_empty_keywords_does_not_inherit_live_ebuild_keywords() {
    let data = SolverData {
        config: base_config(),
        vdb: VdbIndex::default(),
        repos: RepoIndex::from_packages(vec![make_ebuild("app-misc/foo-1.0")]),
        binpkgs: BinpkgIndex::from_packages(vec![make_binpkg("app-misc/foo-1.0", Some(1), "")]),
    };
    let req = ResolveRequest {
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni = make_universe(&data, &req);
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);
    assert!(matches!(
        provider.cached_binpkg_meta(0).excluded,
        Some(ExclusionTag::Keyword { ref missing }) if missing == &["**"]
    ));
}

#[test]
fn h6_shadowing_requires_full_five_tuple_match() {
    let local = make_binpkg("app-misc/foo-1.0", Some(1), "amd64");

    let mut remote_exact = make_binpkg("app-misc/foo-1.0", Some(1), "amd64");
    remote_exact.is_remote = true;

    let mut remote_diff_bt = remote_exact.clone();
    remote_diff_bt.build_time = 200;

    let mut remote_diff_size = remote_exact.clone();
    remote_diff_size.size = Some(2048);

    let mut remote_diff_mtime = remote_exact.clone();
    remote_diff_mtime.mtime = Some(1_700_000_999);

    let data = SolverData {
        config: base_config(),
        vdb: VdbIndex::default(),
        repos: RepoIndex::default(),
        binpkgs: BinpkgIndex::from_packages(vec![
            local,
            remote_exact,
            remote_diff_bt,
            remote_diff_size,
            remote_diff_mtime,
        ]),
    };
    let req = ResolveRequest {
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            getbinpkg: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni = make_universe(&data, &req);
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);
    assert!(!provider.is_shadowed_by_local_binpkg(0));
    assert!(provider.is_shadowed_by_local_binpkg(1));
    assert!(!provider.is_shadowed_by_local_binpkg(2));
    assert!(!provider.is_shadowed_by_local_binpkg(3));
    assert!(!provider.is_shadowed_by_local_binpkg(4));
}

#[test]
fn m1_binpkg_respect_use_ignores_implicit_profile_flag_toggle() {
    let mut cfg = base_config();
    cfg.profiles[0]
        .make_defaults
        .insert("IUSE_IMPLICIT".into(), "implicit_opt".into());
    cfg.make_conf
        .insert("USE".into(), "implicit_opt ssl".into());

    let mut eb = make_ebuild("app-misc/foo-1.0");
    eb.iuse = parse_iuse("ssl").unwrap();

    let mut bin = make_binpkg("app-misc/foo-1.0", Some(1), "amd64");
    bin.iuse = parse_iuse("ssl").unwrap();
    // Binpkg was built with `ssl` matching, but without `implicit_opt` enabled.
    bin.use_enabled.insert("ssl".into());
    bin.use_enabled.insert("amd64".into());

    let data = SolverData {
        config: cfg,
        vdb: VdbIndex::default(),
        repos: RepoIndex::from_packages(vec![eb]),
        binpkgs: BinpkgIndex::from_packages(vec![bin]),
    };
    let req = ResolveRequest {
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            binpkg_respect_use: Some(true),
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni = make_universe(&data, &req);
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);
    let meta = provider.cached_binpkg_meta(0);
    assert!(meta.excluded.is_none(), "{:?}", meta.excluded);
    assert_eq!(meta.binpkg_use_mismatch, 0);
}

#[test]
fn m16_binpkg_allows_built_subslot_but_rejects_eapi0_iuse_default() {
    let mut valid_built = make_binpkg("app-misc/foo-1.0", Some(1), "amd64");
    valid_built.rdepend = "dev-libs/lib:0/1=".into();

    let mut bad_eapi0 = make_binpkg("app-misc/bar-1.0", Some(1), "amd64");
    bad_eapi0.eapi = "0".into();
    bad_eapi0.iuse = parse_iuse("+ssl").unwrap();

    let data = SolverData {
        config: base_config(),
        vdb: VdbIndex::default(),
        repos: RepoIndex::default(),
        binpkgs: BinpkgIndex::from_packages(vec![valid_built, bad_eapi0]),
    };
    let req = ResolveRequest {
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            usepkgonly: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni = make_universe(&data, &req);
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);
    assert!(provider.cached_binpkg_meta(0).excluded.is_none());
    assert!(matches!(
        provider.cached_binpkg_meta(1).excluded,
        Some(ExclusionTag::InvalidMetadata { .. })
    ));
}

#[test]
fn h7_check_binpkg_user_patches_handles_absent_matching_mismatched_and_disabled() {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tmp = std::env::temp_dir().join(format!(
        "mortis-h7-patches-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let empty_root = tmp.join("empty");
    let patched_root = tmp.join("patched");
    let patch_dir = patched_root.join("etc/portage/patches/app-misc/foo");
    std::fs::create_dir_all(&empty_root).unwrap();
    std::fs::create_dir_all(&patch_dir).unwrap();
    std::fs::write(patch_dir.join("fix.patch"), "diff --git a/x b/x\n").unwrap();

    let empty_cfg = PortageConfig {
        config_root: empty_root.clone(),
        ..base_config()
    };
    let patched_cfg = PortageConfig {
        config_root: patched_root.clone(),
        ..base_config()
    };
    let cpv: mortis_pms::Cpv = "app-misc/foo-1.0".parse().unwrap();
    let probe_binpkgs =
        BinpkgIndex::from_packages(vec![make_binpkg("app-misc/foo-1.0", Some(1), "amd64")]);
    let empty_digests = collect_user_patch_digests(&empty_cfg, &probe_binpkgs);
    let patch_digests = collect_user_patch_digests(&patched_cfg, &probe_binpkgs);
    let expected_digest = patch_digests
        .get(&(cpv.clone(), "0".to_owned()))
        .cloned()
        .unwrap_or_default();
    assert!(!expected_digest.is_empty());

    let mut binpkgs = BinpkgIndex::from_packages(vec![
        make_binpkg("app-misc/foo-1.0", Some(1), "amd64"),
        make_binpkg("app-misc/foo-1.0", Some(2), "amd64"),
        make_binpkg("app-misc/foo-1.0", Some(3), "amd64"),
    ]);
    // idx 0: no USER_PATCHES; idx 1: matching (uppercase hex); idx 2: stale digest
    binpkgs.set_user_patches(1, expected_digest.to_ascii_uppercase());
    binpkgs.set_user_patches(2, "deadbeef".into());

    let data = SolverData {
        config: base_config(),
        vdb: VdbIndex::default(),
        repos: RepoIndex::default(),
        binpkgs,
    };
    let req = ResolveRequest {
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni_empty = PortageUniverse::from_parts(
        &data.config,
        &data.repos,
        &data.vdb,
        None,
        &data.binpkgs,
        Some(&empty_digests),
        None,
        UniverseOptions::default(),
    );
    let env_empty = SolveEnv::build(&uni_empty, &req, filters.clone(), &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider_empty = PortageProvider::new(&env_empty, &soundness);

    // Absent /etc/portage/patches: unpatched binpkg matches, patched binpkg excluded.
    assert!(
        provider_empty
            .check_binpkg_user_patches(0, &cpv, "0", true)
            .is_none()
    );
    assert!(matches!(
        provider_empty.check_binpkg_user_patches(1, &cpv, "0", true),
        Some(ExclusionTag::BinpkgExcluded { ref reason }) if reason.contains("none active locally")
    ));

    let uni_patched = PortageUniverse::from_parts(
        &data.config,
        &data.repos,
        &data.vdb,
        None,
        &data.binpkgs,
        Some(&patch_digests),
        None,
        UniverseOptions::default(),
    );
    let env_patched = SolveEnv::build(&uni_patched, &req, filters, &mut set_cache).unwrap();
    let provider_patched = PortageProvider::new(&env_patched, &soundness);

    // Active patch: unpatched & wrong-digest binpkgs excluded; uppercase match accepted.
    assert!(matches!(
        provider_patched.check_binpkg_user_patches(0, &cpv, "0", true),
        Some(ExclusionTag::BinpkgExcluded { ref reason })
            if reason.contains("active user patches")
    ));
    assert!(
        provider_patched
            .check_binpkg_user_patches(1, &cpv, "0", true)
            .is_none()
    );
    assert!(matches!(
        provider_patched.check_binpkg_user_patches(2, &cpv, "0", true),
        Some(ExclusionTag::BinpkgExcluded { ref reason })
            if reason.contains("USER_PATCHES digest mismatch")
    ));

    // `--binpkg-respect-user-patches=n` bypasses all mismatches.
    assert!(
        provider_patched
            .check_binpkg_user_patches(0, &cpv, "0", false)
            .is_none()
    );
    assert!(
        provider_patched
            .check_binpkg_user_patches(2, &cpv, "0", false)
            .is_none()
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn m21_vdb_chost_mismatch_triggers_replacement_only_under_usepkgonly_update() {
    let mut cfg = base_config();
    cfg.vars
        .insert("CHOST".into(), "x86_64-pc-linux-gnu".into());
    let vdb = make_vdb_with_fields(
        "app-misc/bar-2.0",
        &[("CHOST", "aarch64-unknown-linux-gnu")],
    );
    let eb = make_ebuild("app-misc/bar-2.0");

    let data = SolverData {
        config: cfg.clone(),
        vdb: VdbIndex::from_packages(vec![vdb]),
        repos: RepoIndex::from_packages(vec![eb]),
        binpkgs: BinpkgIndex::default(),
    };
    let req_pkgonly = ResolveRequest {
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            usepkgonly: true,
            ..Default::default()
        },
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req_pkgonly).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni_pkgonly = make_universe(&data, &req_pkgonly);
    let env_pkgonly = SolveEnv::build(&uni_pkgonly, &req_pkgonly, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env_pkgonly, &soundness);
    let vm = provider.cached_vdb_meta(0);
    assert!(provider.vdb_needs_visible_replacement(0, &vm, true));
    assert!(!provider.vdb_needs_visible_replacement(0, &vm, false));

    // Non-usepkgonly with visible equiv ebuild ignores VDB CHOST mask.
    let req_src = ResolveRequest {
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (f2, _) = ResolveFilters::from_request(&req_src).unwrap();
    let uni_src = make_universe(&data, &req_src);
    let env_src = SolveEnv::build(&uni_src, &req_src, f2, &mut set_cache).unwrap();
    let provider_src = PortageProvider::new(&env_src, &soundness);
    let vm2 = provider_src.cached_vdb_meta(0);
    assert!(!provider_src.vdb_needs_visible_replacement(0, &vm2, true));

    // Explicit ACCEPT_CHOSTS pattern matching aarch64 accepts the VDB package.
    cfg.vars.insert(
        "ACCEPT_CHOSTS".into(),
        "x86_64-pc-linux-gnu aarch64-.*".into(),
    );
    let data_acc = SolverData {
        config: cfg,
        ..data
    };
    let (f3, _) = ResolveFilters::from_request(&req_pkgonly).unwrap();
    let uni_acc = make_universe(&data_acc, &req_pkgonly);
    let env_acc = SolveEnv::build(&uni_acc, &req_pkgonly, f3, &mut set_cache).unwrap();
    let provider_acc = PortageProvider::new(&env_acc, &soundness);
    let vm3 = provider_acc.cached_vdb_meta(0);
    assert!(!provider_acc.vdb_needs_visible_replacement(0, &vm3, true));
}

#[test]
fn m6_dynamic_deps_overlays_vdb_keywords_and_eapi_visibility() {
    // 1. Live ebuild drops KEYWORDS from amd64 -> ~amd64 under --usepkgonly.
    let vdb_kw = make_vdb_with_fields("app-misc/baz-2.0", &[("KEYWORDS", "amd64")]);
    let mut eb_kw = make_ebuild("app-misc/baz-2.0");
    eb_kw.keywords = parse_keywords("~amd64").unwrap();

    // 2. Live ebuild bumps EAPI 6 -> 7 with empty `|| ( opt? ( MIT ) )` in LICENSE.
    let vdb_lic = make_vdb_with_fields(
        "app-misc/lic-1.0",
        &[
            ("EAPI", "6"),
            ("IUSE", "opt"),
            ("LICENSE", "|| ( opt? ( MIT ) )"),
        ],
    );
    let mut eb_lic = make_ebuild("app-misc/lic-1.0");
    eb_lic.eapi = "7".into();
    eb_lic.iuse = parse_iuse("opt").unwrap();
    eb_lic.license = "|| ( opt? ( MIT ) )".into();

    let mut cfg = base_config();
    // Explicit license list (like Gentoo `-* @FREE`) rejects EAPI 7+ `__const__/empty-any-of`
    // while accepting EAPI 6 empty `|| ( )`.
    cfg.vars.insert("ACCEPT_LICENSE".into(), "MIT".into());
    let data = SolverData {
        config: cfg,
        vdb: VdbIndex::from_packages(vec![vdb_kw, vdb_lic]),
        repos: RepoIndex::from_packages(vec![eb_kw, eb_lic]),
        binpkgs: BinpkgIndex::default(),
    };
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);

    for (dynamic_deps, expect_replace) in [(true, true), (false, false)] {
        let req = ResolveRequest {
            binpkg: mortis_plan::BinpkgPolicy {
                usepkg: true,
                usepkgonly: true,
                ..Default::default()
            },
            upgrade: mortis_plan::UpgradePolicy {
                update: true,
                ..Default::default()
            },
            graph: mortis_plan::GraphPolicy {
                dynamic_deps,
                ..Default::default()
            },
            ..Default::default()
        };
        let (filters, _) = ResolveFilters::from_request(&req).unwrap();
        let uni = make_universe(&data, &req);
        let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
        let soundness = SoundnessState::default();
        let provider = PortageProvider::new(&env, &soundness);
        let vm_kw = provider.cached_vdb_meta(0);
        assert_eq!(
            provider.vdb_needs_visible_replacement(0, &vm_kw, true),
            expect_replace,
            "keywords overlay with dynamic_deps={dynamic_deps}"
        );
        let vm_lic = provider.cached_vdb_meta(1);
        assert_eq!(
            provider.vdb_needs_visible_replacement(1, &vm_lic, false),
            expect_replace,
            "EAPI 6->7 LICENSE empty-any-of overlay with dynamic_deps={dynamic_deps}"
        );
    }
}

#[test]
fn low_binpkg_changed_deps_respects_eapi_empty_any_of() {
    let mut eb7 = make_ebuild("app-misc/e7-1.0");
    eb7.eapi = "7".into();
    eb7.iuse = parse_iuse("foo").unwrap();
    let mut bin7 = make_binpkg("app-misc/e7-1.0", Some(1), "amd64");
    bin7.eapi = "7".into();
    bin7.iuse = parse_iuse("foo").unwrap();
    bin7.rdepend = "|| ( foo? ( dev-libs/a ) )".into();

    let mut eb6 = make_ebuild("app-misc/e6-1.0");
    eb6.eapi = "6".into();
    eb6.iuse = parse_iuse("foo").unwrap();
    let mut bin6 = make_binpkg("app-misc/e6-1.0", Some(1), "amd64");
    bin6.eapi = "6".into();
    bin6.iuse = parse_iuse("foo").unwrap();
    bin6.rdepend = "|| ( foo? ( dev-libs/a ) )".into();

    let data = SolverData {
        config: base_config(),
        vdb: VdbIndex::default(),
        repos: RepoIndex::from_packages(vec![eb7, eb6]),
        binpkgs: BinpkgIndex::from_packages(vec![bin7, bin6]),
    };
    let req = ResolveRequest {
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            binpkg_changed_deps: Some(true),
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni = make_universe(&data, &req);
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);

    assert_eq!(
        provider.cached_binpkg_meta(0).excluded,
        Some(ExclusionTag::BinpkgChangedDeps)
    );
    assert_eq!(provider.cached_binpkg_meta(1).excluded, None);
}
