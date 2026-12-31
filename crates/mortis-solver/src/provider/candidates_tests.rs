use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::{ActionKind, ChangeKind, ResolveRequest};
use mortis_pms::{parse_iuse, parse_keywords};
use mortis_store::cache::{RepoIndex, RepoPkg, parse_md5_cache_entry};
use mortis_store::config::{PortageConfig, PortageSetExpander, ProfileNode, RepoConfig};
use mortis_store::packages::{BinpkgEntry, BinpkgIndex};
use mortis_store::vdb::{VdbIndex, VdbPkg, load_vdb_pkg};

use crate::model::ExclusionTag;
use crate::provider::exclude::ResolveFilters;
use crate::provider::{PortageProvider, SolveEnv, SoundnessState};
use crate::sets::SetExpansionCache;
use crate::{Engine, SolverData};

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
        repos: vec![RepoConfig {
            name: "gentoo".into(),
            location: PathBuf::from("/nonexistent/gentoo"),
            priority: -1000,
            ..RepoConfig::default()
        }],
        ..Default::default()
    }
}

fn make_repo(cpv: &str, repo: &str) -> RepoPkg {
    let cpv: mortis_pms::Cpv = cpv.parse().unwrap();
    parse_md5_cache_entry(&cpv, repo, "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\n").unwrap()
}

fn make_vdb(cpv: &str, repo: &str) -> VdbPkg {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let cpv: mortis_pms::Cpv = cpv.parse().unwrap();
    let root = std::env::temp_dir().join(format!(
        "mortis-cand-test-{}-{}",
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
    ] {
        std::fs::write(dir.join(k), v).unwrap();
    }
    std::fs::write(dir.join("repository"), format!("{repo}\n")).unwrap();
    let pkg = load_vdb_pkg(&root, &cpv).unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&root);
    pkg
}

fn make_binpkg(
    cpv: &str,
    build_id: u64,
    build_time: u64,
    iuse: &str,
    use_on: &[&str],
) -> BinpkgEntry {
    let cpv: mortis_pms::Cpv = cpv.parse().unwrap();
    let path = PathBuf::from(format!("{}-{build_id}.gpkg.tar", cpv.pf()));
    BinpkgEntry {
        cpn: cpv.cpn(),
        cpv,
        slot: "0".parse().unwrap(),
        build_id: Some(build_id),
        build_time,
        mtime: Some(build_time as i64),
        size: Some(1024),
        digests: Default::default(),
        path,
        base_uri: None,
        cross_origin_uri: false,
        binhost: None,
        is_remote: false,
        verify_signature: None,
        chost: None,
        repo: "gentoo".into(),
        eapi: "8".into(),
        keywords: parse_keywords("amd64").unwrap(),
        iuse: parse_iuse(iuse).unwrap(),
        iuse_effective: None,
        use_enabled: use_on.iter().map(|s| (*s).to_owned()).collect(),
        rdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        depend: String::new(),
        bdepend: String::new(),
        license: "MIT".into(),
        restrict: String::new(),
        properties: String::new(),
        defined_phases: Vec::new(),
    }
}

#[test]
fn h2_higher_priority_overlay_beats_installed_repo_affinity() {
    let mut cfg = base_config();
    cfg.repos.push(RepoConfig {
        name: "ovl".into(),
        location: PathBuf::from("/nonexistent/ovl"),
        priority: 50,
        ..RepoConfig::default()
    });
    let data = SolverData {
        config: cfg,
        vdb: VdbIndex::from_packages(vec![make_vdb("app-misc/foo-1.0", "gentoo")]),
        repos: RepoIndex::from_packages(vec![
            make_repo("app-misc/foo-1.0", "gentoo"),
            make_repo("app-misc/foo-1.0", "ovl"),
            make_repo("app-misc/foo-2.0", "gentoo"),
            make_repo("app-misc/foo-2.0", "ovl"),
        ]),
        binpkgs: BinpkgIndex::default(),
    };

    // Upgrade `-u`: selects foo-2.0::ovl (priority 50 > -1000).
    let req_u = ResolveRequest {
        targets: vec!["app-misc/foo".into()],
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let plan_u = Engine::resolve_loaded(&data, &req_u);
    assert!(plan_u.is_resolved(), "{:?}", plan_u.conflict);
    assert_eq!(plan_u.actions[0].cpv, "app-misc/foo-2.0");
    assert_eq!(plan_u.actions[0].repo.as_deref(), Some("ovl"));

    // Unselective reinstall `=app-misc/foo-1.0`: selects foo-1.0::ovl.
    let req_eq = ResolveRequest {
        targets: vec!["=app-misc/foo-1.0".into()],
        ..Default::default()
    };
    let plan_eq = Engine::resolve_loaded(&data, &req_eq);
    assert!(plan_eq.is_resolved(), "{:?}", plan_eq.conflict);
    assert_eq!(plan_eq.actions[0].cpv, "app-misc/foo-1.0");
    assert_eq!(plan_eq.actions[0].repo.as_deref(), Some("ovl"));
}

#[test]
fn m1_newuse_and_changed_use_ignore_implicit_profile_flag_toggles() {
    let mut cfg = base_config();
    cfg.profiles[0]
        .make_defaults
        .insert("IUSE_IMPLICIT".into(), "implicit_flag".into());
    cfg.make_conf.insert("USE".into(), "implicit_flag".into());

    let mut vdb = make_vdb("app-misc/foo-1.0", "gentoo");
    vdb.iuse = parse_iuse("ssl").unwrap();
    vdb.iuse_effective = Some(BTreeSet::from(["ssl".into(), "stale_flag".into()]));
    vdb.use_enabled = BTreeSet::from(["amd64".into()]);

    let mut eb = make_repo("app-misc/foo-1.0", "gentoo");
    eb.iuse = parse_iuse("ssl").unwrap();

    let data = SolverData {
        config: cfg,
        vdb: VdbIndex::from_packages(vec![vdb]),
        repos: RepoIndex::from_packages(vec![eb]),
        binpkgs: BinpkgIndex::default(),
    };
    for (newuse, changed_use) in [(true, false), (false, true)] {
        let req = ResolveRequest {
            targets: vec!["app-misc/foo".into()],
            upgrade: mortis_plan::UpgradePolicy {
                update: true,
                newuse,
                changed_use,
                ..Default::default()
            },
            ..Default::default()
        };
        let plan = Engine::resolve_loaded(&data, &req);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        assert!(
            plan.actions.is_empty(),
            "toggling implicit profile flag must not trigger -N/-U rebuild: {:?}",
            plan.actions
        );
    }
}

#[test]
fn m3_usepkgonly_ranks_newest_build_time_ahead_of_use_mismatch() {
    let mut cfg = base_config();
    cfg.make_conf.insert("USE".into(), "a".into());
    let data = SolverData {
        config: cfg,
        vdb: VdbIndex::default(),
        repos: RepoIndex::default(),
        binpkgs: BinpkgIndex::from_packages(vec![
            make_binpkg("app-misc/foo-1.0", 1, 100, "a b", &["a"]),
            make_binpkg("app-misc/foo-1.0", 2, 200, "a b", &["b"]),
        ]),
    };
    let req = ResolveRequest {
        targets: vec!["app-misc/foo".into()],
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            usepkgonly: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let plan = Engine::resolve_loaded(&data, &req);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(plan.actions[0].kind, ActionKind::Binpkg);
    assert_eq!(plan.actions[0].build_id, Some(2));
}

#[test]
fn m5_eapis_banned_is_qa_only_and_never_masks_sat_candidates() {
    let mut cfg = base_config();
    cfg.repos[0].eapis_banned.insert("6".into());
    let mut eb = make_repo("app-misc/foo-1.0", "gentoo");
    eb.eapi = "6".into();
    let data = SolverData {
        config: cfg,
        vdb: VdbIndex::default(),
        repos: RepoIndex::from_packages(vec![eb]),
        binpkgs: BinpkgIndex::default(),
    };
    let req = ResolveRequest {
        targets: vec!["app-misc/foo".into()],
        ..Default::default()
    };
    let plan = Engine::resolve_loaded(&data, &req);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(plan.actions[0].cpv, "app-misc/foo-1.0");
}

#[test]
fn m16_lazy_candidate_validation_skips_invalid_highest_version() {
    type RepoMut = fn(&mut RepoPkg);
    let cases: [(&str, RepoMut); 8] = [
        ("eapi0_iuse_default", |p| {
            p.eapi = "0".into();
            p.iuse = parse_iuse("+ssl").unwrap();
        }),
        ("undeclared_rdepend_cond", |p| {
            p.rdepend = "ghost? ( dev-libs/a )".into();
        }),
        ("undeclared_atom_use_cond", |p| {
            p.rdepend = "dev-libs/a[ghost?]".into();
        }),
        ("unbuilt_built_slot_operator", |p| {
            p.rdepend = "dev-libs/a:0/1=".into();
        }),
        ("eapi3_required_use", |p| {
            p.eapi = "3".into();
            p.iuse = parse_iuse("a b").unwrap();
            p.required_use = "|| ( a b )".into();
        }),
        ("undeclared_license_cond", |p| {
            p.license = "ghost? ( MIT )".into();
        }),
        ("undeclared_src_uri_cond", |p| {
            p.src_uri = "ghost? ( https://example.com/a.tar.gz )".into();
        }),
        ("eapi7_src_uri_fetch_plus", |p| {
            p.eapi = "7".into();
            p.src_uri = "fetch+https://example.com/a.tar.gz".into();
        }),
    ];

    for (label, mutate) in cases {
        let mut bad = make_repo("app-misc/foo-2.0", "gentoo");
        mutate(&mut bad);
        let good = make_repo("app-misc/foo-1.0", "gentoo");
        let data = SolverData {
            config: base_config(),
            vdb: VdbIndex::default(),
            repos: RepoIndex::from_packages(vec![good, bad, make_repo("dev-libs/a-1.0", "gentoo")]),
            binpkgs: BinpkgIndex::default(),
        };
        let req = ResolveRequest {
            targets: vec!["app-misc/foo".into()],
            ..Default::default()
        };
        let (filters, _) = ResolveFilters::from_request(&req).unwrap();
        let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
        let uni = crate::universe::PortageUniverse::from_parts(
            &data.config,
            &data.repos,
            &data.vdb,
            None,
            &data.binpkgs,
            None,
            None,
            crate::universe::UniverseOptions::default(),
        );
        let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
        let soundness = SoundnessState::default();
        let provider = PortageProvider::new(&env, &soundness);
        assert!(
            matches!(
                provider.cached_repo_meta(1).excluded,
                Some(ExclusionTag::InvalidMetadata { .. })
            ),
            "{label}: expected InvalidMetadata, got {:?}",
            provider.cached_repo_meta(1).excluded
        );
        let plan = Engine::resolve_loaded(&data, &req);
        assert!(plan.is_resolved(), "{label}: {:?}", plan.conflict);
        assert_eq!(plan.actions[0].cpv, "app-misc/foo-1.0", "{label}");
    }
}

#[test]
fn changed_slot_checks_equiv_ebuild_not_stale_binpkg() {
    let mut vdb = make_vdb("app-misc/foo-1.0", "gentoo");
    vdb.slot = "0/1".parse().unwrap();
    let mut bin = make_binpkg("app-misc/foo-1.0", 1, 200, "", &[]);
    bin.slot = "0/2".parse().unwrap();
    // No equivalent repo ebuild exists -> `--changed-slot` must not trigger from binpkg alone.
    let data = SolverData {
        config: base_config(),
        vdb: VdbIndex::from_packages(vec![vdb]),
        repos: RepoIndex::default(),
        binpkgs: BinpkgIndex::from_packages(vec![bin]),
    };
    let req = ResolveRequest {
        targets: vec!["app-misc/foo".into()],
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            ..Default::default()
        },
        upgrade: mortis_plan::UpgradePolicy {
            changed_slot: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let plan = Engine::resolve_loaded(&data, &req);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(plan.actions.is_empty(), "{:?}", plan.actions);
}

#[test]
fn m21_and_m6_usepkgonly_downgrades_chost_and_dynamic_keyword_mismatched_vdb() {
    let mut cfg = base_config();
    cfg.vars
        .insert("CHOST".into(), "x86_64-pc-linux-gnu".into());

    let mut vdb_chost = make_vdb("app-misc/bar-2.0", "gentoo");
    vdb_chost.chost = "aarch64-unknown-linux-gnu".into();
    let mut bin_chost = make_binpkg("app-misc/bar-1.0", 1, 200, "", &[]);
    bin_chost.chost = Some("x86_64-pc-linux-gnu".into());

    let vdb_kw = make_vdb("app-misc/baz-2.0", "gentoo");
    let mut eb_kw_dropped = make_repo("app-misc/baz-2.0", "gentoo");
    eb_kw_dropped.keywords = parse_keywords("~amd64").unwrap();
    let bin_kw_old = make_binpkg("app-misc/baz-1.0", 1, 200, "", &[]);

    let data = SolverData {
        config: cfg,
        vdb: VdbIndex::from_packages(vec![vdb_chost, vdb_kw]),
        repos: RepoIndex::from_packages(vec![
            make_repo("app-misc/bar-1.0", "gentoo"),
            make_repo("app-misc/bar-2.0", "gentoo"),
            make_repo("app-misc/baz-1.0", "gentoo"),
            eb_kw_dropped,
        ]),
        binpkgs: BinpkgIndex::from_packages(vec![bin_chost, bin_kw_old]),
    };

    // M21: VDB CHOST mismatch downgrades to matching binpkg under `-u -K`.
    let req_chost = ResolveRequest {
        targets: vec!["app-misc/bar".into()],
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            ..Default::default()
        },
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            usepkgonly: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let plan_chost = Engine::resolve_loaded(&data, &req_chost);
    assert!(plan_chost.is_resolved(), "{:?}", plan_chost.conflict);
    assert_eq!(plan_chost.actions.len(), 1);
    assert_eq!(plan_chost.actions[0].kind, ActionKind::Binpkg);
    assert_eq!(plan_chost.actions[0].change, ChangeKind::Downgrade);
    assert_eq!(plan_chost.actions[0].cpv, "app-misc/bar-1.0");

    // M6: dynamic-deps=y sees live ~amd64 keyword drop and downgrades to baz-1.0.
    let req_dyn_y = ResolveRequest {
        targets: vec!["app-misc/baz".into()],
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            ..Default::default()
        },
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            usepkgonly: true,
            ..Default::default()
        },
        graph: mortis_plan::GraphPolicy {
            dynamic_deps: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let plan_dyn_y = Engine::resolve_loaded(&data, &req_dyn_y);
    assert!(plan_dyn_y.is_resolved(), "{:?}", plan_dyn_y.conflict);
    assert_eq!(plan_dyn_y.actions.len(), 1);
    assert_eq!(plan_dyn_y.actions[0].cpv, "app-misc/baz-1.0");
    assert_eq!(plan_dyn_y.actions[0].change, ChangeKind::Downgrade);

    // M6: dynamic-deps=n keeps installed baz-2.0 (VDB still has amd64).
    let req_dyn_n = ResolveRequest {
        graph: mortis_plan::GraphPolicy {
            dynamic_deps: false,
            ..Default::default()
        },
        ..req_dyn_y
    };
    let plan_dyn_n = Engine::resolve_loaded(&data, &req_dyn_n);
    assert!(plan_dyn_n.is_resolved(), "{:?}", plan_dyn_n.conflict);
    assert!(plan_dyn_n.actions.is_empty(), "{:?}", plan_dyn_n.actions);
}

#[test]
fn m10_buildpkg_proactive_schedules_rebuild_only_when_current_binpkg_missing() {
    let mut cfg = base_config();
    cfg.features.insert("buildpkg".into());
    cfg.features.insert("buildpkg-proactive".into());
    cfg.make_conf.insert("USE".into(), "ssl".into());

    let mut eb = make_repo("app-misc/foo-1.0", "gentoo");
    eb.iuse = parse_iuse("ssl").unwrap();
    let mut vdb = make_vdb("app-misc/foo-1.0", "gentoo");
    vdb.iuse = parse_iuse("ssl").unwrap();
    vdb.use_enabled = BTreeSet::from(["amd64".into(), "ssl".into()]);

    let req_u = ResolveRequest {
        targets: vec!["app-misc/foo".into()],
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            ..Default::default()
        },
        ..Default::default()
    };

    // 1. No binpkg -> `-u` schedules `[ebuild R]`, `-n` does not.
    let data_none = SolverData {
        config: cfg.clone(),
        vdb: VdbIndex::from_packages(vec![vdb.clone()]),
        repos: RepoIndex::from_packages(vec![eb.clone()]),
        binpkgs: BinpkgIndex::default(),
    };
    let plan_u = Engine::resolve_loaded(&data_none, &req_u);
    assert!(plan_u.is_resolved(), "{:?}", plan_u.conflict);
    assert_eq!(plan_u.actions.len(), 1);
    assert_eq!(plan_u.actions[0].kind, ActionKind::Ebuild);
    assert_eq!(plan_u.actions[0].change, ChangeKind::Reinstall);

    let plan_n = Engine::resolve_loaded(
        &data_none,
        &ResolveRequest {
            targets: vec!["app-misc/foo".into()],
            selection: mortis_plan::SelectionPolicy {
                noreplace: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert!(plan_n.actions.is_empty(), "{:?}", plan_n.actions);

    // 1b. `--buildpkg-exclude` suppresses proactive rebuilds for matching atoms.
    let plan_excl = Engine::resolve_loaded(
        &data_none,
        &ResolveRequest {
            selection: mortis_plan::SelectionPolicy {
                buildpkg_exclude: vec!["app-misc/foo".into()],
                ..Default::default()
            },
            ..req_u.clone()
        },
    );
    assert!(
        plan_excl.actions.is_empty(),
        "expected --buildpkg-exclude to skip proactive rebuild, got: {:?}",
        plan_excl.actions
    );

    // 2. Matching local binpkg -> no rebuild (even with `--usepkg-exclude`).
    let bin_ok = make_binpkg("app-misc/foo-1.0", 1, 200, "ssl", &["amd64", "ssl"]);
    let data_ok = SolverData {
        binpkgs: BinpkgIndex::from_packages(vec![bin_ok]),
        ..data_none
    };
    let plan_ok = Engine::resolve_loaded(
        &data_ok,
        &ResolveRequest {
            selection: mortis_plan::SelectionPolicy {
                usepkg_exclude: vec!["app-misc/foo".into()],
                ..Default::default()
            },
            ..req_u.clone()
        },
    );
    assert!(plan_ok.actions.is_empty(), "{:?}", plan_ok.actions);

    // 3. USE-mismatched local binpkg -> triggers `[ebuild R]`.
    let bin_stale = make_binpkg("app-misc/foo-1.0", 1, 200, "ssl", &["amd64"]);
    let data_stale = SolverData {
        binpkgs: BinpkgIndex::from_packages(vec![bin_stale]),
        ..data_ok
    };
    let plan_stale = Engine::resolve_loaded(&data_stale, &req_u);
    assert_eq!(plan_stale.actions.len(), 1);
    assert_eq!(plan_stale.actions[0].kind, ActionKind::Ebuild);

    // 4. Remote-only binpkg: triggers rebuild without `-g`, satisfied with `-g`.
    let mut bin_remote = make_binpkg("app-misc/foo-1.0", 1, 200, "ssl", &["amd64", "ssl"]);
    bin_remote.is_remote = true;
    let data_remote = SolverData {
        binpkgs: BinpkgIndex::from_packages(vec![bin_remote]),
        ..data_stale
    };
    assert_eq!(
        Engine::resolve_loaded(&data_remote, &req_u).actions.len(),
        1
    );
    assert!(
        Engine::resolve_loaded(
            &data_remote,
            &ResolveRequest {
                binpkg: mortis_plan::BinpkgPolicy {
                    getbinpkg: true,
                    usepkg: true,
                    ..Default::default()
                },
                ..req_u.clone()
            },
        )
        .actions
        .is_empty()
    );

    // 5. `buildsyspkg` (without `buildpkg`) rebuilds `@system` only; live ebuild honors `buildpkg-live`.
    let mut cfg_sys = base_config();
    cfg_sys.features.insert("buildsyspkg".into());
    cfg_sys.features.insert("buildpkg-proactive".into());
    cfg_sys.sets.system = vec!["app-misc/sys".into()];
    let mut eb_live = make_repo("app-misc/live-9999", "gentoo");
    eb_live.properties = "live".into();
    let vdb_live = make_vdb("app-misc/live-9999", "gentoo");
    let data_sys = SolverData {
        config: cfg_sys,
        vdb: VdbIndex::from_packages(vec![
            make_vdb("app-misc/sys-1.0", "gentoo"),
            make_vdb("app-misc/nonsys-1.0", "gentoo"),
            vdb_live,
        ]),
        repos: RepoIndex::from_packages(vec![
            make_repo("app-misc/sys-1.0", "gentoo"),
            make_repo("app-misc/nonsys-1.0", "gentoo"),
            eb_live,
        ]),
        binpkgs: BinpkgIndex::default(),
    };
    let p_sys = Engine::resolve_loaded(
        &data_sys,
        &ResolveRequest {
            targets: vec!["app-misc/sys".into(), "app-misc/nonsys".into()],
            upgrade: mortis_plan::UpgradePolicy {
                update: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert_eq!(p_sys.actions.len(), 1);
    assert_eq!(p_sys.actions[0].cpv, "app-misc/sys-1.0");

    // Live package without `buildpkg-live` is skipped; with `buildpkg-live` it rebuilds.
    let mut cfg_live = cfg;
    let data_live = SolverData {
        config: cfg_live.clone(),
        ..data_sys
    };
    let req_live = ResolveRequest {
        targets: vec!["app-misc/live".into()],
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(
        Engine::resolve_loaded(&data_live, &req_live)
            .actions
            .is_empty()
    );
    cfg_live.features.insert("buildpkg-live".into());
    let data_live_on = SolverData {
        config: cfg_live,
        ..data_live
    };
    assert_eq!(
        Engine::resolve_loaded(&data_live_on, &req_live)
            .actions
            .len(),
        1
    );
}

#[test]
fn rebuilt_binaries_timestamp_gates_replacement() {
    let mut vdb = make_vdb("app-misc/foo-1.0", "gentoo");
    vdb.build_time = 200;

    let run = |bin_bt: u64, ts: Option<u64>| {
        let bin = make_binpkg("app-misc/foo-1.0", 1, bin_bt, "", &["amd64"]);
        let data = SolverData {
            config: base_config(),
            vdb: VdbIndex::from_packages(vec![vdb.clone()]),
            repos: RepoIndex::from_packages(vec![make_repo("app-misc/foo-1.0", "gentoo")]),
            binpkgs: BinpkgIndex::from_packages(vec![bin]),
        };
        let req = ResolveRequest {
            targets: vec!["app-misc/foo".into()],
            upgrade: mortis_plan::UpgradePolicy {
                update: true,
                deep: true,
                ..Default::default()
            },
            binpkg: mortis_plan::BinpkgPolicy {
                usepkg: true,
                usepkgonly: true,
                rebuilt_binaries: Some(true),
                rebuilt_binaries_timestamp: ts,
                ..Default::default()
            },
            ..Default::default()
        };
        Engine::resolve_loaded(&data, &req).actions
    };

    // Unset timestamp: any non-zero `bt != vdb_bt` (even older 150) triggers replacement.
    assert_eq!(run(150, None).len(), 1);
    assert!(run(200, None).is_empty());

    // Set timestamp: requires `bt > vdb_bt && bt >= ts`.
    assert!(run(150, Some(100)).is_empty());
    assert!(run(250, Some(260)).is_empty());
    assert_eq!(run(260, Some(260)).len(), 1);
    assert_eq!(run(300, Some(260)).len(), 1);
}

#[test]
fn preferred_visible_subslot_picks_beats_vdb_rebuilt_binpkg_under_newrepo() {
    // Regression: VDB `liba-1.0::ovl` (`0/1`, bt=100), ebuild `liba-1.0::ovl`
    // (`0/1`, prio=100), rebuilt binpkg `liba-1.0::gentoo` (`0/2`, bt=200,
    // prio=0) under `--newrepo --usepkg --rebuilt-binaries`.
    // `best_opt` is `1.0::ovl` (`0/1`), `repo_change == false`, `has_rebuilt == true`.
    // `preferred_visible_subslot` must return the `beats_vdb`-winning binpkg's
    // subslot (`"2"`), matching `build_pkg_slot_candidates`!
    let mut cfg = base_config();
    cfg.repos.push(mortis_store::config::RepoConfig {
        name: "ovl".into(),
        location: std::path::PathBuf::from("/nonexistent/ovl"),
        priority: 100,
        ..Default::default()
    });
    let mut vdb = make_vdb("dev-libs/liba-1.0", "ovl");
    vdb.slot = "0/1".parse().unwrap();
    vdb.build_time = 100;
    let mut eb_ovl = make_repo("dev-libs/liba-1.0", "ovl");
    eb_ovl.slot = "0/1".parse().unwrap();
    let mut bin_gentoo = make_binpkg("dev-libs/liba-1.0", 2, 200, "", &["amd64"]);
    bin_gentoo.slot = "0/2".parse().unwrap();
    bin_gentoo.repo = "gentoo".into();

    let mut vdb_consumer = make_vdb("app-misc/consumer-1.0", "gentoo");
    vdb_consumer.rdepend = "dev-libs/liba:0/1=".into();
    let mut eb_consumer = make_repo("app-misc/consumer-1.0", "gentoo");
    eb_consumer.rdepend = "dev-libs/liba:=".into();

    let repos = RepoIndex::from_packages(vec![eb_ovl, eb_consumer]);
    let vdb_idx = VdbIndex::from_packages(vec![vdb, vdb_consumer]);
    let binpkgs = BinpkgIndex::from_packages(vec![bin_gentoo]);
    let req = ResolveRequest {
        targets: vec!["dev-libs/liba".into()],
        upgrade: mortis_plan::UpgradePolicy {
            newrepo: true,
            ..Default::default()
        },
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            rebuilt_binaries: Some(true),
            ..Default::default()
        },
        ..Default::default()
    };
    let uni = crate::universe::PortageUniverse::from_parts(
        &cfg,
        &repos,
        &vdb_idx,
        None,
        &binpkgs,
        None,
        None,
        crate::universe::UniverseOptions::default(),
    );
    let (filters, _) = crate::provider::exclude::ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);

    let cpn: mortis_pms::Cpn = "dev-libs/liba".parse().unwrap();
    assert_eq!(
        provider.preferred_visible_subslot(&cpn, "0").as_deref(),
        Some("2"),
        "preferred_visible_subslot must return the beats_vdb-winning binpkg subslot"
    );
    assert!(
        provider.vdb_has_pending_subslot_upgrade(1),
        "consumer-1.0 must see pending subslot upgrade 1 -> 2 from rebuilt binpkg"
    );
}
