use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::{ActionKind, ResolveRequest};
use mortis_pms::{parse_iuse, parse_keywords};
use mortis_store::cache::{RepoIndex, RepoPkg, parse_md5_cache_entry};
use mortis_store::config::{PortageConfig, PortageSetExpander, ProfileNode, RepoConfig};
use mortis_store::packages::{BinpkgEntry, BinpkgIndex};
use mortis_store::vdb::{VdbIndex, VdbPkg, load_vdb_pkg};

use crate::model::ExclusionTag;
use crate::provider::PortageProvider;
use crate::provider::exclude::ResolveFilters;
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
        update: true,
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
            update: true,
            newuse,
            changed_use,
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
        usepkg: true,
        usepkgonly: true,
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
        let provider = PortageProvider::new(&data, &req, filters, None, &mut set_cache);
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
        usepkg: true,
        changed_slot: true,
        ..Default::default()
    };
    let plan = Engine::resolve_loaded(&data, &req);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(plan.actions.is_empty(), "{:?}", plan.actions);
}
