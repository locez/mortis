use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use mortis_plan::{Digests, ResolveRequest};
use mortis_pms::{parse_iuse, parse_keywords};
use mortis_store::cache::{RepoIndex, RepoPkg, parse_md5_cache_entry};
use mortis_store::config::{PortageConfig, PortageSetExpander, ProfileNode};
use mortis_store::packages::{BinpkgEntry, BinpkgIndex};
use mortis_store::vdb::VdbIndex;

use crate::SolverData;
use crate::model::ExclusionTag;
use crate::provider::PortageProvider;
use crate::provider::exclude::ResolveFilters;
use crate::sets::SetExpansionCache;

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
        usepkg: true,
        usepkgonly: true,
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let provider = PortageProvider::new(&data, &req, filters, None, &mut set_cache);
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
        usepkg: true,
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let provider = PortageProvider::new(&data, &req, filters, None, &mut set_cache);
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
        usepkg: true,
        getbinpkg: true,
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let provider = PortageProvider::new(&data, &req, filters, None, &mut set_cache);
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
        usepkg: true,
        binpkg_respect_use: Some(true),
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let provider = PortageProvider::new(&data, &req, filters, None, &mut set_cache);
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
        usepkg: true,
        usepkgonly: true,
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let provider = PortageProvider::new(&data, &req, filters, None, &mut set_cache);
    assert!(provider.cached_binpkg_meta(0).excluded.is_none());
    assert!(matches!(
        provider.cached_binpkg_meta(1).excluded,
        Some(ExclusionTag::InvalidMetadata { .. })
    ));
}
