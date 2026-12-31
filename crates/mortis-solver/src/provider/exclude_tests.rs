use std::path::PathBuf;

use mortis_plan::ResolveRequest;
use mortis_pms::{Cpv, Slot};
use mortis_store::config::{PortageConfig, RepoConfig};

use super::ResolveFilters;

fn repo_cfg(name: &str, excl: &[&str], incl: &[&str]) -> RepoConfig {
    RepoConfig {
        name: name.into(),
        location: PathBuf::from(format!("/nonexistent/{name}")),
        usepkg_exclude: excl.iter().map(|s| (*s).to_owned()).collect(),
        usepkg_include: incl.iter().map(|s| (*s).to_owned()).collect(),
        ..RepoConfig::default()
    }
}

fn build_filters(req: &ResolveRequest, repos: Vec<RepoConfig>) -> (ResolveFilters, Vec<String>) {
    let (filters, mut warnings) = ResolveFilters::from_request(req).unwrap();
    let cfg = PortageConfig {
        repos,
        ..Default::default()
    };
    let filters = filters.with_repo_config(&cfg, &mut warnings);
    (filters, warnings)
}

fn is_excluded(f: &ResolveFilters, cpv: &str, repo: &str) -> bool {
    let cpv: Cpv = cpv.parse().unwrap();
    let slot: Slot = "0".parse().unwrap();
    f.check_binpkg_exclusion(&cpv, &slot, Some(repo), None, false, false)
        .is_some()
}

#[test]
fn m4_cli_usepkg_include_overrides_repo_usepkg_exclude() {
    let req = ResolveRequest {
        selection: mortis_plan::SelectionPolicy {
            usepkg_include: vec!["app-misc/foo".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let (f, warnings) = build_filters(&req, vec![repo_cfg("gentoo", &["app-misc/foo"], &[])]);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("overridden by --usepkg-include")),
        "{warnings:?}"
    );
    assert!(!is_excluded(&f, "app-misc/foo-1.0", "gentoo"));
    assert!(is_excluded(&f, "app-misc/bar-1.0", "gentoo"));
}

#[test]
fn m4_cli_usepkg_exclude_overrides_repo_usepkg_include() {
    let req = ResolveRequest {
        selection: mortis_plan::SelectionPolicy {
            usepkg_exclude: vec!["app-misc/foo".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let (f, warnings) = build_filters(&req, vec![repo_cfg("gentoo", &[], &["app-misc/foo"])]);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("overridden by --usepkg-exclude")),
        "{warnings:?}"
    );
    assert!(is_excluded(&f, "app-misc/foo-1.0", "gentoo"));
    // Removing the only repo usepkg-include leaves the global whitelist empty,
    // so sibling packages remain eligible.
    assert!(!is_excluded(&f, "app-misc/bar-1.0", "gentoo"));
    assert!(!is_excluded(&f, "app-misc/bar-1.0", "overlay"));
}

#[test]
fn m4_repo_usepkg_include_merges_into_global_whitelist_scoped_by_repo() {
    let req = ResolveRequest::default();
    let (f, _) = build_filters(
        &req,
        vec![
            repo_cfg("gentoo", &[], &[]),
            repo_cfg("overlay", &["app-misc/blocked"], &["app-misc/*"]),
        ],
    );
    assert!(is_excluded(&f, "app-misc/blocked-1.0", "overlay"));
    assert!(!is_excluded(&f, "app-misc/allowed-1.0", "overlay"));
    assert!(is_excluded(&f, "dev-libs/other-1.0", "overlay"));
    // Portage `depgraph._frozen_depgraph_config` (`VIS-02`): repo usepkg-include merges as
    // `atom::repo` into global `usepkg_include`, restricting other repos too.
    assert!(is_excluded(&f, "app-misc/allowed-1.0", "gentoo"));
    assert!(is_excluded(&f, "dev-libs/gentoo-pkg-1.0", "gentoo"));
}

#[test]
fn m4_cli_and_multi_repo_usepkg_include_form_union() {
    let req = ResolveRequest {
        selection: mortis_plan::SelectionPolicy {
            usepkg_include: vec!["dev-libs/cli-ok".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let (f, _) = build_filters(
        &req,
        vec![
            repo_cfg("gentoo", &[], &["app-misc/a"]),
            repo_cfg("overlay", &[], &["app-misc/b"]),
        ],
    );
    assert!(!is_excluded(&f, "dev-libs/cli-ok-1.0", "gentoo"));
    assert!(!is_excluded(&f, "dev-libs/cli-ok-1.0", "overlay"));
    assert!(!is_excluded(&f, "app-misc/a-1.0", "gentoo"));
    assert!(is_excluded(&f, "app-misc/a-1.0", "overlay"));
    assert!(!is_excluded(&f, "app-misc/b-1.0", "overlay"));
    assert!(is_excluded(&f, "app-misc/b-1.0", "gentoo"));
    assert!(is_excluded(&f, "app-misc/c-1.0", "gentoo"));
}

#[test]
fn m10_buildpkg_exclude_matches_atoms_and_wildcards() {
    let req = ResolveRequest {
        selection: mortis_plan::SelectionPolicy {
            buildpkg_exclude: vec!["app-misc/foo".into(), "dev-libs/*::overlay".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let (f, _) = ResolveFilters::from_request(&req).unwrap();
    let slot: Slot = "0".parse().unwrap();
    let foo: Cpv = "app-misc/foo-1.0".parse().unwrap();
    let bar: Cpv = "app-misc/bar-1.0".parse().unwrap();
    let lib: Cpv = "dev-libs/baz-2.0".parse().unwrap();
    assert!(f.is_buildpkg_excluded(&foo, &slot, Some("gentoo")));
    assert!(!f.is_buildpkg_excluded(&bar, &slot, Some("gentoo")));
    assert!(f.is_buildpkg_excluded(&lib, &slot, Some("overlay")));
    assert!(!f.is_buildpkg_excluded(&lib, &slot, Some("gentoo")));
}
