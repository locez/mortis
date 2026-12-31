//! Incremental `profiles/categories` and `/etc/portage/categories` loader
//! matching Portage `LocationsManager.profile_and_user_locations` and
//! `config.py:949-961`.

use std::collections::BTreeSet;

use mortis_pms::Cpn;

use crate::StoreError;
use crate::config::parse::grab_file;
use crate::config::{PortageConfig, join_under};

use super::RepoPkg;
use super::snapshot_bin::is_valid_category;

/// Loads the incrementally stacked category set across all active repositories
/// (`<repo>/profiles/categories`, main repository first followed by remaining
/// repositories in ascending `(priority, name)` order) and
/// `<config_root>/etc/portage/categories`, honoring `-category` and `-*`
/// removals and PMS §3.1.1 category-name validation.
///
/// Returns:
/// - `Ok(Some(categories))` whenever at least one `categories` file exists on
///   disk (even if empty or cleared to empty via `-*` / `-cat`), matching
///   Portage's strict category allowlist;
/// - `Ok(None)` when **no** `profiles/categories` or `/etc/portage/categories`
///   file exists anywhere (allowing minimal synthetic test fixtures without
///   category manifests to fall back to directory discovery).
pub fn load_configured_categories(
    config: &PortageConfig,
) -> Result<Option<BTreeSet<String>>, StoreError> {
    let mut paths = Vec::with_capacity(config.repos.len() + 1);
    if !config.main_repo.is_empty()
        && let Some(main) = config.repos.iter().find(|r| r.name == config.main_repo)
    {
        paths.push(main.location.join("profiles/categories"));
    }
    for repo in &config.repos {
        if config.main_repo.is_empty() || repo.name != config.main_repo {
            paths.push(repo.location.join("profiles/categories"));
        }
    }
    if !config.config_root.as_os_str().is_empty() {
        paths.push(join_under(&config.config_root, "etc/portage/categories"));
    }

    let mut found_any = false;
    let mut categories = BTreeSet::new();
    for path in paths {
        if !path.is_file() {
            continue;
        }
        found_any = true;
        for line in grab_file(&path, false)? {
            if line == "-*" {
                categories.clear();
            } else if let Some(removed) = line.strip_prefix('-') {
                categories.remove(removed);
            } else {
                categories.insert(line);
            }
        }
    }

    if !found_any {
        return Ok(None);
    }
    categories.retain(|cat| is_valid_category(cat));
    Ok(Some(categories))
}

/// Filters `packages` in place to retain only packages whose category appears
/// in `allowed`. Exploits contiguous category runs so filtering 34,000+
/// packages performs only ~O(num_categories) lookups.
pub(super) fn filter_packages_by_categories(
    packages: &mut Vec<RepoPkg>,
    allowed: Option<&BTreeSet<String>>,
) {
    let Some(allowed) = allowed else {
        return;
    };
    if allowed.is_empty() {
        packages.clear();
        return;
    }
    let mut prev_cat = String::new();
    let mut prev_ok = false;
    packages.retain(|pkg| {
        if pkg.cpv.category != prev_cat {
            prev_cat.clear();
            prev_cat.push_str(&pkg.cpv.category);
            prev_ok = allowed.contains(&prev_cat);
        }
        prev_ok
    });
}

/// Filters `cpns` in place to retain only CPNs whose category appears in
/// `allowed`.
pub(super) fn filter_cpns_by_categories(cpns: &mut Vec<Cpn>, allowed: Option<&BTreeSet<String>>) {
    let Some(allowed) = allowed else {
        return;
    };
    if allowed.is_empty() {
        cpns.clear();
        return;
    }
    let mut prev_cat = String::new();
    let mut prev_ok = false;
    cpns.retain(|cpn| {
        if cpn.category != prev_cat {
            prev_cat.clear();
            prev_cat.push_str(&cpn.category);
            prev_ok = allowed.contains(&prev_cat);
        }
        prev_ok
    });
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::cache::{
        load_repo_pkgs_for_vdb, load_repos, load_repos_cached_summary, load_repos_for_cpns,
        load_repos_for_query, load_repos_summary, warm_repo_cache,
    };
    use crate::config::RepoConfig;
    use crate::digest::HashAlgo;
    use crate::sys::safe_fs::is_effective_root;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "mortis-cat-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) {
            let p = self.0.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(p, content).unwrap();
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_cfg(tmp: &TempDir, repos: Vec<RepoConfig>) -> PortageConfig {
        PortageConfig {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            main_repo: "gentoo".into(),
            repos,
            ..Default::default()
        }
    }

    #[test]
    fn stacks_repo_and_user_categories_incrementally_with_removals_reset_and_validation() {
        let tmp = TempDir::new("stack");
        let gentoo = tmp.0.join("repos/gentoo");
        let ov = tmp.0.join("repos/ov");
        fs::create_dir_all(&gentoo).unwrap();
        fs::create_dir_all(&ov).unwrap();

        let cfg = make_cfg(
            &tmp,
            vec![
                RepoConfig {
                    name: "gentoo".into(),
                    location: gentoo.clone(),
                    priority: -1000,
                    ..Default::default()
                },
                RepoConfig {
                    name: "ov".into(),
                    location: ov.clone(),
                    priority: 50,
                    ..Default::default()
                },
            ],
        );

        // 1. No categories files anywhere -> None fallback.
        assert_eq!(load_configured_categories(&cfg).unwrap(), None);

        // 2. Empty profiles/categories file -> Some(empty set), NOT None.
        tmp.write("repos/gentoo/profiles/categories", "# only comment\n\n");
        assert_eq!(
            load_configured_categories(&cfg).unwrap(),
            Some(BTreeSet::new())
        );

        // 3. Stack main repo -> overlay -> /etc/portage/categories with -cat, comments, invalid names.
        tmp.write(
            "repos/gentoo/profiles/categories",
            "app-misc # inline comment\ndev-libs\nsys-apps\n-leading-dash\nbad/slash\n",
        );
        tmp.write(
            "repos/ov/profiles/categories",
            "-dev-libs\ncustom-ov\nwith space\n",
        );
        tmp.write("etc/portage/categories", "-sys-apps\nuser-cat\n");
        let cats = load_configured_categories(&cfg).unwrap().unwrap();
        assert_eq!(
            cats.into_iter().collect::<Vec<_>>(),
            vec!["app-misc", "custom-ov", "user-cat"]
        );

        // 4. `-*` clears all prior repo categories and keeps only subsequent additions.
        tmp.write("etc/portage/categories", "-*\nonly-user\n");
        let reset = load_configured_categories(&cfg).unwrap().unwrap();
        assert_eq!(reset.into_iter().collect::<Vec<_>>(), vec!["only-user"]);
    }

    #[test]
    fn filters_fast_md5_cache_snapshots_overlays_dep_cache_and_vdb_lookups() {
        let tmp = TempDir::new("filter-all");
        let gentoo = tmp.0.join("repos/gentoo");
        let ov = tmp.0.join("repos/ov");

        tmp.write("repos/gentoo/profiles/categories", "app-misc\ndev-libs\n");
        let eb_allowed = "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n";
        let md5_allowed = HashAlgo::Md5.hex_digest(eb_allowed.as_bytes());
        tmp.write("repos/gentoo/app-misc/ok/ok-1.0.ebuild", eb_allowed);
        tmp.write(
            "repos/gentoo/metadata/md5-cache/app-misc/ok-1.0",
            &format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=ok\n_md5_={md5_allowed}\n"),
        );
        tmp.write("repos/gentoo/dev-libs/lib/lib-1.0.ebuild", eb_allowed);
        tmp.write(
            "repos/gentoo/metadata/md5-cache/dev-libs/lib-1.0",
            &format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=lib\n_md5_={md5_allowed}\n"),
        );
        // Unlisted category in md5-cache must be hidden.
        tmp.write(
            "repos/gentoo/metadata/md5-cache/unlisted-cat/ghost-1.0",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
        );

        // Overlay has both an allowed category (`app-misc`) and an unlisted custom category (`secret-cat`).
        tmp.write(
            "repos/ov/app-misc/ov-ok/ov-ok-1.0.ebuild",
            "EAPI=8\nSLOT=0\n",
        );
        tmp.write(
            "repos/ov/secret-cat/hidden/hidden-1.0.ebuild",
            "EAPI=8\nSLOT=0\n",
        );

        let cfg = make_cfg(
            &tmp,
            vec![
                RepoConfig {
                    name: "gentoo".into(),
                    location: gentoo,
                    priority: -1000,
                    volatile: Some(false),
                    ..Default::default()
                },
                RepoConfig {
                    name: "ov".into(),
                    location: ov,
                    priority: 50,
                    ..Default::default()
                },
            ],
        );

        // Cold read-only load hides unlisted categories in both main repo & overlay;
        // then explicitly warm the binary snapshot before mutating `/etc/portage/categories`.
        let idx = load_repos(&cfg).unwrap();
        let _ = warm_repo_cache(&cfg).unwrap();
        assert!(
            idx.find(&"app-misc/ok-1.0".parse().unwrap(), Some("gentoo"))
                .is_some()
        );
        assert!(
            idx.find(&"dev-libs/lib-1.0".parse().unwrap(), Some("gentoo"))
                .is_some()
        );
        assert!(
            idx.find(&"unlisted-cat/ghost-1.0".parse().unwrap(), None)
                .is_none()
        );
        assert!(idx.has_uncached(&"app-misc/ov-ok".parse().unwrap()));
        assert!(!idx.has_uncached(&"secret-cat/hidden".parse().unwrap()));

        // Now exclude `dev-libs` via `/etc/portage/categories` WITHOUT changing the repo snapshot:
        // warm snapshot reads, summary, query, cpns, cached_summary, and vdb lookups MUST all hide `dev-libs`!
        tmp.write("etc/portage/categories", "-dev-libs\nsecret-cat\n");

        let warm = load_repos(&cfg).unwrap();
        assert!(
            warm.find(&"app-misc/ok-1.0".parse().unwrap(), Some("gentoo"))
                .is_some()
        );
        assert!(
            warm.find(&"dev-libs/lib-1.0".parse().unwrap(), Some("gentoo"))
                .is_none()
        );
        assert!(warm.has_uncached(&"secret-cat/hidden".parse().unwrap()));

        let summary = load_repos_summary(&cfg).unwrap();
        assert!(
            summary
                .find(&"dev-libs/lib-1.0".parse().unwrap(), None)
                .is_none()
        );
        assert!(
            summary
                .find(&"app-misc/ok-1.0".parse().unwrap(), None)
                .is_some()
        );

        let query =
            load_repos_for_query(&cfg, Some(&"dev-libs/lib".parse().unwrap()), None).unwrap();
        assert!(query.index.is_empty());
        assert!(!query.all_cpns.contains(&"dev-libs/lib".parse().unwrap()));
        assert!(query.all_cpns.contains(&"app-misc/ok".parse().unwrap()));

        let cpns: HashSet<Cpn> = ["app-misc/ok", "dev-libs/lib"]
            .into_iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let targeted = load_repos_for_cpns(&cfg, &cpns).unwrap();
        assert_eq!(targeted.len(), 1);
        assert!(
            targeted
                .find(&"app-misc/ok-1.0".parse().unwrap(), None)
                .is_some()
        );

        if !is_effective_root() {
            let cached = load_repos_cached_summary(&cfg).expect("warm snapshot hit");
            assert!(
                cached
                    .find(&"dev-libs/lib-1.0".parse().unwrap(), None)
                    .is_none()
            );
            assert!(
                cached
                    .find(&"app-misc/ok-1.0".parse().unwrap(), None)
                    .is_some()
            );
        }

        let vdb_hits = load_repo_pkgs_for_vdb(
            &cfg,
            &[
                ("app-misc/ok-1.0".parse().unwrap(), "gentoo".into()),
                ("dev-libs/lib-1.0".parse().unwrap(), "gentoo".into()),
            ],
            None,
        );
        assert!(vdb_hits.contains_key(&0));
        assert!(!vdb_hits.contains_key(&1));

        // Removing `/etc/portage/categories` immediately restores `dev-libs` from the pure snapshot!
        fs::remove_file(tmp.0.join("etc/portage/categories")).unwrap();
        let restored = load_repos(&cfg).unwrap();
        assert!(
            restored
                .find(&"dev-libs/lib-1.0".parse().unwrap(), Some("gentoo"))
                .is_some()
        );
    }
}
