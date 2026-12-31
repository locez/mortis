//! Post-sync selective repository `md5-cache` snapshot warming.
//!
//! Reloads post-sync repository configuration (picking up initial clones,
//! updated `metadata/layout.conf`, `profiles/repo_name`, `volatile`, and
//! sibling `masters`) and warms `repo-index-*.bin` snapshots strictly for
//! repositories that reached [`mortis_plan::RepoSyncStatus::Updated`],
//! delegating filtering to [`mortis_store::cache::warm_repo_caches_for`] so
//! unrelated sibling repositories are skipped before filesystem inspection.

use std::collections::HashSet;

use mortis_plan::RepoSyncResult;
use mortis_store::cache::warm_repo_caches_for;
use mortis_store::config::{LoadOptions, PortageConfig, RepoConfig, load_sync_repos};

use super::diff::WARMED_SNAPSHOT_NOTE;

/// Reloads post-sync repository configuration and warms `repo-index-*.bin`
/// snapshots ONLY for repositories at `updated_indices`.
pub(super) fn warm_updated_repo_caches(
    load_opts: &LoadOptions,
    eprefix: &str,
    fallback_main_repo: &str,
    fallback_repos: &[RepoConfig],
    results: &[RepoSyncResult],
    updated_indices: &[usize],
    per_repo_notes: &mut [Vec<String>],
) {
    if updated_indices.is_empty() {
        return;
    }

    let post_cfg = PortageConfig::load(load_opts).unwrap_or_else(|_| {
        let (post_main, post_repos, _) = load_sync_repos(load_opts).unwrap_or_else(|_| {
            (
                fallback_main_repo.to_owned(),
                fallback_repos.to_vec(),
                Vec::new(),
            )
        });
        PortageConfig {
            config_root: load_opts.config_root.clone(),
            root: crate::startup::effective_root_or_slash(&load_opts.root).to_path_buf(),
            eprefix: eprefix.to_owned(),
            main_repo: post_main,
            repos: post_repos,
            ..PortageConfig::default()
        }
    });

    let mut only_repo = HashSet::with_capacity(1);
    for &idx in updated_indices {
        let synced = &results[idx];
        let Some(target) = post_cfg
            .repos
            .iter()
            .find(|r| r.location == synced.location)
            .or_else(|| post_cfg.repos.iter().find(|r| r.name == synced.repo))
        else {
            continue;
        };
        if !target.location.join("metadata/md5-cache").is_dir() {
            continue;
        }
        only_repo.clear();
        only_repo.insert(target.name.clone());
        if matches!(
            warm_repo_caches_for(&post_cfg, Some(&only_repo)),
            Ok(warmed) if warmed > 0
        ) {
            per_repo_notes[idx].push(WARMED_SNAPSHOT_NOTE.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use mortis_plan::RepoSyncStatus;
    use mortis_store::cache::load_repos_cached_summary;
    use mortis_store::config::{LoadOptions, PortageConfig};
    use mortis_store::sys::safe_fs::is_effective_root;

    use crate::args::Verbosity;
    use crate::sync::diff::WARMED_SNAPSHOT_NOTE;
    use crate::sync::engine::{SyncRunOutcome, execute_sync};
    use crate::sync::tests::SyncFixture;

    struct RestorePerm<'a>(&'a std::path::Path);

    impl Drop for RestorePerm<'_> {
        fn drop(&mut self) {
            let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(0o755));
        }
    }

    fn single_repo_cfg(cfg: &PortageConfig, name: &str) -> PortageConfig {
        let repos: Vec<_> = cfg
            .repos
            .iter()
            .filter(|r| r.name == name)
            .cloned()
            .collect();
        assert!(
            !repos.is_empty(),
            "repo '{name}' not found in {:?}",
            cfg.repos.iter().map(|r| &r.name).collect::<Vec<_>>()
        );
        PortageConfig {
            repos,
            ..cfg.clone()
        }
    }

    fn list_snapshots(fx: &SyncFixture) -> Vec<std::path::PathBuf> {
        let cache_dir = fx.path("var/cache/mortis");
        let Ok(rd) = fs::read_dir(&cache_dir) else {
            return Vec::new();
        };
        let mut files: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        files.sort();
        files
    }

    #[test]
    fn selective_warming_skips_unrelated_and_unreadable_sibling_repos() {
        let fx = SyncFixture::new("sync-warm-selective");
        let (uri_main, _, work_main) = fx.init_bare_git_repo("main-repo");
        let loc_main = fx.path("repos/main-repo");
        fx.commit_and_push(
            &work_main,
            "metadata/layout.conf",
            "masters =\ncache-formats = md5-dict\n",
            "add main layout.conf",
        );
        fx.commit_and_push(
            &work_main,
            "metadata/md5-cache/app-misc/target-1.0",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Updated target\n",
            "add target md5-cache",
        );

        // Second updated repo that is `volatile = true` with an on-disk `.ebuild`
        // alongside `md5-cache`: `warm_repo_caches_for` must skip snapshotting it
        // (classified as `OverlayTree`) while still attaching `WARMED_SNAPSHOT_NOTE`
        // exclusively to `main-repo`.
        let (uri_vol, _, work_vol) = fx.init_bare_git_repo("volatile-ov");
        let loc_vol = fx.path("repos/volatile-ov");
        fx.commit_and_push(
            &work_vol,
            "metadata/layout.conf",
            "masters =\ncache-formats = md5-dict\nvolatile = true\n",
            "add volatile layout.conf",
        );
        fx.commit_and_push(
            &work_vol,
            "app-misc/volpkg/volpkg-1.0.ebuild",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
            "add volatile ebuild",
        );
        fx.commit_and_push(
            &work_vol,
            "metadata/md5-cache/app-misc/volpkg-1.0",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Volatile\n",
            "add volatile md5-cache",
        );

        // Unrelated healthy sibling repo (auto-sync = no) with valid md5-cache:
        // must NOT have a snapshot written when only `main-repo` updates.
        let loc_sibling = fx.path("repos/untouched-sibling");
        fs::create_dir_all(loc_sibling.join("metadata/md5-cache/app-misc")).unwrap();
        fs::write(
            loc_sibling.join("metadata/layout.conf"),
            "masters =\ncache-formats = md5-dict\n",
        )
        .unwrap();
        fs::write(
            loc_sibling.join("metadata/md5-cache/app-misc/sibling-1.0"),
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Sibling\n",
        )
        .unwrap();

        // Unrelated broken/unreadable sibling repo (chmod 0o000): under the old
        // `"__skip__"` hack, `inspect_repo_fast_path` called `list_subdirs` on
        // this sibling and aborted warming for `main-repo` with EACCES.
        let loc_broken = fx.path("repos/broken-sibling");
        fs::create_dir_all(&loc_broken).unwrap();
        if !is_effective_root() {
            fs::set_permissions(&loc_broken, fs::Permissions::from_mode(0o000)).unwrap();
        }

        let restore = RestorePerm(&loc_broken);

        fx.write_repos_conf(
            "repos.conf",
            &format!(
                "[DEFAULT]\nmain-repo = main-repo\n\n\
                 [main-repo]\nlocation = {}\nsync-type = git\nsync-uri = {uri_main}\n\
                 clone-depth = 1\nsync-depth = 1\npriority = -1000\n\n\
                 [volatile-ov]\nlocation = {}\nsync-type = git\nsync-uri = {uri_vol}\n\
                 clone-depth = 1\nsync-depth = 1\npriority = 50\n\n\
                 [untouched-sibling]\nlocation = {}\nauto-sync = no\npriority = -500\n\n\
                 [broken-sibling]\nlocation = {}\nauto-sync = no\npriority = 10\n",
                loc_main.display(),
                loc_vol.display(),
                loc_sibling.display(),
                loc_broken.display(),
            ),
        );

        let mut opts = fx.sync_opts();
        opts.verbosity = Verbosity::Verbose;
        let SyncRunOutcome::Completed {
            report,
            verbose_notes,
            ..
        } = execute_sync(&opts, false, None).unwrap()
        else {
            panic!("expected Completed");
        };
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.repos.len(), 2);
        let main_idx = report
            .repos
            .iter()
            .position(|r| r.repo == "main-repo")
            .unwrap();
        let vol_idx = report
            .repos
            .iter()
            .position(|r| r.repo == "volatile-ov")
            .unwrap();
        assert_eq!(report.repos[main_idx].status, RepoSyncStatus::Updated);
        assert_eq!(report.repos[vol_idx].status, RepoSyncStatus::Updated);

        if !is_effective_root() {
            assert!(
                verbose_notes.per_repo[main_idx]
                    .iter()
                    .any(|n| n == WARMED_SNAPSHOT_NOTE),
                "updated main-repo must still warm despite unreadable sibling: {:?}",
                verbose_notes.per_repo
            );
            assert!(
                !verbose_notes.per_repo[vol_idx]
                    .iter()
                    .any(|n| n == WARMED_SNAPSHOT_NOTE),
                "volatile overlay must not record warmed snapshot note: {:?}",
                verbose_notes.per_repo
            );

            // Exactly ONE snapshot file must exist (for `main-repo`, NOT `untouched-sibling`).
            let snaps = list_snapshots(&fx);
            assert_eq!(
                snaps.len(),
                1,
                "only updated main-repo should have a warmed snapshot, got: {snaps:?}"
            );

            // Restore `broken-sibling` perms after sync so `PortageConfig::load`
            // can read full repo configs when verifying the cached snapshots.
            drop(restore);

            // Confirm the written snapshot serves `main-repo` cleanly and that
            // `untouched-sibling` does NOT have a cached snapshot.
            let load_opts = LoadOptions {
                config_root: fx.root.clone(),
                root: fx.root.clone(),
                ..Default::default()
            };
            let full_cfg = PortageConfig::load(&load_opts).unwrap();
            let main_cached = load_repos_cached_summary(&single_repo_cfg(&full_cfg, "main-repo"))
                .expect("updated main-repo must hit warmed snapshot");
            let cpvs: Vec<String> = main_cached
                .packages
                .iter()
                .map(|p| p.cpv.to_string())
                .collect();
            assert_eq!(cpvs, ["app-misc/target-1.0"]);
            assert!(
                load_repos_cached_summary(&single_repo_cfg(&full_cfg, "untouched-sibling"))
                    .is_none(),
                "unrelated untouched-sibling must NOT have a snapshot written"
            );
        }
    }

    #[test]
    fn warm_updated_repo_caches_primary_config_path_skips_unselected_unreadable_md5_cache() {
        use mortis_plan::RepoSyncResult;

        use super::warm_updated_repo_caches;

        let fx = SyncFixture::new("sync-warm-primary");
        let loc_target = fx.path("repos/target");
        let loc_unreadable_md5 = fx.path("repos/broken-md5");
        let loc_untouched = fx.path("repos/untouched");

        for (loc, pf) in [
            (&loc_target, "target-1.0"),
            (&loc_untouched, "untouched-1.0"),
        ] {
            fs::create_dir_all(loc.join("metadata/md5-cache/app-misc")).unwrap();
            fs::write(
                loc.join("metadata/layout.conf"),
                "masters =\ncache-formats = md5-dict\n",
            )
            .unwrap();
            fs::write(
                loc.join("metadata/md5-cache/app-misc").join(pf),
                "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=pkg\n",
            )
            .unwrap();
        }

        // `broken-md5` has a readable root (so `PortageConfig::load` succeeds),
        // but an unreadable `metadata/md5-cache` directory.
        let bad_md5 = loc_unreadable_md5.join("metadata/md5-cache");
        fs::create_dir_all(&bad_md5).unwrap();
        fs::write(
            loc_unreadable_md5.join("metadata/layout.conf"),
            "masters =\ncache-formats = md5-dict\n",
        )
        .unwrap();
        if !is_effective_root() {
            fs::set_permissions(&bad_md5, fs::Permissions::from_mode(0o000)).unwrap();
        }

        let _restore = RestorePerm(&bad_md5);

        fx.write_repos_conf(
            "repos.conf",
            &format!(
                "[DEFAULT]\nmain-repo = target\n\n\
                 [target]\nlocation = {}\npriority = -1000\n\n\
                 [broken-md5]\nlocation = {}\npriority = -500\n\n\
                 [untouched]\nlocation = {}\npriority = -400\n",
                loc_target.display(),
                loc_unreadable_md5.display(),
                loc_untouched.display(),
            ),
        );

        let load_opts = LoadOptions {
            config_root: fx.root.clone(),
            root: fx.root.clone(),
            ..Default::default()
        };
        // Verify primary `PortageConfig::load` succeeds before warming.
        let loaded = PortageConfig::load(&load_opts).expect("primary PortageConfig::load");
        assert_eq!(loaded.repos.len(), 3);

        let results = vec![RepoSyncResult {
            repo: "target".into(),
            location: loc_target.clone(),
            sync_type: Some("git".into()),
            sync_uri: None,
            status: RepoSyncStatus::Updated,
            elapsed_ms: 1,
            message: None,
            warnings: Vec::new(),
        }];
        let mut notes = vec![Vec::new()];
        warm_updated_repo_caches(
            &load_opts,
            "",
            "target",
            &loaded.repos,
            &results,
            &[0],
            &mut notes,
        );

        if !is_effective_root() {
            assert_eq!(notes[0], [WARMED_SNAPSHOT_NOTE]);
            let snaps = list_snapshots(&fx);
            assert_eq!(snaps.len(), 1, "expected only target snapshot: {snaps:?}");

            assert!(
                load_repos_cached_summary(&single_repo_cfg(&loaded, "target")).is_some(),
                "target snapshot must hit cache"
            );
            assert!(
                load_repos_cached_summary(&single_repo_cfg(&loaded, "untouched")).is_none(),
                "untouched sibling must not be snapshotted"
            );
        }
    }
}
