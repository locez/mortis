//! Integration tests for `repos.conf` sync fields, `[DEFAULT]` inheritance,
//! `layout.conf` preservation, quote-aware extra-opts, and `load_sync_repos`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::config::{LoadOptions, PortageConfig, load_sync_repos};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-repos-sync-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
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

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn repos_conf_inherits_default_sync_fields_and_respects_overrides_and_layout() {
    let tmp = TempRoot::new("defaults");
    let gentoo = tmp.0.join("repos/gentoo");
    let overlay = tmp.0.join("repos/overlay");
    let pending = tmp.0.join("repos/pending-clone");

    tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");
    tmp.write(
        "repos/overlay/metadata/layout.conf",
        "masters = gentoo\nauto-sync = false\n",
    );

    tmp.write(
        "etc/portage/repos.conf/00-defaults.conf",
        &format!(
            concat!(
                "[DEFAULT]\n",
                "main-repo = gentoo\n",
                "sync-type = git\n",
                "clone-depth = 1\n",
                "sync-git-verify-commit-signature = yes\n",
                "sync-openpgp-key-path = /usr/share/openpgp-keys/gentoo-release.asc\n",
                "sync-rsync-verify-metamanifest = yes\n",
                "sync-rsync-extra-opts = --timeout=30 \"--exclude=*.swp\" '--filter=- /local'\n",
                "sync-git-clone-extra-opts = --filter=blob:none --config \"http.lowSpeedLimit=1000\"\n",
                "sync-git-pull-extra-opts = --ff-only --recurse-submodules=no\n",
                "sync-user = portage:portage\n\n",
                "[gentoo]\n",
                "location = {}\n",
                "sync-uri = https://github.com/gentoo-mirror/gentoo.git\n\n",
                "[overlay]\n",
                "location = {}\n",
                "priority = 50\n",
                "sync-type = rsync\n",
                "sync-uri = rsync://mirror.example/overlay/\n",
                "sync-depth = 5\n",
                "sync-git-verify-commit-signature = no\n",
                "sync-rsync-verify-metamanifest = false\n",
                "sync-rsync-extra-opts = --delete --bwlimit=500\n",
                "sync-git-clone-extra-opts =\n",
                "sync-user = root\n\n",
                "[pending]\n",
                "location = {}\n",
                "priority = 10\n",
                "sync-uri = https://example.org/pending.git\n",
            ),
            gentoo.display(),
            overlay.display(),
            pending.display()
        ),
    );

    let opts = LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };

    // PortageConfig::load stays backward compatible: excludes nonexistent `pending`
    // and emits a warning for it.
    let cfg = PortageConfig::load(&opts).unwrap();
    assert_eq!(cfg.main_repo, "gentoo");
    assert_eq!(
        cfg.repos
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        ["gentoo", "overlay"]
    );
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("pending") && w.contains("does not exist"))
    );

    // Verify `[gentoo]` inherited all `[DEFAULT]` fields and `sync_depth` fell
    // back to `clone-depth = 1`.
    let g = cfg.repo("gentoo").unwrap();
    assert_eq!(g.sync_type.as_deref(), Some("git"));
    assert_eq!(
        g.sync_uri.as_deref(),
        Some("https://github.com/gentoo-mirror/gentoo.git")
    );
    assert_eq!(g.clone_depth, Some(1));
    assert_eq!(g.sync_depth, Some(1));
    assert_eq!(g.sync_git_verify_commit_signature, Some(true));
    assert_eq!(
        g.sync_openpgp_key_path.as_deref(),
        Some(PathBuf::from("/usr/share/openpgp-keys/gentoo-release.asc").as_path())
    );
    assert_eq!(g.sync_rsync_verify_metamanifest, Some(true));
    assert_eq!(
        g.sync_rsync_extra_opts,
        vec!["--timeout=30", "--exclude=*.swp", "--filter=- /local"]
    );
    assert_eq!(
        g.sync_git_clone_extra_opts,
        vec!["--filter=blob:none", "--config", "http.lowSpeedLimit=1000"]
    );
    assert_eq!(
        g.sync_git_pull_extra_opts,
        vec!["--ff-only", "--recurse-submodules=no"]
    );
    assert_eq!(g.sync_user.as_deref(), Some("portage:portage"));
    assert!(g.auto_sync);

    // Verify `[overlay]` overrides `[DEFAULT]` and preserves `layout.conf`
    // `masters` and `auto-sync = false`.
    let ov = cfg.repo("overlay").unwrap();
    assert_eq!(ov.masters, vec!["gentoo"]);
    assert!(
        !ov.auto_sync,
        "layout.conf auto-sync = false must be preserved"
    );
    assert_eq!(ov.sync_type.as_deref(), Some("rsync"));
    assert_eq!(
        ov.sync_uri.as_deref(),
        Some("rsync://mirror.example/overlay/")
    );
    assert_eq!(ov.clone_depth, Some(1));
    assert_eq!(ov.sync_depth, Some(5));
    assert_eq!(ov.sync_git_verify_commit_signature, Some(false));
    assert_eq!(ov.sync_rsync_verify_metamanifest, Some(false));
    assert_eq!(ov.sync_rsync_extra_opts, vec!["--delete", "--bwlimit=500"]);
    assert!(
        ov.sync_git_clone_extra_opts.is_empty(),
        "explicit empty key in repo section clears [DEFAULT]"
    );
    assert_eq!(ov.sync_user.as_deref(), Some("root"));

    // load_sync_repos returns ALL configured repos including `pending` (not yet
    // cloned on disk) with zero missing-location warnings.
    let (sync_main, sync_repos, sync_warnings) = load_sync_repos(&opts).unwrap();
    assert_eq!(sync_main, "gentoo");
    assert!(
        sync_warnings.is_empty(),
        "unexpected warnings: {sync_warnings:?}"
    );
    assert_eq!(
        sync_repos
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        ["gentoo", "pending", "overlay"]
    );
    let p = sync_repos.iter().find(|r| r.name == "pending").unwrap();
    assert_eq!(p.location, pending);
    assert_eq!(p.sync_type.as_deref(), Some("git"));
    assert_eq!(
        p.sync_uri.as_deref(),
        Some("https://example.org/pending.git")
    );
    assert_eq!(p.sync_depth, Some(1));
    assert!(p.auto_sync);
}

#[test]
fn default_auto_sync_is_inherited_unless_overridden_by_repo_or_layout() {
    let tmp = TempRoot::new("auto-sync");
    let r1 = tmp.0.join("repos/r1");
    let r2 = tmp.0.join("repos/r2");
    let r3 = tmp.0.join("repos/r3");

    tmp.write("repos/r1/metadata/layout.conf", "masters =\n");
    tmp.write("repos/r2/metadata/layout.conf", "auto-sync = true\n");
    tmp.write("repos/r3/metadata/layout.conf", "masters =\n");
    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            concat!(
                "[DEFAULT]\n",
                "main-repo = r1\n",
                "auto-sync = no\n",
                "[r1]\nlocation = {}\n",
                "[r2]\nlocation = {}\n",
                "[r3]\nlocation = {}\nauto-sync = yes\n",
            ),
            r1.display(),
            r2.display(),
            r3.display()
        ),
    );

    let opts = LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };
    let (_, repos, _) = load_sync_repos(&opts).unwrap();
    let by_name = |name: &str| repos.iter().find(|r| r.name == name).unwrap();
    assert!(
        !by_name("r1").auto_sync,
        "inherits [DEFAULT] auto-sync = no"
    );
    assert!(
        by_name("r2").auto_sync,
        "layout.conf auto-sync = true preserved"
    );
    assert!(by_name("r3").auto_sync, "repo section overrides [DEFAULT]");
}
