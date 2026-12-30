//! Focused unit tests for `repos.conf` `main-repo` and global fallback
//! parity (M22).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-repos-{tag}-{}-{}",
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

#[test]
fn portage_repositories_without_main_repo_does_not_default_to_gentoo() {
    let tmp = TempDir::new("unset-main");
    let gentoo = tmp.0.join("repos/gentoo");
    let ov = tmp.0.join("repos/ov");
    fs::create_dir_all(&gentoo).unwrap();
    fs::create_dir_all(&ov).unwrap();

    let mut env = BTreeMap::new();
    env.insert(
        "PORTAGE_REPOSITORIES".to_owned(),
        format!(
            "[gentoo]\nlocation = {}\n[ov]\nlocation = {}\n",
            gentoo.display(),
            ov.display()
        ),
    );
    let opts = LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        env_overrides: env,
        ..Default::default()
    };
    let mut warnings = Vec::new();
    let loaded = load_repos_conf(
        &opts,
        &tmp.0.join("etc/portage"),
        &tmp.0.join("nonexistent-host-repos.conf"),
        "",
        &opts.root,
        None,
        false,
        &mut warnings,
    )
    .unwrap();

    assert!(
        loaded.main_repo.is_empty(),
        "unset main-repo must stay empty, got {:?}",
        loaded.main_repo
    );
    let g = loaded.repos.iter().find(|r| r.name == "gentoo").unwrap();
    let o = loaded.repos.iter().find(|r| r.name == "ov").unwrap();
    assert_eq!(g.priority, 0, "gentoo stays priority 0 when not main-repo");
    assert!(
        o.masters.is_empty(),
        "overlays must not receive implicit masters=[gentoo] when main-repo is unset"
    );
}

#[test]
fn nonexistent_main_repo_clears_main_repo_and_skips_implicit_masters() {
    let tmp = TempDir::new("missing-main");
    let ov = tmp.0.join("repos/ov");
    fs::create_dir_all(&ov).unwrap();

    let mut env = BTreeMap::new();
    env.insert(
        "PORTAGE_REPOSITORIES".to_owned(),
        format!(
            "[DEFAULT]\nmain-repo = missing\n[ov]\nlocation = {}\n",
            ov.display()
        ),
    );
    let opts = LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        env_overrides: env,
        ..Default::default()
    };
    let mut warnings = Vec::new();
    let loaded = load_repos_conf(
        &opts,
        &tmp.0.join("etc/portage"),
        &tmp.0.join("nonexistent-host-repos.conf"),
        "",
        &opts.root,
        None,
        false,
        &mut warnings,
    )
    .unwrap();

    assert!(loaded.main_repo.is_empty());
    assert_eq!(loaded.repos.len(), 1);
    assert!(loaded.repos[0].masters.is_empty());
}

#[test]
fn config_root_gentoo_override_without_default_inherits_host_global_defaults() {
    let tmp = TempDir::new("host-fallback-gentoo-override");
    let custom_gentoo = tmp.0.join("custom/gentoo");
    fs::create_dir_all(&custom_gentoo).unwrap();

    let host_repos = tmp.0.join("host/repos.conf");
    tmp.write(
        "host/repos.conf",
        "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = /nonexistent/host/gentoo\nsync-type = rsync\n",
    );
    let cfg_root = tmp.0.join("alt-cfg");
    tmp.write(
        "alt-cfg/etc/portage/repos.conf",
        &format!("[gentoo]\nlocation = {}\n", custom_gentoo.display()),
    );

    let opts = LoadOptions {
        config_root: cfg_root.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };
    let mut warnings = Vec::new();
    let loaded = load_repos_conf(
        &opts,
        &cfg_root.join("etc/portage"),
        &host_repos,
        "",
        &opts.root,
        None,
        false,
        &mut warnings,
    )
    .unwrap();

    assert_eq!(loaded.main_repo, "gentoo");
    assert_eq!(loaded.repos.len(), 1);
    let g = &loaded.repos[0];
    assert_eq!(g.location, custom_gentoo);
    assert_eq!(g.priority, -1000);
    assert_eq!(g.sync_type.as_deref(), Some("rsync"));
}

#[test]
fn global_repos_and_binrepos_check_override_eprefix_before_host() {
    let tmp = TempDir::new("m15-override-eprefix");
    let cfg_root = tmp.0.join("alt-cfg");
    let prefix_root = tmp.0.join("prefix");
    let prefix_repo = tmp.0.join("repos/prefix-gentoo");
    let host_repo = tmp.0.join("repos/host-gentoo");
    fs::create_dir_all(&cfg_root).unwrap();
    fs::create_dir_all(&prefix_repo).unwrap();
    fs::create_dir_all(&host_repo).unwrap();

    tmp.write(
        "host/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\nsync-type = rsync\n",
            host_repo.display()
        ),
    );
    tmp.write(
        "prefix/usr/share/portage/config/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\nsync-type = git\n",
            prefix_repo.display()
        ),
    );
    tmp.write(
        "host/binrepos.conf",
        "[DEFAULT]\nverify-signature = true\n[hostbin]\nsync-uri = https://host.example/pkgs\n",
    );
    tmp.write(
        "prefix/usr/share/portage/config/binrepos.conf",
        "[DEFAULT]\nverify-signature = false\n[prefixbin]\nsync-uri = https://prefix.example/pkgs\n",
    );

    let mut env = BTreeMap::new();
    env.insert(
        "PORTAGE_OVERRIDE_EPREFIX".to_owned(),
        prefix_root.to_string_lossy().into_owned(),
    );
    let opts = LoadOptions {
        config_root: cfg_root.clone(),
        root: tmp.0.clone(),
        env_overrides: env,
        ..Default::default()
    };
    let mut warnings = Vec::new();

    let loaded = load_repos_conf(
        &opts,
        &cfg_root.join("etc/portage"),
        &tmp.0.join("host/repos.conf"),
        &prefix_root.to_string_lossy(),
        &opts.root,
        None,
        false,
        &mut warnings,
    )
    .unwrap();
    assert_eq!(loaded.main_repo, "gentoo");
    assert_eq!(loaded.repos.len(), 1);
    assert_eq!(loaded.repos[0].location, prefix_repo);
    assert_eq!(loaded.repos[0].sync_type.as_deref(), Some("git"));

    let binrepos = load_binrepos_conf(
        &opts,
        &cfg_root.join("etc/portage"),
        &tmp.0.join("host/binrepos.conf"),
        &prefix_root.to_string_lossy(),
        &opts.root,
        &BTreeMap::new(),
        &mut warnings,
    )
    .unwrap();
    assert_eq!(binrepos.len(), 1);
    assert_eq!(binrepos[0].name, "prefixbin");
    assert_eq!(binrepos[0].verify_signature, Some(false));

    // Local `<config_root>/usr/share/portage/config/*` still takes priority over
    // `<PORTAGE_OVERRIDE_EPREFIX>/usr/share/portage/config/*`.
    tmp.write(
        "alt-cfg/usr/share/portage/config/binrepos.conf",
        "[localbin]\nsync-uri = https://local.example/pkgs\n",
    );
    let local_binrepos = load_binrepos_conf(
        &opts,
        &cfg_root.join("etc/portage"),
        &tmp.0.join("host/binrepos.conf"),
        &prefix_root.to_string_lossy(),
        &opts.root,
        &BTreeMap::new(),
        &mut warnings,
    )
    .unwrap();
    assert_eq!(local_binrepos.len(), 1);
    assert_eq!(local_binrepos[0].name, "localbin");
}
