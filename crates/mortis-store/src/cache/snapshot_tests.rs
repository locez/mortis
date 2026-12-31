use super::*;

#[test]
fn fnv1a64_matches_standard_reference_vectors() {
    assert_eq!(fnv1a64(&[b""]), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a64(&[b"a"]), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a64(&[b"foobar"]), 0x8594_4171_f739_67e8);
    assert_eq!(fnv1a64(&[b"foo", b"bar"]), fnv1a64(&[b"foobar"]));
}

#[test]
fn root_safety_check_refuses_tmp_without_creating_dirs() {
    let base = std::env::temp_dir().join(format!("mortis-snap-root-guard-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let target = base.join("var/cache/mortis");

    assert!(!can_write_cache_dir(&target, true));
    assert!(!ensure_writable_cache_dir_checked(&target, true));
    assert!(
        !base.join("var").exists(),
        "unsafe root ancestor must abort before creating subdirectories"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn git_worktree_gitdir_and_commondir_fingerprint_tracks_refs() {
    let base = std::env::temp_dir().join(format!("mortis-snap-worktree-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let common = base.join("common.git");
    let worktree_git = common.join("worktrees/wt1");
    let repo_dir = base.join("wt1-repo");
    fs::create_dir_all(&worktree_git).unwrap();
    fs::create_dir_all(repo_dir.join("metadata/md5-cache")).unwrap();
    fs::write(worktree_git.join("commondir"), "../..\n").unwrap();
    fs::write(worktree_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        common.join("packed-refs"),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/heads/main\n",
    )
    .unwrap();
    fs::write(
        repo_dir.join(".git"),
        format!("gitdir: {}\n", worktree_git.display()),
    )
    .unwrap();

    let repo = RepoConfig {
        name: "wt".into(),
        location: repo_dir.clone(),
        ..RepoConfig::default()
    };
    let md5 = repo_dir.join("metadata/md5-cache");
    let fp1 = compute_fingerprint(&repo, &md5).unwrap();
    assert_eq!(
        fp1.git.as_ref().and_then(|g| g.packed_ref_line.as_deref()),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/heads/main")
    );

    fs::write(
        common.join("packed-refs"),
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb refs/heads/main\n",
    )
    .unwrap();
    let fp2 = compute_fingerprint(&repo, &md5).unwrap();
    assert_ne!(fp1, fp2);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn can_write_cache_dir_checks_non_root_writability_and_warm_repo_caches_for_filters_repos() {
    use crate::cache::warm_repo_caches_for;
    use crate::config::PortageConfig;
    use crate::digest::HashAlgo;

    let base = std::env::temp_dir().join(format!("mortis-snap-sf9-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // 1. Non-root writability check on read-only ancestor directory.
    if !is_effective_root() {
        let ro_root = base.join("ro-root");
        fs::create_dir_all(&ro_root).unwrap();
        fs::set_permissions(&ro_root, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_cache = ro_root.join("var/cache/mortis");
        assert!(
            !can_write_cache_dir(&ro_cache, false),
            "non-root can_write_cache_dir must return false on read-only parent"
        );
        fs::set_permissions(&ro_root, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // 2. `warm_repo_caches_for` skips unselected repos BEFORE inspecting disk.
    let cfg_root = base.join("cfg");
    let make_repo = |name: &str| {
        let loc = base.join(format!("repos/{name}"));
        let eb = "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n";
        let md5 = HashAlgo::Md5.hex_digest(eb.as_bytes());
        fs::create_dir_all(loc.join("app-misc/demo")).unwrap();
        fs::create_dir_all(loc.join("metadata/md5-cache/app-misc")).unwrap();
        fs::write(loc.join("app-misc/demo/demo-1.0.ebuild"), eb).unwrap();
        fs::write(
            loc.join("metadata/md5-cache/app-misc/demo-1.0"),
            format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\n_md5_={md5}\n"),
        )
        .unwrap();
        RepoConfig {
            name: name.into(),
            location: loc,
            volatile: Some(false),
            ..RepoConfig::default()
        }
    };
    let repo_a = make_repo("repo-a");
    let repo_b = make_repo("repo-b");
    let cfg = PortageConfig {
        config_root: cfg_root.clone(),
        root: cfg_root.clone(),
        main_repo: "repo-a".into(),
        repos: vec![repo_a.clone(), repo_b.clone()],
        ..PortageConfig::default()
    };

    if !is_effective_root() {
        let empty = HashSet::new();
        assert_eq!(warm_repo_caches_for(&cfg, Some(&empty)).unwrap(), 0);
        assert!(!cfg_root.join("var/cache/mortis").exists());

        let only_a = HashSet::from(["repo-a".to_owned()]);
        assert_eq!(warm_repo_caches_for(&cfg, Some(&only_a)).unwrap(), 1);
        let (path_a, _) = snapshot_file_path(&cfg_root, "repo-a", &repo_a.location).unwrap();
        let (path_b, _) = snapshot_file_path(&cfg_root, "repo-b", &repo_b.location).unwrap();
        assert!(path_a.is_file(), "selected repo-a snapshot must be written");
        assert!(
            !path_b.exists(),
            "unselected repo-b must be skipped without writing a snapshot"
        );
    }

    let _ = fs::remove_dir_all(&base);
}
