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
