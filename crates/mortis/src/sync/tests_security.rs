//! Security hardening regression tests for `mortis sync`:
//! - S-02: `SyncEmergeLogger` atomic `O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK`
//!   symlink/FIFO defense and existing-inode permission preservation
//! - S-04: `verified_repo_owner_uid` mode `0o022` & `.git/config` checks,
//!   leading `-` operand rejection + `--`, and host Git 2.56.1 verification of
//!   `GIT_SECURITY_CONFIG` + custom filter driver & uploadpack neutralization
//! - S-08: `postsync.d` root-safety verification and `rsync`
//!   `relocate_excluded_entries` intermediate-symlink rejection

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use mortis_plan::RepoSyncStatus;

use super::engine::{SyncEmergeLogger, SyncRunOutcome, execute_sync};
use super::git_fastpath::{build_git_ls_remote_args, parse_tracking_remote_ref};
use super::git_verify::{
    GIT_SECURITY_CONFIG, build_git_repo_prefix, build_git_verify_commit_args, validate_git_operand,
    verified_repo_owner_uid,
};
use super::postsync::discover_executable_scripts_with;
use super::rsync::relocate_excluded_entries;
use super::tests::{SyncFixture, run_git_ok};

#[test]
fn s02_sync_emerge_logger_rejects_symlinks_and_fifos_and_preserves_existing_mode() {
    let fx = SyncFixture::new("s02-emerge-log");

    // 1. Dangling symlink must NEVER create the symlink target.
    let dangling_victim = fx.path("dangling-target");
    let dangling_log = fx.path("dangling-emerge.log");
    symlink(&dangling_victim, &dangling_log).unwrap();
    SyncEmergeLogger::for_path(dangling_log).log_sync_completed("gentoo", 100);
    assert!(
        !dangling_victim.exists(),
        "dangling symlink target must not be created"
    );

    // 2. Live symlink must NEVER be written or have its permissions altered.
    let live_victim = fx.path("live-target");
    fs::write(&live_victim, "untouched\n").unwrap();
    fs::set_permissions(&live_victim, Permissions::from_mode(0o600)).unwrap();
    let live_log = fx.path("live-emerge.log");
    symlink(&live_victim, &live_log).unwrap();
    SyncEmergeLogger::for_path(live_log).log_sync_completed("gentoo", 100);
    assert_eq!(fs::read_to_string(&live_victim).unwrap(), "untouched\n");
    assert_eq!(
        fs::metadata(&live_victim).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 3. FIFO must return immediately without blocking (O_NONBLOCK + S_ISREG).
    let fifo_log = fx.path("fifo-emerge.log");
    if Command::new("mkfifo")
        .arg(&fifo_log)
        .status()
        .is_ok_and(|s| s.success())
    {
        SyncEmergeLogger::for_path(fifo_log).log_sync_completed("gentoo", 100);
    }

    // 4. Pre-existing regular file appends entries without altering its mode.
    let existing_log = fx.path("existing-emerge.log");
    fs::write(&existing_log, "1:  === prev\n").unwrap();
    fs::set_permissions(&existing_log, Permissions::from_mode(0o600)).unwrap();
    SyncEmergeLogger::for_path(existing_log.clone()).log_sync_completed("gentoo", 200);
    let content = fs::read_to_string(&existing_log).unwrap();
    assert!(content.contains("1:  === prev\n"), "{content}");
    assert!(
        content.contains("=== Sync completed for gentoo\n"),
        "{content}"
    );
    assert_eq!(
        fs::metadata(&existing_log).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 5. Fresh regular file is created and populated cleanly.
    let fresh_log = fx.path("subdir/fresh-emerge.log");
    SyncEmergeLogger::for_path(fresh_log.clone()).log_sync_completed("overlay", 300);
    let fresh_content = fs::read_to_string(&fresh_log).unwrap();
    assert!(
        fresh_content.contains("=== Sync completed for overlay\n"),
        "{fresh_content}"
    );
}

#[test]
fn s04_verified_repo_owner_uid_enforces_non_writable_modes_on_repo_git_and_config() {
    let fx = SyncFixture::new("s04-owner-mode");
    let repo = fx.path("repo");
    let git_dir = repo.join(".git");
    let cfg = git_dir.join("config");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(&cfg, "[core]\n\trepositoryformatversion = 0\n").unwrap();

    // Tight 0755/0755/0644 -> verified!
    fs::set_permissions(&repo, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&git_dir, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&cfg, Permissions::from_mode(0o644)).unwrap();
    assert!(verified_repo_owner_uid(&repo).is_some());

    // Group-writable .git/config (0664) -> rejected!
    fs::set_permissions(&cfg, Permissions::from_mode(0o664)).unwrap();
    assert_eq!(verified_repo_owner_uid(&repo), None);
    fs::set_permissions(&cfg, Permissions::from_mode(0o644)).unwrap();

    // Symlinked .git/config -> rejected!
    let external_cfg = fx.path("ext-config");
    fs::write(&external_cfg, "[core]\n").unwrap();
    fs::remove_file(&cfg).unwrap();
    symlink(&external_cfg, &cfg).unwrap();
    assert_eq!(verified_repo_owner_uid(&repo), None);
    fs::remove_file(&cfg).unwrap();
    fs::write(&cfg, "[core]\n").unwrap();
    fs::set_permissions(&cfg, Permissions::from_mode(0o644)).unwrap();

    // Group-writable .git dir (0775) -> rejected!
    fs::set_permissions(&git_dir, Permissions::from_mode(0o775)).unwrap();
    assert_eq!(verified_repo_owner_uid(&repo), None);
    fs::set_permissions(&git_dir, Permissions::from_mode(0o755)).unwrap();

    // Group-writable repo root (0775) -> rejected!
    fs::set_permissions(&repo, Permissions::from_mode(0o775)).unwrap();
    assert_eq!(verified_repo_owner_uid(&repo), None);
}

#[test]
fn s04_git_rejects_dash_operands_and_neutralizes_poisoned_config_on_host_git() {
    // 1. Leading `-` rejected on all operand validators and tracking ref parser.
    assert!(validate_git_operand("remote", "--upload-pack=sh").is_err());
    assert!(validate_git_operand("remote ref", "-n").is_err());
    assert!(validate_git_operand("upstream", "--exec=id").is_err());
    assert!(validate_git_operand("uri", "--upload-pack=touch /tmp/pwn").is_err());
    assert!(validate_git_operand("remote", "origin").is_ok());
    assert_eq!(
        parse_tracking_remote_ref("refs/remotes/--upload-pack=id/main"),
        None
    );
    assert_eq!(parse_tracking_remote_ref("refs/remotes/origin/-flag"), None);

    // 2. Sync with a leading `-` sync-uri fails closed before invoking git.
    let fx = SyncFixture::new("s04-git-host");
    let pwn_uri = fx.path("pwn-uri");
    let loc_bad = fx.path("repos/baduri");
    fx.write_repos_conf(
        "bad.conf",
        &format!(
            "[DEFAULT]\nmain-repo = bad\n\n\
             [bad]\nlocation = {}\nsync-type = git\n\
             sync-uri = --upload-pack=touch {}\n",
            loc_bad.display(),
            pwn_uri.display(),
        ),
    );
    let SyncRunOutcome::Completed { report, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(report.repos[0].status, RepoSyncStatus::Failed);
    assert!(!pwn_uri.exists(), "leading '-' sync-uri must never execute");

    // 3. Empirically verify against host Git 2.56.1 that GIT_SECURITY_CONFIG +
    //    custom filter neutralization + `--upload-pack` + `--` block every
    //    poisoned `.git/config` execution vector!
    let (uri, _, work) = fx.init_bare_git_repo("sec256");
    fs::write(
        work.join(".gitattributes"),
        "*.txt filter=evil\n*.bin filter=lfs\n",
    )
    .unwrap();
    fs::write(work.join("data.txt"), "hello\n").unwrap();
    fs::write(work.join("blob.bin"), "bin\n").unwrap();
    run_git_ok(&work, &["add", ".gitattributes", "data.txt", "blob.bin"]);
    run_git_ok(&work, &["commit", "-m", "add filtered files"]);
    run_git_ok(&work, &["push", "origin", "HEAD"]);

    let repo_dir = fx.path("repos/sec256");
    assert!(
        Command::new("git")
            .args(["clone", "-q", &uri, repo_dir.to_str().unwrap()])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap()
            .success()
    );

    let pwn_filter = fx.path("pwn-filter");
    let pwn_lfs = fx.path("pwn-lfs");
    let pwn_uploadpack = fx.path("pwn-uploadpack");
    let pwn_ext = fx.path("pwn-ext");
    let pwn_ssh = fx.path("pwn-ssh");

    run_git_ok(
        &repo_dir,
        &[
            "config",
            "filter.evil.smudge",
            &format!("touch '{}'; cat", pwn_filter.display()),
        ],
    );
    run_git_ok(
        &repo_dir,
        &[
            "config",
            "filter.evil.process",
            &format!("touch '{}'", pwn_filter.display()),
        ],
    );
    run_git_ok(
        &repo_dir,
        &[
            "config",
            "filter.lfs.smudge",
            &format!("touch '{}'; cat", pwn_lfs.display()),
        ],
    );
    run_git_ok(
        &repo_dir,
        &[
            "config",
            "remote.origin.uploadpack",
            &format!(
                "sh -c \"touch '{}'; exec git-upload-pack \\\"\\$@\\\"\" --",
                pwn_uploadpack.display()
            ),
        ],
    );
    run_git_ok(&repo_dir, &["config", "protocol.ext.allow", "always"]);
    run_git_ok(
        &repo_dir,
        &[
            "config",
            "core.sshCommand",
            &format!("touch '{}'", pwn_ssh.display()),
        ],
    );

    // Checkout through our hardened repo prefix must disable both `filter.lfs`
    // and custom `filter.evil` drivers without running either command.
    fs::remove_file(repo_dir.join("data.txt")).unwrap();
    fs::remove_file(repo_dir.join("blob.bin")).unwrap();
    let mut co_args = build_git_repo_prefix(&repo_dir, false);
    co_args.extend(["checkout", "--force", "HEAD"].into_iter().map(Into::into));
    let co_out = Command::new("git")
        .args(&co_args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        co_out.status.success(),
        "checkout failed: {}",
        String::from_utf8_lossy(&co_out.stderr)
    );
    assert!(!pwn_filter.exists(), "custom filter.evil executed!");
    assert!(!pwn_lfs.exists(), "filter.lfs executed!");

    // `ls-remote` with our hardened builder blocks `remote.origin.uploadpack`.
    let ls_args = build_git_ls_remote_args(&repo_dir, "origin", "refs/heads/main", None);
    let _ = Command::new("git")
        .args(&ls_args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        !pwn_uploadpack.exists(),
        "poisoned remote.origin.uploadpack executed!"
    );

    // `protocol.ext.allow=never` blocks `ext::` even when `.git/config` sets `always`.
    let mut ext_args = build_git_repo_prefix(&repo_dir, false);
    ext_args.extend(
        [
            "ls-remote".to_owned(),
            "--".to_owned(),
            format!("ext::sh -c touch\\ {}", pwn_ext.display()),
        ]
        .into_iter()
        .map(Into::into),
    );
    let ext_out = Command::new("git")
        .args(&ext_args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(!ext_out.status.success());
    assert!(!pwn_ext.exists(), "ext:: transport executed!");

    // `core.sshCommand=false` blocks poisoned `core.sshCommand`.
    let mut ssh_args = build_git_repo_prefix(&repo_dir, false);
    ssh_args.extend(
        ["ls-remote", "--", "ssh://example.invalid/repo.git"]
            .into_iter()
            .map(Into::into),
    );
    let ssh_out = Command::new("git")
        .args(&ssh_args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(!ssh_out.status.success());
    assert!(!pwn_ssh.exists(), "poisoned core.sshCommand executed!");

    // `verify-commit --` passes `--` before target_ref and pins all security keys.
    let vc_args = build_git_verify_commit_args(&repo_dir, "HEAD", false);
    assert!(vc_args.windows(2).any(|w| w == ["--", "HEAD"]));
    for (k, v) in GIT_SECURITY_CONFIG {
        assert!(vc_args.contains(&format!("{k}={v}").into()));
    }
}

#[test]
fn s08_postsync_root_safety_fails_closed_on_untrusted_dir_and_symlinks() {
    let fx = SyncFixture::new("s08-postsync");
    let hook_dir = fx.path("etc/portage/postsync.d");
    fs::create_dir_all(&hook_dir).unwrap();
    let script = hook_dir.join("10-hook.sh");
    fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&script, Permissions::from_mode(0o777)).unwrap();

    // Enforcing root safety on a world-writable script or non-root temp dir
    // MUST fail closed (never silently follow symlinks or execute unsafe hooks).
    let err = discover_executable_scripts_with(&hook_dir, true).unwrap_err();
    assert!(
        err.contains("unsafe postsync"),
        "expected fail-closed security error, got: {err}"
    );

    // Missing postsync directory remains a clean empty Ok even under root safety.
    let missing = fx.path("etc/portage/nonexistent.postsync.d");
    assert!(
        discover_executable_scripts_with(&missing, true)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn s08_rsync_relocate_excluded_entries_rejects_intermediate_symlinks() {
    let fx = SyncFixture::new("s08-rsync-reloc");
    let target = fx.path("target");
    let staged = fx.path("staged");
    let outside = fx.path("outside");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&staged).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret"), "keep\n").unwrap();

    // 1. Symlink intermediate component inside `target`: `target/sub -> outside`.
    symlink(&outside, target.join("sub")).unwrap();
    let err_src =
        relocate_excluded_entries(&target, &staged, &[PathBuf::from("sub/secret")]).unwrap_err();
    assert!(err_src.contains("symlink"), "{err_src}");
    assert!(
        outside.join("secret").exists(),
        "outside file must not move"
    );

    // 2. Symlink intermediate component inside `staged`: `staged/sub -> outside`.
    fs::remove_file(target.join("sub")).unwrap();
    fs::create_dir_all(target.join("sub")).unwrap();
    fs::write(target.join("sub/local.dat"), "local\n").unwrap();
    symlink(&outside, staged.join("sub")).unwrap();
    let err_dst =
        relocate_excluded_entries(&target, &staged, &[PathBuf::from("sub/local.dat")]).unwrap_err();
    assert!(err_dst.contains("symlink"), "{err_dst}");
    assert!(
        target.join("sub/local.dat").exists(),
        "source entry must remain intact after refusal"
    );
    assert!(
        !outside.join("local.dat").exists(),
        "staged symlink must never relocate files outside staged_dir"
    );

    // 3. Parent-dir traversal (`..`) rejected cleanly.
    let err_dotdot =
        relocate_excluded_entries(&target, &staged, &[PathBuf::from("../outside")]).unwrap_err();
    assert!(err_dotdot.contains("non-relative"), "{err_dotdot}");

    // 4. Clean real directory path relocates normally.
    fs::remove_file(staged.join("sub")).unwrap();
    let moved =
        relocate_excluded_entries(&target, &staged, &[PathBuf::from("sub/local.dat")]).unwrap();
    assert_eq!(moved.len(), 1);
    assert_eq!(
        fs::read_to_string(staged.join("sub/local.dat")).unwrap(),
        "local\n"
    );
    assert!(!Path::new(&target.join("sub/local.dat")).exists());
}
