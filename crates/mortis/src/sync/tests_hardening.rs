//! Security, data-loss, locking, process-hardening, and Portage-parity
//! regression tests for `crates/mortis/src/sync/**`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use mortis_plan::RepoSyncStatus;
use mortis_store::cache::load_repos_summary;
use mortis_store::config::{LoadOptions, PortageConfig};
use mortis_store::lock::LockGuard;

use super::diff::compute_post_sync_diff;
use super::engine::{SyncRunOutcome, execute_sync};
use super::proc::{
    ActiveProcessRegistry, MAX_CMD_OUTPUT_BYTES, SyncCtx, ToolEnv, find_in_path_env,
};
use super::tests::{SyncFixture, run_git_ok, run_git_stdout};

fn install_git_spy(fx: &SyncFixture, spy_log: &Path) -> OsString {
    let real_git = find_in_path_env("git", std::env::var_os("PATH").as_deref())
        .expect("git must be installed in PATH");
    let bin_dir = fx.path("bin-spy");
    fx.write_script(
        "bin-spy/git",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            spy_log.display(),
            real_git.display(),
        ),
        true,
    );
    let mut entries = vec![bin_dir];
    if let Some(existing) = std::env::var_os("PATH") {
        entries.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(entries).unwrap()
}

/// Generates a real throwaway OpenPGP public key ASCII-armored file using
/// host `gpg` in an isolated temp homedir (so signature tests never depend on
/// `/usr/share/openpgp-keys/gentoo-release.asc` existing on the host).
fn generate_throwaway_openpgp_key(fx: &SyncFixture, rel_key: &str) -> Option<PathBuf> {
    find_in_path_env("gpg", std::env::var_os("PATH").as_deref())?;
    let gnupg = fx.path("gpg-gen");
    fs::create_dir_all(&gnupg).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&gnupg, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key_out = fx.path(rel_key);
    let gen_out = Command::new("gpg")
        .args([
            "--batch",
            "--no-tty",
            "--homedir",
            gnupg.to_str().unwrap(),
            "--passphrase",
            "",
            "--quick-generate-key",
            "Mortis Sync Test <sync@example.invalid>",
            "default",
            "default",
            "never",
        ])
        .env("GNUPGHOME", &gnupg)
        .output()
        .ok()?;
    if !gen_out.status.success() {
        return None;
    }
    let exp = Command::new("gpg")
        .args([
            "--batch",
            "--no-tty",
            "--homedir",
            gnupg.to_str().unwrap(),
            "--armor",
            "--export",
            "sync@example.invalid",
        ])
        .env("GNUPGHOME", &gnupg)
        .output()
        .ok()?;
    if !exp.status.success() || exp.stdout.is_empty() {
        return None;
    }
    fs::write(&key_out, &exp.stdout).unwrap();
    Some(key_out)
}

#[test]
fn git_verify_commit_pins_security_flags_and_blocks_repo_config_rce_and_bypass() {
    let fx = SyncFixture::new("git-sec-pin");
    let Some(key_file) = generate_throwaway_openpgp_key(&fx, "pinned-key.asc") else {
        return;
    };
    let (uri, _, _) = fx.init_bare_git_repo("sec");
    let loc = fx.path("repos/sec");
    let spy_log = fx.path("git-spy.log");
    let spy_path = install_git_spy(&fx, &spy_log);

    // 1. Initial clone without verification so repo exists locally.
    fx.write_repos_conf(
        "sec.conf",
        &format!(
            "[DEFAULT]\nmain-repo = sec\n\n\
             [sec]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = no\nsync-git-verify-commit-signature = no\n",
            loc.display(),
        ),
    );
    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");

    // 2. Poison `.git/config` with `gpg.program = /bin/true` (signature bypass),
    //    `core.fsmonitor` (command execution), and `core.hooksPath` (hook RCE).
    let pwn_marker = fx.path("pwned.txt");
    let pwn_script = fx.write_script(
        "pwn.sh",
        &format!(
            "#!/bin/sh\necho PWNED >> '{}'\nexit 0\n",
            pwn_marker.display()
        ),
        true,
    );
    let hook_dir = fx.path("evil-hooks");
    fs::create_dir_all(&hook_dir).unwrap();
    fx.write_script(
        "evil-hooks/post-checkout",
        &format!(
            "#!/bin/sh\necho HOOK >> '{}'\nexit 0\n",
            pwn_marker.display()
        ),
        true,
    );
    run_git_ok(&loc, &["config", "gpg.format", "ssh"]);
    run_git_ok(&loc, &["config", "gpg.program", "/bin/true"]);
    run_git_ok(
        &loc,
        &["config", "core.fsmonitor", pwn_script.to_str().unwrap()],
    );
    run_git_ok(
        &loc,
        &["config", "core.hooksPath", hook_dir.to_str().unwrap()],
    );

    // 3. Re-enable signature verification with pinned key: unsigned commit MUST
    //    still FAIL (gpg.program = /bin/true bypassed!) and pwn.sh MUST NEVER run!
    fx.write_repos_conf(
        "sec.conf",
        &format!(
            "[DEFAULT]\nmain-repo = sec\n\n\
             [sec]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = no\nsync-git-verify-commit-signature = yes\n\
             sync-openpgp-key-path = {}\n",
            loc.display(),
            key_file.display(),
        ),
    );
    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path)).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(
        r2.repos[0].status,
        RepoSyncStatus::Failed,
        "poisoned gpg.program=/bin/true must NEVER bypass verify-commit: {r2:?}"
    );
    assert!(
        !pwn_marker.exists(),
        "poisoned core.fsmonitor / core.hooksPath must NEVER execute"
    );

    let spy = fs::read_to_string(&spy_log).unwrap();
    let verify_line = spy
        .lines()
        .find(|l| l.contains("verify-commit"))
        .unwrap_or_else(|| panic!("expected verify-commit invocation in spy log:\n{spy}"));
    for expected in [
        "-c gpg.format=openpgp",
        "-c gpg.program=gpg",
        "-c core.fsmonitor=false",
        "-c core.hooksPath=/dev/null",
    ] {
        assert!(
            verify_line.contains(expected),
            "missing '{expected}' in verify-commit args: {verify_line}"
        );
    }
}

fn sign_git_commit(
    work: &Path,
    gnupg: &Path,
    file: &str,
    content: &str,
    msg: &str,
    gpg_program: &str,
) -> std::process::Output {
    fs::write(work.join(file), content).unwrap();
    run_git_ok(work, &["add", file]);
    Command::new("git")
        .arg("-C")
        .arg(work)
        .args([
            "-c",
            "user.name=Mortis Sync Test",
            "-c",
            "user.email=sync@example.invalid",
            "-c",
            "user.signingkey=sync@example.invalid",
            "-c",
            "gpg.format=openpgp",
            "-c",
            &format!("gpg.program={gpg_program}"),
            "commit",
            "-S",
            "-m",
            msg,
        ])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GNUPGHOME", gnupg)
        .output()
        .unwrap()
}

#[test]
fn signed_fresh_git_clone_stages_verifies_checks_out_and_renames_cleanly() {
    let fx = SyncFixture::new("git-signed-ok");
    let Some(key_file) = generate_throwaway_openpgp_key(&fx, "trusted-key.asc") else {
        return;
    };
    let gnupg = fx.path("gpg-gen");
    let (uri, _, work) = fx.init_bare_git_repo("signedok");
    let sign_out = sign_git_commit(
        &work,
        &gnupg,
        "signed-marker.txt",
        "verified-content\n",
        "signed commit",
        "gpg",
    );
    assert!(
        sign_out.status.success(),
        "git commit -S failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    run_git_ok(&work, &["push", "origin", "HEAD:refs/heads/main"]);

    let loc = fx.path("repos/signedok");
    let spy_log = fx.path("signed-spy.log");
    let spy_path = install_git_spy(&fx, &spy_log);
    fx.write_repos_conf(
        "signedok.conf",
        &format!(
            "[DEFAULT]\nmain-repo = signedok\n\n\
             [signedok]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = no\nsync-git-verify-commit-signature = yes\n\
             sync-openpgp-key-path = {}\n",
            loc.display(),
            key_file.display(),
        ),
    );

    let SyncRunOutcome::Completed { report, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path.clone())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(report.is_success(), "{report:?}");
    assert_eq!(report.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(
        fs::read_to_string(loc.join("signed-marker.txt")).unwrap(),
        "verified-content\n",
        "post-verify checkout must populate the working tree cleanly"
    );
    // N-06: fresh signed clone keeps branch attached (not detached HEAD) and
    // passes the exact verified commit OID to `verify-commit` and `reset --hard`.
    let cloned_oid = run_git_stdout(&loc, &["rev-parse", "HEAD"]);
    assert_eq!(
        run_git_stdout(&loc, &["rev-parse", "--abbrev-ref", "HEAD"]),
        "main"
    );
    let spy1 = fs::read_to_string(&spy_log).unwrap();
    assert!(
        spy1.contains(&format!("verify-commit -- {cloned_oid}")),
        "verify-commit must target pinned commit OID {cloned_oid}:\n{spy1}"
    );
    assert!(
        spy1.contains(&format!("reset --hard {cloned_oid}")),
        "post-verify checkout must pin verified OID {cloned_oid}:\n{spy1}"
    );

    // Push a second signed commit and verify incremental update also pins the
    // exact verified OID into `verify-commit -- <oid>` and `reset --hard <oid>`.
    let sign2 = sign_git_commit(
        &work,
        &gnupg,
        "signed-marker.txt",
        "verified-v2\n",
        "signed commit 2",
        "gpg",
    );
    assert!(sign2.status.success());
    run_git_ok(&work, &["push", "origin", "HEAD:refs/heads/main"]);
    let expected_v2_oid = run_git_stdout(&work, &["rev-parse", "HEAD"]);
    let _ = fs::remove_file(&spy_log);

    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path)).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    assert_eq!(
        fs::read_to_string(loc.join("signed-marker.txt")).unwrap(),
        "verified-v2\n"
    );
    let spy2 = fs::read_to_string(&spy_log).unwrap();
    assert!(
        spy2.contains(&format!("verify-commit -- {expected_v2_oid}")),
        "incremental verify-commit must target pinned OID {expected_v2_oid}:\n{spy2}"
    );
    assert!(
        spy2.contains(&format!("reset --hard {expected_v2_oid}")),
        "incremental reset must pin verified OID {expected_v2_oid}:\n{spy2}"
    );

    // N-06: SHA-1 signed commit must be rejected by `weak-digest SHA1` in gpg.conf.
    let sha1_wrapper = fx.write_script(
        "gpg-sha1.sh",
        "#!/bin/sh\nexec gpg --digest-algo SHA1 \"$@\"\n",
        true,
    );
    let sign_sha1 = sign_git_commit(
        &work,
        &gnupg,
        "signed-marker.txt",
        "weak-sha1\n",
        "weak sha1 commit",
        sha1_wrapper.to_str().unwrap(),
    );
    if sign_sha1.status.success() {
        run_git_ok(&work, &["push", "origin", "HEAD:refs/heads/main"]);
        let SyncRunOutcome::Completed { report: r_sha1, .. } =
            execute_sync(&fx.sync_opts(), false, None).unwrap()
        else {
            panic!("expected Completed");
        };
        assert_eq!(
            r_sha1.repos[0].status,
            RepoSyncStatus::Failed,
            "SHA-1 signed commit must be rejected by weak-digest SHA1: {r_sha1:?}"
        );
        assert_eq!(
            fs::read_to_string(loc.join("signed-marker.txt")).unwrap(),
            "verified-v2\n",
            "rejected weak-digest commit must not mutate working tree"
        );
    }

    let entries: Vec<_> = fs::read_dir(fx.path("repos"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(entries, vec![OsString::from("signedok")]);
}

#[test]
fn volatile_shallow_preserves_local_commits_and_advances_clean_disjoint_shallow() {
    let fx = SyncFixture::new("volatile-shallow");
    let (uri, _, work) = fx.init_bare_git_repo("vol");
    let loc = fx.path("repos/vol");
    let spy_log = fx.path("git-spy.log");
    let spy_path = install_git_spy(&fx, &spy_log);

    fx.write_repos_conf(
        "vol.conf",
        &format!(
            "[DEFAULT]\nmain-repo = vol\n\n\
             [vol]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = yes\nclone-depth = 1\nsync-depth = 1\n",
            loc.display(),
        ),
    );

    // 1. Initial shallow clone.
    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");
    assert!(loc.join(".git/shallow").is_file());

    // 2. Push 2 upstream commits (disjoint shallow history) with ZERO local commits:
    //    `old_head == old_remote_tip` + clean tree -> advances via `reset --merge`!
    fx.commit_and_push(&work, "app-misc/upstream.txt", "u1\n", "up 1");
    fx.commit_and_push(&work, "app-misc/upstream.txt", "u2\n", "up 2");

    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path.clone())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    assert_eq!(r2.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(
        fs::read_to_string(loc.join("app-misc/upstream.txt")).unwrap(),
        "u2\n"
    );
    let spy_clean = fs::read_to_string(&spy_log).unwrap();
    assert!(
        spy_clean.contains("reset --merge "),
        "clean disjoint shallow volatile repo should advance via reset --merge:\n{spy_clean}"
    );
    assert!(
        !spy_clean.contains("reset --hard"),
        "volatile repo must NEVER run reset --hard:\n{spy_clean}"
    );

    // 3. Make a LOCAL unpushed commit (working tree clean!) and push 2 new commits
    //    upstream -> `old_head != old_remote_tip` -> MUST fail cleanly and preserve
    //    the user's local commit!
    fs::write(loc.join("local-feature.ebuild"), "EAPI=8\n# local work\n").unwrap();
    run_git_ok(&loc, &["add", "local-feature.ebuild"]);
    run_git_ok(
        &loc,
        &[
            "-c",
            "user.name=Local Dev",
            "-c",
            "user.email=dev@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "precious local commit",
        ],
    );
    let local_head = run_git_stdout(&loc, &["rev-parse", "HEAD"]);
    assert!(
        run_git_stdout(&loc, &["status", "--porcelain"]).is_empty(),
        "working tree is intentionally clean after local commit"
    );

    fx.commit_and_push(&work, "app-misc/upstream.txt", "u3\n", "up 3");
    fx.commit_and_push(&work, "app-misc/upstream.txt", "u4\n", "up 4");
    let _ = fs::remove_file(&spy_log);

    let SyncRunOutcome::Completed { report: r3, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path)).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(
        r3.repos[0].status,
        RepoSyncStatus::Failed,
        "diverged volatile shallow repo with local commits must fail cleanly: {r3:?}"
    );
    let msg = r3.repos[0].message.as_deref().unwrap_or("");
    assert!(
        msg.contains("local") && msg.contains("preserving"),
        "expected actionable local-commit preservation error, got: {msg}"
    );
    assert_eq!(
        run_git_stdout(&loc, &["rev-parse", "HEAD"]),
        local_head,
        "HEAD must stay on the user's local commit"
    );
    assert_eq!(
        fs::read_to_string(loc.join("local-feature.ebuild")).unwrap(),
        "EAPI=8\n# local work\n"
    );
    let spy_div = fs::read_to_string(&spy_log).unwrap();
    assert!(
        !spy_div.contains("reset --merge") && !spy_div.contains("reset --hard"),
        "must never run git reset when local unpushed commits exist:\n{spy_div}"
    );
}

#[test]
fn failed_fresh_git_clone_signature_removes_repo_and_staged_rsync_preserves_verified_tree() {
    let fx = SyncFixture::new("unverified-cleanup");
    let (uri, _, _) = fx.init_bare_git_repo("forged");
    let git_loc = fx.path("repos/forged");
    let key_file = generate_throwaway_openpgp_key(&fx, "key.asc").unwrap_or_else(|| {
        let p = fx.path("dummy.asc");
        fs::write(&p, b"not-a-valid-key").unwrap();
        p
    });

    fx.write_repos_conf(
        "forged.conf",
        &format!(
            "[DEFAULT]\nmain-repo = forged\n\n\
             [forged]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             sync-git-verify-commit-signature = yes\n\
             sync-openpgp-key-path = {}\n",
            git_loc.display(),
            key_file.display(),
        ),
    );

    // 1. Fresh clone with failed signature MUST NOT leave `&repo.location` or staging dir live.
    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r1.repos[0].status, RepoSyncStatus::Failed);
    assert!(
        !git_loc.exists(),
        "failed fresh clone must NOT leave unverified repo at {}",
        git_loc.display()
    );
    let leftover: Vec<_> = fs::read_dir(fx.path("repos")).unwrap().flatten().collect();
    assert!(
        leftover.is_empty(),
        "staging dir must be cleaned up on failure: {leftover:?}"
    );

    // 2. Pre-existing empty dir at `&repo.location` MUST be preserved empty on signature failure.
    fs::create_dir_all(&git_loc).unwrap();
    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r2.repos[0].status, RepoSyncStatus::Failed);
    assert!(
        git_loc.is_dir(),
        "pre-existing empty target directory must not be deleted on signature failure"
    );
    assert!(
        fs::read_dir(&git_loc).unwrap().next().is_none(),
        "failed verification must leave pre-existing empty directory empty"
    );

    // 3. Staged rsync with failing `gemato verify`:
    //    (a) fresh sync leaves nothing at `rsync_loc`
    //    (b) existing verified sync leaves prior trusted tree untouched!
    let rsync_loc = fx.path("repos/gentoo-rsync");
    let mock_bin = fx.path("mock-rsync-bin");
    fx.write_script(
        "mock-rsync-bin/rsync",
        "#!/bin/sh\n\
         # Last argument is destination dir with trailing slash.\n\
         for arg in \"$@\"; do dest=\"$arg\"; done\n\
         mkdir -p \"$dest\"\n\
         echo 'TAMPERED' > \"${dest}Manifest\"\n\
         echo 'Number of created files: 1'\n\
         echo 'Number of deleted files: 0'\n\
         echo 'Number of regular files transferred: 1'\n",
        true,
    );
    fx.write_script(
        "mock-rsync-bin/gemato",
        "#!/bin/sh\necho 'BAD SIGNATURE' >&2\nexit 1\n",
        true,
    );
    fx.write_repos_conf(
        "forged.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n\
             [gentoo]\nlocation = {}\nsync-type = rsync\n\
             sync-uri = rsync://mirror.invalid/gentoo\n\
             volatile = no\n\
             sync-rsync-verify-metamanifest = yes\n\
             sync-openpgp-key-path = {}\n",
            rsync_loc.display(),
            key_file.display(),
        ),
    );

    let SyncRunOutcome::Completed { report: r3, .. } = execute_sync(
        &fx.sync_opts(),
        false,
        Some(mock_bin.clone().into_os_string()),
    )
    .unwrap() else {
        panic!("expected Completed");
    };
    assert_eq!(r3.repos[0].status, RepoSyncStatus::Failed);
    assert!(
        !rsync_loc.exists(),
        "failed fresh verified rsync must not leave tampered tree at {}",
        rsync_loc.display()
    );

    // Now populate an existing verified tree; tampered update must leave it intact!
    fs::create_dir_all(&rsync_loc).unwrap();
    fs::write(rsync_loc.join("Manifest"), "TRUSTED-PREVIOUS\n").unwrap();
    let SyncRunOutcome::Completed { report: r4, .. } =
        execute_sync(&fx.sync_opts(), false, Some(mock_bin.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r4.repos[0].status, RepoSyncStatus::Failed);
    assert_eq!(
        fs::read_to_string(rsync_loc.join("Manifest")).unwrap(),
        "TRUSTED-PREVIOUS\n",
        "failed MetaManifest verification must preserve previous trusted tree intact"
    );
}

#[test]
fn clean_non_volatile_ls_remote_fast_path_skips_clean_and_reset() {
    let fx = SyncFixture::new("clean-fastpath");
    let (uri, _, _) = fx.init_bare_git_repo("clean");
    let loc = fx.path("repos/clean");
    let spy_log = fx.path("git-spy.log");
    let spy_path = install_git_spy(&fx, &spy_log);

    fx.write_repos_conf(
        "clean.conf",
        &format!(
            "[DEFAULT]\nmain-repo = clean\n\n\
             [clean]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = no\n",
            loc.display(),
        ),
    );

    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");

    // Up-to-date clean `!volatile` repo must NOT run `git clean` or `git reset --hard`.
    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path)).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    assert_eq!(r2.repos[0].status, RepoSyncStatus::UpToDate);
    let spy = fs::read_to_string(&spy_log).unwrap();
    assert!(spy.contains("ls-remote --heads"), "{spy}");
    assert!(spy.contains("status --porcelain"), "{spy}");
    assert!(
        !spy.contains("clean --force") && !spy.contains("reset --hard"),
        "clean up-to-date !volatile fast-path must skip clean/reset:\n{spy}"
    );
}

#[test]
fn portage_lock_serial_repo_postsync_no_dup_global_emaint_and_emerge_log() {
    let fx = SyncFixture::new("parity-locks-logs");
    let (uri_a, _, _) = fx.init_bare_git_repo("alpha");
    let (uri_b, _, _) = fx.init_bare_git_repo("beta");
    let loc_a = fx.path("repos/alpha");
    let loc_b = fx.path("repos/beta");
    let hook_lockdir = fx.path("postsync-active.lockdir");
    let hook_log = fx.path("repo-postsync.log");

    // Atomic overlap detector in `repo.postsync.d`: fails if two repos execute concurrently.
    fx.write_script(
        "etc/portage/repo.postsync.d/10-serial-check",
        &format!(
            "#!/bin/sh\n\
             if ! mkdir '{ld}' 2>/dev/null; then\n\
               echo 'CONCURRENT OVERLAP' >&2\n\
               exit 99\n\
             fi\n\
             /bin/sleep 0.06\n\
             echo \"$1\" >> '{log}'\n\
             rmdir '{ld}'\n",
            ld = hook_lockdir.display(),
            log = hook_log.display(),
        ),
        true,
    );

    fx.write_repos_conf(
        "repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = alpha\n\n\
             [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri_a}\n\n\
             [beta]\nlocation = {}\nsync-type = git\nsync-uri = {uri_b}\n",
            loc_a.display(),
            loc_b.display(),
        ),
    );

    // 1. Pre-acquire Portage lock on `alpha` from a background thread to prove
    //    `mortis sync` interlocks cleanly with `.alpha.portage_lockfile`.
    fs::create_dir_all(loc_a.parent().unwrap()).unwrap();
    let held_lock = LockGuard::acquire(&loc_a).unwrap();
    assert!(LockGuard::lock_path(&loc_a).is_file());

    let opts = fx.sync_opts();
    let (tx, rx) = mpsc::channel();
    let sync_thread = std::thread::spawn(move || {
        let res = execute_sync(&opts, false, None);
        let _ = tx.send(res);
    });

    // While `held_lock` is held, sync MUST NOT complete `alpha`.
    assert!(
        rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "mortis sync must wait while Portage repo lockfile is held"
    );
    drop(held_lock);

    let SyncRunOutcome::Completed { report: r1, .. } = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("sync should complete promptly after lock release")
        .unwrap()
    else {
        panic!("expected Completed");
    };
    sync_thread.join().unwrap();

    assert!(r1.is_success(), "{r1:?}");
    assert!(
        !LockGuard::lock_path(&loc_a).exists() && !LockGuard::lock_path(&loc_b).exists(),
        "Portage repo lockfiles must be cleaned up after sync"
    );
    let ran_hooks = fs::read_to_string(&hook_log).unwrap();
    assert!(
        ran_hooks.lines().count() == 2 && ran_hooks.contains("alpha") && ran_hooks.contains("beta"),
        "both serialized repo.postsync.d hooks must succeed:\n{ran_hooks}"
    );

    // 2. Verify `emerge.log` received `=== Sync completed for <repo>` for both
    //    native repos (and parses cleanly with host `qlop -s` if installed).
    let emerge_log = fx.path("var/log/emerge.log");
    let log_text = fs::read_to_string(&emerge_log).expect("emerge.log must be written");
    assert!(
        log_text.contains("=== Sync completed for alpha"),
        "{log_text}"
    );
    assert!(
        log_text.contains("=== Sync completed for beta"),
        "{log_text}"
    );
    if let Ok(q) = Command::new("qlop")
        .args(["-C", "-f"])
        .arg(&emerge_log)
        .args(["-s", "-v"])
        .env_remove("PORTAGE_CONFIGROOT")
        .env_remove("PORTAGE_OVERRIDE_EPREFIX")
        .env_remove("ROOT")
        .env_remove("EPREFIX")
        .output()
        && q.status.success()
    {
        let q_out = String::from_utf8_lossy(&q.stdout);
        assert!(
            q_out.contains("alpha") && q_out.contains("beta"),
            "qlop -s should recognize both repos:\n{q_out}"
        );
    }

    // 3. When ALL succeeded repos delegate to `emaint`, global `postsync.d/*`
    //    MUST NOT run twice (emaint already ran it) and `emerge.log` gets no dup.
    let global_log = fx.path("global-hook.log");
    fx.write_script(
        "etc/portage/postsync.d/10-global",
        &format!("#!/bin/sh\necho ran >> '{}'\n", global_log.display()),
        true,
    );
    let mock_emaint = fx.path("mock-emaint");
    fx.write_script(
        "mock-emaint/emaint",
        "#!/bin/sh\necho 'Sync complete'\nexit 0\n",
        true,
    );
    fx.write_repos_conf(
        "repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = web\n\n\
             [web]\nlocation = {}\nsync-type = webrsync\n",
            fx.path("repos/web").display(),
        ),
    );
    let SyncRunOutcome::Completed { report: r_em, .. } =
        execute_sync(&fx.sync_opts(), false, Some(mock_emaint.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r_em.is_success(), "{r_em:?}");
    assert!(
        !global_log.exists(),
        "global postsync.d must NOT run when all succeeded repos used emaint"
    );
}

#[test]
fn proc_bounds_output_enforces_timeout_and_escalates_cancelled_register() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let registry = Arc::new(ActiveProcessRegistry::new());
        let ctx = SyncCtx {
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            eprefix: String::new(),
            proxy_envs: Vec::new(),
            procs: Arc::clone(&registry),
            path_override: None,
            command_timeout: Some(Duration::from_secs(10)),
        };

        // 1. Output > 2 MiB is bounded cleanly without blocking or OOMing.
        let args: Vec<OsString> = vec![
            "-c".into(),
            "dd if=/dev/zero bs=65536 count=48 2>/dev/null | tr '\\0' 'A'".into(),
        ];
        let out = ctx
            .run_command("/bin/sh", &args, &[], None, ToolEnv::Raw)
            .await
            .unwrap();
        assert!(out.success);
        assert!(
            out.stdout.len() <= MAX_CMD_OUTPUT_BYTES + 64,
            "stdout exceeded bound: {}",
            out.stdout.len()
        );
        assert!(
            out.stdout.contains("[output truncated at 2 MiB]"),
            "expected truncation marker"
        );

        // 2. Per-command timeout terminates hung command promptly.
        let short_ctx = SyncCtx {
            command_timeout: Some(Duration::from_millis(150)),
            ..ctx.clone()
        };
        let sleep_args: Vec<OsString> = vec!["30".into()];
        let timed = tokio::time::timeout(
            Duration::from_secs(3),
            short_ctx.run_command("sleep", &sleep_args, &[], None, ToolEnv::Raw),
        )
        .await
        .expect("timed-out child must be killed promptly")
        .unwrap();
        assert!(!timed.success);
        assert!(
            timed.stderr.contains("timed out"),
            "expected timeout diagnostic: {}",
            timed.stderr
        );

        // 3. Cancellation race: registering a SIGTERM-ignoring process after
        //    cancellation still escalates to SIGKILL and terminates promptly.
        let cancel_reg = Arc::new(ActiveProcessRegistry::new());
        let cancel_ctx = SyncCtx {
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            eprefix: String::new(),
            proxy_envs: Vec::new(),
            procs: Arc::clone(&cancel_reg),
            path_override: None,
            command_timeout: Some(Duration::from_secs(10)),
        };
        let trap_task = tokio::spawn(async move {
            let trap_args: Vec<OsString> = vec!["-c".into(), "trap '' TERM; sleep 30".into()];
            cancel_ctx
                .run_command("/bin/sh", &trap_args, &[], None, ToolEnv::Raw)
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_reg.terminate_all_gracefully(143).await;
        let killed = tokio::time::timeout(Duration::from_secs(2), trap_task)
            .await
            .expect("SIGTERM-ignoring child must be SIGKILLed")
            .unwrap();
        assert!(killed.cancelled && !killed.success);
        assert_eq!(cancel_reg.signal_exit_code(), Some(143));
    });
}

#[test]
fn sync_diff_uses_eprefix_eroot_for_vdb_loading() {
    let fx = SyncFixture::new("diff-eprefix");
    let repo_before = fx.path("repo-before");
    let repo_after = fx.path("repo-after");
    let eprefix = "/opt/gentoo";

    let prof = fx.path("etc/portage/make.profile");
    fs::create_dir_all(&prof).unwrap();
    fs::write(prof.join("eapi"), "8\n").unwrap();
    fs::write(
        prof.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    )
    .unwrap();
    fs::write(
        fx.path("etc/portage/make.conf"),
        "ACCEPT_KEYWORDS=\"amd64\"\n",
    )
    .unwrap();

    // Place VDB + world under `<ROOT>/<EPREFIX>/var/...` (NOT `<ROOT>/var/...`).
    let vdb_dir = fx.path("opt/gentoo/var/db/pkg/app-misc/prefixed-1.0");
    fs::create_dir_all(&vdb_dir).unwrap();
    fs::write(vdb_dir.join("EAPI"), "8\n").unwrap();
    fs::write(vdb_dir.join("SLOT"), "0\n").unwrap();
    fs::write(vdb_dir.join("repository"), "gentoo\n").unwrap();
    fs::write(vdb_dir.join("COUNTER"), "1\n").unwrap();

    let world_dir = fx.path("opt/gentoo/var/lib/portage");
    fs::create_dir_all(&world_dir).unwrap();
    fs::write(world_dir.join("world"), "app-misc/prefixed\n").unwrap();

    for (repo, pf) in [
        (&repo_before, "prefixed-1.0"),
        (&repo_after, "prefixed-1.0"),
        (&repo_after, "prefixed-2.0"),
    ] {
        let dir = repo.join("metadata/md5-cache/app-misc");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(pf),
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=prefixed\n_md5_=00000000000000000000000000000000\n",
        )
        .unwrap();
    }

    fx.write_repos_conf(
        "repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = {}\n",
            repo_before.display()
        ),
    );
    let load_opts = LoadOptions {
        config_root: fx.root.clone(),
        root: fx.root.clone(),
        repo_overrides: Vec::new(),
        env_overrides: BTreeMap::from([("EPREFIX".into(), eprefix.to_owned())]),
    };
    let before = load_repos_summary(&PortageConfig::load(&load_opts).unwrap()).unwrap();

    fx.write_repos_conf(
        "repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = {}\n",
            repo_after.display()
        ),
    );
    let diff = compute_post_sync_diff(&before, &load_opts).expect("diff summary");
    assert_eq!(diff.upgradable.len(), 1, "{diff:?}");
    assert_eq!(diff.upgradable[0].cpn, "app-misc/prefixed");
    assert_eq!(diff.upgradable[0].installed_version, "1.0");
    assert_eq!(diff.upgradable[0].available_version, "2.0");
    assert!(diff.upgradable[0].in_world);
}
