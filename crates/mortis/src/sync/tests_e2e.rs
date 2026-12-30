//! End-to-end integration tests for `mortis sync`: parallel local `git` sync,
//! Portage `volatile` convergence vs protection, remote URL auto-update,
//! pre-checkout signature verification, transient git retries, non-root write
//! preflight, per-repo `repo.postsync.d/*` & global `postsync.d/*` hooks,
//! mock-`PATH` rsync / gemato / emaint backend routing, and deterministic ordering.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use mortis_plan::RepoSyncStatus;

use super::engine::{SyncRunOutcome, execute_sync};
use super::postsync::{discover_global_postsync_scripts, discover_postsync_scripts};
use super::tests::{SyncFixture, run_git_ok, run_git_stdout};
use super::{run_sync, run_sync_for_upgrade};

#[test]
fn parallel_real_git_sync_clone_update_noop_shallow_and_explicit_auto_sync_no() {
    let fx = SyncFixture::new("git-e2e");
    let (uri_a, _, work_a) = fx.init_bare_git_repo("alpha");
    let (uri_b, _, work_b) = fx.init_bare_git_repo("beta");
    let (uri_m, _, _) = fx.init_bare_git_repo("manual");
    let loc_a = fx.path("repos/alpha");
    let loc_b = fx.path("repos/beta");
    let loc_m = fx.path("repos/manual");

    fx.write_repos_conf(
        "repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = alpha\n\n\
             [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri_a}\nclone-depth = 0\nsync-depth = 0\n\n\
             [beta]\nlocation = {}\nsync-type = git\nsync-uri = {uri_b}\nclone-depth = 1\nsync-depth = 1\n\n\
             [manual]\nlocation = {}\nsync-type = git\nsync-uri = {uri_m}\nauto-sync = no\n",
            loc_a.display(),
            loc_b.display(),
            loc_m.display(),
        ),
    );

    // 1. Default run clones `alpha` + `beta` in parallel (-j 2) and skips `manual` (auto-sync = no).
    let opts = fx.sync_opts();
    let SyncRunOutcome::Completed { report: rep1, .. } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(rep1.is_success(), "{rep1:?}");
    assert_eq!(rep1.repos.len(), 2);
    assert_eq!(rep1.repos[0].repo, "alpha");
    assert_eq!(rep1.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(rep1.repos[1].repo, "beta");
    assert_eq!(rep1.repos[1].status, RepoSyncStatus::Updated);
    assert!(loc_a.join(".git").is_dir());
    assert!(
        !loc_a.join(".git/shallow").exists(),
        "clone-depth = 0 must do full clone"
    );
    assert!(loc_b.join(".git/shallow").is_file());
    assert!(!loc_m.exists(), "auto-sync = no must be skipped by default");

    // 2. Second sync with no upstream changes -> UpToDate for both.
    let SyncRunOutcome::Completed { report: rep2, .. } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(rep2.is_success(), "{rep2:?}");
    assert_eq!(rep2.repos[0].status, RepoSyncStatus::UpToDate);
    assert_eq!(rep2.repos[1].status, RepoSyncStatus::UpToDate);

    // 3. Push 1 commit to full clone `alpha` and 2 commits to shallow clone `beta`.
    fx.commit_and_push(&work_a, "app-misc/foo.txt", "v2\n", "alpha update");
    fx.commit_and_push(&work_b, "app-misc/bar1.txt", "b1\n", "beta update 1");
    fx.commit_and_push(&work_b, "app-misc/bar2.txt", "b2\n", "beta update 2");

    let SyncRunOutcome::Completed { report: rep3, .. } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(rep3.is_success(), "{rep3:?}");
    assert_eq!(rep3.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(rep3.repos[1].status, RepoSyncStatus::Updated);
    assert_eq!(
        fs::read_to_string(loc_a.join("app-misc/foo.txt")).unwrap(),
        "v2\n"
    );
    assert_eq!(
        fs::read_to_string(loc_b.join("app-misc/bar2.txt")).unwrap(),
        "b2\n"
    );

    // 4. Explicit request syncs `manual` (no depth configured -> Portage default `--depth 1`).
    let mut manual_opts = fx.sync_opts();
    manual_opts.repos = vec!["manual".to_owned()];
    let SyncRunOutcome::Completed { report: rep_m, .. } =
        execute_sync(&manual_opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(rep_m.is_success(), "{rep_m:?}");
    assert_eq!(rep_m.repos.len(), 1);
    assert_eq!(rep_m.repos[0].repo, "manual");
    assert_eq!(rep_m.repos[0].status, RepoSyncStatus::Updated);
    assert!(loc_m.join(".git").is_dir());
    assert!(
        loc_m.join(".git/shallow").is_file(),
        "unset clone-depth must default to shallow --depth 1"
    );
}

#[test]
fn git_unsigned_commit_fails_verification_and_skips_postsync() {
    let fx = SyncFixture::new("git-verify");
    let (uri, _, _) = fx.init_bare_git_repo("signedrepo");
    let loc = fx.path("repos/signedrepo");
    let marker = fx.path("postsync-ran.txt");

    fx.write_script(
        "etc/portage/repo.postsync.d/10-record",
        &format!("#!/bin/sh\necho ran >> {}\n", marker.display()),
        true,
    );
    fx.write_repos_conf(
        "signed.conf",
        &format!(
            "[DEFAULT]\nmain-repo = signedrepo\n\n\
             [signedrepo]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             sync-git-verify-commit-signature = yes\n",
            loc.display(),
        ),
    );

    let SyncRunOutcome::Completed { report: rep, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(!rep.is_success());
    assert_eq!(rep.repos.len(), 1);
    assert_eq!(rep.repos[0].status, RepoSyncStatus::Failed);
    let msg = rep.repos[0].message.as_deref().unwrap_or("");
    assert!(
        msg.contains("signature") || msg.contains("gpg"),
        "expected actionable verification error, got: {msg}"
    );
    assert!(
        !marker.exists(),
        "repo.postsync.d must NOT run when signature verification fails"
    );

    // Explicit nonexistent key path also produces a clear actionable error.
    fx.write_repos_conf(
        "signed.conf",
        &format!(
            "[DEFAULT]\nmain-repo = signedrepo\n\n\
             [signedrepo]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             sync-git-verify-commit-signature = yes\n\
             sync-openpgp-key-path = {}\n",
            loc.display(),
            fx.path("missing-key.asc").display(),
        ),
    );
    let SyncRunOutcome::Completed { report: rep2, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(rep2.repos[0].status, RepoSyncStatus::Failed);
    assert!(
        rep2.repos[0]
            .message
            .as_deref()
            .unwrap_or("")
            .contains("does not exist"),
        "{:?}",
        rep2.repos[0].message
    );
}

#[test]
fn postsync_hooks_run_in_lexicographic_order_with_exact_args_and_skip_dry_run() {
    let fx = SyncFixture::new("postsync");
    let (uri, _, _) = fx.init_bare_git_repo("myrepo");
    let loc = fx.path("repos/myrepo");
    let log = fx.path("postsync.log");

    fx.write_script(
        "etc/portage/repo.postsync.d/20-second",
        &format!(
            "#!/bin/sh\necho \"20|$1|$2|$3|$PORTAGE_CONFIGROOT|$ROOT\" >> {}\n",
            log.display()
        ),
        true,
    );
    fx.write_script(
        "etc/portage/repo.postsync.d/05-first",
        &format!(
            "#!/bin/sh\necho \"05|$1|$2|$3\" >> {}\necho \"hook stdout must not leak\"\n",
            log.display()
        ),
        true,
    );
    fx.write_script(
        "etc/portage/repo.postsync.d/.hidden",
        &format!("#!/bin/sh\necho hidden >> {}\n", log.display()),
        true,
    );
    fx.write_script(
        "etc/portage/repo.postsync.d/10-backup~",
        &format!("#!/bin/sh\necho backup >> {}\n", log.display()),
        true,
    );
    fx.write_script(
        "etc/portage/repo.postsync.d/15-noexec",
        &format!("#!/bin/sh\necho noexec >> {}\n", log.display()),
        false,
    );
    fs::create_dir_all(fx.path("etc/portage/repo.postsync.d/25-subdir")).unwrap();

    let found = discover_postsync_scripts(&fx.root).unwrap();
    let names: Vec<String> = found
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["05-first", "20-second"]);

    fx.write_repos_conf(
        "repo.conf",
        &format!(
            "[DEFAULT]\nmain-repo = myrepo\n\n\
             [myrepo]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n",
            loc.display(),
        ),
    );

    // 1. --dry-run must NOT touch disk or run hooks.
    let mut dry_opts = fx.sync_opts();
    dry_opts.dry_run = true;
    let SyncRunOutcome::Completed {
        report: dry_rep, ..
    } = execute_sync(&dry_opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(dry_rep.dry_run);
    assert_eq!(dry_rep.repos[0].status, RepoSyncStatus::DryRun);
    assert!(!loc.exists(), "dry-run must not create repo directory");
    assert!(!log.exists(), "dry-run must not execute repo.postsync.d");

    // Exercise Stage-4 entrypoints on dry-run.
    assert_eq!(run_sync(dry_opts.clone()).unwrap(), 0);
    assert_eq!(run_sync_for_upgrade(dry_opts).unwrap(), 0);

    // 2. Real sync runs 05-first then 20-second with exact 3 positional args + roots.
    let SyncRunOutcome::Completed { report: rep, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(rep.is_success(), "{rep:?}");
    let lines: Vec<String> = fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines,
        vec![
            format!("05|myrepo|{uri}|{}", loc.display()),
            format!(
                "20|myrepo|{uri}|{}|{}|{}",
                loc.display(),
                fx.root.display(),
                fx.root.display()
            ),
        ]
    );

    // 3. Failing post-sync hook marks repo Failed and records warning.
    fx.write_script(
        "etc/portage/repo.postsync.d/99-fail",
        "#!/bin/sh\necho 'hook boom' >&2\nexit 7\n",
        true,
    );
    let SyncRunOutcome::Completed {
        report: fail_rep, ..
    } = execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(!fail_rep.is_success());
    assert_eq!(fail_rep.repos[0].status, RepoSyncStatus::Failed);
    assert!(
        fail_rep.repos[0]
            .warnings
            .iter()
            .any(|w| w.contains("99-fail") && w.contains("hook boom")),
        "{:?}",
        fail_rep.repos[0].warnings
    );
}

#[test]
fn mock_path_routes_rsync_metamanifest_uncommon_types_and_preserves_order() {
    let fx = SyncFixture::new("mock-backends");
    let bin_with_emaint = fx.path("bin-emaint");
    let bin_no_emaint = fx.path("bin-direct");
    let emaint_log = fx.path("emaint.log");
    let direct_log = fx.path("direct.log");
    let postsync_log = fx.path("postsync.log");
    let key_file = fx.path("release.asc");
    fs::write(&key_file, b"mock-key").unwrap();

    // Mock `emaint` sleeps slightly longer for `gentoo` than `web` to prove
    // result order remains strictly deterministic (`[gentoo, web]`).
    fx.write_script(
        "bin-emaint/emaint",
        &format!(
            "#!/bin/sh\nif [ \"$3\" = \"gentoo\" ]; then /bin/sleep 0.08; fi\n\
             echo \"$*|$PORTAGE_CONFIGROOT|$ROOT\" >> {}\necho 'Sync complete'\n",
            emaint_log.display()
        ),
        true,
    );

    // Mock `rsync` + `gemato` (without `emaint` in PATH).
    fx.write_script(
        "bin-direct/rsync",
        &format!(
            "#!/bin/sh\necho \"rsync|$*\" >> {}\n\
             case \"$*\" in\n\
               *noop-mirror*)\n\
                 echo 'Number of created files: 0'\n\
                 echo 'Number of deleted files: 0'\n\
                 echo 'Number of regular files transferred: 0'\n\
                 ;;\n\
               *)\n\
                 echo 'Number of created files: 2'\n\
                 echo 'Number of deleted files: 0'\n\
                 echo 'Number of regular files transferred: 2'\n\
                 ;;\n\
             esac\n",
            direct_log.display()
        ),
        true,
    );
    fx.write_script(
        "bin-direct/gemato",
        &format!(
            "#!/bin/sh\necho \"gemato|$*\" >> {}\n",
            direct_log.display()
        ),
        true,
    );
    fx.write_script(
        "etc/portage/repo.postsync.d/10-hook",
        &format!(
            "#!/bin/sh\necho \"hook|$1\" >> {}\n",
            postsync_log.display()
        ),
        true,
    );

    let loc_rsync = fx.path("repos/gentoo");
    let loc_noop = fx.path("repos/noop");
    let loc_web = fx.path("repos/web");
    fx.write_repos_conf(
        "backends.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n\
             [gentoo]\nlocation = {}\nsync-type = rsync\n\
             sync-uri = rsync://mirror.invalid/gentoo-portage\n\
             sync-rsync-verify-metamanifest = yes\n\
             sync-openpgp-key-path = {}\n\n\
             [noop]\nlocation = {}\nsync-type = rsync\n\
             sync-uri = rsync://noop-mirror.invalid/tree\n\
             sync-rsync-verify-metamanifest = no\n\n\
             [web]\nlocation = {}\nsync-type = webrsync\n",
            loc_rsync.display(),
            key_file.display(),
            loc_noop.display(),
            loc_web.display(),
        ),
    );

    // 1. With `emaint` in PATH: verified-rsync & webrsync route to `emaint` in deterministic order.
    let mut emaint_opts = fx.sync_opts();
    emaint_opts.repos = vec!["gentoo".to_owned(), "web".to_owned()];
    let SyncRunOutcome::Completed { report: rep1, .. } =
        execute_sync(&emaint_opts, false, Some(bin_with_emaint.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(rep1.is_success(), "{rep1:?}");
    assert_eq!(rep1.repos[0].repo, "gentoo");
    assert_eq!(rep1.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(rep1.repos[1].repo, "web");
    assert_eq!(rep1.repos[1].status, RepoSyncStatus::Updated);

    let emaint_calls = fs::read_to_string(&emaint_log).unwrap();
    assert!(
        emaint_calls.contains(&format!(
            "sync -r gentoo|{}|{}",
            fx.root.display(),
            fx.root.display()
        )),
        "{emaint_calls}"
    );
    assert!(
        emaint_calls.contains(&format!(
            "sync -r web|{}|{}",
            fx.root.display(),
            fx.root.display()
        )),
        "{emaint_calls}"
    );

    // 2. Without `emaint` in PATH: verified-rsync uses `rsync` + `gemato verify`,
    //    and direct `noop` rsync classifies `UpToDate` and runs `repo.postsync.d`.
    let mut direct_opts = fx.sync_opts();
    direct_opts.repos = vec!["gentoo".to_owned(), "noop".to_owned()];
    let SyncRunOutcome::Completed { report: rep2, .. } =
        execute_sync(&direct_opts, false, Some(bin_no_emaint.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(rep2.is_success(), "{rep2:?}");
    assert_eq!(rep2.repos[0].repo, "gentoo");
    assert_eq!(rep2.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(rep2.repos[1].repo, "noop");
    assert_eq!(rep2.repos[1].status, RepoSyncStatus::UpToDate);

    let direct_calls = fs::read_to_string(&direct_log).unwrap();
    assert!(
        direct_calls.contains("rsync|--recursive")
            && direct_calls.contains("rsync://mirror.invalid/gentoo-portage/"),
        "{direct_calls}"
    );
    assert!(
        direct_calls.contains(&format!(
            "gemato|verify -s -R -K {} {}",
            key_file.display(),
            fx.path("repos/.mortis-rsync-gentoo-").display()
        )),
        "{direct_calls}"
    );
    assert!(
        loc_rsync.is_dir(),
        "verified staged rsync repo should be renamed into place"
    );
    let hooks_ran = fs::read_to_string(&postsync_log).unwrap();
    assert!(hooks_ran.contains("hook|gentoo"), "{hooks_ran}");
    assert!(hooks_ran.contains("hook|noop"), "{hooks_ran}");
}

#[test]
fn git_volatile_no_converges_dirty_untracked_force_push_and_remote_url_change() {
    let fx = SyncFixture::new("volatile-no");
    let (uri1, _, work1) = fx.init_bare_git_repo("managed");
    let (uri2, _, work2) = fx.init_bare_git_repo("managed-new");
    let loc = fx.path("repos/managed");

    fx.write_repos_conf(
        "managed.conf",
        &format!(
            "[DEFAULT]\nmain-repo = managed\n\n\
             [managed]\nlocation = {}\nsync-type = git\nsync-uri = {uri1}\n\
             volatile = no\nclone-depth = 0\nsync-depth = 0\n",
            loc.display(),
        ),
    );

    // 1. Initial clone.
    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");

    // 2. Dirty tracked edit + untracked file + force-pushed diverged upstream.
    fs::write(loc.join("profiles/repo_name"), "corrupted-local-edit\n").unwrap();
    fs::write(loc.join("untracked-junk.txt"), "stale\n").unwrap();
    run_git_ok(&work1, &["checkout", "--orphan", "rewritten"]);
    fs::write(work1.join("profiles/repo_name"), "managed\n").unwrap();
    fs::write(work1.join("converged.txt"), "force-pushed\n").unwrap();
    run_git_ok(&work1, &["add", "."]);
    run_git_ok(
        &work1,
        &[
            "-c",
            "user.name=Mortis Test",
            "-c",
            "user.email=mortis@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "rewritten history",
        ],
    );
    run_git_ok(
        &work1,
        &["push", "--force", "origin", "HEAD:refs/heads/main"],
    );

    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    assert_eq!(r2.repos[0].status, RepoSyncStatus::Updated);
    assert!(!loc.join("untracked-junk.txt").exists());
    assert_eq!(
        fs::read_to_string(loc.join("profiles/repo_name")).unwrap(),
        "managed\n"
    );
    assert_eq!(
        fs::read_to_string(loc.join("converged.txt")).unwrap(),
        "force-pushed\n"
    );

    // 3. Changing `sync-uri` in repos.conf auto-updates remote URL and converges.
    fx.commit_and_push(&work2, "from-new-remote.txt", "switched\n", "new remote");
    fx.write_repos_conf(
        "managed.conf",
        &format!(
            "[DEFAULT]\nmain-repo = managed\n\n\
             [managed]\nlocation = {}\nsync-type = git\nsync-uri = {uri2}\n\
             volatile = no\n",
            loc.display(),
        ),
    );
    let SyncRunOutcome::Completed { report: r3, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r3.is_success(), "{r3:?}");
    assert_eq!(
        run_git_stdout(&loc, &["ls-remote", "--get-url", "origin"]),
        uri2
    );
    assert_eq!(
        fs::read_to_string(loc.join("from-new-remote.txt")).unwrap(),
        "switched\n"
    );
}

#[test]
fn git_volatile_yes_preserves_dirty_edits_and_untracked_files() {
    let fx = SyncFixture::new("volatile-yes");
    let (uri, _, work) = fx.init_bare_git_repo("userov");
    let loc = fx.path("repos/userov");

    fx.write_repos_conf(
        "userov.conf",
        &format!(
            "[DEFAULT]\nmain-repo = userov\n\n\
             [userov]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = yes\n",
            loc.display(),
        ),
    );

    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");

    // Local dirty modification to tracked file + untracked file; upstream also edits same file.
    fs::write(loc.join("profiles/repo_name"), "my-local-edit\n").unwrap();
    fs::write(loc.join("local-draft.ebuild"), "EAPI=8\n").unwrap();
    fx.commit_and_push(&work, "profiles/repo_name", "upstream-edit\n", "upstream");

    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r2.repos[0].status, RepoSyncStatus::Failed);
    assert_eq!(
        fs::read_to_string(loc.join("profiles/repo_name")).unwrap(),
        "my-local-edit\n",
        "volatile = yes must NEVER clobber dirty local edits"
    );
    assert!(
        loc.join("local-draft.ebuild").is_file(),
        "volatile = yes must NEVER delete untracked local files"
    );
}

#[test]
fn git_pre_checkout_signature_failure_does_not_mutate_working_tree_or_head() {
    let fx = SyncFixture::new("git-pre-verify");
    let (uri, _, work) = fx.init_bare_git_repo("verified");
    let loc = fx.path("repos/verified");

    // 1. Initial clone without verification establishes known good HEAD.
    fx.write_repos_conf(
        "v.conf",
        &format!(
            "[DEFAULT]\nmain-repo = verified\n\n\
             [verified]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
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
    let head_before = run_git_stdout(&loc, &["rev-parse", "HEAD"]);
    fs::write(loc.join("keep-untouched.txt"), "before\n").unwrap();

    // 2. Push unsigned commit upstream and enable signature verification.
    fx.commit_and_push(&work, "profiles/repo_name", "unsigned-v2\n", "unsigned");
    fx.write_repos_conf(
        "v.conf",
        &format!(
            "[DEFAULT]\nmain-repo = verified\n\n\
             [verified]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = no\nsync-git-verify-commit-signature = yes\n",
            loc.display(),
        ),
    );
    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r2.repos[0].status, RepoSyncStatus::Failed);
    assert_eq!(
        run_git_stdout(&loc, &["rev-parse", "HEAD"]),
        head_before,
        "unsigned upstream commit must NOT advance working tree HEAD"
    );
    assert_eq!(
        fs::read_to_string(loc.join("profiles/repo_name")).unwrap(),
        "verified\n"
    );
    assert!(
        loc.join("keep-untouched.txt").is_file(),
        "working tree must NOT be cleaned when pre-checkout verification fails"
    );
}

#[test]
fn git_transient_retry_retries_on_network_error_and_aborts_immediately_on_auth_error() {
    let fx = SyncFixture::new("git-retry");
    let count_file = fx.path("git-attempts.txt");
    let loc = fx.path("repos/flaky");
    fs::create_dir_all(loc.join(".git")).unwrap();

    // Mock `git`: fails twice transiently on `fetch`, succeeds on attempt 3.
    let bin_transient = fx.path("bin-transient");
    fx.write_script(
        "bin-transient/git",
        &format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\" fetch \"*)\n\
                 n=0\n\
                 [ -f '{cf}' ] && read n < '{cf}'\n\
                 n=$((n + 1))\n\
                 echo \"$n\" > '{cf}'\n\
                 if [ \"$n\" -lt 3 ]; then\n\
                   echo 'fatal: unable to access https://example/r.git: Connection reset by peer' >&2\n\
                   exit 128\n\
                 fi\n\
                 exit 0\n\
                 ;;\n\
               *\"rev-parse --is-shallow-repository\"*) echo true; exit 0 ;;\n\
               *\"rev-parse HEAD\"*) echo deadbeef01; exit 0 ;;\n\
               *\"rev-parse --symbolic-full-name\"*) echo refs/remotes/origin/main; exit 0 ;;\n\
               *\"ls-remote --get-url\"*) echo https://example/r.git; exit 0 ;;\n\
               *) exit 0 ;;\n\
             esac\n",
            cf = count_file.display()
        ),
        true,
    );

    fx.write_repos_conf(
        "flaky.conf",
        &format!(
            "[DEFAULT]\nmain-repo = flaky\n\n\
             [flaky]\nlocation = {}\nsync-type = git\nsync-uri = https://example/r.git\n\
             volatile = no\n",
            loc.display(),
        ),
    );

    let SyncRunOutcome::Completed { report: rep, .. } =
        execute_sync(&fx.sync_opts(), false, Some(bin_transient.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(rep.is_success(), "{rep:?}");
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "3");

    // Permanent auth error must fail immediately on attempt 1 without retrying.
    let auth_count = fx.path("auth-attempts.txt");
    let bin_perm = fx.path("bin-perm");
    fx.write_script(
        "bin-perm/git",
        &format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\" fetch \"*)\n\
                 n=0\n\
                 [ -f '{cf}' ] && read n < '{cf}'\n\
                 n=$((n + 1))\n\
                 echo \"$n\" > '{cf}'\n\
                 echo 'fatal: Authentication failed for https://example/r.git' >&2\n\
                 exit 128\n\
                 ;;\n\
               *\"ls-remote --get-url\"*) echo https://example/r.git; exit 0 ;;\n\
               *) exit 0 ;;\n\
             esac\n",
            cf = auth_count.display()
        ),
        true,
    );
    let SyncRunOutcome::Completed { report: rep_p, .. } =
        execute_sync(&fx.sync_opts(), false, Some(bin_perm.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(rep_p.repos[0].status, RepoSyncStatus::Failed);
    assert_eq!(fs::read_to_string(&auth_count).unwrap().trim(), "1");
}

#[test]
fn global_postsync_d_runs_once_with_zero_args_skips_dry_run_and_all_failed_and_reports_errors() {
    let fx = SyncFixture::new("global-postsync");
    let (uri_a, _, _) = fx.init_bare_git_repo("alpha");
    let (uri_b, _, _) = fx.init_bare_git_repo("beta");
    let loc_a = fx.path("repos/alpha");
    let loc_b = fx.path("repos/beta");
    let log = fx.path("global-postsync.log");

    fx.write_script(
        "etc/portage/postsync.d/20-second",
        &format!(
            "#!/bin/sh\necho \"20|argc=$#|$PORTAGE_CONFIGROOT|$ROOT\" >> '{}'\n",
            log.display()
        ),
        true,
    );
    fx.write_script(
        "etc/portage/postsync.d/10-first",
        &format!(
            "#!/bin/sh\necho \"10|argc=$#\" >> '{}'\necho 'global hook stdout'\n",
            log.display()
        ),
        true,
    );
    fx.write_script(
        "etc/portage/postsync.d/.hidden",
        &format!("#!/bin/sh\necho hidden >> '{}'\n", log.display()),
        true,
    );
    fx.write_script(
        "etc/portage/postsync.d/15-noexec",
        &format!("#!/bin/sh\necho noexec >> '{}'\n", log.display()),
        false,
    );
    fs::create_dir_all(fx.path("etc/portage/postsync.d/30-dir")).unwrap();

    let found = discover_global_postsync_scripts(&fx.root).unwrap();
    let names: Vec<String> = found
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["10-first", "20-second"]);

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

    // 1. --dry-run must NOT execute global postsync.d.
    let mut dry_opts = fx.sync_opts();
    dry_opts.dry_run = true;
    let _ = execute_sync(&dry_opts, false, None).unwrap();
    assert!(!log.exists(), "dry-run must not run postsync.d");

    // 2. Real sync across 2 repos invokes each global postsync.d script ONCE with 0 args.
    let SyncRunOutcome::Completed {
        report: rep,
        global_postsync_failures,
        ..
    } = execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(rep.is_success() && global_postsync_failures.is_empty());
    let lines: Vec<String> = fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines,
        vec![
            "10|argc=0".to_owned(),
            format!("20|argc=0|{}|{}", fx.root.display(), fx.root.display()),
        ]
    );

    // 3. Failing global postsync.d hook records failure & causes non-zero exit code.
    fx.write_script(
        "etc/portage/postsync.d/99-fail",
        "#!/bin/sh\necho 'global hook failed' >&2\nexit 5\n",
        true,
    );
    let SyncRunOutcome::Completed {
        report: fail_rep,
        global_postsync_failures: failures,
        ..
    } = execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(fail_rep.is_success(), "repos themselves still succeeded");
    assert_eq!(failures.len(), 1);
    assert!(
        failures[0].contains("postsync.d/99-fail") && failures[0].contains("global hook failed")
    );
    assert_eq!(run_sync(fx.sync_opts()).unwrap(), 1);

    // 4. When ALL repos fail, global postsync.d MUST NOT run.
    let _ = fs::remove_file(&log);
    let _ = fs::remove_file(fx.path("etc/portage/postsync.d/99-fail"));
    fx.write_repos_conf(
        "repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = bad\n\n\
             [bad]\nlocation = {}\nsync-type = git\n",
            fx.path("repos/bad").display(),
        ),
    );
    let SyncRunOutcome::Completed {
        report: bad_rep,
        global_postsync_failures: bad_fail,
        ..
    } = execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(!bad_rep.is_success());
    assert!(bad_fail.is_empty());
    assert!(!log.exists(), "postsync.d must not run when all repos fail");
}

#[test]
fn non_root_unwritable_repo_fails_preflight_before_spawning_workers() {
    if mortis_store::sys::safe_fs::is_effective_root() {
        return;
    }
    let fx = SyncFixture::new("preflight-ro");
    let ro_dir = fx.path("ro-repos");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let git_called = fx.path("git-was-called");
    let mock_bin = fx.path("mock-bin");
    fx.write_script(
        "mock-bin/git",
        &format!(
            "#!/bin/sh\necho called > '{}'\nexit 0\n",
            git_called.display()
        ),
        true,
    );

    fx.write_repos_conf(
        "ro.conf",
        &format!(
            "[DEFAULT]\nmain-repo = locked\n\n\
             [locked]\nlocation = {}\nsync-type = git\nsync-uri = https://example/locked.git\n",
            ro_dir.join("locked").display(),
        ),
    );

    // `emit_json = true` guarantees non-interactive fail-fast even when `cargo test`
    // runs inside a TTY (non-TTY human mode is covered in `v04_sync_cli.rs`).
    let err = execute_sync(&fx.sync_opts(), true, Some(mock_bin.into_os_string())).unwrap_err();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(
        err.contains("insufficient permissions to modify") && err.contains("--dry-run"),
        "unexpected preflight error: {err}"
    );
    assert!(
        !git_called.exists(),
        "git must NOT be spawned when write preflight fails"
    );
}

#[test]
fn par14_postsync_discovers_nested_subdirs_recursively_in_portage_order_skipping_vcs_and_dir_symlinks()
 {
    use std::os::unix::fs::symlink;

    let fx = SyncFixture::new("par14-recursive-postsync");
    let (uri, _, _) = fx.init_bare_git_repo("rec");
    let loc = fx.path("repos/rec");
    let repo_log = fx.path("repo-hooks.log");
    let global_log = fx.path("global-hooks.log");

    // External directory & file to verify symlinked regular script works while
    // symlinked directory (and parent cycle) are NEVER traversed.
    let outside_dir = fx.path("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();
    fx.write_script(
        "outside-dir/00-escape",
        &format!("#!/bin/sh\necho ESCAPED >> '{}'\n", global_log.display()),
        true,
    );
    let sym_target = fx.write_script(
        "external-hook.sh",
        &format!("#!/bin/sh\necho '18-sym' >> '{}'\n", global_log.display()),
        true,
    );

    // Populate nested structure in `postsync.d` matching Portage `_recursive_file_list`:
    // sorted DFS pre-order puts `10-sub/*` BEFORE `10-sub-after`.
    for (rel, tag, exec) in [
        ("etc/portage/postsync.d/05-top", "05-top", true),
        ("etc/portage/postsync.d/10-sub/01-a", "10-sub/01-a", true),
        (
            "etc/portage/postsync.d/10-sub/02-deep/10-x",
            "10-sub/02-deep/10-x",
            true,
        ),
        ("etc/portage/postsync.d/10-sub/05-b", "10-sub/05-b", true),
        ("etc/portage/postsync.d/10-sub/06-noexec", "noexec", false),
        (
            "etc/portage/postsync.d/10-sub/.hidden-dir/01-nope",
            "hidden-dir",
            true,
        ),
        ("etc/portage/postsync.d/10-sub/10-backup~", "backup", true),
        ("etc/portage/postsync.d/10-sub-after", "10-sub-after", true),
        ("etc/portage/postsync.d/CVS/01-vcs", "vcs-cvs", true),
        ("etc/portage/postsync.d/RCS/01-vcs", "vcs-rcs", true),
        ("etc/portage/postsync.d/SCCS/01-vcs", "vcs-sccs", true),
        ("etc/portage/postsync.d/.git/01-vcs", "vcs-git", true),
        ("etc/portage/postsync.d/20-last", "20-last", true),
    ] {
        fx.write_script(
            rel,
            &format!("#!/bin/sh\necho '{tag}' >> '{}'\n", global_log.display()),
            exec,
        );
    }
    symlink(
        &outside_dir,
        fx.path("etc/portage/postsync.d/15-escape-dir"),
    )
    .unwrap();
    symlink("..", fx.path("etc/portage/postsync.d/10-sub/99-loop")).unwrap();
    symlink(&sym_target, fx.path("etc/portage/postsync.d/18-sym-script")).unwrap();

    // Also populate nested hook in `repo.postsync.d`.
    fx.write_script(
        "etc/portage/repo.postsync.d/nested/10-inner",
        &format!(
            "#!/bin/sh\necho \"nested|$1|$3\" >> '{}'\n",
            repo_log.display()
        ),
        true,
    );

    let global_found = discover_global_postsync_scripts(&fx.root).unwrap();
    let global_rel: Vec<String> = global_found
        .iter()
        .map(|p| {
            p.strip_prefix(fx.path("etc/portage/postsync.d"))
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        global_rel,
        vec![
            "05-top",
            "10-sub/01-a",
            "10-sub/02-deep/10-x",
            "10-sub/05-b",
            "10-sub-after",
            "18-sym-script",
            "20-last",
        ]
    );

    let repo_found = discover_postsync_scripts(&fx.root).unwrap();
    assert_eq!(
        repo_found,
        vec![fx.path("etc/portage/repo.postsync.d/nested/10-inner")]
    );

    fx.write_repos_conf(
        "rec.conf",
        &format!(
            "[DEFAULT]\nmain-repo = rec\n\n\
             [rec]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n",
            loc.display(),
        ),
    );
    let SyncRunOutcome::Completed {
        report,
        global_postsync_failures,
        ..
    } = execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(report.is_success() && global_postsync_failures.is_empty());
    assert_eq!(
        fs::read_to_string(&repo_log).unwrap().trim(),
        format!("nested|rec|{}", loc.display())
    );
    let ran_global: Vec<String> = fs::read_to_string(&global_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        ran_global,
        vec![
            "05-top",
            "10-sub/01-a",
            "10-sub/02-deep/10-x",
            "10-sub/05-b",
            "10-sub-after",
            "18-sym",
            "20-last",
        ]
    );
}
