//! End-to-end integration tests for `mortis sync`: parallel local `git` sync,
//! signature verification, `repo.postsync.d/*` execution, mock-`PATH` rsync /
//! gemato / emaint backend routing, and deterministic ordering under concurrency.

use std::fs;

use mortis_plan::RepoSyncStatus;

use super::engine::{SyncRunOutcome, execute_sync};
use super::postsync::discover_postsync_scripts;
use super::tests::SyncFixture;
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
    let SyncRunOutcome::Completed(rep1) = execute_sync(&opts, false, None).unwrap() else {
        panic!("expected Completed");
    };
    assert!(rep1.is_success(), "{rep1:?}");
    assert_eq!(rep1.repos.len(), 2);
    assert_eq!(rep1.repos[0].repo, "alpha");
    assert_eq!(rep1.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(rep1.repos[1].repo, "beta");
    assert_eq!(rep1.repos[1].status, RepoSyncStatus::Updated);
    assert!(loc_a.join(".git").is_dir());
    assert!(loc_b.join(".git/shallow").is_file());
    assert!(!loc_m.exists(), "auto-sync = no must be skipped by default");

    // 2. Second sync with no upstream changes -> UpToDate for both.
    let SyncRunOutcome::Completed(rep2) = execute_sync(&opts, false, None).unwrap() else {
        panic!("expected Completed");
    };
    assert!(rep2.is_success(), "{rep2:?}");
    assert_eq!(rep2.repos[0].status, RepoSyncStatus::UpToDate);
    assert_eq!(rep2.repos[1].status, RepoSyncStatus::UpToDate);

    // 3. Push 1 commit to full clone `alpha` and 2 commits to shallow clone `beta`.
    fx.commit_and_push(&work_a, "app-misc/foo.txt", "v2\n", "alpha update");
    fx.commit_and_push(&work_b, "app-misc/bar1.txt", "b1\n", "beta update 1");
    fx.commit_and_push(&work_b, "app-misc/bar2.txt", "b2\n", "beta update 2");

    let SyncRunOutcome::Completed(rep3) = execute_sync(&opts, false, None).unwrap() else {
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

    // 4. Explicit request syncs `manual` even though `auto-sync = no`.
    let mut manual_opts = fx.sync_opts();
    manual_opts.repos = vec!["manual".to_owned()];
    let SyncRunOutcome::Completed(rep_m) = execute_sync(&manual_opts, false, None).unwrap() else {
        panic!("expected Completed");
    };
    assert!(rep_m.is_success(), "{rep_m:?}");
    assert_eq!(rep_m.repos.len(), 1);
    assert_eq!(rep_m.repos[0].repo, "manual");
    assert_eq!(rep_m.repos[0].status, RepoSyncStatus::Updated);
    assert!(loc_m.join(".git").is_dir());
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

    let SyncRunOutcome::Completed(rep) = execute_sync(&fx.sync_opts(), false, None).unwrap() else {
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
    let SyncRunOutcome::Completed(rep2) = execute_sync(&fx.sync_opts(), false, None).unwrap()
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
    let SyncRunOutcome::Completed(dry_rep) = execute_sync(&dry_opts, false, None).unwrap() else {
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
    let SyncRunOutcome::Completed(rep) = execute_sync(&fx.sync_opts(), false, None).unwrap() else {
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
    let SyncRunOutcome::Completed(fail_rep) = execute_sync(&fx.sync_opts(), false, None).unwrap()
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
    let SyncRunOutcome::Completed(rep1) =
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
    let SyncRunOutcome::Completed(rep2) =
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
            loc_rsync.display()
        )),
        "{direct_calls}"
    );
    let hooks_ran = fs::read_to_string(&postsync_log).unwrap();
    assert!(hooks_ran.contains("hook|gentoo"), "{hooks_ran}");
    assert!(hooks_ran.contains("hook|noop"), "{hooks_ran}");
}
