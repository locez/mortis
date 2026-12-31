//! Unit and end-to-end tests for git sync fast-path (`ls-remote` tip check),
//! `--no-tags` shallow fetch, single-pass `!volatile` convergence,
//! `.git/shallow` auto-pruning / bloat warning, and `-v` verbose note display.

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use mortis_plan::RepoSyncStatus;

use super::dash::format_sync_summary;
use super::engine::{SyncRunOutcome, execute_sync};
use super::git_fastpath::{
    SHALLOW_PRUNE_THRESHOLD, SHALLOW_WARN_THRESHOLD, build_git_ls_remote_args,
    count_shallow_entries, is_permanent_git_auth_error, is_valid_commit_sha, parse_ls_remote_tip,
    parse_tracking_remote_ref,
};
use super::proc::find_in_path_env;
use super::run_sync;
use super::tests::{SyncFixture, run_git_ok, run_git_stdout};
use crate::args::Verbosity;
use crate::output::Style;

/// Installs a `git` spy wrapper into `<fx>/bin-spy/git` that logs every
/// invocation line to `spy_log` and delegates to the real `git` binary,
/// returning a `PATH` override with `<fx>/bin-spy` prepended.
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
    let mut path_entries = vec![bin_dir];
    if let Some(existing) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(path_entries).unwrap()
}

/// Grows `<loc>/.git/shallow` to at least `target_entries` via real packed
/// `--depth 1` fetches from `work` (Rule of Two helper shared by managed and
/// volatile shallow tests).
fn bloat_shallow_entries(fx: &SyncFixture, work: &Path, loc: &Path, target_entries: usize) {
    let mut step = 1usize;
    while count_shallow_entries(loc) < target_entries {
        fx.commit_and_push(
            work,
            "app-misc/counter.txt",
            &format!("step-{step}-a\n"),
            &format!("step {step}a"),
        );
        fx.commit_and_push(
            work,
            "app-misc/counter.txt",
            &format!("step-{step}-b\n"),
            &format!("step {step}b"),
        );
        run_git_ok(loc, &["fetch", "--depth", "1", "--no-tags", "origin"]);
        run_git_ok(loc, &["reset", "--hard", "origin/main"]);
        step += 1;
        assert!(
            step <= target_entries + 10,
            "shallow entries did not grow as expected (stuck at {})",
            count_shallow_entries(loc)
        );
    }
}

#[test]
fn git_fastpath_parsers_builders_and_shallow_counter_work() {
    assert_eq!(SHALLOW_PRUNE_THRESHOLD, 8);
    assert_eq!(SHALLOW_WARN_THRESHOLD, 20);

    let sha = "0123456789abcdef0123456789abcdef01234567";
    assert!(is_valid_commit_sha(sha));
    assert!(is_valid_commit_sha(&sha.to_ascii_uppercase()));
    assert!(!is_valid_commit_sha("deadbeef01"));
    assert!(!is_valid_commit_sha(&format!("{sha}0")));
    assert!(!is_valid_commit_sha(
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
    ));

    assert_eq!(
        parse_tracking_remote_ref("refs/remotes/origin/stable"),
        Some(("origin".to_owned(), "refs/heads/stable".to_owned()))
    );
    assert_eq!(
        parse_tracking_remote_ref("refs/remotes/upstream/release/2026"),
        Some(("upstream".to_owned(), "refs/heads/release/2026".to_owned()))
    );
    assert_eq!(parse_tracking_remote_ref("refs/remotes/origin/HEAD"), None);
    assert_eq!(parse_tracking_remote_ref("refs/heads/main"), None);
    assert_eq!(parse_tracking_remote_ref("refs/remotes/origin"), None);
    assert_eq!(parse_tracking_remote_ref(""), None);

    let args = build_git_ls_remote_args(
        Path::new("/nonexistent/mortis-test-repos/gentoo"),
        "origin",
        "refs/heads/stable",
        None,
    );
    let mut expected: Vec<OsString> = Vec::new();
    for (k, v) in super::git_verify::GIT_SECURITY_CONFIG {
        expected.push(OsString::from("-c"));
        expected.push(OsString::from(format!("{k}={v}")));
    }
    expected.extend(
        [
            "-C",
            "/nonexistent/mortis-test-repos/gentoo",
            "ls-remote",
            "--heads",
            "--upload-pack=git-upload-pack",
            "--",
            "origin",
            "refs/heads/stable",
        ]
        .into_iter()
        .map(OsString::from),
    );
    assert_eq!(args, expected);

    let ls_out = format!(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\trefs/heads/stable-old\n\
         {sha}\trefs/heads/stable\r\n\
         notasha\trefs/heads/other\n"
    );
    assert_eq!(parse_ls_remote_tip(&ls_out, "refs/heads/stable"), Some(sha));
    assert_eq!(parse_ls_remote_tip(&ls_out, "refs/heads/main"), None);
    assert_eq!(parse_ls_remote_tip("", "refs/heads/stable"), None);

    for auth_err in [
        "fatal: Authentication failed for 'https://example/r.git'",
        "Permission denied (publickey).",
        "fatal: unable to access 'https://example/r.git': The requested URL returned error: 401",
        "fatal: unable to access 'https://example/r.git': The requested URL returned error: 403",
        "Host key verification failed.",
    ] {
        assert!(is_permanent_git_auth_error(auth_err), "{auth_err}");
    }
    for non_auth in [
        "fatal: unable to access 'https://example/r.git': Connection reset by peer",
        "fatal: unable to access 'https://example/r.git': The requested URL returned error: 404",
        "",
    ] {
        assert!(!is_permanent_git_auth_error(non_auth), "{non_auth}");
    }

    let fx = SyncFixture::new("shallow-count");
    let repo = fx.path("repo");
    assert_eq!(count_shallow_entries(&repo), 0);
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git/shallow"), format!("{sha}\n\n{sha}\n  \n")).unwrap();
    assert_eq!(count_shallow_entries(&repo), 2);
}

#[test]
fn ls_remote_fast_path_skips_fetch_converges_managed_dirty_tree_and_enforces_signature() {
    let fx = SyncFixture::new("ls-remote-fast");
    let (uri, _, work) = fx.init_bare_git_repo("fast");
    let loc = fx.path("repos/fast");
    let spy_log = fx.path("git-spy.log");
    let spy_path = install_git_spy(&fx, &spy_log);

    let write_conf = |verify_sig: bool| {
        fx.write_repos_conf(
            "fast.conf",
            &format!(
                "[DEFAULT]\nmain-repo = fast\n\n\
                 [fast]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
                 volatile = no\nclone-depth = 1\nsync-depth = 1\n\
                 sync-git-verify-commit-signature = {}\n",
                loc.display(),
                if verify_sig { "yes" } else { "no" },
            ),
        );
    };
    write_conf(false);

    // 1. Initial clone.
    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");

    // 2. Dirty tracked edit + untracked file with NO upstream changes:
    //    `ls-remote` fast-path skips `git fetch` AND still cleans/resets `!volatile` tree.
    fs::write(loc.join("profiles/repo_name"), "dirty-edit\n").unwrap();
    fs::write(loc.join("untracked-junk.txt"), "junk\n").unwrap();

    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path.clone())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    assert_eq!(r2.repos[0].status, RepoSyncStatus::Updated);
    assert!(
        r2.repos[0]
            .message
            .as_deref()
            .unwrap_or("")
            .starts_with("reset dirty working tree @ "),
        "{:?}",
        r2.repos[0].message
    );
    assert_eq!(
        fs::read_to_string(loc.join("profiles/repo_name")).unwrap(),
        "fast\n",
        "dirty tracked file must be reset on !volatile ls-remote fast-path"
    );
    assert!(
        !loc.join("untracked-junk.txt").exists(),
        "untracked file must be cleaned on !volatile ls-remote fast-path"
    );

    let log_fast = fs::read_to_string(&spy_log).unwrap();
    assert!(
        log_fast
            .contains("ls-remote --heads --upload-pack=git-upload-pack -- origin refs/heads/main"),
        "expected ls-remote tip check:\n{log_fast}"
    );
    assert!(
        !log_fast.contains(" fetch "),
        "ls-remote fast-path must skip git fetch completely:\n{log_fast}"
    );
    assert!(
        log_fast.contains("clean --force -d -x") && log_fast.contains("reset --hard HEAD"),
        "expected single-pass clean + reset --hard HEAD:\n{log_fast}"
    );
    assert!(
        !log_fast.contains("diff --quiet") && !log_fast.contains("reset --merge"),
        "redundant diff/reset --merge passes must be removed:\n{log_fast}"
    );

    // 3. Signature verification STILL rejects unsigned HEAD even on `ls-remote` fast-path
    //    and leaves the working tree untouched when verification fails.
    fs::write(loc.join("untouched-on-sig-fail.txt"), "keep\n").unwrap();
    write_conf(true);
    let _ = fs::remove_file(&spy_log);

    let SyncRunOutcome::Completed { report: r3, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path.clone())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r3.repos[0].status, RepoSyncStatus::Failed);
    let msg = r3.repos[0].message.as_deref().unwrap_or("");
    assert!(
        msg.contains("signature") || msg.contains("gpg"),
        "expected signature error on fast-path: {msg}"
    );
    assert!(
        loc.join("untouched-on-sig-fail.txt").is_file(),
        "working tree must not be cleaned when signature verification fails"
    );
    let log_sig = fs::read_to_string(&spy_log).unwrap();
    assert!(
        log_sig
            .contains("ls-remote --heads --upload-pack=git-upload-pack -- origin refs/heads/main"),
        "{log_sig}"
    );
    assert!(
        !log_sig.contains(" fetch "),
        "signature verification on up-to-date repo must not fall back to fetch:\n{log_sig}"
    );

    // 4. Pushing a new commit causes `ls-remote` mismatch -> falls through to `git fetch --depth 1 --no-tags`.
    write_conf(false);
    let _ = fs::remove_file(loc.join("untouched-on-sig-fail.txt"));
    fx.commit_and_push(&work, "app-misc/new.txt", "v2\n", "upstream update");
    let _ = fs::remove_file(&spy_log);

    let SyncRunOutcome::Completed { report: r4, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path.clone())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r4.is_success(), "{r4:?}");
    assert_eq!(r4.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(
        fs::read_to_string(loc.join("app-misc/new.txt")).unwrap(),
        "v2\n"
    );
    let log_upd = fs::read_to_string(&spy_log).unwrap();
    assert!(log_upd.contains("ls-remote --heads"), "{log_upd}");
    assert!(
        log_upd.contains("fetch --upload-pack=git-upload-pack --depth 1 --no-tags -- origin"),
        "expected shallow fetch with --no-tags:\n{log_upd}"
    );
    assert!(
        !log_upd.contains("diff --quiet") && !log_upd.contains("reset --merge"),
        "{log_upd}"
    );

    // 5. Detached HEAD cannot resolve `@{u}` -> skips `ls-remote` and falls back to `git fetch`.
    run_git_ok(&loc, &["checkout", "--detach", "HEAD"]);
    let _ = fs::remove_file(&spy_log);
    let SyncRunOutcome::Completed { report: r5, .. } =
        execute_sync(&fx.sync_opts(), false, Some(spy_path)).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r5.is_success(), "{r5:?}");
    let log_detached = fs::read_to_string(&spy_log).unwrap();
    assert!(
        !log_detached.contains("ls-remote --heads"),
        "detached HEAD must skip ls-remote:\n{log_detached}"
    );
    assert!(
        log_detached.contains("fetch --upload-pack=git-upload-pack --depth 1 --no-tags -- origin")
    );
}

#[test]
fn ls_remote_auth_error_surfaces_immediately_and_empty_falls_back_to_fetch() {
    let fx = SyncFixture::new("ls-remote-errors");
    let loc = fx.path("repos/mock");
    fs::create_dir_all(loc.join(".git")).unwrap();
    let sha = "0123456789abcdef0123456789abcdef01234567";

    fx.write_repos_conf(
        "mock.conf",
        &format!(
            "[DEFAULT]\nmain-repo = mock\n\n\
             [mock]\nlocation = {}\nsync-type = git\nsync-uri = https://example/r.git\n\
             volatile = no\n",
            loc.display(),
        ),
    );

    // 1. Permanent auth error on `ls-remote` aborts immediately without calling `fetch` or retrying.
    let auth_log = fx.path("auth.log");
    let bin_auth = fx.path("bin-auth");
    fx.write_script(
        "bin-auth/git",
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{log}'\n\
             case \"$*\" in\n\
               *\"rev-parse HEAD\"*) echo {sha}; exit 0 ;;\n\
               *\"rev-parse --symbolic-full-name\"*) echo refs/remotes/origin/main; exit 0 ;;\n\
               *\"ls-remote --get-url\"*) echo https://example/r.git; exit 0 ;;\n\
               *\"ls-remote --heads\"*)\n\
                 echo 'fatal: Authentication failed for https://example/r.git' >&2\n\
                 exit 128 ;;\n\
               *) exit 0 ;;\n\
             esac\n",
            log = auth_log.display(),
        ),
        true,
    );
    let SyncRunOutcome::Completed { report: r_auth, .. } =
        execute_sync(&fx.sync_opts(), false, Some(bin_auth.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r_auth.repos[0].status, RepoSyncStatus::Failed);
    let auth_calls = fs::read_to_string(&auth_log).unwrap();
    assert_eq!(
        auth_calls
            .lines()
            .filter(|l| l.contains("ls-remote --heads"))
            .count(),
        1,
        "auth error must not retry:\n{auth_calls}"
    );
    assert!(
        !auth_calls.contains(" fetch "),
        "auth error on ls-remote must not fall through to fetch:\n{auth_calls}"
    );

    // 2. Empty `ls-remote` output falls through cleanly to normal `git fetch`.
    let fb_log = fx.path("fallback.log");
    let bin_fb = fx.path("bin-fb");
    fx.write_script(
        "bin-fb/git",
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{log}'\n\
             case \"$*\" in\n\
               *\"rev-parse HEAD\"*) echo {sha}; exit 0 ;;\n\
               *\"rev-parse --symbolic-full-name\"*) echo refs/remotes/origin/main; exit 0 ;;\n\
               *\"ls-remote --get-url\"*) echo https://example/r.git; exit 0 ;;\n\
               *\"ls-remote --heads\"*) exit 0 ;;\n\
               *\"rev-parse --is-shallow-repository\"*) echo true; exit 0 ;;\n\
               *) exit 0 ;;\n\
             esac\n",
            log = fb_log.display(),
        ),
        true,
    );
    let SyncRunOutcome::Completed { report: r_fb, .. } =
        execute_sync(&fx.sync_opts(), false, Some(bin_fb.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r_fb.is_success(), "{r_fb:?}");
    let fb_calls = fs::read_to_string(&fb_log).unwrap();
    assert!(fb_calls.contains("ls-remote --heads"), "{fb_calls}");
    assert!(fb_calls.contains(" fetch "), "{fb_calls}");
}

#[test]
fn shallow_auto_prune_shrinks_managed_repo_and_records_verbose_note_only() {
    let fx = SyncFixture::new("shallow-prune");
    let (uri, _, work) = fx.init_bare_git_repo("managed");
    let loc = fx.path("repos/managed");

    fx.write_repos_conf(
        "managed.conf",
        &format!(
            "[DEFAULT]\nmain-repo = managed\n\n\
             [managed]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = no\nclone-depth = 1\nsync-depth = 1\n",
            loc.display(),
        ),
    );

    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");

    bloat_shallow_entries(&fx, &work, &loc, SHALLOW_PRUNE_THRESHOLD + 2);
    let before = count_shallow_entries(&loc);
    assert!(
        before > SHALLOW_PRUNE_THRESHOLD,
        "expected >{} shallow entries before sync, got {before}",
        SHALLOW_PRUNE_THRESHOLD
    );

    // Next sync (up-to-date fast-path) automatically prunes `.git/shallow` back down to 1.
    let mut opts = fx.sync_opts();
    opts.verbosity = Verbosity::Verbose;
    let SyncRunOutcome::Completed {
        report: r2,
        verbose_notes,
        ..
    } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    assert_eq!(r2.repos[0].status, RepoSyncStatus::UpToDate);

    let after = count_shallow_entries(&loc);
    assert!(
        after <= 2,
        "expected managed .git/shallow to shrink to <= 2 entries, got {after}"
    );
    assert_eq!(after, 1);
    assert!(
        r2.warnings.is_empty() && r2.repos[0].warnings.is_empty(),
        "successful shallow prune must NOT emit warnings: report={:?} repo={:?}",
        r2.warnings,
        r2.repos[0].warnings
    );
    assert!(
        verbose_notes.per_repo[0]
            .iter()
            .any(|n| n.contains("pruned .git/shallow entries:")
                && n.contains(&format!("{before} -> {after}"))),
        "expected verbose shallow prune note, got {:?}",
        verbose_notes.per_repo
    );

    let normal_out = format_sync_summary(&r2, &verbose_notes, Verbosity::Normal, Style::new(false));
    assert!(!normal_out.contains("pruned .git/shallow"), "{normal_out}");
    let verbose_out =
        format_sync_summary(&r2, &verbose_notes, Verbosity::Verbose, Style::new(false));
    assert!(
        verbose_out.contains(&format!(
            "note: pruned .git/shallow entries: {before} -> {after}"
        )),
        "{verbose_out}"
    );
    assert!(!verbose_out.contains("!!!"), "{verbose_out}");
}

#[test]
fn shallow_bloat_warns_volatile_repo_without_touching_reflogs() {
    let fx = SyncFixture::new("shallow-warn");
    let (uri, _, work) = fx.init_bare_git_repo("userrepo");
    let loc = fx.path("repos/userrepo");

    fx.write_repos_conf(
        "userrepo.conf",
        &format!(
            "[DEFAULT]\nmain-repo = userrepo\n\n\
             [userrepo]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = yes\nclone-depth = 1\nsync-depth = 1\n",
            loc.display(),
        ),
    );

    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");

    bloat_shallow_entries(&fx, &work, &loc, SHALLOW_WARN_THRESHOLD);
    let before_entries = count_shallow_entries(&loc);
    assert!(before_entries >= SHALLOW_WARN_THRESHOLD);
    let reflog_before = run_git_stdout(&loc, &["reflog", "--all"]).lines().count();
    assert!(reflog_before >= SHALLOW_WARN_THRESHOLD);

    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(
        r2.is_success(),
        "shallow bloat warning must be non-fatal: {r2:?}"
    );
    assert_eq!(count_shallow_entries(&loc), before_entries);
    let reflog_after = run_git_stdout(&loc, &["reflog", "--all"]).lines().count();
    assert_eq!(
        reflog_after, reflog_before,
        "volatile repo reflogs must NEVER be modified"
    );

    assert!(
        r2.repos[0].warnings.iter().any(|w| {
            w.contains(".git/shallow")
                && w.contains("reflog expire --expire=now --expire-unreachable=now --all")
                && w.contains("prune --expire=now")
                && w.contains(&loc.display().to_string())
        }),
        "expected actionable shallow warning, got {:?}",
        r2.repos[0].warnings
    );
}

#[test]
fn verbose_postsync_notes_omit_warning_prefix_and_json_stays_pure() {
    let fx = SyncFixture::new("verbose-postsync");
    let (uri, _, _) = fx.init_bare_git_repo("alpha");
    let loc = fx.path("repos/alpha");

    fx.write_repos_conf(
        "alpha.conf",
        &format!(
            "[DEFAULT]\nmain-repo = alpha\n\n\
             [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n",
            loc.display(),
        ),
    );
    fx.write_script(
        "etc/portage/repo.postsync.d/10-repo-ok",
        "#!/bin/sh\necho 'repo hook line 1'\necho 'repo hook line 2'\n",
        true,
    );
    fx.write_script(
        "etc/portage/postsync.d/20-global-ok",
        "#!/bin/sh\necho 'global hook line 1'\necho 'global hook line 2'\n",
        true,
    );

    let mut opts = fx.sync_opts();
    opts.verbosity = Verbosity::Verbose;
    let SyncRunOutcome::Completed {
        report,
        global_postsync_failures,
        verbose_notes,
    } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(report.is_success() && global_postsync_failures.is_empty());
    assert!(
        report.warnings.is_empty() && report.repos[0].warnings.is_empty(),
        "succeeded hook output must NEVER pollute SyncReport.warnings: {report:?}"
    );
    assert!(
        verbose_notes.per_repo[0]
            .iter()
            .any(|n| n.contains("repo.postsync.d/10-repo-ok: repo hook line 1")),
        "{:?}",
        verbose_notes.per_repo
    );
    assert!(
        verbose_notes
            .global
            .iter()
            .any(|n| n.contains("postsync.d/20-global-ok: global hook line 1")),
        "{:?}",
        verbose_notes.global
    );

    let verbose_summary = format_sync_summary(
        &report,
        &verbose_notes,
        Verbosity::Verbose,
        Style::new(false),
    );
    assert!(
        !verbose_summary.contains("!!!"),
        "succeeded hook verbose notes must NEVER use '!!!':\n{verbose_summary}"
    );
    let repo_pos = verbose_summary.find(">>> ").unwrap();
    let repo_note_pos = verbose_summary
        .find("note: repo.postsync.d/10-repo-ok: repo hook line 1")
        .unwrap();
    let global_note_pos = verbose_summary
        .find("info: postsync.d/20-global-ok: global hook line 1")
        .unwrap();
    let totals_pos = verbose_summary.find("mortis sync:").unwrap();
    assert!(
        repo_pos < repo_note_pos && repo_note_pos < global_note_pos && global_note_pos < totals_pos,
        "expected notes cleanly after repo lines and before totals:\n{verbose_summary}"
    );
    assert!(
        verbose_summary.contains("repo hook line 2")
            && verbose_summary.contains("global hook line 2"),
        "{verbose_summary}"
    );

    let normal_summary = format_sync_summary(
        &report,
        &verbose_notes,
        Verbosity::Normal,
        Style::new(false),
    );
    assert!(
        !normal_summary.contains("repo hook line 1"),
        "{normal_summary}"
    );
    assert!(
        !normal_summary.contains("global hook line 1"),
        "{normal_summary}"
    );

    // Add a failing global `postsync.d` hook: failure MUST print with `!!!`,
    // appear in `report.warnings`, and exit `1`, while the succeeded hook stays note-only.
    fx.write_script(
        "etc/portage/postsync.d/90-global-fail",
        "#!/bin/sh\necho 'boom stderr' >&2\nexit 4\n",
        true,
    );
    let SyncRunOutcome::Completed {
        report: fail_rep,
        global_postsync_failures: fail_list,
        verbose_notes: fail_notes,
    } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(fail_list.len(), 1);
    assert!(
        fail_rep
            .warnings
            .iter()
            .any(|w| w.contains("postsync.d/90-global-fail") && w.contains("boom stderr")),
        "{:?}",
        fail_rep.warnings
    );
    assert!(
        !fail_rep
            .warnings
            .iter()
            .any(|w| w.contains("postsync.d/20-global-ok")),
        "succeeded hook must still stay out of report.warnings: {:?}",
        fail_rep.warnings
    );

    let fail_summary = format_sync_summary(
        &fail_rep,
        &fail_notes,
        Verbosity::Verbose,
        Style::new(false),
    );
    assert!(
        fail_summary.contains("!!! postsync.d/90-global-fail failed"),
        "{fail_summary}"
    );
    assert!(
        fail_summary.contains("info: postsync.d/20-global-ok: global hook line 1"),
        "{fail_summary}"
    );
    assert_eq!(run_sync(opts).unwrap(), 1);
}

#[test]
fn sync_warms_md5_cache_snapshot_on_update_and_skips_up_to_date() {
    if mortis_store::sys::safe_fs::is_effective_root() {
        return;
    }

    let fx = SyncFixture::new("warm-snapshot");
    let (uri, _, work) = fx.init_bare_git_repo("cached");
    let loc = fx.path("repos/cached");
    let cache_dir = fx.path("var/cache/mortis");
    let list_snapshots = || -> Vec<std::path::PathBuf> {
        let Ok(rd) = fs::read_dir(&cache_dir) else {
            return Vec::new();
        };
        let mut files: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("repo-index-") && n.ends_with(".bin"))
            })
            .collect();
        files.sort();
        files
    };

    fx.commit_and_push(
        &work,
        "metadata/md5-cache/app-misc/hello-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Hello v1\n",
        "add hello md5-cache",
    );
    fx.write_repos_conf(
        "cached.conf",
        &format!(
            "[DEFAULT]\nmain-repo = cached\n\n\
             [cached]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = no\nclone-depth = 1\nsync-depth = 1\n",
            loc.display(),
        ),
    );

    // 1. `--dry-run` must NOT create any snapshot cache.
    let mut dry_opts = fx.sync_opts();
    dry_opts.dry_run = true;
    let SyncRunOutcome::Completed { report: dry, .. } =
        execute_sync(&dry_opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(dry.is_success(), "{dry:?}");
    assert!(list_snapshots().is_empty(), "dry-run must not warm cache");

    // 2. Initial clone (`Updated`) warms `<config_root>/var/cache/mortis/repo-index-*.bin`
    //    and records a clean verbose-only note with zero warnings.
    let mut opts = fx.sync_opts();
    opts.verbosity = Verbosity::Verbose;
    let SyncRunOutcome::Completed {
        report: r1,
        verbose_notes: n1,
        ..
    } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");
    assert_eq!(r1.repos[0].status, RepoSyncStatus::Updated);
    assert!(r1.warnings.is_empty() && r1.repos[0].warnings.is_empty());
    let snaps1 = list_snapshots();
    assert_eq!(snaps1.len(), 1, "expected warmed snapshot: {snaps1:?}");
    assert!(
        n1.per_repo[0]
            .iter()
            .any(|n| n == "warmed md5-cache snapshot"),
        "expected warm verbose note, got {:?}",
        n1.per_repo
    );
    let summary1 = format_sync_summary(&r1, &n1, Verbosity::Verbose, Style::new(false));
    assert!(summary1.contains("note: warmed md5-cache snapshot"));
    assert!(!summary1.contains("!!!"));

    // 3. `UpToDate` sync skips warming so fast-path stays sub-second.
    fs::remove_file(&snaps1[0]).unwrap();
    let SyncRunOutcome::Completed {
        report: r2,
        verbose_notes: n2,
        ..
    } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    assert_eq!(r2.repos[0].status, RepoSyncStatus::UpToDate);
    assert!(
        list_snapshots().is_empty(),
        "UpToDate sync must not re-warm snapshot"
    );
    assert!(
        !n2.per_repo[0]
            .iter()
            .any(|n| n.contains("warmed md5-cache snapshot")),
        "{:?}",
        n2.per_repo
    );

    // 4. Pushing an upstream update (`Updated`) creates a fresh snapshot containing the new package.
    fx.commit_and_push(
        &work,
        "metadata/md5-cache/dev-libs/delta-2.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Delta v2\n",
        "add delta md5-cache",
    );
    let SyncRunOutcome::Completed {
        report: r3,
        verbose_notes: n3,
        ..
    } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r3.is_success(), "{r3:?}");
    assert_eq!(r3.repos[0].status, RepoSyncStatus::Updated);
    let snaps3 = list_snapshots();
    assert_eq!(snaps3.len(), 1, "expected refreshed snapshot: {snaps3:?}");
    assert!(
        n3.per_repo[0]
            .iter()
            .any(|n| n == "warmed md5-cache snapshot"),
        "{:?}",
        n3.per_repo
    );

    let cfg = mortis_store::config::PortageConfig {
        config_root: fx.root.clone(),
        root: fx.root.clone(),
        repos: vec![mortis_store::config::RepoConfig {
            name: "cached".into(),
            location: loc.clone(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let idx = mortis_store::cache::load_repos(&cfg).unwrap();
    let cpvs: Vec<String> = idx.packages.iter().map(|p| p.cpv.to_string()).collect();
    assert!(cpvs.contains(&"app-misc/hello-1.0".to_owned()), "{cpvs:?}");
    assert!(cpvs.contains(&"dev-libs/delta-2.0".to_owned()), "{cpvs:?}");

    // 5. Cache write failures are best-effort and never fail or warn on sync.
    fs::remove_dir_all(&cache_dir).unwrap();
    fs::write(&cache_dir, b"not-a-directory").unwrap();
    fx.commit_and_push(
        &work,
        "metadata/md5-cache/app-misc/gamma-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Gamma v1\n",
        "add gamma md5-cache",
    );
    let SyncRunOutcome::Completed {
        report: r4,
        verbose_notes: n4,
        ..
    } = execute_sync(&opts, false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(
        r4.is_success(),
        "unwritable cache must not fail sync: {r4:?}"
    );
    assert_eq!(r4.repos[0].status, RepoSyncStatus::Updated);
    assert!(r4.warnings.is_empty() && r4.repos[0].warnings.is_empty());
    assert!(
        !n4.per_repo[0]
            .iter()
            .any(|n| n.contains("warmed md5-cache snapshot")),
        "{:?}",
        n4.per_repo
    );
}

#[test]
fn sync_reloads_post_sync_repo_metadata_so_warmed_snapshot_hits_load_repos_cache() {
    // Regression for MEDIUM #7 (CLI sync half): initial git clone delivers
    // `profiles/repo_name` (aliasing the repos.conf section name) and
    // `metadata/layout.conf`. `mortis sync` must reload post-sync repo
    // configuration BEFORE calling `warm_repo_caches_for` so the resulting snapshot
    // filename/fingerprint matches `load_repos_cached_summary` / `load_repos*`!
    let fx = SyncFixture::new("sync-warm-key-match");
    let (uri, _, work) = fx.init_bare_git_repo("aliased-origin");
    let loc = fx.path("repos/aliased");

    fx.commit_and_push(
        &work,
        "profiles/repo_name",
        "real-repo-name\n",
        "add repo_name",
    );
    fx.commit_and_push(
        &work,
        "metadata/layout.conf",
        "masters =\ncache-formats = md5-dict\naliases = legacy-alias\n",
        "add layout.conf",
    );
    fx.commit_and_push(
        &work,
        "metadata/md5-cache/app-misc/key-check-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Cache key parity\n",
        "add md5-cache entry",
    );
    fx.write_repos_conf(
        "aliased.conf",
        &format!(
            "[DEFAULT]\nmain-repo = legacy-alias\n\n\
             [legacy-alias]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             clone-depth = 1\nsync-depth = 1\n",
            loc.display(),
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
    assert_eq!(report.repos[0].status, RepoSyncStatus::Updated);
    if !mortis_store::sys::safe_fs::is_effective_root() {
        assert!(
            verbose_notes.per_repo[0]
                .iter()
                .any(|n| n == "warmed md5-cache snapshot"),
            "expected warm verbose note, got {:?}",
            verbose_notes.per_repo
        );
        // Reload config exactly as `mortis resolve` / `search` / `show` do, and
        // assert `load_repos_cached_summary` (cache-HIT ONLY, never scans disk!)
        // hits the snapshot written by `mortis sync`!
        let post_cfg =
            mortis_store::config::PortageConfig::load(&mortis_store::config::LoadOptions {
                config_root: fx.root.clone(),
                root: fx.root.clone(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(post_cfg.repos[0].name, "real-repo-name");
        let cached = mortis_store::cache::load_repos_cached_summary(&post_cfg)
            .expect("warmed snapshot from `mortis sync` must match `load_repos*` cache key");
        let cpvs: Vec<String> = cached.packages.iter().map(|p| p.cpv.to_string()).collect();
        assert_eq!(cpvs, ["app-misc/key-check-1.0"]);
    }
}
