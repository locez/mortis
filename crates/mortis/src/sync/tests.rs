//! Unit tests and shared fixture helpers for `crates/mortis/src/sync/**`.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use mortis_plan::{RepoSyncResult, RepoSyncStatus, SCHEMA_VERSION, SyncReport};
use mortis_store::config::RepoConfig;

use super::SyncOptions;
use super::dash::{
    SyncDashState, SyncVerboseNotes, clear_sync_dashboard, draw_sync_dashboard,
    format_sync_summary, sync_dashboard_lines, write_sync_json,
};
use super::engine::{
    build_dry_run_report, check_repo_writable_path, describe_planned_backend,
    first_unwritable_repo_path, select_repos,
};
use super::git::{
    build_git_clone_args, build_git_fetch_args, effective_fetch_depth, resolve_effective_volatile,
};
use super::git_fastpath::is_transient_git_error;
use super::git_verify::{
    GIT_SECURITY_CONFIG, build_git_ceiling_directories, build_git_repo_prefix,
    build_git_verify_commit_args, should_pass_safe_directory,
};
use super::proc::{
    ActiveProcessRegistry, SyncCtx, SyncUserSpec, TempDirGuard, ToolEnv, apply_sync_user_drop,
    parse_sync_user_from,
};
use super::resolve_openpgp_key_path_with_default;
use super::rsync::{
    RsyncStats, RsyncStrategy, build_emaint_args, build_gemato_verify_args, build_rsync_args,
    normalize_trailing_slash, parse_rsync_stats, select_rsync_strategy,
};
use crate::args::Verbosity;
use crate::output::{ColorChoice, Style};
use crate::term::visible_len;

/// Shared RAII fixture directory for sync tests (Rule of Two helper).
pub(super) struct SyncFixture {
    pub(super) root: PathBuf,
}

impl SyncFixture {
    pub(super) fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-sync-test-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/portage/repos.conf")).unwrap();
        Self { root: dir }
    }

    pub(super) fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    pub(super) fn write_repos_conf(&self, filename: &str, content: &str) {
        let p = self.root.join("etc/portage/repos.conf").join(filename);
        fs::write(p, content).unwrap();
    }

    pub(super) fn write_script(&self, rel: &str, body: &str, executable: bool) -> PathBuf {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
        let mode = if executable { 0o755 } else { 0o644 };
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    pub(super) fn sync_opts(&self) -> SyncOptions {
        SyncOptions {
            repos: Vec::new(),
            config_root: self.root.clone(),
            root: self.root.clone(),
            repo_overrides: Vec::new(),
            jobs: 2,
            dry_run: false,
            json: false,
            verbosity: Verbosity::Normal,
            color: ColorChoice::Never,
            ignore_host_env: true,
        }
    }

    /// Creates a bare git repository plus a linked working seed clone and
    /// commits an initial file, returning `(bare_uri, bare_path, seed_work_dir)`.
    pub(super) fn init_bare_git_repo(&self, name: &str) -> (String, PathBuf, PathBuf) {
        let bare = self.path(&format!("remotes/{name}.git"));
        let work = self.path(&format!("seeds/{name}"));
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&work).unwrap();

        run_git_ok(&bare, &["init", "--bare", "--initial-branch=main"]);
        run_git_ok(&work, &["init", "--initial-branch=main"]);
        run_git_ok(&work, &["config", "user.name", "Mortis Test"]);
        run_git_ok(&work, &["config", "user.email", "mortis@example.invalid"]);
        run_git_ok(&work, &["config", "commit.gpgsign", "false"]);
        run_git_ok(&work, &["remote", "add", "origin", &bare.to_string_lossy()]);
        self.commit_and_push(&work, "profiles/repo_name", &format!("{name}\n"), "init");
        (format!("file://{}", bare.display()), bare, work)
    }

    pub(super) fn commit_and_push(&self, work: &Path, rel_file: &str, content: &str, msg: &str) {
        let full = work.join(rel_file);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, content).unwrap();
        run_git_ok(work, &["add", rel_file]);
        run_git_ok(
            work,
            &[
                "-c",
                "user.name=Mortis Test",
                "-c",
                "user.email=mortis@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                msg,
            ],
        );
        run_git_ok(work, &["push", "origin", "HEAD:refs/heads/main"]);
    }
}

impl Drop for SyncFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub(super) fn run_git_ok(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git should be installed for sync tests");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}:\nstdout: {}\nstderr: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub(super) fn run_git_stdout(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git should be installed for sync tests");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}:\nstderr: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

pub(super) fn sample_repo(name: &str, auto_sync: bool, sync_type: Option<&str>) -> RepoConfig {
    RepoConfig {
        name: name.to_owned(),
        location: PathBuf::from(format!("/nonexistent/mortis-test-repos/{name}")),
        auto_sync,
        sync_type: sync_type.map(str::to_owned),
        sync_uri: sync_type.map(|t| format!("{t}://example.invalid/{name}")),
        ..RepoConfig::default()
    }
}

#[test]
fn select_repos_honors_auto_sync_explicit_override_and_errors() {
    let configured = vec![
        sample_repo("gentoo", true, Some("rsync")),
        sample_repo("overlay-a", true, Some("git")),
        sample_repo("manual-only", false, Some("git")),
        sample_repo("local-nosync", true, None),
    ];

    let default_sel = select_repos(&configured, &[]).unwrap();
    let names: Vec<&str> = default_sel.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["gentoo", "overlay-a"]);

    let explicit = select_repos(
        &configured,
        &[
            "manual-only".to_owned(),
            "overlay-a".to_owned(),
            "manual-only".to_owned(),
        ],
    )
    .unwrap();
    let exp_names: Vec<&str> = explicit.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(exp_names, vec!["manual-only", "overlay-a"]);

    let err = select_repos(&configured, &["gento".to_owned()]).unwrap_err();
    assert!(err.contains("unknown repository 'gento'"), "{err}");
    assert!(err.contains("did you mean 'gentoo'"), "{err}");

    let err2 = select_repos(&configured, &["local-nosync".to_owned()]).unwrap_err();
    assert!(
        err2.contains("has no sync-type configured"),
        "unexpected error: {err2}"
    );
}

#[test]
fn parse_sync_user_from_handles_names_groups_numeric_and_errors() {
    let passwd = "\
# comment
root:x:0:0:root:/root:/bin/bash
portage:x:250:250:portage:/var/tmp/portage:/sbin/nologin
builder:x:1001:100:builder:/home/builder:/bin/sh
";
    let group = "\
root:x:0:
users:x:100:
portage:x:250:
wheel:x:10:builder
";

    assert_eq!(
        parse_sync_user_from("portage", passwd, group).unwrap(),
        SyncUserSpec {
            uid: 250,
            gid: 250,
            username: Some("portage".to_owned()),
            home: Some("/var/tmp/portage".to_owned()),
            supplementary_gids: vec![250],
        }
    );
    assert_eq!(
        parse_sync_user_from("builder:wheel", passwd, group).unwrap(),
        SyncUserSpec {
            uid: 1001,
            gid: 10,
            username: Some("builder".to_owned()),
            home: Some("/home/builder".to_owned()),
            supplementary_gids: vec![10],
        }
    );
    assert_eq!(
        parse_sync_user_from("builder", passwd, group).unwrap(),
        SyncUserSpec {
            uid: 1001,
            gid: 100,
            username: Some("builder".to_owned()),
            home: Some("/home/builder".to_owned()),
            supplementary_gids: vec![10, 100],
        }
    );
    assert_eq!(
        parse_sync_user_from("portage:10", passwd, group).unwrap(),
        SyncUserSpec {
            uid: 250,
            gid: 10,
            username: Some("portage".to_owned()),
            home: Some("/var/tmp/portage".to_owned()),
            supplementary_gids: vec![10],
        }
    );
    assert_eq!(
        parse_sync_user_from("250", passwd, group).unwrap(),
        SyncUserSpec {
            uid: 250,
            gid: 250,
            username: Some("portage".to_owned()),
            home: Some("/var/tmp/portage".to_owned()),
            supplementary_gids: vec![250],
        }
    );
    assert_eq!(
        parse_sync_user_from("999:888", passwd, group).unwrap(),
        SyncUserSpec {
            uid: 999,
            gid: 888,
            username: None,
            home: None,
            supplementary_gids: Vec::new(),
        }
    );

    assert!(parse_sync_user_from("", passwd, group).is_err());
    assert!(parse_sync_user_from("nobody", passwd, group).is_err());
    assert!(parse_sync_user_from("portage:nogroup", passwd, group).is_err());
    assert!(parse_sync_user_from("portage:", passwd, group).is_err());
    assert!(parse_sync_user_from("a:b:c", passwd, group).is_err());
}

#[test]
fn git_and_rsync_command_builders_and_stats_parser_work() {
    let mut git_repo = sample_repo("overlay", true, Some("git"));
    git_repo.clone_depth = Some(1);
    git_repo.sync_depth = Some(2);
    git_repo.sync_git_clone_extra_opts = vec!["--quiet".into(), "--branch=main".into()];
    git_repo.sync_git_pull_extra_opts = vec!["--prune".into()];

    let mut expected_sec: Vec<OsString> = Vec::new();
    for (k, v) in GIT_SECURITY_CONFIG {
        expected_sec.push(OsString::from("-c"));
        expected_sec.push(OsString::from(format!("{k}={v}")));
    }

    let clone_args = build_git_clone_args(
        &git_repo,
        "https://example.invalid/ov.git",
        &git_repo.location,
    );
    let mut expected_clone = expected_sec.clone();
    expected_clone.extend(
        [
            "clone",
            "--depth",
            "1",
            "--quiet",
            "--branch=main",
            "--",
            "https://example.invalid/ov.git",
            "/nonexistent/mortis-test-repos/overlay",
        ]
        .into_iter()
        .map(OsString::from),
    );
    assert_eq!(clone_args, expected_clone);

    git_repo.sync_git_verify_commit_signature = Some(true);
    let verified_clone_args = build_git_clone_args(
        &git_repo,
        "https://example.invalid/ov.git",
        &git_repo.location,
    );
    assert!(verified_clone_args.contains(&OsString::from("--no-checkout")));
    git_repo.sync_git_verify_commit_signature = None;

    let fetch_args = build_git_fetch_args(&git_repo, "origin", false, false, None, &[]);
    let mut expected_fetch = expected_sec.clone();
    expected_fetch.extend(
        [
            "-C",
            "/nonexistent/mortis-test-repos/overlay",
            "fetch",
            "--upload-pack=git-upload-pack",
            "--depth",
            "2",
            "--no-tags",
            "--prune",
            "--",
            "origin",
        ]
        .into_iter()
        .map(OsString::from),
    );
    assert_eq!(fetch_args, expected_fetch);

    // Ownership gating for `safe.directory` never bypasses CVE-2022-24765 as root
    // on non-root-owned or unverified repos, and verify-commit pins all security flags.
    assert!(!should_pass_safe_directory(0, Some(1000)));
    assert!(!should_pass_safe_directory(0, Some(250)));
    assert!(!should_pass_safe_directory(0, None));
    assert!(should_pass_safe_directory(0, Some(0)));
    assert!(should_pass_safe_directory(250, Some(250)));
    assert!(should_pass_safe_directory(250, Some(0)));
    assert!(!should_pass_safe_directory(250, Some(1000)));

    let pfx_safe = build_git_repo_prefix(Path::new("/var/db/repos/gentoo"), true, &[]);
    assert!(pfx_safe.contains(&OsString::from("safe.directory=/var/db/repos/gentoo")));
    let verify_args =
        build_git_verify_commit_args(Path::new("/var/db/repos/gentoo"), "HEAD", false, &[]);
    let mut expected_verify = expected_sec;
    expected_verify.extend(
        ["-C", "/var/db/repos/gentoo", "verify-commit", "--", "HEAD"]
            .into_iter()
            .map(OsString::from),
    );
    assert_eq!(verify_args, expected_verify);

    // Explicit `0` disables `--depth` and `--no-tags` on fetch (and `--depth` on clone).
    git_repo.clone_depth = Some(0);
    git_repo.sync_depth = Some(0);
    assert!(
        !build_git_clone_args(&git_repo, "u", &git_repo.location)
            .contains(&OsString::from("--depth"))
    );
    let full_fetch = build_git_fetch_args(&git_repo, "origin", true, false, None, &[]);
    assert!(!full_fetch.contains(&OsString::from("--depth")));
    assert!(!full_fetch.contains(&OsString::from("--no-tags")));

    // Default (unset) depth uses Portage-exact `--depth 1` on clone, and on fetch
    // when non-volatile or already shallow; volatile non-shallow omits `--depth`/`--no-tags`.
    git_repo.clone_depth = None;
    git_repo.sync_depth = None;
    let default_clone = build_git_clone_args(&git_repo, "u", &git_repo.location);
    assert!(
        default_clone
            .windows(2)
            .any(|w| w == [OsString::from("--depth"), OsString::from("1")])
    );
    assert_eq!(effective_fetch_depth(&git_repo, false, false), 1);
    assert_eq!(effective_fetch_depth(&git_repo, true, true), 1);
    assert_eq!(effective_fetch_depth(&git_repo, false, true), 0);
    let default_managed_fetch =
        build_git_fetch_args(&git_repo, "upstream", false, false, None, &[]);
    assert!(default_managed_fetch.ends_with(&[OsString::from("upstream")]));
    assert!(default_managed_fetch.contains(&OsString::from("--no-tags")));
    let volatile_full_fetch = build_git_fetch_args(&git_repo, "origin", false, true, None, &[]);
    assert!(!volatile_full_fetch.contains(&OsString::from("--depth")));
    assert!(!volatile_full_fetch.contains(&OsString::from("--no-tags")));

    // GIT_CEILING_DIRECTORIES covers every ancestor up to `/`, never the repo itself.
    assert_eq!(
        build_git_ceiling_directories(Path::new("/var/db/repos/gentoo")),
        Some(OsString::from("/var/db/repos:/var/db:/var:/"))
    );
    assert_eq!(build_git_ceiling_directories(Path::new("/")), None);

    assert_eq!(
        normalize_trailing_slash("rsync://mirror.invalid/gentoo"),
        "rsync://mirror.invalid/gentoo/"
    );
    assert_eq!(
        normalize_trailing_slash("rsync://mirror.invalid/gentoo///"),
        "rsync://mirror.invalid/gentoo/"
    );
    assert_eq!(normalize_trailing_slash("/"), "/");

    let mut rsync_repo = sample_repo("gentoo", true, Some("rsync"));
    rsync_repo.sync_rsync_extra_opts = vec!["--bwlimit=500".into(), "--exclude=*.tmp".into()];
    let r_args = build_rsync_args(
        &rsync_repo,
        "rsync://mirror.invalid/gentoo",
        &rsync_repo.location,
        None,
        false,
    );
    assert!(r_args.contains(&OsString::from("--recursive")));
    assert!(r_args.contains(&OsString::from("--delete")));
    assert!(r_args.contains(&OsString::from("--exclude=/distfiles")));
    assert!(r_args.contains(&OsString::from("--exclude=/local")));
    assert!(r_args.contains(&OsString::from("--exclude=/packages")));
    assert!(r_args.contains(&OsString::from("--stats")));
    assert!(r_args.contains(&OsString::from("--timeout=180")));
    assert!(r_args.contains(&OsString::from("--chmod=ug-s")));
    assert!(r_args.contains(&OsString::from("--bwlimit=500")));
    assert!(r_args.contains(&OsString::from("--exclude=*.tmp")));
    // `--chmod=ug-s` must also be enforced AFTER sync-rsync-extra-opts.
    assert_eq!(r_args[r_args.len() - 4], OsString::from("--chmod=ug-s"));
    assert_eq!(r_args[r_args.len() - 3], OsString::from("--"));
    assert_eq!(
        r_args[r_args.len() - 2],
        OsString::from("rsync://mirror.invalid/gentoo/")
    );
    assert_eq!(
        r_args[r_args.len() - 1],
        OsString::from("/nonexistent/mortis-test-repos/gentoo/")
    );

    // `volatile = yes` omits `--delete` while retaining `--` and Portage excludes.
    rsync_repo.volatile = Some(true);
    let r_vol = build_rsync_args(
        &rsync_repo,
        "-leading-dash-uri",
        &rsync_repo.location,
        None,
        true,
    );
    assert!(!r_vol.contains(&OsString::from("--delete")));
    assert!(r_vol.contains(&OsString::from("--exclude=/distfiles")));
    assert_eq!(r_vol[r_vol.len() - 3], OsString::from("--"));
    assert_eq!(r_vol[r_vol.len() - 2], OsString::from("-leading-dash-uri/"));
    rsync_repo.volatile = None;

    // `[gentoo]` defaults safely to MetaManifest verification when unset; explicit
    // `false` or non-`gentoo` repos default to direct unverified rsync.
    assert_eq!(
        select_rsync_strategy(&rsync_repo, true),
        RsyncStrategy::Emaint
    );
    assert_eq!(
        select_rsync_strategy(&rsync_repo, false),
        RsyncStrategy::DirectRsync {
            verify_metamanifest: true
        }
    );
    rsync_repo.sync_rsync_verify_metamanifest = Some(false);
    assert_eq!(
        select_rsync_strategy(&rsync_repo, true),
        RsyncStrategy::DirectRsync {
            verify_metamanifest: false
        }
    );
    let overlay_rsync = sample_repo("overlay", true, Some("rsync"));
    assert_eq!(
        select_rsync_strategy(&overlay_rsync, true),
        RsyncStrategy::DirectRsync {
            verify_metamanifest: false
        }
    );
    rsync_repo.sync_rsync_verify_metamanifest = Some(true);
    assert_eq!(
        select_rsync_strategy(&rsync_repo, true),
        RsyncStrategy::Emaint
    );
    assert_eq!(
        select_rsync_strategy(&rsync_repo, false),
        RsyncStrategy::DirectRsync {
            verify_metamanifest: true
        }
    );

    assert_eq!(
        build_gemato_verify_args(&rsync_repo.location, Path::new("/etc/keys/gentoo.asc")),
        vec![
            "verify",
            "-s",
            "-R",
            "-K",
            "/etc/keys/gentoo.asc",
            "/nonexistent/mortis-test-repos/gentoo",
        ]
    );
    assert_eq!(build_emaint_args("gentoo"), vec!["sync", "-r", "gentoo"]);

    // OpenPGP key resolution fails closed when neither explicit nor default key exists.
    let missing_default = Path::new("/nonexistent/mortis-test-default-key.asc");
    let key_err =
        resolve_openpgp_key_path_with_default(&overlay_rsync, missing_default).unwrap_err();
    assert!(key_err.contains("no OpenPGP key file exists"), "{key_err}");

    // TempDirGuard creates atomic 0o700 directories with unique random names.
    let g1 = TempDirGuard::create("unit-gnupg").unwrap();
    let g2 = TempDirGuard::create("unit-gnupg").unwrap();
    assert_ne!(g1.path(), g2.path());
    assert_eq!(
        fs::metadata(g1.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // Environment sanitization drops SSH_AUTH_SOCK and updates HOME/USER/LOGNAME
    // when switching users, while preserving SSH_AUTH_SOCK for the same user.
    let drop_spec = SyncUserSpec {
        uid: 250,
        gid: 250,
        username: Some("portage".to_owned()),
        home: Some("/var/tmp/portage".to_owned()),
        supplementary_gids: vec![250],
    };
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "printf '%s|%s|%s|%s' \"$HOME\" \"$USER\" \"$LOGNAME\" \"${SSH_AUTH_SOCK:-unset}\"",
    ])
    .env("SSH_AUTH_SOCK", "/tmp/root-agent.sock")
    .env("HOME", "/root")
    .env("USER", "root")
    .env("LOGNAME", "root");
    apply_sync_user_drop(&mut cmd, &drop_spec, 0, false);
    let sanitized = cmd.output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&sanitized.stdout),
        "/var/tmp/portage|portage|portage|unset"
    );
    let mut same_cmd = Command::new("/bin/sh");
    same_cmd
        .args(["-c", "printf '%s' \"${SSH_AUTH_SOCK:-unset}\""])
        .env("SSH_AUTH_SOCK", "/tmp/same-agent.sock");
    apply_sync_user_drop(&mut same_cmd, &drop_spec, 250, false);
    assert_eq!(
        String::from_utf8_lossy(&same_cmd.output().unwrap().stdout),
        "/tmp/same-agent.sock"
    );

    let updated_stdout = "\
Number of files: 150,000 (reg: 120,000, dir: 30,000)
Number of created files: 3 (reg: 2, dir: 1)
Number of deleted files: 1 (reg: 1)
Number of regular files transferred: 1,234
Total file size: 100 bytes
";
    let parsed = parse_rsync_stats(updated_stdout);
    assert_eq!(
        parsed,
        RsyncStats {
            transferred: 1234,
            created: 3,
            deleted: 1
        }
    );
    assert!(parsed.is_updated());
    assert!(parsed.summary().contains("1234 files transferred"));

    let noop = parse_rsync_stats(
        "Number of created files: 0\nNumber of deleted files: 0\nNumber of regular files transferred: 0\n",
    );
    assert!(!noop.is_updated());
    assert_eq!(noop.summary(), "up to date");

    let legacy = parse_rsync_stats("Number of files transferred: 1\n");
    assert_eq!(legacy.transferred, 1);
    assert!(legacy.is_updated());
}

#[test]
fn dashboard_summary_plain_mode_has_zero_escapes_and_json_roundtrips() {
    let t0 = Instant::now();
    let mut state = SyncDashState::new(3, t0, true);
    state.start_repo(0, "gentoo".into(), "rsync".into(), "rsyncing".into(), t0);
    state.start_repo(1, "overlay".into(), "git".into(), "fetching".into(), t0);
    state.start_repo(2, "extra".into(), "git".into(), "cloning".into(), t0);

    state.max_rows = Some(3);
    let plain_lines =
        sync_dashboard_lines(&state, t0 + Duration::from_secs(4), Style::new(false), 60);
    assert_eq!(plain_lines.len(), 3);
    assert!(plain_lines[0].contains("Sync") && plain_lines[0].contains("[0/3]"));
    assert!(plain_lines[1].contains("├─ gentoo (rsync)"));
    assert!(plain_lines[2].contains("+2 more"));
    for line in &plain_lines {
        assert!(
            !line.contains('\x1b'),
            "escape leak in plain dash: {line:?}"
        );
        assert!(visible_len(line) <= 59, "line overflow: {line:?}");
    }

    let mut tty_buf = Vec::new();
    state.max_rows = None;
    assert!(draw_sync_dashboard(
        &mut tty_buf,
        &mut state,
        t0 + Duration::from_secs(5),
        Style::new(true),
        100
    ));
    state.finish_repo(0, RepoSyncStatus::Updated);
    assert!(draw_sync_dashboard(
        &mut tty_buf,
        &mut state,
        t0 + Duration::from_secs(6),
        Style::new(true),
        100
    ));
    state.finish_repo(1, RepoSyncStatus::Updated);
    state.finish_repo(2, RepoSyncStatus::Updated);
    state.set_global_hook(
        Some("postsync.d/50-index".into()),
        t0 + Duration::from_secs(7),
    );
    let hook_lines =
        sync_dashboard_lines(&state, t0 + Duration::from_secs(9), Style::new(false), 80);
    assert_eq!(hook_lines.len(), 2);
    assert!(
        hook_lines[0].contains("[3/3]") && hook_lines[0].contains("postsync"),
        "{hook_lines:?}"
    );
    assert!(
        hook_lines[1].contains("postsync.d/50-index") && hook_lines[1].contains("running"),
        "{hook_lines:?}"
    );
    assert!(draw_sync_dashboard(
        &mut tty_buf,
        &mut state,
        t0 + Duration::from_secs(9),
        Style::new(true),
        100
    ));
    state.set_global_hook(None, t0 + Duration::from_secs(10));
    clear_sync_dashboard(&mut tty_buf, &mut state);

    let tty_out = String::from_utf8(tty_buf).unwrap();
    assert!(tty_out.contains("\x1b[?2026h") && tty_out.contains("\x1b[?2026l"));
    assert!(tty_out.contains("\x1b[?25l") && tty_out.contains("\x1b[?25h"));
    assert!(tty_out.contains("\x1b]9;4;1;33\x07"));
    assert!(tty_out.contains("\x1b]9;4;3;0\x07"));
    assert!(tty_out.contains("mortis sync: postsync.d/50-index"));
    assert!(tty_out.contains("\x1b]9;4;0;0\x07\x1b]0;\x07"));
    assert!(!tty_out.contains("\x1b[0A"));

    let report = SyncReport {
        schema_version: SCHEMA_VERSION,
        dry_run: false,
        repos: vec![
            RepoSyncResult {
                repo: "gentoo".into(),
                location: PathBuf::from("/nonexistent/mortis-test-repos/gentoo"),
                sync_type: Some("rsync".into()),
                sync_uri: Some("rsync://mirror.invalid/gentoo".into()),
                status: RepoSyncStatus::Updated,
                elapsed_ms: 1200,
                message: Some("3 files transferred".into()),
                warnings: Vec::new(),
            },
            RepoSyncResult {
                repo: "overlay".into(),
                location: PathBuf::from("/nonexistent/mortis-test-repos/overlay"),
                sync_type: Some("git".into()),
                sync_uri: Some("https://example.invalid/ov.git".into()),
                status: RepoSyncStatus::Failed,
                elapsed_ms: 400,
                message: Some("signature verification failed".into()),
                warnings: vec!["bad key".into()],
            },
        ],
        elapsed_ms: 1600,
        warnings: vec!["config notice".into()],
        diff: None,
    };

    let empty_notes = SyncVerboseNotes::default();
    for verbosity in [Verbosity::Quiet, Verbosity::Normal, Verbosity::Verbose] {
        let rendered = format_sync_summary(&report, &empty_notes, verbosity, Style::new(false));
        assert!(
            !rendered.contains('\x1b'),
            "escape byte leaked in {verbosity:?} summary: {rendered:?}"
        );
        assert!(rendered.contains("FAILED"), "{rendered}");
        assert!(rendered.contains("mortis sync: 2 repos:"), "{rendered}");
    }
    let quiet = format_sync_summary(&report, &empty_notes, Verbosity::Quiet, Style::new(false));
    assert!(
        !quiet.contains(">>> updated"),
        "quiet should hide ok repos: {quiet}"
    );
    let verbose = format_sync_summary(&report, &empty_notes, Verbosity::Verbose, Style::new(false));
    assert!(
        verbose.contains("uri: https://example.invalid/ov.git"),
        "{verbose}"
    );

    let mut json_buf = Vec::new();
    write_sync_json(&mut json_buf, &report).unwrap();
    let json_text = String::from_utf8(json_buf).unwrap();
    assert!(!json_text.contains('\x1b'));
    let parsed = SyncReport::from_json(&json_text).unwrap();
    assert_eq!(parsed, report);
    assert!(!parsed.is_success());

    let dry = build_dry_run_report(
        &[sample_repo("gentoo", true, Some("git"))],
        Vec::new(),
        5,
        true,
    );
    assert!(dry.dry_run && dry.is_success());
    assert!(
        describe_planned_backend(&sample_repo("gentoo", true, Some("git")), true)
            .contains("would clone via git")
    );
}

#[test]
fn process_registry_gracefully_terminates_active_child_process_groups() {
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
            command_timeout: None,
        };

        let ctx_child = ctx.clone();
        let child_task = tokio::spawn(async move {
            let args: Vec<OsString> = vec!["30".into()];
            ctx_child
                .run_command("sleep", &args, &[], None, ToolEnv::Raw)
                .await
                .unwrap()
        });

        tokio::time::sleep(Duration::from_millis(80)).await;
        registry.terminate_all_gracefully(130).await;

        let out = tokio::time::timeout(Duration::from_secs(2), child_task)
            .await
            .expect("killed child should exit promptly")
            .unwrap();
        assert!(out.cancelled);
        assert!(!out.success);
        assert_eq!(registry.signal_exit_code(), Some(130));
    });
}

#[test]
fn effective_volatile_and_transient_git_error_classifiers_match_portage() {
    let sys_repo = Path::new("/var/db/repos/gentoo");
    let user_repo = Path::new("/home/alice/my-overlay");
    let sibling_prefix = Path::new("/var/db/repos-extra/foo");

    // Explicit `volatile` always wins.
    assert!(resolve_effective_volatile(
        Some(true),
        sys_repo,
        Some(0),
        Some(250)
    ));
    assert!(!resolve_effective_volatile(
        Some(false),
        user_repo,
        Some(1000),
        Some(250)
    ));

    // Managed `/var/db/repos/*` owned by root or portage -> non-volatile (`false`).
    assert!(!resolve_effective_volatile(
        None,
        sys_repo,
        Some(0),
        Some(250)
    ));
    assert!(!resolve_effective_volatile(
        None,
        sys_repo,
        Some(250),
        Some(250)
    ));

    // Missing dir, user-owned dir, or path outside `/var/db/repos` -> volatile (`true`).
    assert!(resolve_effective_volatile(None, sys_repo, None, Some(250)));
    assert!(resolve_effective_volatile(
        None,
        sys_repo,
        Some(1000),
        Some(250)
    ));
    assert!(resolve_effective_volatile(
        None,
        user_repo,
        Some(0),
        Some(250)
    ));
    assert!(resolve_effective_volatile(
        None,
        sibling_prefix,
        Some(0),
        Some(250)
    ));

    // Transient network / TLS / HTTP 5xx errors are retryable.
    for transient in [
        "fatal: unable to access 'https://example/r.git': Connection reset by peer",
        "fatal: unable to access 'https://example/r.git': GnuTLS recv error (-110): The TLS connection was non-properly terminated.",
        "error: RPC failed; curl 56 Recv failure: Connection timed out",
        "fatal: unable to access 'https://example/r.git': Could not resolve host: example",
        "fatal: unable to access 'https://example/r.git': The requested URL returned error: 503",
        "fatal: unable to access 'https://example/r.git': The requested URL returned error: 429",
        "fatal: early EOF\nfatal: index-pack failed",
    ] {
        assert!(
            is_transient_git_error(transient),
            "expected transient: {transient}"
        );
    }

    // Auth, permission, missing repo, and 4xx errors must NEVER retry.
    for permanent in [
        "Permission denied (publickey).",
        "fatal: Authentication failed for 'https://example/r.git/'",
        "remote: Repository not found.\nfatal: repository 'https://example/r.git/' not found",
        "fatal: not a git repository (or any of the parent directories): .git",
        "fatal: unable to access 'https://example/r.git': The requested URL returned error: 404",
        "fatal: unable to access 'https://example/r.git': The requested URL returned error: 403",
        "fatal: destination path '/tmp/x' already exists and is not an empty directory.",
    ] {
        assert!(
            !is_transient_git_error(permanent),
            "expected permanent (non-retryable): {permanent}"
        );
    }
}

#[test]
fn repo_write_check_path_targets_git_dir_location_or_existing_ancestor() {
    let fx = SyncFixture::new("write-check");
    let writable_repo = fx.path("writable/repo");
    assert_eq!(check_repo_writable_path(&writable_repo), None);

    if mortis_store::sys::safe_fs::is_effective_root() {
        return;
    }

    let ro_parent = fx.path("ro-parent");
    fs::create_dir_all(&ro_parent).unwrap();
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();

    // Missing repo under read-only ancestor returns the read-only ancestor.
    let pending = ro_parent.join("new-repo");
    assert_eq!(check_repo_writable_path(&pending), Some(ro_parent.clone()));

    // Existing repo with `.git` checks `.git` directly.
    let ro_git_repo = fx.path("ro-git");
    let ro_git_dir = ro_git_repo.join(".git");
    fs::create_dir_all(&ro_git_dir).unwrap();
    fs::set_permissions(&ro_git_dir, fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(
        check_repo_writable_path(&ro_git_repo),
        Some(ro_git_dir.clone())
    );

    let mut r_ok = sample_repo("ok", true, Some("git"));
    r_ok.location = writable_repo;
    let mut r_bad = sample_repo("bad", true, Some("git"));
    r_bad.location = ro_git_repo.clone();
    assert_eq!(
        first_unwritable_repo_path(&[r_ok, r_bad]),
        Some(ro_git_dir.clone())
    );

    // Restore permissions so TempFixture Drop cleans up cleanly.
    fs::set_permissions(&ro_git_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn par13_clone_depth_and_sync_depth_remain_independent() {
    let mut repo = sample_repo("overlay", true, Some("git"));

    // 1. `clone-depth` unset with `sync-depth = 0`: clone MUST still use Portage
    //    default `--depth 1` (never inheriting `sync-depth = 0`).
    repo.clone_depth = None;
    repo.sync_depth = Some(0);
    let clone_default =
        build_git_clone_args(&repo, "https://example.invalid/ov.git", &repo.location);
    assert!(
        clone_default
            .windows(2)
            .any(|w| w == [OsString::from("--depth"), OsString::from("1")]),
        "unset clone-depth must default to --depth 1 even when sync-depth=0: {clone_default:?}"
    );

    // 2. `clone-depth` unset with `sync-depth = 7`: clone still uses `--depth 1`,
    //    while fetch uses `--depth 7`.
    repo.sync_depth = Some(7);
    let clone_ign_sync =
        build_git_clone_args(&repo, "https://example.invalid/ov.git", &repo.location);
    assert!(
        clone_ign_sync
            .windows(2)
            .any(|w| w == [OsString::from("--depth"), OsString::from("1")]),
        "clone must not inherit sync-depth=7: {clone_ign_sync:?}"
    );
    let fetch_7 = build_git_fetch_args(&repo, "origin", false, true, None, &[]);
    assert!(
        fetch_7
            .windows(2)
            .any(|w| w == [OsString::from("--depth"), OsString::from("7")]),
        "fetch must honor explicit sync-depth=7: {fetch_7:?}"
    );

    // 3. `clone-depth = 10` with `sync-depth` unset: clone uses `--depth 10`,
    //    while fetch on a non-shallow volatile repo stays full-history (depth 0, no --depth).
    repo.clone_depth = Some(10);
    repo.sync_depth = None;
    let clone_10 = build_git_clone_args(&repo, "https://example.invalid/ov.git", &repo.location);
    assert!(
        clone_10
            .windows(2)
            .any(|w| w == [OsString::from("--depth"), OsString::from("10")]),
        "clone must honor clone-depth=10: {clone_10:?}"
    );
    assert_eq!(effective_fetch_depth(&repo, false, true), 0);
    let fetch_full = build_git_fetch_args(&repo, "origin", false, true, None, &[]);
    assert!(
        !fetch_full.contains(&OsString::from("--depth")),
        "fetch must not inherit clone-depth=10 on non-shallow volatile repo: {fetch_full:?}"
    );

    // 4. `clone-depth = 0` with `sync-depth = 5`: clone omits `--depth`, fetch uses `--depth 5`.
    repo.clone_depth = Some(0);
    repo.sync_depth = Some(5);
    let clone_full = build_git_clone_args(&repo, "https://example.invalid/ov.git", &repo.location);
    assert!(!clone_full.contains(&OsString::from("--depth")));
    let fetch_5 = build_git_fetch_args(&repo, "origin", false, true, None, &[]);
    assert!(
        fetch_5
            .windows(2)
            .any(|w| w == [OsString::from("--depth"), OsString::from("5")])
    );
}
