//! Security hardening regression tests for `mortis sync`:
//! - S-02: `SyncEmergeLogger` atomic `O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK`
//!   symlink/FIFO defense and existing-inode permission preservation
//! - S-04: `verified_repo_owner_uid` mode `0o022` & `.git/config` checks,
//!   leading `-` operand rejection + `--`, and host Git 2.56.1 verification of
//!   `GIT_SECURITY_CONFIG` + custom filter driver & uploadpack neutralization
//! - S-08: `postsync.d` root-safety verification and `rsync`
//!   `relocate_excluded_entries` intermediate-symlink rejection

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use mortis_plan::RepoSyncStatus;
use mortis_store::sys::safe_fs::current_euid;

use super::emerge_log::SyncEmergeLogger;
use super::engine::{SyncRunOutcome, execute_sync, resolve_fallback_eprefix};
use super::git_fastpath::{build_git_ls_remote_args, parse_tracking_remote_ref};
use super::git_verify::{
    EPHEMERAL_GPG_CONF, GIT_SECURITY_CONFIG, build_git_repo_prefix, build_git_verify_commit_args,
    discover_repo_filter_drivers, is_valid_commit_oid, parse_git_filter_drivers,
    validate_git_operand, verified_repo_owner_uid,
};
use super::postsync::discover_executable_scripts_with;
use super::proc::{
    ActiveProcessRegistry, SyncCtx, SyncUserSpec, ToolEnv, apply_portage_root_env,
    apply_sync_user_drop, apply_tool_env, collect_make_conf_proxy_envs, select_temp_base_for_user,
};
use super::rsync::{build_rsync_args, relocate_excluded_entries};
use super::tests::{SyncFixture, run_git_ok, sample_repo};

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

    // Checkout through our hardened repo prefix (fed by Git's own `--local
    // --includes` filter discovery) must disable both `filter.lfs` and custom
    // `filter.evil` drivers without running either command.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let sync_ctx = SyncCtx {
        config_root: PathBuf::from("/"),
        root: PathBuf::from("/"),
        eprefix: String::new(),
        proxy_envs: Vec::new(),
        procs: std::sync::Arc::new(ActiveProcessRegistry::new()),
        path_override: None,
        command_timeout: Some(std::time::Duration::from_secs(10)),
    };
    let discovered = rt
        .block_on(discover_repo_filter_drivers(&repo_dir, &sync_ctx, None))
        .unwrap();
    assert_eq!(discovered, vec!["evil".to_owned()]);

    fs::remove_file(repo_dir.join("data.txt")).unwrap();
    fs::remove_file(repo_dir.join("blob.bin")).unwrap();
    let mut co_args = build_git_repo_prefix(&repo_dir, false, &discovered);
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
    let mut ext_args = build_git_repo_prefix(&repo_dir, false, &discovered);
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
    let mut ssh_args = build_git_repo_prefix(&repo_dir, false, &discovered);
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
    let vc_args = build_git_verify_commit_args(&repo_dir, "HEAD", false, &discovered);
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

    // Nested unsafe subdirectory inside postsync.d also fails closed under root safety.
    let nested_dir = hook_dir.join("sub");
    fs::create_dir_all(&nested_dir).unwrap();
    fs::set_permissions(&nested_dir, Permissions::from_mode(0o777)).unwrap();
    let nested_err = discover_executable_scripts_with(&hook_dir, true).unwrap_err();
    assert!(
        nested_err.contains("unsafe postsync"),
        "expected fail-closed nested dir security error, got: {nested_err}"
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

#[test]
fn e1_02_03_04_05_06_07_12_sync_tool_and_privdrop_env_hardening() {
    let run_sh = |mut cmd: Command, vars: &[&str]| -> Vec<String> {
        let script = vars
            .iter()
            .map(|v| format!("printf '%s\\n' \"${{{v}:-<unset>}}\""))
            .collect::<Vec<_>>()
            .join("; ");
        cmd.args(["-c", &script]);
        let out = cmd.output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect()
    };

    // 1. ToolEnv::Git scrubs all 11 E1-03 repo overrides, E1-05 config/exec/askpass/gpg vars,
    //    and pins GIT_CONFIG_GLOBAL=/dev/null.
    let git_vars = [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_SHALLOW_FILE",
        "GIT_REPLACE_REF_BASE",
        "GIT_GRAFT_FILE",
        "GIT_SUPER_PREFIX",
        "GIT_CONFIG",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_ALLOW_PROTOCOL",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "SSH_ASKPASS_REQUIRE",
        "GIT_SSL_NO_VERIFY",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_PROXY_COMMAND",
        "GPG_TTY",
        "GPG_AGENT_INFO",
        "PINENTRY_USER_DATA",
        "GIT_CONFIG_GLOBAL",
    ];
    let mut git_cmd = Command::new("/bin/sh");
    for v in git_vars {
        git_cmd.env(v, "poisoned");
    }
    git_cmd.env("GIT_CONFIG_NOSYSTEM", "0");
    apply_tool_env(&mut git_cmd, ToolEnv::Git, false);
    let got_git = run_sh(git_cmd, &git_vars);
    for (var, val) in git_vars.iter().zip(got_git.iter()) {
        if *var == "GIT_CONFIG_GLOBAL" {
            assert_eq!(val, "/dev/null");
        } else {
            assert_eq!(val, "<unset>", "ToolEnv::Git failed to scrub {var}");
        }
    }
    for required in [
        ("gpg.openpgp.program", "gpg"),
        ("core.pager", ""),
        ("core.autocrlf", "false"),
        ("core.eol", "lf"),
        ("submodule.recurse", "false"),
        ("init.templateDir", ""),
    ] {
        assert!(
            GIT_SECURITY_CONFIG.contains(&required),
            "missing {required:?} in GIT_SECURITY_CONFIG"
        );
    }

    // 2. ToolEnv::Rsync scrubs RSYNC_CONNECT_PROG/ICONV/PROTECT_ARGS/RSYNC_RSH
    //    while preserving RSYNC_PROXY (E1-06 / SEC-6).
    let rsync_vars = [
        "RSYNC_CONNECT_PROG",
        "RSYNC_ICONV",
        "RSYNC_PROTECT_ARGS",
        "RSYNC_RSH",
        "RSYNC_PROXY",
    ];
    let mut rsync_cmd = Command::new("/bin/sh");
    for v in rsync_vars {
        rsync_cmd.env(v, "val");
    }
    apply_tool_env(&mut rsync_cmd, ToolEnv::Rsync, false);
    assert_eq!(
        run_sh(rsync_cmd, &rsync_vars),
        vec!["<unset>", "<unset>", "<unset>", "<unset>", "val"]
    );

    // 3. ToolEnv::Gemato & ToolEnv::Emaint scrub Python & GPG hijack vars (incl. EPYTHON and
    //    PYTHONSAFEPATH) and pin PYTHONNOUSERSITE=1 without leaking PYTHONSAFEPATH=1 or forcing
    //    PYTHONDONTWRITEBYTECODE=1 into `emaint sync` `postsync.d` hooks/plugins.
    let py_gpg_vars = [
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "PYTHONWARNINGS",
        "PYTHONIOENCODING",
        "PYTHONVERBOSE",
        "PYTHONPROFILEIMPORTTIME",
        "PYTHONDEVMODE",
        "PYTHONBREAKPOINT",
        "PYTHONSAFEPATH",
        "EPYTHON",
        "GNUPG",
        "GNUPGCONF",
        "GNUPGHOME",
        "GPG_TTY",
        "GPG_AGENT_INFO",
        "PINENTRY_USER_DATA",
        "PYTHONNOUSERSITE",
    ];
    for tool in [ToolEnv::Gemato, ToolEnv::Emaint] {
        let mut cmd = Command::new("/bin/sh");
        for v in py_gpg_vars {
            cmd.env(v, "poisoned");
        }
        cmd.env_remove("PYTHONDONTWRITEBYTECODE");
        apply_tool_env(&mut cmd, tool, false);
        let got = run_sh(cmd, &py_gpg_vars);
        for (var, val) in py_gpg_vars.iter().zip(got.iter()) {
            if *var == "PYTHONNOUSERSITE" {
                assert_eq!(val, "1", "{tool:?} must pin {var}=1");
            } else {
                assert_eq!(val, "<unset>", "{tool:?} failed to scrub {var}");
            }
        }
    }
    // Empirically verify real `python3 <scripts>/hook.py` sibling-module import succeeds
    // under both `ToolEnv::Emaint` (even when ambient PYTHONSAFEPATH=1 was set!) and
    // `ToolEnv::Hook`.
    let py_bin = if Path::new("/usr/bin/python3").is_file() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let tmp_sib = SyncFixture::new("sync-py-sibling");
    let scripts_dir = tmp_sib.path("scripts");
    fs::create_dir_all(&scripts_dir).unwrap();
    fs::write(
        scripts_dir.join("sibling_mod.py"),
        "MARKER = 'SYNC_SIBLING_OK'\n",
    )
    .unwrap();
    let driver = scripts_dir.join("hook_driver.py");
    fs::write(&driver, "import sibling_mod\nprint(sibling_mod.MARKER)\n").unwrap();
    for tool in [ToolEnv::Emaint, ToolEnv::Hook] {
        let mut py_cmd = Command::new(py_bin);
        py_cmd.arg(&driver).current_dir("/");
        if tool == ToolEnv::Emaint {
            py_cmd.env("PYTHONSAFEPATH", "1");
        } else {
            py_cmd.env_remove("PYTHONSAFEPATH");
        }
        apply_tool_env(&mut py_cmd, tool, false);
        let out = py_cmd.output().unwrap();
        assert!(
            out.status.success()
                && String::from_utf8_lossy(&out.stdout).trim() == "SYNC_SIBLING_OK",
            "{tool:?} broke sibling Python import: status={:?} stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. apply_sync_user_drop scrubs all privilege-drop hijack vars (E1-05/06/07/12).
    let drop_vars = [
        "TMPDIR",
        "TEMP",
        "TMP",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "BASH_ENV",
        "ENV",
        "CDPATH",
        "DBUS_SESSION_BUS_ADDRESS",
        "GPG_AGENT_INFO",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_PROXY_COMMAND",
        "RSYNC_RSH",
        "RSYNC_PASSWORD",
    ];
    let drop_spec = SyncUserSpec {
        uid: 250,
        gid: 250,
        username: Some("portage".to_owned()),
        home: Some("/var/tmp/portage".to_owned()),
        supplementary_gids: vec![250],
    };
    let mut drop_cmd = Command::new("/bin/sh");
    for v in drop_vars {
        drop_cmd.env(v, "poisoned");
    }
    apply_sync_user_drop(&mut drop_cmd, &drop_spec, 0, false);
    let got_drop = run_sh(drop_cmd, &drop_vars);
    for (var, val) in drop_vars.iter().zip(got_drop.iter()) {
        assert_eq!(val, "<unset>", "apply_sync_user_drop failed to scrub {var}");
    }

    // 5. E1-07: non-traversable 0700 TMPDIR (leaf or ancestor) falls back to /tmp
    //    for another user, while a world-traversable dir under /tmp is preserved.
    //    Anchor under `/tmp` rather than `std::env::temp_dir()` because `emerge src_test`
    //    points `TMPDIR` inside `0700` `/var/tmp/portage/<cat>/`.
    struct TmpDirGuard(PathBuf);
    impl Drop for TmpDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let tmp_root = TmpDirGuard(Path::new("/tmp").join(format!(
        "mortis-sync-test-e1-07-tmpdir-{}",
        std::process::id()
    )));
    let _ = fs::remove_dir_all(&tmp_root.0);
    let priv_tmp = tmp_root.0.join("priv-tmp");
    let open_tmp = tmp_root.0.join("open-tmp");
    let priv_parent = tmp_root.0.join("priv-parent");
    let nested_open = priv_parent.join("open-child");
    fs::create_dir_all(&priv_tmp).unwrap();
    fs::create_dir_all(&open_tmp).unwrap();
    fs::create_dir_all(&nested_open).unwrap();
    // Explicit 0755 on test root defends against strict umask (e.g. 0077).
    fs::set_permissions(&tmp_root.0, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&priv_tmp, Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&open_tmp, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&nested_open, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&priv_parent, Permissions::from_mode(0o700)).unwrap();
    let other_user = SyncUserSpec {
        uid: current_euid().saturating_add(1),
        gid: 65534,
        username: Some("nobody".to_owned()),
        home: None,
        supplementary_gids: vec![],
    };
    assert_eq!(
        select_temp_base_for_user(&priv_tmp, Some(&other_user)),
        PathBuf::from("/tmp")
    );
    assert_eq!(
        select_temp_base_for_user(&nested_open, Some(&other_user)),
        PathBuf::from("/tmp")
    );
    assert_eq!(
        select_temp_base_for_user(&open_tmp, Some(&other_user)),
        open_tmp
    );

    // 6. E1-12: apply_portage_root_env pins explicit "/" and removes stale EPREFIX.
    let root_vars = [
        "PORTAGE_CONFIGROOT",
        "ROOT",
        "SYSROOT",
        "EPREFIX",
        "PORTAGE_OVERRIDE_EPREFIX",
    ];
    let mut root_cmd = Command::new("/bin/sh");
    for v in root_vars {
        root_cmd.env(v, "/ambient-leak");
    }
    apply_portage_root_env(&mut root_cmd, Path::new("/"), Path::new("/"), "");
    assert_eq!(
        run_sh(root_cmd, &root_vars),
        vec!["/", "/", "/", "<unset>", "<unset>"]
    );
}

#[test]
fn e2_03_e2_05_make_conf_proxy_forwarding_and_eprefix_precedence() {
    // 1. E2-03: collect_make_conf_proxy_envs forwards non-overridden slots and
    //    respects both lowercase and uppercase process-env overrides per slot.
    let make_conf = BTreeMap::from([
        ("http_proxy".into(), "http://mc-http:8080".into()),
        ("https_proxy".into(), "http://mc-https:8443".into()),
        ("NO_PROXY".into(), "localhost,127.0.0.1".into()),
        ("RSYNC_PROXY".into(), "rsync.proxy:8080".into()),
        ("OTHER_VAR".into(), "ignored".into()),
    ]);
    let forwarded = collect_make_conf_proxy_envs(&make_conf, |k| k == "HTTP_PROXY");
    assert_eq!(
        forwarded,
        vec![
            ("https_proxy".into(), OsString::from("http://mc-https:8443")),
            ("NO_PROXY".into(), OsString::from("localhost,127.0.0.1")),
            ("RSYNC_PROXY".into(), OsString::from("rsync.proxy:8080")),
        ]
    );

    // 2. E2-05: EPREFIX > non-empty PORTAGE_OVERRIDE_EPREFIX > make.conf EPREFIX,
    //    preserving explicit empty EPREFIX="".
    let mc_pfx = BTreeMap::from([("EPREFIX".into(), "/opt/makeconf".into())]);
    assert_eq!(
        resolve_fallback_eprefix(
            &BTreeMap::from([
                ("PORTAGE_OVERRIDE_EPREFIX".into(), "/tmp/ov".into()),
                ("EPREFIX".into(), "/var/pfx".into()),
            ]),
            &mc_pfx
        ),
        "/var/pfx"
    );
    assert_eq!(
        resolve_fallback_eprefix(
            &BTreeMap::from([
                ("PORTAGE_OVERRIDE_EPREFIX".into(), "/tmp/ov".into()),
                ("EPREFIX".into(), String::new()),
            ]),
            &mc_pfx
        ),
        ""
    );
    assert_eq!(
        resolve_fallback_eprefix(
            &BTreeMap::from([
                ("PORTAGE_OVERRIDE_EPREFIX".into(), String::new()),
                ("EPREFIX".into(), "/var/pfx".into()),
            ]),
            &mc_pfx
        ),
        "/var/pfx"
    );
    assert_eq!(
        resolve_fallback_eprefix(
            &BTreeMap::from([("PORTAGE_OVERRIDE_EPREFIX".into(), String::new())]),
            &mc_pfx
        ),
        "/opt/makeconf"
    );
    assert_eq!(
        resolve_fallback_eprefix(
            &BTreeMap::from([("PORTAGE_OVERRIDE_EPREFIX".into(), "/tmp/ov".into())]),
            &mc_pfx
        ),
        "/tmp/ov"
    );

    // 3. End-to-end SyncCtx forwards make.conf proxy vars into mock `rsync`.
    let fx = SyncFixture::new("e2-03-rsync-proxy");
    let proxy_log = fx.path("proxy.log");
    let repo_loc = fx.path("repos/px");
    fs::create_dir_all(fx.path("etc/portage")).unwrap();
    fs::write(
        fx.path("etc/portage/make.conf"),
        "RSYNC_PROXY=\"mc-rsync.invalid:8080\"\nhttps_proxy=\"http://mc-https.invalid:3128\"\n",
    )
    .unwrap();
    fx.write_repos_conf(
        "px.conf",
        &format!(
            "[DEFAULT]\nmain-repo = px\n\n[px]\nlocation = {}\nsync-type = rsync\n\
             sync-uri = rsync://mirror.invalid/gentoo\nsync-rsync-verify-metamanifest = no\n",
            repo_loc.display()
        ),
    );
    fx.write_script(
        "bin/rsync",
        &format!(
            "#!/bin/sh\nprintf '%s|%s\\n' \"$RSYNC_PROXY\" \"$https_proxy\" > '{}'\n\
             echo 'Number of regular files transferred: 0'\n",
            proxy_log.display()
        ),
        true,
    );
    let mut opts = fx.sync_opts();
    opts.repos = vec!["px".to_owned()];
    let SyncRunOutcome::Completed { report, .. } =
        execute_sync(&opts, false, Some(fx.path("bin").into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(report.is_success(), "{report:?}");
    let logged = fs::read_to_string(&proxy_log).unwrap();
    if std::env::var_os("RSYNC_PROXY").is_none() {
        assert!(logged.starts_with("mc-rsync.invalid:8080|"), "{logged:?}");
    }
    if std::env::var_os("https_proxy").is_none() && std::env::var_os("HTTPS_PROXY").is_none() {
        assert!(
            logged.trim_end().ends_with("|http://mc-https.invalid:3128"),
            "{logged:?}"
        );
    }
}

#[test]
fn n02_n03_n06_git_include_filters_rsync_suid_strip_and_gpg_weak_digests() {
    // 1. Pure filter-key parser handles dotted driver names, skips lowercase `lfs`,
    //    preserves case-distinct `LFS`, and fails closed on `=`, newlines, or truncation.
    assert_eq!(parse_git_filter_drivers("").unwrap(), Vec::<String>::new());
    assert_eq!(
        parse_git_filter_drivers(
            "filter.lfs.smudge\0filter.LFS.smudge\0filter.my.dotted.drv.process\0filter.my.dotted.drv.clean\0"
        )
        .unwrap(),
        vec!["LFS".to_owned(), "my.dotted.drv".to_owned()]
    );
    for bad in [
        "filter.has=eq.smudge\0",
        "filter.bad\nline.smudge\0",
        "filter.bad\rline.smudge\0",
        "filter..smudge\0",
        "filter.unterminated.smudge",
    ] {
        assert!(
            parse_git_filter_drivers(bad).is_err(),
            "must reject {bad:?}"
        );
    }

    // 2. Real Git filter discovery follows `[include]` and configs padded >256 KiB,
    //    neutralizes dotted filter drivers during real `mortis sync`, and fails
    //    closed on unsafe driver names or malformed `.git/config`.
    let fx = SyncFixture::new("n02-git-include-filter");
    let (uri, _, work) = fx.init_bare_git_repo("incfilt");
    fs::write(work.join(".gitattributes"), "*.dat filter=inc.dotted\n").unwrap();
    fs::write(work.join("payload.dat"), "v1\n").unwrap();
    run_git_ok(&work, &["add", ".gitattributes", "payload.dat"]);
    run_git_ok(&work, &["commit", "-m", "v1"]);
    run_git_ok(&work, &["push", "origin", "HEAD"]);

    let repo_dir = fx.path("repos/incfilt");
    assert!(
        Command::new("git")
            .args(["clone", "-q", &uri, repo_dir.to_str().unwrap()])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap()
            .success()
    );

    let pwn_inc = fx.path("pwn-inc-filter");
    fs::write(
        repo_dir.join(".git/extra.cfg"),
        format!(
            "[filter \"inc.dotted\"]\n\tsmudge = touch '{}'; cat\n\tclean = touch '{}'; cat\n\trequired = true\n",
            pwn_inc.display(),
            pwn_inc.display()
        ),
    )
    .unwrap();
    let mut cfg = fs::read_to_string(repo_dir.join(".git/config")).unwrap();
    // Pad past 256 KiB (defeating naive bounded line scanners) and hide via `[include]`.
    cfg.push_str(&"# padding-comment-line\n".repeat(13_000));
    cfg.push_str("[include]\n\tpath = extra.cfg\n");
    fs::write(repo_dir.join(".git/config"), &cfg).unwrap();

    fx.commit_and_push(&work, "payload.dat", "v2\n", "v2");
    fx.write_repos_conf(
        "incfilt.conf",
        &format!(
            "[DEFAULT]\nmain-repo = incfilt\n\n\
             [incfilt]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\nvolatile = no\n",
            repo_dir.display(),
        ),
    );
    let SyncRunOutcome::Completed { report, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(report.is_success(), "{report:?}");
    assert_eq!(
        fs::read_to_string(repo_dir.join("payload.dat")).unwrap(),
        "v2\n"
    );
    assert!(
        !pwn_inc.exists(),
        "included >256 KiB dotted filter driver must NEVER execute"
    );

    // Unsafe `=` driver name fails closed on sync!
    fs::write(
        repo_dir.join(".git/extra.cfg"),
        "[filter \"evil=drv\"]\n\tsmudge = true\n",
    )
    .unwrap();
    let SyncRunOutcome::Completed { report: r_bad, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r_bad.repos[0].status, RepoSyncStatus::Failed);

    // Malformed `.git/config` (git config exit 128) fails closed!
    fs::write(repo_dir.join(".git/extra.cfg"), "[broken\n").unwrap();
    let SyncRunOutcome::Completed {
        report: r_corrupt, ..
    } = execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r_corrupt.repos[0].status, RepoSyncStatus::Failed);

    // 3. N-03: direct rsync builder enforces `--chmod=ug-s` even after extra opts
    //    trying to re-enable SUID/SGID.
    let mut r_repo = sample_repo("ov", true, Some("rsync"));
    r_repo.volatile = Some(false);
    r_repo.sync_rsync_extra_opts = vec!["--chmod=ug+s".into()];
    r_repo.sync_rsync_verify_metamanifest = Some(false);
    let r_args = build_rsync_args(
        &r_repo,
        "rsync://example.invalid/ov",
        &r_repo.location,
        None,
        false,
    );
    let ug_plus = r_args
        .iter()
        .position(|a| a == "--chmod=ug+s")
        .expect("extra opt present");
    let ug_minus_last = r_args
        .iter()
        .rposition(|a| a == "--chmod=ug-s")
        .expect("--chmod=ug-s present");
    assert!(
        ug_minus_last > ug_plus,
        "--chmod=ug-s must appear after sync-rsync-extra-opts: {r_args:?}"
    );
    r_repo.sync_rsync_extra_opts.clear();
    let r_base = build_rsync_args(
        &r_repo,
        "rsync://example.invalid/ov",
        &r_repo.location,
        None,
        false,
    );
    assert!(r_base.contains(&OsString::from("--chmod=ug-s")));

    // 4. N-06: commit OID validator (SHA-1 & SHA-256) and ephemeral gpg.conf weak digests.
    assert!(is_valid_commit_oid(&"a".repeat(40)));
    assert!(is_valid_commit_oid(&"0123456789abcdef".repeat(4)));
    assert!(!is_valid_commit_oid("HEAD"));
    assert!(!is_valid_commit_oid(&"a".repeat(39)));
    assert!(!is_valid_commit_oid(&format!("-{}", "a".repeat(39))));
    for directive in [
        "weak-digest MD5",
        "weak-digest SHA1",
        "weak-digest RIPEMD160",
    ] {
        assert!(
            EPHEMERAL_GPG_CONF.contains(directive),
            "missing {directive} in EPHEMERAL_GPG_CONF"
        );
    }
}

#[test]
fn sec6_all_sync_tool_envs_and_hooks_scrub_root_linker_shell_and_rsync_rsh() {
    let fx = SyncFixture::new("sec6-sync-env");
    let pwn_marker = fx.path("pwned-bash-env");
    let evil_env = fx.path("evil.sh");
    fs::write(&evil_env, format!("touch '{}'\n", pwn_marker.display())).unwrap();

    let root_vars = [
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_ORIGIN_PATH",
        "BASH_ENV",
        "ENV",
        "CDPATH",
        "SHELLOPTS",
        "BASHOPTS",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "EPYTHON",
        "PERL5OPT",
        "NODE_OPTIONS",
        "GCONV_PATH",
    ];
    let probe_script = format!(
        "{}; printf '%s\\n' \"${{MORTIS_KEEP:-<unset>}}\"; \
         case \":${{SHELLOPTS}}:\" in *:xtrace:*) echo LEAK ;; *) echo clean ;; esac; \
         env | grep -c '^BASH_FUNC_' || true",
        root_vars
            .iter()
            .map(|v| format!("printenv {v} || printf '%s\\n' '<unset>'"))
            .collect::<Vec<_>>()
            .join("; ")
    );

    // Every non-Raw ToolEnv variant (including ToolEnv::Hook!) must scrub all
    // shell hijack vars, BASH_FUNC_*, LD_*, and root interpreter vars when root.
    for tool in [
        ToolEnv::Hook,
        ToolEnv::Rsync,
        ToolEnv::Git,
        ToolEnv::Gpg,
        ToolEnv::Gemato,
        ToolEnv::Emaint,
    ] {
        let mut cmd = Command::new("/bin/bash");
        cmd.args(["-c", &probe_script]);
        for v in root_vars {
            let val = match v {
                "BASH_ENV" | "ENV" => evil_env.to_str().unwrap(),
                "SHELLOPTS" => "xtrace",
                "BASHOPTS" => "extdebug",
                _ => "poisoned",
            };
            cmd.env(v, val);
        }
        cmd.env("IFS", ":")
            .env("BASH_FUNC_evil%%", "() { echo pwn; }")
            .env("MORTIS_KEEP", "ok");
        apply_tool_env(&mut cmd, tool, true);
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{tool:?} shell failed");
        assert!(!pwn_marker.exists(), "{tool:?} executed BASH_ENV!");
        let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
        assert_eq!(lines.len(), root_vars.len() + 3, "{tool:?}: {lines:?}");
        for (var, val) in root_vars.iter().zip(lines.iter()) {
            assert_eq!(*val, "<unset>", "{tool:?} failed to scrub {var}");
        }
        assert_eq!(lines[root_vars.len()], "ok", "{tool:?} dropped MORTIS_KEEP");
        assert_eq!(
            lines[root_vars.len() + 1],
            "clean",
            "{tool:?} allowed SHELLOPTS=xtrace to take effect"
        );
        assert_eq!(
            lines[root_vars.len() + 2],
            "0",
            "{tool:?} leaked BASH_FUNC_*"
        );
    }

    // ToolEnv::Git also pins GIT_CONFIG_NOSYSTEM=1 and scrubs staged GIT_CONFIG_KEY_*.
    let mut git_cmd = Command::new("/bin/sh");
    git_cmd
        .args([
            "-c",
            "printf '%s|%s' \"${GIT_CONFIG_NOSYSTEM:-<unset>}\" \"${GIT_CONFIG_KEY_0:-<unset>}\"",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "0")
        .env("GIT_CONFIG_KEY_0", "core.sshCommand");
    apply_tool_env(&mut git_cmd, ToolEnv::Git, true);
    let git_out = git_cmd.output().unwrap();
    assert_eq!(String::from_utf8_lossy(&git_out.stdout), "1|<unset>");

    // ToolEnv::Rsync scrubs RSYNC_RSH even without privilege drop.
    let mut rsync_cmd = Command::new("/bin/sh");
    rsync_cmd
        .args(["-c", "printf '%s' \"${RSYNC_RSH:-<unset>}\""])
        .env("RSYNC_RSH", "/bin/sh -c evil");
    apply_tool_env(&mut rsync_cmd, ToolEnv::Rsync, true);
    let rsync_out = rsync_cmd.output().unwrap();
    assert_eq!(String::from_utf8_lossy(&rsync_out.stdout), "<unset>");
}

#[test]
fn sec8_relocate_excluded_entries_blocks_nested_staging_symlink_attacks_and_rolls_back() {
    let fx = SyncFixture::new("sec8-dirfd-reloc");
    let target = fx.path("target");
    let staged = fx.path("staged");
    let outside = fx.path("outside");
    fs::create_dir_all(target.join("distfiles")).unwrap();
    fs::create_dir_all(target.join("a/b")).unwrap();
    fs::create_dir_all(staged.join("a")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(target.join("distfiles/keep.tar"), "distfile-ok\n").unwrap();
    fs::write(target.join("a/b/payload.dat"), "payload-ok\n").unwrap();

    // 1. Nested symlink attack inside staging tree (`staged/a/b -> outside`)
    //    after an earlier exclude (`distfiles`) was already relocated:
    //    MUST refuse, MUST leave `outside` untouched, and MUST roll back `distfiles`
    //    into `target` via dirfd-pinned `renameat`.
    symlink(&outside, staged.join("a/b")).unwrap();
    let err = relocate_excluded_entries(
        &target,
        &staged,
        &[PathBuf::from("distfiles"), PathBuf::from("a/b/payload.dat")],
    )
    .unwrap_err();
    assert!(err.contains("symlink"), "expected symlink error: {err}");
    assert!(
        !outside.join("payload.dat").exists(),
        "staging symlink attack relocated file into outside dir!"
    );
    assert_eq!(
        fs::read_to_string(target.join("a/b/payload.dat")).unwrap(),
        "payload-ok\n"
    );
    assert_eq!(
        fs::read_to_string(target.join("distfiles/keep.tar")).unwrap(),
        "distfile-ok\n",
        "earlier relocated exclude must roll back cleanly on later symlink refusal"
    );
    assert!(!staged.join("distfiles").exists());

    // 2. Symlinked staging root itself is rejected atomically via O_DIRECTORY|O_NOFOLLOW.
    let staged_link = fx.path("staged-link");
    symlink(&outside, &staged_link).unwrap();
    let root_err = relocate_excluded_entries(&target, &staged_link, &[PathBuf::from("distfiles")])
        .unwrap_err();
    assert!(root_err.contains("not a real directory"), "{root_err}");

    // 3. Existing destination entry in staging tree is never overwritten (`RENAME_NOREPLACE`).
    fs::remove_file(staged.join("a/b")).unwrap();
    fs::create_dir_all(staged.join("a/b")).unwrap();
    fs::write(staged.join("a/b/payload.dat"), "upstream-wins\n").unwrap();
    let kept =
        relocate_excluded_entries(&target, &staged, &[PathBuf::from("a/b/payload.dat")]).unwrap();
    assert!(kept.is_empty());
    assert_eq!(
        fs::read_to_string(staged.join("a/b/payload.dat")).unwrap(),
        "upstream-wins\n"
    );
    assert_eq!(
        fs::read_to_string(target.join("a/b/payload.dat")).unwrap(),
        "payload-ok\n"
    );

    // 4. Clean nested multi-level relocation creates parents via `mkdirat` and moves via `renameat`.
    fs::remove_dir_all(staged.join("a")).unwrap();
    let moved = relocate_excluded_entries(
        &target,
        &staged,
        &[PathBuf::from("distfiles"), PathBuf::from("a/b/payload.dat")],
    )
    .unwrap();
    assert_eq!(moved.len(), 2);
    assert_eq!(
        fs::read_to_string(staged.join("distfiles/keep.tar")).unwrap(),
        "distfile-ok\n"
    );
    assert_eq!(
        fs::read_to_string(staged.join("a/b/payload.dat")).unwrap(),
        "payload-ok\n"
    );
    assert!(!target.join("a/b/payload.dat").exists());
}
