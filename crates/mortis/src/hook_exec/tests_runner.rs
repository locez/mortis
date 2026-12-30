//! Unit tests for the low-level hook subprocess runner (`runner.rs` & `mod.rs`):
//! direct `execve`, env vars, `sudo_user`, concurrent >128 KiB pipe I/O, `EPIPE`,
//! `1 MiB` stdout cap, `64 KiB` stderr drain, timeout + grandchild `killpg`,
//! internal crash signals, and external cancellation forwarding.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use mortis_plan::{HookEvent, HookOnError};
use mortis_store::hooks::HookDiscovery;

use super::events::{HookRunError, hooks_disabled_with, run_pre_resolve_with};
use super::runner::{
    CancelSignal, CancelSource, ExecLimits, InvokeError, MAX_HOOK_STDERR_BYTES,
    MAX_HOOK_STDOUT_BYTES, invoke_hook_bytes, sanitize_hook_cmd_env, verify_hook_executable,
};
use super::tests_support::{PLAIN, TempTestDir, make_manifest, wait_for_pid_file, wait_until_dead};
use super::{HookContext, resolve_sudo_user};

#[test]
fn hooks_disabled_sudo_user_and_context_normalization() {
    assert!(!hooks_disabled_with(false, None));
    assert!(!hooks_disabled_with(false, Some(OsStr::new(""))));
    assert!(!hooks_disabled_with(false, Some(OsStr::new("0"))));
    assert!(hooks_disabled_with(true, None));
    assert!(hooks_disabled_with(false, Some(OsStr::new("1"))));

    assert_eq!(
        resolve_sudo_user(Some(OsStr::new("alice")), Some(OsStr::new("bob"))).as_deref(),
        Some("alice")
    );
    assert_eq!(
        resolve_sudo_user(Some(OsStr::new("")), Some(OsStr::new("bob"))).as_deref(),
        Some("bob")
    );
    assert_eq!(resolve_sudo_user(None, Some(OsStr::new(""))), None);
    assert_eq!(resolve_sudo_user(None, None), None);

    let ctx = HookContext::with_cwd_and_sudo(
        "weave",
        Path::new("./newroot/../mnt/target/"),
        Path::new("/etc/../custom/cfg/"),
        Path::new("/work/sub"),
        Some("alice".into()),
    );
    assert_eq!(ctx.root_str(), "/work/sub/mnt/target");
    assert_eq!(ctx.config_root_str(), "/custom/cfg");
    assert_eq!(ctx.sudo_user.as_deref(), Some("alice"));
}

#[test]
fn direct_execve_preserves_metacharacters_cwd_root_and_mortis_env() {
    let tmp = TempTestDir::new("execve");
    let out_file = tmp.path().join("captured.json");
    let script = tmp.write_script(
        "hook.py",
        r#"#!/usr/bin/env python3
import json, os, sys
req = json.loads(sys.stdin.read())
data = {
    "argv": sys.argv[1:],
    "cwd": os.getcwd(),
    "env": {k: os.environ.get(k) for k in [
        "MORTIS_HOOK_NAME",
        "MORTIS_HOOK_EVENT",
        "MORTIS_HOOK_SCHEMA",
        "MORTIS_ROOT",
        "MORTIS_CONFIG_ROOT",
        "MORTIS_COMMAND",
        "MORTIS_NO_HOOKS",
    ]},
    "req": req,
}
with open(sys.argv[1], "w") as f:
    json.dump(data, f)
print(json.dumps({"ok": True, "changed": True, "unknown_future_field": [1, 2, 3]}))
"#,
    );

    let hook = make_manifest(
        "meta-check",
        vec![HookEvent::PreResolve],
        vec![
            script.display().to_string(),
            out_file.display().to_string(),
            "arg with spaces".into(),
            "; echo INJECTED".into(),
            "$HOME `uname` 'single'".into(),
        ],
        10,
        None,
    );
    let discovery = HookDiscovery {
        hooks: vec![hook],
        warnings: Vec::new(),
    };
    let ctx = HookContext::with_cwd_and_sudo(
        "upgrade",
        Path::new("/mnt/nonexistent-root/"),
        tmp.path(),
        Path::new("/"),
        Some("alice".into()),
    );

    let mut err_buf = Vec::new();
    let res = run_pre_resolve_with(
        &discovery,
        &ctx,
        false,
        &["@world".into()],
        true,
        PLAIN,
        &mut err_buf,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
    .unwrap();
    assert!(res.any_changed);
    assert_eq!(res.executed, 1);

    let captured: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(captured["cwd"], "/");
    assert_eq!(captured["argv"][1], "arg with spaces");
    assert_eq!(captured["argv"][2], "; echo INJECTED");
    assert_eq!(captured["argv"][3], "$HOME `uname` 'single'");
    assert_eq!(captured["env"]["MORTIS_HOOK_NAME"], "meta-check");
    assert_eq!(captured["env"]["MORTIS_HOOK_EVENT"], "pre-resolve");
    assert_eq!(captured["env"]["MORTIS_HOOK_SCHEMA"], "1");
    assert_eq!(captured["env"]["MORTIS_ROOT"], "/mnt/nonexistent-root");
    assert_eq!(captured["env"]["MORTIS_CONFIG_ROOT"], ctx.config_root_str());
    assert_eq!(captured["env"]["MORTIS_COMMAND"], "upgrade");
    assert_eq!(captured["env"]["MORTIS_NO_HOOKS"], "1");
    assert_eq!(captured["req"]["schema_version"], 1);
    assert_eq!(captured["req"]["sudo_user"], "alice");
    assert_eq!(captured["req"]["read_only"], false);
    assert_eq!(captured["req"]["targets"][0], "@world");
}

#[test]
fn concurrent_pipe_io_handles_over_128kib_stdin_and_early_exit_epipe() {
    let tmp = TempTestDir::new("pipe-io");
    let big_hook = tmp.write_script(
        "big.py",
        r#"#!/usr/bin/env python3
import json, sys
sys.stderr.write("E" * 75000 + "\n")
sys.stderr.flush()
raw = sys.stdin.read()
json.loads(raw)
print(json.dumps({"ok": True, "changed": len(raw) > 131072, "message": f"read {len(raw)}"}))
"#,
    );
    let early_exit_hook = tmp.write_script(
        "early.py",
        r#"#!/usr/bin/env python3
import json, sys
sys.stdin.close()
sys.stderr.write("diagnostic before early exit\n")
sys.stderr.flush()
print(json.dumps({"ok": False, "message": "unsupported schema_version"}))
sys.exit(1)
"#,
    );

    let targets: Vec<String> = (0..4500)
        .map(|i| format!("app-misc/very-long-package-name-{i:04}"))
        .collect();
    let payload = serde_json::to_vec(&serde_json::json!({"targets": targets})).unwrap();
    assert!(payload.len() > 160_000, "len={}", payload.len());

    let ctx =
        HookContext::with_cwd_and_sudo("weave", Path::new("/"), tmp.path(), Path::new("/"), None);
    let h1 = make_manifest(
        "big-stdin",
        vec![HookEvent::PreResolve],
        vec![big_hook.display().to_string()],
        15,
        None,
    );
    let ok = invoke_hook_bytes(
        &h1,
        HookEvent::PreResolve,
        &ctx,
        payload.clone(),
        ExecLimits::DEFAULT,
        CancelSource::OsSignals,
    )
    .unwrap();
    assert!(ok.response.ok);
    assert!(ok.response.changed);
    assert!(
        ok.stderr_text.contains("stderr truncated"),
        "{}",
        ok.stderr_text
    );

    let h2 = make_manifest(
        "early-exit",
        vec![HookEvent::PreResolve],
        vec![early_exit_hook.display().to_string()],
        10,
        None,
    );
    let err = invoke_hook_bytes(
        &h2,
        HookEvent::PreResolve,
        &ctx,
        payload,
        ExecLimits::DEFAULT,
        CancelSource::OsSignals,
    )
    .unwrap_err();
    match err {
        InvokeError::Failed(fail) => {
            assert!(
                fail.reason.contains("exited with status 1")
                    && fail.reason.contains("unsupported schema_version"),
                "reason={}",
                fail.reason
            );
            assert!(fail.stderr_text.contains("diagnostic before early exit"));
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn stdout_cap_overflow_kills_process_group_and_obeys_on_error() {
    let tmp = TempTestDir::new("stdout-cap");
    let pid_file = tmp.path().join("grandchild.pid");
    let script = tmp.write_script(
        "flood.py",
        r#"#!/usr/bin/env python3
import subprocess, sys, time
p = subprocess.Popen(["sleep", "30"])
with open(sys.argv[1], "w") as f:
    f.write(str(p.pid))
chunk = b"A" * 65536
for _ in range(25):
    try:
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
    except BrokenPipeError:
        time.sleep(30)
"#,
    );

    let ctx =
        HookContext::with_cwd_and_sudo("weave", Path::new("/"), tmp.path(), Path::new("/"), None);
    let hook = make_manifest(
        "stdout-flood",
        vec![HookEvent::PreResolve],
        vec![script.display().to_string(), pid_file.display().to_string()],
        15,
        Some(HookOnError::Warn),
    );
    assert_eq!(MAX_HOOK_STDOUT_BYTES, 1_048_576);
    assert_eq!(MAX_HOOK_STDERR_BYTES, 65_536);

    let discovery = HookDiscovery {
        hooks: vec![hook],
        warnings: Vec::new(),
    };
    let mut err_buf = Vec::new();
    let outcome = run_pre_resolve_with(
        &discovery,
        &ctx,
        false,
        &[],
        true,
        PLAIN,
        &mut err_buf,
        ExecLimits {
            kill_grace: Duration::from_millis(300),
            ..ExecLimits::DEFAULT
        },
        || CancelSource::OsSignals,
    )
    .unwrap();
    assert_eq!(outcome.executed, 0);
    assert_eq!(outcome.warnings.len(), 1);
    assert!(outcome.warnings[0].contains("stdout exceeded 1048576 byte limit"));

    let gpid = wait_for_pid_file(&pid_file, Duration::from_secs(2));
    assert!(wait_until_dead(gpid, Duration::from_secs(3)));
}

#[test]
fn stderr_over_64kib_drains_without_sigpipe_and_appends_truncation_marker() {
    let tmp = TempTestDir::new("stderr-drain");
    let script = tmp.write_script(
        "chatty.py",
        r#"#!/usr/bin/env python3
import json, sys
total = 0
chunk = "X" * 4096
for _ in range(32):
    sys.stderr.write(chunk)
    sys.stderr.flush()
    total += len(chunk)
print(json.dumps({"ok": True, "message": f"wrote {total}"}))
"#,
    );

    let ctx =
        HookContext::with_cwd_and_sudo("resolve", Path::new("/"), tmp.path(), Path::new("/"), None);
    let hook = make_manifest(
        "chatty",
        vec![HookEvent::PreResolve],
        vec![script.display().to_string()],
        10,
        None,
    );
    let ok = invoke_hook_bytes(
        &hook,
        HookEvent::PreResolve,
        &ctx,
        b"{}".to_vec(),
        ExecLimits::DEFAULT,
        CancelSource::OsSignals,
    )
    .unwrap();
    assert!(ok.response.ok);
    assert_eq!(ok.response.message.as_deref(), Some("wrote 131072"));
    assert!(
        ok.stderr_text
            .contains("[stderr truncated: 65536 additional bytes discarded]")
    );
}

#[test]
fn timeout_kills_process_group_including_grandchild_and_escalates_sigkill() {
    let tmp = TempTestDir::new("timeout");
    let pid_file = tmp.path().join("grandchild.pid");
    let script = tmp.write_script(
        "hang.py",
        r#"#!/usr/bin/env python3
import signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
p = subprocess.Popen(["sleep", "30"])
with open(sys.argv[1], "w") as f:
    f.write(str(p.pid))
time.sleep(30)
"#,
    );

    let ctx =
        HookContext::with_cwd_and_sudo("weave", Path::new("/"), tmp.path(), Path::new("/"), None);
    let hook = make_manifest(
        "slow-hook",
        vec![HookEvent::PreResolve],
        vec![script.display().to_string(), pid_file.display().to_string()],
        1,
        Some(HookOnError::Abort),
    );
    let discovery = HookDiscovery {
        hooks: vec![hook],
        warnings: Vec::new(),
    };
    let mut err_buf = Vec::new();
    let err = run_pre_resolve_with(
        &discovery,
        &ctx,
        false,
        &[],
        true,
        PLAIN,
        &mut err_buf,
        ExecLimits {
            kill_grace: Duration::from_millis(250),
            ..ExecLimits::DEFAULT
        },
        || CancelSource::OsSignals,
    )
    .unwrap_err();
    assert!(
        matches!(err, HookRunError::Aborted { ref hook, ref message } if hook == "slow-hook" && message.contains("timed out after 1s")),
        "got {err:?}"
    );

    let gpid = wait_for_pid_file(&pid_file, Duration::from_secs(2));
    assert!(wait_until_dead(gpid, Duration::from_secs(3)));
}

#[test]
fn internal_crash_signal_is_governed_by_on_error_never_130_or_143() {
    let tmp = TempTestDir::new("crash");
    let crash_abrt = tmp.write_script("crash_abrt.sh", "#!/bin/sh\nkill -ABRT $$\n");
    let crash_kill = tmp.write_script("crash_kill.sh", "#!/bin/sh\nkill -KILL $$\n");
    let ctx =
        HookContext::with_cwd_and_sudo("weave", Path::new("/"), tmp.path(), Path::new("/"), None);

    let warn_disc = HookDiscovery {
        hooks: vec![make_manifest(
            "abrt-warn",
            vec![HookEvent::PreResolve],
            vec![crash_abrt.display().to_string()],
            10,
            Some(HookOnError::Warn),
        )],
        warnings: Vec::new(),
    };
    let mut err_buf = Vec::new();
    let res = run_pre_resolve_with(
        &warn_disc,
        &ctx,
        false,
        &[],
        true,
        PLAIN,
        &mut err_buf,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
    .unwrap();
    assert_eq!(res.warnings.len(), 1);
    assert!(res.warnings[0].contains("terminated by signal"));

    let abort_disc = HookDiscovery {
        hooks: vec![make_manifest(
            "kill-abort",
            vec![HookEvent::PreResolve],
            vec![crash_kill.display().to_string()],
            10,
            Some(HookOnError::Abort),
        )],
        warnings: Vec::new(),
    };
    let mut err_buf2 = Vec::new();
    let err = run_pre_resolve_with(
        &abort_disc,
        &ctx,
        false,
        &[],
        true,
        PLAIN,
        &mut err_buf2,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
    .unwrap_err();
    assert!(
        matches!(err, HookRunError::Aborted { ref message, .. } if message.contains("terminated by signal")),
        "got {err:?}"
    );
}

#[test]
fn external_cancellation_overrides_on_error_warn_kills_pgid_and_returns_130_143() {
    let tmp = TempTestDir::new("cancel");
    let script = tmp.write_script(
        "sleep_child.py",
        r#"#!/usr/bin/env python3
import subprocess, sys, time
p = subprocess.Popen(["sleep", "30"])
with open(sys.argv[1], "w") as f:
    f.write(str(p.pid))
time.sleep(30)
"#,
    );
    let ctx =
        HookContext::with_cwd_and_sudo("weave", Path::new("/"), tmp.path(), Path::new("/"), None);

    for (sig, expected_code) in [
        (CancelSignal::SigInt, 130u8),
        (CancelSignal::SigTerm, 143u8),
    ] {
        let pid_file = tmp.path().join(format!("gpid-{expected_code}.pid"));
        let discovery = HookDiscovery {
            hooks: vec![make_manifest(
                "warn-sleeper",
                vec![HookEvent::PreResolve],
                vec![script.display().to_string(), pid_file.display().to_string()],
                30,
                Some(HookOnError::Warn),
            )],
            warnings: Vec::new(),
        };

        let (tx, rx) = mpsc::channel();
        let pid_file_watch = pid_file.clone();
        let trigger = thread::spawn(move || {
            let gpid = wait_for_pid_file(&pid_file_watch, Duration::from_secs(5));
            let _ = tx.send(sig);
            gpid
        });

        let mut rx_opt = Some(rx);
        let mut err_buf = Vec::new();
        let err = run_pre_resolve_with(
            &discovery,
            &ctx,
            false,
            &[],
            true,
            PLAIN,
            &mut err_buf,
            ExecLimits {
                kill_grace: Duration::from_millis(300),
                ..ExecLimits::DEFAULT
            },
            || CancelSource::Channel(rx_opt.take().expect("single hook")),
        )
        .unwrap_err();
        let gpid = trigger.join().unwrap();

        assert_eq!(err, HookRunError::Cancelled(sig));
        assert_eq!(sig.exit_code(), expected_code);
        assert!(wait_until_dead(gpid, Duration::from_secs(3)));
    }
}

#[test]
fn verify_hook_executable_rejects_unsafe_paths_under_root_policy() {
    let tmp = TempTestDir::new("exec-verify");
    let script = tmp.write_script("hook.sh", "#!/bin/sh\necho '{\"ok\":true}'\n");
    assert_eq!(verify_hook_executable(&script, false).unwrap(), script);
    let err = verify_hook_executable(&script, true).unwrap_err();
    assert!(
        err.contains("security check failed"),
        "expected root security rejection for /tmp hook: {err}"
    );
}

#[test]
fn setsid_grandchild_keeping_pipes_open_does_not_hang_supervisor() {
    use mortis_store::sys::pgrp::kill_process_group;
    use std::time::Instant;

    let tmp = TempTestDir::new("setsid-nohang");
    let pid_file = tmp.path().join("detached.pid");
    let script = tmp.write_script(
        "setsid_hook.py",
        r#"#!/usr/bin/env python3
import subprocess, sys, time
# Detached grandchild in a new session inheriting stdout/stderr pipe fds.
p = subprocess.Popen(["sleep", "30"], start_new_session=True, close_fds=False)
with open(sys.argv[1], "w") as f:
    f.write(str(p.pid))
time.sleep(30)
"#,
    );
    let ctx =
        HookContext::with_cwd_and_sudo("weave", Path::new("/"), tmp.path(), Path::new("/"), None);
    let hook = make_manifest(
        "setsid-leaker",
        vec![HookEvent::PreResolve],
        vec![script.display().to_string(), pid_file.display().to_string()],
        1,
        Some(HookOnError::Abort),
    );

    let t0 = Instant::now();
    let err = invoke_hook_bytes(
        &hook,
        HookEvent::PreResolve,
        &ctx,
        b"{}".to_vec(),
        ExecLimits {
            kill_grace: Duration::from_millis(150),
            ..ExecLimits::DEFAULT
        },
        CancelSource::OsSignals,
    )
    .unwrap_err();
    let elapsed = t0.elapsed();

    let detached_pid = wait_for_pid_file(&pid_file, Duration::from_secs(2));
    let _ = kill_process_group(detached_pid, true);
    let _ = wait_until_dead(detached_pid, Duration::from_secs(2));

    assert!(
        matches!(err, InvokeError::Failed(ref f) if f.reason.contains("timed out after 1s")),
        "expected timeout failure, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "supervisor hung waiting on setsid() grandchild pipes ({elapsed:?})"
    );
}

#[test]
fn e3_03_hook_env_hygiene_scrubs_shell_and_root_vars_and_aligns_roots() {
    use std::process::Command;

    let tmp = TempTestDir::new("e3-03-env");
    let evil_script = tmp.path().join("evil_bash_env.sh");
    let pwn_marker = tmp.path().join("pwned");
    fs::write(
        &evil_script,
        format!("touch '{}'; echo HIJACKED\n", pwn_marker.display()),
    )
    .unwrap();

    let ctx = HookContext::with_cwd_and_sudo(
        "weave",
        Path::new("/mnt/target"),
        Path::new("/mnt/cfg"),
        Path::new("/"),
        None,
    );

    // 1. Unconditional shell scrub blocks BASH_ENV execution on real /bin/bash
    //    and aligns ROOT / PORTAGE_CONFIGROOT with HookContext.
    let mut cmd = Command::new("/bin/bash");
    cmd.args([
        "-c",
        "printf '%s|%s|%s|%s|%s|%s|%s' \
         \"${BASH_ENV:-<unset>}\" \"${ENV:-<unset>}\" \"${CDPATH:-<unset>}\" \
         \"${SHELLOPTS:-<unset>}\" \"${BASHOPTS:-<unset>}\" \"$ROOT\" \"$PORTAGE_CONFIGROOT\"",
    ])
    .env("BASH_ENV", &evil_script)
    .env("ENV", &evil_script)
    .env("CDPATH", "/tmp")
    .env("IFS", ":")
    .env("SHELLOPTS", "xtrace")
    .env("BASHOPTS", "extdebug")
    .env("ROOT", "/wrong-root")
    .env("PORTAGE_CONFIGROOT", "/wrong-cfg");
    sanitize_hook_cmd_env(&mut cmd, &ctx, false);
    let out = cmd.output().unwrap();
    assert!(out.status.success());
    assert!(!pwn_marker.exists(), "BASH_ENV executed inside hook bash!");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = stdout.split('|').collect();
    assert_eq!(parts[0], "<unset>", "BASH_ENV leaked: {stdout}");
    assert_eq!(parts[1], "<unset>", "ENV leaked: {stdout}");
    assert_eq!(parts[2], "<unset>", "CDPATH leaked: {stdout}");
    assert_eq!(parts[5], "/mnt/target", "ROOT misaligned: {stdout}");
    assert_eq!(
        parts[6], "/mnt/cfg",
        "PORTAGE_CONFIGROOT misaligned: {stdout}"
    );

    // 2. When effective_root == true, all `LD_*` dynamic-linker keys plus
    //    glibc and interpreter preload/injection vars are scrubbed cleanly
    //    while preserving unrelated env vars (`PATH`/`HOME`/custom).
    let root_vars = [
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_ORIGIN_PATH",
        "LD_DEBUG_OUTPUT",
        "LD_DYNAMIC_WEAK",
        "LD_PROFILE_OUTPUT",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "PYTHONINSPECT",
        "PYTHONBREAKPOINT",
        "PERL5OPT",
        "PERL5LIB",
        "PERLLIB",
        "PERL5DB",
        "RUBYOPT",
        "RUBYLIB",
        "NODE_OPTIONS",
        "GCONV_PATH",
        "LOCPATH",
        "NLSPATH",
        "MALLOC_TRACE",
    ];
    let mut root_cmd = Command::new("/bin/sh");
    let script = format!(
        "{}; printf '%s\\n' \"${{MORTIS_TEST_KEEP:-<unset>}}\"",
        root_vars
            .iter()
            .map(|v| format!("printf '%s\\n' \"${{{v}:-<unset>}}\""))
            .collect::<Vec<_>>()
            .join("; ")
    );
    root_cmd.args(["-c", &script]);
    for v in root_vars {
        root_cmd.env(v, "poisoned");
    }
    root_cmd.env("BASH_FUNC_evil%%", "() { echo pwn; }");
    root_cmd.env("MORTIS_TEST_KEEP", "preserved");
    sanitize_hook_cmd_env(&mut root_cmd, &ctx, true);
    let root_out = root_cmd.output().unwrap();
    assert!(root_out.status.success());
    let lines: Vec<&str> = std::str::from_utf8(&root_out.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines.len(), root_vars.len() + 1, "stdout={lines:?}");
    for (var, val) in root_vars.iter().zip(lines.iter()) {
        assert_eq!(
            *val, "<unset>",
            "sanitize_hook_cmd_env(root=true) failed to scrub {var}"
        );
    }
    assert_eq!(lines[root_vars.len()], "preserved");

    // 3. When effective_root == false, BASH_FUNC_* is still scrubbed while
    //    unprivileged LD_* / PYTHONUSERBASE are left intact.
    let mut nonroot_cmd = Command::new("/bin/sh");
    nonroot_cmd
        .args([
            "-c",
            "printf '%s|%s|' \"${LD_ORIGIN_PATH:-<unset>}\" \"${PYTHONUSERBASE:-<unset>}\"; env | grep -c '^BASH_FUNC_' || true",
        ])
        .env("LD_ORIGIN_PATH", "/custom/lib")
        .env("PYTHONUSERBASE", "/custom/py")
        .env("BASH_FUNC_evil%%", "() { echo pwn; }");
    sanitize_hook_cmd_env(&mut nonroot_cmd, &ctx, false);
    let nonroot_out = nonroot_cmd.output().unwrap();
    assert!(nonroot_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&nonroot_out.stdout).trim(),
        "/custom/lib|/custom/py|0"
    );
}
