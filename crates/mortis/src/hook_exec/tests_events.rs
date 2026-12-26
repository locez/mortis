//! Unit tests for `pre-resolve`, `post-weave`, `post-prune`, and `post-deselect`
//! event orchestration (`events.rs`).

use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use mortis_plan::{
    ActionKind, ExecItemOutcome, ExecItemReport, ExecReport, ExecSummary, HookEvent, HookOnError,
    SCHEMA_VERSION,
};
use mortis_store::hooks::{HookDiscovery, auto_stamp_path};

use crate::args::Output;
use crate::output::ColorChoice;

use super::HookContext;
use super::events::{
    HookRunError, PostPrunePayload, PostWeavePayload, emit_pre_hook_abort_to, finish_post_hooks_to,
    run_post_deselect, run_post_event_with, run_post_prune, run_post_weave, run_pre_resolve_with,
};
use super::runner::{CancelSignal, CancelSource, ExecLimits, InvokeError, invoke_hook_bytes};
use super::tests_support::{PLAIN, TempTestDir, make_manifest, wait_for_pid_file, wait_until_dead};

#[test]
fn pre_resolve_watch_fast_path_auto_stamp_and_cold_start_recovery() {
    let tmp = TempTestDir::new("watch-fast");
    let watched = tmp.path().join("watched.conf");
    fs::write(&watched, "v1\n").unwrap();
    let count_file = tmp.path().join("runs.txt");
    let script = tmp.write_script(
        "counter.py",
        r#"#!/usr/bin/env python3
import json, sys
json.loads(sys.stdin.read())
with open(sys.argv[1], "a") as f:
    f.write("run\n")
print(json.dumps({"ok": True, "changed": False}))
"#,
    );
    let mut hook = make_manifest(
        "watched-hook",
        vec![HookEvent::PreResolve],
        vec![
            script.display().to_string(),
            count_file.display().to_string(),
        ],
        10,
        None,
    );
    hook.watch = vec![watched];

    let discovery = HookDiscovery {
        hooks: vec![hook],
        warnings: Vec::new(),
    };
    let ctx =
        HookContext::with_cwd_and_sudo("resolve", Path::new("/"), tmp.path(), Path::new("/"), None);
    let stamp = auto_stamp_path(tmp.path(), "watched-hook");

    let mut err_buf = Vec::new();
    let r1 = run_pre_resolve_with(
        &discovery,
        &ctx,
        true,
        &["@world".into()],
        true,
        PLAIN,
        &mut err_buf,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
    .unwrap();
    assert_eq!(r1.executed, 1);
    assert!(!stamp.exists());

    let r2 = run_pre_resolve_with(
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
    assert_eq!(r2.executed, 1);
    assert!(stamp.exists());

    let r3 = run_pre_resolve_with(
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
    assert_eq!(r3.executed, 0);
    assert_eq!(r3.skipped_clean, 1);

    let r4 = run_pre_resolve_with(
        &discovery,
        &ctx,
        false,
        &["@world".into()],
        false,
        PLAIN,
        &mut err_buf,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
    .unwrap();
    assert_eq!(r4.executed, 1);
    assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 3);
}

#[test]
fn post_hooks_continue_after_abort_and_respect_json_ndjson_purity() {
    let tmp = TempTestDir::new("post-multi");
    let order_log = tmp.path().join("order.log");

    let h1_script = tmp.write_script(
        "h1.py",
        r#"#!/usr/bin/env python3
import json, sys
with open(sys.argv[1], "a") as f: f.write("10-first\n")
print(json.dumps({"ok": False, "message": "first boom"}))
"#,
    );
    let h2_script = tmp.write_script(
        "h2.py",
        r#"#!/usr/bin/env python3
import sys
with open(sys.argv[1], "a") as f: f.write("20-second\n")
sys.stderr.write("second warn stderr\n")
sys.exit(2)
"#,
    );
    let h3_script = tmp.write_script(
        "h3.py",
        r#"#!/usr/bin/env python3
import json, sys
req = json.loads(sys.stdin.read())
with open(sys.argv[1], "a") as f:
    f.write(f"30-third:{req['event']}:{','.join(req.get('recorded_world', []))}\n")
print(json.dumps({"ok": True}))
"#,
    );

    let discovery = HookDiscovery {
        hooks: vec![
            make_manifest(
                "first",
                vec![HookEvent::PostWeave],
                vec![
                    h1_script.display().to_string(),
                    order_log.display().to_string(),
                ],
                10,
                Some(HookOnError::Abort),
            ),
            make_manifest(
                "second",
                vec![HookEvent::PostWeave],
                vec![
                    h2_script.display().to_string(),
                    order_log.display().to_string(),
                ],
                10,
                Some(HookOnError::Warn),
            ),
            make_manifest(
                "third",
                vec![HookEvent::PostWeave],
                vec![
                    h3_script.display().to_string(),
                    order_log.display().to_string(),
                ],
                10,
                Some(HookOnError::Warn),
            ),
        ],
        warnings: Vec::new(),
    };

    let report = ExecReport {
        schema_version: SCHEMA_VERSION,
        dry_run: false,
        items: vec![
            ExecItemReport {
                kind: ActionKind::Ebuild,
                cpv: "app-misc/alpha-1.0".into(),
                slot: "0".into(),
                outcome: ExecItemOutcome::Merged,
                barrier: false,
                log_path: None,
                elapsed_ms: 10,
                build_elapsed_ms: None,
                message: None,
            },
            ExecItemReport {
                kind: ActionKind::Uninstall,
                cpv: "app-misc/old-1.0".into(),
                slot: "0".into(),
                outcome: ExecItemOutcome::Unmerged,
                barrier: false,
                log_path: None,
                elapsed_ms: 5,
                build_elapsed_ms: None,
                message: None,
            },
        ],
        summary: ExecSummary {
            merged: 1,
            unmerged: 1,
            ..Default::default()
        },
        aborted: false,
        elogs: Vec::new(),
        protected_files: Vec::new(),
        preserved_libs: Vec::new(),
        world_notices: Vec::new(),
        recorded_world: vec!["app-misc/alpha".into()],
        deselected_world: vec!["app-misc/old".into()],
    };

    let weave_payload =
        PostWeavePayload::from_report(&report, false, vec!["app-misc/alpha".into()]);
    assert_eq!(weave_payload.merged, ["app-misc/alpha-1.0"]);
    assert_eq!(weave_payload.unmerged, ["app-misc/old-1.0"]);
    assert_eq!(weave_payload.recorded_world, ["app-misc/alpha"]);
    assert!(
        PostWeavePayload::from_report(&report, true, vec!["app-misc/alpha".into()])
            .recorded_world
            .is_empty()
    );
    let prune_payload = PostPrunePayload::from_report(&report, vec!["app-misc/old".into()]);
    assert_eq!(prune_payload.deselected, ["app-misc/old"]);

    let ctx =
        HookContext::with_cwd_and_sudo("weave", Path::new("/"), tmp.path(), Path::new("/"), None);
    let payload_bytes = serde_json::to_vec(&mortis_plan::PostWeaveRequest {
        schema_version: mortis_plan::HOOK_SCHEMA_VERSION,
        event: HookEvent::PostWeave,
        command: ctx.command.clone(),
        root: ctx.root_str(),
        config_root: ctx.config_root_str(),
        sudo_user: None,
        oneshot: weave_payload.oneshot,
        aborted: weave_payload.aborted,
        explicit_targets: weave_payload.explicit_targets.clone(),
        recorded_world: weave_payload.recorded_world.clone(),
        merged: weave_payload.merged.clone(),
        unmerged: weave_payload.unmerged.clone(),
        failed: weave_payload.failed.clone(),
    })
    .unwrap();

    let mut err_buf = Vec::new();
    let outcome = run_post_event_with(
        &discovery,
        HookEvent::PostWeave,
        &ctx,
        payload_bytes,
        PLAIN,
        &mut err_buf,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
    .unwrap();
    assert_eq!(outcome.executed, 3);
    assert!(outcome.has_abort());
    assert_eq!(outcome.failures.len(), 2);

    let lines: Vec<String> = fs::read_to_string(&order_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines,
        [
            "10-first",
            "20-second",
            "30-third:post-weave:app-misc/alpha"
        ]
    );

    let mut json_stdout = Vec::new();
    assert_eq!(
        finish_post_hooks_to(&outcome, Output::Json, 0, &mut json_stdout),
        1
    );
    assert!(json_stdout.is_empty());

    let mut ndjson_stdout = Vec::new();
    assert_eq!(
        finish_post_hooks_to(&outcome, Output::Ndjson, 0, &mut ndjson_stdout),
        1
    );
    let ev: serde_json::Value =
        serde_json::from_str(String::from_utf8(ndjson_stdout).unwrap().trim()).unwrap();
    assert_eq!(ev["event"], "hook_error");
    assert_eq!(ev["hook"], "first");
    assert_eq!(ev["message"], "first boom");

    let mut pre_json = Vec::new();
    emit_pre_hook_abort_to(Output::Json, "gate", "drift", &mut pre_json);
    let pj: serde_json::Value = serde_json::from_slice(&pre_json).unwrap();
    assert_eq!(pj["error"]["message"], "hook 'gate': drift");

    let mut pre_nd = Vec::new();
    emit_pre_hook_abort_to(Output::Ndjson, "gate", "drift", &mut pre_nd);
    let pn: serde_json::Value = serde_json::from_slice(&pre_nd).unwrap();
    assert_eq!(pn["event"], "hook_error");

    let empty = HookDiscovery::default();
    assert_eq!(
        run_post_weave(&empty, &ctx, &weave_payload, ColorChoice::Never)
            .unwrap()
            .executed,
        0
    );
    assert_eq!(
        run_post_prune(&empty, &ctx, &prune_payload, ColorChoice::Never)
            .unwrap()
            .executed,
        0
    );
    assert_eq!(
        run_post_deselect(&empty, &ctx, &["app-misc/alpha".into()], ColorChoice::Never)
            .unwrap()
            .executed,
        0
    );
}

#[test]
fn post_hooks_stop_immediately_on_external_cancel_and_reject_invalid_json_stdout() {
    let tmp = TempTestDir::new("post-cancel-json");
    let pid_file = tmp.path().join("post_gpid.pid");
    let second_marker = tmp.path().join("second_ran");
    let sleeper = tmp.write_script(
        "sleeper.py",
        r#"#!/usr/bin/env python3
import subprocess, sys, time
p = subprocess.Popen(["sleep", "30"])
with open(sys.argv[1], "w") as f: f.write(str(p.pid))
time.sleep(30)
"#,
    );
    let second = tmp.write_script(
        "second.py",
        r#"#!/usr/bin/env python3
import json, sys
with open(sys.argv[1], "w") as f: f.write("ran")
print(json.dumps({"ok": True}))
"#,
    );

    let discovery = HookDiscovery {
        hooks: vec![
            make_manifest(
                "first-sleep",
                vec![HookEvent::PostPrune],
                vec![
                    sleeper.display().to_string(),
                    pid_file.display().to_string(),
                ],
                30,
                Some(HookOnError::Warn),
            ),
            make_manifest(
                "second-should-not-run",
                vec![HookEvent::PostPrune],
                vec![
                    second.display().to_string(),
                    second_marker.display().to_string(),
                ],
                10,
                Some(HookOnError::Warn),
            ),
        ],
        warnings: Vec::new(),
    };
    let ctx =
        HookContext::with_cwd_and_sudo("prune", Path::new("/"), tmp.path(), Path::new("/"), None);

    let (tx, rx) = mpsc::channel();
    let pid_watch = pid_file.clone();
    let trigger = thread::spawn(move || {
        let gpid = wait_for_pid_file(&pid_watch, Duration::from_secs(5));
        let _ = tx.send(CancelSignal::SigInt);
        gpid
    });
    let mut rx_opt = Some(rx);
    let mut err_buf = Vec::new();
    let err = run_post_event_with(
        &discovery,
        HookEvent::PostPrune,
        &ctx,
        b"{}".to_vec(),
        PLAIN,
        &mut err_buf,
        ExecLimits {
            kill_grace: Duration::from_millis(300),
            ..ExecLimits::DEFAULT
        },
        || CancelSource::Channel(rx_opt.take().expect("first hook only")),
    )
    .unwrap_err();
    let gpid = trigger.join().unwrap();
    assert_eq!(
        err,
        HookRunError::Cancelled {
            signal: CancelSignal::SigInt,
            exit_code: 130
        }
    );
    assert!(!second_marker.exists());
    assert!(wait_until_dead(gpid, Duration::from_secs(3)));

    for (tag, body, expect_substr) in [
        ("empty", "#!/bin/sh\nexit 0\n", "invalid JSON"),
        (
            "trailing",
            "#!/bin/sh\nprintf '{\"ok\":true} garbage'\n",
            "invalid JSON",
        ),
        (
            "badutf8",
            "#!/bin/sh\nprintf '\\377\\376'\n",
            "not valid UTF-8",
        ),
    ] {
        let script = tmp.write_script(&format!("{tag}.sh"), body);
        let hook = make_manifest(
            tag,
            vec![HookEvent::PreResolve],
            vec![script.display().to_string()],
            10,
            None,
        );
        let err = invoke_hook_bytes(
            &hook,
            HookEvent::PreResolve,
            &ctx,
            b"{}".to_vec(),
            ExecLimits::DEFAULT,
            CancelSource::OsSignals,
        )
        .unwrap_err();
        assert!(
            matches!(err, InvokeError::Failed(ref f) if f.reason.contains(expect_substr)),
            "tag={tag} err={err:?}"
        );
    }
}
