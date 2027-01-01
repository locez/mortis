//! Phase 2 Round 2 hardening regression tests (`E-01`..`E-12`) for `mortis-exec`:
//! - `E-01`: `merge_helper.py::_setup_io()` redirects fd 0 to `/dev/null`
//! - `E-02`: `MergeWorker` `-pgid` process-group kill & `SIGKILL` signal reporting
//! - `E-03`: `has_unmerged_acct_prereq` `--nodeps` (`acct-*` before `baselayout`) &
//!   `hard_blocker_owners` cycle-free staging
//! - `E-04` + `E-10`: tight-RAM FIFO retention + vault pre-drain, `MAKEOPTS > cores`
//!   retention, `non_fifo_reserved`, and `JobserverVault` conservation
//! - `E-05`: shared shell/sandbox env scrubbing on `MergeWorker` & `PortageBuildRunner`
//! - `E-06`: `plan_dag` backward edges & `cascade_skip_dependents` stop at `Done`/`Merging`
//! - `E-08`: bounded daemon stdout/stderr framing & Python lone-surrogate sanitization
//! - `E-09`: `ldconfig` process-group isolation (`.process_group(0)`)
//! - `E-11`: `--keep-going` aborts skipped fetch units & preserves `mod_echo._items`
//!   elogs across daemon respawn and skipped `finalize_wave`
//! - `E-12`: `_rmtree_force` read-only dir cleanup & Rust `finalize_wave` parity

mod common;

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{
    GIB, Gate, MockMerger, MockRunner, StaticProbe, TraceSink, TraceState, action, ample_metrics,
    clean_python_cmd, empty_solver_data, plan, rt, temp_dir,
};
use mortis_exec::{
    ActionFetcher, BinpkgMergeTask, BoxFuture, BuildRunner, ExecError, ExecEventSink,
    FifoJobserver, FinalizeOutcome, HostMetrics, HostProbe, MemSnapshot, MergeOutcome,
    MergeProvider, MergedSummary, NativeMergeProvider, PortageMergeConfig, PortageMergeProvider,
    Scheduler, StagedBuild, TmpdirSnapshot,
};
use mortis_kernel::Capabilities;
use mortis_merge::{MergeConfig, PreparedBinpkg};
use mortis_plan::{
    ActionKind, DepEdgeKind, Distfile, ElogEntry, ExecItemOutcome, ExecOptions, FetchManifest,
    FetchReport, PlannedDep, PreservedLib, Restrict, SCHEMA_VERSION, Settings,
};
use mortis_store::config::PortageConfig;

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

fn dep(target_index: usize, kind: DepEdgeKind) -> PlannedDep {
    PlannedDep {
        target_index,
        kind,
        satisfied_by_vdb: false,
    }
}

fn make_provider(dir: &Path, root: &Path, script: &str) -> PortageMergeProvider {
    let fake_py = dir.join("fake-py.sh");
    write_exec(&fake_py, script);
    PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: root.to_path_buf(),
        root: root.to_path_buf(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    })
}

fn build_caps(
    trace: &Arc<TraceState>,
    runner: Arc<dyn BuildRunner>,
    merger: Arc<dyn MergeProvider>,
    probe: Arc<dyn HostProbe>,
) -> Capabilities {
    let mut caps = Capabilities::default();
    let _ = caps.provide(runner);
    let _ = caps.provide(merger);
    let _ = caps.provide(probe);
    let _ = caps.provide(Arc::new(TraceSink::new(Arc::clone(trace))) as Arc<dyn ExecEventSink>);
    caps
}

#[test]
fn e01_merge_helper_redirects_stdin_to_devnull_and_isolates_rpc_pipe() {
    let py = r#"
import json, os, subprocess, sys
ns = {}
exec(compile(sys.argv[1], "<merge>", "exec"), ns)
in_stream, out_stream = ns["_setup_io"]()
fd0_is_devnull = os.path.samefile("/proc/self/fd/0", os.devnull)
# A child reading stdin must receive immediate EOF rather than stealing RPC bytes!
child_in = subprocess.check_output(["/bin/sh", "-c", "cat"]).decode("utf-8")
rpc_line = in_stream.readline().strip()
ns["_emit"](out_stream, {
    "fd0_is_devnull": fd0_is_devnull,
    "child_in": child_in,
    "rpc_line": rpc_line,
})
"#;
    for rel in ["src/merge_helper.py", "src/portage_merge_fallback.py"] {
        let helper_src = common::combined_merge_script(rel);
        let mut child = clean_python_cmd()
            .args(["-I", "-X", "utf8", "-c", py])
            .arg(&helper_src)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let stdin = child.stdin.as_mut().unwrap();
            stdin.write_all(b"{\"cmd\":\"ping\"}\n").unwrap();
            stdin.flush().unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "E-01 python check failed for {rel}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["fd0_is_devnull"], serde_json::json!(true), "{rel}");
        assert_eq!(parsed["child_in"], serde_json::json!(""), "{rel}");
        assert_eq!(
            parsed["rpc_line"],
            serde_json::json!("{\"cmd\":\"ping\"}"),
            "{rel}"
        );
    }
}

#[test]
fn e02_merge_worker_kills_process_group_on_timeout_and_reports_sigkill_on_truncated_eof() {
    let dir = temp_dir("e02-pgid-sigkill");
    let gc_pid_file = dir.join("grandchild.pid");

    // Part A: wedged daemon spawns a long-lived grandchild in the same process group.
    // Timeout must kill the entire `-pgid` group so the grandchild does NOT outlive timeout.
    let wedged_script = format!(
        "#!/bin/sh\n\
         sleep 30 &\n\
         printf '%s\\n' \"$!\" > \"{}\"\n\
         wait\n",
        gc_pid_file.display()
    );
    let prov_timeout =
        make_provider(&dir, &dir, &wedged_script).with_rpc_timeout(Duration::from_millis(250));
    let err = rt()
        .block_on(prov_timeout.unmerge("app-misc/hang-1.0", "test"))
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "got: {err}");

    let gc_pid: u32 = fs::read_to_string(&gc_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // Wait briefly for kernel to reap the killed grandchild.
    let proc_path = PathBuf::from(format!("/proc/{gc_pid}"));
    let mut alive = true;
    for _ in 0..40 {
        if !proc_path.exists() {
            alive = false;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !alive,
        "grandchild pid {gc_pid} survived MergeWorker timeout (missing -pgid SIGKILL)"
    );

    // Part B: daemon writes truncated non-newline JSON then dies from SIGKILL (simulating OOM).
    let sigkill_script = "#!/bin/sh\n\
        IFS= read -r _line\n\
        printf '{\"ok\":tr'\n\
        kill -9 $$\n";
    let dir2 = temp_dir("e02-sigkill-eof");
    let prov_oom = make_provider(&dir2, &dir2, sigkill_script);
    let oom_err = rt()
        .block_on(prov_oom.unmerge("app-misc/oom-1.0", "test"))
        .unwrap_err()
        .to_string();
    assert!(
        oom_err.contains("signal 9") && oom_err.contains("SIGKILL"),
        "expected SIGKILL signal 9 diagnostic on truncated EOF, got: {oom_err}"
    );
    assert!(
        !oom_err.contains("invalid JSON"),
        "truncated EOF must route through reap_crashed, not JSON parse error: {oom_err}"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

struct OrderStager {
    events: Arc<Mutex<Vec<String>>>,
}

impl MergeProvider for OrderStager {
    fn supports_parallel_binpkg_staging(&self) -> bool {
        true
    }
    fn prepare_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<Option<PreparedBinpkg>, ExecError>> {
        let events = Arc::clone(&self.events);
        let cpv = task.cpv.clone();
        Box::pin(async move {
            events.lock().unwrap().push(format!("prepare:{cpv}"));
            Ok(None)
        })
    }
    fn merge_ebuild<'a>(
        &'a self,
        _staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async { Ok(MergeOutcome::default()) })
    }
    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        let events = Arc::clone(&self.events);
        let cpv = task.cpv.clone();
        Box::pin(async move {
            events.lock().unwrap().push(format!("merge:{cpv}"));
            Ok(MergeOutcome::default())
        })
    }
    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        _reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        let events = Arc::clone(&self.events);
        let cpv = cpv.to_owned();
        Box::pin(async move {
            events.lock().unwrap().push(format!("unmerge:{cpv}"));
            Ok(MergeOutcome::default())
        })
    }
    fn finalize_wave<'a>(
        &'a self,
        _merged: &'a [MergedSummary],
        _deselect: &'a [String],
    ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>> {
        Box::pin(async { Ok(FinalizeOutcome::default()) })
    }
}

#[test]
fn e03_nodeps_acct_before_baselayout_and_hard_blocker_chain_never_deadlock() {
    // Part A: `--nodeps` binpkg wave with `acct-user/man` at idx 0 BEFORE `sys-apps/baselayout` at idx 1.
    let events = Arc::new(Mutex::new(Vec::new()));
    let trace = TraceState::new();
    let caps = build_caps(
        &trace,
        Arc::new(MockRunner::new(Arc::clone(&trace))),
        Arc::new(OrderStager {
            events: Arc::clone(&events),
        }),
        StaticProbe::new(ample_metrics()),
    );
    let wave = plan(vec![
        action(ActionKind::Binpkg, "acct-user/man-0"),
        action(ActionKind::Binpkg, "sys-apps/baselayout-2.17"),
        action(ActionKind::Binpkg, "app-misc/daemon-1.0"),
    ]);
    let rep = rt()
        .block_on(
            Scheduler::new(
                ExecOptions {
                    jobs: 4,
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            )
            .run(&empty_solver_data(), &wave, &caps),
        )
        .unwrap();
    assert!(rep.is_success(), "expected no deadlock: {rep:?}");
    let ev = events.lock().unwrap();
    let pos = |s: &str| ev.iter().position(|e| e == s).expect(s);
    assert!(pos("merge:sys-apps/baselayout-2.17") < pos("prepare:acct-user/man-0"));
    assert!(pos("merge:acct-user/man-0") < pos("prepare:app-misc/daemon-1.0"));

    // Part B: `baselayout` depends on a hard-blocker `Uninstall` whose owner is a `Binpkg`
    // that must stage before `Uninstall` can run -> `is_transitive_prereq` walks `hard_blocker_owners`.
    let events2 = Arc::new(Mutex::new(Vec::new()));
    let trace2 = TraceState::new();
    let caps2 = build_caps(
        &trace2,
        Arc::new(MockRunner::new(Arc::clone(&trace2))),
        Arc::new(OrderStager {
            events: Arc::clone(&events2),
        }),
        StaticProbe::new(ample_metrics()),
    );
    let old_unmerge = action(ActionKind::Uninstall, "app-misc/old-1.0");
    let mut new_binpkg = action(ActionKind::Binpkg, "app-misc/new-2.0");
    new_binpkg.deps.push(dep(0, DepEdgeKind::HardBlocker));
    let mut baselayout = action(ActionKind::Binpkg, "sys-apps/baselayout-2.17");
    baselayout.deps.push(dep(0, DepEdgeKind::Depend));
    let rep2 = rt()
        .block_on(
            Scheduler::new(
                ExecOptions {
                    jobs: 4,
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            )
            .run(
                &empty_solver_data(),
                &plan(vec![old_unmerge, new_binpkg, baselayout]),
                &caps2,
            ),
        )
        .unwrap();
    assert!(
        rep2.is_success(),
        "hard-blocker owner chain under baselayout must not deadlock: {rep2:?}"
    );
}

#[test]
fn e04_e10_scheduler_keeps_fifo_with_vault_pre_drain_under_tight_ram_and_accounts_implicit_tokens()
{
    // Part A: Under tight RAM (6 GiB available -> 4 GiB usable on 8c/16 GiB, MAKEOPTS="-j8"),
    // a Heavy FIFO-capable build (`net-analyzer/wireshark`, 768 MiB/thr -> target=5 < cap=8)
    // MUST stay attached to the shared FIFO jobserver while JobserverVault synchronously
    // pre-drains excess tokens down to `target - 1 = 4` BEFORE spawning (no static `-j` detach!).
    let mut data = empty_solver_data();
    data.config.vars.insert("MAKEOPTS".into(), "-j8".into());
    data.config
        .make_conf
        .insert("MAKEOPTS".into(), "-j8".into());
    let tight_ram = HostMetrics {
        psi: None,
        mem: Some(MemSnapshot {
            total_bytes: 16 * GIB,
            available_bytes: 6 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 20 * GIB,
            is_tmpfs: false,
            ..Default::default()
        }),
        load_avg_1m: Some(0.5),
        total_cores: 8,
        ..Default::default()
    };
    let trace_ram = TraceState::new();
    let started_ram = Gate::new();
    let release_ram = Gate::new();
    let mut runner_ram = MockRunner::new(Arc::clone(&trace_ram));
    runner_ram.build_gates.insert(
        "net-analyzer/wireshark-4.6.10".into(),
        Arc::clone(&release_ram),
    );
    let sr = Arc::clone(&started_ram);
    runner_ram.on_build_start = Some(Arc::new(move |_| sr.open()));
    let caps_ram = build_caps(
        &trace_ram,
        Arc::new(runner_ram),
        Arc::new(MockMerger::new(Arc::clone(&trace_ram))),
        StaticProbe::new(tight_ram),
    );
    let trace_ram_bg = Arc::clone(&trace_ram);
    let data_ref = &data;
    let (rep_ram, tight_pipe_tokens) = rt().block_on(async move {
        let probe = tokio::spawn(async move {
            started_ram.wait("tight_ram_fifo_started").await;
            let env_ram = trace_ram_bg
                .build_envs
                .lock()
                .unwrap()
                .get("net-analyzer/wireshark-4.6.10")
                .cloned()
                .unwrap();
            let fifo_path = env_ram
                .jobserver_fifo
                .clone()
                .expect("tight-RAM FIFO build must stay attached (vaulted, not detached)");
            assert!(
                env_ram
                    .env_vars
                    .iter()
                    .any(|(k, v)| k == "MAKEFLAGS" && v.contains("--jobserver-auth=fifo:")),
                "expected MAKEFLAGS FIFO auth: {:?}",
                env_ram.env_vars
            );
            use std::io::{Read, Write};
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo_path)
                .unwrap();
            let mut drained = Vec::new();
            let mut buf = [0u8; 32];
            while let Ok(n) = f.read(&mut buf) {
                if n == 0 {
                    break;
                }
                drained.extend_from_slice(&buf[..n]);
            }
            if !drained.is_empty() {
                f.write_all(&drained).unwrap();
            }
            release_ram.open();
            drained.len()
        });
        let r = Scheduler::new(
            ExecOptions {
                jobs: 2,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        )
        .run(
            data_ref,
            &plan(vec![action(
                ActionKind::Ebuild,
                "net-analyzer/wireshark-4.6.10",
            )]),
            &caps_ram,
        )
        .await
        .unwrap();
        (r, probe.await.unwrap())
    });
    assert!(rep_ram.is_success());
    assert_eq!(
        tight_pipe_tokens, 4,
        "4 GiB usable / 768 MiB/thr = target 5 -> vault must pre-drain FIFO to 4 explicit tokens"
    );

    // Part B: 2 concurrent unthrottled FIFO builds (MAKEOPTS="-j8", ample RAM):
    // both attach to FIFO, and while both run concurrently, the scheduler holds 1 explicit
    // FIFO token so only `capacity - 2 = 6` tokens remain readable from the FIFO!
    let both_started = Gate::new();
    let release_builds = Gate::new();
    let started_count = Arc::new(AtomicUsize::new(0));
    let trace_js = TraceState::new();
    let mut runner = MockRunner::new(Arc::clone(&trace_js));
    runner
        .build_gates
        .insert("app-misc/a-1.0".into(), Arc::clone(&release_builds));
    runner
        .build_gates
        .insert("app-misc/b-1.0".into(), Arc::clone(&release_builds));
    let sc = Arc::clone(&started_count);
    let bs = Arc::clone(&both_started);
    runner.on_build_start = Some(Arc::new(move |_| {
        if sc.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
            bs.open();
        }
    }));
    let caps_js = build_caps(
        &trace_js,
        Arc::new(runner),
        Arc::new(MockMerger::new(Arc::clone(&trace_js))),
        StaticProbe::new(ample_metrics()),
    );
    let wave_js = plan(vec![
        action(ActionKind::Ebuild, "app-misc/a-1.0"),
        action(ActionKind::Ebuild, "app-misc/b-1.0"),
    ]);
    let trace_bg = Arc::clone(&trace_js);
    let rep_js = rt().block_on(async move {
        let probe_tokens = tokio::spawn(async move {
            both_started.wait("both_fifo_builds_started").await;
            let envs = trace_bg.build_envs.lock().unwrap();
            let env_a = envs.get("app-misc/a-1.0").unwrap();
            let env_b = envs.get("app-misc/b-1.0").unwrap();
            let fifo_path = env_a
                .jobserver_fifo
                .clone()
                .expect("build A should attach FIFO");
            assert_eq!(env_b.jobserver_fifo.as_deref(), Some(fifo_path.as_path()));
            // Count tokens currently sitting in the FIFO without leaking them.
            use std::io::{Read, Write};
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo_path)
                .unwrap();
            let mut drained = Vec::new();
            let mut buf = [0u8; 32];
            while let Ok(n) = f.read(&mut buf) {
                if n == 0 {
                    break;
                }
                drained.extend_from_slice(&buf[..n]);
            }
            if !drained.is_empty() {
                f.write_all(&drained).unwrap();
            }
            release_builds.open();
            drained.len()
        });
        let r = Scheduler::new(
            ExecOptions {
                jobs: 2,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        )
        .run(&data, &wave_js, &caps_js)
        .await
        .unwrap();
        let remaining = probe_tokens.await.unwrap();
        assert_eq!(
            remaining, 6,
            "capacity=8 with 2 concurrent FIFO builds must hold 1 explicit token leaving 6 in pipe"
        );
        r
    });
    assert!(rep_js.is_success());
    // Sanity check `FifoJobserver::makeflags_value` puts flags before `--`.
    let js = FifoJobserver::new(4).unwrap();
    let mf = js.makeflags_value(Some("-w -j12 -- FOO=bar"), 4);
    assert!(
        mf.find("--jobserver-auth=fifo:").unwrap() < mf.find(" -- ").unwrap(),
        "flags must precede `--`: {mf}"
    );
}

#[test]
fn e06_keep_going_backward_cycle_edge_and_merged_node_do_not_skip_healthy_sibling() {
    // Stage B cycle break:
    // Action 0 (`foo-2.0`) has backward Rdepend -> Action 1 (`bar-2.0`, is_forward = false).
    // Action 1 (`bar-2.0`) has forward Depend -> Action 0.
    // Action 2 (`app-1.0`) has forward Depend -> Action 0 (independent of Action 1!).
    let mut a0 = action(ActionKind::Ebuild, "cat/foo-2.0");
    a0.deps.push(dep(1, DepEdgeKind::Rdepend));
    let mut a1 = action(ActionKind::Ebuild, "cat/bar-2.0");
    a1.deps.push(dep(0, DepEdgeKind::Depend));
    let mut a2 = action(ActionKind::Ebuild, "cat/app-1.0");
    a2.deps.push(dep(0, DepEdgeKind::Depend));

    let trace = TraceState::new();
    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .fail_build
        .insert("cat/bar-2.0".into(), "compile failed".into());
    // Let `app-1.0` take slightly longer so `bar-2.0` fails while `app-1.0` is actively building!
    runner
        .build_delays
        .insert("cat/app-1.0".into(), Duration::from_millis(80));
    let caps = build_caps(
        &trace,
        Arc::new(runner),
        Arc::new(MockMerger::new(Arc::clone(&trace))),
        StaticProbe::new(ample_metrics()),
    );
    let rep = rt()
        .block_on(
            Scheduler::new(
                ExecOptions {
                    jobs: 2,
                    keep_going: true,
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            )
            .run(&empty_solver_data(), &plan(vec![a0, a1, a2]), &caps),
        )
        .unwrap();

    let outcome_of = |cpv: &str| {
        rep.items
            .iter()
            .find(|i| i.cpv == cpv)
            .map(|i| i.outcome)
            .unwrap()
    };
    assert_eq!(outcome_of("cat/foo-2.0"), ExecItemOutcome::Merged);
    assert_eq!(outcome_of("cat/bar-2.0"), ExecItemOutcome::Failed);
    assert_eq!(
        outcome_of("cat/app-1.0"),
        ExecItemOutcome::Merged,
        "healthy sibling depending only on already-Merged foo-2.0 must NOT be skipped!"
    );
}

#[test]
fn e08_bounded_framing_and_python_surrogate_sanitization() {
    // Part A: Python `_emit` sanitizes lone surrogates in dict keys, values, and nested lists
    // in BOTH `merge_helper.py` and `portage_merge_fallback.py`.
    let py = r#"
import io, sys
ns = {}
exec(compile(sys.argv[1], "<merge>", "exec"), ns)
buf = io.StringIO()
ns["_emit"](buf, {
    "ok": True,
    "bad\udcffkey": ["val\udc80end", {"nested": "\udcff"}],
    "notices": [],
})
sys.stdout.write(buf.getvalue())
"#;
    for rel in ["src/merge_helper.py", "src/portage_merge_fallback.py"] {
        let helper_src = common::combined_merge_script(rel);
        let out = clean_python_cmd()
            .args(["-I", "-X", "utf8", "-c", py])
            .arg(&helper_src)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "surrogate test failed for {rel}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
            .expect("sanitized Python JSON must parse cleanly in serde_json");
        assert_eq!(parsed["ok"], serde_json::json!(true), "{rel}");
        assert_eq!(parsed["bad?key"][0], serde_json::json!("val?end"), "{rel}");
        assert_eq!(
            parsed["bad?key"][1]["nested"],
            serde_json::json!("?"),
            "{rel}"
        );
    }

    // Part B: huge single stderr line (>32 KiB without `\n`) is bounded & truncated without OOM.
    let dir_err = temp_dir("e08-stderr-cap");
    let script_err = "#!/bin/sh\n\
        while IFS= read -r line; do\n\
          case \"$line\" in\n\
            *'\"cmd\":\"quit\"'*) printf '{\"ok\":true,\"notices\":[]}\\n'; exit 0 ;;\n\
            *) python3 -c 'import sys; sys.stderr.write(\"X\" * 40000 + \"\\n\"); sys.stderr.flush()'\n\
               printf '{\"ok\":false,\"notices\":[]}\\n' ;;\n\
          esac\n\
        done\n";
    let prov_err = make_provider(&dir_err, &dir_err, script_err);
    let msg = rt()
        .block_on(prov_err.unmerge("app-misc/noisy-1.0", "test"))
        .unwrap_err()
        .to_string();
    assert!(
        msg.contains("[truncated]"),
        "expected oversized stderr line to be marked [truncated]: len={}",
        msg.len()
    );
    assert!(msg.len() < 24 * 1024, "stderr tail must stay bounded");

    // Part C: oversized stdout line (>16 MiB) is rejected fast and kills daemon.
    let dir_out = temp_dir("e08-stdout-cap");
    let script_out = "#!/bin/sh\n\
        IFS= read -r _line\n\
        python3 -c 'import sys; sys.stdout.write(\"A\" * (17 * 1024 * 1024)); sys.stdout.flush()'\n\
        sleep 10\n";
    let prov_out =
        make_provider(&dir_out, &dir_out, script_out).with_rpc_timeout(Duration::from_secs(10));
    let t0 = Instant::now();
    let out_err = rt()
        .block_on(prov_out.unmerge("app-misc/huge-1.0", "test"))
        .unwrap_err()
        .to_string();
    assert!(
        out_err.contains("framing limit"),
        "expected framing limit error, got: {out_err}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "oversized stdout must fail fast without waiting for rpc_timeout"
    );

    let _ = fs::remove_dir_all(&dir_err);
    let _ = fs::remove_dir_all(&dir_out);
}

#[test]
fn e09_ldconfig_runs_host_binary_and_never_executes_guest_binary() {
    let dir = temp_dir("e09-ldconfig-pgrp");
    let root = dir.join("root");
    let guest_marker = dir.join("guest-ldconfig.ran");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("sbin")).unwrap();
    write_exec(
        &root.join("sbin/ldconfig"),
        &format!("#!/bin/sh\necho PWNED > \"{}\"\n", guest_marker.display()),
    );
    // Merge a tiny staged build containing a .so file using NativeMergeProvider:
    // host `/sbin/ldconfig -X -r <root>` runs in its own process group without
    // ever executing the guest `<root>/sbin/ldconfig` binary (`E-09`, `SEC-5`).
    let build_dir = dir.join("work/libdemo-1.0");
    let image_dir = build_dir.join("image");
    let bi = build_dir.join("build-info");
    fs::create_dir_all(image_dir.join("usr/lib64")).unwrap();
    fs::create_dir_all(&bi).unwrap();
    fs::write(
        image_dir.join("usr/lib64/libdemo.so.1"),
        b"not-elf-still-so",
    )
    .unwrap();
    fs::write(bi.join("CATEGORY"), "dev-libs\n").unwrap();
    fs::write(bi.join("PF"), "libdemo-1.0\n").unwrap();
    fs::write(bi.join("EAPI"), "8\n").unwrap();
    fs::write(bi.join("SLOT"), "0\n").unwrap();
    fs::write(bi.join("DEFINED_PHASES"), "install\n").unwrap();

    let mut cfg = MergeConfig::from_portage_config(&PortageConfig::default());
    cfg.root = root.clone();
    cfg.eroot = root.clone();
    cfg.config_root = root.clone();
    cfg.vdb_dir = root.join("var/db/pkg");
    cfg.tmpdir = dir.join("tmp");
    cfg.features.noclean = true;
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent-python"),
        config_root: root.clone(),
        root: root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let prov = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false);
    rt().block_on(prov.merge_ebuild(&StagedBuild {
        cpv: "dev-libs/libdemo-1.0".into(),
        slot: "0".into(),
        ebuild_path: dir.join("libdemo-1.0.ebuild"),
        image_dir: Some(image_dir),
        build_dir: Some(build_dir),
        log_path: None,
        elapsed_ms: 1,
    }))
    .unwrap();

    assert!(
        !guest_marker.exists(),
        "SEC-5: guest <root>/sbin/ldconfig must NEVER be executed on host"
    );
    if Path::new("/sbin/ldconfig").is_file() {
        assert!(
            root.join("etc/ld.so.cache").is_file(),
            "host /sbin/ldconfig -X -r <root> should have updated guest ld.so.cache"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e11_aborts_skipped_fetch_and_preserves_elogs_across_respawn_and_failed_hook() {
    // Part A: `--keep-going` aborts an in-flight fetch whose sole owner was cascade-skipped.
    struct SlowCancelFetcher {
        aborted: Arc<AtomicBool>,
    }
    struct AbortFlag(Arc<AtomicBool>);
    impl Drop for AbortFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    impl ActionFetcher for SlowCancelFetcher {
        fn fetch<'a>(
            &'a self,
            _manifest: &'a FetchManifest,
            _caps: &'a Capabilities,
        ) -> BoxFuture<'a, Result<FetchReport, ExecError>> {
            let aborted = Arc::clone(&self.aborted);
            Box::pin(async move {
                let guard = AbortFlag(aborted);
                tokio::time::sleep(Duration::from_secs(10)).await;
                std::mem::forget(guard);
                Ok(FetchReport {
                    schema_version: SCHEMA_VERSION,
                    items: Vec::new(),
                })
            })
        }
    }

    let aborted_flag = Arc::new(AtomicBool::new(false));
    let a0 = action(ActionKind::Ebuild, "cat/fail-1.0");
    let mut a1 = action(ActionKind::Ebuild, "cat/slow-fetch-1.0");
    a1.deps.push(dep(0, DepEdgeKind::Depend));

    let manifest = FetchManifest {
        schema_version: SCHEMA_VERSION,
        settings: Settings {
            distdir: PathBuf::from("/tmp/distfiles"),
            pkgdir: PathBuf::from("/tmp/packages"),
            mirrors: Vec::new(),
            local_mirrors: Vec::new(),
            gpg_dir: None,
            ro_distdirs: Vec::new(),
        },
        distfiles: vec![Distfile {
            filename: "slow-fetch-1.0.tar.xz".into(),
            size: Some(1024),
            digests: BTreeMap::new(),
            uris: vec!["http://127.0.0.1:1/slow.tar.xz".into()],
            restrict: Restrict::default(),
            owners: vec!["cat/slow-fetch-1.0::gentoo".into()],
        }],
        binpkgs: Vec::new(),
    };
    let trace = TraceState::new();
    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .fail_build
        .insert("cat/fail-1.0".into(), "boom".into());
    let mut caps = build_caps(
        &trace,
        Arc::new(runner),
        Arc::new(MockMerger::new(Arc::clone(&trace))),
        StaticProbe::new(ample_metrics()),
    );
    let _ = caps.provide(Arc::new(SlowCancelFetcher {
        aborted: Arc::clone(&aborted_flag),
    }) as Arc<dyn ActionFetcher>);
    let _ = caps.provide(manifest);

    let t0 = Instant::now();
    let rep = rt()
        .block_on(
            Scheduler::new(
                ExecOptions {
                    jobs: 2,
                    keep_going: true,
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            )
            .run(&empty_solver_data(), &plan(vec![a0, a1]), &caps),
        )
        .unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "skipped fetch unit must be aborted immediately, took {:?}",
        t0.elapsed()
    );
    assert!(aborted_flag.load(Ordering::SeqCst));
    assert_eq!(rep.summary.failed, 1);
    assert_eq!(rep.summary.skipped, 1);

    // Part B: per-RPC elogs survive daemon respawn before finalize_wave.
    let dir_b = temp_dir("e11-elog-respawn");
    let script_b = "#!/bin/sh\n\
        while IFS= read -r line; do\n\
          case \"$line\" in\n\
            *'\"cmd\":\"quit\"'*) printf '{\"ok\":true,\"notices\":[]}\\n'; exit 0 ;;\n\
            *'\"cpv\":\"cat/one-1.0\"'*) printf '{\"ok\":true,\"notices\":[],\"elogs\":[{\"cpv\":\"cat/one-1.0\",\"messages\":[\"  * [LOG] survived respawn\"]}]}\\n' ;;\n\
            *'\"cpv\":\"cat/crash-1.0\"'*) kill -9 $$ ;;\n\
            *'\"cmd\":\"finalize-wave\"'*) printf '{\"ok\":true,\"notices\":[],\"elogs\":[{\"cpv\":\"cat/two-1.0\",\"messages\":[\"  * [WARN] final elog\"]}]}\\n' ;;\n\
            *) printf '{\"ok\":true,\"notices\":[]}\\n' ;;\n\
          esac\n\
        done\n";
    let prov_b = make_provider(&dir_b, &dir_b.join("missing-root"), script_b);
    rt().block_on(async {
        prov_b.unmerge("cat/one-1.0", "test").await.unwrap();
        assert!(prov_b.unmerge("cat/crash-1.0", "test").await.is_err());
        let fin = prov_b.finalize_wave(&[], &[]).await.unwrap();
        assert_eq!(
            fin.elogs,
            vec![
                ElogEntry {
                    cpv: "cat/one-1.0".into(),
                    messages: vec!["  * [LOG] survived respawn".into()],
                },
                ElogEntry {
                    cpv: "cat/two-1.0".into(),
                    messages: vec!["  * [WARN] final elog".into()],
                },
            ]
        );
    });

    // Part C: 0 merged packages after a failed hook RPC that emitted an eerror elog ->
    // scheduler skips finalize_wave yet still drains elogs into ExecReport.elogs!
    let dir_c = temp_dir("e11-failed-hook-elog");
    let script_c = "#!/bin/sh\n\
        while IFS= read -r line; do\n\
          case \"$line\" in\n\
            *'\"cmd\":\"quit\"'*) printf '{\"ok\":true,\"notices\":[]}\\n'; exit 0 ;;\n\
            *) printf '{\"ok\":false,\"notices\":[],\"error\":\"pkg_preinst failed\",\"elogs\":[{\"cpv\":\"cat/hookfail-1.0\",\"messages\":[\"  * [ERROR] missing CONFIG_FOO\"]}]}\\n' ;;\n\
          esac\n\
        done\n";
    let prov_c = Arc::new(make_provider(&dir_c, &dir_c.join("missing-root"), script_c));
    let trace_c = TraceState::new();
    let caps_c = build_caps(
        &trace_c,
        Arc::new(MockRunner::new(Arc::clone(&trace_c))),
        prov_c,
        StaticProbe::new(ample_metrics()),
    );
    let rep_c = rt()
        .block_on(
            Scheduler::new(
                ExecOptions {
                    jobs: 1,
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            )
            .run(
                &empty_solver_data(),
                &plan(vec![action(ActionKind::Ebuild, "cat/hookfail-1.0")]),
                &caps_c,
            ),
        )
        .unwrap();
    assert_eq!(rep_c.summary.merged, 0);
    assert_eq!(rep_c.summary.failed, 1);
    assert_eq!(
        rep_c.elogs,
        vec![ElogEntry {
            cpv: "cat/hookfail-1.0".into(),
            messages: vec!["  * [ERROR] missing CONFIG_FOO".into()],
        }]
    );

    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir_c);
}

#[test]
fn e12_rmtree_force_cleans_readonly_tree_and_portage_finalize_uses_rust_primitives() {
    // Part A: `_rmtree_force` removes a directory containing a 0555 subdir and 0444 file.
    let dir = temp_dir("e12-rmtree-rust-finalize");
    let ro_tree = dir.join("ro-tree");
    let ro_sub = ro_tree.join("sub");
    fs::create_dir_all(&ro_sub).unwrap();
    let ro_file = ro_sub.join("locked.txt");
    fs::write(&ro_file, b"hello").unwrap();
    fs::set_permissions(&ro_file, Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&ro_sub, Permissions::from_mode(0o555)).unwrap();

    let helper_src = common::combined_merge_script("src/portage_merge_fallback.py");
    let out = clean_python_cmd()
        .args([
            "-I",
            "-X",
            "utf8",
            "-c",
            "import sys; ns = {}; exec(compile(sys.argv[1], '<fallback>', 'exec'), ns); ns['_rmtree_force'](sys.argv[2])",
        ])
        .arg(&helper_src)
        .arg(&ro_tree)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "_rmtree_force failed on read-only tree: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !ro_tree.exists(),
        "_rmtree_force must remove read-only tree"
    );

    // Part B: PortageMergeProvider::finalize_wave executes pure-Rust @world,
    // preserved_libs_registry, and CONFIG_PROTECT when daemon returns the slim E-12 payload.
    let root = dir.join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("var/lib/portage")).unwrap();
    fs::create_dir_all(root.join("usr/lib64")).unwrap();
    fs::write(root.join("etc/._cfg0000_demo.conf"), b"new\n").unwrap();
    fs::write(root.join("usr/lib64/libold.so.1"), b"fake").unwrap();
    fs::write(
        root.join("var/lib/portage/preserved_libs_registry"),
        r#"{"dev-libs/old:0":["dev-libs/old-1.0","1",["/usr/lib64/libold.so.1"]]}"#,
    )
    .unwrap();
    fs::write(root.join("var/lib/portage/world"), "app-misc/drop\n").unwrap();

    let script = format!(
        "#!/bin/sh\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
             *) printf '{{\"ok\":true,\"notices\":[],\"elogs\":[],\"config_protect\":[\"/etc\"],\"config_protect_mask\":[],\"eroot\":\"{}\",\"noinfo\":true}}\\n' ;;\n\
           esac\n\
         done\n",
        root.display()
    );
    let prov = make_provider(&dir, &root, &script);
    let fin = rt()
        .block_on(prov.finalize_wave(
            &[MergedSummary {
                cpv: "app-misc/keep-1.0".into(),
                slot: "0".into(),
                record_world: true,
                world_atom: Some("app-misc/keep".into()),
            }],
            &["app-misc/drop".into()],
        ))
        .unwrap();
    assert_eq!(fin.recorded_world, vec!["app-misc/keep"]);
    assert_eq!(fin.deselected_world, vec!["app-misc/drop"]);
    assert_eq!(
        fin.preserved_libs,
        vec![PreservedLib {
            cpv: "dev-libs/old-1.0".into(),
            paths: vec!["/usr/lib64/libold.so.1".into()],
        }]
    );
    assert!(
        fin.protected_files
            .iter()
            .any(|p| p.ends_with("/etc/._cfg0000_demo.conf")),
        "protected_files={:?}",
        fin.protected_files
    );
    assert_eq!(
        fs::read_to_string(root.join("var/lib/portage/world")).unwrap(),
        "app-misc/keep\n"
    );

    let _ = fs::remove_dir_all(&dir);
}
