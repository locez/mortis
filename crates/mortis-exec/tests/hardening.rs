//! Hardening integration tests covering Stage 2 P0 & P1 audit fixes:
//! - `acct-user/*` / `acct-group/*` speculative binpkg staging deferral
//! - `barrier_waiting` clearing on `--keep-going` cascade skip
//! - Task panic non-hang across fetch, build, and merge tasks
//! - `run_pretend_batch` immediate Ctrl-C cancellation
//! - `FEATURES=buildpkg` / `buildsyspkg` `ebuild` `package` phase invocation
//! - `SANDBOX_WRITE` preservation across `make.conf` / `package.env` + FIFO
//! - Pure-Rust `$PKGDIR/Packages` registration verified with Portage `pkgdir-index-trusted`
//! - `INFOPATH` extra info dir regeneration & `etc/csh.env` `needs_initial_env_update`
//! - `merge_helper.py` `CONFIG_PROTECT_MASK` + 4-digit `._cfgNNNN_` + daemon RPC timeout/cancel

mod common;

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mortis_exec::admission::{HostProbe, sandbox_write_for_pkg};
use mortis_exec::{
    ActionFetcher, BinpkgMergeTask, BoxFuture, BuildEnv, BuildRunner, BuildTask, ExecError,
    ExecEventSink, FinalizeOutcome, MergeOutcome, MergeProvider, MergedSummary,
    NativeMergeProvider, PortageBuildRunner, PortageMergeConfig, PortageMergeProvider,
    PortageRunnerConfig, Scheduler, StagedBuild,
};
use mortis_kernel::Capabilities;
use mortis_plan::{
    ActionKind, DepEdgeKind, Distfile, ExecItemOutcome, ExecOptions, FetchManifest, FetchReport,
    Restrict, SCHEMA_VERSION, Settings,
};
use mortis_store::config::PortageConfig;
use mortis_store::packages::parse_packages;

use common::gpkg::{
    DEMO_INFO_FILE, PkgItem, build_gpkg, dep, local_binpkg_entry, make_caps,
    make_no_python_native_provider, mock_finalize_provider, run_one_binpkg,
    solver_data_with_binpkgs,
};
use common::{
    Gate, MockMerger, MockRunner, StaticProbe, TraceSink, TraceState, action, ample_metrics,
    base_caps, clean_python_cmd, empty_solver_data, has_python_portage, plan, rt, temp_dir,
};

fn custom_caps<R, M>(trace: &Arc<TraceState>, runner: R, merger: M) -> Capabilities
where
    R: BuildRunner + 'static,
    M: MergeProvider + 'static,
{
    let mut caps = Capabilities::default();
    caps.provide(Arc::new(runner) as Arc<dyn BuildRunner>)
        .unwrap();
    caps.provide(Arc::new(merger) as Arc<dyn MergeProvider>)
        .unwrap();
    caps.provide(Arc::new(TraceSink::new(Arc::clone(trace))) as Arc<dyn ExecEventSink>)
        .unwrap();
    caps.provide(StaticProbe::new(ample_metrics()) as Arc<dyn HostProbe>)
        .unwrap();
    caps
}

struct RecordingStager {
    events: Arc<Mutex<Vec<String>>>,
    hold_commit: Option<(String, Arc<Gate>)>,
    on_commit_start: Option<(String, Arc<Gate>)>,
}

impl MergeProvider for RecordingStager {
    fn supports_parallel_binpkg_staging(&self) -> bool {
        true
    }

    fn prepare_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<Option<mortis_merge::PreparedBinpkg>, ExecError>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("prepare:{}", task.cpv));
            Ok(None)
        })
    }

    fn merge_ebuild<'a>(
        &'a self,
        staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("merge:{}", staged.cpv));
            Ok(MergeOutcome::default())
        })
    }

    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("merge_start:{}", task.cpv));
            if let Some((cpv, gate)) = &self.on_commit_start
                && cpv == &task.cpv
            {
                gate.open();
            }
            if let Some((cpv, gate)) = &self.hold_commit
                && cpv == &task.cpv
            {
                gate.wait("hold_commit").await;
            }
            self.events
                .lock()
                .unwrap()
                .push(format!("merge_end:{}", task.cpv));
            Ok(MergeOutcome::default())
        })
    }

    fn unmerge<'a>(
        &'a self,
        _cpv: &'a str,
        _reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async { Ok(MergeOutcome::default()) })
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
fn speculative_binpkg_staging_defers_until_acct_prereqs_merge() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let grp_started = Gate::new();
    let release_grp = Gate::new();

    let merger = Arc::new(RecordingStager {
        events: Arc::clone(&events),
        hold_commit: Some(("acct-group/daemon-0".into(), Arc::clone(&release_grp))),
        on_commit_start: Some(("acct-group/daemon-0".into(), Arc::clone(&grp_started))),
    });

    let a0 = action(ActionKind::Binpkg, "acct-group/daemon-0");
    let mut a1 = action(ActionKind::Binpkg, "acct-user/daemon-0");
    a1.deps.push(dep(0, DepEdgeKind::Rdepend));
    let mut a2 = action(ActionKind::Binpkg, "app-misc/daemon-1.0");
    a2.deps.push(dep(1, DepEdgeKind::Rdepend));
    let a3 = action(ActionKind::Binpkg, "app-misc/unrelated-1.0");

    let trace = TraceState::new();
    let caps = make_caps(
        &trace,
        merger,
        StaticProbe::new(ample_metrics()),
        Vec::new(),
        Vec::new(),
    );

    let events_bg = Arc::clone(&events);
    let report = rt().block_on(async move {
        let ctrl = tokio::spawn(async move {
            grp_started.wait("grp_started").await;
            // Give scheduler ticks for speculative lookahead staging while
            // `acct-group/daemon-0` is mid-merge.
            tokio::time::sleep(Duration::from_millis(80)).await;
            let snap = events_bg.lock().unwrap().clone();
            assert!(
                snap.iter().any(|e| e == "prepare:app-misc/unrelated-1.0"),
                "unrelated binpkg should still pre-stage speculatively: {snap:?}"
            );
            assert!(
                !snap.iter().any(|e| e == "prepare:acct-user/daemon-0"),
                "acct-user must NOT pre-stage before acct-group merges: {snap:?}"
            );
            assert!(
                !snap.iter().any(|e| e == "prepare:app-misc/daemon-1.0"),
                "daemon must NOT pre-stage before transitive acct-* prereqs merge: {snap:?}"
            );
            release_grp.open();
        });
        let sched = Scheduler::new(
            ExecOptions {
                jobs: 4,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        let rep = sched
            .run(&empty_solver_data(), &plan(vec![a0, a1, a2, a3]), &caps)
            .await
            .unwrap();
        ctrl.await.unwrap();
        rep
    });

    assert!(report.is_success());
    let ev = events.lock().unwrap();
    let pos = |needle: &str| ev.iter().position(|e| e == needle).expect(needle);
    assert!(pos("merge_end:acct-group/daemon-0") < pos("prepare:acct-user/daemon-0"));
    assert!(pos("merge_end:acct-user/daemon-0") < pos("prepare:app-misc/daemon-1.0"));
}

#[test]
fn barrier_waiting_cleared_when_keep_going_cascades_skip_to_barrier_node() {
    let trace = TraceState::new();
    let mut runner = MockRunner::new(Arc::clone(&trace));
    let fail_broken = Gate::new();
    let broken_started = Gate::new();
    runner
        .build_gates
        .insert("dev-libs/broken-1.0".into(), Arc::clone(&fail_broken));
    runner
        .build_gates
        .insert("app-misc/new-2.0".into(), Arc::clone(&broken_started));
    runner
        .fail_build
        .insert("dev-libs/broken-1.0".into(), "boom".into());
    let broken_cb = Arc::clone(&broken_started);
    runner.on_build_start = Some(Arc::new(move |cpv| {
        if cpv == "dev-libs/broken-1.0" {
            broken_cb.open();
        }
    }));

    // Forward-DAG scenario where a `barrier_waiting` target is cascade-skipped
    // under `--keep-going`:
    // Node 0: `dev-libs/broken-1.0` (builds slowly, then fails).
    // Node 1: `app-misc/old-1.0` (HardBlocker Uninstall -> barrier=true;
    //         owner Node 2 finishes building after Node 0 starts, so Node 1
    //         becomes merge-ready and enters `barrier_waiting = Some(1)` while
    //         Node 0 is still building).
    // Node 2: `app-misc/new-2.0` (Ebuild with HardBlocker -> Node 1 AND
    //         forward Rdepend -> Node 0; Rdepend doesn't block build, so Node 2
    //         builds while Node 0 is active, then when Node 0 fails, cascade
    //         skips Node 2 and its hard-blocker Uninstall Node 1!).
    // Node 3: unrelated binpkg; Node 4 builds after Node 3 merges (proving
    //         clearing `barrier_waiting` unblocks subsequent builds).
    let n0 = action(ActionKind::Ebuild, "dev-libs/broken-1.0");
    let n1 = action(ActionKind::Uninstall, "app-misc/old-1.0");
    let mut n2 = action(ActionKind::Ebuild, "app-misc/new-2.0");
    n2.deps.push(dep(0, DepEdgeKind::Rdepend));
    n2.deps.push(dep(1, DepEdgeKind::HardBlocker));
    let n3 = action(ActionKind::Binpkg, "app-misc/prep-1.0");
    let mut n4 = action(ActionKind::Ebuild, "app-misc/after-barrier-1.0");
    n4.deps.push(dep(3, DepEdgeKind::Bdepend));

    let caps = base_caps(
        &trace,
        runner,
        MockMerger::new(Arc::clone(&trace)),
        StaticProbe::new(ample_metrics()),
    );
    let trace_bg = Arc::clone(&trace);
    let report = rt().block_on(async move {
        let ctrl = tokio::spawn(async move {
            broken_started.wait("broken_started").await;
            // Wait until hard-blocker uninstall enters `barrier_wait:app-misc/old-1.0`.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while !trace_bg
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.starts_with("barrier_wait:app-misc/old-1.0:"))
            {
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            fail_broken.open();
        });
        let sched = Scheduler::new(
            ExecOptions {
                jobs: 4,
                keep_going: true,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        let rep = tokio::time::timeout(
            Duration::from_secs(5),
            sched.run(&empty_solver_data(), &plan(vec![n0, n1, n2, n3, n4]), &caps),
        )
        .await
        .expect("scheduler must NOT deadlock on skipped barrier_waiting")
        .unwrap();
        ctrl.await.unwrap();
        rep
    });

    assert!(!report.aborted);
    assert_eq!(report.items[0].outcome, ExecItemOutcome::Failed);
    assert_eq!(report.items[1].outcome, ExecItemOutcome::Skipped);
    assert_eq!(report.items[2].outcome, ExecItemOutcome::Skipped);
    assert_eq!(report.items[3].outcome, ExecItemOutcome::Merged);
    assert_eq!(report.items[4].outcome, ExecItemOutcome::Merged);
}

struct PanickingFetcher;
impl ActionFetcher for PanickingFetcher {
    fn fetch<'a>(
        &'a self,
        manifest: &'a FetchManifest,
        _caps: &'a Capabilities,
    ) -> BoxFuture<'a, Result<FetchReport, ExecError>> {
        let should_panic = manifest
            .distfiles
            .iter()
            .any(|d| d.filename == "panic.tar.xz");
        Box::pin(async move {
            if should_panic {
                panic!("simulated fetch panic");
            }
            Ok(FetchReport {
                schema_version: SCHEMA_VERSION,
                items: Vec::new(),
            })
        })
    }
}

struct PanickingRunner;
impl BuildRunner for PanickingRunner {
    fn pretend<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async { Ok(()) })
    }

    fn build<'a>(
        &'a self,
        task: &'a BuildTask,
        _opts: &'a BuildEnv,
        _sink: Option<Arc<dyn ExecEventSink>>,
        _runtime: Arc<mortis_exec::BuildRuntimeHandle>,
        _cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
        let cpv = task.cpv.clone();
        let slot = task.slot.clone();
        let ebuild_path = task.ebuild_path.clone();
        Box::pin(async move {
            if cpv.contains("panic") {
                panic!("simulated build panic");
            }
            Ok(StagedBuild {
                cpv,
                slot,
                ebuild_path,
                image_dir: None,
                build_dir: None,
                log_path: None,
                elapsed_ms: 1,
            })
        })
    }

    fn clean<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async { Ok(()) })
    }
}

struct PanickingMerger;
impl MergeProvider for PanickingMerger {
    fn merge_ebuild<'a>(
        &'a self,
        staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        let cpv = staged.cpv.clone();
        Box::pin(async move {
            if cpv.contains("panic") {
                panic!("simulated merge panic");
            }
            Ok(MergeOutcome::default())
        })
    }

    fn merge_binpkg<'a>(
        &'a self,
        _task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async { Ok(MergeOutcome::default()) })
    }

    fn unmerge<'a>(
        &'a self,
        _cpv: &'a str,
        _reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async { Ok(MergeOutcome::default()) })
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
fn scheduler_never_hangs_when_fetch_build_or_merge_task_panics() {
    let runtime = rt();
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            keep_going: true,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );

    // 1. Fetch task panic
    {
        let trace = TraceState::new();
        let mut caps = base_caps(
            &trace,
            MockRunner::new(Arc::clone(&trace)),
            MockMerger::new(Arc::clone(&trace)),
            StaticProbe::new(ample_metrics()),
        );
        caps.provide(Arc::new(PanickingFetcher) as Arc<dyn ActionFetcher>)
            .unwrap();
        let manifest = FetchManifest {
            schema_version: SCHEMA_VERSION,
            settings: Settings {
                distdir: PathBuf::from("/tmp/dist"),
                pkgdir: PathBuf::from("/tmp/pkg"),
                mirrors: Vec::new(),
                local_mirrors: Vec::new(),
                gpg_dir: None,
                ro_distdirs: Vec::new(),
            },
            distfiles: vec![Distfile {
                filename: "panic.tar.xz".into(),
                size: Some(10),
                digests: BTreeMap::new(),
                uris: Vec::new(),
                restrict: Restrict::default(),
                owners: vec!["app-misc/panic-fetch-1.0".into()],
            }],
            binpkgs: Vec::new(),
        };
        caps.provide(manifest).unwrap();
        let p = plan(vec![
            action(ActionKind::Ebuild, "app-misc/panic-fetch-1.0"),
            action(ActionKind::Ebuild, "app-misc/ok-1.0"),
        ]);
        let rep = runtime
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(3),
                    sched.run(&empty_solver_data(), &p, &caps),
                )
                .await
            })
            .expect("fetch panic must not hang")
            .unwrap();
        assert_eq!(rep.items[0].outcome, ExecItemOutcome::Failed);
        assert_eq!(rep.items[1].outcome, ExecItemOutcome::Merged);
    }

    // 2. Build task panic
    {
        let trace = TraceState::new();
        let caps = custom_caps(&trace, PanickingRunner, MockMerger::new(Arc::clone(&trace)));
        let p = plan(vec![
            action(ActionKind::Ebuild, "app-misc/panic-build-1.0"),
            action(ActionKind::Ebuild, "app-misc/ok-1.0"),
        ]);
        let rep = runtime
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(3),
                    sched.run(&empty_solver_data(), &p, &caps),
                )
                .await
            })
            .expect("build panic must not hang")
            .unwrap();
        assert_eq!(rep.items[0].outcome, ExecItemOutcome::Failed);
        assert_eq!(rep.items[1].outcome, ExecItemOutcome::Merged);
    }

    // 3. Merge task panic
    {
        let trace = TraceState::new();
        let caps = custom_caps(&trace, MockRunner::new(Arc::clone(&trace)), PanickingMerger);
        let p = plan(vec![
            action(ActionKind::Ebuild, "app-misc/panic-merge-1.0"),
            action(ActionKind::Ebuild, "app-misc/ok-1.0"),
        ]);
        let rep = runtime
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(3),
                    sched.run(&empty_solver_data(), &p, &caps),
                )
                .await
            })
            .expect("merge panic must not hang")
            .unwrap();
        assert_eq!(rep.items[0].outcome, ExecItemOutcome::Failed);
        assert_eq!(rep.items[1].outcome, ExecItemOutcome::Merged);
    }
}

struct BlockingPretendRunner(Arc<Gate>);
impl BuildRunner for BlockingPretendRunner {
    fn pretend<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        let gate = Arc::clone(&self.0);
        Box::pin(async move {
            gate.open();
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        })
    }

    fn build<'a>(
        &'a self,
        _task: &'a BuildTask,
        _opts: &'a BuildEnv,
        _sink: Option<Arc<dyn ExecEventSink>>,
        _runtime: Arc<mortis_exec::BuildRuntimeHandle>,
        _cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
        Box::pin(async { unreachable!("cancelled during pretend") })
    }

    fn clean<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn run_pretend_batch_reacts_immediately_to_cancel_signal() {
    let started = Gate::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let trace = TraceState::new();
    let caps = custom_caps(
        &trace,
        BlockingPretendRunner(Arc::clone(&started)),
        MockMerger::new(Arc::clone(&trace)),
    );
    let mut act = action(ActionKind::Ebuild, "app-misc/slow-pretend-1.0");
    act.defined_phases = vec!["pretend".into(), "install".into()];

    let cancel_bg = Arc::clone(&cancel);
    let t0 = Instant::now();
    let rep = rt().block_on(async move {
        let trigger = tokio::spawn(async move {
            started.wait("pretend_started").await;
            cancel_bg.store(true, Ordering::Relaxed);
        });
        let sched = Scheduler::new(ExecOptions::default(), cancel);
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            sched.run(&empty_solver_data(), &plan(vec![act]), &caps),
        )
        .await
        .expect("run_pretend_batch must abort promptly on cancel")
        .unwrap();
        trigger.await.unwrap();
        res
    });

    assert!(rep.aborted);
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "cancel took too long: {:?}",
        t0.elapsed()
    );
    assert_eq!(rep.items[0].outcome, ExecItemOutcome::Skipped);
}

#[test]
fn buildpkg_and_buildsyspkg_invoke_package_phase_and_sandbox_write_preserved() {
    let dir = temp_dir("buildpkg-sandbox");
    let args_file = dir.join("args.txt");
    let fake_ebuild = dir.join("fake-ebuild.sh");
    fs::write(
        &fake_ebuild,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
            args_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_ebuild, Permissions::from_mode(0o755)).unwrap();

    let mut cfg = PortageConfig::default();
    cfg.features.insert("buildsyspkg".into());
    cfg.vars
        .insert("SANDBOX_WRITE".into(), "/dev/shm:/opt/ccache".into());
    cfg.user_package_env
        .push(("sys-apps/coreutils".into(), vec!["extra.conf".into()]));
    cfg.env_files.insert(
        "extra.conf".into(),
        BTreeMap::from([(
            "SANDBOX_WRITE".into(),
            "${SANDBOX_WRITE}:/var/cache/custom".into(),
        )]),
    );

    let merged_sb = sandbox_write_for_pkg(
        &cfg,
        "sys-apps/coreutils-9.5",
        "0",
        Some("gentoo"),
        Some("/dev/null:/dev/shm"),
    )
    .unwrap();
    assert_eq!(
        merged_sb,
        "/dev/null:/dev/shm:/opt/ccache:/var/cache/custom"
    );

    let runner = PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: fake_ebuild,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        portage_tmpdir: dir.join("tmp"),
        log_dir: dir.join("logs"),
        portage_config: Some(cfg),
    });
    let mut task = BuildTask {
        cpv: "sys-apps/coreutils-9.5".into(),
        slot: "0".into(),
        ebuild_path: dir.join("coreutils-9.5.ebuild"),
        repo: Some("gentoo".into()),
        defined_phases: vec!["install".into()],
        in_system: true,
        ..BuildTask::default()
    };
    let runtime = rt();
    runtime
        .block_on(runner.build(
            &task,
            &BuildEnv::default(),
            None,
            Arc::new(mortis_exec::BuildRuntimeHandle::default()),
            tokio::sync::watch::channel(false).1,
        ))
        .unwrap();
    task.in_system = false;
    runtime
        .block_on(runner.build(
            &task,
            &BuildEnv::default(),
            None,
            Arc::new(mortis_exec::BuildRuntimeHandle::default()),
            tokio::sync::watch::channel(false).1,
        ))
        .unwrap();

    let lines: Vec<String> = fs::read_to_string(&args_file)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(lines[0].ends_with("install package"), "got: {}", lines[0]);
    assert!(lines[1].ends_with("install"), "got: {}", lines[1]);
    assert!(!lines[1].contains("package"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_merge_registers_pkgdir_binpkg_for_portage_pkgdir_index_trusted() {
    let dir = temp_dir("native-pkgdir-inject");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgdir = dir.join("packages");
    fs::create_dir_all(root.join("etc/env.d")).unwrap();
    fs::write(root.join("etc/profile.env"), b"# ok\n").unwrap();
    fs::write(root.join("etc/csh.env"), b"# ok\n").unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    let pkg_path = build_gpkg(
        &pkgdir.join("app-misc/demo/demo-1.0-1.gpkg.tar"),
        "app-misc/demo-1.0",
        "0",
        &[],
        &[PkgItem::File(
            "usr/bin/demo",
            0o755,
            b"#!/bin/sh\necho hi\n",
        )],
    );
    assert!(!pkgdir.join("Packages").exists());

    let mut cfg = PortageConfig {
        root: root.clone(),
        config_root: root.clone(),
        pkgdir: pkgdir.clone(),
        ..Default::default()
    };
    cfg.vars
        .insert("PORTAGE_TMPDIR".into(), tmpdir.display().to_string());
    cfg.vars
        .insert("CHOST".into(), "x86_64-pc-linux-gnu".into());
    cfg.features.insert("binpkg-docompress".into());
    cfg.features.insert("binpkg-dostrip".into());
    cfg.features.insert("pkgdir-index-trusted".into());

    let provider = NativeMergeProvider::from_config(&cfg, None);
    let runtime = rt();
    let task = BinpkgMergeTask {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        pkg_path: pkg_path.clone(),
        build_id: Some(1),
        repo: Some("gentoo".into()),
        binhost: None,
    };
    let prepared = runtime
        .block_on(provider.prepare_binpkg(&task))
        .unwrap()
        .expect("should prepare gpkg");
    runtime
        .block_on(provider.commit_prepared_binpkg(&task, prepared))
        .unwrap();

    let index_path = pkgdir.join("Packages");
    assert!(
        index_path.is_file(),
        "NativeMergeProvider must create $PKGDIR/Packages"
    );
    let parsed = parse_packages(&fs::read_to_string(&index_path).unwrap()).unwrap();
    assert_eq!(parsed.packages.len(), 1);
    assert_eq!(
        parsed.packages[0].get("CPV").map(String::as_str),
        Some("app-misc/demo-1.0")
    );
    assert_eq!(
        parsed.packages[0].get("PATH").map(String::as_str),
        Some("app-misc/demo/demo-1.0-1.gpkg.tar")
    );

    if has_python_portage() {
        let out = clean_python_cmd()
            .arg("-c")
            .arg(
                "import sys, portage, portage.dbapi.bintree; \
                 s = portage.config(local_config=False, env={'PKGDIR': sys.argv[1], 'FEATURES': 'pkgdir-index-trusted'}); \
                 bt = portage.dbapi.bintree.binarytree(pkgdir=sys.argv[1], settings=s); \
                 bt.populate(); \
                 cpvs = list(bt.dbapi.cpv_all()); \
                 assert any(str(c) == 'app-misc/demo-1.0' for c in cpvs), cpvs; \
                 print('OK', cpvs)",
            )
            .arg(&pkgdir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "Portage pkgdir-index-trusted failed to recognize registered binpkg: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_csh_env_triggers_initial_env_update_and_infopath_updates_extra_dirs() {
    let dir = temp_dir("csh-env-infopath");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgs = dir.join("pkgs");
    fs::create_dir_all(root.join("etc/env.d")).unwrap();
    fs::write(
        root.join("etc/profile.env"),
        b"# only profile.env, csh.env missing!\n",
    )
    .unwrap();
    let p_plain = build_gpkg(
        &pkgs.join("app-misc/plain-1.0.gpkg.tar"),
        "app-misc/plain-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/plain", 0o755, b"ok\n")],
    );

    let (provider, daemon_log) = mock_finalize_provider(&dir, &root, &tmpdir, "app-misc/plain");
    let data = solver_data_with_binpkgs(
        &root,
        &tmpdir,
        vec![local_binpkg_entry("app-misc/plain-1.0", "0", p_plain)],
    );
    let runtime = rt();
    run_one_binpkg(
        &runtime,
        &data,
        provider,
        "app-misc/plain-1.0",
        "app-misc/plain",
    );
    let daemon_log_txt = fs::read_to_string(&daemon_log).unwrap();
    assert!(
        daemon_log_txt.contains("\"cmd\":\"env-update\"")
            && daemon_log_txt.contains("\"finalize\":true"),
        "missing etc/csh.env must trigger initial env-update via native bridge daemon: {daemon_log_txt}"
    );
    assert!(root.join("etc/csh.env").is_file());

    // Extra INFOPATH dir (e.g. gcc-data) gets its GNU info `dir` regenerated!
    if Path::new("/usr/bin/install-info").exists() {
        let extra_info_rel = "/usr/share/gcc-data/x86_64-pc-linux-gnu/14/info";
        fs::write(
            root.join("etc/profile.env"),
            format!("export INFOPATH='/usr/share/info:{extra_info_rel}'\n"),
        )
        .unwrap();
        let extra_pkg = build_gpkg(
            &pkgs.join("sys-devel/gccinfo-1.0.gpkg.tar"),
            "sys-devel/gccinfo-1.0",
            "0",
            &[],
            &[
                PkgItem::File("usr/share/info/demo.info", 0o644, DEMO_INFO_FILE),
                PkgItem::File(
                    "usr/share/gcc-data/x86_64-pc-linux-gnu/14/info/gccdemo.info",
                    0o644,
                    DEMO_INFO_FILE,
                ),
            ],
        );
        let provider2 = make_no_python_native_provider(&root, &root, &tmpdir);
        let data2 = solver_data_with_binpkgs(
            &root,
            &tmpdir,
            vec![local_binpkg_entry("sys-devel/gccinfo-1.0", "0", extra_pkg)],
        );
        run_one_binpkg(
            &runtime,
            &data2,
            provider2,
            "sys-devel/gccinfo-1.0",
            "sys-devel/gccinfo",
        );
        assert!(
            root.join("usr/share/gcc-data/x86_64-pc-linux-gnu/14/info/dir")
                .is_file(),
            "INFOPATH extra directory must have GNU info dir regenerated"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn portage_merge_provider_handles_rpc_timeout_and_midflight_cancellation_without_desync() {
    let dir = temp_dir("daemon-timeout-cancel");
    let pid_log = dir.join("pids.log");
    let fake_py = dir.join("fake-py.sh");
    // Responds immediately with `seq` for `fast`, sleeps 2s for `slow`.
    let script = format!(
        "#!/bin/sh\n\
         echo \"$$\" >> \"{}\"\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
             *'slow'*) sleep 2; printf '{{\"ok\":true,\"notices\":[\"STALE_SLOW\"]}}\\n' ;;\n\
             *) printf '{{\"ok\":true,\"notices\":[\"FRESH_OK\"]}}\\n' ;;\n\
           esac\n\
         done\n",
        pid_log.display()
    );
    fs::write(&fake_py, script).unwrap();
    fs::set_permissions(&fake_py, Permissions::from_mode(0o755)).unwrap();

    let provider = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.clone(),
        root: dir.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    })
    .with_rpc_timeout(Duration::from_millis(180));

    let runtime = rt();
    // 1. Timeout kills wedged daemon cleanly and subsequent RPC respawns fresh daemon.
    let err = runtime
        .block_on(provider.unmerge("app-misc/slow-1.0", "test"))
        .unwrap_err();
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err}"
    );
    let ok1 = runtime
        .block_on(provider.unmerge("app-misc/fast-1.0", "test"))
        .unwrap();
    assert_eq!(ok1.notices, vec!["FRESH_OK"]);

    // 2. Dropping/cancelling an in-flight RPC future poisons & kills that daemon so
    //    the next RPC respawns cleanly instead of reading the stale response line.
    let provider_bg = provider.clone();
    runtime.block_on(async move {
        let _ = tokio::time::timeout(
            Duration::from_millis(60),
            provider_bg.unmerge("app-misc/slow-2.0", "cancel"),
        )
        .await;
        let ok2 = provider_bg
            .unmerge("app-misc/fast-2.0", "after-cancel")
            .await
            .unwrap();
        assert_eq!(
            ok2.notices,
            vec!["FRESH_OK"],
            "cancelled RPC must never desync stdout"
        );
    });

    let pids: Vec<String> = fs::read_to_string(&pid_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(
        pids.len() >= 3,
        "expected fresh daemon respawn after timeout and cancel, pids={pids:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn portage_finalize_honors_config_protect_mask_and_4digit_cfg_check() {
    let dir = temp_dir("py-cfg-mask");
    fs::create_dir_all(dir.join("etc/env.d/keep")).unwrap();
    fs::write(dir.join("etc/._cfg0000_foo.conf"), b"a").unwrap();
    fs::write(dir.join("etc/._cfgABCD_bad.conf"), b"b").unwrap();
    fs::write(dir.join("etc/env.d/._cfg0000_masked.conf"), b"c").unwrap();
    fs::write(dir.join("etc/env.d/keep/._cfg0001_reprot.conf"), b"d").unwrap();

    let fake_py = dir.join("fake-py.sh");
    let script = format!(
        "#!/bin/sh\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
             *) printf '{{\"ok\":true,\"notices\":[],\"eroot\":\"{}\",\"noinfo\":true,\"config_protect\":[\"/etc/env.d/keep\",\"/etc\"],\"config_protect_mask\":[\"/etc/env.d\"]}}\\n' ;;\n\
           esac\n\
         done\n",
        dir.display()
    );
    fs::write(&fake_py, script).unwrap();
    fs::set_permissions(&fake_py, Permissions::from_mode(0o755)).unwrap();

    let provider = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.clone(),
        root: dir.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let found = rt()
        .block_on(provider.finalize_wave(&[], &[]))
        .unwrap()
        .protected_files;
    assert_eq!(found.len(), 2, "found={found:?}");
    assert!(found.iter().any(|p| p.ends_with("etc/._cfg0000_foo.conf")));
    assert!(
        found
            .iter()
            .any(|p| p.ends_with("etc/env.d/keep/._cfg0001_reprot.conf"))
    );
    assert!(!found.iter().any(|p| p.contains("._cfgABCD_")));
    assert!(!found.iter().any(|p| p.contains("masked.conf")));

    let _ = fs::remove_dir_all(&dir);
}
