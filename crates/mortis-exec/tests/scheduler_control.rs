//! Integration tests: `!!` / `!` blockers, `--keep-going`, graceful signal
//! cancellation, PSI + `MEGA` + `package.env` `-j1` admission gating, `--dry-run`,
//! and `@world` / `--oneshot` finalization.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use mortis_exec::{
    AdmissionConfig, HostMetrics, MemSnapshot, PortageBuildRunner, PortageRunnerConfig,
    PsiSnapshot, Scheduler, TmpdirSnapshot, WorldTargets,
};
use mortis_kernel::Capabilities;
use mortis_plan::{
    ActionKind, DepEdgeKind, ExecItemOutcome, ExecOptions, ExecReport, PlannedDep, PreservedLib,
};

use common::{
    GIB, Gate, MockMerger, MockRunner, StaticProbe, TraceState, action, ample_metrics, base_caps,
    empty_solver_data, plan, rt, temp_dir,
};

#[test]
fn hard_blocker_runs_build_then_uninstall_then_merge_and_protects_on_failure() {
    let trace = TraceState::new();
    let old = action(ActionKind::Uninstall, "app-misc/old-1.0");
    let mut new = action(ActionKind::Ebuild, "app-misc/new-2.0");
    new.deps.push(PlannedDep {
        target_index: 0,
        kind: DepEdgeKind::HardBlocker,
        satisfied_by_vdb: false,
    });
    let caps = base_caps(
        &trace,
        MockRunner::new(Arc::clone(&trace)),
        MockMerger::new(Arc::clone(&trace)),
        StaticProbe::new(ample_metrics()),
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(
            &empty_solver_data(),
            &plan(vec![old.clone(), new.clone()]),
            &caps,
        ))
        .unwrap();
    assert!(report.is_success());
    assert_eq!(report.summary.merged, 1);
    assert_eq!(report.summary.unmerged, 1);
    assert!(trace.pos("build_end:app-misc/new-2.0") < trace.pos("unmerge:app-misc/old-1.0"));
    assert!(trace.pos("unmerge:app-misc/old-1.0") < trace.pos("merge_start:app-misc/new-2.0"));
    assert_eq!(
        trace
            .active_builds_seen_during_merge
            .lock()
            .unwrap()
            .get("app-misc/old-1.0"),
        Some(&0)
    );
    // BarrierWaiting/BarrierReleased must stay paired (never emit unpaired release when 0 active).
    let events = trace.events.lock().unwrap();
    let waits = events
        .iter()
        .filter(|e| e.starts_with("barrier_wait:"))
        .count();
    let releases = events
        .iter()
        .filter(|e| e.starts_with("barrier_release:"))
        .count();
    assert_eq!(waits, releases);
    drop(events);

    // Build(new) failure must NEVER uninstall old.
    let trace2 = TraceState::new();
    let mut runner2 = MockRunner::new(Arc::clone(&trace2));
    runner2
        .fail_build
        .insert("app-misc/new-2.0".into(), "compile error".into());
    let caps2 = base_caps(
        &trace2,
        runner2,
        MockMerger::new(Arc::clone(&trace2)),
        StaticProbe::new(ample_metrics()),
    );
    let sched2 = Scheduler::new(
        ExecOptions {
            jobs: 2,
            keep_going: true,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report2 = rt()
        .block_on(sched2.run(&empty_solver_data(), &plan(vec![old, new]), &caps2))
        .unwrap();
    assert!(!report2.is_success());
    assert_eq!(report2.items[0].outcome, ExecItemOutcome::Skipped);
    assert_eq!(report2.items[1].outcome, ExecItemOutcome::Failed);
    assert!(
        !trace2
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("unmerge:"))
    );
}

#[test]
fn soft_blocker_runs_merge_then_uninstall() {
    let trace = TraceState::new();
    let new = action(ActionKind::Ebuild, "app-misc/new-2.0");
    let mut old = action(ActionKind::Uninstall, "app-misc/old-1.0");
    old.deps.push(PlannedDep {
        target_index: 0,
        kind: DepEdgeKind::SoftBlocker,
        satisfied_by_vdb: false,
    });
    let caps = base_caps(
        &trace,
        MockRunner::new(Arc::clone(&trace)),
        MockMerger::new(Arc::clone(&trace)),
        StaticProbe::new(ample_metrics()),
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&empty_solver_data(), &plan(vec![new, old]), &caps))
        .unwrap();
    assert!(report.is_success());
    assert!(trace.pos("merge_end:app-misc/new-2.0") < trace.pos("unmerge:app-misc/old-1.0"));
}

#[test]
fn keep_going_cascades_skips_strictly_to_dependents() {
    let trace = TraceState::new();
    let a = action(ActionKind::Ebuild, "dev-libs/a-1.0");
    let mut b = action(ActionKind::Ebuild, "dev-libs/b-1.0");
    b.deps.push(PlannedDep {
        target_index: 0,
        kind: DepEdgeKind::Depend,
        satisfied_by_vdb: false,
    });
    let mut c = action(ActionKind::Ebuild, "app-misc/c-1.0");
    c.deps.push(PlannedDep {
        target_index: 1,
        kind: DepEdgeKind::Rdepend,
        satisfied_by_vdb: false,
    });
    let d = action(ActionKind::Ebuild, "dev-libs/d-1.0");
    let mut e = action(ActionKind::Ebuild, "app-misc/e-1.0");
    e.deps.push(PlannedDep {
        target_index: 3,
        kind: DepEdgeKind::Depend,
        satisfied_by_vdb: false,
    });

    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .fail_build
        .insert("dev-libs/a-1.0".into(), "boom".into());
    let caps = base_caps(
        &trace,
        runner,
        MockMerger::new(Arc::clone(&trace)),
        StaticProbe::new(ample_metrics()),
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 4,
            keep_going: true,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&empty_solver_data(), &plan(vec![a, b, c, d, e]), &caps))
        .unwrap();
    assert!(!report.is_success());
    assert!(!report.aborted);
    assert_eq!(report.items[0].outcome, ExecItemOutcome::Failed);
    assert_eq!(report.items[1].outcome, ExecItemOutcome::Skipped);
    assert_eq!(report.items[2].outcome, ExecItemOutcome::Skipped);
    assert_eq!(report.items[3].outcome, ExecItemOutcome::Merged);
    assert_eq!(report.items[4].outcome, ExecItemOutcome::Merged);
}

#[test]
fn cancellation_lets_inflight_merge_finish_atomically() {
    let trace = TraceState::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let a = action(ActionKind::Ebuild, "app-misc/a-1.0");
    let b = action(ActionKind::Ebuild, "app-misc/b-1.0");
    let mut c = action(ActionKind::Ebuild, "app-misc/c-1.0");
    c.deps.push(PlannedDep {
        target_index: 1,
        kind: DepEdgeKind::Depend,
        satisfied_by_vdb: false,
    });

    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_delays
        .insert("app-misc/b-1.0".into(), Duration::from_secs(5));
    let mut merger = MockMerger::new(Arc::clone(&trace));
    merger
        .merge_delays
        .insert("app-misc/a-1.0".into(), Duration::from_millis(80));
    merger.finalize_outcome.preserved_libs.push(PreservedLib {
        cpv: "app-misc/a-1.0".into(),
        paths: vec!["/usr/lib64/liba.so.1".into()],
    });
    merger
        .finalize_outcome
        .notices
        .push("ad-hoc abort finalization note".into());
    let cancel_cb = Arc::clone(&cancel);
    merger.on_merge_start = Some(Arc::new(move |cpv| {
        if cpv == "app-misc/a-1.0" {
            cancel_cb.store(true, Ordering::Relaxed);
        }
    }));

    let caps = base_caps(&trace, runner, merger, StaticProbe::new(ample_metrics()));
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..Default::default()
        },
        Arc::clone(&cancel),
    );
    let report = rt()
        .block_on(sched.run(&empty_solver_data(), &plan(vec![a, b, c]), &caps))
        .unwrap();
    assert!(report.aborted);
    assert_eq!(
        report.items[0].outcome,
        ExecItemOutcome::Merged,
        "in-flight merge MUST finish atomically despite cancellation"
    );
    assert_eq!(report.items[2].outcome, ExecItemOutcome::Skipped);
    assert!(
        trace
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "merge_end:app-misc/a-1.0")
    );
    assert!(
        trace
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "finalize_wave")
    );
    assert_eq!(
        report.preserved_libs,
        vec![PreservedLib {
            cpv: "app-misc/a-1.0".into(),
            paths: vec!["/usr/lib64/liba.so.1".into()],
        }],
        "post-wave preserved_libs must be populated on ExecReport even on abort when >=1 merged"
    );
    assert!(
        trace
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e == "notice:ad-hoc abort finalization note"),
        "ad-hoc post-wave notices must still be emitted via ExecEvent::Notice"
    );
}

#[test]
fn psi_mega_and_package_env_j1_caps_are_enforced_in_scheduler() {
    let trace = TraceState::new();
    let probe = StaticProbe::new(HostMetrics {
        psi: Some(PsiSnapshot {
            some_avg10: 12.0,
            ..Default::default()
        }),
        mem: Some(MemSnapshot {
            total_bytes: 32 * GIB,
            available_bytes: 24 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 20 * GIB,
            is_tmpfs: true,
            ..Default::default()
        }),
        load_avg_1m: Some(1.0),
        total_cores: 8,
        ..Default::default()
    });

    let both_active = Gate::new();
    let started = Arc::new(AtomicUsize::new(0));
    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_gates
        .insert("llvm-core/llvm-19.1.0".into(), Arc::clone(&both_active));
    runner
        .build_gates
        .insert("dev-lang/rust-1.85.0".into(), Arc::clone(&both_active));
    let gate_cb = Arc::clone(&both_active);
    runner.on_build_start = Some(Arc::new(move |_| {
        if started.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
            gate_cb.open();
        }
    }));

    let mut data = empty_solver_data();
    data.config.vars.insert("MAKEOPTS".into(), "-j8".into());
    data.config
        .user_package_env
        .push(("app-misc/serial".into(), vec!["single.conf".into()]));
    let mut single = BTreeMap::new();
    single.insert("MAKEOPTS".into(), "-j1".into());
    data.config.env_files.insert("single.conf".into(), single);

    let p = plan(vec![
        action(ActionKind::Ebuild, "llvm-core/llvm-19.1.0"),
        action(ActionKind::Ebuild, "dev-lang/rust-1.85.0"),
        action(ActionKind::Ebuild, "app-misc/serial-1.0"),
    ]);
    let mut caps = base_caps(
        &trace,
        runner,
        MockMerger::new(Arc::clone(&trace)),
        Arc::clone(&probe),
    );
    caps.provide(AdmissionConfig {
        max_jobs: 4,
        ..AdmissionConfig::default()
    })
    .unwrap();

    let probe_bg = Arc::clone(&probe);
    let trace_bg = Arc::clone(&trace);
    let report = rt().block_on(async move {
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                trace_bg.active_builds.load(Ordering::SeqCst),
                1,
                "Gate 1 exempts active.total == 0 while PSI pauses additional parallel builds"
            );
            let mut cool = probe_bg.0.lock().unwrap().clone();
            cool.psi = Some(PsiSnapshot::default());
            probe_bg.set(cool);
        });
        let sched = Scheduler::new(
            ExecOptions {
                jobs: 4,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        let res = sched.run(&data, &p, &caps).await.unwrap();
        handle.await.unwrap();
        res
    });

    assert!(report.is_success());
    assert!(
        trace.pos("build_end:llvm-core/llvm-19.1.0")
            < trace.pos("build_start:dev-lang/rust-1.85.0")
            || trace.pos("build_end:dev-lang/rust-1.85.0")
                < trace.pos("build_start:llvm-core/llvm-19.1.0"),
        "MEGA builds must not run concurrently under 24 GiB tmpfs headroom"
    );
    let envs = trace.build_envs.lock().unwrap();
    let serial_env = &envs["app-misc/serial-1.0"];
    assert_eq!(serial_env.parallel_jobs, 1);
    assert!(serial_env.jobserver_fifo.is_none());
    assert!(
        serial_env
            .env_vars
            .contains(&("NINJAOPTS".into(), "-j1".into()))
    );
}

#[test]
fn dry_run_and_world_targets_work_cleanly() {
    let mut sys_pkg = action(ActionKind::Ebuild, "sys-apps/coreutils-9.5");
    sys_pkg.in_system = true;
    let toolchain = action(ActionKind::Ebuild, "sys-devel/gcc-14.2.0");
    let dep = action(ActionKind::Ebuild, "dev-libs/bar-1.0");
    let mut app = action(ActionKind::Ebuild, "app-misc/foo-1.0");
    app.deps.push(PlannedDep {
        target_index: 2,
        kind: DepEdgeKind::Depend,
        satisfied_by_vdb: false,
    });
    let p = plan(vec![sys_pkg, toolchain, dep, app]);

    let dry_sched = Scheduler::new(
        ExecOptions {
            dry_run: true,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let dry_rep = rt()
        .block_on(dry_sched.run(&empty_solver_data(), &p, &Capabilities::default()))
        .unwrap();
    assert!(dry_rep.dry_run);
    assert_eq!(dry_rep.summary.planned, 4);
    assert!(dry_rep.recorded_world.is_empty());
    assert!(dry_rep.deselected_world.is_empty());
    assert!(dry_rep.items[0].barrier); // in_system
    assert!(dry_rep.items[1].barrier); // toolchain
    assert!(!dry_rep.items[2].barrier); // ordinary lib (no drain barrier!)
    assert!(!dry_rep.items[3].barrier); // leaf

    // Empty wave early return must yield empty recorded_world & deselected_world.
    let empty_sched = Scheduler::new(ExecOptions::default(), Arc::new(AtomicBool::new(false)));
    let empty_rep = rt()
        .block_on(empty_sched.run(
            &empty_solver_data(),
            &plan(vec![]),
            &Capabilities::default(),
        ))
        .unwrap();
    assert!(empty_rep.is_success());
    assert!(empty_rep.recorded_world.is_empty());
    assert!(empty_rep.deselected_world.is_empty());
    let empty_json = serde_json::to_string(&empty_rep).unwrap();
    assert!(!empty_json.contains("recorded_world"));
    assert!(!empty_json.contains("deselected_world"));
    assert_eq!(ExecReport::from_json(&empty_json).unwrap(), empty_rep);

    for oneshot in [false, true] {
        let trace = TraceState::new();
        let mut merger = MockMerger::new(Arc::clone(&trace));
        merger.finalize_outcome.recorded_world = vec!["app-misc/foo".into(), "app-misc/foo".into()];
        let mut caps = base_caps(
            &trace,
            MockRunner::new(Arc::clone(&trace)),
            merger,
            StaticProbe::new(ample_metrics()),
        );
        caps.provide(WorldTargets(vec!["@world".into(), "app-misc/foo".into()]))
            .unwrap();
        let sched = Scheduler::new(
            ExecOptions {
                jobs: 2,
                oneshot,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        let rep = rt()
            .block_on(sched.run(&empty_solver_data(), &p, &caps))
            .unwrap();
        assert!(rep.is_success());
        let fin = trace.finalized.lock().unwrap();
        assert_eq!(fin.len(), 1);
        let foo = fin[0].iter().find(|m| m.cpv == "app-misc/foo-1.0").unwrap();
        let bar = fin[0].iter().find(|m| m.cpv == "dev-libs/bar-1.0").unwrap();
        assert_eq!(foo.record_world, !oneshot);
        assert_eq!(
            foo.world_atom.as_deref(),
            if oneshot { None } else { Some("app-misc/foo") }
        );
        assert!(!bar.record_world);
        assert!(rep.deselected_world.is_empty());
        let json = serde_json::to_string(&rep).unwrap();
        assert!(!json.contains("deselected_world"));
        if oneshot {
            assert!(
                rep.recorded_world.is_empty(),
                "oneshot must always yield empty ExecReport.recorded_world"
            );
            assert!(!json.contains("recorded_world"));
        } else {
            assert_eq!(rep.recorded_world, vec!["app-misc/foo"]);
            assert!(json.contains("\"recorded_world\""));
        }
        assert_eq!(ExecReport::from_json(&json).unwrap(), rep);
    }
}

#[derive(Debug)]
struct PathAwareProbe {
    probed: std::sync::Mutex<Vec<std::path::PathBuf>>,
}

impl mortis_exec::HostProbe for PathAwareProbe {
    fn probe(&self, tmpdir: &std::path::Path) -> HostMetrics {
        self.probed.lock().unwrap().push(tmpdir.to_path_buf());
        let is_tmpfs = tmpdir != std::path::Path::new("/var/tmp/notmpfs");
        HostMetrics {
            psi: Some(PsiSnapshot::default()),
            mem: Some(MemSnapshot {
                total_bytes: 32 * GIB,
                // 24 GiB available:
                // - 1st MEGA on /var/tmp (tmpfs): reserves 8G RAM + 6G tmpfs = 14G; 10G left
                // - 2nd MEGA on /var/tmp/notmpfs (disk): needs 8G RAM + 0G tmpfs + 2G margin = 10G -> ADMITTED!
                //   (Whereas if wrongly probed as tmpfs, it would need 16G and be DENIED!)
                available_bytes: 24 * GIB,
            }),
            tmpdir: Some(TmpdirSnapshot {
                free_bytes: 40 * GIB,
                is_tmpfs,
                ..Default::default()
            }),
            load_avg_1m: Some(1.0),
            total_cores: 8,
            ..Default::default()
        }
    }
}

#[test]
fn package_env_notmpfs_override_probes_disk_tmpdir_for_mega_builds() {
    let trace = TraceState::new();
    let probe = Arc::new(PathAwareProbe {
        probed: std::sync::Mutex::new(Vec::new()),
    });

    let both_active = Gate::new();
    let started = Arc::new(AtomicUsize::new(0));
    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_gates
        .insert("llvm-core/llvm-19.1.0".into(), Arc::clone(&both_active));
    runner
        .build_gates
        .insert("dev-lang/rust-1.85.0".into(), Arc::clone(&both_active));
    let gate_cb = Arc::clone(&both_active);
    runner.on_build_start = Some(Arc::new(move |_| {
        if started.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
            gate_cb.open();
        }
    }));

    let mut data = empty_solver_data();
    data.config
        .vars
        .insert("PORTAGE_TMPDIR".into(), "/var/tmp".into());
    data.config
        .user_package_env
        .push(("dev-lang/rust".into(), vec!["notmpfs.conf".into()]));
    let mut notmpfs = BTreeMap::new();
    notmpfs.insert("PORTAGE_TMPDIR".into(), "/var/tmp/notmpfs".into());
    data.config.env_files.insert("notmpfs.conf".into(), notmpfs);

    let p = plan(vec![
        action(ActionKind::Ebuild, "llvm-core/llvm-19.1.0"),
        action(ActionKind::Ebuild, "dev-lang/rust-1.85.0"),
    ]);

    let mut caps = Capabilities::default();
    caps.provide(Arc::new(runner) as Arc<dyn mortis_exec::BuildRunner>)
        .unwrap();
    caps.provide(
        Arc::new(MockMerger::new(Arc::clone(&trace))) as Arc<dyn mortis_exec::MergeProvider>
    )
    .unwrap();
    caps.provide(Arc::clone(&probe) as Arc<dyn mortis_exec::HostProbe>)
        .unwrap();
    caps.provide(AdmissionConfig {
        max_jobs: 4,
        portage_tmpdir: std::path::PathBuf::from("/var/tmp"),
        ..AdmissionConfig::default()
    })
    .unwrap();

    let sched = Scheduler::new(
        ExecOptions {
            jobs: 4,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt().block_on(sched.run(&data, &p, &caps)).unwrap();
    assert!(report.is_success());

    let probed = probe.probed.lock().unwrap();
    assert!(probed.contains(&std::path::PathBuf::from("/var/tmp")));
    assert!(probed.contains(&std::path::PathBuf::from("/var/tmp/notmpfs")));
    // Because rust uses disk notmpfs (0 tmpfs deduction), both MEGA builds fit in 24 GiB RAM concurrently!
    assert_eq!(
        trace.max_active_builds.load(Ordering::SeqCst),
        2,
        "MEGA on disk notmpfs must not wrongly deduct 6 GiB tmpfs from RAM"
    );
}

#[test]
fn fifo_parallel_builds_do_not_starve_third_job_to_j1() {
    let trace = TraceState::new();
    let probe = StaticProbe::new(HostMetrics {
        psi: Some(PsiSnapshot::default()),
        mem: Some(MemSnapshot {
            total_bytes: 96 * GIB,
            available_bytes: 32 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 40 * GIB,
            is_tmpfs: false,
            ..Default::default()
        }),
        load_avg_1m: Some(1.0),
        total_cores: 32,
        ..Default::default()
    });

    let all_active = Gate::new();
    let started = Arc::new(AtomicUsize::new(0));
    let mut runner = MockRunner::new(Arc::clone(&trace));
    for cpv in [
        "dev-libs/libmspack-1.12",
        "app-crypt/libsecret-0.21.8.2",
        "app-i18n/fcitx-5.1.23",
        "app-i18n/opencc-1.4.2",
    ] {
        runner
            .build_gates
            .insert(cpv.into(), Arc::clone(&all_active));
    }
    let gate_cb = Arc::clone(&all_active);
    runner.on_build_start = Some(Arc::new(move |_| {
        if started.fetch_add(1, Ordering::SeqCst) + 1 == 4 {
            gate_cb.open();
        }
    }));

    let mut data = empty_solver_data();
    data.config
        .vars
        .insert("MAKEOPTS".into(), "--jobs 24 --load-average 28".into());

    let p = plan(vec![
        action(ActionKind::Ebuild, "dev-libs/libmspack-1.12"),
        action(ActionKind::Ebuild, "app-crypt/libsecret-0.21.8.2"),
        action(ActionKind::Ebuild, "app-i18n/fcitx-5.1.23"),
        action(ActionKind::Ebuild, "app-i18n/opencc-1.4.2"),
    ]);
    let mut caps = base_caps(&trace, runner, MockMerger::new(Arc::clone(&trace)), probe);
    caps.provide(AdmissionConfig {
        max_jobs: 4,
        ..AdmissionConfig::default()
    })
    .unwrap();

    let sched = Scheduler::new(
        ExecOptions {
            jobs: 4,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt().block_on(sched.run(&data, &p, &caps)).unwrap();
    assert!(report.is_success());
    assert_eq!(trace.max_active_builds.load(Ordering::SeqCst), 4);

    let envs = trace.build_envs.lock().unwrap();
    for cpv in [
        "dev-libs/libmspack-1.12",
        "app-crypt/libsecret-0.21.8.2",
        "app-i18n/fcitx-5.1.23",
        "app-i18n/opencc-1.4.2",
    ] {
        let env = &envs[cpv];
        assert!(
            env.jobserver_fifo.is_some(),
            "{cpv} must share the FIFO jobserver, not starve to -j1: {env:?}"
        );
        assert!(
            env.parallel_jobs >= 2,
            "{cpv} must not be clamped to -j1: {env:?}"
        );
    }
    let events = trace.events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.starts_with("build_start:app-i18n/fcitx-5.1.23:") && e.ends_with(":js=true")),
        "expected BuildStarted using_jobserver=true for fcitx: {events:?}"
    );
}

fn process_is_alive(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    stat.rsplit_once(") ")
        .and_then(|(_, rest)| rest.chars().next())
        .is_some_and(|state| !matches!(state, 'Z' | 'X' | 'x'))
}

#[test]
fn aborting_ebuild_terminates_entire_process_group_including_grandchildren() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("pgid-cleanup");
    let pid_file = dir.join("grandchild.pid");
    let pid_tmp = dir.join("grandchild.pid.tmp");
    let fake_ebuild = dir.join("fake-ebuild.sh");
    let script = format!(
        "#!/bin/sh\nsleep 60 &\nGC_PID=$!\nprintf '%s\\n' \"$GC_PID\" > \"{}\"\nmv \"{}\" \"{}\"\nwait\n",
        pid_tmp.display(),
        pid_tmp.display(),
        pid_file.display()
    );
    std::fs::write(&fake_ebuild, script).unwrap();
    std::fs::set_permissions(&fake_ebuild, std::fs::Permissions::from_mode(0o755)).unwrap();

    let runner = PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: fake_ebuild,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        portage_tmpdir: dir.join("tmp"),
        log_dir: dir.join("logs"),
        portage_config: None,
    });

    let trace = TraceState::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let mut pkg = action(ActionKind::Ebuild, "app-misc/orphan-test-1.0");
    pkg.ebuild_path = Some(dir.join("orphan-test-1.0.ebuild"));
    let p = plan(vec![pkg]);

    let mut caps = Capabilities::default();
    caps.provide(Arc::new(runner) as Arc<dyn mortis_exec::BuildRunner>)
        .unwrap();
    caps.provide(
        Arc::new(MockMerger::new(Arc::clone(&trace))) as Arc<dyn mortis_exec::MergeProvider>
    )
    .unwrap();
    caps.provide(StaticProbe::new(ample_metrics()) as Arc<dyn mortis_exec::HostProbe>)
        .unwrap();

    let pid_file_bg = pid_file.clone();
    let cancel_bg = Arc::clone(&cancel);
    let (report, grandchild_pid) = rt().block_on(async move {
        let watcher = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(text) = std::fs::read_to_string(&pid_file_bg)
                    && let Ok(gpid) = text.trim().parse::<u32>()
                {
                    assert!(
                        process_is_alive(gpid),
                        "expected spawned grandchild sleep (PID {gpid}) to be running"
                    );
                    cancel_bg.store(true, Ordering::SeqCst);
                    return gpid;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for fake ebuild grandchild PID"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let sched = Scheduler::new(
            ExecOptions {
                jobs: 2,
                ..Default::default()
            },
            Arc::clone(&cancel),
        );
        let rep = sched.run(&empty_solver_data(), &p, &caps).await.unwrap();
        let gpid = watcher.await.unwrap();
        (rep, gpid)
    });

    assert!(report.aborted);

    // Grandchild must be terminated cleanly after Scheduler aborts the build.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while process_is_alive(grandchild_pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let still_alive = process_is_alive(grandchild_pid);
    if still_alive {
        let _ = std::process::Command::new("kill")
            .args(["-9", &grandchild_pid.to_string()])
            .status();
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !still_alive,
        "grandchild PID {grandchild_pid} survived build abort (process-group leak!)"
    );
}

#[test]
fn deferred_gate_does_not_busy_spin_and_post_compile_keeps_tmpfs_reserve() {
    // Blocker #1 + #3 regression: while build 1 holds a 6 GiB tmpfs mount in
    // `BuildPhaseKind::Install` (post-compile) and build 2 is deferred on tmpfs
    // free space (7 GiB free < 6 GiB active + 6 GiB cand + 0.5 GiB margin),
    // the scheduler MUST NOT busy-spin AND MUST keep build 1's tmpfs reserve!
    #[derive(Debug)]
    struct CountingProbe(std::sync::atomic::AtomicUsize, HostMetrics);
    impl mortis_exec::HostProbe for CountingProbe {
        fn probe(&self, _: &std::path::Path) -> HostMetrics {
            self.0.fetch_add(1, Ordering::Relaxed);
            self.1.clone()
        }
    }
    let trace = TraceState::new();
    let started = Gate::new();
    let release = Gate::new();
    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_gates
        .insert("llvm-core/llvm-19.1.0".into(), Arc::clone(&release));
    let st_bg = Arc::clone(&started);
    runner.on_build_start = Some(Arc::new(move |_| st_bg.open()));
    let metrics = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 48 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 7 * GIB,
            used_bytes: 0,
            dev_id: 9,
            is_tmpfs: true,
        }),
        total_cores: 16,
        ..Default::default()
    };
    let probe = Arc::new(CountingProbe(
        std::sync::atomic::AtomicUsize::new(0),
        metrics,
    ));
    struct InstallPhaseRunner(MockRunner);
    impl mortis_exec::BuildRunner for InstallPhaseRunner {
        fn pretend<'a>(
            &'a self,
            t: &'a mortis_exec::BuildTask,
        ) -> mortis_exec::BoxFuture<'a, Result<(), mortis_exec::ExecError>> {
            self.0.pretend(t)
        }
        fn build<'a>(
            &'a self,
            t: &'a mortis_exec::BuildTask,
            o: &'a mortis_exec::BuildEnv,
            s: Option<Arc<dyn mortis_exec::ExecEventSink>>,
            rt_h: Arc<mortis_exec::BuildRuntimeHandle>,
            c: tokio::sync::watch::Receiver<bool>,
        ) -> mortis_exec::BoxFuture<'a, Result<mortis_exec::StagedBuild, mortis_exec::ExecError>>
        {
            rt_h.set_phase(mortis_exec::BuildPhaseKind::Install);
            self.0.build(t, o, s, rt_h, c)
        }
        fn clean<'a>(
            &'a self,
            t: &'a mortis_exec::BuildTask,
        ) -> mortis_exec::BoxFuture<'a, Result<(), mortis_exec::ExecError>> {
            self.0.clean(t)
        }
    }
    let mut caps = Capabilities::default();
    caps.provide(Arc::new(InstallPhaseRunner(runner)) as Arc<dyn mortis_exec::BuildRunner>)
        .unwrap();
    caps.provide(
        Arc::new(MockMerger::new(Arc::clone(&trace))) as Arc<dyn mortis_exec::MergeProvider>
    )
    .unwrap();
    caps.provide(Arc::clone(&probe) as Arc<dyn mortis_exec::HostProbe>)
        .unwrap();
    let p = plan(vec![
        action(ActionKind::Ebuild, "llvm-core/llvm-19.1.0"),
        action(ActionKind::Ebuild, "dev-lang/rust-1.99.0"),
    ]);
    let data = empty_solver_data();
    let (rep, mid_probes, mid_builds) = rt().block_on(async {
        let probe_bg = Arc::clone(&probe);
        let trace_bg = Arc::clone(&trace);
        let rel_bg = Arc::clone(&release);
        let driver = tokio::spawn(async move {
            started.wait("first_mega_started").await;
            tokio::time::sleep(Duration::from_millis(620)).await;
            let calls = probe_bg.0.load(Ordering::Relaxed);
            let active = trace_bg.active_builds.load(Ordering::SeqCst);
            rel_bg.open();
            (calls, active)
        });
        let rep = Scheduler::new(
            ExecOptions {
                jobs: 2,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        )
        .run(&data, &p, &caps)
        .await
        .unwrap();
        let (calls, active) = driver.await.unwrap();
        (rep, calls, active)
    });
    assert!(rep.is_success());
    assert_eq!(mid_builds, 1, "2nd MEGA must stay deferred on tmpfs space");
    assert!(
        mid_probes <= 15,
        "deferred gate busy-spun: {mid_probes} HostProbe::probe calls in 620ms"
    );
}

#[test]
fn graceful_cancel_clears_forced_sigkill_on_clean_exit_and_kills_term_ignoring_orphan() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("mortis-cancel-r2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run_case = |name: &str, body: &str| -> bool {
        let script = dir.join(name);
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let runner = mortis_exec::PortageBuildRunner::new(mortis_exec::PortageRunnerConfig {
            ebuild_bin: script,
            config_root: dir.join("cfg"),
            root: dir.join("root"),
            portage_tmpdir: dir.join("tmp"),
            log_dir: dir.join("logs"),
            portage_config: None,
        });
        let task = mortis_exec::BuildTask {
            cpv: format!("app-misc/{name}-1.0"),
            slot: "0".into(),
            ebuild_path: dir.join(format!("{name}.ebuild")),
            ..mortis_exec::BuildTask::default()
        };
        let runtime = Arc::new(mortis_exec::BuildRuntimeHandle::default());
        rt().block_on(async {
            let (tx, rx) = tokio::sync::watch::channel(false);
            let bg = Arc::clone(&runtime);
            let trig = tokio::spawn(async move {
                for _ in 0..80 {
                    if bg.root_pid().is_some() {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        let _ = tx.send(true);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            let res = mortis_exec::BuildRunner::build(
                &runner,
                &task,
                &mortis_exec::BuildEnv::default(),
                None,
                Arc::clone(&runtime),
                rx,
            )
            .await;
            trig.await.unwrap();
            assert!(res.is_err());
        });
        runtime.forced_sigkill()
    };
    // Clean SIGTERM exit (parent + child exit cleanly) must NOT flag forced_sigkill.
    assert!(
        !run_case("clean", "#!/bin/sh\nsleep 30 &\nwait\n"),
        "clean SIGTERM exit should not mark forced_sigkill"
    );
    // Parent exits cleanly on TERM while grandchild ignores TERM -> must escalate to SIGKILL pre-reap!
    assert!(
        run_case(
            "orphan",
            "#!/bin/sh\n(trap '' TERM; sleep 30) &\ntrap 'exit 0' TERM\nwhile :; do sleep 1; done\n",
        ),
        "TERM-ignoring orphan grandchild must trigger forced_sigkill before reap"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
