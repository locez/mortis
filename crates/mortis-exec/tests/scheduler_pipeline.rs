//! Integration tests: pipelined fetch→build→merge overlap, upfront `pkg_pretend`,
//! `BDEPEND`/`DEPEND` and binpkg `IDEPEND` barriers, and `merge-wait` drain barrier.

mod common;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use mortis_exec::{EmergeLog, Scheduler};
use mortis_plan::{
    ActionKind, Binpkg, DepEdgeKind, Distfile, ExecItemOutcome, ExecOptions, FetchManifest,
    PlannedDep, Restrict, SCHEMA_VERSION, Settings, SignaturePolicy,
};

use common::{
    Gate, MockMerger, MockRoute, MockRunner, StaticProbe, TraceSink, TraceState, action,
    ample_metrics, base_caps, base_caps_with_sink, digests_of, empty_solver_data, plan, rt,
    spawn_mock_http, temp_dir,
};

#[test]
fn pipelined_fetch_overlaps_with_build_and_merge() {
    let dir = temp_dir("pipeline");
    let trace = TraceState::new();
    let fast_bytes = b"fast-distfile-content".to_vec();
    let slow_bytes = b"slow-distfile-content".to_vec();

    // Deterministic gate: `/slow.tar.gz` cannot finish until `app-misc/fast-1.0`
    // has actually started building (proving fetch→build pipelining without sleeps).
    let fast_build_started = Gate::new();
    let mut routes = HashMap::new();
    routes.insert(
        "/fast.tar.gz".to_owned(),
        MockRoute::immediate(fast_bytes.clone()),
    );
    routes.insert(
        "/slow.tar.gz".to_owned(),
        MockRoute::gated(slow_bytes.clone(), Arc::clone(&fast_build_started)),
    );

    let report = rt().block_on(async {
        let base = spawn_mock_http(routes, Arc::clone(&trace)).await;
        let manifest = FetchManifest {
            schema_version: SCHEMA_VERSION,
            settings: Settings {
                distdir: dir.join("distfiles"),
                pkgdir: dir.join("binpkgs"),
                mirrors: Vec::new(),
                local_mirrors: Vec::new(),
                gpg_dir: None,
                ro_distdirs: Vec::new(),
            },
            distfiles: vec![
                Distfile {
                    filename: "fast.tar.gz".into(),
                    size: Some(fast_bytes.len() as u64),
                    digests: digests_of(&fast_bytes),
                    uris: vec![format!("{base}/fast.tar.gz")],
                    restrict: Restrict::default(),
                    owners: vec!["app-misc/fast-1.0::gentoo".into()],
                },
                Distfile {
                    filename: "slow.tar.gz".into(),
                    size: Some(slow_bytes.len() as u64),
                    digests: digests_of(&slow_bytes),
                    uris: vec![format!("{base}/slow.tar.gz")],
                    restrict: Restrict::default(),
                    owners: vec!["app-misc/slow-1.0::gentoo".into()],
                },
            ],
            binpkgs: Vec::new(),
        };

        let p = plan(vec![
            action(ActionKind::Ebuild, "app-misc/fast-1.0"),
            action(ActionKind::Ebuild, "app-misc/slow-1.0"),
        ]);
        let mut runner = MockRunner::new(Arc::clone(&trace));
        let gate_cb = Arc::clone(&fast_build_started);
        runner.on_build_start = Some(Arc::new(move |cpv| {
            if cpv == "app-misc/fast-1.0" {
                gate_cb.open();
            }
        }));
        let mut caps = base_caps(
            &trace,
            runner,
            MockMerger::new(Arc::clone(&trace)),
            StaticProbe::new(ample_metrics()),
        );
        caps.provide(manifest).unwrap();

        let sched = Scheduler::new(
            ExecOptions {
                jobs: 2,
                fetch_jobs: 4,
                ..ExecOptions::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        sched.run(&empty_solver_data(), &p, &caps).await.unwrap()
    });

    assert!(report.is_success());
    assert_eq!(report.summary.merged, 2);
    // Pipelining proof: `fast` MUST start building BEFORE `slow` finishes downloading!
    assert!(
        trace.pos("build_start:app-misc/fast-1.0") < trace.pos("http_end:/slow.tar.gz"),
        "expected pipelined build overlap before slow fetch completed: {:?}",
        trace.log.lock().unwrap()
    );
    let events = trace.events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.contains("fetch_prog:app-misc/fast-1.0:fast.tar.gz:")
                && e.ends_with(":false")),
        "expected per-file FetchProgress start event: {events:?}"
    );
    assert!(
        events.iter().any(
            |e| e.contains("fetch_prog:app-misc/fast-1.0:fast.tar.gz:") && e.ends_with(":true")
        ),
        "expected per-file FetchProgress done event: {events:?}"
    );
    assert_eq!(trace.max_active_merges.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn upfront_pretend_runs_only_for_ebuilds_declaring_pretend_and_aborts_on_failure() {
    let trace = TraceState::new();
    let mut a = action(ActionKind::Ebuild, "app-misc/with-pretend-1.0");
    a.defined_phases = vec!["pretend".into(), "compile".into(), "install".into()];
    let mut b = action(ActionKind::Ebuild, "app-misc/no-pretend-1.0");
    b.defined_phases = vec!["compile".into(), "install".into()];
    let p = plan(vec![a.clone(), b.clone()]);

    let caps = base_caps(
        &trace,
        MockRunner::new(Arc::clone(&trace)),
        MockMerger::new(Arc::clone(&trace)),
        StaticProbe::new(ample_metrics()),
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&empty_solver_data(), &p, &caps))
        .unwrap();
    assert!(report.is_success());
    assert_eq!(
        *trace.pretend_calls.lock().unwrap(),
        vec!["app-misc/with-pretend-1.0"]
    );
    assert!(
        trace.pos("pretend:app-misc/with-pretend-1.0")
            < trace.pos("build_start:app-misc/no-pretend-1.0")
    );

    // Failing pretend without --keep-going aborts before any build/merge runs.
    let trace2 = TraceState::new();
    let mut runner2 = MockRunner::new(Arc::clone(&trace2));
    runner2.fail_pretend.insert(
        "app-misc/with-pretend-1.0".into(),
        "check-reqs failed".into(),
    );
    let caps2 = base_caps(
        &trace2,
        runner2,
        MockMerger::new(Arc::clone(&trace2)),
        StaticProbe::new(ample_metrics()),
    );
    let report2 = rt()
        .block_on(sched.run(&empty_solver_data(), &plan(vec![a, b]), &caps2))
        .unwrap();
    assert!(report2.aborted);
    assert_eq!(report2.items[0].outcome, ExecItemOutcome::Failed);
    assert_eq!(report2.items[1].outcome, ExecItemOutcome::Skipped);
    assert!(trace2.build_envs.lock().unwrap().is_empty());
}

#[test]
fn bdepend_depend_and_binpkg_idepend_barriers_are_enforced() {
    let dir = temp_dir("barriers");
    let trace = TraceState::new();
    let bin_bytes = b"fake-gpkg-tar-bytes".to_vec();
    let mut routes = HashMap::new();
    routes.insert(
        "/app-misc/binapp-1.0.gpkg.tar".to_owned(),
        MockRoute::immediate(bin_bytes.clone()),
    );

    let a = action(ActionKind::Ebuild, "dev-libs/bdep-1.0");
    let b = action(ActionKind::Ebuild, "dev-libs/dep-1.0");
    let mut c = action(ActionKind::Ebuild, "app-misc/srcapp-1.0");
    c.deps = vec![
        PlannedDep {
            target_index: 0,
            kind: DepEdgeKind::Bdepend,
            satisfied_by_vdb: false,
        },
        PlannedDep {
            target_index: 1,
            kind: DepEdgeKind::Depend,
            satisfied_by_vdb: false,
        },
    ];
    let mut d = action(ActionKind::Binpkg, "app-misc/binapp-1.0");
    d.deps = vec![PlannedDep {
        target_index: 0,
        kind: DepEdgeKind::Idepend,
        satisfied_by_vdb: false,
    }];

    let report = rt().block_on(async {
        let base = spawn_mock_http(routes, Arc::clone(&trace)).await;
        let manifest = FetchManifest {
            schema_version: SCHEMA_VERSION,
            settings: Settings {
                distdir: dir.join("distfiles"),
                pkgdir: dir.join("binpkgs"),
                mirrors: Vec::new(),
                local_mirrors: Vec::new(),
                gpg_dir: None,
                ro_distdirs: Vec::new(),
            },
            distfiles: Vec::new(),
            binpkgs: vec![Binpkg {
                cpv: "app-misc/binapp-1.0".into(),
                build_id: None,
                binhost: "local-unsigned".into(),
                uris: vec![format!("{base}/app-misc/binapp-1.0.gpkg.tar")],
                path: PathBuf::from("app-misc/binapp-1.0.gpkg.tar"),
                base_dir: None,
                size: Some(bin_bytes.len() as u64),
                digests: digests_of(&bin_bytes),
                signature: SignaturePolicy::Ignore,
                mtime: None,
                cross_origin: false,
            }],
        };

        let mut runner = MockRunner::new(Arc::clone(&trace));
        runner
            .build_delays
            .insert("dev-libs/bdep-1.0".into(), Duration::from_millis(40));
        runner
            .build_delays
            .insert("dev-libs/dep-1.0".into(), Duration::from_millis(30));

        let mut caps = base_caps(
            &trace,
            runner,
            MockMerger::new(Arc::clone(&trace)),
            StaticProbe::new(ample_metrics()),
        );
        caps.provide(manifest).unwrap();

        let sched = Scheduler::new(
            ExecOptions {
                jobs: 4,
                ..ExecOptions::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        sched
            .run(&empty_solver_data(), &plan(vec![a, b, c, d]), &caps)
            .await
            .unwrap()
    });

    assert!(report.is_success());
    assert!(
        trace.pos("merge_end:dev-libs/bdep-1.0") < trace.pos("build_start:app-misc/srcapp-1.0")
    );
    assert!(trace.pos("merge_end:dev-libs/dep-1.0") < trace.pos("build_start:app-misc/srcapp-1.0"));
    assert!(
        trace.pos("merge_end:dev-libs/bdep-1.0") < trace.pos("merge_binpkg:app-misc/binapp-1.0")
    );
    assert!(
        !trace
            .build_envs
            .lock()
            .unwrap()
            .contains_key("app-misc/binapp-1.0")
    );
    let merged_bins = trace.binpkg_merged.lock().unwrap();
    assert_eq!(merged_bins.len(), 1);
    assert_eq!(
        merged_bins[0].pkg_path,
        dir.join("binpkgs/app-misc/binapp-1.0.gpkg.tar")
    );
    // BinpkgMergeTask.repo must carry ebuild repo ("gentoo"), while binhost carries ("local-unsigned").
    assert_eq!(merged_bins[0].repo.as_deref(), Some("gentoo"));
    assert_eq!(merged_bins[0].binhost.as_deref(), Some("local-unsigned"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn merge_wait_drains_active_builds_to_zero_before_toolchain_merge() {
    let trace = TraceState::new();
    let gcc = action(ActionKind::Ebuild, "sys-devel/gcc-14.2.0");
    let leaf_slow = action(ActionKind::Ebuild, "app-misc/leaf-slow-1.0");
    let leaf_later = action(ActionKind::Ebuild, "app-misc/leaf-later-1.0");

    let gcc_waiting = Gate::new();
    let leaf_started = Gate::new();

    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_gates
        .insert("sys-devel/gcc-14.2.0".into(), Arc::clone(&leaf_started));
    runner
        .build_gates
        .insert("app-misc/leaf-slow-1.0".into(), Arc::clone(&gcc_waiting));
    let leaf_cb = Arc::clone(&leaf_started);
    runner.on_build_start = Some(Arc::new(move |cpv| {
        if cpv == "app-misc/leaf-slow-1.0" {
            leaf_cb.open();
        }
    }));

    let mut sink = TraceSink::new(Arc::clone(&trace));
    let wait_cb = Arc::clone(&gcc_waiting);
    sink.on_event = Some(Arc::new(move |tag| {
        if tag.starts_with("barrier_wait:sys-devel/gcc-14.2.0:") {
            wait_cb.open();
        }
    }));

    let caps = base_caps_with_sink(
        runner,
        MockMerger::new(Arc::clone(&trace)),
        sink,
        StaticProbe::new(ample_metrics()),
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(
            &empty_solver_data(),
            &plan(vec![gcc, leaf_slow, leaf_later]),
            &caps,
        ))
        .unwrap();
    assert!(report.is_success());
    assert!(report.items[0].barrier);
    assert!(!report.items[1].barrier);
    assert_eq!(
        trace
            .active_builds_seen_during_merge
            .lock()
            .unwrap()
            .get("sys-devel/gcc-14.2.0"),
        Some(&0),
        "active_builds MUST be 0 during toolchain barrier merge"
    );
    assert!(
        trace.pos("build_end:app-misc/leaf-slow-1.0")
            < trace.pos("merge_start:sys-devel/gcc-14.2.0")
    );
    assert!(
        trace.pos("merge_end:sys-devel/gcc-14.2.0")
            < trace.pos("build_start:app-misc/leaf-later-1.0")
    );
    let events = trace.events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.starts_with("barrier_wait:sys-devel/gcc-14.2.0:"))
    );
    assert!(
        events
            .iter()
            .any(|e| e == "barrier_release:sys-devel/gcc-14.2.0")
    );
}

#[test]
fn ordinary_library_merges_without_draining_unrelated_sibling_builds() {
    let trace = TraceState::new();
    let libmspack = action(ActionKind::Ebuild, "dev-libs/libmspack-1.12");
    let fcitx = action(ActionKind::Ebuild, "app-i18n/fcitx-5.1.23");
    let mut cabextract = action(ActionKind::Ebuild, "app-arch/cabextract-1.11");
    cabextract.deps.push(PlannedDep {
        target_index: 0,
        kind: DepEdgeKind::Depend,
        satisfied_by_vdb: false,
    });

    let fcitx_started = Gate::new();
    let mspack_merged = Gate::new();

    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_gates
        .insert("dev-libs/libmspack-1.12".into(), Arc::clone(&fcitx_started));
    runner
        .build_gates
        .insert("app-i18n/fcitx-5.1.23".into(), Arc::clone(&mspack_merged));
    let fcitx_cb = Arc::clone(&fcitx_started);
    runner.on_build_start = Some(Arc::new(move |cpv| {
        if cpv == "app-i18n/fcitx-5.1.23" {
            fcitx_cb.open();
        }
    }));

    let mut merger = MockMerger::new(Arc::clone(&trace));
    let merged_cb = Arc::clone(&mspack_merged);
    merger.on_merge_end = Some(Arc::new(move |cpv| {
        if cpv == "dev-libs/libmspack-1.12" {
            merged_cb.open();
        }
    }));

    let caps = base_caps(&trace, runner, merger, StaticProbe::new(ample_metrics()));
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 4,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(
            &empty_solver_data(),
            &plan(vec![libmspack, fcitx, cabextract]),
            &caps,
        ))
        .unwrap();
    assert!(report.is_success());
    assert!(
        !report.items[0].barrier,
        "ordinary lib must NOT trigger drain barrier"
    );
    // libmspack must merge while unrelated fcitx is STILL building!
    assert!(
        trace
            .active_builds_seen_during_merge
            .lock()
            .unwrap()
            .get("dev-libs/libmspack-1.12")
            .copied()
            .unwrap_or(0)
            >= 1,
        "libmspack should merge without draining unrelated sibling build fcitx"
    );
    assert!(
        trace.pos("merge_end:dev-libs/libmspack-1.12")
            < trace.pos("build_end:app-i18n/fcitx-5.1.23")
    );
    // cabextract MUST still wait until libmspack has merged before starting its own build!
    assert!(
        trace.pos("merge_end:dev-libs/libmspack-1.12")
            < trace.pos("build_start:app-arch/cabextract-1.11")
    );
}

#[test]
fn scheduler_writes_portage_compatible_emerge_log_and_skips_in_dry_run() {
    let dir = temp_dir("emerge-log");
    let log_path = dir.join("emerge.log");
    let emerge_log = Arc::new(EmergeLog::open(&log_path));

    let ebuild = action(ActionKind::Ebuild, "dev-libs/alpha-1.0");
    let binpkg = action(ActionKind::Binpkg, "app-misc/beta-2.0");
    let mut old = action(ActionKind::Uninstall, "app-misc/old-0.5");
    old.deps.push(PlannedDep {
        target_index: 1,
        kind: DepEdgeKind::SoftBlocker,
        satisfied_by_vdb: false,
    });
    let wave_plan = plan(vec![ebuild, binpkg, old]);

    // Dry-run must NEVER create or write emerge.log even when capability is provided.
    let mut dry_caps = mortis_kernel::Capabilities::default();
    dry_caps.provide(Arc::clone(&emerge_log)).unwrap();
    let dry_sched = Scheduler::new(
        ExecOptions {
            dry_run: true,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let dry_rep = rt()
        .block_on(dry_sched.run(&empty_solver_data(), &wave_plan, &dry_caps))
        .unwrap();
    assert!(dry_rep.dry_run);
    assert!(
        !log_path.exists(),
        "dry-run must never create emerge.log: {}",
        log_path.display()
    );

    // Live run writes Started / *** emerge / >>> emerge (k of 2) / ::: completed / Unmerging / terminating.
    let trace = TraceState::new();
    let mut caps = base_caps(
        &trace,
        MockRunner::new(Arc::clone(&trace)),
        MockMerger::new(Arc::clone(&trace)),
        StaticProbe::new(ample_metrics()),
    );
    caps.provide(emerge_log).unwrap();

    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            oneshot: true,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&empty_solver_data(), &wave_plan, &caps))
        .unwrap();
    assert!(report.is_success());

    let content = std::fs::read_to_string(&log_path).unwrap();
    assert!(content.contains(": Started emerge on: "), "{content}");
    assert!(
        content.contains(":  *** emerge --jobs=2 --oneshot"),
        "{content}"
    );
    assert!(
        content.contains(" >>> emerge (1 of 2) ") && content.contains(" >>> emerge (2 of 2) "),
        "{content}"
    );
    assert!(
        content.contains(" ::: completed emerge (")
            && content.contains("dev-libs/alpha-1.0 to /")
            && content.contains("app-misc/beta-2.0 to /"),
        "{content}"
    );
    assert!(
        content.contains(": === Unmerging... (app-misc/old-0.5)"),
        "{content}"
    );
    assert!(
        content.contains(":  >>> unmerge success: app-misc/old-0.5"),
        "{content}"
    );
    assert!(
        content.contains(":  *** exiting successfully."),
        "{content}"
    );
    assert!(content.contains(":  *** terminating."), "{content}");

    let mut qlop_cmd = std::process::Command::new("qlop");
    common::scrub_portage_env(&mut qlop_cmd);
    qlop_cmd.env_remove("EMERGE_LOG_DIR");
    if let Ok(out) = qlop_cmd
        .args(["-C", "-f"])
        .arg(&log_path)
        .args(["-l", "-m", "-u", "-t", "-v"])
        .output()
        && out.status.success()
    {
        let parsed = String::from_utf8_lossy(&out.stdout);
        assert!(parsed.contains(">>> dev-libs/alpha-1.0:"), "{parsed}");
        assert!(parsed.contains(">>> app-misc/beta-2.0:"), "{parsed}");
        assert!(parsed.contains("<<< app-misc/old-0.5:"), "{parsed}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn non_barrier_merges_bypass_waiting_barrier_while_build_runs() {
    let trace = TraceState::new();
    let mut iputils = action(ActionKind::Ebuild, "net-misc/iputils-20250605-r4");
    iputils.in_system = true;
    let atuin = action(ActionKind::Ebuild, "app-shells/atuin-18.29.0");
    let pciutils = action(ActionKind::Ebuild, "sys-apps/pciutils-3.15.0");
    let nghttp2 = action(ActionKind::Ebuild, "net-libs/nghttp2-1.65.0");

    let atuin_started = Gate::new();
    let iputils_waiting = Gate::new();
    let bypassed_done = Gate::new();
    let bypassed_count = Arc::new(AtomicUsize::new(0));

    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner.build_gates.insert(
        "net-misc/iputils-20250605-r4".into(),
        Arc::clone(&atuin_started),
    );
    runner.build_gates.insert(
        "sys-apps/pciutils-3.15.0".into(),
        Arc::clone(&iputils_waiting),
    );
    runner.build_gates.insert(
        "net-libs/nghttp2-1.65.0".into(),
        Arc::clone(&iputils_waiting),
    );
    runner.build_gates.insert(
        "app-shells/atuin-18.29.0".into(),
        Arc::clone(&bypassed_done),
    );
    let atuin_cb = Arc::clone(&atuin_started);
    runner.on_build_start = Some(Arc::new(move |cpv| {
        if cpv == "app-shells/atuin-18.29.0" {
            atuin_cb.open();
        }
    }));

    let mut merger = MockMerger::new(Arc::clone(&trace));
    let count_cb = Arc::clone(&bypassed_count);
    let done_cb = Arc::clone(&bypassed_done);
    merger.on_merge_end = Some(Arc::new(move |cpv| {
        if matches!(cpv, "sys-apps/pciutils-3.15.0" | "net-libs/nghttp2-1.65.0")
            && count_cb.fetch_add(1, Ordering::SeqCst) + 1 == 2
        {
            done_cb.open();
        }
    }));

    let mut sink = TraceSink::new(Arc::clone(&trace));
    let wait_cb = Arc::clone(&iputils_waiting);
    sink.on_event = Some(Arc::new(move |tag| {
        if tag.starts_with("barrier_wait:net-misc/iputils-20250605-r4:") {
            wait_cb.open();
        }
    }));

    let caps = base_caps_with_sink(runner, merger, sink, StaticProbe::new(ample_metrics()));
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 4,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    // Barrier `iputils` (index 0) finishes building at 15ms and enters BarrierWaiting
    // while `atuin` keeps compiling until 180ms. Ready non-barrier packages `pciutils`
    // (30ms) and `nghttp2` (60ms) MUST bypass waiting `iputils` and merge immediately
    // while `atuin` builds, whereas `iputils` waits until `active_builds == 0`!
    let report = rt()
        .block_on(sched.run(
            &empty_solver_data(),
            &plan(vec![iputils, atuin, pciutils, nghttp2]),
            &caps,
        ))
        .unwrap();
    assert!(report.is_success());
    assert!(report.items[0].barrier);
    assert!(!report.items[2].barrier);
    assert!(!report.items[3].barrier);

    assert!(
        trace.pos("merge_end:sys-apps/pciutils-3.15.0")
            < trace.pos("build_end:app-shells/atuin-18.29.0"),
        "non-barrier pciutils must not stall behind waiting barrier iputils: {:?}",
        trace.log.lock().unwrap()
    );
    assert!(
        trace.pos("merge_end:net-libs/nghttp2-1.65.0")
            < trace.pos("build_end:app-shells/atuin-18.29.0"),
        "non-barrier nghttp2 must not stall behind waiting barrier iputils: {:?}",
        trace.log.lock().unwrap()
    );
    assert!(
        trace.pos("build_end:app-shells/atuin-18.29.0")
            < trace.pos("merge_start:net-misc/iputils-20250605-r4"),
        "barrier iputils must still drain active builds before merging: {:?}",
        trace.log.lock().unwrap()
    );
    assert_eq!(
        trace
            .active_builds_seen_during_merge
            .lock()
            .unwrap()
            .get("net-misc/iputils-20250605-r4"),
        Some(&0),
        "active_builds MUST be 0 when barrier iputils merges"
    );
}
