//! Integration tests: pipelined fetch→build→merge overlap, upfront `pkg_pretend`,
//! `BDEPEND`/`DEPEND` and binpkg `IDEPEND` barriers, and `merge-wait` drain barrier.

mod common;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mortis_exec::Scheduler;
use mortis_plan::{
    ActionKind, Binpkg, DepEdgeKind, Distfile, ExecItemOutcome, ExecOptions, FetchManifest,
    PlannedDep, Restrict, SCHEMA_VERSION, Settings, SignaturePolicy,
};

use common::{
    MockMerger, MockRunner, StaticProbe, TraceState, action, ample_metrics, base_caps, digests_of,
    empty_solver_data, plan, rt, spawn_mock_http, temp_dir,
};

#[test]
fn pipelined_fetch_overlaps_with_build_and_merge() {
    let dir = temp_dir("pipeline");
    let trace = TraceState::new();
    let fast_bytes = b"fast-distfile-content".to_vec();
    let slow_bytes = b"slow-distfile-content".to_vec();

    let mut routes = HashMap::new();
    routes.insert(
        "/fast.tar.gz".to_owned(),
        (fast_bytes.clone(), Duration::from_millis(5)),
    );
    routes.insert(
        "/slow.tar.gz".to_owned(),
        (slow_bytes.clone(), Duration::from_millis(180)),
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
        let mut caps = base_caps(
            &trace,
            MockRunner::new(Arc::clone(&trace)),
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
        (bin_bytes.clone(), Duration::from_millis(5)),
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
            },
            distfiles: Vec::new(),
            binpkgs: vec![Binpkg {
                cpv: "app-misc/binapp-1.0".into(),
                build_id: None,
                binhost: "local-unsigned".into(),
                uris: vec![format!("{base}/app-misc/binapp-1.0.gpkg.tar")],
                path: PathBuf::from("app-misc/binapp-1.0.gpkg.tar"),
                size: Some(bin_bytes.len() as u64),
                digests: digests_of(&bin_bytes),
                signature: SignaturePolicy::Ignore,
                mtime: None,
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
        merged_bins[0].1,
        dir.join("binpkgs/app-misc/binapp-1.0.gpkg.tar")
    );
    // BinpkgMergeTask.repo must carry binhost ("local-unsigned"), not ebuild repo ("gentoo").
    assert_eq!(merged_bins[0].2.as_deref(), Some("local-unsigned"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn merge_wait_drains_active_builds_to_zero_before_toolchain_merge() {
    let trace = TraceState::new();
    let gcc = action(ActionKind::Ebuild, "sys-devel/gcc-14.2.0");
    let leaf_slow = action(ActionKind::Ebuild, "app-misc/leaf-slow-1.0");
    let leaf_later = action(ActionKind::Ebuild, "app-misc/leaf-later-1.0");

    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_delays
        .insert("sys-devel/gcc-14.2.0".into(), Duration::from_millis(15));
    runner
        .build_delays
        .insert("app-misc/leaf-slow-1.0".into(), Duration::from_millis(120));

    let mut merger = MockMerger::new(Arc::clone(&trace));
    merger
        .merge_delays
        .insert("sys-devel/gcc-14.2.0".into(), Duration::from_millis(40));

    let caps = base_caps(&trace, runner, merger, StaticProbe::new(ample_metrics()));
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

    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_delays
        .insert("dev-libs/libmspack-1.12".into(), Duration::from_millis(15));
    runner
        .build_delays
        .insert("app-i18n/fcitx-5.1.23".into(), Duration::from_millis(160));

    let caps = base_caps(
        &trace,
        runner,
        MockMerger::new(Arc::clone(&trace)),
        StaticProbe::new(ample_metrics()),
    );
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
