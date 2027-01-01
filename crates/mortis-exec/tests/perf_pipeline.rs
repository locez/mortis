//! Integration & Portage 3.0.83 differential parity tests for:
//! 1. Pure-Rust zero-Python `NativeMergeProvider::finalize_wave()` fast path
//! 2. `touched_env_d` automatic fallback to Portage `env_update`
//! 3. Bounded parallel binpkg staging (`prepare_binpkg` -> serialized
//!    `commit_prepared_binpkg`), topological priority, barriers, tmpfs
//!    backpressure, `--keep-going` errors, and RAII abort cleanup
//! 4. Full 6-binpkg Portage 3.0.83 vs `NativeMergeProvider` differential parity

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mortis_exec::{BinpkgMergeTask, MergeProvider, Scheduler, TmpdirSnapshot};
use mortis_plan::{
    ActionKind, DepEdgeKind, ExecItemOutcome, ExecOptions, PreservedLib, ResolvePlan,
};

use common::gpkg::{
    DEMO_INFO_FILE, InstrumentedStagingMerger, PkgItem, build_elf64_le, build_gpkg,
    build_six_tiny_gpkgs, count_staging_dirs, dep, local_binpkg_entry, make_caps,
    make_merge_config, make_no_python_native_provider, mock_finalize_provider,
    parse_contents_entries, parse_metadata_kv, parse_preserved_registry, run_one_binpkg,
    snapshot_merged_fs, solver_data_with_binpkgs, strip_root_prefix,
};
use common::{
    Gate, RealPortageEnv, StaticProbe, TraceState, action, ample_metrics, has_python_portage, plan,
    rt, temp_dir,
};

#[test]
fn zero_python_finalize_wave_succeeds_for_hookless_binpkg_wave() {
    let dir = temp_dir("zero-py-finalize");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgs_dir = dir.join("pkgs");
    fs::create_dir_all(root.join("etc/env.d")).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();
    // Seed an initialized host (`/etc/profile.env` + `/etc/csh.env` alongside `/etc/env.d`).
    fs::write(root.join("etc/profile.env"), b"# initialized host\n").unwrap();
    fs::write(root.join("etc/csh.env"), b"# initialized host\n").unwrap();
    // Pre-existing user-edited config file to trigger CONFIG_PROTECT (`._cfg0000_demo.conf`).
    fs::write(root.join("etc/demo.conf"), b"user-edited=1\n").unwrap();
    if Path::new("/sbin/ldconfig").is_file() {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(root.join("sbin")).unwrap();
        let guest_ldc = root.join("sbin/ldconfig");
        // Regular executable marker (never executed on host; triggers host `/sbin/ldconfig -X -r`).
        fs::write(&guest_ldc, b"#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&guest_ldc, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let lib_v1 = build_elf64_le(3, Some("libzdemo.so.1"), &[]);
    let lib_v2 = build_elf64_le(3, Some("libzdemo.so.2"), &[]);
    let consumer_elf = build_elf64_le(2, None, &["libzdemo.so.1"]);

    let p_lib1 = build_gpkg(
        &pkgs_dir.join("dev-libs/libz-1.0.gpkg.tar"),
        "dev-libs/libz-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/lib64/libzdemo.so.1", 0o755, &lib_v1)],
    );
    let p_cons = build_gpkg(
        &pkgs_dir.join("app-misc/consumer-1.0.gpkg.tar"),
        "app-misc/consumer-1.0",
        "0",
        &[],
        &[
            PkgItem::File("usr/bin/consumer", 0o755, &consumer_elf),
            PkgItem::File("etc/demo.conf", 0o644, b"pkg-default=2\n"),
            PkgItem::File("usr/share/info/demo.info", 0o644, DEMO_INFO_FILE),
        ],
    );
    let p_lib2 = build_gpkg(
        &pkgs_dir.join("dev-libs/libz-2.0.gpkg.tar"),
        "dev-libs/libz-2.0",
        "0",
        &[],
        &[PkgItem::File("usr/lib64/libzdemo.so.2", 0o755, &lib_v2)],
    );

    let data = solver_data_with_binpkgs(
        &root,
        &tmpdir,
        vec![
            local_binpkg_entry("dev-libs/libz-1.0", "0", p_lib1),
            local_binpkg_entry("app-misc/consumer-1.0", "0", p_cons),
            local_binpkg_entry("dev-libs/libz-2.0", "0", p_lib2),
        ],
    );

    let a0 = action(ActionKind::Binpkg, "dev-libs/libz-1.0");
    let mut a1 = action(ActionKind::Binpkg, "app-misc/consumer-1.0");
    a1.deps.push(dep(0, DepEdgeKind::Rdepend));
    let mut a2 = action(ActionKind::Binpkg, "dev-libs/libz-2.0");
    a2.deps.push(dep(1, DepEdgeKind::Rdepend));

    // Nonexistent python_bin proves ZERO Python process is ever spawned across the wave!
    let provider = make_no_python_native_provider(&root, &root, &tmpdir);

    let trace = TraceState::new();
    let caps = make_caps(
        &trace,
        provider,
        StaticProbe::new(ample_metrics()),
        vec!["dev-libs/libz".into(), "app-misc/consumer".into()],
        Vec::new(),
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 4,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&data, &plan(vec![a0, a1, a2]), &caps))
        .unwrap();

    assert!(report.is_success(), "report failed: {report:#?}");
    assert_eq!(report.summary.merged, 3);
    assert_eq!(
        fs::read_to_string(root.join("var/lib/portage/world")).unwrap(),
        "app-misc/consumer\ndev-libs/libz\n"
    );
    assert_eq!(
        report.recorded_world,
        vec!["dev-libs/libz", "app-misc/consumer"]
    );
    assert!(report.deselected_world.is_empty());
    let expected_cfg = fs::canonicalize(root.join("etc"))
        .unwrap()
        .join("._cfg0000_demo.conf")
        .to_string_lossy()
        .into_owned();
    assert!(
        report.protected_files.iter().any(|p| p == &expected_cfg),
        "expected {expected_cfg} in {:?}",
        report.protected_files
    );
    assert_eq!(
        report.preserved_libs,
        vec![PreservedLib {
            cpv: "dev-libs/libz-2.0".into(),
            paths: vec!["/usr/lib64/libzdemo.so.1".into()],
        }]
    );
    assert_eq!(count_staging_dirs(&tmpdir), 0);
    if Path::new("/sbin/ldconfig").is_file() {
        assert!(
            root.join("etc/ld.so.cache").is_file(),
            "pure-Rust finalize_wave must run target <eroot>/sbin/ldconfig when shared libraries changed"
        );
    }
    if Path::new("/usr/bin/install-info").exists() {
        let info_dir = fs::read_to_string(root.join("usr/share/info/dir")).unwrap();
        assert!(
            info_dir.contains("* Demo: (demo)."),
            "pure-Rust finalize_wave must regenerate usr/share/info/dir: {info_dir}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn touched_env_d_triggers_portage_daemon_and_resets_for_next_wave() {
    let dir = temp_dir("env-d-fallback");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgs_dir = dir.join("pkgs");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    let p_envd = build_gpkg(
        &pkgs_dir.join("app-misc/envpkg-1.0.gpkg.tar"),
        "app-misc/envpkg-1.0",
        "0",
        &[],
        &[PkgItem::File(
            "etc/env.d/99mortis-test",
            0o644,
            b"MORTIS_TEST_VAR=\"hello_env_d\"\n",
        )],
    );
    let p_plain = build_gpkg(
        &pkgs_dir.join("app-misc/plain-1.0.gpkg.tar"),
        "app-misc/plain-1.0",
        "0",
        &[],
        &[PkgItem::File(
            "usr/bin/plain",
            0o755,
            b"#!/bin/sh\necho ok\n",
        )],
    );

    // Part A: Hermetic mock daemon proves finalize-wave runs ONLY when env.d was touched,
    // and wave flags reset cleanly so the next hookless non-env.d wave spawns ZERO Python.
    let (provider, daemon_log) = mock_finalize_provider(&dir, &root, &tmpdir, "app-misc/envpkg");
    let data = solver_data_with_binpkgs(
        &root,
        &tmpdir,
        vec![
            local_binpkg_entry("app-misc/envpkg-1.0", "0", p_envd.clone()),
            local_binpkg_entry("app-misc/plain-1.0", "0", p_plain),
        ],
    );
    let runtime = rt();

    // Wave 1: merges /etc/env.d/99mortis-test -> MUST delegate finalize_wave to daemon.
    run_one_binpkg(
        &runtime,
        &data,
        Arc::clone(&provider) as Arc<dyn MergeProvider>,
        "app-misc/envpkg-1.0",
        "app-misc/envpkg",
    );
    let log_after_wave1 = fs::read_to_string(&daemon_log).unwrap();
    let cmds1: Vec<String> = log_after_wave1
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["cmd"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(cmds1, vec!["env-update", "env-update", "quit"]);
    assert!(
        log_after_wave1.contains("\"finalize\":true"),
        "wave 1 finalize must run env-update with finalize=true on native bridge: {log_after_wave1}"
    );

    // Wave 2 on the SAME provider: hookless non-env.d package -> MUST stay pure-Rust!
    let rep2 = run_one_binpkg(
        &runtime,
        &data,
        provider,
        "app-misc/plain-1.0",
        "app-misc/plain",
    );
    assert_eq!(rep2.recorded_world, vec!["app-misc/plain"]);
    assert_eq!(
        fs::read_to_string(&daemon_log).unwrap(),
        log_after_wave1,
        "wave 2 must not invoke Python daemon after wave 1 reset"
    );

    // Part B: Real Portage 3.0.83 env_update generates /etc/profile.env & /etc/csh.env!
    if has_python_portage() {
        let env = RealPortageEnv::new(
            "env-d-real-portage",
            "FEATURES=\"-binpkg-request-signature\"\n",
        );
        let real_data = solver_data_with_binpkgs(
            &env.root,
            &env.tmpdir,
            vec![local_binpkg_entry("app-misc/envpkg-1.0", "0", p_envd)],
        );
        run_one_binpkg(
            &runtime,
            &real_data,
            Arc::new(env.native_provider()),
            "app-misc/envpkg-1.0",
            "app-misc/envpkg",
        );
        let profile_env = fs::read_to_string(env.root.join("etc/profile.env")).unwrap();
        let csh_env = fs::read_to_string(env.root.join("etc/csh.env")).unwrap();
        assert!(
            profile_env.contains("export MORTIS_TEST_VAR='hello_env_d'"),
            "unexpected profile.env: {profile_env}"
        );
        assert!(
            csh_env.contains("setenv MORTIS_TEST_VAR 'hello_env_d'"),
            "unexpected csh.env: {csh_env}"
        );
        assert_eq!(count_staging_dirs(&env.tmpdir), 0);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn uninitialized_root_without_profile_env_invokes_env_update_once() {
    let dir = temp_dir("uninit-root-env-update");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgs_dir = dir.join("pkgs");
    fs::create_dir_all(root.join("etc/env.d")).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();
    fs::write(root.join("etc/env.d/00basic"), b"LDPATH=\"/usr/lib64\"\n").unwrap();

    let p_plain = build_gpkg(
        &pkgs_dir.join("app-misc/plain-1.0.gpkg.tar"),
        "app-misc/plain-1.0",
        "0",
        &[],
        &[
            PkgItem::File("usr/bin/plain", 0o755, b"#!/bin/sh\necho ok\n"),
            PkgItem::File("usr/share/info/demo.info", 0o644, DEMO_INFO_FILE),
        ],
    );

    // Part A: Hermetic mock daemon verifies uninitialized root (`etc/env.d` without
    // `etc/profile.env`) triggers daemon `env_update` on Wave 1, and Wave 2 stays zero-Python.
    let (provider, daemon_log) = mock_finalize_provider(&dir, &root, &tmpdir, "app-misc/plain");
    let data = solver_data_with_binpkgs(
        &root,
        &tmpdir,
        vec![local_binpkg_entry(
            "app-misc/plain-1.0",
            "0",
            p_plain.clone(),
        )],
    );
    let runtime = rt();

    run_one_binpkg(
        &runtime,
        &data,
        Arc::clone(&provider) as Arc<dyn MergeProvider>,
        "app-misc/plain-1.0",
        "app-misc/plain",
    );
    let log1 = fs::read_to_string(&daemon_log).unwrap();
    assert!(
        log1.contains("\"cmd\":\"env-update\"") && log1.contains("\"finalize\":true"),
        "uninitialized root must trigger env_update via native bridge daemon: {log1}"
    );
    assert!(root.join("etc/profile.env").is_file());
    if Path::new("/usr/bin/install-info").exists() {
        assert!(
            root.join("usr/share/info/dir").is_file(),
            "daemon fallback path must also regenerate usr/share/info/dir"
        );
    }

    // Wave 2: `etc/profile.env` now exists -> stays 100% pure-Rust (zero Python).
    run_one_binpkg(
        &runtime,
        &data,
        provider,
        "app-misc/plain-1.0",
        "app-misc/plain",
    );
    assert_eq!(fs::read_to_string(&daemon_log).unwrap(), log1);

    // Part B: Real Portage 3.0.83 generates `etc/environment.d/10-gentoo-env.conf` &
    // `etc/profile.env` on uninitialized roots without creating spurious `ldconfig/aux-cache`.
    if has_python_portage() {
        let env = RealPortageEnv::new(
            "uninit-real-portage",
            "FEATURES=\"-binpkg-request-signature\"\n",
        );
        fs::create_dir_all(env.root.join("etc/env.d")).unwrap();
        fs::write(
            env.root.join("etc/env.d/00basic"),
            b"EDITOR=\"/bin/nano\"\n",
        )
        .unwrap();
        let real_data = solver_data_with_binpkgs(
            &env.root,
            &env.tmpdir,
            vec![local_binpkg_entry("app-misc/plain-1.0", "0", p_plain)],
        );
        run_one_binpkg(
            &runtime,
            &real_data,
            Arc::new(env.native_provider()),
            "app-misc/plain-1.0",
            "app-misc/plain",
        );
        assert!(env.root.join("etc/profile.env").is_file());
        assert!(
            env.root
                .join("etc/environment.d/10-gentoo-env.conf")
                .is_file()
        );
        assert!(!env.root.join("var/cache/ldconfig/aux-cache").exists());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parallel_staging_overlaps_serializes_commit_honors_barriers_and_cleans_on_abort() {
    let dir = temp_dir("staging-pipeline");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();
    let (entries, mut actions) = build_six_tiny_gpkgs(&dir.join("pkgs"));
    let data = solver_data_with_binpkgs(&root, &tmpdir, entries);
    let cfg = make_merge_config(&root, &root, &tmpdir);

    actions[1].in_system = true;
    actions[2].deps.push(dep(0, DepEdgeKind::Rdepend));
    actions[4].deps.push(dep(2, DepEdgeKind::Idepend));

    // Subtest A: 6 binpkgs overlap staging (>= 2, <= 4) while commits stay strictly serialized (1);
    // pkg5 exercises Ok(None) fallback seamlessly dispatching to serialized merge_binpkg.
    let trace_a = TraceState::new();
    let mut merger_a = InstrumentedStagingMerger::new(cfg.clone(), Arc::clone(&trace_a));
    merger_a.require_overlap_gate = Some(Gate::new());
    merger_a.commit_delay = Duration::from_millis(15);
    merger_a
        .fallback_to_merge
        .insert("app-misc/pkg5-1.0".into());
    let merger_a = Arc::new(merger_a);
    let caps_a = make_caps(
        &trace_a,
        Arc::clone(&merger_a) as Arc<dyn MergeProvider>,
        StaticProbe::new(ample_metrics()),
        Vec::new(),
        Vec::new(),
    );
    let sched_a = Scheduler::new(
        ExecOptions {
            jobs: 6,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let rep_a = rt()
        .block_on(sched_a.run(&data, &plan(actions.clone()), &caps_a))
        .unwrap();
    assert!(rep_a.is_success());
    assert_eq!(rep_a.summary.merged, 6);
    assert_eq!(
        *merger_a.fallback_merged.lock().unwrap(),
        vec!["app-misc/pkg5-1.0"]
    );
    let max_prep = merger_a.max_active_prepare.load(Ordering::SeqCst);
    assert!(
        (2..=4).contains(&max_prep),
        "expected concurrent prepare in 2..=4, got {max_prep}"
    );
    assert_eq!(merger_a.max_active_commit.load(Ordering::SeqCst), 1);
    let order = merger_a.committed_order.lock().unwrap().clone();
    let pos = |cpv: &str| order.iter().position(|x| x == cpv).unwrap();
    assert!(pos("app-misc/pkg0-1.0") < pos("app-misc/pkg2-1.0"));
    assert!(pos("app-misc/pkg2-1.0") < pos("app-misc/pkg4-1.0"));
    assert_eq!(count_staging_dirs(&tmpdir), 0);

    // Subtest B: Staging failure with --keep-going skips transitive dependents & emits MergeFinished.
    let trace_b = TraceState::new();
    let mut merger_b = InstrumentedStagingMerger::new(cfg.clone(), Arc::clone(&trace_b));
    merger_b
        .fail_prepare
        .insert("app-misc/pkg0-1.0".into(), "bad OpenPGP signature".into());
    let caps_b = make_caps(
        &trace_b,
        Arc::new(merger_b),
        StaticProbe::new(ample_metrics()),
        Vec::new(),
        Vec::new(),
    );
    let sched_b = Scheduler::new(
        ExecOptions {
            jobs: 4,
            keep_going: true,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let rep_b = rt()
        .block_on(sched_b.run(&data, &plan(actions.clone()), &caps_b))
        .unwrap();
    assert_eq!(rep_b.items[0].outcome, ExecItemOutcome::Failed);
    assert_eq!(rep_b.items[2].outcome, ExecItemOutcome::Skipped);
    assert_eq!(rep_b.items[4].outcome, ExecItemOutcome::Skipped);
    assert_eq!(rep_b.summary.merged, 3);
    assert_eq!(rep_b.summary.failed, 1);
    assert_eq!(rep_b.summary.skipped, 2);
    assert!(
        trace_b
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e == "merge_end:app-misc/pkg0-1.0:Failed")
    );
    assert_eq!(count_staging_dirs(&tmpdir), 0);

    // Subtest C: Abort via SIGINT drops all buffered PreparedBinpkgs & cancels in-flight staging!
    let cancel = Arc::new(AtomicBool::new(false));
    let trace_c = TraceState::new();
    let mut merger_c = InstrumentedStagingMerger::new(cfg.clone(), Arc::clone(&trace_c));
    let cancel_cb = Arc::clone(&cancel);
    let tmp_for_cb = tmpdir.clone();
    let saw_buffered = Arc::new(AtomicBool::new(false));
    let saw_buf_cb = Arc::clone(&saw_buffered);
    merger_c
        .prepare_gates
        .insert("app-misc/pkg3-1.0".into(), Gate::new());
    merger_c.commit_delay = Duration::from_millis(60);
    merger_c.on_commit_start = Some(Arc::new(move |cpv| {
        if cpv == "app-misc/pkg0-1.0" {
            for _ in 0..50 {
                if count_staging_dirs(&tmp_for_cb) >= 2 {
                    saw_buf_cb.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            cancel_cb.store(true, Ordering::SeqCst);
        }
    }));
    let caps_c = make_caps(
        &trace_c,
        Arc::new(merger_c),
        StaticProbe::new(ample_metrics()),
        Vec::new(),
        Vec::new(),
    );
    let sched_c = Scheduler::new(
        ExecOptions {
            jobs: 4,
            ..ExecOptions::default()
        },
        cancel,
    );
    let rep_c = rt()
        .block_on(sched_c.run(&data, &plan(actions.clone()), &caps_c))
        .unwrap();
    assert!(rep_c.aborted);
    assert!(
        saw_buffered.load(Ordering::SeqCst),
        "expected >= 2 buffered staging dirs before SIGINT"
    );
    assert_eq!(
        rep_c.summary.merged, 1,
        "in-flight commit must finish atomically"
    );
    assert_eq!(
        count_staging_dirs(&tmpdir),
        0,
        "abort must drop every PreparedBinpkg & remove all staging dirs"
    );

    // Subtest D: Low tmpfs (< 512 MiB) throttles lookahead to 1 without deadlocking!
    let trace_d = TraceState::new();
    let merger_d = Arc::new(InstrumentedStagingMerger::new(
        cfg.clone(),
        Arc::clone(&trace_d),
    ));
    let mut low_metrics = ample_metrics();
    low_metrics.tmpdir = Some(TmpdirSnapshot {
        free_bytes: 256 * 1024 * 1024,
        is_tmpfs: true,
        ..Default::default()
    });
    let caps_d = make_caps(
        &trace_d,
        Arc::clone(&merger_d) as Arc<dyn MergeProvider>,
        StaticProbe::new(low_metrics),
        Vec::new(),
        Vec::new(),
    );
    let rep_d = rt()
        .block_on(sched_a.run(&data, &plan(actions), &caps_d))
        .unwrap();
    assert!(rep_d.is_success());
    assert_eq!(rep_d.summary.merged, 6);
    assert_eq!(
        merger_d.max_active_prepare.load(Ordering::SeqCst),
        1,
        "tmpfs < 512 MiB must defer speculative lookahead staging"
    );
    assert_eq!(count_staging_dirs(&tmpdir), 0);

    // Subtest E: Hard blocker (!!) with Binpkg stages new BEFORE unmerging old, and skips
    // unmerging old if new fails during staging!
    let old_unmerge = action(ActionKind::Uninstall, "app-misc/oldblock-1.0");
    let mut new_bin = action(ActionKind::Binpkg, "app-misc/pkg0-1.0");
    new_bin.deps.push(dep(0, DepEdgeKind::HardBlocker));
    let hb_plan = plan(vec![old_unmerge, new_bin]);

    let trace_e1 = TraceState::new();
    let caps_e1 = make_caps(
        &trace_e1,
        Arc::new(InstrumentedStagingMerger::new(
            cfg.clone(),
            Arc::clone(&trace_e1),
        )),
        StaticProbe::new(ample_metrics()),
        Vec::new(),
        Vec::new(),
    );
    let rep_e1 = rt()
        .block_on(sched_a.run(&data, &hb_plan, &caps_e1))
        .unwrap();
    assert!(rep_e1.is_success());
    assert!(
        trace_e1.pos("prepare_ok:app-misc/pkg0-1.0")
            < trace_e1.pos("unmerge:app-misc/oldblock-1.0")
    );
    assert!(
        trace_e1.pos("unmerge:app-misc/oldblock-1.0") < trace_e1.pos("commit_ok:app-misc/pkg0-1.0")
    );

    let trace_e2 = TraceState::new();
    let mut fail_hb = InstrumentedStagingMerger::new(cfg, Arc::clone(&trace_e2));
    fail_hb
        .fail_prepare
        .insert("app-misc/pkg0-1.0".into(), "corrupt gpkg".into());
    let caps_e2 = make_caps(
        &trace_e2,
        Arc::new(fail_hb),
        StaticProbe::new(ample_metrics()),
        Vec::new(),
        Vec::new(),
    );
    let rep_e2 = rt()
        .block_on(sched_b.run(&data, &hb_plan, &caps_e2))
        .unwrap();
    assert_eq!(rep_e2.items[0].outcome, ExecItemOutcome::Skipped);
    assert_eq!(rep_e2.items[1].outcome, ExecItemOutcome::Failed);
    assert!(
        !trace_e2
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.starts_with("unmerge:")),
        "old hard-blocked package must NEVER be unmerged when replacement staging fails"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn real_portage_multi_binpkg_differential_parity() {
    if !has_python_portage() {
        return;
    }

    let pkgs_dir = temp_dir("diff-parity-pkgs");
    let lib1 = build_elf64_le(3, Some("libfoo.so.1"), &[]);
    let lib2 = build_elf64_le(3, Some("libfoo.so.2"), &[]);
    let consumer_elf = build_elf64_le(2, None, &["libfoo.so.1"]);

    let p_legacy = build_gpkg(
        &pkgs_dir.join("app-misc/legacy-1.0.gpkg.tar"),
        "app-misc/legacy-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/legacy", 0o755, b"legacy-tool\n")],
    );
    let p_plain = build_gpkg(
        &pkgs_dir.join("app-misc/plain-1.0.gpkg.tar"),
        "app-misc/plain-1.0",
        "0",
        &[],
        &[
            PkgItem::File("usr/bin/plain", 0o755, b"#!/bin/sh\necho plain\n"),
            PkgItem::Symlink("usr/bin/plain-link", "plain"),
            PkgItem::File("usr/share/info/demo.info", 0o644, DEMO_INFO_FILE),
        ],
    );
    let p_foo1 = build_gpkg(
        &pkgs_dir.join("dev-libs/foo-1.0.gpkg.tar"),
        "dev-libs/foo-1.0",
        "0",
        &[(
            "NEEDED.ELF.2",
            "X86_64;/usr/lib64/libfoo.so.1;libfoo.so.1;;;x86_64\n",
        )],
        &[PkgItem::File("usr/lib64/libfoo.so.1", 0o755, &lib1)],
    );
    let p_consumer = build_gpkg(
        &pkgs_dir.join("app-misc/consumer-1.0.gpkg.tar"),
        "app-misc/consumer-1.0",
        "0",
        &[(
            "NEEDED.ELF.2",
            "X86_64;/usr/bin/consumer;;;libfoo.so.1;x86_64\n",
        )],
        &[PkgItem::File("usr/bin/consumer", 0o755, &consumer_elf)],
    );
    let p_foo2 = build_gpkg(
        &pkgs_dir.join("dev-libs/foo-2.0.gpkg.tar"),
        "dev-libs/foo-2.0",
        "0",
        &[(
            "NEEDED.ELF.2",
            "X86_64;/usr/lib64/libfoo.so.2;libfoo.so.2;;;x86_64\n",
        )],
        &[PkgItem::File("usr/lib64/libfoo.so.2", 0o755, &lib2)],
    );
    let p_cfg = build_gpkg(
        &pkgs_dir.join("app-misc/cfgdemo-1.0.gpkg.tar"),
        "app-misc/cfgdemo-1.0",
        "0",
        &[],
        &[
            PkgItem::File("etc/demo.conf", 0o644, b"upstream-default=2\n"),
            PkgItem::File("usr/share/cfgdemo/info.txt", 0o644, b"cfgdemo\n"),
        ],
    );
    let p_modern = build_gpkg(
        &pkgs_dir.join("app-misc/modern-2.0.gpkg.tar"),
        "app-misc/modern-2.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/modern", 0o755, b"modern-tool\n")],
    );

    let extra_conf = "CONFIG_PROTECT=\"/etc\"\n\
                      CONFIG_PROTECT_MASK=\"/etc/env.d\"\n\
                      FEATURES=\"preserve-libs protect-owned config-protect-if-modified binpkg-docompress binpkg-dostrip -binpkg-request-signature\"\n";
    let env_a = RealPortageEnv::new("diff-parity-portage", extra_conf).with_main_repo();
    let env_b = RealPortageEnv::new("diff-parity-native", extra_conf).with_main_repo();

    let wave_entries = || {
        vec![
            local_binpkg_entry("app-misc/plain-1.0", "0", p_plain.clone()),
            local_binpkg_entry("dev-libs/foo-1.0", "0", p_foo1.clone()),
            local_binpkg_entry("app-misc/consumer-1.0", "0", p_consumer.clone()),
            local_binpkg_entry("dev-libs/foo-2.0", "0", p_foo2.clone()),
            local_binpkg_entry("app-misc/cfgdemo-1.0", "0", p_cfg.clone()),
            local_binpkg_entry("app-misc/modern-2.0", "0", p_modern.clone()),
        ]
    };

    let build_wave_plan = || -> ResolvePlan {
        let a0 = action(ActionKind::Binpkg, "app-misc/plain-1.0");
        let a1 = action(ActionKind::Binpkg, "dev-libs/foo-1.0");
        let mut a2 = action(ActionKind::Binpkg, "app-misc/consumer-1.0");
        a2.deps.push(dep(1, DepEdgeKind::Rdepend));
        let mut a3 = action(ActionKind::Binpkg, "dev-libs/foo-2.0");
        a3.deps.push(dep(2, DepEdgeKind::Rdepend));
        let a4 = action(ActionKind::Binpkg, "app-misc/cfgdemo-1.0");
        let a5 = action(ActionKind::Binpkg, "app-misc/modern-2.0");
        let mut a6 = action(ActionKind::Uninstall, "app-misc/legacy-1.0");
        a6.deps.push(dep(5, DepEdgeKind::SoftBlocker));
        plan(vec![a0, a1, a2, a3, a4, a5, a6])
    };

    let runtime = rt();
    for (env, use_native) in [(&env_a, false), (&env_b, true)] {
        fs::create_dir_all(env.root.join("etc/env.d")).unwrap();
        fs::write(
            env.root.join("etc/env.d/00basic"),
            b"LDPATH=\"/usr/lib64\"\n",
        )
        .unwrap();
        fs::write(env.root.join("etc/ld.so.conf"), b"/usr/lib64\n").unwrap();
        let setup_provider: Arc<dyn MergeProvider> = if use_native {
            Arc::new(env.native_provider())
        } else {
            Arc::new(env.portage_provider())
        };
        let legacy_task = BinpkgMergeTask {
            cpv: "app-misc/legacy-1.0".into(),
            slot: "0".into(),
            pkg_path: p_legacy.clone(),
            build_id: None,
            repo: Some("gentoo".into()),
            binhost: None,
        };
        runtime
            .block_on(setup_provider.merge_binpkg(&legacy_task))
            .unwrap();
        runtime
            .block_on(setup_provider.finalize_wave(&[], &[]))
            .unwrap();
        fs::create_dir_all(env.root.join("etc")).unwrap();
        fs::write(env.root.join("etc/demo.conf"), b"user-custom=1\n").unwrap();
        fs::create_dir_all(env.root.join("var/lib/portage")).unwrap();
        fs::write(
            env.root.join("var/lib/portage/world"),
            "app-misc/keep\napp-misc/legacy\n",
        )
        .unwrap();
    }

    let targets = vec![
        "app-misc/plain".into(),
        "app-misc/consumer".into(),
        "app-misc/cfgdemo".into(),
        "app-misc/modern".into(),
    ];
    let deselect = vec!["app-misc/legacy".into()];
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 4,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );

    // Root A: PortageMergeProvider (--merge=portage)
    let trace_a = TraceState::new();
    let data_a = solver_data_with_binpkgs(&env_a.root, &env_a.tmpdir, wave_entries());
    let caps_a = make_caps(
        &trace_a,
        Arc::new(env_a.portage_provider()),
        StaticProbe::new(ample_metrics()),
        targets.clone(),
        deselect.clone(),
    );
    let rep_a = runtime
        .block_on(sched.run(&data_a, &build_wave_plan(), &caps_a))
        .unwrap();

    // Root B: NativeMergeProvider (--merge=native: parallel staging + zero-Python finalize_wave!)
    let trace_b = TraceState::new();
    let data_b = solver_data_with_binpkgs(&env_b.root, &env_b.tmpdir, wave_entries());
    let native_b = make_no_python_native_provider(&env_b.root, &env_b.cfg_root, &env_b.tmpdir);
    let caps_b = make_caps(
        &trace_b,
        native_b,
        StaticProbe::new(ample_metrics()),
        targets,
        deselect,
    );
    let rep_b = runtime
        .block_on(sched.run(&data_b, &build_wave_plan(), &caps_b))
        .unwrap();

    assert!(rep_a.is_success(), "Portage wave failed: {rep_a:#?}");
    assert!(rep_b.is_success(), "Native wave failed: {rep_b:#?}");
    assert_eq!(rep_a.summary.merged, 6);
    assert_eq!(rep_b.summary.merged, 6);
    assert_eq!(rep_a.summary.unmerged, 1);
    assert_eq!(rep_b.summary.unmerged, 1);

    // 1. Entire merged filesystem tree parity.
    assert_eq!(
        snapshot_merged_fs(&env_a.root),
        snapshot_merged_fs(&env_b.root),
        "merged filesystem tree mismatch between Portage and NativeMergeProvider"
    );
    assert!(env_b.root.join("etc/._cfg0000_demo.conf").is_file());
    assert!(!env_b.root.join("usr/bin/legacy").exists());
    assert!(env_b.root.join("usr/lib64/libfoo.so.1").is_file());
    assert!(env_b.root.join("usr/lib64/libfoo.so.2").is_file());
    // Findings #2, #3, #4 parity checks:
    assert_eq!(
        fs::read_to_string(env_a.root.join("etc/environment.d/10-gentoo-env.conf")).unwrap(),
        fs::read_to_string(env_b.root.join("etc/environment.d/10-gentoo-env.conf")).unwrap(),
        "environment.d parity mismatch"
    );
    assert!(
        !env_b.root.join("var/cache/ldconfig/aux-cache").exists(),
        "isolated glibc-less root must not create spurious ldconfig aux-cache"
    );
    if Path::new("/usr/bin/install-info").exists() {
        assert_eq!(
            fs::read_to_string(env_a.root.join("usr/share/info/dir")).unwrap(),
            fs::read_to_string(env_b.root.join("usr/share/info/dir")).unwrap(),
            "usr/share/info/dir parity mismatch between portage and native"
        );
    }

    // 2. VDB parity across all installed packages.
    for removed in ["app-misc/legacy-1.0", "dev-libs/foo-1.0"] {
        assert!(!env_a.root.join("var/db/pkg").join(removed).exists());
        assert!(!env_b.root.join("var/db/pkg").join(removed).exists());
    }
    for cpv in [
        "app-misc/plain-1.0",
        "dev-libs/foo-2.0",
        "app-misc/consumer-1.0",
        "app-misc/cfgdemo-1.0",
        "app-misc/modern-2.0",
    ] {
        let va = env_a.root.join("var/db/pkg").join(cpv);
        let vb = env_b.root.join("var/db/pkg").join(cpv);
        assert_eq!(
            parse_contents_entries(&va.join("CONTENTS")),
            parse_contents_entries(&vb.join("CONTENTS")),
            "CONTENTS mismatch for {cpv}"
        );
        for key in ["SLOT", "SIZE", "BINPKGMD5"] {
            assert_eq!(
                fs::read_to_string(va.join(key)).unwrap().trim(),
                fs::read_to_string(vb.join(key)).unwrap().trim(),
                "{key} mismatch for {cpv}"
            );
        }
        if va.join("NEEDED.ELF.2").is_file() || vb.join("NEEDED.ELF.2").is_file() {
            assert_eq!(
                fs::read_to_string(va.join("NEEDED.ELF.2")).unwrap().trim(),
                fs::read_to_string(vb.join("NEEDED.ELF.2")).unwrap().trim(),
                "NEEDED.ELF.2 mismatch for {cpv}"
            );
        }
        let (fmt_b, kv_b) = parse_metadata_kv(&vb.join("metadata"));
        assert!(fmt_b, "Native VDB metadata missing #format=1 for {cpv}");
        assert_eq!(kv_b.get("SLOT").map(String::as_str), Some("0"));
        if va.join("metadata").is_file() {
            let (fmt_a, kv_a) = parse_metadata_kv(&va.join("metadata"));
            assert!(fmt_a);
            for k in ["SLOT", "EAPI", "DEFINED_PHASES", "CATEGORY", "PF"] {
                if kv_a.contains_key(k) {
                    assert_eq!(kv_a.get(k), kv_b.get(k), "metadata {k} mismatch for {cpv}");
                }
            }
        }
    }

    // 3. preserved_libs_registry parity.
    let reg_a =
        parse_preserved_registry(&env_a.root.join("var/lib/portage/preserved_libs_registry"));
    let reg_b =
        parse_preserved_registry(&env_b.root.join("var/lib/portage/preserved_libs_registry"));
    assert_eq!(reg_a, reg_b, "preserved_libs_registry mismatch");
    assert_eq!(reg_b["dev-libs/foo:0"].0, "dev-libs/foo-2.0");
    assert!(reg_b["dev-libs/foo:0"].1.contains("/usr/lib64/libfoo.so.1"));

    // 4. @world + ExecReport parity.
    assert_eq!(
        fs::read_to_string(env_a.root.join("var/lib/portage/world")).unwrap(),
        fs::read_to_string(env_b.root.join("var/lib/portage/world")).unwrap(),
        "@world file mismatch"
    );
    assert_eq!(
        rep_a.recorded_world.iter().collect::<BTreeSet<_>>(),
        rep_b.recorded_world.iter().collect::<BTreeSet<_>>(),
        "recorded_world mismatch"
    );
    assert_eq!(rep_a.deselected_world, rep_b.deselected_world);
    assert_eq!(
        strip_root_prefix(&env_a.root, &rep_a.protected_files),
        strip_root_prefix(&env_b.root, &rep_b.protected_files),
        "protected_files mismatch"
    );
    assert_eq!(
        rep_a.preserved_libs, rep_b.preserved_libs,
        "preserved_libs mismatch"
    );

    // 5. Zero leaked staging directories under tmpdir.
    assert_eq!(count_staging_dirs(&env_b.tmpdir), 0);
    let _ = fs::remove_dir_all(&pkgs_dir);
}
