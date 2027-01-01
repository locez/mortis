use std::time::Duration;

use super::*;
use mortis_store::config::PortageConfig;

fn profile_for(cpv: &str) -> PackageProfile {
    classify_package(
        cpv,
        None,
        None,
        &PortageConfig::default(),
        CheckreqsSpec::default(),
        None,
    )
}

fn get_env<'a>(env: &'a BuildEnv, k: &str) -> Option<&'a str> {
    env.env_vars
        .iter()
        .find(|(ek, _)| ek == k)
        .map(|(_, v)| v.as_str())
}

#[test]
fn safety_margin_and_max_heavy_scale_cleanly() {
    assert_eq!(safety_margin_bytes(GIB), 256 * MIB);
    assert_eq!(safety_margin_bytes(2 * GIB), 512 * MIB);
    assert_eq!(safety_margin_bytes(6 * GIB), (6 * GIB * 15) / 100);
    assert_eq!(safety_margin_bytes(16 * GIB), 2 * GIB);
    assert_eq!(safety_margin_bytes(128 * GIB), 2 * GIB);

    assert_eq!(max_heavy_concurrent(4, Some(6 * GIB)), 1);
    assert_eq!(max_heavy_concurrent(4, Some(32 * GIB)), 1);
    assert_eq!(max_heavy_concurrent(8, Some(32 * GIB)), 2);
    assert_eq!(max_heavy_concurrent(16, Some(15 * GIB)), 2);
    assert_eq!(max_heavy_concurrent(16, Some(24 * GIB)), 2);
    assert_eq!(max_heavy_concurrent(64, Some(32 * GIB)), 3);
    assert_eq!(max_heavy_concurrent(32, Some(128 * GIB)), 4);

    assert_eq!(auto_build_jobs_from(4, Some(6 * GIB)), 2);
    assert_eq!(auto_build_jobs_from(4, Some(32 * GIB)), 2);
    assert_eq!(auto_build_jobs_from(16, Some(15 * GIB)), 7);
    assert_eq!(auto_build_jobs_from(32, Some(128 * GIB)), 8);
}

#[test]
fn macro_gates_enforce_psi_mega_heavy_tmpfs_and_universal_slot_saturation() {
    let ctrl = AdmissionController::new(AdmissionConfig {
        max_jobs: 4,
        ..Default::default()
    });
    let now = Instant::now();
    let std_pkg = profile_for("dev-libs/foo-1.0");
    let llvm = profile_for("llvm-core/llvm-19.1.0");
    assert_eq!(llvm.tier, PackageTier::Mega);

    let ok_metrics = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 32 * GIB,
            available_bytes: 16 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 20 * GIB,
            is_tmpfs: false,
            ..Default::default()
        }),
        load_avg_1m: Some(1.0),
        total_cores: 8,
        ..Default::default()
    };
    let mut aimd = AimdState::new(8, true);
    let caps = ExistingCaps::default();

    // PSI hot exempts active.total == 0, pauses active.total > 0.
    let mut hot_psi = ok_metrics.clone();
    hot_psi.psi = Some(PsiSnapshot {
        some_avg10: 5.5,
        ..Default::default()
    });
    assert!(matches!(
        ctrl.evaluate_macro(
            &std_pkg,
            &caps,
            &ActiveBuilds::default(),
            &hot_psi,
            &mut aimd,
            8,
            true,
            true,
            false,
            now,
        ),
        AdmissionDecision::Admit { can_fifo: true, .. }
    ));
    let active_one = ActiveBuilds {
        total: 1,
        fifo_count: 1,
        ..Default::default()
    };
    assert_eq!(
        ctrl.evaluate_macro(
            &std_pkg,
            &caps,
            &active_one,
            &hot_psi,
            &mut aimd,
            8,
            true,
            true,
            false,
            now
        ),
        AdmissionDecision::Deny(AdmissionReason::PsiPressure)
    );

    // Universal Gate 8 blocks BOTH FifoShared and StaticBounded when target slots are saturated.
    let mut aimd_small = AimdState::new(4, true);
    let saturated = ActiveBuilds {
        total: 2,
        fifo_count: 2,
        non_fifo_reserved: 2,
        ..Default::default()
    };
    assert_eq!(
        ctrl.evaluate_macro(
            &std_pkg,
            &caps,
            &saturated,
            &ok_metrics,
            &mut aimd_small,
            4,
            true,
            true,
            false,
            now,
        ),
        AdmissionDecision::Deny(AdmissionReason::SlotBudgetSaturated)
    );

    // Mega concurrency limit: 24 GiB tmpfs denies 2nd Mega, 110 GiB allows 2nd but denies 3rd.
    let active_one_mega = ActiveBuilds {
        total: 1,
        fifo_count: 1,
        compiling_mega: 1,
        unmat_ram_bytes: 8 * GIB,
        unmat_tmpfs_bytes: 6 * GIB,
        ..Default::default()
    };
    let tight_tmpfs = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 32 * GIB,
            available_bytes: 24 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 20 * GIB,
            is_tmpfs: true,
            ..Default::default()
        }),
        total_cores: 16,
        ..Default::default()
    };
    assert_eq!(
        ctrl.evaluate_macro(
            &llvm,
            &caps,
            &active_one_mega,
            &tight_tmpfs,
            &mut aimd,
            16,
            true,
            true,
            false,
            now,
        ),
        AdmissionDecision::Deny(AdmissionReason::MegaLimit)
    );
    let huge = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 128 * GIB,
            available_bytes: 110 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 64 * GIB,
            is_tmpfs: true,
            ..Default::default()
        }),
        total_cores: 32,
        ..Default::default()
    };
    let mut aimd32 = AimdState::new(32, true);
    assert!(matches!(
        ctrl.evaluate_macro(
            &llvm,
            &caps,
            &active_one_mega,
            &huge,
            &mut aimd32,
            32,
            true,
            true,
            false,
            now,
        ),
        AdmissionDecision::Admit { .. }
    ));
    let active_two_mega = ActiveBuilds {
        compiling_mega: 2,
        total: 2,
        fifo_count: 2,
        ..active_one_mega
    };
    assert_eq!(
        ctrl.evaluate_macro(
            &llvm,
            &caps,
            &active_two_mega,
            &huge,
            &mut aimd32,
            32,
            true,
            true,
            false,
            now,
        ),
        AdmissionDecision::Deny(AdmissionReason::MegaLimit)
    );
}

#[test]
fn build_env_honors_emake_ninja_l0_cargo_caps_and_non_fifo_defense() {
    let ctrl = AdmissionController::new(AdmissionConfig::default());
    let js = FifoJobserver::new(16).unwrap();

    // 1. Explicit package.env -j1 -> detached, all tools capped to 1.
    let caps_j1 = ExistingCaps {
        make_jobs: Some(1),
        raw_makeopts: Some("-j1 -l 4".into()),
        ..Default::default()
    };
    let std_pkg = profile_for("dev-libs/foo-1.0");
    assert!(!AdmissionController::can_attach_fifo(
        &std_pkg, &caps_j1, 16, true, true
    ));
    let env1 = ctrl.build_env_os(
        ParallelismMode::StaticBounded { jobs: 1 },
        &caps_j1,
        Some(&js),
        true,
        None,
    );
    assert_eq!(
        (env1.parallel_jobs, env1.jobserver_fifo.is_some()),
        (1, false)
    );
    assert_eq!(get_env(&env1, "NINJAOPTS"), Some("-j1"));
    assert_eq!(get_env(&env1, "CARGO_BUILD_JOBS"), Some("1"));
    assert_eq!(get_env(&env1, "GOMAXPROCS"), Some("1"));
    assert!(env1.env_remove.contains(&"MAKEOPTS".to_owned()));
    assert!(env1.env_remove.contains(&"MAKEFLAGS".to_owned()));

    // 2. Explicit CARGO_BUILD_JOBS < pool_cap or ANY explicit CMAKE_BUILD_PARALLEL_LEVEL detaches FIFO.
    let caps_cargo2 = ExistingCaps {
        make_jobs: Some(16),
        cargo_jobs: Some(2),
        ..Default::default()
    };
    assert!(!AdmissionController::can_attach_fifo(
        &std_pkg,
        &caps_cargo2,
        16,
        true,
        true
    ));
    let caps_cmake16 = ExistingCaps {
        make_jobs: Some(16),
        cmake_jobs: Some(16),
        ..Default::default()
    };
    assert!(!AdmissionController::can_attach_fifo(
        &std_pkg,
        &caps_cmake16,
        16,
        true,
        true
    ));

    // 3. FifoShared with make.conf `MAKEOPTS="-j16 -Otarget -l28"`, `NINJAOPTS="-j16"`, `GOMAXPROCS=16`:
    //    - Preserves `-Otarget -l28` inside `MAKEFLAGS` for Portage `emake`.
    //    - Emits `NINJAOPTS="-l0"`, removes `CMAKE_BUILD_PARALLEL_LEVEL` (never `""`), and clamps `GOMAXPROCS=4`.
    let caps_conf = ExistingCaps {
        make_jobs: Some(16),
        raw_makeopts: Some("-j16 -Otarget -l28".into()),
        ninja_jobs: Some(16),
        raw_ninjaopts: Some("-j16".into()),
        gomaxprocs: Some(16),
        ..Default::default()
    };
    assert!(AdmissionController::can_attach_fifo(
        &std_pkg, &caps_conf, 16, true, true
    ));
    let env_fifo = ctrl.build_env_os(
        ParallelismMode::FifoShared { safe_k: 4 },
        &caps_conf,
        Some(&js),
        true,
        Some(OsStr::new("/dev/null")),
    );
    assert!(env_fifo.jobserver_fifo.is_some());
    assert_eq!(get_env(&env_fifo, "MAKEOPTS"), Some("-Otarget -l28"));
    assert_eq!(
        get_env(&env_fifo, "MAKEFLAGS"),
        Some(
            format!(
                "-Otarget -l28 -j4 --jobserver-auth=fifo:{}",
                js.path().display()
            )
            .as_str()
        )
    );
    assert_eq!(get_env(&env_fifo, "NINJAOPTS"), Some("-l0"));
    assert_eq!(get_env(&env_fifo, "CMAKE_BUILD_PARALLEL_LEVEL"), None);
    assert!(
        env_fifo
            .env_remove
            .contains(&"CMAKE_BUILD_PARALLEL_LEVEL".to_owned())
    );
    assert_eq!(get_env(&env_fifo, "GOMAXPROCS"), Some("4"));

    // 4. FifoShared when `raw_ninjaopts`/`cmake_jobs` are None removes both cleanly.
    let caps_no_ninja = ExistingCaps {
        make_jobs: Some(16),
        raw_makeopts: Some("-j16".into()),
        ..Default::default()
    };
    let env_no_ninja = ctrl.build_env_os(
        ParallelismMode::FifoShared { safe_k: 6 },
        &caps_no_ninja,
        Some(&js),
        true,
        None,
    );
    assert!(env_no_ninja.env_remove.contains(&"NINJAOPTS".to_owned()));
    assert!(
        env_no_ninja
            .env_remove
            .contains(&"CMAKE_BUILD_PARALLEL_LEVEL".to_owned())
    );

    // 5. FifoShared when `!ninja_supports_fifo` still sets bounded `NINJAOPTS="-j6"` & `CMAKE_BUILD_PARALLEL_LEVEL=6`.
    let env_old_ninja = ctrl.build_env_os(
        ParallelismMode::FifoShared { safe_k: 6 },
        &caps_no_ninja,
        Some(&js),
        false,
        None,
    );
    assert_eq!(get_env(&env_old_ninja, "NINJAOPTS"), Some("-j6"));
    assert_eq!(
        get_env(&env_old_ninja, "CMAKE_BUILD_PARALLEL_LEVEL"),
        Some("6")
    );

    // 6. Panic-free safe_k when target == 1 & compute_static_k uses admission_headroom (not sibling RSS).
    assert_eq!(
        AdmissionController::compute_fifo_safe_k(1, 2, &ExistingCaps::default()),
        1
    );
    let heavy = profile_for("dev-qt/qtbase-6.8");
    let sib_active = ActiveBuilds {
        total: 1,
        live_total_ram_bytes: 8 * GIB,
        ..Default::default()
    };
    let tight_m = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 16 * GIB,
            available_bytes: 4 * GIB,
        }),
        total_cores: 16,
        ..Default::default()
    };
    // Only 2 GiB headroom left -> 2 GiB / 768 MiB = 2 threads (must NOT credit sibling's 8 GiB RSS!).
    assert_eq!(
        ctrl.compute_static_k(
            &heavy,
            &ExistingCaps::default(),
            &sib_active,
            &tight_m,
            16,
            2 * GIB,
            false,
            1
        ),
        2
    );
    // `static_user_cap` honors `CMAKE_BUILD_PARALLEL_LEVEL=2` on both NinjaFamily and FifoMake.
    let caps_cmake2 = ExistingCaps {
        make_jobs: Some(16),
        cmake_jobs: Some(2),
        ..Default::default()
    };
    assert_eq!(static_user_cap(BuildToolKind::NinjaFamily, &caps_cmake2), 2);
    assert_eq!(static_user_cap(BuildToolKind::FifoMake, &caps_cmake2), 2);
}

#[test]
fn aimd_pure_r_live_tmpfs_no_phantom_emergency_and_tier_clamp_works() {
    let t0 = Instant::now();
    let cfg = AdmissionConfig {
        max_jobs: 4,
        ..Default::default()
    };
    let mut aimd = AimdState::new(8, true);

    // S5 regression (#10 Defect 2): M_avail=4 GiB, unmat_tmpfs=4 GiB, PSI=0 must stay GREEN!
    let s5_metrics = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 16 * GIB,
            available_bytes: 4 * GIB,
        }),
        psi: Some(PsiSnapshot::default()),
        total_cores: 8,
        ..Default::default()
    };
    let active = ActiveBuilds {
        total: 1,
        fifo_count: 1,
        live_fifo_ram_bytes: 2 * GIB,
        live_total_ram_bytes: 2 * GIB,
        live_rss_ok: true,
        unmat_tmpfs_bytes: 4 * GIB,
        max_fifo_per_thread_bytes: 1536 * MIB,
        ..Default::default()
    };
    let out = aimd.tick(t0, &active, &s5_metrics, Some(2), false, Some(0), &cfg);
    assert_eq!(out.pressure, PressureLevel::Green);

    // S2a regression (#10 Defect 4a): 2 Standard at target=26 -> llvm enters -> immediate clamp!
    let mut aimd32 = AimdState::new(32, true);
    let s2a_metrics = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 16 * GIB,
            available_bytes: 12 * GIB,
        }),
        total_cores: 32,
        ..Default::default()
    };
    let std_active = ActiveBuilds {
        total: 2,
        fifo_count: 2,
        max_fifo_per_thread_bytes: 384 * MIB,
        ..Default::default()
    };
    assert_eq!(
        aimd32.clamp_for_admission(&std_active, &s2a_metrics, None, false, None, true),
        26
    );
    let with_llvm = ActiveBuilds {
        total: 3,
        fifo_count: 3,
        compiling_mega: 1,
        max_fifo_per_thread_bytes: 1536 * MIB,
        max_fifo_link_headroom_bytes: 5 * GIB,
        ..std_active
    };
    let clamped = aimd32.clamp_for_admission(&with_llvm, &s2a_metrics, None, false, None, false);
    assert!((4..=6).contains(&clamped), "expected 4..=6, got {clamped}");
    // Blocker #4: non-FIFO peak RAM added to `unmat_non_fifo_ram_bytes` reduces FIFO pool ceiling.
    let mut aimd_nf = AimdState::new(16, true);
    let nf_metrics = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 16 * GIB,
            available_bytes: 10 * GIB,
        }),
        total_cores: 16,
        ..Default::default()
    };
    let with_non_fifo = ActiveBuilds {
        total: 2,
        fifo_count: 1,
        non_fifo_reserved: 2,
        unmat_non_fifo_ram_bytes: 5 * GIB,
        max_fifo_per_thread_bytes: 768 * MIB,
        ..Default::default()
    };
    // base_pool = 10 - 2 - 5 = 3 GiB -> fifo_ceil = 3 GiB / 768 MiB = 4 -> total = 4 + 2 = 6.
    assert_eq!(
        aimd_nf.clamp_for_admission(&with_non_fifo, &nf_metrics, None, false, None, false),
        6
    );

    // #12 polish: host foreground CPU courtesy cap disabled under cgroup CPU quota.
    let mut aimd_cg = AimdState::new(4, true);
    let m1 = HostMetrics {
        total_cores: 4,
        cgroup_cpu_constrained: true,
        cpu_stat: Some(CpuStatSample {
            user: 100,
            nice: 0,
            busy: 100,
            total: 100,
        }),
        ..Default::default()
    };
    let m2 = HostMetrics {
        cpu_stat: Some(CpuStatSample {
            user: 200,
            nice: 0,
            busy: 200,
            total: 200,
        }),
        ..m1.clone()
    };
    let _ = aimd_cg.tick(t0, &ActiveBuilds::default(), &m1, None, false, None, &cfg);
    let _ = aimd_cg.tick(
        t0 + Duration::from_millis(500),
        &ActiveBuilds::default(),
        &m2,
        None,
        false,
        None,
        &cfg,
    );
    assert_eq!(aimd_cg.cpu_courtesy_ceiling(&m2), 4);
}

#[test]
fn load_average_hysteresis_and_throttle_formatting() {
    let t0 = Instant::now();
    let mut aimd = AimdState::new(8, true);
    // Enter pause above 10.0, stay paused at 9.5 (> 9.0), exit at 9.0, pace for 2s at 8.0 (> 7.5).
    assert!(!aimd.check_load_average(10.0, 10.5, t0));
    assert!(!aimd.check_load_average(10.0, 9.5, t0 + Duration::from_secs(1)));
    assert!(aimd.check_load_average(10.0, 9.0, t0 + Duration::from_secs(2)));
    aimd.note_load_admitted(t0 + Duration::from_secs(2));
    assert!(!aimd.check_load_average(10.0, 8.0, t0 + Duration::from_secs(3)));
    assert!(aimd.check_load_average(10.0, 8.0, t0 + Duration::from_secs(4)));

    let ctrl = AdmissionController::new(AdmissionConfig {
        max_jobs: 4,
        load_average: Some(28.0),
        ..Default::default()
    });
    let active = ActiveBuilds {
        total: 1,
        unmat_ram_bytes: GIB,
        unmat_tmpfs_bytes: 512 * MIB,
        ..Default::default()
    };
    let metrics = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 32 * GIB,
            available_bytes: (36 * GIB) / 10,
        }),
        load_avg_1m: Some(29.4),
        total_cores: 16,
        ..Default::default()
    };
    assert_eq!(
        ctrl.format_throttle_reason(AdmissionReason::ConcurrencyLimit, &active, &metrics),
        None
    );
    assert_eq!(
        ctrl.format_throttle_reason(AdmissionReason::LoadAverage, &active, &metrics)
            .as_deref(),
        Some("load 29.4 > 28.0")
    );
    assert_eq!(
        ctrl.format_throttle_reason(AdmissionReason::IoPsiPressure, &active, &metrics)
            .as_deref(),
        Some("PSI I/O")
    );
    assert_eq!(
        ctrl.format_throttle_reason(AdmissionReason::LowMemory, &active, &metrics)
            .as_deref(),
        Some("RAM 2.1 GiB free")
    );

    // Blind-review regressions: IO PSI -> IoPsiPressure, Yellow->Emergency skips cooldown,
    // reset_on_idle clears stale pressure, and cgroup_cpu_constrained leak triggers drain.
    let mut a = AimdState::new(12, true);
    let act = ActiveBuilds {
        total: 1,
        fifo_count: 1,
        max_fifo_per_thread_bytes: 512 * MIB,
        ..Default::default()
    };
    let io_m = HostMetrics {
        io_psi: Some(PsiSnapshot {
            full_avg10: 15.0,
            ..Default::default()
        }),
        mem: Some(MemSnapshot {
            total_bytes: 16 * GIB,
            available_bytes: 10 * GIB,
        }),
        total_cores: 12,
        ..Default::default()
    };
    let o_io = a.tick(t0, &act, &io_m, Some(6), false, Some(1), ctrl.config());
    assert_eq!(o_io.pressure, PressureLevel::YellowShrink);
    assert_eq!(
        a.admission_pause_reason(t0),
        Some(AdmissionReason::IoPsiPressure)
    );
    assert_eq!(o_io.target_slots, 10);
    // Escalate to Emergency 500ms later (< 1.5s Yellow cooldown): must halve immediately!
    let em_m = HostMetrics {
        psi: Some(PsiSnapshot {
            full_avg10: 5.0,
            ..Default::default()
        }),
        ..io_m.clone()
    };
    let o_em = a.tick(
        t0 + Duration::from_millis(500),
        &act,
        &em_m,
        Some(6),
        false,
        Some(1),
        ctrl.config(),
    );
    assert_eq!(o_em.target_slots, 5);
    a.reset_on_idle();
    assert_eq!(a.pressure(), PressureLevel::Green);
    assert_eq!(a.admission_pause_reason(t0 + Duration::from_secs(1)), None);

    // Cgroup-constrained container still triggers drain-to-reseed on suspected leak even if host CPU is busy.
    let cg_m = HostMetrics {
        total_cores: 4,
        cgroup_cpu_constrained: true,
        cpu_stat: Some(CpuStatSample {
            user: 0,
            nice: 90,
            busy: 90,
            total: 100,
        }),
        ..Default::default()
    };
    let mut cg_a = AimdState::new(4, true);
    let _ = cg_a.tick(t0, &act, &cg_m, Some(1), true, Some(0), ctrl.config());
    let o_cg = cg_a.tick(
        t0 + Duration::from_secs(6),
        &act,
        &cg_m,
        Some(1),
        true,
        Some(0),
        ctrl.config(),
    );
    assert!(o_cg.trigger_drain_to_reseed);
}
