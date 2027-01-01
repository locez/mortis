//! Unit tests for `weave_dash`: new telemetry rows (`Pretend`, `AdmissionStatus`,
//! `BuildPhase`, `FetchRetry`, `FinalizeStarted`), dynamic terminal height
//! capping, standalone `DashMode::Fetch` dashboard, and `OSC 9;4` + `xterm-title`.

use std::path::PathBuf;

use mortis_plan::{ActionKind, ExecItemReport, ItemKind, ItemReport};

use super::*;

const PLAIN: Style = Style::new(false);
const ANSI: Style = Style::new(true);

#[test]
fn vertical_tree_dashboard_shows_progress_fetch_tree_build_tree_and_merge() {
    let t0 = Instant::now();
    let mut s = LiveState::new(16, 4, DashMode::Weave, t0);

    // 6 merged packages
    for i in 0..6 {
        let item = ExecItemReport {
            kind: ActionKind::Ebuild,
            cpv: format!("sys-devel/pkg-{i}-1.0"),
            slot: "0".into(),
            outcome: ExecItemOutcome::Merged,
            barrier: false,
            log_path: None,
            elapsed_ms: 1200,
            build_elapsed_ms: None,
            message: None,
        };
        s.apply(&ExecEvent::MergeFinished { item: &item }, t0);
    }

    // 2 active downloads with streaming speed (5s window ending at `now`)
    let now = t0 + Duration::from_secs(54);
    let mib = 1024 * 1024;
    s.apply(
        &ExecEvent::FetchProgress {
            cpv: "x11-drivers/nvidia-drivers-595",
            name: "NVIDIA-Linux.run",
            bytes: 0,
            total: Some(328 * mib),
            done: false,
        },
        now - Duration::from_secs(5),
    );
    s.apply(
        &ExecEvent::FetchProgress {
            cpv: "x11-drivers/nvidia-drivers-595",
            name: "NVIDIA-Linux.run",
            bytes: 142 * mib,
            total: Some(328 * mib),
            done: false,
        },
        now,
    );
    s.apply(
        &ExecEvent::FetchProgress {
            cpv: "www-client/firefox-bin-136",
            name: "firefox-bin.tar.xz",
            bytes: 41 * mib,
            total: Some(89 * mib),
            done: false,
        },
        now,
    );

    // 4 parallel builds started at staggered times (oldest first in tree)
    for (cpv, age) in [
        ("app-text/doxygen-1.16.1", 54),
        ("app-shells/atuin-18.29.0", 51),
        ("sci-ml/llama-cpp-0_pre13269", 25),
        ("net-fs/cifs-utils-7.9", 10),
    ] {
        s.apply(
            &ExecEvent::BuildStarted {
                cpv,
                parallel_jobs: 32,
                using_jobserver: true,
            },
            now - Duration::from_secs(age),
        );
    }
    s.apply(
        &ExecEvent::MergeStarted {
            cpv: "dev-libs/libmspack-1.12",
        },
        now - Duration::from_millis(1200),
    );

    // 4 section lines + 2 fetch children + 4 build children = 10 lines
    let plain = dashboard_lines(&s, now, PLAIN, 120);
    assert_eq!(plain.len(), 10, "{plain:#?}");
    for line in &plain {
        assert!(!line.contains('\x1b'), "plain must omit ANSI: {line}");
        assert!(visible_len(line) < 120, "line exceeded width: {line}");
    }
    assert!(plain[0].starts_with("Progress ["), "{}", plain[0]);
    assert!(plain[0].contains("6/16 merged"), "{}", plain[0]);
    assert!(plain[0].contains("0 failed"), "{}", plain[0]);
    assert!(plain[0].contains("54s"), "{}", plain[0]);

    assert_eq!(plain[1], "Fetch    [2 active]");
    assert!(
        plain[2].starts_with("  ├─ NVIDIA-Linux.run"),
        "{}",
        plain[2]
    );
    assert!(
        plain[2].contains("142/328 MiB (28.4 MiB/s)"),
        "{}",
        plain[2]
    );
    assert!(
        plain[3].starts_with("  └─ firefox-bin.tar.xz"),
        "{}",
        plain[3]
    );
    assert!(plain[3].contains("41/89 MiB"), "{}", plain[3]);

    assert_eq!(plain[4], "Build    [4/4 jobs]");
    assert!(
        plain[5].starts_with("  ├─ app-text/doxygen-1.16.1") && plain[5].ends_with("54s"),
        "{}",
        plain[5]
    );
    assert!(
        plain[6].starts_with("  ├─ app-shells/atuin-18.29.0") && plain[6].ends_with("51s"),
        "{}",
        plain[6]
    );
    assert!(
        plain[7].starts_with("  ├─ sci-ml/llama-cpp-0_pre13269") && plain[7].ends_with("25s"),
        "{}",
        plain[7]
    );
    assert!(
        plain[8].starts_with("  └─ net-fs/cifs-utils-7.9") && plain[8].ends_with("10s"),
        "{}",
        plain[8]
    );
    // Elapsed columns align vertically across all 4 parallel build rows.
    let col = plain[5].len();
    assert_eq!(plain[6].len(), col);
    assert_eq!(plain[7].len(), col);
    assert_eq!(plain[8].len(), col);

    assert_eq!(plain[9], "Merge    merging dev-libs/libmspack-1.12 (1.2s)");

    // Colored mode wraps bar/badges/tree branches/labels in ANSI and still respects width
    let colored = dashboard_lines(&s, now, ANSI, 120);
    assert_eq!(colored.len(), 10);
    for line in &colored {
        assert!(visible_len(line) < 120, "colored exceeded width: {line}");
    }
    assert!(colored[0].contains("\x1b[32;1m"), "{}", colored[0]);
    assert!(
        colored[1].contains("\x1b[36;1m[2 active]\x1b[0m"),
        "{}",
        colored[1]
    );
    assert!(
        colored[4].contains("\x1b[36;1m[4/4 jobs]\x1b[0m"),
        "{}",
        colored[4]
    );
    assert!(colored[5].contains("\x1b[2m  ├─ \x1b[0m"), "{}", colored[5]);
    assert!(colored[8].contains("\x1b[2m  └─ \x1b[0m"), "{}", colored[8]);
    assert!(
        colored[9].contains("\x1b[32;1mmerging\x1b[0m"),
        "{}",
        colored[9]
    );

    // Finish downloads, clear builds/merge -> shrinks cleanly to 4 lines (`done` + `idle`)
    for (cpv, name, sz) in [
        (
            "x11-drivers/nvidia-drivers-595",
            "NVIDIA-Linux.run",
            328 * mib,
        ),
        ("www-client/firefox-bin-136", "firefox-bin.tar.xz", 89 * mib),
    ] {
        s.apply(
            &ExecEvent::FetchProgress {
                cpv,
                name,
                bytes: sz,
                total: Some(sz),
                done: true,
            },
            now,
        );
    }
    // Barrier reflects live `s.building.len()` as parallel builds drain (2 -> 1 -> ready).
    s.merging = None;
    s.building.clear();
    for cpv in ["net-libs/nghttp2-1.65.0", "app-shells/atuin-18.25.1"] {
        s.apply(
            &ExecEvent::BuildStarted {
                cpv,
                parallel_jobs: 4,
                using_jobserver: true,
            },
            now,
        );
    }
    s.apply(
        &ExecEvent::BarrierWaiting {
            cpv: "net-misc/iputils-20250605-r4",
            active_builds: 2,
        },
        now,
    );
    let two_draining = dashboard_lines(&s, now, PLAIN, 120);
    assert_eq!(
        two_draining.last().unwrap(),
        "Merge    barrier net-misc/iputils-20250605-r4 (draining 2 builds)"
    );
    // Finish nghttp2: draining count updates live from 2 -> 1 without another BarrierWaiting.
    s.apply(
        &ExecEvent::BuildFinished {
            cpv: "net-libs/nghttp2-1.65.0",
            ok: true,
            elapsed_ms: 4000,
        },
        now,
    );
    let one_draining = dashboard_lines(&s, now, PLAIN, 120);
    assert_eq!(
        one_draining.last().unwrap(),
        "Merge    barrier net-misc/iputils-20250605-r4 (draining 1 build)"
    );
    // Finish atuin: barrier transitions cleanly to (ready), Build returns to idle.
    s.apply(
        &ExecEvent::BuildFinished {
            cpv: "app-shells/atuin-18.25.1",
            ok: true,
            elapsed_ms: 9000,
        },
        now,
    );
    let after = dashboard_lines(&s, now, PLAIN, 120);
    assert_eq!(after.len(), 4, "{after:#?}");
    assert_eq!(after[1], "Fetch    done (2 files)");
    assert_eq!(after[2], "Build    idle");
    assert_eq!(
        after[3],
        "Merge    barrier net-misc/iputils-20250605-r4 (ready)"
    );
}

#[test]
fn renders_pretend_admission_build_phase_fetch_retry_and_finalize() {
    let t0 = Instant::now();
    let mut s = LiveState::new(10, 4, DashMode::Weave, t0);

    // 1. Pretend batch progress row appears while pretend is active, disappears on finish.
    assert!(s.apply(&ExecEvent::PretendStarted { count: 5 }, t0));
    let pre0 = dashboard_lines(&s, t0, PLAIN, 100);
    assert_eq!(pre0.len(), 5, "{pre0:#?}");
    assert_eq!(pre0[1], "Pretend  [0/5] running pkg_pretend...");

    assert!(s.apply(
        &ExecEvent::PretendProgress {
            done: 2,
            total: 5,
            cpv: "dev-lang/rust-1.85.0"
        },
        t0
    ));
    let pre2 = dashboard_lines(&s, t0, PLAIN, 100);
    assert_eq!(pre2[1], "Pretend  [2/5] dev-lang/rust-1.85.0");

    assert!(s.apply(&ExecEvent::PretendFinished { elapsed_ms: 420 }, t0));
    assert!(s.pretend.is_none());

    // 2. AdmissionStatus with 0 active builds renders [0/4 jobs] (waiting: ...) instead of idle.
    assert!(s.apply(
        &ExecEvent::AdmissionStatus {
            reason: Some("RAM 2.1 GiB free"),
            waiting: 1,
        },
        t0
    ));
    let waiting_idle = dashboard_lines(&s, t0, PLAIN, 100);
    assert_eq!(
        waiting_idle[2],
        "Build    [0/4 jobs] (waiting: RAM 2.1 GiB free)"
    );

    // 3. Active builds + BuildPhase column + AdmissionStatus with waiting > 1 + FetchRetry.
    let now = t0 + Duration::from_secs(252);
    s.apply(
        &ExecEvent::BuildStarted {
            cpv: "dev-lang/rust-1.85.0",
            parallel_jobs: 16,
            using_jobserver: true,
        },
        t0,
    );
    s.apply(
        &ExecEvent::BuildStarted {
            cpv: "sys-devel/llvm-19.1.7",
            parallel_jobs: 16,
            using_jobserver: true,
        },
        now - Duration::from_secs(18),
    );
    assert!(s.apply(
        &ExecEvent::BuildPhase {
            cpv: "dev-lang/rust-1.85.0",
            phase: "compile",
        },
        now
    ));
    assert!(s.apply(
        &ExecEvent::BuildPhase {
            cpv: "sys-devel/llvm-19.1.7",
            phase: "configure",
        },
        now
    ));
    assert!(s.apply(
        &ExecEvent::AdmissionStatus {
            reason: Some("MEGA limit"),
            waiting: 3,
        },
        now
    ));
    assert!(s.apply(
        &ExecEvent::FetchProgress {
            cpv: "www-client/firefox-136",
            name: "firefox-136.tar.xz",
            bytes: 1024 * 1024,
            total: Some(10 * 1024 * 1024),
            done: false,
        },
        now - Duration::from_secs(1)
    ));
    assert!(s.apply(
        &ExecEvent::FetchRetry {
            cpv: "www-client/firefox-136",
            name: "firefox-136.tar.xz",
            uri: "https://mirror.invalid/firefox-136.tar.xz",
            reason: "connection reset",
        },
        now
    ));

    let lines = dashboard_lines(&s, now, PLAIN, 110);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("firefox-136.tar.xz") && l.contains("[retry #1: connection reset]")),
        "{lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "Build    [2/4 jobs] (waiting: MEGA limit, 3 queued)"),
        "{lines:#?}"
    );
    let rust_row = lines
        .iter()
        .find(|l| l.contains("dev-lang/rust-1.85.0"))
        .unwrap();
    let llvm_row = lines
        .iter()
        .find(|l| l.contains("sys-devel/llvm-19.1.7"))
        .unwrap();
    assert!(
        rust_row.contains("compile") && rust_row.ends_with("4m12s"),
        "{rust_row}"
    );
    assert!(
        llvm_row.contains("configure") && llvm_row.ends_with("18s"),
        "{llvm_row}"
    );
    assert_eq!(visible_len(rust_row), visible_len(llvm_row));
    assert!(rust_row.contains("[js]"), "{rust_row}");

    // Dynamic JobserverStatus badge renders `[jobserver T/C]` on the Build row.
    assert!(s.apply(
        &ExecEvent::JobserverStatus {
            target: 11,
            capacity: 16,
        },
        now
    ));
    let with_js = dashboard_lines(&s, now, PLAIN, 110);
    assert!(
        with_js
            .iter()
            .any(|l| l == "Build    [2/4 jobs] [jobserver 11/16] (waiting: MEGA limit, 3 queued)"),
        "{with_js:#?}"
    );

    // Next progress clears retry indicator.
    s.apply(
        &ExecEvent::FetchProgress {
            cpv: "www-client/firefox-136",
            name: "firefox-136.tar.xz",
            bytes: 2 * 1024 * 1024,
            total: Some(10 * 1024 * 1024),
            done: false,
        },
        now + Duration::from_secs(1),
    );
    let after_retry = dashboard_lines(&s, now + Duration::from_secs(1), PLAIN, 110);
    assert!(
        after_retry.iter().all(|l| !l.contains("retry #")),
        "{after_retry:#?}"
    );

    // 4. FinalizeStarted replaces bottom Merge row with Finalize status.
    assert!(s.apply(&ExecEvent::FinalizeStarted, now));
    let fin = dashboard_lines(&s, now + Duration::from_secs(1), PLAIN, 110);
    assert_eq!(
        fin.last().unwrap(),
        "Finalize running env-update & ldconfig... (1.0s)"
    );
}

#[test]
fn dynamically_caps_dashboard_height_to_terminal_rows() {
    let t0 = Instant::now();
    let mut s = LiveState::new(20, 12, DashMode::Weave, t0);
    for i in 0..8 {
        s.apply(
            &ExecEvent::FetchProgress {
                cpv: "cat/pkg-1",
                name: &format!("dist-{i}.tar.xz"),
                bytes: 512 * 1024,
                total: Some(4 * 1024 * 1024),
                done: false,
            },
            t0,
        );
    }
    for i in 0..10 {
        s.apply(
            &ExecEvent::BuildStarted {
                cpv: &format!("dev-libs/pkg-{i:02}-1.0"),
                parallel_jobs: 4,
                using_jobserver: true,
            },
            t0,
        );
    }

    // ws_row = 12 -> max_rows = 10. Total lines MUST NOT exceed 10.
    s.max_rows = term_max_rows_with(Some(12));
    assert_eq!(s.max_rows, Some(10));
    let capped = dashboard_lines(&s, t0, PLAIN, 100);
    assert!(
        capped.len() <= 10,
        "got {} lines: {capped:#?}",
        capped.len()
    );
    assert!(
        capped.iter().any(|l| l.contains("more")),
        "expected overflow indicator: {capped:#?}"
    );

    // Tiny terminal (ws_row = 6 -> max_rows = 4): collapses cleanly to 4 header lines.
    s.max_rows = term_max_rows_with(Some(6));
    let tiny = dashboard_lines(&s, t0, PLAIN, 100);
    assert_eq!(tiny.len(), 4, "{tiny:#?}");
}

#[test]
fn standalone_fetch_mode_renders_bar_rate_eta_and_parallel_tree() {
    let t0 = Instant::now();
    let mib = 1024 * 1024;
    let mut s = LiveState::new(0, 1, DashMode::Fetch, t0);
    s.apply_fetch(
        &FetchEvent::Queued {
            kind: ItemKind::Distfile,
            name: "a.tar.xz",
            size: Some(20 * mib),
        },
        t0,
    );
    s.apply_fetch(
        &FetchEvent::Queued {
            kind: ItemKind::Distfile,
            name: "b.tar.xz",
            size: Some(40 * mib),
        },
        t0,
    );
    s.apply_fetch(
        &FetchEvent::Started {
            name: "a.tar.xz",
            uri: "https://m/a.tar.xz",
            total: Some(20 * mib),
        },
        t0,
    );
    s.apply_fetch(
        &FetchEvent::Started {
            name: "b.tar.xz",
            uri: "https://m/b.tar.xz",
            total: Some(40 * mib),
        },
        t0,
    );
    let now = t0 + Duration::from_secs(2);
    s.apply_fetch(
        &FetchEvent::Progress {
            name: "a.tar.xz",
            bytes: 10 * mib,
        },
        now,
    );
    s.apply_fetch(
        &FetchEvent::Progress {
            name: "b.tar.xz",
            bytes: 10 * mib,
        },
        now,
    );
    s.apply_fetch(
        &FetchEvent::Retry {
            name: "b.tar.xz",
            uri: "https://m/b.tar.xz",
            reason: "503 unavailable",
        },
        now,
    );

    let lines = dashboard_lines(&s, now, PLAIN, 110);
    assert_eq!(lines.len(), 3, "{lines:#?}");
    assert!(lines[0].starts_with("Fetch    ["), "{}", lines[0]);
    assert!(lines[0].contains("0/2"), "{}", lines[0]);
    assert!(lines[0].contains("20/60 MiB"), "{}", lines[0]);
    assert!(lines[0].contains("10.0 MiB/s"), "{}", lines[0]);
    assert!(lines[0].contains("ETA 4s"), "{}", lines[0]);
    assert!(lines[1].contains("a.tar.xz"), "{}", lines[1]);
    assert!(
        lines[2].contains("b.tar.xz") && lines[2].contains("[retry #1: 503 unavailable]"),
        "{}",
        lines[2]
    );

    // Finishing an item increments done count and clears it from the active tree.
    let done_item = ItemReport {
        kind: ItemKind::Distfile,
        name: "a.tar.xz".into(),
        path: PathBuf::from("/d/a.tar.xz"),
        outcome: Outcome::Fetched,
        bytes: 20 * mib,
        uri: Some("https://m/a.tar.xz".into()),
        message: None,
    };
    s.apply_fetch(&FetchEvent::Finished(&done_item), now);
    let after = dashboard_lines(&s, now, ANSI, 110);
    assert_eq!(after.len(), 2, "{after:#?}");
    assert!(after[0].contains("1/2"), "{}", after[0]);
}

#[test]
fn osc_title_and_progress_emit_on_draw_and_reset_on_clear() {
    let t0 = Instant::now();
    let mut s = LiveState::new(4, 2, DashMode::Weave, t0)
        .with_verb("upgrade")
        .with_osc(true);
    let mut buf = Vec::new();

    // Pretend phase -> indeterminate OSC 9;4 (3;0) + xterm-title.
    s.apply(&ExecEvent::PretendStarted { count: 2 }, t0);
    draw_dashboard(&mut buf, &mut s, t0, PLAIN, 80);
    let frame1 = String::from_utf8(buf.clone()).unwrap();
    assert!(frame1.contains("\x1b]9;4;3;0\x07"), "{frame1:?}");
    assert!(
        frame1.contains("\x1b]0;mortis upgrade: pretend 0/2\x07"),
        "{frame1:?}"
    );

    // Finish pretend + merge 2/4 -> determinate 50% (1;50).
    s.apply(&ExecEvent::PretendFinished { elapsed_ms: 10 }, t0);
    for cpv in ["a/one-1", "a/two-1"] {
        let item = ExecItemReport {
            kind: mortis_plan::ActionKind::Binpkg,
            cpv: cpv.into(),
            slot: "0".into(),
            outcome: ExecItemOutcome::Merged,
            barrier: false,
            log_path: None,
            elapsed_ms: 100,
            build_elapsed_ms: None,
            message: None,
        };
        s.apply(&ExecEvent::MergeFinished { item: &item }, t0);
    }
    buf.clear();
    draw_dashboard(&mut buf, &mut s, t0, PLAIN, 80);
    let frame2 = String::from_utf8(buf.clone()).unwrap();
    assert!(frame2.contains("\x1b]9;4;1;50\x07"), "{frame2:?}");
    assert!(
        frame2.contains("\x1b]0;mortis upgrade: 2/4\x07"),
        "{frame2:?}"
    );

    // Clear resets both OSC 9;4 (0;0) and title (\x1b]0;\x07).
    buf.clear();
    clear_dashboard(&mut buf, &mut s);
    let cleared = String::from_utf8(buf).unwrap();
    assert!(
        cleared.contains("\x1b]9;4;0;0\x07\x1b]0;\x07"),
        "{cleared:?}"
    );
}

#[test]
fn weave_bottom_load_row_renders_metrics_thresholds_psi_and_respects_height_cap() {
    use mortis_exec::{LiveHostLoad, MemSnapshot, PsiSnapshot};

    const GIB: u64 = 1024 * 1024 * 1024;
    let t0 = Instant::now();
    let mut s = LiveState::new(8, 4, DashMode::Weave, t0);

    // 1. Calm load: green load, cyan CPU/RAM, PSI omitted when < 1.0%.
    s.host_load = Some(LiveHostLoad {
        load_avg: Some((3.42, 2.81, 1.95)),
        total_cores: 16,
        cpu_pct: Some(64.4),
        mem: Some(MemSnapshot {
            total_bytes: 32 * GIB,
            available_bytes: 18 * GIB,
        }),
        psi: Some(PsiSnapshot {
            some_avg10: 0.2,
            ..Default::default()
        }),
    });
    let plain = dashboard_lines(&s, t0, PLAIN, 120);
    assert_eq!(plain.len(), 5, "{plain:#?}");
    assert_eq!(
        plain[4],
        "Load     3.42 2.81 1.95 (16c)  |  CPU 64%  |  RAM 14.0/32.0 GiB"
    );
    let colored = dashboard_lines(&s, t0, ANSI, 120);
    assert!(colored[4].contains("\x1b[32m3.42\x1b[0m"), "{}", colored[4]);
    assert!(!plain[4].contains("PSI"), "{}", plain[4]);

    // 2. Saturated load + high CPU + low RAM + Gate 1 memory PSI (>= 5%) turns bold red.
    s.host_load = Some(LiveHostLoad {
        load_avg: Some((19.50, 14.20, 9.10)),
        total_cores: 16,
        cpu_pct: Some(98.7),
        mem: Some(MemSnapshot {
            total_bytes: 32 * GIB,
            available_bytes: GIB,
        }),
        psi: Some(PsiSnapshot {
            some_avg10: 12.4,
            full_avg10: 3.1,
            ..Default::default()
        }),
    });
    let stressed_plain = dashboard_lines(&s, t0, PLAIN, 120);
    assert_eq!(
        stressed_plain[4],
        "Load     19.50 14.20 9.10 (16c)  |  CPU 99%  |  RAM 31.0/32.0 GiB  |  PSI 12.4%"
    );
    let stressed_ansi = dashboard_lines(&s, t0, ANSI, 120);
    assert!(stressed_ansi[4].contains("\x1b[31;1m19.50\x1b[0m"));
    assert!(stressed_ansi[4].contains("\x1b[33;1mCPU 99%\x1b[0m"));
    assert!(stressed_ansi[4].contains("\x1b[31;1m31.0/32.0 GiB\x1b[0m"));
    assert!(stressed_ansi[4].contains("\x1b[31;1mPSI 12.4%\x1b[0m"));

    // 3. Height cap accounts for the bottom Load row without overflowing max_rows.
    for i in 0..6 {
        s.apply(
            &ExecEvent::BuildStarted {
                cpv: &format!("app-misc/pkg-{i}-1.0"),
                parallel_jobs: 4,
                using_jobserver: false,
            },
            t0,
        );
    }
    s.max_rows = Some(8);
    let capped = dashboard_lines(&s, t0, PLAIN, 100);
    assert_eq!(capped.len(), 8, "{capped:#?}");
    assert!(capped.last().unwrap().starts_with("Load"), "{capped:#?}");
    assert!(capped.iter().any(|l| l.contains("+4 more")), "{capped:#?}");

    // 4. Prune and Fetch dashboards never display the weave Load footer.
    let mut prune = LiveState::new(3, 1, DashMode::Prune, t0);
    prune.host_load = s.host_load;
    let prune_lines = dashboard_lines(&prune, t0, PLAIN, 100);
    assert_eq!(prune_lines.len(), 2, "{prune_lines:#?}");
    assert!(!prune_lines.iter().any(|l| l.starts_with("Load")));
}

#[test]
fn dashboard_renders_hour_and_day_durations_in_progress_build_merge_and_finalize() {
    let t0 = Instant::now();
    let now = t0 + Duration::from_secs(93_784); // 1d 02h 03m 04s
    let mut s = LiveState::new(4, 2, DashMode::Weave, t0);
    s.apply(
        &ExecEvent::BuildStarted {
            cpv: "sys-devel/llvm-19.1.7",
            parallel_jobs: 16,
            using_jobserver: true,
        },
        t0,
    );
    s.apply(
        &ExecEvent::BuildStarted {
            cpv: "dev-lang/rust-1.85.0",
            parallel_jobs: 16,
            using_jobserver: true,
        },
        now - Duration::from_secs(3_792), // 1h 03m 12s
    );
    s.apply(
        &ExecEvent::MergeStarted {
            cpv: "www-client/chromium-135.0",
        },
        now - Duration::from_secs(3_792),
    );

    let hour_merge = dashboard_lines(&s, now, PLAIN, 120);
    assert!(hour_merge[0].ends_with("1d02h03m"), "{}", hour_merge[0]);
    assert!(
        hour_merge
            .iter()
            .any(|l| l.contains("sys-devel/llvm-19.1.7") && l.ends_with("1d02h03m")),
        "{hour_merge:#?}"
    );
    assert!(
        hour_merge
            .iter()
            .any(|l| l.contains("dev-lang/rust-1.85.0") && l.ends_with("1h03m")),
        "{hour_merge:#?}"
    );
    assert_eq!(
        hour_merge.last().unwrap(),
        "Merge    merging www-client/chromium-135.0 (1h03m12s)"
    );

    // Multi-day merge and 59_950ms rollover boundary.
    s.merging = Some((
        "www-client/chromium-135.0".into(),
        now - Duration::from_secs(93_784),
    ));
    assert_eq!(
        dashboard_lines(&s, now, PLAIN, 120).last().unwrap(),
        "Merge    merging www-client/chromium-135.0 (1d02h03m04s)"
    );
    s.merging = Some((
        "www-client/chromium-135.0".into(),
        now - Duration::from_millis(59_950),
    ));
    assert_eq!(
        dashboard_lines(&s, now, PLAIN, 120).last().unwrap(),
        "Merge    merging www-client/chromium-135.0 (1m00s)"
    );

    // Finalize row with >= 1h and >= 1d durations.
    s.finalizing = Some(now - Duration::from_secs(3_792));
    assert_eq!(
        dashboard_lines(&s, now, PLAIN, 120).last().unwrap(),
        "Finalize running env-update & ldconfig... (1h03m12s)"
    );
    s.finalizing = Some(now - Duration::from_secs(93_784));
    assert_eq!(
        dashboard_lines(&s, now, PLAIN, 120).last().unwrap(),
        "Finalize running env-update & ldconfig... (1d02h03m04s)"
    );

    // Prune Unmerge row with >= 1h duration.
    let mut prune = LiveState::new(1, 1, DashMode::Prune, t0);
    prune.merging = Some((
        "sys-devel/llvm-19.1.7".into(),
        now - Duration::from_secs(3_725),
    ));
    assert_eq!(
        dashboard_lines(&prune, now, PLAIN, 120).last().unwrap(),
        "Unmerge  unmerging sys-devel/llvm-19.1.7 (1h02m05s)"
    );
}

#[test]
fn cascade_skipped_building_node_clears_building_and_reaches_full_progress() {
    let t0 = Instant::now();
    let mut s = LiveState::new(2, 4, DashMode::Weave, t0);
    s.apply(
        &ExecEvent::BuildStarted {
            cpv: "dev-libs/a-1.0",
            parallel_jobs: 2,
            using_jobserver: false,
        },
        t0,
    );
    s.apply(
        &ExecEvent::BuildStarted {
            cpv: "app-misc/b-1.0",
            parallel_jobs: 2,
            using_jobserver: false,
        },
        t0,
    );
    s.apply(
        &ExecEvent::FetchProgress {
            cpv: "app-misc/b-1.0",
            name: "b-1.0.tar.gz",
            bytes: 100,
            total: Some(200),
            done: false,
        },
        t0,
    );
    s.apply(
        &ExecEvent::BarrierWaiting {
            cpv: "app-misc/b-1.0",
            active_builds: 2,
        },
        t0,
    );

    // `a` fails, then `--keep-going` cascade-skips actively building `b`.
    s.apply(
        &ExecEvent::BuildFinished {
            cpv: "dev-libs/a-1.0",
            ok: false,
            elapsed_ms: 500,
        },
        t0 + Duration::from_secs(1),
    );
    let skipped_b = ExecItemReport {
        kind: ActionKind::Ebuild,
        cpv: "app-misc/b-1.0".into(),
        slot: "0".into(),
        outcome: ExecItemOutcome::Skipped,
        barrier: false,
        log_path: None,
        elapsed_ms: 0,
        build_elapsed_ms: None,
        message: Some("skipped: prerequisite dev-libs/a-1.0 failed".into()),
    };
    assert!(s.apply(
        &ExecEvent::MergeFinished { item: &skipped_b },
        t0 + Duration::from_secs(1),
    ));

    assert!(s.building.is_empty(), "aborted build must leave building");
    assert!(s.active_files.is_empty(), "aborted fetch must be cleared");
    assert!(s.barrier.is_none(), "skipped barrier must clear");
    assert_eq!(
        s.outcomes.get("dev-libs/a-1.0"),
        Some(&ExecItemOutcome::Failed)
    );
    assert_eq!(
        s.outcomes.get("app-misc/b-1.0"),
        Some(&ExecItemOutcome::Skipped)
    );
    assert_eq!(s.osc_progress_state(), OscProgress::Normal(100));
    assert_eq!(s.osc_title_text(), "mortis weave: 2/2");

    let lines = dashboard_lines(&s, t0 + Duration::from_secs(1), PLAIN, 120);
    assert!(
        lines[0].contains("1 skipped"),
        "missing skipped count: {lines:?}"
    );
    assert!(
        lines[0].contains("1 failed"),
        "missing failed count: {lines:?}"
    );
    assert!(
        lines[0].contains(&"█".repeat(20)),
        "progress bar must reach 100%: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("Build") && l.contains("idle")),
        "Build row must return to idle: {lines:?}"
    );
}

#[test]
fn build_phase_labels_use_semantic_ansi_colors_and_skip_empty_phase_wrapping() {
    let t0 = Instant::now();
    let cases = [
        ("cat/a-1", Some("unpack"), Some("\x1b[2munpack\x1b[0m")),
        ("cat/b-1", Some("prepare"), Some("\x1b[2mprepare\x1b[0m")),
        (
            "cat/c-1",
            Some("configure"),
            Some("\x1b[36mconfigure\x1b[0m"),
        ),
        ("cat/d-1", Some("compile"), Some("\x1b[33mcompile\x1b[0m")),
        ("cat/e-1", Some("test"), Some("\x1b[33;1mtest\x1b[0m")),
        ("cat/f-1", Some("install"), Some("\x1b[32;1minstall\x1b[0m")),
        ("cat/g-1", Some("package"), Some("\x1b[35mpackage\x1b[0m")),
        ("cat/h-1", Some("custom"), Some("\x1b[36mcustom\x1b[0m")),
        ("cat/i-1", None, None),
    ];
    let mut s = LiveState::new(cases.len(), cases.len(), DashMode::Weave, t0);
    for (idx, (cpv, phase, _)) in cases.iter().enumerate() {
        let started = t0 + Duration::from_secs(idx as u64);
        s.apply(
            &ExecEvent::BuildStarted {
                cpv,
                parallel_jobs: 4,
                using_jobserver: true,
            },
            started,
        );
        if let Some(phase) = phase {
            s.apply(&ExecEvent::BuildPhase { cpv, phase }, started);
        }
    }

    let now = t0 + Duration::from_secs(20);
    let colored = dashboard_lines(&s, now, ANSI, 120);
    let mut expected_width = None;
    for (cpv, _, expected_token) in cases {
        let row = colored
            .iter()
            .find(|l| l.contains(cpv))
            .unwrap_or_else(|| panic!("missing row for {cpv}: {colored:#?}"));
        let w = visible_len(row);
        assert_eq!(*expected_width.get_or_insert(w), w, "misaligned row: {row}");
        match expected_token {
            Some(tok) => assert!(row.contains(tok), "expected {tok:?} in {row:?}"),
            None => assert!(
                !row.contains("\x1b[36m\x1b[0m") && !row.contains("\x1b[2m\x1b[0m"),
                "empty phase must not emit empty ANSI wrapper: {row:?}"
            ),
        }
    }
}
