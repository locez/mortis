//! Unit tests for `weave_out` & `weave_dash` (4-line dashboard, ANSI/plain
//! formatting, width-safe truncation, redraw cursor math, and failure logs).

use mortis_plan::{ExecSummary, SCHEMA_VERSION};

use crate::weave_dash::{
    clip_ansi, dashboard_lines, emit_line_and_draw, term_cols_with, visible_len,
};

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
fn ansi_truncation_and_sync_in_place_redraw_protocol_are_flicker_and_vt100_safe() {
    let styled = format!(
        "{} {} {}",
        ANSI.paint("36;1", "Build    [4/4 jobs]"),
        ANSI.paint("32", "app-i18n/fcitx-5.1.23"),
        ANSI.paint("2", "very-long-package-name-that-would-wrap")
    );
    for cols in [20, 40, 60] {
        let clipped = clip_ansi(&styled, cols);
        assert!(visible_len(&clipped) <= cols, "cols={cols} got {clipped:?}");
        assert!(clipped.ends_with("…\x1b[0m"), "cols={cols} got {clipped:?}");
    }
    assert_eq!(clip_ansi("hello", 10), "hello");

    // Verify DEC 2026 synchronized output, cursor hide/show, skip-unchanged,
    // in-place \x1b[K without pre-wipe \x1b[J, and dynamic height (4 -> 8 -> 5 -> 4).
    let now = Instant::now();
    let mut s = LiveState::new(8, 4, DashMode::Weave, now);
    let mut buf = Vec::new();
    assert!(draw_dashboard(&mut buf, &mut s, now, PLAIN, 80));
    assert_eq!(s.last_lines.len(), 4);
    assert!(s.cursor_hidden);
    let first = String::from_utf8(buf.clone()).unwrap();
    assert!(first.starts_with("\x1b[?2026h\x1b[?25l"), "{first:?}");
    assert!(first.ends_with("\x1b[K\x1b[?2026l"), "{first:?}");
    assert!(!first.contains("\x1b[J"), "initial draw must not emit ED");
    assert!(!first.contains('A'), "first draw must not move cursor up");
    assert_eq!(first.matches('\n').count(), 3);

    // Unchanged frame on tick is skipped completely (zero bytes written).
    buf.clear();
    assert!(!draw_dashboard(&mut buf, &mut s, now, PLAIN, 80));
    assert!(buf.is_empty(), "unchanged tick should write nothing");

    // Grow 4 -> 8 (4 active builds): in-place overwrite with \x1b[K, NO \x1b[J pre-wipe.
    for cpv in ["a/b-1", "a/c-1", "a/d-1", "a/e-1"] {
        s.apply(
            &ExecEvent::BuildStarted {
                cpv,
                parallel_jobs: 32,
                using_jobserver: true,
            },
            now,
        );
    }
    buf.clear();
    assert!(draw_dashboard(&mut buf, &mut s, now, PLAIN, 80));
    assert_eq!(s.last_lines.len(), 8);
    let grow = String::from_utf8(buf.clone()).unwrap();
    assert!(grow.starts_with("\x1b[?2026h\x1b[3A\r"), "{grow:?}");
    assert!(grow.ends_with("\x1b[K\x1b[?2026l"), "{grow:?}");
    assert!(!grow.contains("\x1b[J"), "growing draw must not emit ED");
    assert_eq!(grow.matches('\n').count(), 7);

    // Shrink 8 -> 5 (1 active build remaining): \x1b[J emitted ONLY AFTER the last line.
    for cpv in ["a/b-1", "a/c-1", "a/d-1"] {
        s.apply(
            &ExecEvent::BuildFinished {
                cpv,
                ok: true,
                elapsed_ms: 1000,
            },
            now,
        );
    }
    buf.clear();
    assert!(draw_dashboard(&mut buf, &mut s, now, PLAIN, 80));
    assert_eq!(s.last_lines.len(), 5);
    let shrink = String::from_utf8(buf.clone()).unwrap();
    assert!(shrink.starts_with("\x1b[?2026h\x1b[7A\r"), "{shrink:?}");
    assert!(shrink.ends_with("\x1b[K\x1b[J\x1b[?2026l"), "{shrink:?}");
    assert_eq!(shrink.matches("\x1b[J").count(), 1, "{shrink:?}");
    assert_eq!(shrink.matches('\n').count(), 4);

    // Atomic permanent milestone + shrink 8 -> 5 emits \x1b[J ONLY after the new last line.
    s.last_lines = vec!["old".into(); 8];
    buf.clear();
    emit_line_and_draw(
        &mut buf,
        &mut s,
        ">>> built    a/d-1 (1.0 s)",
        now,
        PLAIN,
        80,
    );
    assert_eq!(s.last_lines.len(), 5);
    let mile_shrink = String::from_utf8(buf.clone()).unwrap();
    assert!(
        mile_shrink.starts_with("\x1b[?2026h\x1b[7A\r>>> built    a/d-1 (1.0 s)\x1b[K\n"),
        "{mile_shrink:?}"
    );
    assert!(
        mile_shrink.ends_with("\x1b[K\x1b[J\x1b[?2026l"),
        "{mile_shrink:?}"
    );

    // Atomic permanent milestone + 5 -> 4 (1 + 4 == 5, no trailing \x1b[J needed).
    s.apply(
        &ExecEvent::BuildFinished {
            cpv: "a/e-1",
            ok: true,
            elapsed_ms: 1000,
        },
        now,
    );
    buf.clear();
    emit_line_and_draw(
        &mut buf,
        &mut s,
        ">>> built    a/e-1 (1.0 s)",
        now,
        PLAIN,
        80,
    );
    assert_eq!(s.last_lines.len(), 4);
    let mile = String::from_utf8(buf.clone()).unwrap();
    assert!(
        mile.starts_with("\x1b[?2026h\x1b[4A\r>>> built    a/e-1 (1.0 s)\x1b[K\n"),
        "{mile:?}"
    );
    assert!(mile.ends_with("\x1b[K\x1b[?2026l"), "{mile:?}");
    assert!(!mile.contains("\x1b[J"), "{mile:?}");
    assert!(!mile.contains("\x1b[0A"), "{mile:?}");

    // Clear restores cursor (\x1b[?25h) inside synchronized output; 1-line never emits \x1b[0A.
    buf.clear();
    s.last_lines = vec!["single".into()];
    clear_dashboard(&mut buf, &mut s);
    assert!(s.last_lines.is_empty());
    assert!(!s.cursor_hidden);
    assert_eq!(
        String::from_utf8(buf.clone()).unwrap(),
        "\x1b[?2026h\r\x1b[J\x1b[?25h\x1b[?2026l"
    );
    // Repeated clear is a zero-byte no-op.
    buf.clear();
    clear_dashboard(&mut buf, &mut s);
    assert!(buf.is_empty());

    // `sudo` strips `COLUMNS`; fall back to stderr TIOCGWINSZ before default 100.
    assert_eq!(term_cols_with(None, Some(180)), 180);
    assert_eq!(term_cols_with(Some("120"), Some(180)), 120);
    assert_eq!(term_cols_with(Some("bad"), Some(160)), 160);
    assert_eq!(term_cols_with(Some("0"), Some(160)), 160);
    assert_eq!(term_cols_with(None, None), 100);
    assert_eq!(term_cols_with(None, Some(20)), 40);
    assert_eq!(term_cols_with(None, Some(999)), 400);
}

#[test]
fn event_lines_render_ansi_when_enabled_and_plain_otherwise() {
    let merged = ExecItemReport {
        kind: ActionKind::Ebuild,
        cpv: "sys-devel/autoconf-2.72".into(),
        slot: "2.72".into(),
        outcome: ExecItemOutcome::Merged,
        barrier: true,
        log_path: None,
        elapsed_ms: 3400,
        build_elapsed_ms: None,
        message: None,
    };
    let skipped = ExecItemReport {
        kind: ActionKind::Ebuild,
        cpv: "app-misc/dep-1.0".into(),
        slot: "0".into(),
        outcome: ExecItemOutcome::Skipped,
        barrier: false,
        log_path: None,
        elapsed_ms: 0,
        build_elapsed_ms: None,
        message: Some("dependency failed".into()),
    };
    let cases: Vec<(ExecEvent<'_>, &str, &[&str])> = vec![
        (
            ExecEvent::PretendStarted { count: 2 },
            ">>> pretend  running pkg_pretend (2)",
            &["\x1b[32;1m>>>\x1b[0m", "\x1b[36mpretend\x1b[0m"],
        ),
        (
            ExecEvent::PretendFinished { elapsed_ms: 250 },
            ">>> pretend  done (250 ms)",
            &["\x1b[36mpretend\x1b[0m", "\x1b[2m(250 ms)\x1b[0m"],
        ),
        (
            ExecEvent::BuildStarted {
                cpv: "a/b-1",
                parallel_jobs: 32,
                using_jobserver: true,
            },
            ">>> build    a/b-1 [jobserver]",
            &["\x1b[32;1m>>>\x1b[0m", "\x1b[36m[jobserver]\x1b[0m"],
        ),
        (
            ExecEvent::BuildStarted {
                cpv: "a/b-1",
                parallel_jobs: 2,
                using_jobserver: false,
            },
            ">>> build    a/b-1 (-j2)",
            &["\x1b[32;1m>>>\x1b[0m", "\x1b[2m(-j2)\x1b[0m"],
        ),
        (
            ExecEvent::BuildFinished {
                cpv: "a/b-1",
                ok: true,
                elapsed_ms: 1500,
            },
            ">>> built    a/b-1 (1.5 s)",
            &["\x1b[32;1mbuilt\x1b[0m", "\x1b[2m(1.5 s)\x1b[0m"],
        ),
        (
            ExecEvent::BuildFinished {
                cpv: "a/b-1",
                ok: false,
                elapsed_ms: 800,
            },
            ">>> FAILED   a/b-1 (800 ms)",
            &["\x1b[31;1mFAILED\x1b[0m", "\x1b[31;1ma/b-1\x1b[0m"],
        ),
        (
            ExecEvent::FetchFinished {
                cpv: "a/b-1",
                ok: false,
            },
            ">>> FAILED   fetch a/b-1",
            &["\x1b[31;1mFAILED\x1b[0m", "\x1b[36mfetch\x1b[0m"],
        ),
        (
            ExecEvent::BarrierWaiting {
                cpv: "sys-libs/glibc-2.43",
                active_builds: 2,
            },
            ">>> barrier  sys-libs/glibc-2.43 (draining 2 active builds)",
            &[
                "\x1b[33;1mbarrier\x1b[0m",
                "\x1b[33;1msys-libs/glibc-2.43\x1b[0m",
            ],
        ),
        (
            ExecEvent::MergeFinished { item: &merged },
            ">>> merged   sys-devel/autoconf-2.72 [barrier] (3.4 s)",
            &[
                "\x1b[32;1mmerged\x1b[0m",
                "\x1b[33;1m[barrier]\x1b[0m",
                "\x1b[2m(3.4 s)\x1b[0m",
            ],
        ),
        (
            ExecEvent::MergeFinished { item: &skipped },
            ">>> skipped  app-misc/dep-1.0: dependency failed",
            &[
                "\x1b[33;1mskipped\x1b[0m",
                "\x1b[33mapp-misc/dep-1.0\x1b[0m",
            ],
        ),
        (
            ExecEvent::Notice {
                message: "preserved libraries detected; run `emerge @preserved-rebuild`",
            },
            "!!! preserved libraries detected; run `emerge @preserved-rebuild`",
            &["\x1b[33;1m!!!\x1b[0m", "\x1b[33mpreserved libraries"],
        ),
    ];
    for (ev, expected_plain, ansi_needles) in cases {
        let plain = format_event_line(&ev, PLAIN).unwrap();
        assert_eq!(plain, expected_plain);
        assert!(!plain.contains('\x1b'));
        let colored = format_event_line(&ev, ANSI).unwrap();
        for needle in ansi_needles {
            assert!(colored.contains(needle), "missing {needle:?} in {colored}");
        }
    }
}

#[test]
fn dry_run_and_failure_log_tail_formatting() {
    let report = ExecReport {
        schema_version: SCHEMA_VERSION,
        dry_run: true,
        items: vec![
            ExecItemReport {
                kind: ActionKind::Ebuild,
                cpv: "sys-libs/glibc-2.43".into(),
                slot: "2.2".into(),
                outcome: ExecItemOutcome::Planned,
                barrier: true,
                log_path: None,
                elapsed_ms: 0,
                build_elapsed_ms: None,
                message: Some("system toolchain".into()),
            },
            ExecItemReport {
                kind: ActionKind::Binpkg,
                cpv: "app-misc/hello-2.12.3".into(),
                slot: "0".into(),
                outcome: ExecItemOutcome::Planned,
                barrier: false,
                log_path: None,
                elapsed_ms: 0,
                build_elapsed_ms: None,
                message: None,
            },
        ],
        summary: ExecSummary {
            planned: 2,
            elapsed_ms: 42,
            ..ExecSummary::default()
        },
        aborted: false,
        elogs: Vec::new(),
        protected_files: Vec::new(),
        preserved_libs: Vec::new(),
        world_notices: Vec::new(),
    };
    let dry = format_dry_run(&report, PLAIN);
    assert!(!dry.contains('\x1b'), "{dry}");
    assert!(dry.contains("2 actions, 1 merge-wait barrier"), "{dry}");
    assert!(
        dry.contains("[ebuild   ] sys-libs/glibc-2.43:2.2 [merge-wait]"),
        "{dry}"
    );
    assert!(dry.contains("2 planned in 42 ms"), "{dry}");
    let dry_ansi = format_dry_run(&report, ANSI);
    assert!(
        dry_ansi.contains("\x1b[33;1m[merge-wait]\x1b[0m"),
        "{dry_ansi}"
    );

    let log = std::env::temp_dir().join(format!("mortis-tail-{}.log", std::process::id()));
    let content: String = (1..=50).map(|i| format!("line-{i}\n")).collect();
    fs::write(&log, content).unwrap();
    let failed = ExecItemReport {
        kind: ActionKind::Ebuild,
        cpv: "app-misc/broken-1.0".into(),
        slot: "0".into(),
        outcome: ExecItemOutcome::Failed,
        barrier: false,
        log_path: Some(log.clone()),
        elapsed_ms: 1500,
        build_elapsed_ms: None,
        message: Some("compile phase exited 1".into()),
    };
    let text = format_failure(&failed, PLAIN);
    assert!(!text.contains('\x1b'), "{text}");
    assert!(text.contains("!!! FAILED: app-misc/broken-1.0"), "{text}");
    assert!(
        text.contains("line-11") && text.contains("line-50"),
        "{text}"
    );
    assert!(!text.contains("line-10\n"), "{text}");
    let fail_ansi = format_failure(&failed, ANSI);
    assert!(fail_ansi.contains("\x1b[31;1m!!!\x1b[0m"), "{fail_ansi}");
    assert!(
        fail_ansi.contains("\x1b[31;1mFAILED:\x1b[0m"),
        "{fail_ansi}"
    );

    // When message already embeds the runner's log tail, do not duplicate it.
    let mut embedded = failed.clone();
    embedded.message = Some(format!(
        "exit 1\n--- last 40 lines of {} ---\nline-50",
        log.display()
    ));
    let embedded_text = format_failure(&embedded, PLAIN);
    let _ = fs::remove_file(&log);
    assert!(
        !embedded_text.contains("--- last log lines ---"),
        "{embedded_text}"
    );
    assert_eq!(
        embedded_text.matches("line-50").count(),
        1,
        "{embedded_text}"
    );

    let summary_report = ExecReport {
        schema_version: SCHEMA_VERSION,
        dry_run: false,
        items: vec![failed],
        summary: ExecSummary {
            merged: 2,
            skipped: 1,
            failed: 1,
            elapsed_ms: 3500,
            ..ExecSummary::default()
        },
        aborted: true,
        elogs: Vec::new(),
        protected_files: Vec::new(),
        preserved_libs: Vec::new(),
        world_notices: Vec::new(),
    };
    assert_eq!(
        format_summary(&summary_report, PLAIN),
        "mortis weave: 2 merged, 1 skipped, 1 failed in 3.5 s [ABORTED]"
    );
    let sum_ansi = format_summary(&summary_report, ANSI);
    assert!(sum_ansi.contains("\x1b[32;1m2 merged\x1b[0m"), "{sum_ansi}");
    assert!(
        sum_ansi.contains("\x1b[33;1m1 skipped\x1b[0m"),
        "{sum_ansi}"
    );
    assert!(sum_ansi.contains("\x1b[31;1m1 failed\x1b[0m"), "{sum_ansi}");
    assert!(
        sum_ansi.contains("\x1b[31;1m[ABORTED]\x1b[0m"),
        "{sum_ansi}"
    );
}

#[test]
fn multiline_elog_notices_and_world_record_render_cleanly_in_plain_ansi_and_tty() {
    let elog = concat!(
        "Messages for app-misc/demo-1.0:\n",
        "  * [LOG] Enable demo.service after upgrade\n",
        "  * [INFO] Optional plugin docs installed\n",
        "  * [WARN] Legacy config syntax detected\n",
        "  * [QA] Deprecated helper invoked\n",
        "  * [ERROR] Postinst check reported failure",
    );
    let ev = ExecEvent::Notice { message: elog };

    let plain = format_event_line(&ev, PLAIN).unwrap();
    assert!(!plain.contains('\x1b'), "{plain}");
    assert_eq!(
        plain,
        concat!(
            ">>> Messages for app-misc/demo-1.0:\n",
            "  * [LOG] Enable demo.service after upgrade\n",
            "  * [INFO] Optional plugin docs installed\n",
            "  * [WARN] Legacy config syntax detected\n",
            "  * [QA] Deprecated helper invoked\n",
            "  * [ERROR] Postinst check reported failure",
        )
    );

    let colored = format_event_line(&ev, ANSI).unwrap();
    let lines: Vec<&str> = colored.lines().collect();
    assert_eq!(lines.len(), 6, "{colored}");
    assert_eq!(
        lines[0],
        "\x1b[32;1m>>>\x1b[0m \x1b[1mMessages for app-misc/demo-1.0:\x1b[0m"
    );
    assert_eq!(
        lines[1],
        "  \x1b[32;1m*\x1b[0m \x1b[2m[LOG]\x1b[0m Enable demo.service after upgrade"
    );
    assert_eq!(
        lines[2],
        "  \x1b[32;1m*\x1b[0m \x1b[2m[INFO]\x1b[0m Optional plugin docs installed"
    );
    assert_eq!(
        lines[3],
        "  \x1b[33;1m*\x1b[0m \x1b[33;1m[WARN]\x1b[0m \x1b[33mLegacy config syntax detected\x1b[0m"
    );
    assert_eq!(
        lines[4],
        "  \x1b[33;1m*\x1b[0m \x1b[33;1m[QA]\x1b[0m \x1b[33mDeprecated helper invoked\x1b[0m"
    );
    assert_eq!(
        lines[5],
        "  \x1b[31;1m*\x1b[0m \x1b[31;1m[ERROR]\x1b[0m \x1b[31mPostinst check reported failure\x1b[0m"
    );

    // Informational `@world` recording / deselecting uses green `>>>`, not warning `!!!`.
    for msg in [
        "recorded app-misc/demo in @world",
        "deselected app-misc/demo from @world",
    ] {
        let world_ev = ExecEvent::Notice { message: msg };
        assert_eq!(
            format_event_line(&world_ev, PLAIN).unwrap(),
            format!(">>> {msg}")
        );
        assert_eq!(
            format_event_line(&world_ev, ANSI).unwrap(),
            format!("\x1b[32;1m>>>\x1b[0m \x1b[32m{msg}\x1b[0m")
        );
    }

    // Multi-line elog block printed above an active 4-line TTY dashboard redraws cleanly without drift.
    let now = Instant::now();
    let mut s = LiveState::new(1, 2, DashMode::Weave, now);
    let mut buf = Vec::new();
    assert!(draw_dashboard(&mut buf, &mut s, now, PLAIN, 80));
    assert_eq!(s.last_lines.len(), 4);
    buf.clear();
    emit_line_and_draw(&mut buf, &mut s, &plain, now, PLAIN, 80);
    let out = String::from_utf8(buf).unwrap();
    assert!(
        out.starts_with("\x1b[?2026h\x1b[3A\r>>> Messages for app-misc/demo-1.0:\x1b[K\n"),
        "{out:?}"
    );
    assert!(
        out.contains("  * [ERROR] Postinst check reported failure\x1b[K\n"),
        "{out:?}"
    );
    assert!(out.ends_with("\x1b[K\x1b[?2026l"), "{out:?}");
    assert!(!out.contains("\x1b[0A"), "{out:?}");
    assert_eq!(s.last_lines.len(), 4);
}

#[test]
fn prune_mode_renders_compact_two_line_unmerge_dashboard() {
    let t0 = Instant::now();
    let mut s = LiveState::new(7, 1, DashMode::Prune, t0);
    let item = ExecItemReport {
        kind: ActionKind::Uninstall,
        cpv: "dev-util/old-1.0".into(),
        slot: "0".into(),
        outcome: ExecItemOutcome::Unmerged,
        barrier: false,
        log_path: None,
        elapsed_ms: 40,
        build_elapsed_ms: None,
        message: None,
    };
    s.apply(&ExecEvent::UnmergeFinished { item: &item }, t0);
    s.apply(
        &ExecEvent::MergeStarted {
            cpv: "dev-build/autoconf-2.72-r7",
        },
        t0 + Duration::from_secs(1),
    );
    let now = t0 + Duration::from_millis(1400);

    let plain = dashboard_lines(&s, now, PLAIN, 100);
    assert_eq!(plain.len(), 2, "{plain:#?}");
    assert!(plain[0].contains(" 1/7 unmerged"), "{}", plain[0]);
    assert!(!plain[0].contains(" merged"), "{}", plain[0]);
    assert_eq!(
        plain[1],
        "Unmerge  unmerging dev-build/autoconf-2.72-r7 (0.4s)"
    );

    let colored = dashboard_lines(&s, now, ANSI, 100);
    assert_eq!(colored.len(), 2);
    assert!(
        colored[0].contains("\x1b[35;1m 1/7 unmerged\x1b[0m"),
        "{}",
        colored[0]
    );
    assert!(
        colored[1].contains("\x1b[35;1mUnmerge\x1b[0m"),
        "{}",
        colored[1]
    );
    assert!(
        colored[1].contains("\x1b[35;1munmerging\x1b[0m"),
        "{}",
        colored[1]
    );
}
