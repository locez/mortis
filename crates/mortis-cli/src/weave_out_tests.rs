//! Unit tests for `weave_out` & `weave_dash` (4-line dashboard, ANSI/plain
//! formatting, width-safe truncation, redraw cursor math, and failure logs).

use mortis_plan::{ExecSummary, SCHEMA_VERSION};

use crate::weave_dash::{clip_ansi, dashboard_lines, term_cols_with, visible_len};

use super::*;

const PLAIN: Style = Style::new(false);
const ANSI: Style = Style::new(true);

#[test]
fn four_line_dashboard_shows_progress_fetch_speed_parallel_builds_and_merge() {
    let t0 = Instant::now();
    let mut s = LiveState::new(32, 4, t0);

    // 2 merged packages
    for cpv in ["sys-devel/autoconf-2.72", "sys-devel/automake-1.18"] {
        let item = ExecItemReport {
            kind: ActionKind::Ebuild,
            cpv: cpv.into(),
            slot: "0".into(),
            outcome: ExecItemOutcome::Merged,
            barrier: false,
            log_path: None,
            elapsed_ms: 1200,
            message: None,
        };
        s.apply(&ExecEvent::MergeFinished { item: &item }, t0);
    }

    // 2 active downloads with streaming speed (5s window ending at `now`)
    let now = t0 + Duration::from_secs(12);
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

    // 4 parallel builds started at staggered times
    for (cpv, age) in [
        ("app-i18n/fcitx-5.1.23", 12),
        ("app-i18n/opencc-1.4.2", 8),
        ("net-fs/samba-4.24.11", 4),
        ("app-containers/runc-1.5.3", 2),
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

    let plain = dashboard_lines(&s, now, PLAIN, 140);
    for line in &plain {
        assert!(!line.contains('\x1b'), "plain must omit ANSI: {line}");
        assert!(visible_len(line) < 140, "line exceeded width: {line}");
    }
    assert!(plain[0].starts_with("Progress ["), "{}", plain[0]);
    assert!(plain[0].contains("2/32 merged"), "{}", plain[0]);
    assert!(plain[0].contains("0 failed"), "{}", plain[0]);
    assert!(plain[0].contains("12s"), "{}", plain[0]);

    assert!(plain[1].contains("Fetch    [2 active]"), "{}", plain[1]);
    assert!(
        plain[1].contains("NVIDIA-Linux.run 142/328 MiB (28.4 MiB/s)"),
        "{}",
        plain[1]
    );
    assert!(
        plain[1].contains("firefox-bin.tar.xz 41/89 MiB"),
        "{}",
        plain[1]
    );

    assert!(plain[2].contains("Build    [4/4 jobs]"), "{}", plain[2]);
    assert!(
        plain[2].contains(
            "fcitx-5.1.23 (12s) | opencc-1.4.2 (8s) | samba-4.24.11 (4s) | runc-1.5.3 (2s)"
        ),
        "{}",
        plain[2]
    );

    assert_eq!(plain[3], "Merge    merging dev-libs/libmspack-1.12 (1.2s)");

    // Colored mode wraps bar/badges/labels in ANSI and still respects width
    let colored = dashboard_lines(&s, now, ANSI, 140);
    assert!(colored[0].contains("\x1b[32;1m"), "{}", colored[0]);
    assert!(
        colored[1].contains("\x1b[36;1m[2 active]\x1b[0m"),
        "{}",
        colored[1]
    );
    assert!(
        colored[2].contains("\x1b[36;1m[4/4 jobs]\x1b[0m"),
        "{}",
        colored[2]
    );
    assert!(
        colored[3].contains("\x1b[32;1mmerging\x1b[0m"),
        "{}",
        colored[3]
    );

    // Finish downloads, clear merge, show barrier + `done (2 files)`
    s.apply(
        &ExecEvent::FetchProgress {
            cpv: "x11-drivers/nvidia-drivers-595",
            name: "NVIDIA-Linux.run",
            bytes: 328 * mib,
            total: Some(328 * mib),
            done: true,
        },
        now,
    );
    s.apply(
        &ExecEvent::FetchProgress {
            cpv: "www-client/firefox-bin-136",
            name: "firefox-bin.tar.xz",
            bytes: 89 * mib,
            total: Some(89 * mib),
            done: true,
        },
        now,
    );
    s.merging = None;
    s.apply(
        &ExecEvent::BarrierWaiting {
            cpv: "dev-build/autoconf-2.72",
            active_builds: 2,
        },
        now,
    );
    let after = dashboard_lines(&s, now, PLAIN, 140);
    assert_eq!(after[1], "Fetch    done (2 files)");
    assert_eq!(
        after[3],
        "Merge    barrier dev-build/autoconf-2.72 (draining 2 builds)"
    );
}

#[test]
fn ansi_truncation_and_cursor_redraw_protocol_are_width_and_vt100_safe() {
    let styled = format!(
        "{} {} {}",
        ANSI.paint("36;1", "Build    [4/4 jobs]"),
        ANSI.paint("32", "fcitx-5.1.23"),
        ANSI.paint("2", "very-long-package-name-that-would-wrap")
    );
    for cols in [20, 40, 60] {
        let clipped = clip_ansi(&styled, cols);
        assert!(visible_len(&clipped) <= cols, "cols={cols} got {clipped:?}");
        assert!(clipped.ends_with("…\x1b[0m"), "cols={cols} got {clipped:?}");
    }
    let plain_short = clip_ansi("hello", 10);
    assert_eq!(plain_short, "hello");

    // Verify draw/clear cursor protocol never emits `\x1b[0A`.
    let now = Instant::now();
    let mut s = LiveState::new(4, 2, now);
    let mut buf = Vec::new();
    draw_dashboard(&mut buf, &mut s, now, PLAIN, 80);
    assert_eq!(s.rendered_lines, 4);
    let first = String::from_utf8(buf.clone()).unwrap();
    assert!(!first.contains("\x1b["), "first draw shouldn't move up");
    assert_eq!(first.matches('\n').count(), 3);

    buf.clear();
    draw_dashboard(&mut buf, &mut s, now, PLAIN, 80);
    let redraw = String::from_utf8(buf.clone()).unwrap();
    assert!(redraw.starts_with("\x1b[3A\r\x1b[J"), "{redraw:?}");
    assert!(!redraw.contains("\x1b[0A"), "{redraw:?}");

    buf.clear();
    s.rendered_lines = 1;
    clear_dashboard(&mut buf, &mut s.rendered_lines);
    assert_eq!(s.rendered_lines, 0);
    assert_eq!(String::from_utf8(buf).unwrap(), "\r\x1b[J");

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
                message: None,
            },
        ],
        summary: ExecSummary {
            planned: 2,
            elapsed_ms: 42,
            ..ExecSummary::default()
        },
        aborted: false,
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
