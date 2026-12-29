//! Unit tests for `weave_out` (event formatting, Q4 compact TTY scrollback,
//! redraw cursor math, multiline elog notices, and unified End-of-Run Summary).

use std::fs;

use mortis_plan::{ExecSummary, SCHEMA_VERSION};

use crate::weave_dash::{
    clip_ansi, dashboard_lines, emit_line_and_draw, term_cols_with, visible_len,
};

use super::*;

const PLAIN: Style = Style::new(false);
const ANSI: Style = Style::new(true);

fn test_item(cpv: &str, kind: ActionKind, outcome: ExecItemOutcome) -> ExecItemReport {
    ExecItemReport {
        kind,
        cpv: cpv.into(),
        slot: "0".into(),
        outcome,
        barrier: false,
        log_path: None,
        elapsed_ms: 0,
        build_elapsed_ms: None,
        message: None,
    }
}

fn ebuild_item(cpv: &str, outcome: ExecItemOutcome) -> ExecItemReport {
    test_item(cpv, ActionKind::Ebuild, outcome)
}

fn elog_entry(cpv: &str, messages: &[&str]) -> ElogEntry {
    ElogEntry {
        cpv: cpv.into(),
        messages: messages.iter().map(|s| (*s).into()).collect(),
    }
}

fn empty_report() -> ExecReport {
    ExecReport {
        schema_version: SCHEMA_VERSION,
        dry_run: false,
        items: Vec::new(),
        summary: ExecSummary::default(),
        aborted: false,
        elogs: Vec::new(),
        protected_files: Vec::new(),
        preserved_libs: Vec::new(),
        world_notices: Vec::new(),
        recorded_world: Vec::new(),
        deselected_world: Vec::new(),
    }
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
    assert_eq!(s.frame.last_lines.len(), 4);
    assert!(s.frame.cursor_hidden);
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
    assert_eq!(s.frame.last_lines.len(), 8);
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
    assert_eq!(s.frame.last_lines.len(), 5);
    let shrink = String::from_utf8(buf.clone()).unwrap();
    assert!(shrink.starts_with("\x1b[?2026h\x1b[7A\r"), "{shrink:?}");
    assert!(shrink.ends_with("\x1b[K\x1b[J\x1b[?2026l"), "{shrink:?}");
    assert_eq!(shrink.matches("\x1b[J").count(), 1, "{shrink:?}");
    assert_eq!(shrink.matches('\n').count(), 4);

    // Atomic permanent milestone + shrink 8 -> 5 emits \x1b[J ONLY after the new last line.
    s.frame.last_lines = vec!["old".into(); 8];
    buf.clear();
    emit_line_and_draw(
        &mut buf,
        &mut s,
        ">>> built    a/d-1 (1.0 s)",
        now,
        PLAIN,
        80,
    );
    assert_eq!(s.frame.last_lines.len(), 5);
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
    assert_eq!(s.frame.last_lines.len(), 4);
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
    s.frame.last_lines = vec!["single".into()];
    clear_dashboard(&mut buf, &mut s);
    assert!(s.frame.last_lines.is_empty());
    assert!(!s.frame.cursor_hidden);
    assert_eq!(
        String::from_utf8(buf.clone()).unwrap(),
        "\x1b[?2026h\r\x1b[J\x1b[?25h\x1b[?2026l"
    );
    // Repeated clear is a zero-byte no-op.
    buf.clear();
    clear_dashboard(&mut buf, &mut s);
    assert!(buf.is_empty());

    // Live TTY `TIOCGWINSZ` takes precedence over stale exported `COLUMNS`,
    // while non-TTY falls back to trimmed `COLUMNS`, then default 100 (E1-13).
    assert_eq!(term_cols_with(None, Some(180)), 180);
    assert_eq!(term_cols_with(Some("120"), Some(180)), 180);
    assert_eq!(term_cols_with(Some("120"), None), 120);
    assert_eq!(term_cols_with(Some("  132 \n"), None), 132);
    assert_eq!(term_cols_with(Some("bad"), Some(160)), 160);
    assert_eq!(term_cols_with(Some("0"), Some(160)), 160);
    assert_eq!(term_cols_with(Some("bad"), None), 100);
    assert_eq!(term_cols_with(Some("0"), None), 100);
    assert_eq!(term_cols_with(None, None), 100);
    assert_eq!(term_cols_with(None, Some(20)), 40);
    assert_eq!(term_cols_with(None, Some(999)), 400);
}

#[test]
fn event_lines_render_ansi_when_enabled_and_plain_otherwise() {
    let merged = ExecItemReport {
        slot: "2.72".into(),
        barrier: true,
        elapsed_ms: 3400,
        ..ebuild_item("sys-devel/autoconf-2.72", ExecItemOutcome::Merged)
    };
    let skipped = ExecItemReport {
        message: Some("dependency failed".into()),
        ..ebuild_item("app-misc/dep-1.0", ExecItemOutcome::Skipped)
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
                message: "preserved libraries detected; run `mortis weave @preserved-rebuild`",
            },
            "!!! preserved libraries detected; run `mortis weave @preserved-rebuild`",
            &["\x1b[33;1m!!!\x1b[0m", "\x1b[33mpreserved libraries"],
        ),
    ];
    for (ev, expected_plain, ansi_needles) in cases {
        let plain = format_event_line(&ev, ScrollMode::Full, PLAIN).unwrap();
        assert_eq!(plain, expected_plain);
        assert!(!plain.contains('\x1b'));
        let colored = format_event_line(&ev, ScrollMode::Full, ANSI).unwrap();
        for needle in ansi_needles {
            assert!(colored.contains(needle), "missing {needle:?} in {colored}");
        }
    }
}

#[test]
fn compact_tty_scrollback_collapses_successful_builds_and_preserves_milestones() {
    // Suppressed on compact TTY when !verbose: BuildStarted, ok BuildFinished, Pretend.
    assert!(
        format_event_line(
            &ExecEvent::BuildStarted {
                cpv: "dev-lang/rust-1.85.0",
                parallel_jobs: 16,
                using_jobserver: true,
            },
            ScrollMode::Compact,
            PLAIN,
        )
        .is_none()
    );
    assert!(
        format_event_line(
            &ExecEvent::BuildFinished {
                cpv: "dev-lang/rust-1.85.0",
                ok: true,
                elapsed_ms: 11_800,
            },
            ScrollMode::Compact,
            PLAIN,
        )
        .is_none()
    );
    assert!(
        format_event_line(
            &ExecEvent::PretendStarted { count: 2 },
            ScrollMode::Compact,
            PLAIN
        )
        .is_none()
    );

    // FAILED, barrier, and ad-hoc Notice always print immediately.
    assert_eq!(
        format_event_line(
            &ExecEvent::BuildFinished {
                cpv: "dev-lang/rust-1.85.0",
                ok: false,
                elapsed_ms: 800,
            },
            ScrollMode::Compact,
            PLAIN,
        )
        .unwrap(),
        ">>> FAILED   dev-lang/rust-1.85.0 (800 ms)"
    );
    assert!(
        format_event_line(
            &ExecEvent::BarrierWaiting {
                cpv: "sys-libs/glibc-2.43",
                active_builds: 2,
            },
            ScrollMode::Compact,
            PLAIN,
        )
        .is_some()
    );
    assert!(
        format_event_line(
            &ExecEvent::Notice {
                message: "ad-hoc note"
            },
            ScrollMode::Compact,
            PLAIN
        )
        .is_some()
    );

    // 1 milestone line per completed package: ebuild (with/without build_elapsed_ms), binary, uninstall.
    let ebuild_with_build = ExecItemReport {
        elapsed_ms: 400,
        build_elapsed_ms: Some(11_800),
        ..ebuild_item("dev-libs/openssl-3.4.0", ExecItemOutcome::Merged)
    };
    assert_eq!(
        format_event_line(
            &ExecEvent::MergeFinished {
                item: &ebuild_with_build
            },
            ScrollMode::Compact,
            PLAIN
        )
        .unwrap(),
        ">>> merged   dev-libs/openssl-3.4.0  (ebuild, build 11.8s · merge 0.4s)"
    );

    let mut ebuild_no_build = ebuild_with_build.clone();
    ebuild_no_build.build_elapsed_ms = None;
    assert_eq!(
        format_event_line(
            &ExecEvent::MergeFinished {
                item: &ebuild_no_build
            },
            ScrollMode::Compact,
            PLAIN
        )
        .unwrap(),
        ">>> merged   dev-libs/openssl-3.4.0  (ebuild, 0.4s)"
    );

    let binpkg = ExecItemReport {
        elapsed_ms: 200,
        ..test_item(
            "net-misc/curl-8.11.0",
            ActionKind::Binpkg,
            ExecItemOutcome::Merged,
        )
    };
    assert_eq!(
        format_event_line(
            &ExecEvent::MergeFinished { item: &binpkg },
            ScrollMode::Compact,
            PLAIN
        )
        .unwrap(),
        ">>> merged   net-misc/curl-8.11.0  (binary, 0.2s)"
    );

    let unmerge = ExecItemReport {
        elapsed_ms: 100,
        ..test_item(
            "dev-util/old-1.0",
            ActionKind::Uninstall,
            ExecItemOutcome::Unmerged,
        )
    };
    assert_eq!(
        format_event_line(
            &ExecEvent::UnmergeFinished { item: &unmerge },
            ScrollMode::Compact,
            PLAIN
        )
        .unwrap(),
        ">>> unmerged dev-util/old-1.0  (0.1s)"
    );
}

#[test]
fn quiet_mode_disables_dashboard_and_routine_milestones_while_keeping_failures_notices_and_summary()
{
    let (sink, dash) = sink_and_dashboard(
        Output::Human,
        DashMode::Weave,
        CommandKind::Upgrade,
        3,
        4,
        Verbosity::Quiet,
        ColorChoice::Always,
    );
    assert!(sink.is_some());
    assert!(dash.is_none(), "Quiet mode must disable live dashboard");

    let (_, never_dash) = sink_and_dashboard(
        Output::Human,
        DashMode::Weave,
        CommandKind::Weave,
        3,
        4,
        Verbosity::Normal,
        ColorChoice::Never,
    );
    assert!(
        never_dash.is_none(),
        "ColorChoice::Never must disable live dashboard"
    );

    let mk_item = |outcome, kind| ExecItemReport {
        elapsed_ms: 250,
        build_elapsed_ms: Some(500),
        ..test_item("app-misc/demo-1.0", kind, outcome)
    };
    let merged = mk_item(ExecItemOutcome::Merged, ActionKind::Ebuild);
    let unmerged = mk_item(ExecItemOutcome::Unmerged, ActionKind::Uninstall);
    let failed_merge = mk_item(ExecItemOutcome::Failed, ActionKind::Ebuild);

    // Routine milestones are suppressed under Quiet.
    for ev in [
        ExecEvent::PretendStarted { count: 1 },
        ExecEvent::PretendFinished { elapsed_ms: 50 },
        ExecEvent::BuildStarted {
            cpv: "app-misc/demo-1.0",
            parallel_jobs: 4,
            using_jobserver: false,
        },
        ExecEvent::BuildFinished {
            cpv: "app-misc/demo-1.0",
            ok: true,
            elapsed_ms: 500,
        },
        ExecEvent::BarrierWaiting {
            cpv: "sys-libs/glibc-2.43",
            active_builds: 1,
        },
        ExecEvent::MergeFinished { item: &merged },
        ExecEvent::UnmergeFinished { item: &unmerged },
    ] {
        assert!(
            format_event_line(&ev, ScrollMode::Quiet, PLAIN).is_none(),
            "Quiet should suppress {ev:?}"
        );
    }

    // Failures and notices still emit immediately under Quiet.
    assert!(
        format_event_line(
            &ExecEvent::FetchFinished {
                cpv: "app-misc/demo-1.0",
                ok: false,
            },
            ScrollMode::Quiet,
            PLAIN,
        )
        .unwrap()
        .contains("FAILED")
    );
    assert!(
        format_event_line(
            &ExecEvent::BuildFinished {
                cpv: "app-misc/demo-1.0",
                ok: false,
                elapsed_ms: 500,
            },
            ScrollMode::Quiet,
            PLAIN,
        )
        .unwrap()
        .contains("FAILED")
    );
    assert!(
        format_event_line(
            &ExecEvent::MergeFinished {
                item: &failed_merge
            },
            ScrollMode::Quiet,
            PLAIN,
        )
        .unwrap()
        .contains("FAILED")
    );
    assert!(
        format_event_line(
            &ExecEvent::Notice {
                message: "critical warning",
            },
            ScrollMode::Quiet,
            PLAIN,
        )
        .unwrap()
        .contains("critical warning")
    );

    // End-of-Run finish with `clear_line = false` emits zero escape bytes.
    let report = ExecReport {
        items: vec![failed_merge],
        summary: ExecSummary {
            merged: 1,
            failed: 1,
            elapsed_ms: 1200,
            ..ExecSummary::default()
        },
        ..empty_report()
    };
    let mut buf = Vec::new();
    write_human_finish(
        &mut buf,
        &report,
        CommandKind::Weave,
        Verbosity::Quiet,
        PLAIN,
        false,
    );
    let rendered = String::from_utf8(buf).unwrap();
    assert!(
        !rendered.contains('\x1b'),
        "escape leak in plain weave_out::finish: {rendered:?}"
    );
    assert!(rendered.starts_with("\n!!! FAILED: app-misc/demo-1.0\n"));
    assert!(rendered.contains("\n\nmortis weave: 1 merged, 1 failed in 1.2 s\n"));
}

#[test]
fn end_of_run_summary_orders_elogs_failures_actions_and_command_summary() {
    use mortis_plan::PreservedLib;

    let log = std::env::temp_dir().join(format!("mortis-tail-{}.log", std::process::id()));
    let content: String = (1..=50).map(|i| format!("line-{i}\n")).collect();
    fs::write(&log, content).unwrap();
    let failed = ExecItemReport {
        log_path: Some(log.clone()),
        elapsed_ms: 1500,
        build_elapsed_ms: Some(1500),
        message: Some("compile phase failed (exit 1): missing header".into()),
        ..ebuild_item("app-misc/broken-1.0", ExecItemOutcome::Failed)
    };

    // Failure box: single `log:` path, max 25-line guttered tail (`line-26..=line-50`), retry hint.
    let fail_text = format_failure(&failed, PLAIN);
    assert!(!fail_text.contains('\x1b'), "{fail_text}");
    assert!(
        fail_text.contains("!!! FAILED: app-misc/broken-1.0"),
        "{fail_text}"
    );
    assert!(
        fail_text.contains("    error: compile phase failed (exit 1): missing header"),
        "{fail_text}"
    );
    assert_eq!(
        fail_text.matches(&log.display().to_string()).count(),
        1,
        "log path must appear exactly once:\n{fail_text}"
    );
    assert!(
        fail_text.contains("    | line-26") && fail_text.contains("    | line-50"),
        "{fail_text}"
    );
    assert!(
        !fail_text.contains("line-25\n"),
        "tail must be capped to 25 lines:\n{fail_text}"
    );
    assert!(
        fail_text.contains("    hint:  retry with 'mortis weave -1 =app-misc/broken-1.0'"),
        "{fail_text}"
    );
    let fail_ansi = format_failure(&failed, ANSI);
    assert!(fail_ansi.contains("\x1b[31;1m!!!\x1b[0m"), "{fail_ansi}");
    assert!(fail_ansi.contains("\x1b[36;1mhint:\x1b[0m"), "{fail_ansi}");

    // Legacy embedded log tail is stripped cleanly without duplicating path or lines.
    let mut embedded = failed.clone();
    embedded.message = Some(format!(
        "exit 1\n--- last 40 lines of {} ---\nline-50",
        log.display()
    ));
    let embedded_text = format_failure(&embedded, PLAIN);
    assert_eq!(embedded_text.matches(&log.display().to_string()).count(), 1);
    assert_eq!(embedded_text.matches("line-50").count(), 1);

    // Unified End-of-Run Summary priority order:
    // 1. Messages for <cpv>: -> 2. !!! FAILED: -> 3. @world & Action required: -> 4. final summary.
    let mut items = vec![failed];
    for i in 0..12 {
        items.push(ExecItemReport {
            message: Some("dependency failed".into()),
            ..ebuild_item(
                &format!("app-misc/dep-{i:02}-1.0"),
                ExecItemOutcome::Skipped,
            )
        });
    }
    let report = ExecReport {
        items,
        summary: ExecSummary {
            merged: 2,
            skipped: 12,
            failed: 1,
            elapsed_ms: 3500,
            ..ExecSummary::default()
        },
        aborted: true,
        elogs: vec![elog_entry(
            "app-misc/demo-1.0",
            &[
                "  * [INFO] Enable demo.service",
                "  * [WARN] Deprecated option",
            ],
        )],
        protected_files: vec!["/etc/._cfg0000_demo.conf".into()],
        preserved_libs: vec![PreservedLib {
            cpv: "dev-libs/openssl-3.3.2".into(),
            paths: vec!["/usr/lib64/libssl.so.3".into()],
        }],
        world_notices: vec!["recorded app-misc/demo in @world".into()],
        ..empty_report()
    };

    let summary_text = format_end_of_run(&report, CommandKind::Upgrade, Verbosity::Normal, PLAIN);
    let _ = fs::remove_file(&log);

    assert!(summary_text.starts_with("\n>>> Messages for app-misc/demo-1.0:\n"));
    assert!(!summary_text.contains("\n\n\n"), "{summary_text:?}");
    assert!(!summary_text.ends_with("\n\n"), "{summary_text:?}");
    let p_elog = summary_text
        .find("Messages for app-misc/demo-1.0:")
        .unwrap();
    let p_fail = summary_text
        .find("!!! FAILED: app-misc/broken-1.0")
        .unwrap();
    let p_world = summary_text
        .find(">>> recorded app-misc/demo in @world")
        .unwrap();
    let p_act = summary_text.find(">>> Action required:").unwrap();
    let p_sum = summary_text
        .find("mortis upgrade: 2 merged, 12 skipped, 1 failed in 3.5 s [ABORTED]")
        .unwrap();
    assert!(
        p_elog < p_fail && p_fail < p_world && p_world < p_act && p_act < p_sum,
        "wrong End-of-Run section order:\n{summary_text}"
    );
    assert!(
        summary_text.contains("CONFIG_PROTECT: (run 'dispatch-conf' or 'etc-update')"),
        "{summary_text}"
    );
    assert!(
        summary_text.contains("/etc/._cfg0000_demo.conf"),
        "{summary_text}"
    );
    assert!(
        summary_text.contains("Preserved libs: (run 'mortis weave @preserved-rebuild')"),
        "{summary_text}"
    );
    assert!(
        summary_text.contains("dev-libs/openssl-3.3.2: /usr/lib64/libssl.so.3"),
        "{summary_text}"
    );
    assert!(summary_text.contains("Skipped (12):"), "{summary_text}");
    assert!(summary_text.contains("... and 2 more"), "{summary_text}");

    // Command-aware summary labels for weave and prune as well.
    assert!(
        format_summary(&report, CommandKind::Weave, PLAIN).starts_with("mortis weave:"),
        "expected weave label"
    );
    assert!(
        format_summary(&report, CommandKind::Prune, PLAIN).starts_with("mortis prune:"),
        "expected prune label"
    );
    let sum_ansi = format_summary(&report, CommandKind::Upgrade, ANSI);
    assert!(sum_ansi.contains("\x1b[32;1m2 merged\x1b[0m"), "{sum_ansi}");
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

    let plain = format_event_line(&ev, ScrollMode::Full, PLAIN).unwrap();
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

    let colored = format_event_line(&ev, ScrollMode::Full, ANSI).unwrap();
    let lines: Vec<&str> = colored.lines().collect();
    assert_eq!(lines.len(), 6, "{colored}");
    assert_eq!(
        lines[0],
        "\x1b[32;1m>>>\x1b[0m \x1b[36;1mMessages for\x1b[0m \x1b[32;1mapp-misc/demo-1.0\x1b[0m\x1b[36;1m:\x1b[0m"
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
            format_event_line(&world_ev, ScrollMode::Full, PLAIN).unwrap(),
            format!(">>> {msg}")
        );
        assert_eq!(
            format_event_line(&world_ev, ScrollMode::Full, ANSI).unwrap(),
            format!("\x1b[32;1m>>>\x1b[0m \x1b[32m{msg}\x1b[0m")
        );
    }

    // Multi-line elog block printed above an active 4-line TTY dashboard redraws cleanly without drift.
    let now = Instant::now();
    let mut s = LiveState::new(1, 2, DashMode::Weave, now);
    let mut buf = Vec::new();
    assert!(draw_dashboard(&mut buf, &mut s, now, PLAIN, 80));
    assert_eq!(s.frame.last_lines.len(), 4);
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
    assert_eq!(s.frame.last_lines.len(), 4);
}

#[test]
fn prune_mode_renders_compact_two_line_unmerge_dashboard() {
    let t0 = Instant::now();
    let mut s = LiveState::new(7, 1, DashMode::Prune, t0);
    let item = ExecItemReport {
        elapsed_ms: 40,
        ..test_item(
            "dev-util/old-1.0",
            ActionKind::Uninstall,
            ExecItemOutcome::Unmerged,
        )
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

#[test]
fn end_of_run_summary_colorizes_headers_and_adds_clean_vertical_spacing() {
    let failed = |cpv: &str| ExecItemReport {
        message: Some("compile failed".into()),
        ..ebuild_item(cpv, ExecItemOutcome::Failed)
    };

    // Multi-section run: scrollback -> elog 1 -> elog 2 -> FAILED 1 -> FAILED 2 -> @world -> Action required -> summary.
    let report = ExecReport {
        items: vec![
            ebuild_item("app-misc/a-1.0", ExecItemOutcome::Merged),
            failed("app-misc/bad-1.0"),
            failed("app-misc/bad-2.0"),
        ],
        elogs: vec![
            elog_entry("app-misc/a-1.0", &["  * [INFO] first note"]),
            elog_entry("app-misc/empty-0", &[]),
            elog_entry("app-misc/b-2.0", &["  * [WARN] second note"]),
        ],
        world_notices: vec!["recorded app-misc/a in @world".into()],
        protected_files: vec!["/etc/._cfg0000_a.conf".into()],
        summary: ExecSummary {
            merged: 1,
            failed: 2,
            elapsed_ms: 2100,
            ..ExecSummary::default()
        },
        ..empty_report()
    };

    let plain = format_end_of_run(&report, CommandKind::Upgrade, Verbosity::Normal, PLAIN);
    assert!(!plain.contains('\x1b'), "plain must omit ANSI:\n{plain:?}");
    assert!(plain.starts_with("\n>>> Messages for app-misc/a-1.0:\n"));
    assert!(plain.contains("  * [INFO] first note\n\n>>> Messages for app-misc/b-2.0:\n"));
    assert!(plain.contains("  * [WARN] second note\n\n!!! FAILED: app-misc/bad-1.0\n"));
    assert!(plain.contains("=app-misc/bad-1.0'\n\n!!! FAILED: app-misc/bad-2.0\n"));
    assert!(plain.contains(
        "=app-misc/bad-2.0'\n\n>>> recorded app-misc/a in @world\n\n>>> Action required:\n"
    ));
    assert!(
        plain
            .contains("    /etc/._cfg0000_a.conf\n\nmortis upgrade: 1 merged, 2 failed in 2.1 s\n")
    );
    assert!(!plain.contains("\n\n\n") && !plain.ends_with("\n\n"));

    let ansi = format_end_of_run(&report, CommandKind::Upgrade, Verbosity::Normal, ANSI);
    let expected_hdr = "\x1b[32;1m>>>\x1b[0m \x1b[36;1mMessages for\x1b[0m \x1b[32;1mapp-misc/a-1.0\x1b[0m\x1b[36;1m:\x1b[0m";
    assert!(ansi.starts_with(&format!("\n{expected_hdr}\n")), "{ansi:?}");
    assert!(!ansi.contains("\x1b[1mMessages for"), "{ansi:?}");
    assert!(ansi.contains("\x1b[33;1m>>>\x1b[0m \x1b[33;1mAction required:\x1b[0m\n"));
    assert!(!ansi.contains("\n\n\n") && !ansi.ends_with("\n\n"));

    // Merged-only run separates scrollback from summary under Normal, not under Quiet.
    let merged_only = ExecReport {
        items: vec![ebuild_item("app-misc/a-1.0", ExecItemOutcome::Merged)],
        summary: ExecSummary {
            merged: 1,
            elapsed_ms: 500,
            ..ExecSummary::default()
        },
        ..empty_report()
    };
    assert_eq!(
        format_end_of_run(&merged_only, CommandKind::Upgrade, Verbosity::Normal, PLAIN),
        "\nmortis upgrade: 1 merged in 500 ms\n"
    );
    assert_eq!(
        format_end_of_run(&merged_only, CommandKind::Upgrade, Verbosity::Quiet, PLAIN),
        "mortis upgrade: 1 merged in 500 ms\n"
    );

    // Empty `nothing to do` run never emits a leading blank line.
    assert_eq!(
        format_end_of_run(
            &empty_report(),
            CommandKind::Upgrade,
            Verbosity::Normal,
            PLAIN
        ),
        "mortis upgrade: nothing to do in 0 ms\n"
    );
}

#[test]
fn long_durations_render_human_readable_hours_and_days_in_summary_and_milestones() {
    for (elapsed_ms, expected) in [
        (59_950, "mortis weave: 2 merged in 1m00s"),
        (3_725_400, "mortis weave: 2 merged in 1h02m05s"),
        (93_784_000, "mortis weave: 2 merged in 1d02h03m04s"),
    ] {
        let report = ExecReport {
            summary: ExecSummary {
                merged: 2,
                elapsed_ms,
                ..ExecSummary::default()
            },
            ..empty_report()
        };
        assert_eq!(format_summary(&report, CommandKind::Weave, PLAIN), expected);
    }

    let long_ebuild = ExecItemReport {
        elapsed_ms: 93_784_000,
        build_elapsed_ms: Some(3_792_000),
        ..ebuild_item("sys-devel/llvm-19.1.7", ExecItemOutcome::Merged)
    };
    assert_eq!(
        compact_item_line(&long_ebuild, PLAIN),
        ">>> merged   sys-devel/llvm-19.1.7  (ebuild, build 1h03m12s · merge 1d02h03m04s)"
    );
    assert_eq!(
        format_event_line(
            &ExecEvent::BuildFinished {
                cpv: "sys-devel/llvm-19.1.7",
                ok: true,
                elapsed_ms: 3_792_000,
            },
            ScrollMode::Full,
            PLAIN
        )
        .unwrap(),
        ">>> built    sys-devel/llvm-19.1.7 (1h03m12s)"
    );
    assert_eq!(
        format_event_line(
            &ExecEvent::MergeFinished { item: &long_ebuild },
            ScrollMode::Full,
            PLAIN
        )
        .unwrap(),
        ">>> merged   sys-devel/llvm-19.1.7 (1d02h03m04s)"
    );
}
