//! Unit tests for `weave_out` (plain + ANSI TTY formatting).

use mortis_plan::{ExecSummary, SCHEMA_VERSION};

use super::*;

const PLAIN: Style = Style::new(false);
const ANSI: Style = Style::new(true);

#[test]
fn live_status_line_tracks_fetch_build_barrier_and_merge() {
    let now = Instant::now();
    let mut s = LiveState {
        total: 10,
        done: 3,
        ..LiveState::default()
    };
    s.fetching.insert("a/b-1".into(), 2048);
    s.building
        .insert("c/d-2".into(), now - Duration::from_secs(12));
    s.barrier = Some(("sys-libs/glibc-2.43".into(), 1));
    s.merging = Some("e/f-1".into());
    let line = Human::status_line(&s, now, PLAIN);
    assert!(!line.contains('\x1b'), "{line}");
    assert!(line.contains("[3/10]"), "{line}");
    assert!(line.contains("Fetching 1 (2.0 KiB)"), "{line}");
    assert!(line.contains("Building c/d-2 (12s)"), "{line}");
    assert!(
        line.contains("Barrier sys-libs/glibc-2.43 (draining 1)"),
        "{line}"
    );
    assert!(line.contains("Merging e/f-1"), "{line}");

    let colored = Human::status_line(&s, now, ANSI);
    assert!(colored.contains("\x1b[33;1m[3/10]\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[36mFetching\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[36;1mBuilding\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[33;1mBarrier\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[32;1mMerging\x1b[0m"), "{colored}");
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
                parallel_jobs: 4,
            },
            ">>> build    a/b-1 (-j4)",
            &["\x1b[32;1m>>>\x1b[0m", "\x1b[36mbuild\x1b[0m"],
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
