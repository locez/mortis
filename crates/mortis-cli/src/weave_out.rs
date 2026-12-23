//! Output rendering for `mortis weave`: `ExecEventSink` providers (live TTY
//! status line on stderr, plain lines when non-TTY, NDJSON event stream on
//! stdout) and final `ExecReport` rendering (including dry-run barrier plan
//! and per-package failure log path + tail).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mortis_exec::{ExecEvent, ExecEventSink};
use mortis_plan::{ActionKind, ExecItemOutcome, ExecItemReport, ExecReport};
use serde_json::{Value, json};

use crate::args::Output;
use crate::output::human_bytes;

/// Lines of a failed build log printed on stderr when not already in `message`.
const LOG_TAIL_LINES: usize = 40;
/// Redraw the TTY status line at most this often.
const REDRAW: Duration = Duration::from_millis(100);

/// Builds the execution event sink for `output` (`None` = silent for `--json`).
pub(crate) fn sink(output: Output, total: usize) -> Option<Arc<dyn ExecEventSink>> {
    match output {
        Output::Json => None,
        Output::Ndjson => Some(Arc::new(Ndjson)),
        Output::Human => Some(Arc::new(Human {
            tty: io::stderr().is_terminal(),
            state: Mutex::new(LiveState {
                total,
                ..LiveState::default()
            }),
        })),
    }
}

/// One JSON object per line on stdout.
struct Ndjson;

impl Ndjson {
    fn line(value: &Value) {
        let _ = writeln!(io::stdout().lock(), "{value}");
    }
}

impl ExecEventSink for Ndjson {
    fn event(&self, event: &ExecEvent<'_>) {
        Self::line(&match *event {
            ExecEvent::PretendStarted { count } => {
                json!({"event": "pretend_started", "count": count})
            }
            ExecEvent::PretendFinished { elapsed_ms } => {
                json!({"event": "pretend_finished", "elapsed_ms": elapsed_ms})
            }
            ExecEvent::FetchStarted { cpv } => json!({"event": "fetch_started", "cpv": cpv}),
            ExecEvent::FetchProgress { cpv, bytes } => {
                json!({"event": "fetch_progress", "cpv": cpv, "bytes": bytes})
            }
            ExecEvent::FetchFinished { cpv, ok } => {
                json!({"event": "fetch_finished", "cpv": cpv, "ok": ok})
            }
            ExecEvent::BuildQueued { cpv } => json!({"event": "build_queued", "cpv": cpv}),
            ExecEvent::BuildStarted { cpv, parallel_jobs } => {
                json!({"event": "build_started", "cpv": cpv, "parallel_jobs": parallel_jobs})
            }
            ExecEvent::BuildFinished {
                cpv,
                ok,
                elapsed_ms,
            } => json!({
                "event": "build_finished", "cpv": cpv, "ok": ok, "elapsed_ms": elapsed_ms
            }),
            ExecEvent::BarrierWaiting { cpv, active_builds } => json!({
                "event": "barrier_waiting", "cpv": cpv, "active_builds": active_builds
            }),
            ExecEvent::BarrierReleased { cpv } => {
                json!({"event": "barrier_released", "cpv": cpv})
            }
            ExecEvent::MergeStarted { cpv } => json!({"event": "merge_started", "cpv": cpv}),
            ExecEvent::MergeFinished { item } => json!({"event": "merge_finished", "item": item}),
            ExecEvent::UnmergeFinished { item } => {
                json!({"event": "unmerge_finished", "item": item})
            }
            ExecEvent::WaveSummary {
                merged,
                unmerged,
                skipped,
                failed,
                elapsed_ms,
            } => json!({
                "event": "wave_summary",
                "merged": merged,
                "unmerged": unmerged,
                "skipped": skipped,
                "failed": failed,
                "elapsed_ms": elapsed_ms
            }),
        });
    }
}

#[derive(Debug, Default)]
struct LiveState {
    total: usize,
    done: usize,
    fetching: BTreeMap<String, u64>,
    building: BTreeMap<String, Instant>,
    barrier: Option<(String, usize)>,
    merging: Option<String>,
    finished: BTreeSet<String>,
    last_draw: Option<Instant>,
}

struct Human {
    tty: bool,
    state: Mutex<LiveState>,
}

impl Human {
    fn status_line(s: &LiveState, now: Instant) -> String {
        let mut parts = Vec::new();
        if !s.fetching.is_empty() {
            let bytes: u64 = s.fetching.values().sum();
            let detail = if bytes > 0 {
                format!("Fetching {} ({})", s.fetching.len(), human_bytes(bytes))
            } else {
                format!("Fetching {}", s.fetching.len())
            };
            parts.push(detail);
        }
        if !s.building.is_empty() {
            let active: Vec<String> = s
                .building
                .iter()
                .take(2)
                .map(|(cpv, since)| {
                    let secs = now.saturating_duration_since(*since).as_secs();
                    format!("{cpv} ({secs}s)")
                })
                .collect();
            let extra = s.building.len().saturating_sub(2);
            if extra > 0 {
                parts.push(format!("Building {} +{extra}", active.join(", ")));
            } else {
                parts.push(format!("Building {}", active.join(", ")));
            }
        }
        if let Some((cpv, active)) = &s.barrier {
            parts.push(format!("Barrier {cpv} (draining {active})"));
        }
        if let Some(cpv) = &s.merging {
            parts.push(format!("Merging {cpv}"));
        }
        let header = format!("[{}/{}]", s.done, s.total);
        if parts.is_empty() {
            header
        } else {
            format!("{header} {}", parts.join(" | "))
        }
    }
}

impl EventLine for Human {
    fn emit_line(&self, err: &mut io::StderrLock<'_>, line: &str) {
        if self.tty {
            let _ = write!(err, "\r\x1b[K");
        }
        let _ = writeln!(err, "{line}");
    }
}

trait EventLine {
    fn emit_line(&self, err: &mut io::StderrLock<'_>, line: &str);
}

impl ExecEventSink for Human {
    fn event(&self, event: &ExecEvent<'_>) {
        let now = Instant::now();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut err = io::stderr().lock();
        let mut force = false;
        match *event {
            ExecEvent::PretendStarted { count } if count > 0 => {
                self.emit_line(
                    &mut err,
                    &format!(">>> pretend  running pkg_pretend ({count})"),
                );
                force = true;
            }
            ExecEvent::PretendStarted { .. } => {}
            ExecEvent::PretendFinished { elapsed_ms } => {
                self.emit_line(
                    &mut err,
                    &format!(">>> pretend  done ({})", format_ms(elapsed_ms)),
                );
                force = true;
            }
            ExecEvent::FetchStarted { cpv } => {
                s.fetching.insert(cpv.to_owned(), 0);
            }
            ExecEvent::FetchProgress { cpv, bytes } => {
                s.fetching.insert(cpv.to_owned(), bytes);
            }
            ExecEvent::FetchFinished { cpv, ok } => {
                s.fetching.remove(cpv);
                if !ok {
                    self.emit_line(&mut err, &format!(">>> FAILED   fetch {cpv}"));
                    force = true;
                }
            }
            ExecEvent::BuildQueued { .. } => {}
            ExecEvent::BuildStarted { cpv, parallel_jobs } => {
                s.building.insert(cpv.to_owned(), now);
                self.emit_line(&mut err, &format!(">>> build    {cpv} (-j{parallel_jobs})"));
                force = true;
            }
            ExecEvent::BuildFinished {
                cpv,
                ok,
                elapsed_ms,
            } => {
                s.building.remove(cpv);
                let tag = if ok { "built" } else { "FAILED" };
                self.emit_line(
                    &mut err,
                    &format!(">>> {tag:<8} {cpv} ({})", format_ms(elapsed_ms)),
                );
                force = true;
            }
            ExecEvent::BarrierWaiting { cpv, active_builds } => {
                s.barrier = Some((cpv.to_owned(), active_builds));
                self.emit_line(
                    &mut err,
                    &format!(">>> barrier  {cpv} (draining {active_builds} active builds)"),
                );
                force = true;
            }
            ExecEvent::BarrierReleased { cpv } => {
                if s.barrier.as_ref().is_some_and(|(c, _)| c == cpv) {
                    s.barrier = None;
                }
                force = true;
            }
            ExecEvent::MergeStarted { cpv } => {
                s.merging = Some(cpv.to_owned());
                force = true;
            }
            ExecEvent::MergeFinished { item } | ExecEvent::UnmergeFinished { item } => {
                if s.merging.as_deref() == Some(item.cpv.as_str()) {
                    s.merging = None;
                }
                if s.finished.insert(item.cpv.clone()) {
                    s.done += 1;
                }
                self.emit_line(&mut err, &item_line(item));
                force = true;
            }
            ExecEvent::WaveSummary { .. } => {
                s.fetching.clear();
                s.building.clear();
                s.barrier = None;
                s.merging = None;
                force = true;
            }
        }
        if self.tty && (force || s.last_draw.is_none_or(|t| t.elapsed() >= REDRAW)) {
            let _ = write!(err, "\r\x1b[K{}", Self::status_line(&s, now));
            let _ = err.flush();
            s.last_draw = Some(now);
        }
    }
}

fn outcome_label(outcome: ExecItemOutcome) -> &'static str {
    match outcome {
        ExecItemOutcome::Planned => "planned",
        ExecItemOutcome::Fetched => "fetched",
        ExecItemOutcome::Built => "built",
        ExecItemOutcome::Merged => "merged",
        ExecItemOutcome::Unmerged => "unmerged",
        ExecItemOutcome::Skipped => "skipped",
        ExecItemOutcome::Failed => "FAILED",
    }
}

fn kind_label(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Ebuild => "ebuild",
        ActionKind::Binpkg => "binary",
        ActionKind::Uninstall => "uninstall",
    }
}

fn item_line(item: &ExecItemReport) -> String {
    let mut line = format!(">>> {:<8} {}", outcome_label(item.outcome), item.cpv);
    if item.barrier {
        line.push_str(" [barrier]");
    }
    if item.elapsed_ms > 0 {
        line.push_str(&format!(" ({})", format_ms(item.elapsed_ms)));
    }
    if let Some(msg) = &item.message {
        line.push_str(&format!(": {msg}"));
    }
    line
}

fn format_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        format!("{:.1} s", ms as f64 / 1000.0)
    }
}

/// Prints the final execution report (JSON/NDJSON on stdout, or human summary
/// + dry-run barrier schedule + failed build log tails on stderr/stdout).
pub(crate) fn finish(output: Output, report: &ExecReport) -> Result<(), String> {
    match output {
        Output::Json => {
            let text = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
            let _ = writeln!(io::stdout().lock(), "{text}");
            Ok(())
        }
        Output::Ndjson => {
            Ndjson::line(&json!({"event": "report", "report": report}));
            Ok(())
        }
        Output::Human => {
            let mut err = io::stderr().lock();
            if io::stderr().is_terminal() {
                let _ = write!(err, "\r\x1b[K");
            }
            if report.dry_run {
                let _ = write!(err, "{}", format_dry_run(report));
                return Ok(());
            }
            for item in report
                .items
                .iter()
                .filter(|i| i.outcome == ExecItemOutcome::Failed)
            {
                let _ = write!(err, "{}", format_failure(item));
            }
            let _ = writeln!(err, "{}", format_summary(report));
            Ok(())
        }
    }
}

fn format_dry_run(report: &ExecReport) -> String {
    let mut buf = String::new();
    let barriers = report.items.iter().filter(|i| i.barrier).count();
    buf.push_str(&format!(
        "Execution plan (dry-run: {} actions, {} merge-wait barrier{}):\n",
        report.items.len(),
        barriers,
        if barriers == 1 { "" } else { "s" }
    ));
    for (idx, item) in report.items.iter().enumerate() {
        let barrier = if item.barrier { " [merge-wait]" } else { "" };
        let detail = match item.message.as_deref() {
            Some("merge-wait drain barrier") if item.barrier => String::new(),
            Some(m) => format!(" ({m})"),
            None => String::new(),
        };
        buf.push_str(&format!(
            "  {:>3}. [{:<9}] {}:{}{barrier}{detail}\n",
            idx + 1,
            kind_label(item.kind),
            item.cpv,
            item.slot
        ));
    }
    buf.push_str(&format!(
        "mortis weave (dry-run): {} planned in {}\n",
        report.summary.planned,
        format_ms(report.summary.elapsed_ms)
    ));
    buf
}

fn format_summary(report: &ExecReport) -> String {
    let s = &report.summary;
    let mut parts = Vec::new();
    if s.merged > 0 {
        parts.push(format!("{} merged", s.merged));
    }
    if s.unmerged > 0 {
        parts.push(format!("{} unmerged", s.unmerged));
    }
    if s.skipped > 0 {
        parts.push(format!("{} skipped", s.skipped));
    }
    if s.failed > 0 {
        parts.push(format!("{} failed", s.failed));
    }
    if parts.is_empty() {
        parts.push("nothing to do".to_owned());
    }
    let aborted = if report.aborted { " [ABORTED]" } else { "" };
    format!(
        "mortis weave: {} in {}{aborted}",
        parts.join(", "),
        format_ms(s.elapsed_ms)
    )
}

/// Emits a single-line NDJSON UNSAT event on stdout.
pub(crate) fn unsat_ndjson(plan: &mortis_plan::ResolvePlan) {
    Ndjson::line(&json!({"event": "unsat", "plan": plan}));
}

fn format_failure(item: &ExecItemReport) -> String {
    let mut buf = format!("!!! FAILED: {}\n", item.cpv);
    if let Some(msg) = &item.message {
        buf.push_str(&format!("    reason: {msg}\n"));
    }
    if let Some(path) = &item.log_path {
        buf.push_str(&format!("    build log: {}\n", path.display()));
        let path_str = path.to_string_lossy();
        let already_embedded = item
            .message
            .as_deref()
            .is_some_and(|m| m.contains("--- last ") || m.contains(path_str.as_ref()));
        if !already_embedded && let Some(tail) = read_log_tail(path, LOG_TAIL_LINES) {
            buf.push_str("    --- last log lines ---\n");
            for line in tail {
                buf.push_str("    | ");
                buf.push_str(&line);
                buf.push('\n');
            }
        }
    }
    buf
}

fn read_log_tail(path: &Path, max_lines: usize) -> Option<Vec<String>> {
    let text = fs::read_to_string(path).ok()?;
    let lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
    if lines.is_empty() {
        return None;
    }
    let start = lines.len().saturating_sub(max_lines);
    Some(lines[start..].to_vec())
}

#[cfg(test)]
mod tests {
    use mortis_plan::{ExecSummary, SCHEMA_VERSION};

    use super::*;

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
        let line = Human::status_line(&s, now);
        assert!(line.contains("[3/10]"), "{line}");
        assert!(line.contains("Fetching 1 (2.0 KiB)"), "{line}");
        assert!(line.contains("Building c/d-2 (12s)"), "{line}");
        assert!(
            line.contains("Barrier sys-libs/glibc-2.43 (draining 1)"),
            "{line}"
        );
        assert!(line.contains("Merging e/f-1"), "{line}");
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
        let dry = format_dry_run(&report);
        assert!(dry.contains("2 actions, 1 merge-wait barrier"), "{dry}");
        assert!(
            dry.contains("[ebuild   ] sys-libs/glibc-2.43:2.2 [merge-wait]"),
            "{dry}"
        );
        assert!(dry.contains("2 planned in 42 ms"), "{dry}");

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
        let text = format_failure(&failed);
        assert!(text.contains("!!! FAILED: app-misc/broken-1.0"), "{text}");
        assert!(
            text.contains("line-11") && text.contains("line-50"),
            "{text}"
        );
        assert!(!text.contains("line-10\n"), "{text}");

        // When message already embeds the runner's log tail, do not duplicate it.
        let mut embedded = failed.clone();
        embedded.message = Some(format!(
            "exit 1\n--- last 40 lines of {} ---\nline-50",
            log.display()
        ));
        let embedded_text = format_failure(&embedded);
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
                failed: 1,
                elapsed_ms: 3500,
                ..ExecSummary::default()
            },
            aborted: true,
        };
        assert_eq!(
            format_summary(&summary_report),
            "mortis weave: 2 merged, 1 failed in 3.5 s [ABORTED]"
        );
    }
}
