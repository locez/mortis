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
use crate::output::{Style, human_bytes};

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
            style: Style::stderr(),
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
    style: Style,
    state: Mutex<LiveState>,
}

impl Human {
    fn status_line(s: &LiveState, now: Instant, style: Style) -> String {
        let mut parts = Vec::new();
        if !s.fetching.is_empty() {
            let bytes: u64 = s.fetching.values().sum();
            let lbl = style.paint("36", "Fetching");
            let detail = if bytes > 0 {
                format!("{lbl} {} ({})", s.fetching.len(), human_bytes(bytes))
            } else {
                format!("{lbl} {}", s.fetching.len())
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
                    format!("{cpv} {}", style.paint("2", &format!("({secs}s)")))
                })
                .collect();
            let lbl = style.paint("36;1", "Building");
            let extra = s.building.len().saturating_sub(2);
            if extra > 0 {
                parts.push(format!("{lbl} {} +{extra}", active.join(", ")));
            } else {
                parts.push(format!("{lbl} {}", active.join(", ")));
            }
        }
        if let Some((cpv, active)) = &s.barrier {
            parts.push(format!(
                "{} {cpv} {}",
                style.paint("33;1", "Barrier"),
                style.paint("2", &format!("(draining {active})"))
            ));
        }
        if let Some(cpv) = &s.merging {
            parts.push(format!("{} {cpv}", style.paint("32;1", "Merging")));
        }
        let header = style.paint("33;1", &format!("[{}/{}]", s.done, s.total));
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

fn tag_col(label: &str, width: usize, code: &str, style: Style) -> String {
    let pad = width.saturating_sub(label.len());
    format!("{}{}", style.paint(code, label), " ".repeat(pad))
}

fn fmt_elapsed(ms: u64, style: Style) -> String {
    style.paint("2", &format!("({})", format_ms(ms)))
}

fn format_event_line(event: &ExecEvent<'_>, style: Style) -> Option<String> {
    let pfx = style.paint("32;1", ">>>");
    match *event {
        ExecEvent::PretendStarted { count } if count > 0 => Some(format!(
            "{pfx} {} running pkg_pretend ({count})",
            tag_col("pretend", 8, "36", style)
        )),
        ExecEvent::PretendFinished { elapsed_ms } => Some(format!(
            "{pfx} {} done {}",
            tag_col("pretend", 8, "36", style),
            fmt_elapsed(elapsed_ms, style)
        )),
        ExecEvent::FetchFinished { cpv, ok: false } => Some(format!(
            "{pfx} {} {} {}",
            tag_col("FAILED", 8, "31;1", style),
            style.paint("36", "fetch"),
            style.paint("31;1", cpv)
        )),
        ExecEvent::BuildStarted { cpv, parallel_jobs } => Some(format!(
            "{pfx} {} {} {}",
            tag_col("build", 8, "36", style),
            style.paint("32", cpv),
            style.paint("2", &format!("(-j{parallel_jobs})"))
        )),
        ExecEvent::BuildFinished {
            cpv,
            ok,
            elapsed_ms,
        } => {
            let (tag, tag_code, cpv_code) = if ok {
                ("built", "32;1", "32")
            } else {
                ("FAILED", "31;1", "31;1")
            };
            Some(format!(
                "{pfx} {} {} {}",
                tag_col(tag, 8, tag_code, style),
                style.paint(cpv_code, cpv),
                fmt_elapsed(elapsed_ms, style)
            ))
        }
        ExecEvent::BarrierWaiting { cpv, active_builds } => Some(format!(
            "{pfx} {} {} {}",
            tag_col("barrier", 8, "33;1", style),
            style.paint("33;1", cpv),
            style.paint("2", &format!("(draining {active_builds} active builds)"))
        )),
        ExecEvent::MergeFinished { item } | ExecEvent::UnmergeFinished { item } => {
            Some(item_line(item, style))
        }
        _ => None,
    }
}

impl ExecEventSink for Human {
    fn event(&self, event: &ExecEvent<'_>) {
        let now = Instant::now();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut err = io::stderr().lock();
        let mut force = false;
        match *event {
            ExecEvent::FetchStarted { cpv } => {
                s.fetching.insert(cpv.to_owned(), 0);
            }
            ExecEvent::FetchProgress { cpv, bytes } => {
                s.fetching.insert(cpv.to_owned(), bytes);
            }
            ExecEvent::FetchFinished { cpv, .. } => {
                s.fetching.remove(cpv);
            }
            ExecEvent::BuildStarted { cpv, .. } => {
                s.building.insert(cpv.to_owned(), now);
            }
            ExecEvent::BuildFinished { cpv, .. } => {
                s.building.remove(cpv);
            }
            ExecEvent::BarrierWaiting { cpv, active_builds } => {
                s.barrier = Some((cpv.to_owned(), active_builds));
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
            }
            ExecEvent::WaveSummary { .. } => {
                s.fetching.clear();
                s.building.clear();
                s.barrier = None;
                s.merging = None;
                force = true;
            }
            ExecEvent::PretendStarted { .. }
            | ExecEvent::PretendFinished { .. }
            | ExecEvent::BuildQueued { .. } => {}
        }
        if let Some(line) = format_event_line(event, self.style) {
            self.emit_line(&mut err, &line);
            force = true;
        }
        if self.tty && (force || s.last_draw.is_none_or(|t| t.elapsed() >= REDRAW)) {
            let _ = write!(err, "\r\x1b[K{}", Self::status_line(&s, now, self.style));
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

fn outcome_color(outcome: ExecItemOutcome) -> &'static str {
    match outcome {
        ExecItemOutcome::Planned | ExecItemOutcome::Fetched => "36",
        ExecItemOutcome::Built | ExecItemOutcome::Merged => "32;1",
        ExecItemOutcome::Unmerged => "35;1",
        ExecItemOutcome::Skipped => "33;1",
        ExecItemOutcome::Failed => "31;1",
    }
}

fn kind_label(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Ebuild => "ebuild",
        ActionKind::Binpkg => "binary",
        ActionKind::Uninstall => "uninstall",
    }
}

fn kind_color(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Ebuild => "32",
        ActionKind::Binpkg => "35",
        ActionKind::Uninstall => "31;1",
    }
}

fn item_line(item: &ExecItemReport, style: Style) -> String {
    let cpv_code = match item.outcome {
        ExecItemOutcome::Failed => "31;1",
        ExecItemOutcome::Skipped => "33",
        ExecItemOutcome::Unmerged => "35",
        ExecItemOutcome::Merged => "32;1",
        _ => "32",
    };
    let mut line = format!(
        "{} {} {}",
        style.paint("32;1", ">>>"),
        tag_col(
            outcome_label(item.outcome),
            8,
            outcome_color(item.outcome),
            style
        ),
        style.paint(cpv_code, &item.cpv)
    );
    if item.barrier {
        line.push(' ');
        line.push_str(&style.paint("33;1", "[barrier]"));
    }
    if item.elapsed_ms > 0 {
        line.push(' ');
        line.push_str(&fmt_elapsed(item.elapsed_ms, style));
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
            let style = Style::stderr();
            let mut err = io::stderr().lock();
            if io::stderr().is_terminal() {
                let _ = write!(err, "\r\x1b[K");
            }
            if report.dry_run {
                let _ = write!(err, "{}", format_dry_run(report, style));
                return Ok(());
            }
            for item in report
                .items
                .iter()
                .filter(|i| i.outcome == ExecItemOutcome::Failed)
            {
                let _ = write!(err, "{}", format_failure(item, style));
            }
            let _ = writeln!(err, "{}", format_summary(report, style));
            Ok(())
        }
    }
}

fn format_dry_run(report: &ExecReport, style: Style) -> String {
    let mut buf = String::new();
    let barriers = report.items.iter().filter(|i| i.barrier).count();
    buf.push_str(&format!(
        "{} (dry-run: {} actions, {} merge-wait barrier{}):\n",
        style.paint("1", "Execution plan"),
        report.items.len(),
        barriers,
        if barriers == 1 { "" } else { "s" }
    ));
    for (idx, item) in report.items.iter().enumerate() {
        let barrier = if item.barrier {
            format!(" {}", style.paint("33;1", "[merge-wait]"))
        } else {
            String::new()
        };
        let detail = match item.message.as_deref() {
            Some("merge-wait drain barrier") if item.barrier => String::new(),
            Some(m) => format!(" {}", style.paint("2", &format!("({m})"))),
            None => String::new(),
        };
        let kc = kind_color(item.kind);
        buf.push_str(&format!(
            "  {:>3}. [{}] {}:{}{barrier}{detail}\n",
            idx + 1,
            tag_col(kind_label(item.kind), 9, kc, style),
            style.paint(kc, &item.cpv),
            item.slot
        ));
    }
    buf.push_str(&format!(
        "{} {} planned in {}\n",
        style.paint("1", "mortis weave (dry-run):"),
        style.paint("32;1", &report.summary.planned.to_string()),
        style.paint("2", &format_ms(report.summary.elapsed_ms))
    ));
    buf
}

fn format_summary(report: &ExecReport, style: Style) -> String {
    let s = &report.summary;
    let mut parts = Vec::new();
    if s.merged > 0 {
        parts.push(style.paint("32;1", &format!("{} merged", s.merged)));
    }
    if s.unmerged > 0 {
        parts.push(style.paint("35;1", &format!("{} unmerged", s.unmerged)));
    }
    if s.skipped > 0 {
        parts.push(style.paint("33;1", &format!("{} skipped", s.skipped)));
    }
    if s.failed > 0 {
        parts.push(style.paint("31;1", &format!("{} failed", s.failed)));
    }
    if parts.is_empty() {
        parts.push("nothing to do".to_owned());
    }
    let aborted = if report.aborted {
        format!(" {}", style.paint("31;1", "[ABORTED]"))
    } else {
        String::new()
    };
    format!(
        "{} {} in {}{aborted}",
        style.paint("1", "mortis weave:"),
        parts.join(", "),
        style.paint("36", &format_ms(s.elapsed_ms))
    )
}

/// Emits a single-line NDJSON UNSAT event on stdout.
pub(crate) fn unsat_ndjson(plan: &mortis_plan::ResolvePlan) {
    Ndjson::line(&json!({"event": "unsat", "plan": plan}));
}

fn format_failure(item: &ExecItemReport, style: Style) -> String {
    let mut buf = format!(
        "{} {} {}\n",
        style.paint("31;1", "!!!"),
        style.paint("31;1", "FAILED:"),
        style.paint("1", &item.cpv)
    );
    if let Some(msg) = &item.message {
        buf.push_str(&format!("    {} {msg}\n", style.paint("33;1", "reason:")));
    }
    if let Some(path) = &item.log_path {
        buf.push_str(&format!(
            "    {} {}\n",
            style.paint("36", "build log:"),
            path.display()
        ));
        let path_str = path.to_string_lossy();
        let already_embedded = item
            .message
            .as_deref()
            .is_some_and(|m| m.contains("--- last ") || m.contains(path_str.as_ref()));
        if !already_embedded && let Some(tail) = read_log_tail(path, LOG_TAIL_LINES) {
            buf.push_str(&format!(
                "    {}\n",
                style.paint("2", "--- last log lines ---")
            ));
            let bar = style.paint("2", "|");
            for line in tail {
                buf.push_str(&format!("    {bar} {line}\n"));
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
#[path = "weave_out_tests.rs"]
mod tests;
