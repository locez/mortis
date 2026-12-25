//! Output rendering for `mortis weave`: `ExecEventSink` providers (vertical-tree
//! live ANSI TTY dashboard on stderr with 250ms ticker, plain lines when
//! non-TTY, NDJSON event stream on stdout) and final `ExecReport` rendering
//! (including dry-run barrier plan and per-package failure log path + tail).

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mortis_exec::{ExecEvent, ExecEventSink};
use mortis_plan::{ActionKind, ExecItemOutcome, ExecItemReport, ExecReport};
use serde_json::{Value, json};

use crate::args::{CommandKind, Output, Verbosity};
use crate::output::{ColorChoice, Style};
use crate::weave_dash::{
    DashMode, LiveState, clear_dashboard, draw_dashboard, emit_line_and_draw, term_cols,
};

/// Lines of a failed build log printed on stderr when not already in `message`.
const LOG_TAIL_LINES: usize = 40;
/// Redraw the TTY dashboard at most this often on streaming fetch progress.
const REDRAW: Duration = Duration::from_millis(100);
/// Background ticker interval so elapsed times and download speeds tick smoothly.
const TICK: Duration = Duration::from_millis(250);

/// Capability handle controlling the live vertical-tree TTY dashboard and 250ms ticker.
#[derive(Clone)]
pub(crate) struct LiveDashboard(Arc<Human>);

impl LiveDashboard {
    /// Starts the 250ms background ticker; dropping the guard stops the thread
    /// and clears the dashboard cleanly.
    pub(crate) fn start_ticker(&self) -> TickerGuard {
        let (tx, rx) = mpsc::channel();
        let human = Arc::clone(&self.0);
        let handle = thread::spawn(move || {
            while rx.recv_timeout(TICK) == Err(mpsc::RecvTimeoutError::Timeout) {
                if !human.tick() {
                    break;
                }
            }
        });
        TickerGuard {
            tx: Some(tx),
            handle: Some(handle),
            human: Arc::clone(&self.0),
        }
    }

    /// Prints a permanent line cleanly above the live dashboard (e.g. signal notice).
    pub(crate) fn print_line(&self, line: &str) {
        self.0.print_above(line);
    }

    /// Clears the live dashboard and stops any further redraws.
    pub(crate) fn close(&self) {
        self.0.close();
    }
}

/// RAII guard for the 250ms dashboard ticker thread.
pub(crate) struct TickerGuard {
    tx: Option<mpsc::Sender<()>>,
    handle: Option<thread::JoinHandle<()>>,
    human: Arc<Human>,
}

impl Drop for TickerGuard {
    fn drop(&mut self) {
        self.human.close();
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Builds the execution event sink and optional TTY dashboard controller.
pub(crate) fn sink_and_dashboard(
    output: Output,
    mode: DashMode,
    total: usize,
    max_jobs: usize,
    verbosity: Verbosity,
    color: ColorChoice,
) -> (Option<Arc<dyn ExecEventSink>>, Option<LiveDashboard>) {
    match output {
        Output::Json => (None, None),
        Output::Ndjson => (Some(Arc::new(Ndjson)), None),
        Output::Human => {
            let _ = verbosity;
            let tty = io::stderr().is_terminal();
            let human = Arc::new(Human {
                tty,
                style: Style::for_stderr(color),
                state: Mutex::new(LiveState::new(total, max_jobs, mode, Instant::now())),
            });
            let dash = tty.then(|| LiveDashboard(Arc::clone(&human)));
            (Some(human), dash)
        }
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
            ExecEvent::PretendProgress { done, total, cpv } => json!({
                "event": "pretend_progress", "done": done, "total": total, "cpv": cpv
            }),
            ExecEvent::PretendFinished { elapsed_ms } => {
                json!({"event": "pretend_finished", "elapsed_ms": elapsed_ms})
            }
            ExecEvent::FetchStarted { cpv } => json!({"event": "fetch_started", "cpv": cpv}),
            ExecEvent::FetchProgress {
                cpv,
                name,
                bytes,
                total,
                done,
            } => json!({
                "event": "fetch_progress",
                "cpv": cpv,
                "name": name,
                "bytes": bytes,
                "total": total,
                "done": done
            }),
            ExecEvent::FetchRetry {
                cpv,
                name,
                uri,
                reason,
            } => json!({
                "event": "fetch_retry",
                "cpv": cpv,
                "name": name,
                "uri": uri,
                "reason": reason
            }),
            ExecEvent::FetchFinished { cpv, ok } => {
                json!({"event": "fetch_finished", "cpv": cpv, "ok": ok})
            }
            ExecEvent::BuildQueued { cpv } => json!({"event": "build_queued", "cpv": cpv}),
            ExecEvent::AdmissionStatus { reason, waiting } => json!({
                "event": "admission_status", "reason": reason, "waiting": waiting
            }),
            ExecEvent::BuildStarted {
                cpv,
                parallel_jobs,
                using_jobserver,
            } => json!({
                "event": "build_started",
                "cpv": cpv,
                "parallel_jobs": parallel_jobs,
                "using_jobserver": using_jobserver
            }),
            ExecEvent::BuildPhase { cpv, phase } => json!({
                "event": "build_phase", "cpv": cpv, "phase": phase
            }),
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
            ExecEvent::FinalizeStarted => json!({"event": "finalize_started"}),
            ExecEvent::Notice { message } => json!({"event": "notice", "message": message}),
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

struct Human {
    tty: bool,
    style: Style,
    state: Mutex<LiveState>,
}

impl Human {
    fn tick(&self) -> bool {
        if !self.tty {
            return false;
        }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return false;
        }
        let now = Instant::now();
        let mut err = io::stderr().lock();
        draw_dashboard(&mut err, &mut s, now, self.style, term_cols());
        true
    }

    fn print_above(&self, line: &str) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut err = io::stderr().lock();
        if self.tty {
            emit_line_and_draw(
                &mut err,
                &mut s,
                line,
                Instant::now(),
                self.style,
                term_cols(),
            );
        } else {
            let _ = writeln!(err, "{line}");
        }
    }

    fn close(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.closed = true;
        if self.tty {
            let mut err = io::stderr().lock();
            clear_dashboard(&mut err, &mut s);
        }
    }
}

impl Drop for Human {
    fn drop(&mut self) {
        self.close();
    }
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
        ExecEvent::BuildStarted {
            cpv,
            parallel_jobs,
            using_jobserver,
        } => {
            let jobs_tag = if using_jobserver {
                style.paint("36", "[jobserver]")
            } else {
                style.paint("2", &format!("(-j{parallel_jobs})"))
            };
            Some(format!(
                "{pfx} {} {} {jobs_tag}",
                tag_col("build", 8, "36", style),
                style.paint("32", cpv),
            ))
        }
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
        ExecEvent::Notice { message } => Some(format_notice(message, style)),
        _ => None,
    }
}

fn format_notice(message: &str, style: Style) -> String {
    if message.starts_with("Messages for ")
        && let Some((header, body)) = message.split_once('\n')
    {
        let mut lines = Vec::new();
        lines.push(format!(
            "{} {}",
            style.paint("32;1", ">>>"),
            style.paint("1", header)
        ));
        for line in body.lines() {
            lines.push(format_elog_body_line(line, style));
        }
        return lines.join("\n");
    }
    if (message.starts_with("recorded ") && message.ends_with(" in @world"))
        || (message.starts_with("deselected ") && message.ends_with(" from @world"))
    {
        return format!(
            "{} {}",
            style.paint("32;1", ">>>"),
            style.paint("32", message)
        );
    }
    format!(
        "{} {}",
        style.paint("33;1", "!!!"),
        style.paint("33", message)
    )
}

fn format_elog_body_line(line: &str, style: Style) -> String {
    let Some(after_star) = line.strip_prefix("  * ") else {
        return line.to_owned();
    };
    let (tag, text) = match after_star.split_once(' ') {
        Some((t, rest)) if t.starts_with('[') && t.ends_with(']') => (t, Some(rest)),
        None if after_star.starts_with('[') && after_star.ends_with(']') => (after_star, None),
        _ => return format!("  {} {after_star}", style.paint("32;1", "*")),
    };
    let (star_code, tag_code, text_code) = match tag {
        "[WARN]" | "[QA]" => ("33;1", "33;1", Some("33")),
        "[ERROR]" => ("31;1", "31;1", Some("31")),
        _ => ("32;1", "2", None),
    };
    let star = style.paint(star_code, "*");
    let styled_tag = style.paint(tag_code, tag);
    match text {
        Some(rest) => {
            let styled_rest = match text_code {
                Some(code) => style.paint(code, rest),
                None => rest.to_owned(),
            };
            format!("  {star} {styled_tag} {styled_rest}")
        }
        None => format!("  {star} {styled_tag}"),
    }
}

impl ExecEventSink for Human {
    fn event(&self, event: &ExecEvent<'_>) {
        let now = Instant::now();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut err = io::stderr().lock();
        let force = s.apply(event, now);
        if matches!(*event, ExecEvent::WaveSummary { .. }) {
            if self.tty {
                clear_dashboard(&mut err, &mut s);
            }
            return;
        }
        if let Some(line) = format_event_line(event, self.style) {
            if self.tty {
                emit_line_and_draw(&mut err, &mut s, &line, now, self.style, term_cols());
            } else {
                let _ = writeln!(err, "{line}");
            }
            return;
        }
        if self.tty && !s.closed && (force || s.last_draw.is_none_or(|t| t.elapsed() >= REDRAW)) {
            draw_dashboard(&mut err, &mut s, now, self.style, term_cols());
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
pub(crate) fn finish(
    output: Output,
    report: &ExecReport,
    invoked_as: CommandKind,
    color: ColorChoice,
) -> Result<(), String> {
    let _ = invoked_as;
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
            let style = Style::for_stderr(color);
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
