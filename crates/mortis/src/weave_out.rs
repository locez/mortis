//! Output rendering for `mortis weave` / `mortis upgrade` / `mortis prune`:
//! `ExecEventSink` providers (vertical-tree live ANSI TTY dashboard on stderr
//! with 250ms ticker and compact Q4 milestone scrollback, verbose/non-TTY full
//! lines, NDJSON event stream on stdout) and the unified End-of-Run Summary.

use std::io::{self, Write};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mortis_exec::{ExecEvent, ExecEventSink, HostLoadSampler};
use mortis_plan::{ActionKind, ElogEntry, ExecItemOutcome, ExecItemReport, ExecReport};
use serde_json::{Value, json};

use crate::args::{CommandKind, Output, Verbosity};
use crate::output::{ColorChoice, Style, should_clear_finish_line, stderr_interactive_ansi};
use crate::term::{format_compact_secs, format_ms};
use crate::weave_dash::{
    DashMode, LiveState, clear_dashboard, draw_dashboard, emit_line_and_draw, term_cols,
    term_max_rows,
};

/// Maximum lines of a failed build log printed in the End-of-Run failure box.
const LOG_TAIL_LINES: usize = 25;
/// Maximum skipped packages listed under `>>> Action required:`.
const MAX_SKIPPED_SHOWN: usize = 10;
/// Redraw the TTY dashboard at most this often on streaming fetch progress.
const REDRAW: Duration = Duration::from_millis(100);
/// Background ticker interval so elapsed times and download speeds tick smoothly.
const TICK: Duration = Duration::from_millis(250);
/// Host load sampling interval for the `weave` bottom `Load` row.
const LOAD_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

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
    invoked_as: CommandKind,
    total: usize,
    max_jobs: usize,
    verbosity: Verbosity,
    color: ColorChoice,
) -> (Option<Arc<dyn ExecEventSink>>, Option<LiveDashboard>) {
    match output {
        Output::Json => (None, None),
        Output::Ndjson => (Some(Arc::new(Ndjson)), None),
        Output::Human => {
            let tty = verbosity != Verbosity::Quiet && stderr_interactive_ansi(color);
            let now = Instant::now();
            let mut live = LiveState::new(total, max_jobs, mode, now)
                .with_verb(invoked_as.label())
                .with_osc(tty);
            let load_sampler = if tty && mode == DashMode::Weave {
                let mut sampler = HostLoadSampler::new();
                live.host_load = Some(sampler.sample(now));
                Some(sampler)
            } else {
                None
            };
            let human = Arc::new(Human {
                tty,
                verbosity,
                style: Style::for_stderr(color),
                load_sampler: Mutex::new(load_sampler),
                state: Mutex::new(live),
            });
            let dash = tty.then(|| LiveDashboard(Arc::clone(&human)));
            (Some(human), dash)
        }
    }
}

/// Non-uninstall package outcome observed live by [`MergeObserverSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObservedPkgEvent<'a> {
    Merged(&'a str),
    Failed(&'a str),
}

/// [`ExecEventSink`] decorator that invokes `on_event` immediately when a
/// non-uninstall package merges or fails (fetch/build/staging/merge) and
/// forwards every event to an optional inner sink (Human, NDJSON, or JSON).
pub(crate) struct MergeObserverSink<F> {
    inner: Option<Arc<dyn ExecEventSink>>,
    on_event: F,
}

impl<F: Fn(ObservedPkgEvent<'_>) + Send + Sync> MergeObserverSink<F> {
    pub(crate) fn new(inner: Option<Arc<dyn ExecEventSink>>, on_event: F) -> Self {
        Self { inner, on_event }
    }
}

impl<F: Fn(ObservedPkgEvent<'_>) + Send + Sync> ExecEventSink for MergeObserverSink<F> {
    fn event(&self, event: &ExecEvent<'_>) {
        match *event {
            ExecEvent::MergeFinished { item } if item.kind != ActionKind::Uninstall => {
                match item.outcome {
                    ExecItemOutcome::Merged => {
                        (self.on_event)(ObservedPkgEvent::Merged(&item.cpv));
                    }
                    ExecItemOutcome::Failed => {
                        (self.on_event)(ObservedPkgEvent::Failed(&item.cpv));
                    }
                    _ => {}
                }
            }
            ExecEvent::BuildFinished { cpv, ok: false, .. }
            | ExecEvent::FetchFinished { cpv, ok: false } => {
                (self.on_event)(ObservedPkgEvent::Failed(cpv));
            }
            _ => {}
        }
        if let Some(inner) = &self.inner {
            inner.event(event);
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
        let val = match *event {
            ExecEvent::PretendStarted { count } => {
                json!({"event": "pretend_started", "count": count})
            }
            ExecEvent::PretendProgress { done, total, cpv } => {
                json!({"event": "pretend_progress", "done": done, "total": total, "cpv": cpv})
            }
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
            } => {
                json!({"event": "fetch_progress", "cpv": cpv, "name": name, "bytes": bytes, "total": total, "done": done})
            }
            ExecEvent::FetchRetry {
                cpv,
                name,
                uri,
                reason,
            } => {
                json!({"event": "fetch_retry", "cpv": cpv, "name": name, "uri": uri, "reason": reason})
            }
            ExecEvent::FetchFinished { cpv, ok } => {
                json!({"event": "fetch_finished", "cpv": cpv, "ok": ok})
            }
            ExecEvent::BuildQueued { cpv } => json!({"event": "build_queued", "cpv": cpv}),
            ExecEvent::AdmissionStatus { reason, waiting } => {
                json!({"event": "admission_status", "reason": reason, "waiting": waiting})
            }
            ExecEvent::JobserverStatus { target, capacity } => {
                json!({"event": "jobserver_status", "target": target, "capacity": capacity})
            }
            ExecEvent::BuildStarted {
                cpv,
                parallel_jobs,
                using_jobserver,
            } => {
                json!({"event": "build_started", "cpv": cpv, "parallel_jobs": parallel_jobs, "using_jobserver": using_jobserver})
            }
            ExecEvent::BuildPhase { cpv, phase } => {
                json!({"event": "build_phase", "cpv": cpv, "phase": phase})
            }
            ExecEvent::BuildFinished {
                cpv,
                ok,
                elapsed_ms,
            } => {
                json!({"event": "build_finished", "cpv": cpv, "ok": ok, "elapsed_ms": elapsed_ms})
            }
            ExecEvent::BarrierWaiting { cpv, active_builds } => {
                json!({"event": "barrier_waiting", "cpv": cpv, "active_builds": active_builds})
            }
            ExecEvent::BarrierReleased { cpv } => json!({"event": "barrier_released", "cpv": cpv}),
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
            } => {
                json!({"event": "wave_summary", "merged": merged, "unmerged": unmerged, "skipped": skipped, "failed": failed, "elapsed_ms": elapsed_ms})
            }
        };
        Self::line(&val);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScrollMode {
    Full,
    Compact,
    Quiet,
}

struct Human {
    tty: bool,
    verbosity: Verbosity,
    style: Style,
    load_sampler: Mutex<Option<HostLoadSampler>>,
    state: Mutex<LiveState>,
}

impl Human {
    fn scroll_mode(&self) -> ScrollMode {
        if self.verbosity == Verbosity::Quiet {
            ScrollMode::Quiet
        } else if self.tty && self.verbosity != Verbosity::Verbose {
            ScrollMode::Compact
        } else {
            ScrollMode::Full
        }
    }

    fn tick(&self) -> bool {
        if !self.tty {
            return false;
        }
        let now = Instant::now();
        let sampled_load = {
            let mut sampler = self.load_sampler.lock().unwrap_or_else(|e| e.into_inner());
            sampler
                .as_mut()
                .map(|sp| sp.sample_if_due(now, LOAD_SAMPLE_INTERVAL))
        };
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return false;
        }
        if let Some(load) = sampled_load {
            s.host_load = Some(load);
        }
        s.max_rows = term_max_rows();
        let mut err = io::stderr().lock();
        draw_dashboard(&mut err, &mut s, now, self.style, term_cols());
        true
    }

    fn print_above(&self, line: &str) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.max_rows = term_max_rows();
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

fn format_event_line(event: &ExecEvent<'_>, mode: ScrollMode, style: Style) -> Option<String> {
    let pfx = style.paint("32;1", ">>>");
    match *event {
        ExecEvent::PretendStarted { count } if count > 0 && mode == ScrollMode::Full => {
            Some(format!(
                "{pfx} {} running pkg_pretend ({count})",
                tag_col("pretend", 8, "36", style)
            ))
        }
        ExecEvent::PretendFinished { elapsed_ms } if mode == ScrollMode::Full => Some(format!(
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
            if mode != ScrollMode::Full {
                return None;
            }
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
            if ok && mode != ScrollMode::Full {
                return None;
            }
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
        ExecEvent::BarrierWaiting { cpv, active_builds } if mode != ScrollMode::Quiet => {
            Some(format!(
                "{pfx} {} {} {}",
                tag_col("barrier", 8, "33;1", style),
                style.paint("33;1", cpv),
                style.paint("2", &format!("(draining {active_builds} active builds)"))
            ))
        }
        ExecEvent::MergeFinished { item } | ExecEvent::UnmergeFinished { item } => match mode {
            ScrollMode::Quiet => {
                (item.outcome == ExecItemOutcome::Failed).then(|| item_line(item, style))
            }
            ScrollMode::Compact => Some(compact_item_line(item, style)),
            ScrollMode::Full => Some(item_line(item, style)),
        },
        ExecEvent::Notice { message } => Some(format_notice(message, style)),
        _ => None,
    }
}

fn format_messages_header(cpv: &str, style: Style) -> String {
    format!(
        "{} {} {}{}",
        style.paint("32;1", ">>>"),
        style.paint("36;1", "Messages for"),
        style.paint("32;1", cpv),
        style.paint("36;1", ":")
    )
}

fn format_notice(message: &str, style: Style) -> String {
    if let Some(rest) = message.strip_prefix("Messages for ")
        && let Some((raw_cpv, body)) = rest.split_once('\n')
    {
        let cpv = raw_cpv.strip_suffix(':').unwrap_or(raw_cpv);
        let mut lines = vec![format_messages_header(cpv, style)];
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

fn format_elog_entry(entry: &ElogEntry, style: Style) -> String {
    let mut lines = Vec::with_capacity(entry.messages.len() + 1);
    lines.push(format_messages_header(&entry.cpv, style));
    for line in &entry.messages {
        lines.push(format_elog_body_line(line, style));
    }
    lines.join("\n")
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
        Some(rest) => format!(
            "  {star} {styled_tag} {}",
            text_code.map_or_else(|| rest.to_owned(), |c| style.paint(c, rest))
        ),
        None => format!("  {star} {styled_tag}"),
    }
}

impl ExecEventSink for Human {
    fn event(&self, event: &ExecEvent<'_>) {
        let now = Instant::now();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.max_rows = term_max_rows();
        let mut err = io::stderr().lock();
        let force = s.apply(event, now);
        if matches!(*event, ExecEvent::WaveSummary { .. }) {
            if self.tty {
                clear_dashboard(&mut err, &mut s);
            }
            return;
        }
        if let Some(line) = format_event_line(event, self.scroll_mode(), self.style) {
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

fn outcome_meta(outcome: ExecItemOutcome) -> (&'static str, &'static str, &'static str) {
    match outcome {
        ExecItemOutcome::Planned => ("planned", "36", "32"),
        ExecItemOutcome::Fetched => ("fetched", "36", "32"),
        ExecItemOutcome::Built => ("built", "32;1", "32"),
        ExecItemOutcome::Merged => ("merged", "32;1", "32;1"),
        ExecItemOutcome::Unmerged => ("unmerged", "35;1", "35"),
        ExecItemOutcome::Skipped => ("skipped", "33;1", "33"),
        ExecItemOutcome::Failed => ("FAILED", "31;1", "31;1"),
    }
}

/// Compact Q4 Option A milestone line (1 line per completed package on TTY when `!verbose`).
fn compact_item_line(item: &ExecItemReport, style: Style) -> String {
    let detail = match item.outcome {
        ExecItemOutcome::Merged => match item.kind {
            ActionKind::Ebuild => match item.build_elapsed_ms {
                Some(b) => format!(
                    "(ebuild, build {} · merge {})",
                    format_compact_secs(b),
                    format_compact_secs(item.elapsed_ms)
                ),
                None => format!("(ebuild, {})", format_compact_secs(item.elapsed_ms)),
            },
            ActionKind::Binpkg => format!("(binary, {})", format_compact_secs(item.elapsed_ms)),
            ActionKind::Uninstall => format!("({})", format_compact_secs(item.elapsed_ms)),
        },
        ExecItemOutcome::Unmerged => format!("({})", format_compact_secs(item.elapsed_ms)),
        _ => return item_line(item, style),
    };
    let (label, tag_code, cpv_code) = outcome_meta(item.outcome);
    let mut line = format!(
        "{} {} {}",
        style.paint("32;1", ">>>"),
        tag_col(label, 8, tag_code, style),
        style.paint(cpv_code, &item.cpv)
    );
    if item.barrier {
        line.push_str(&format!(" {}", style.paint("33;1", "[barrier]")));
    }
    line.push_str(&format!("  {}", style.paint("2", &detail)));
    line
}

fn item_line(item: &ExecItemReport, style: Style) -> String {
    let (label, tag_code, cpv_code) = outcome_meta(item.outcome);
    let mut line = format!(
        "{} {} {}",
        style.paint("32;1", ">>>"),
        tag_col(label, 8, tag_code, style),
        style.paint(cpv_code, &item.cpv)
    );
    if item.barrier {
        line.push_str(&format!(" {}", style.paint("33;1", "[barrier]")));
    }
    if item.elapsed_ms > 0 {
        line.push_str(&format!(" {}", fmt_elapsed(item.elapsed_ms, style)));
    }
    if let Some(msg) = &item.message {
        line.push_str(&format!(": {msg}"));
    }
    line
}

/// Prints the final execution report (JSON/NDJSON on stdout, or the unified
/// End-of-Run Summary on stderr after the live dashboard has cleared).
///
/// Human dry-run previews are rendered once on stdout via `resolve_out::render_dry_run`
/// to avoid duplicating the package list across stdout and stderr.
pub(crate) fn finish(
    output: Output,
    report: &ExecReport,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    color: ColorChoice,
) -> Result<(), String> {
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
            if report.dry_run {
                return Ok(());
            }
            let style = Style::for_stderr(color);
            let clear_line = should_clear_finish_line(verbosity, stderr_interactive_ansi(color));
            write_human_finish(
                &mut io::stderr().lock(),
                report,
                invoked_as,
                verbosity,
                style,
                clear_line,
            );
            Ok(())
        }
    }
}

fn write_human_finish(
    err: &mut impl Write,
    report: &ExecReport,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    style: Style,
    clear_line: bool,
) {
    if clear_line {
        let _ = write!(err, "\r\x1b[K");
    }
    let _ = write!(
        err,
        "{}",
        format_end_of_run(report, invoked_as, verbosity, style)
    );
}

fn had_scrollback(report: &ExecReport, verbosity: Verbosity) -> bool {
    match verbosity {
        Verbosity::Quiet => {
            report.aborted
                || report
                    .items
                    .iter()
                    .any(|i| i.outcome == ExecItemOutcome::Failed)
        }
        Verbosity::Normal | Verbosity::Verbose => !report.items.is_empty(),
    }
}

fn push_section(sections: &mut Vec<String>, block: String) {
    let trimmed = block.trim_matches('\n');
    if !trimmed.is_empty() {
        sections.push(trimmed.to_owned());
    }
}

/// Renders the unified End-of-Run Summary in strict priority order:
/// 1. `Messages for <cpv>:` from `report.elogs`
/// 2. `!!! FAILED: <cpv>` failure boxes
/// 3. `@world` notices + `>>> Action required:` (`CONFIG_PROTECT`, `Preserved libs`, `Skipped`)
/// 4. Final 1-line `<invoked_as>:` summary
pub(crate) fn format_end_of_run(
    report: &ExecReport,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    style: Style,
) -> String {
    let mut sections: Vec<String> = Vec::new();

    // 1. Elog messages (`Messages for <cpv>:`), one section per package.
    for entry in &report.elogs {
        if !entry.messages.is_empty() {
            push_section(&mut sections, format_elog_entry(entry, style));
        }
    }

    // 2. Concise failure boxes (`!!! FAILED: <cpv>`), one section per failure.
    for item in report
        .items
        .iter()
        .filter(|i| i.outcome == ExecItemOutcome::Failed)
    {
        push_section(&mut sections, format_failure(item, style));
    }

    // 3. `@world` notices + `>>> Action required:`.
    if !report.world_notices.is_empty() {
        let notices = report
            .world_notices
            .iter()
            .filter(|n| !n.is_empty())
            .map(|n| format_notice(n, style))
            .collect::<Vec<_>>()
            .join("\n");
        push_section(&mut sections, notices);
    }
    let skipped: Vec<&ExecItemReport> = report
        .items
        .iter()
        .filter(|i| i.outcome == ExecItemOutcome::Skipped)
        .collect();
    if !report.protected_files.is_empty()
        || !report.preserved_libs.is_empty()
        || !skipped.is_empty()
    {
        let mut act = format!(
            "{} {}\n",
            style.paint("33;1", ">>>"),
            style.paint("33;1", "Action required:")
        );
        if !report.protected_files.is_empty() {
            act.push_str(&format!(
                "  {} {}\n",
                style.paint("33;1", "CONFIG_PROTECT:"),
                style.paint("2", "(run 'dispatch-conf' or 'etc-update')")
            ));
            for path in &report.protected_files {
                act.push_str(&format!("    {}\n", style.paint("36", path)));
            }
        }
        if !report.preserved_libs.is_empty() {
            act.push_str(&format!(
                "  {} {}\n",
                style.paint("33;1", "Preserved libs:"),
                style.paint("2", "(run 'mortis weave @preserved-rebuild')")
            ));
            for plib in &report.preserved_libs {
                if plib.paths.is_empty() {
                    act.push_str(&format!("    {}\n", style.paint("35", &plib.cpv)));
                } else {
                    act.push_str(&format!(
                        "    {}: {}\n",
                        style.paint("35", &plib.cpv),
                        plib.paths.join(", ")
                    ));
                }
            }
        }
        if !skipped.is_empty() {
            act.push_str(&format!(
                "  {}\n",
                style.paint("33;1", &format!("Skipped ({}):", skipped.len()))
            ));
            for item in skipped.iter().take(MAX_SKIPPED_SHOWN) {
                match &item.message {
                    Some(reason) => act.push_str(&format!(
                        "    {} {}\n",
                        style.paint("33", &item.cpv),
                        style.paint("2", &format!("({reason})"))
                    )),
                    None => act.push_str(&format!("    {}\n", style.paint("33", &item.cpv))),
                }
            }
            let extra = skipped.len().saturating_sub(MAX_SKIPPED_SHOWN);
            if extra > 0 {
                act.push_str(&format!(
                    "    {}\n",
                    style.paint("2", &format!("... and {extra} more"))
                ));
            }
        }
        push_section(&mut sections, act);
    }

    // 4. Final 1-line command-aware summary.
    push_section(&mut sections, format_summary(report, invoked_as, style));

    let mut out = String::new();
    if had_scrollback(report, verbosity) {
        out.push('\n');
    }
    out.push_str(&sections.join("\n\n"));
    out.push('\n');
    out
}

fn format_summary(report: &ExecReport, invoked_as: CommandKind, style: Style) -> String {
    let s = &report.summary;
    let mut parts: Vec<String> = [
        (s.merged, "32;1", "merged"),
        (s.unmerged, "35;1", "unmerged"),
        (s.skipped, "33;1", "skipped"),
        (s.failed, "31;1", "failed"),
    ]
    .into_iter()
    .filter(|(n, _, _)| *n > 0)
    .map(|(n, code, label)| style.paint(code, &format!("{n} {label}")))
    .collect();
    if parts.is_empty() {
        parts.push("nothing to do".to_owned());
    }
    let aborted = if report.aborted {
        format!(" {}", style.paint("31;1", "[ABORTED]"))
    } else {
        String::new()
    };
    let prefix = format!("mortis {}:", invoked_as.label());
    format!(
        "{} {} in {}{aborted}",
        style.paint("1", &prefix),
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
    let mut embedded_tail: Option<Vec<&str>> = None;
    if let Some(msg) = &item.message {
        let (reason, tail) = split_embedded_tail(msg);
        if !reason.is_empty() {
            buf.push_str(&format!("    {} {reason}\n", style.paint("31;1", "error:")));
        }
        embedded_tail = tail;
    }
    if let Some(path) = &item.log_path {
        buf.push_str(&format!(
            "    {}   {}\n",
            style.paint("36", "log:"),
            path.display()
        ));
    }
    let tail_lines: Vec<String> = if let Some(lines) = embedded_tail {
        let start = lines.len().saturating_sub(LOG_TAIL_LINES);
        lines[start..].iter().map(|s| (*s).to_owned()).collect()
    } else if let Some(path) = &item.log_path {
        mortis_exec::portage_runner::read_log_tail(path, LOG_TAIL_LINES)
            .lines()
            .map(ToOwned::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    let bar = style.paint("2", "|");
    for line in tail_lines {
        buf.push_str(&format!("    {bar} {line}\n"));
    }
    let retry_cmd = if item.kind == ActionKind::Uninstall {
        format!("mortis prune ={}", item.cpv)
    } else {
        format!("mortis weave -1 ={}", item.cpv)
    };
    buf.push_str(&format!(
        "    {}  retry with '{retry_cmd}'\n",
        style.paint("36;1", "hint:")
    ));
    buf
}

fn split_embedded_tail(msg: &str) -> (&str, Option<Vec<&str>>) {
    let Some(idx) = msg.find("\n--- last ") else {
        return (msg.trim(), None);
    };
    let head = msg[..idx].trim();
    let rest = &msg[idx + 1..];
    let tail_lines: Vec<&str> = rest.lines().skip(1).collect();
    if tail_lines.is_empty() {
        (head, None)
    } else {
        (head, Some(tail_lines))
    }
}

#[cfg(test)]
#[path = "weave_out_tests.rs"]
mod tests;
