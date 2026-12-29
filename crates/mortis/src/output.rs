//! Output renderers for `mortis fetch`, shared ANSI `Style`/`ColorChoice`
//! resolution (`NO_COLOR`, `NOCOLOR`, `CLICOLOR`, `CLICOLOR_FORCE`,
//! `TERM=dumb`, `--color`), and CLI error formatting. Human output goes to
//! stderr so stdout stays machine-readable.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mortis_fetch::{Event, EventSink};
use mortis_plan::{FetchReport, ItemKind, ItemReport, Outcome, PlanError};
use serde_json::{Value, json};

use crate::args::{Output, Verbosity};
use crate::weave_dash::{
    DashMode, LiveState, clear_dashboard, draw_dashboard, emit_line_and_draw, term_cols,
    term_max_rows,
};

/// Redraw the fetch TTY dashboard at most this often on streaming progress.
const REDRAW: Duration = Duration::from_millis(100);
/// Background ticker interval so transfer rates and ETAs stay smooth.
const TICK: Duration = Duration::from_millis(250);

/// Returns `true` when a Portage `NOCOLOR` value disables ANSI output
/// (`"true"` or `"yes"`, case-insensitive, trimmed).
pub(crate) fn is_portage_nocolor_true(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "true" | "yes")
}

/// Snapshot of terminal color environment variables for pure resolution.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ColorEnv<'a> {
    pub(crate) no_color: Option<&'a OsStr>,
    pub(crate) nocolor: Option<&'a OsStr>,
    pub(crate) clicolor: Option<&'a OsStr>,
    pub(crate) clicolor_force: Option<&'a OsStr>,
    pub(crate) term: Option<&'a OsStr>,
}

/// Owned process environment snapshot converted to [`ColorEnv`].
struct OwnedColorEnv {
    no_color: Option<std::ffi::OsString>,
    nocolor: Option<std::ffi::OsString>,
    clicolor: Option<std::ffi::OsString>,
    clicolor_force: Option<std::ffi::OsString>,
    term: Option<std::ffi::OsString>,
}

impl OwnedColorEnv {
    fn from_process() -> Self {
        Self {
            no_color: std::env::var_os("NO_COLOR"),
            nocolor: std::env::var_os("NOCOLOR"),
            clicolor: std::env::var_os("CLICOLOR"),
            clicolor_force: std::env::var_os("CLICOLOR_FORCE"),
            term: std::env::var_os("TERM"),
        }
    }

    fn as_ref(&self) -> ColorEnv<'_> {
        ColorEnv {
            no_color: self.no_color.as_deref(),
            nocolor: self.nocolor.as_deref(),
            clicolor: self.clicolor.as_deref(),
            clicolor_force: self.clicolor_force.as_deref(),
            term: self.term.as_deref(),
        }
    }
}

/// Terminal color preference (`--color=y|n|auto|always|never`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ColorChoice {
    /// Emit ANSI colors when writing to a TTY or under `CLICOLOR_FORCE`
    /// (respecting non-empty `NO_COLOR`, `NOCOLOR=true|yes`, `CLICOLOR=0`,
    /// & `TERM=dumb`).
    #[default]
    Auto,
    /// Always emit ANSI colors (`--color=y` / `--color=always`).
    Always,
    /// Never emit ANSI colors (`--color=n` / `--color=never`).
    Never,
}

impl ColorChoice {
    /// Parses Portage/CLI `--color` values (`y|n|auto|always|never`).
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "y" | "yes" | "always" | "true" | "1" => Some(Self::Always),
            "n" | "no" | "never" | "false" | "0" => Some(Self::Never),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    fn resolve(self, is_tty: bool) -> bool {
        let env = OwnedColorEnv::from_process();
        resolve_color(self, is_tty, &env.as_ref())
    }
}

/// Pure color-resolution logic (spec-compliant non-empty `NO_COLOR`, Portage
/// `NOCOLOR=true|yes`, `TERM=dumb`, `--color=y|n|auto|always|never`,
/// `CLICOLOR_FORCE`, and `CLICOLOR=0`).
pub(crate) fn resolve_color(choice: ColorChoice, is_tty: bool, env: &ColorEnv<'_>) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            if env.no_color.is_some_and(|v| !v.is_empty()) {
                return false;
            }
            if env
                .nocolor
                .and_then(OsStr::to_str)
                .is_some_and(is_portage_nocolor_true)
            {
                return false;
            }
            if env.term.is_some_and(|v| v == "dumb") {
                return false;
            }
            if env
                .clicolor_force
                .is_some_and(|v| !v.is_empty() && v != "0")
            {
                return true;
            }
            if env.clicolor.is_some_and(|v| v == "0") {
                return false;
            }
            is_tty
        }
    }
}

/// Pure check for whether interactive ANSI/cursor/OSC controls (live
/// dashboard, spinner, `\r\x1b[K`, `OSC 9;4`, `OSC 0`) are permitted on a
/// stream: requires a real non-`dumb` TTY AND color/ANSI not disabled
/// (`--color=never`, non-empty `NO_COLOR`, `NOCOLOR=true|yes`, or `CLICOLOR=0`
/// under `Auto`).
pub(crate) fn interactive_ansi_with(choice: ColorChoice, is_tty: bool, env: &ColorEnv<'_>) -> bool {
    is_tty && !env.term.is_some_and(|v| v == "dumb") && resolve_color(choice, is_tty, env)
}

fn stream_interactive_ansi(choice: ColorChoice, is_tty: bool) -> bool {
    let env = OwnedColorEnv::from_process();
    interactive_ansi_with(choice, is_tty, &env.as_ref())
}

/// Returns whether interactive ANSI controls are enabled on stdout.
pub(crate) fn stdout_interactive_ansi(choice: ColorChoice) -> bool {
    stream_interactive_ansi(choice, io::stdout().is_terminal())
}

/// Returns whether interactive ANSI/cursor/OSC controls are enabled on stderr.
pub(crate) fn stderr_interactive_ansi(choice: ColorChoice) -> bool {
    stream_interactive_ansi(choice, io::stderr().is_terminal())
}

/// Returns whether `finish` should emit a defensive `\r\x1b[K` line clear
/// before printing the final human summary (only when an interactive ANSI TTY
/// dashboard could have been active).
pub(crate) const fn should_clear_finish_line(verbosity: Verbosity, interactive_ansi: bool) -> bool {
    !matches!(verbosity, Verbosity::Quiet) && interactive_ansi
}

/// Formats a [`PlanError`] cleanly for CLI display, stripping the redundant
/// `"plan source failed: "` wrapper from `PlanError::Source`.
pub(crate) fn format_plan_error(err: PlanError) -> String {
    match err {
        PlanError::Source(msg) => msg,
        other => other.to_string(),
    }
}

/// Capability handle controlling the live TTY dashboard for standalone `mortis fetch`.
#[derive(Clone)]
pub(crate) struct FetchDashboard(Arc<Human>);

impl FetchDashboard {
    /// Starts the 250ms background ticker; dropping the guard stops the thread
    /// and clears the live dashboard cleanly.
    pub(crate) fn start_ticker(&self) -> FetchTickerGuard {
        let (tx, rx) = mpsc::channel();
        let human = Arc::clone(&self.0);
        let handle = thread::spawn(move || {
            while rx.recv_timeout(TICK) == Err(mpsc::RecvTimeoutError::Timeout) {
                if !human.tick() {
                    break;
                }
            }
        });
        FetchTickerGuard {
            tx: Some(tx),
            handle: Some(handle),
            human: Arc::clone(&self.0),
        }
    }

    /// Clears the live dashboard and resets `OSC 9;4` / `xterm-title`.
    pub(crate) fn close(&self) {
        self.0.close();
    }
}

/// RAII guard for the standalone `mortis fetch` 250ms dashboard ticker.
pub(crate) struct FetchTickerGuard {
    tx: Option<mpsc::Sender<()>>,
    handle: Option<thread::JoinHandle<()>>,
    human: Arc<Human>,
}

impl Drop for FetchTickerGuard {
    fn drop(&mut self) {
        self.human.close();
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Builds the fetch event sink and optional live TTY dashboard handle.
pub(crate) fn sink_and_dashboard(
    output: Output,
    verbosity: Verbosity,
    color: ColorChoice,
) -> (Option<Arc<dyn EventSink>>, Option<FetchDashboard>) {
    match output {
        Output::Json => (None, None),
        Output::Ndjson => (Some(Arc::new(Ndjson)), None),
        Output::Human => {
            let tty = verbosity != Verbosity::Quiet && stderr_interactive_ansi(color);
            let human = Arc::new(Human {
                tty,
                verbosity,
                style: Style::for_stderr(color),
                state: Mutex::new(
                    LiveState::new(0, 1, DashMode::Fetch, Instant::now())
                        .with_verb("fetch")
                        .with_osc(tty),
                ),
            });
            let dash = tty.then(|| FetchDashboard(Arc::clone(&human)));
            (Some(human), dash)
        }
    }
}

fn kind_name(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Distfile => "distfile",
        ItemKind::Binpkg => "binpkg",
    }
}

/// One JSON object per line on stdout.
struct Ndjson;

impl Ndjson {
    fn line(value: &Value) {
        // A closed stdout (e.g. `| head`) must not abort the fetch.
        let _ = writeln!(io::stdout().lock(), "{value}");
    }
}

impl EventSink for Ndjson {
    fn event(&self, event: &Event<'_>) {
        Self::line(&match *event {
            Event::Queued { kind, name, size } => {
                json!({"event": "queued", "kind": kind_name(kind), "name": name, "size": size})
            }
            Event::Started { name, uri, total } => {
                json!({"event": "started", "name": name, "uri": uri, "total": total})
            }
            Event::Progress { name, bytes } => {
                json!({"event": "progress", "name": name, "bytes": bytes})
            }
            Event::Retry { name, uri, reason } => {
                json!({"event": "retry", "name": name, "uri": uri, "reason": reason})
            }
            Event::Finished(item) => json!({"event": "finished", "item": item}),
        });
    }
}

/// Live vertical-tree dashboard on TTY, otherwise clean plain lines (stderr).
struct Human {
    tty: bool,
    verbosity: Verbosity,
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
        s.max_rows = term_max_rows();
        let now = Instant::now();
        let mut err = io::stderr().lock();
        draw_dashboard(&mut err, &mut s, now, self.style, term_cols());
        true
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

impl EventSink for Human {
    fn event(&self, event: &Event<'_>) {
        let now = Instant::now();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut err = io::stderr().lock();
        let force = s.apply_fetch(event, now);
        s.max_rows = term_max_rows();

        match *event {
            Event::Retry { name, uri, reason } => {
                if self.tty {
                    if self.verbosity == Verbosity::Verbose {
                        let line = format!(
                            "{} {name}: {uri}: {reason}; retrying",
                            self.style.paint("33;1", ">>>")
                        );
                        emit_line_and_draw(&mut err, &mut s, &line, now, self.style, term_cols());
                    } else if !s.closed {
                        draw_dashboard(&mut err, &mut s, now, self.style, term_cols());
                    }
                } else if self.verbosity != Verbosity::Quiet {
                    let _ = writeln!(err, ">>> {name}: {uri}: {reason}; retrying");
                }
            }
            Event::Finished(item) => {
                let is_problem = matches!(
                    item.outcome,
                    Outcome::Failed | Outcome::Invalid | Outcome::Restricted
                );
                let print_milestone = self.verbosity != Verbosity::Quiet || is_problem;
                if self.tty {
                    if print_milestone {
                        let line = item_line(item, self.style);
                        emit_line_and_draw(&mut err, &mut s, &line, now, self.style, term_cols());
                    } else if !s.closed {
                        draw_dashboard(&mut err, &mut s, now, self.style, term_cols());
                    }
                } else if print_milestone {
                    let _ = writeln!(err, "{}", item_line(item, self.style));
                }
            }
            Event::Queued { .. } | Event::Started { .. } | Event::Progress { .. } => {
                if self.tty
                    && !s.closed
                    && (force || s.last_draw.is_none_or(|t| t.elapsed() >= REDRAW))
                {
                    draw_dashboard(&mut err, &mut s, now, self.style, term_cols());
                }
            }
        }
    }
}

fn outcome_name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Present => "present",
        Outcome::Fetched => "fetched",
        Outcome::Planned => "planned",
        Outcome::Restricted => "manual",
        Outcome::Invalid => "INVALID",
        Outcome::Failed => "FAILED",
    }
}

fn outcome_color(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Present => "2",
        Outcome::Fetched => "32;1",
        Outcome::Planned => "36",
        Outcome::Restricted => "33;1",
        Outcome::Invalid | Outcome::Failed => "31;1",
    }
}

/// `>>> fetched  foo-1.tar.gz (1.2 MiB) via https://...`.
fn item_line(item: &ItemReport, style: Style) -> String {
    let label = outcome_name(item.outcome);
    let pad = 8usize.saturating_sub(label.len());
    let mut line = format!(
        "{} {}{pad_s} {}",
        style.paint("32;1", ">>>"),
        style.paint(outcome_color(item.outcome), label),
        item.name,
        pad_s = " ".repeat(pad),
    );
    if item.bytes > 0 {
        line.push_str(&format!(
            " {}",
            style.paint("2", &format!("({})", human_bytes(item.bytes)))
        ));
    }
    if let Some(uri) = &item.uri {
        line.push_str(&format!(" {}", style.paint("2", &format!("via {uri}"))));
    }
    if let Some(message) = &item.message {
        line.push_str(&format!(": {message}"));
    }
    line
}

/// Binary-prefixed size (`1.5 MiB`).
pub(crate) fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Formats the one-line compatibility notice emitted to `stderr` when
/// `--backtrack=<N>` is passed explicitly on the CLI.
pub(crate) fn format_backtrack_notice(n: usize, style: Style) -> String {
    format!(
        "{} --backtrack={n} is ignored: mortis uses a CDCL SAT solver with complete backtracking (no manual backtrack limit needed)",
        style.paint("36;1", "note:"),
    )
}

/// Emits [`format_backtrack_notice`] to `stderr` when `--backtrack=<N>` was
/// passed explicitly on the CLI and output is not quiet (`-q` / `--quiet`).
pub(crate) fn emit_backtrack_notice(
    backtrack: Option<usize>,
    verbosity: Verbosity,
    color: ColorChoice,
) {
    if let Some(n) = backtrack
        && verbosity != Verbosity::Quiet
    {
        let msg = format_backtrack_notice(n, Style::for_stderr(color));
        let _ = writeln!(io::stderr().lock(), "{msg}");
    }
}

/// Formats a CLI error string with styled `error:` (bold red) and any
/// `hint:` lines in bold cyan.
pub(crate) fn format_cli_error(err: &str, style: Style) -> String {
    let mut lines = err.lines();
    let first = lines.next().unwrap_or("");
    let mut out = format!("{} {first}", style.paint("31;1", "error:"));
    for line in lines {
        out.push('\n');
        if let Some(rest) = line.strip_prefix("hint:") {
            out.push_str(&format!("{}{rest}", style.paint("36;1", "hint:")));
        } else {
            out.push_str(line);
        }
    }
    out
}

/// ANSI SGR style helper (disabled when non-TTY without `CLICOLOR_FORCE`,
/// `TERM=dumb`, or non-empty `NO_COLOR`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Style {
    color: bool,
}

impl Style {
    /// Constructs a style with explicit color enablement (used by tests).
    pub(crate) const fn new(color: bool) -> Self {
        Self { color }
    }

    /// Detects color support for stdout under `choice`.
    pub(crate) fn for_stdout(choice: ColorChoice) -> Self {
        Self::new(choice.resolve(io::stdout().is_terminal()))
    }

    /// Detects color support for stderr under `choice`.
    pub(crate) fn for_stderr(choice: ColorChoice) -> Self {
        Self::new(choice.resolve(io::stderr().is_terminal()))
    }

    /// Returns whether ANSI SGR styling is enabled.
    #[cfg(test)]
    pub(crate) const fn is_enabled(self) -> bool {
        self.color
    }

    /// Wraps `text` in `\x1b[{code}m...\x1b[0m` when color is enabled.
    pub(crate) fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }
}

/// Binpkgs Portage refused to index (`(path, reason)`).
pub(crate) type Rejected = [(PathBuf, String)];

/// Prints the final result: the report (json), a `report` event (ndjson)
/// or a summary (human, stderr).
pub(crate) fn finish(
    output: Output,
    report: &FetchReport,
    rejected: &Rejected,
    verbosity: Verbosity,
    color: ColorChoice,
) {
    let rejected_json: Vec<Value> = rejected
        .iter()
        .map(|(path, reason)| json!({"path": path, "reason": reason}))
        .collect();
    match output {
        Output::Json => {
            let mut doc = json!(report);
            if !rejected.is_empty() {
                doc["unregistered"] = rejected_json.into();
            }
            let _ = writeln!(io::stdout().lock(), "{doc}");
        }
        Output::Ndjson => {
            let mut doc = json!({"event": "report", "report": report});
            if !rejected.is_empty() {
                doc["unregistered"] = rejected_json.into();
            }
            Ndjson::line(&doc);
        }
        Output::Human => {
            let style = Style::for_stderr(color);
            let clear_line = should_clear_finish_line(verbosity, stderr_interactive_ansi(color));
            write_human_finish(
                &mut io::stderr().lock(),
                report,
                rejected,
                style,
                clear_line,
            );
        }
    }
}

fn write_human_finish(
    err: &mut impl Write,
    report: &FetchReport,
    rejected: &Rejected,
    style: Style,
    clear_line: bool,
) {
    if clear_line {
        let _ = write!(err, "\r\x1b[K");
    }
    let _ = writeln!(err, "{}", summary(report, style));
    for (path, reason) in rejected {
        let _ = writeln!(
            err,
            "{} {}: not registered in PKGDIR/Packages, emerge would re-download it: {reason}",
            style.paint("31;1", "!!!"),
            path.display()
        );
    }
}

/// One-line totals plus manual-fetch instructions.
fn summary(report: &FetchReport, style: Style) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut bytes = 0;
    for item in &report.items {
        *counts.entry(outcome_name(item.outcome)).or_default() += 1;
        bytes += item.bytes;
    }
    let parts: Vec<String> = counts.iter().map(|(k, v)| format!("{v} {k}")).collect();
    let mut text = format!(
        "{} {} items: {}; {} downloaded",
        style.paint("1", "mortis:"),
        report.items.len(),
        if parts.is_empty() {
            "nothing to do".to_owned()
        } else {
            parts.join(", ")
        },
        style.paint("36", &human_bytes(bytes))
    );
    for item in report
        .items
        .iter()
        .filter(|i| i.outcome == Outcome::Restricted)
    {
        text.push_str(&format!(
            "\n{} {} is fetch-restricted: download it manually into {}",
            style.paint("33;1", "!!!"),
            item.name,
            item.path
                .parent()
                .map_or_else(String::new, |p| p.display().to_string())
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Style = Style::new(false);
    const ANSI: Style = Style::new(true);

    fn item(name: &str, outcome: Outcome, bytes: u64) -> ItemReport {
        ItemReport {
            kind: ItemKind::Distfile,
            name: name.into(),
            path: PathBuf::from("/d").join(name),
            outcome,
            bytes,
            uri: None,
            message: None,
        }
    }

    #[test]
    fn sizes_are_binary_prefixed() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024 * 1024), "5.0 GiB");
    }

    #[test]
    fn color_resolution_honors_no_color_nocolor_term_dumb_clicolor_and_choice() {
        fn s(v: &str) -> Option<&OsStr> {
            Some(OsStr::new(v))
        }
        // Always / Never ignore env and TTY.
        assert!(resolve_color(
            ColorChoice::Always,
            false,
            &ColorEnv {
                no_color: s("1"),
                nocolor: s("true"),
                clicolor: s("0"),
                term: s("dumb"),
                ..ColorEnv::default()
            }
        ));
        assert!(!resolve_color(
            ColorChoice::Never,
            true,
            &ColorEnv {
                clicolor_force: s("1"),
                term: s("xterm-256color"),
                ..ColorEnv::default()
            }
        ));
        // Empty NO_COLOR is ignored per spec; non-empty disables color.
        assert!(resolve_color(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                no_color: s(""),
                ..ColorEnv::default()
            }
        ));
        assert!(!resolve_color(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                no_color: s("1"),
                clicolor_force: s("1"),
                ..ColorEnv::default()
            }
        ));
        // Portage NOCOLOR=true|yes disables color under Auto (case-insensitive, trimmed).
        for raw in ["true", "TRUE", "yes", " Yes "] {
            assert!(!resolve_color(
                ColorChoice::Auto,
                true,
                &ColorEnv {
                    nocolor: s(raw),
                    ..ColorEnv::default()
                }
            ));
        }
        for raw in ["false", "no", "0", ""] {
            assert!(resolve_color(
                ColorChoice::Auto,
                true,
                &ColorEnv {
                    nocolor: s(raw),
                    ..ColorEnv::default()
                }
            ));
        }
        // TERM=dumb disables color under Auto.
        assert!(!resolve_color(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                clicolor_force: s("1"),
                term: s("dumb"),
                ..ColorEnv::default()
            }
        ));
        // CLICOLOR=0 disables color on TTY under Auto unless CLICOLOR_FORCE is active.
        assert!(!resolve_color(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                clicolor: s("0"),
                ..ColorEnv::default()
            }
        ));
        assert!(resolve_color(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                clicolor: s("1"),
                ..ColorEnv::default()
            }
        ));
        assert!(resolve_color(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                clicolor: s("0"),
                clicolor_force: s("1"),
                ..ColorEnv::default()
            }
        ));
        // CLICOLOR_FORCE non-empty & != "0" enables color on non-TTY under Auto.
        assert!(resolve_color(
            ColorChoice::Auto,
            false,
            &ColorEnv {
                clicolor_force: s("1"),
                ..ColorEnv::default()
            }
        ));
        assert!(resolve_color(
            ColorChoice::Auto,
            false,
            &ColorEnv {
                clicolor_force: s("yes"),
                ..ColorEnv::default()
            }
        ));
        assert!(!resolve_color(
            ColorChoice::Auto,
            false,
            &ColorEnv {
                clicolor_force: s("0"),
                ..ColorEnv::default()
            }
        ));
        assert!(!resolve_color(
            ColorChoice::Auto,
            false,
            &ColorEnv {
                clicolor_force: s(""),
                ..ColorEnv::default()
            }
        ));
        // Normal TTY / piped fallback.
        assert!(resolve_color(ColorChoice::Auto, true, &ColorEnv::default()));
        assert!(!resolve_color(
            ColorChoice::Auto,
            false,
            &ColorEnv::default()
        ));
    }

    #[test]
    fn cli_error_styles_error_and_hint_prefixes() {
        let msg = "no package matching 'ripgrp'\nhint: did you mean: sys-apps/ripgrep?";
        assert_eq!(
            format_cli_error(msg, PLAIN),
            "error: no package matching 'ripgrp'\nhint: did you mean: sys-apps/ripgrep?"
        );
        let styled = format_cli_error(msg, ANSI);
        assert!(
            styled.starts_with("\x1b[31;1merror:\x1b[0m no package"),
            "{styled}"
        );
        assert!(
            styled.contains("\n\x1b[36;1mhint:\x1b[0m did you mean: sys-apps/ripgrep?"),
            "{styled}"
        );

        let bt_plain = format_backtrack_notice(30, PLAIN);
        assert!(!bt_plain.contains('\x1b'));
        assert!(
            bt_plain.contains("note: --backtrack=30 is ignored"),
            "{bt_plain}"
        );
        assert!(bt_plain.contains("CDCL SAT solver"), "{bt_plain}");
        let bt_ansi = format_backtrack_notice(0, ANSI);
        assert!(
            bt_ansi.contains("\x1b[36;1mnote:\x1b[0m --backtrack=0"),
            "{bt_ansi}"
        );
    }

    #[test]
    fn summary_counts_outcomes_and_explains_manual_fetch() {
        let report = FetchReport {
            schema_version: 1,
            items: vec![
                item("a.tar.gz", Outcome::Fetched, 2048),
                item("b.tar.gz", Outcome::Present, 0),
                item("c.zip", Outcome::Restricted, 0),
            ],
        };
        let text = summary(&report, PLAIN);
        assert!(
            text.starts_with("mortis: 3 items: 1 fetched, 1 manual, 1 present; 2.0 KiB downloaded"),
            "{text}"
        );
        assert!(
            text.contains("c.zip is fetch-restricted: download it manually into /d"),
            "{text}"
        );
    }

    #[test]
    fn item_lines_show_transfer_details() {
        let mut fetched = item("a.tar.gz", Outcome::Fetched, 1536);
        fetched.uri = Some("https://m/a.tar.gz".into());
        assert_eq!(
            item_line(&fetched, PLAIN),
            ">>> fetched  a.tar.gz (1.5 KiB) via https://m/a.tar.gz"
        );
        let mut bad = item("b.tar.gz", Outcome::Invalid, 0);
        bad.message = Some("BLAKE2B mismatch".into());
        assert_eq!(
            item_line(&bad, PLAIN),
            ">>> INVALID  b.tar.gz: BLAKE2B mismatch"
        );
    }

    #[test]
    fn interactive_ansi_finish_clear_and_plan_error_formatting() {
        fn s(v: &str) -> Option<&OsStr> {
            Some(OsStr::new(v))
        }
        // Interactive ANSI/OSC/cursor controls strictly require non-dumb TTY + color enabled.
        let xterm = ColorEnv {
            term: s("xterm-256color"),
            ..ColorEnv::default()
        };
        assert!(interactive_ansi_with(ColorChoice::Auto, true, &xterm));
        assert!(interactive_ansi_with(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                no_color: s(""),
                ..xterm
            }
        ));
        assert!(!interactive_ansi_with(
            ColorChoice::Never,
            true,
            &ColorEnv {
                clicolor_force: s("1"),
                ..xterm
            }
        ));
        assert!(!interactive_ansi_with(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                no_color: s("1"),
                clicolor_force: s("1"),
                ..xterm
            }
        ));
        assert!(!interactive_ansi_with(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                clicolor: s("0"),
                ..xterm
            }
        ));
        assert!(!interactive_ansi_with(
            ColorChoice::Auto,
            true,
            &ColorEnv {
                nocolor: s("yes"),
                ..xterm
            }
        ));
        assert!(!interactive_ansi_with(
            ColorChoice::Always,
            true,
            &ColorEnv {
                term: s("dumb"),
                ..ColorEnv::default()
            }
        ));
        // Always permits SGR on pipes (`Style::new(true)`), NEVER cursor/OSC controls.
        assert!(!interactive_ansi_with(
            ColorChoice::Always,
            false,
            &ColorEnv {
                clicolor_force: s("1"),
                ..xterm
            }
        ));
        assert!(ANSI.is_enabled() && !PLAIN.is_enabled());

        // `finish` suppresses `\r\x1b[K` when quiet or when interactive ANSI is disabled.
        assert!(should_clear_finish_line(Verbosity::Normal, true));
        assert!(!should_clear_finish_line(Verbosity::Quiet, true));
        assert!(!should_clear_finish_line(Verbosity::Normal, false));

        let report = FetchReport {
            schema_version: 1,
            items: vec![item("a.tar.gz", Outcome::Planned, 0)],
        };
        let mut buf = Vec::new();
        write_human_finish(&mut buf, &report, &[], PLAIN, false);
        let text = String::from_utf8(buf).unwrap();
        assert!(
            !text.contains('\x1b'),
            "escape leak in plain finish: {text:?}"
        );
        assert!(text.starts_with("mortis: 1 items: 1 planned; 0 B downloaded\n"));

        // `format_plan_error` strips `"plan source failed: "` from `PlanError::Source`.
        assert_eq!(
            format_plan_error(PlanError::Source("ambiguous target 'dbus'".into())),
            "ambiguous target 'dbus'"
        );
        assert!(
            format_plan_error(PlanError::Schema { found: 2 })
                .contains("unsupported plan schema_version 2")
        );
    }
}
