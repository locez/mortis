//! Output renderers: `EventSink` providers (TTY status line, plain lines,
//! NDJSON) and the final report/summary. Human output goes to stderr so
//! stdout stays machine-readable.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mortis_fetch::{Event, EventSink};
use mortis_plan::{FetchReport, ItemKind, ItemReport, Outcome};
use serde_json::{Value, json};

use crate::args::{Output, Verbosity};

/// Terminal color preference (`--color=y|n|auto|always|never`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ColorChoice {
    /// Emit ANSI colors only when writing to a TTY (respecting `NO_COLOR` & `TERM=dumb`).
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
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => is_tty && !no_color_env() && !is_dumb_term(),
        }
    }
}

fn no_color_env() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
}

fn is_dumb_term() -> bool {
    std::env::var_os("TERM").is_some_and(|v| v == "dumb")
}

/// Builds the event sink for `output` (`None` = silent engine).
pub(crate) fn sink(
    output: Output,
    verbosity: Verbosity,
    color: ColorChoice,
) -> Option<Arc<dyn EventSink>> {
    let _ = (verbosity, color);
    match output {
        Output::Json => None,
        Output::Ndjson => Some(Arc::new(Ndjson)),
        Output::Human => Some(Arc::new(Human {
            tty: io::stderr().is_terminal(),
            state: Mutex::default(),
        })),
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

/// Aggregate progress for the human renderer.
#[derive(Debug, Default)]
struct Status {
    queued: usize,
    finished: usize,
    /// Bytes per in-flight item (position, expected total).
    active: BTreeMap<String, (u64, Option<u64>)>,
    /// Bytes downloaded by finished items.
    done_bytes: u64,
    last_draw: Option<Instant>,
}

/// Redraw the status line at most this often.
const REDRAW: Duration = Duration::from_millis(100);

/// Status line on a TTY, otherwise one line per finished item (stderr).
struct Human {
    tty: bool,
    state: Mutex<Status>,
}

impl Human {
    fn status_line(s: &Status) -> String {
        let bytes = s.done_bytes + s.active.values().map(|(b, _)| b).sum::<u64>();
        match s.active.keys().next() {
            Some(current) => format!(
                "[{}/{}] {} {current}",
                s.finished,
                s.queued,
                human_bytes(bytes)
            ),
            None => format!("[{}/{}] {}", s.finished, s.queued, human_bytes(bytes)),
        }
    }
}

impl EventSink for Human {
    fn event(&self, event: &Event<'_>) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut err = io::stderr().lock();
        let mut force = false;
        match *event {
            Event::Queued { .. } => s.queued += 1,
            Event::Started { name, total, .. } => {
                s.active.insert(name.to_owned(), (0, total));
            }
            Event::Progress { name, bytes } => {
                if let Some(entry) = s.active.get_mut(name) {
                    entry.0 = bytes;
                }
            }
            Event::Retry { name, uri, reason } => {
                if self.tty {
                    let _ = write!(err, "\r\x1b[K");
                }
                let _ = writeln!(err, ">>> {name}: {uri}: {reason}; retrying");
                force = true;
            }
            Event::Finished(item) => {
                s.active.remove(&item.name);
                s.finished += 1;
                s.done_bytes += item.bytes;
                if self.tty {
                    let _ = write!(err, "\r\x1b[K");
                }
                let _ = writeln!(err, "{}", item_line(item));
                force = true;
            }
        }
        if self.tty && (force || s.last_draw.is_none_or(|t| t.elapsed() >= REDRAW)) {
            let _ = write!(err, "\r\x1b[K{}", Self::status_line(&s));
            let _ = err.flush();
            s.last_draw = Some(Instant::now());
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

/// `>>> fetched  foo-1.tar.gz (1.2 MiB) via https://...`.
fn item_line(item: &ItemReport) -> String {
    let mut line = format!(">>> {:<8} {}", outcome_name(item.outcome), item.name);
    if item.bytes > 0 {
        line.push_str(&format!(" ({})", human_bytes(item.bytes)));
    }
    if let Some(uri) = &item.uri {
        line.push_str(&format!(" via {uri}"));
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

/// ANSI SGR style helper (disabled when non-TTY, `TERM=dumb`, or non-empty `NO_COLOR`).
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
    color: ColorChoice,
) {
    let _ = color;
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
            let mut err = io::stderr().lock();
            if io::stderr().is_terminal() {
                let _ = write!(err, "\r\x1b[K");
            }
            let _ = writeln!(err, "{}", summary(report));
            for (path, reason) in rejected {
                let _ = writeln!(
                    err,
                    "!!! {}: not registered in PKGDIR/Packages, emerge would re-download it: {reason}",
                    path.display()
                );
            }
        }
    }
}

/// One-line totals plus manual-fetch instructions.
fn summary(report: &FetchReport) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut bytes = 0;
    for item in &report.items {
        *counts.entry(outcome_name(item.outcome)).or_default() += 1;
        bytes += item.bytes;
    }
    let parts: Vec<String> = counts.iter().map(|(k, v)| format!("{v} {k}")).collect();
    let mut text = format!(
        "mortis: {} items: {}; {} downloaded",
        report.items.len(),
        if parts.is_empty() {
            "nothing to do".to_owned()
        } else {
            parts.join(", ")
        },
        human_bytes(bytes)
    );
    for item in report
        .items
        .iter()
        .filter(|i| i.outcome == Outcome::Restricted)
    {
        text.push_str(&format!(
            "\n!!! {} is fetch-restricted: download it manually into {}",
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
    fn summary_counts_outcomes_and_explains_manual_fetch() {
        let report = FetchReport {
            schema_version: 1,
            items: vec![
                item("a.tar.gz", Outcome::Fetched, 2048),
                item("b.tar.gz", Outcome::Present, 0),
                item("c.zip", Outcome::Restricted, 0),
            ],
        };
        let text = summary(&report);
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
            item_line(&fetched),
            ">>> fetched  a.tar.gz (1.5 KiB) via https://m/a.tar.gz"
        );
        let mut bad = item("b.tar.gz", Outcome::Invalid, 0);
        bad.message = Some("BLAKE2B mismatch".into());
        assert_eq!(item_line(&bad), ">>> INVALID  b.tar.gz: BLAKE2B mismatch");
    }

    #[test]
    fn status_line_aggregates_active_and_finished_bytes() {
        let mut s = Status {
            queued: 4,
            finished: 1,
            done_bytes: 1024,
            ..Status::default()
        };
        s.active.insert("x.tar.gz".into(), (1024, Some(4096)));
        assert_eq!(Human::status_line(&s), "[1/4] 2.0 KiB x.tar.gz");
    }
}
