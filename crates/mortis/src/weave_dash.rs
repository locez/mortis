//! Multi-line vertical-tree live ANSI TTY dashboard state, speed/ETA
//! estimation, synchronized redraw protocol, and `OSC 9;4` / `xterm-title`
//! support for `mortis weave`, `mortis prune`, and `mortis fetch` (zero
//! external deps, zero `unsafe`).

#[path = "weave_dash_render.rs"]
mod render;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write;
use std::time::{Duration, Instant};

use mortis_exec::ExecEvent;
use mortis_fetch::Event as FetchEvent;
use mortis_plan::{ExecItemOutcome, Outcome};

use crate::output::Style;
use crate::term::{OscProgress, osc_progress, osc_reset_all, osc_title};

#[cfg(test)]
pub(crate) use crate::term::{clip_ansi, visible_len};
pub(crate) use render::dashboard_lines;

/// Fallback terminal width when `COLUMNS` is unset or unparseable.
const DEFAULT_COLS: usize = 100;
/// Minimum clamped terminal width.
const MIN_COLS: usize = 40;
/// Maximum clamped terminal width.
const MAX_COLS: usize = 400;
/// Default maximum concurrent fetch file rows shown when height is unconstrained.
pub(crate) const MAX_FETCH_SHOWN: usize = 6;
/// Drop rate display to 0 if no progress arrived for this long.
const STALL_TIMEOUT: Duration = Duration::from_secs(3);

/// Queries terminal width (`COLUMNS` override -> stderr `TIOCGWINSZ` -> 100).
pub(crate) fn term_cols() -> usize {
    term_cols_with(
        std::env::var("COLUMNS").ok().as_deref(),
        mortis_exec::stderr_terminal_cols(),
    )
}

/// Pure terminal width resolution (`COLUMNS` -> `TIOCGWINSZ` -> fallback 100).
pub(crate) fn term_cols_with(env_columns: Option<&str>, ioctl_cols: Option<usize>) -> usize {
    env_columns
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&c| c > 0)
        .or_else(|| ioctl_cols.filter(|&c| c > 0))
        .map_or(DEFAULT_COLS, |c| c.clamp(MIN_COLS, MAX_COLS))
}

/// Queries terminal height from stderr `TIOCGWINSZ` / `LINES` and returns the
/// safe maximum dashboard row budget (`ws_row.saturating_sub(2)`).
pub(crate) fn term_max_rows() -> Option<usize> {
    term_max_rows_with(mortis_exec::stderr_terminal_rows())
}

/// Pure dashboard row-cap calculation (`ws_row.saturating_sub(2).max(1)`).
pub(crate) fn term_max_rows_with(ws_rows: Option<usize>) -> Option<usize> {
    ws_rows
        .filter(|&r| r > 0)
        .map(|r| r.saturating_sub(2).max(1))
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveFile {
    pub(crate) cpv: String,
    pub(crate) bytes: u64,
    pub(crate) total: Option<u64>,
    pub(crate) started_at: Instant,
    pub(crate) last_progress_at: Instant,
    pub(crate) last_sample_at: Instant,
    pub(crate) last_sample_bytes: u64,
    pub(crate) rate_bps: f64,
    pub(crate) retries: u32,
    pub(crate) retry_reason: Option<String>,
}

impl ActiveFile {
    fn new(cpv: String, bytes: u64, total: Option<u64>, now: Instant) -> Self {
        Self {
            cpv,
            bytes,
            total,
            started_at: now,
            last_progress_at: now,
            last_sample_at: now,
            last_sample_bytes: bytes,
            rate_bps: 0.0,
            retries: 0,
            retry_reason: None,
        }
    }

    fn update(&mut self, bytes: u64, total: Option<u64>, now: Instant) {
        if bytes > self.bytes {
            self.last_progress_at = now;
            self.retry_reason = None;
        }
        self.bytes = bytes;
        if total.is_some() {
            self.total = total;
        }
        let dt = now
            .saturating_duration_since(self.last_sample_at)
            .as_secs_f64();
        if dt >= 0.25 {
            let delta = bytes.saturating_sub(self.last_sample_bytes) as f64;
            let inst = delta / dt;
            self.rate_bps = if self.rate_bps == 0.0 {
                inst
            } else {
                0.35 * inst + 0.65 * self.rate_bps
            };
            self.last_sample_at = now;
            self.last_sample_bytes = bytes;
        } else if self.rate_bps == 0.0 && bytes > 0 {
            let elapsed = now.saturating_duration_since(self.started_at).as_secs_f64();
            if elapsed >= 0.1 {
                self.rate_bps = bytes as f64 / elapsed;
            }
        }
    }

    fn mark_retry(&mut self, reason: &str, now: Instant) {
        self.retries = self.retries.saturating_add(1);
        self.retry_reason = Some(reason.to_owned());
        self.last_progress_at = now;
    }

    pub(crate) fn effective_rate(&self, now: Instant) -> f64 {
        if now.saturating_duration_since(self.last_progress_at) > STALL_TIMEOUT {
            0.0
        } else {
            self.rate_bps
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveBuild {
    pub(crate) started_at: Instant,
    pub(crate) phase: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PretendState {
    pub(crate) done: usize,
    pub(crate) total: usize,
    pub(crate) current: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmissionView {
    pub(crate) reason: Option<String>,
    pub(crate) waiting: usize,
}

/// Live TTY dashboard layout mode (`Weave`: 4+ lines; `Prune`: 2 lines; `Fetch`: 1+ lines).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum DashMode {
    /// Full 4+ line dashboard (`Progress`, optional `Pretend`, `Fetch`, `Build`, `Merge`/`Finalize`).
    #[default]
    Weave,
    /// Compact 2-line dashboard (`Progress` unmerged count + `Unmerge`/`Finalize` row).
    Prune,
    /// Standalone concurrent fetcher (`Fetch` progress/rate/ETA + parallel file tree).
    Fetch,
}

/// Live state tracked for the vertical-tree TTY dashboard.
#[derive(Debug)]
pub(crate) struct LiveState {
    pub(crate) mode: DashMode,
    pub(crate) verb: &'static str,
    pub(crate) total: usize,
    pub(crate) max_jobs: usize,
    pub(crate) max_rows: Option<usize>,
    pub(crate) started_at: Instant,
    pub(crate) outcomes: BTreeMap<String, ExecItemOutcome>,
    pub(crate) pretend: Option<PretendState>,
    pub(crate) admission: Option<AdmissionView>,
    pub(crate) active_files: BTreeMap<String, ActiveFile>,
    pub(crate) fetched_files: BTreeSet<String>,
    pub(crate) fetch_total_bytes: u64,
    pub(crate) fetch_done_bytes: u64,
    pub(crate) fetch_done_count: usize,
    pub(crate) fetch_failed_count: usize,
    pub(crate) building: BTreeMap<String, ActiveBuild>,
    pub(crate) barrier: Option<(String, usize)>,
    pub(crate) merging: Option<(String, Instant)>,
    pub(crate) finalizing: Option<Instant>,
    pub(crate) last_lines: Vec<String>,
    pub(crate) cursor_hidden: bool,
    pub(crate) last_draw: Option<Instant>,
    pub(crate) osc_enabled: bool,
    pub(crate) last_osc_title: String,
    pub(crate) last_osc_progress: Option<OscProgress>,
    pub(crate) closed: bool,
}

impl LiveState {
    pub(crate) fn new(total: usize, max_jobs: usize, mode: DashMode, now: Instant) -> Self {
        let verb = match mode {
            DashMode::Weave => "weave",
            DashMode::Prune => "prune",
            DashMode::Fetch => "fetch",
        };
        Self {
            mode,
            verb,
            total,
            max_jobs: max_jobs.max(1),
            max_rows: None,
            started_at: now,
            outcomes: BTreeMap::new(),
            pretend: None,
            admission: None,
            active_files: BTreeMap::new(),
            fetched_files: BTreeSet::new(),
            fetch_total_bytes: 0,
            fetch_done_bytes: 0,
            fetch_done_count: 0,
            fetch_failed_count: 0,
            building: BTreeMap::new(),
            barrier: None,
            merging: None,
            finalizing: None,
            last_lines: Vec::new(),
            cursor_hidden: false,
            last_draw: None,
            osc_enabled: false,
            last_osc_title: String::new(),
            last_osc_progress: None,
            closed: false,
        }
    }

    /// Sets the command verb displayed in `xterm-title` (`"upgrade"`, `"weave"`, `"prune"`, `"fetch"`).
    pub(crate) fn with_verb(mut self, verb: &'static str) -> Self {
        self.verb = verb;
        self
    }

    /// Enables or disables `xterm-title` (`OSC 0`) and progress bar (`OSC 9;4`) emission.
    pub(crate) fn with_osc(mut self, enabled: bool) -> Self {
        self.osc_enabled = enabled;
        self
    }

    /// Updates state from an execution event; returns `true` if a redraw should happen promptly.
    pub(crate) fn apply(&mut self, event: &ExecEvent<'_>, now: Instant) -> bool {
        match *event {
            ExecEvent::PretendStarted { count } if count > 0 => {
                self.pretend = Some(PretendState {
                    done: 0,
                    total: count,
                    current: None,
                });
                true
            }
            ExecEvent::PretendProgress { done, total, cpv } => {
                self.pretend = Some(PretendState {
                    done,
                    total,
                    current: Some(cpv.to_owned()),
                });
                true
            }
            ExecEvent::PretendFinished { .. } => {
                self.pretend = None;
                true
            }
            ExecEvent::FetchProgress {
                cpv,
                name,
                bytes,
                total,
                done,
            } => {
                if done {
                    self.active_files.remove(name);
                    self.fetched_files.insert(name.to_owned());
                    return true;
                }
                match self.active_files.get_mut(name) {
                    Some(entry) => entry.update(bytes, total, now),
                    None => {
                        self.active_files.insert(
                            name.to_owned(),
                            ActiveFile::new(cpv.to_owned(), bytes, total, now),
                        );
                        return true;
                    }
                }
                false
            }
            ExecEvent::FetchRetry {
                cpv, name, reason, ..
            } => {
                let entry = self
                    .active_files
                    .entry(name.to_owned())
                    .or_insert_with(|| ActiveFile::new(cpv.to_owned(), 0, None, now));
                entry.mark_retry(reason, now);
                true
            }
            ExecEvent::FetchFinished { cpv, ok } => {
                self.active_files.retain(|_, f| f.cpv != cpv);
                if !ok {
                    self.outcomes
                        .insert(cpv.to_owned(), ExecItemOutcome::Failed);
                }
                true
            }
            ExecEvent::AdmissionStatus { reason, waiting } => {
                let next = if reason.is_none() && waiting == 0 {
                    None
                } else {
                    Some(AdmissionView {
                        reason: reason.map(ToOwned::to_owned),
                        waiting,
                    })
                };
                if self.admission != next {
                    self.admission = next;
                    true
                } else {
                    false
                }
            }
            ExecEvent::BuildStarted { cpv, .. } => {
                self.building.insert(
                    cpv.to_owned(),
                    ActiveBuild {
                        started_at: now,
                        phase: None,
                    },
                );
                true
            }
            ExecEvent::BuildPhase { cpv, phase } => {
                if let Some(build) = self.building.get_mut(cpv)
                    && build.phase.as_deref() != Some(phase)
                {
                    build.phase = Some(phase.to_owned());
                    return true;
                }
                false
            }
            ExecEvent::BuildFinished { cpv, ok, .. } => {
                self.building.remove(cpv);
                if let Some((_, remaining)) = &mut self.barrier {
                    *remaining = self.building.len();
                }
                if !ok {
                    self.outcomes
                        .insert(cpv.to_owned(), ExecItemOutcome::Failed);
                }
                true
            }
            ExecEvent::BarrierWaiting { cpv, active_builds } => {
                self.barrier = Some((cpv.to_owned(), active_builds));
                true
            }
            ExecEvent::BarrierReleased { cpv } => {
                if self.barrier.as_ref().is_some_and(|(c, _)| c == cpv) {
                    self.barrier = None;
                }
                true
            }
            ExecEvent::MergeStarted { cpv } => {
                self.merging = Some((cpv.to_owned(), now));
                true
            }
            ExecEvent::MergeFinished { item } | ExecEvent::UnmergeFinished { item } => {
                if self
                    .merging
                    .as_ref()
                    .is_some_and(|(c, _)| c == item.cpv.as_str())
                {
                    self.merging = None;
                }
                self.outcomes.insert(item.cpv.clone(), item.outcome);
                true
            }
            ExecEvent::FinalizeStarted => {
                self.merging = None;
                self.barrier = None;
                self.admission = None;
                self.finalizing = Some(now);
                true
            }
            ExecEvent::WaveSummary { .. } => {
                self.pretend = None;
                self.admission = None;
                self.active_files.clear();
                self.building.clear();
                self.barrier = None;
                self.merging = None;
                self.finalizing = None;
                self.closed = true;
                true
            }
            ExecEvent::PretendStarted { .. }
            | ExecEvent::FetchStarted { .. }
            | ExecEvent::BuildQueued { .. }
            | ExecEvent::Notice { .. } => false,
        }
    }

    /// Updates state from a standalone `mortis fetch` event; returns `true` on
    /// structural state changes that warrant an immediate redraw.
    pub(crate) fn apply_fetch(&mut self, event: &FetchEvent<'_>, now: Instant) -> bool {
        match *event {
            FetchEvent::Queued { size, .. } => {
                self.total += 1;
                if let Some(sz) = size {
                    self.fetch_total_bytes = self.fetch_total_bytes.saturating_add(sz);
                }
                true
            }
            FetchEvent::Started { name, total, .. } => {
                self.active_files
                    .entry(name.to_owned())
                    .and_modify(|e| {
                        if total.is_some() {
                            e.total = total;
                        }
                    })
                    .or_insert_with(|| ActiveFile::new(String::new(), 0, total, now));
                true
            }
            FetchEvent::Progress { name, bytes } => {
                match self.active_files.get_mut(name) {
                    Some(entry) => entry.update(bytes, None, now),
                    None => {
                        self.active_files.insert(
                            name.to_owned(),
                            ActiveFile::new(String::new(), bytes, None, now),
                        );
                        return true;
                    }
                }
                false
            }
            FetchEvent::Retry { name, reason, .. } => {
                let entry = self
                    .active_files
                    .entry(name.to_owned())
                    .or_insert_with(|| ActiveFile::new(String::new(), 0, None, now));
                entry.mark_retry(reason, now);
                true
            }
            FetchEvent::Finished(item) => {
                self.active_files.remove(&item.name);
                self.fetched_files.insert(item.name.clone());
                self.fetch_done_count += 1;
                self.fetch_done_bytes = self.fetch_done_bytes.saturating_add(item.bytes);
                if matches!(item.outcome, Outcome::Failed | Outcome::Invalid) {
                    self.fetch_failed_count += 1;
                }
                true
            }
        }
    }

    fn osc_progress_state(&self) -> OscProgress {
        if self.pretend.is_some() || self.finalizing.is_some() {
            return OscProgress::Indeterminate;
        }
        if self.mode == DashMode::Fetch {
            if self.fetch_total_bytes > 0 {
                let active: u64 = self.active_files.values().map(|f| f.bytes).sum();
                let done = self.fetch_done_bytes.saturating_add(active);
                let pct = ((done.min(self.fetch_total_bytes) as u128 * 100)
                    / self.fetch_total_bytes as u128) as u8;
                return OscProgress::Normal(pct);
            }
            if let Some(pct) = (self.fetch_done_count.min(self.total) * 100).checked_div(self.total)
            {
                return OscProgress::Normal(pct as u8);
            }
            return OscProgress::Indeterminate;
        }
        let done = count_done(&self.outcomes).min(self.total);
        match (done * 100).checked_div(self.total) {
            Some(pct) => OscProgress::Normal(pct as u8),
            None => OscProgress::Indeterminate,
        }
    }

    fn osc_title_text(&self) -> String {
        match self.mode {
            DashMode::Fetch => {
                if self.active_files.is_empty() {
                    format!("mortis fetch: {}/{}", self.fetch_done_count, self.total)
                } else {
                    format!(
                        "mortis fetch: {}/{} ({} active)",
                        self.fetch_done_count,
                        self.total,
                        self.active_files.len()
                    )
                }
            }
            DashMode::Prune => {
                if self.finalizing.is_some() {
                    "mortis prune: finalizing...".to_owned()
                } else {
                    let done = count_done(&self.outcomes).min(self.total);
                    format!("mortis prune: {done}/{}", self.total)
                }
            }
            DashMode::Weave => {
                if let Some(p) = &self.pretend {
                    format!("mortis {}: pretend {}/{}", self.verb, p.done, p.total)
                } else if self.finalizing.is_some() {
                    format!("mortis {}: finalizing...", self.verb)
                } else {
                    let done = count_done(&self.outcomes).min(self.total);
                    if self.building.is_empty() {
                        format!("mortis {}: {done}/{}", self.verb, self.total)
                    } else {
                        format!(
                            "mortis {}: {done}/{} ({} building)",
                            self.verb,
                            self.total,
                            self.building.len()
                        )
                    }
                }
            }
        }
    }
}

fn count_done(outcomes: &BTreeMap<String, ExecItemOutcome>) -> usize {
    outcomes
        .values()
        .filter(|o| {
            matches!(
                o,
                ExecItemOutcome::Merged
                    | ExecItemOutcome::Unmerged
                    | ExecItemOutcome::Failed
                    | ExecItemOutcome::Skipped
            )
        })
        .count()
}

/// DEC Synchronized Output start/end markers (silently ignored by legacy VT100).
const SYNC_START: &str = "\x1b[?2026h";
const SYNC_END: &str = "\x1b[?2026l";
const CURSOR_HIDE: &str = "\x1b[?25l";
const CURSOR_SHOW: &str = "\x1b[?25h";

fn push_rewind(buf: &mut String, prev: usize) {
    if prev > 1 {
        let _ = write!(buf, "\x1b[{}A\r", prev - 1);
    } else if prev == 1 {
        buf.push('\r');
    }
}

fn push_osc_updates(buf: &mut String, s: &mut LiveState) {
    if !s.osc_enabled {
        return;
    }
    let prog = s.osc_progress_state();
    if s.last_osc_progress != Some(prog) {
        buf.push_str(&osc_progress(prog));
        s.last_osc_progress = Some(prog);
    }
    let title = s.osc_title_text();
    if s.last_osc_title != title {
        buf.push_str(&osc_title(&title));
        s.last_osc_title = title;
    }
}

fn push_osc_reset(buf: &mut String, s: &mut LiveState) {
    if s.osc_enabled && (s.last_osc_progress.is_some() || !s.last_osc_title.is_empty()) {
        buf.push_str(&osc_reset_all());
        s.last_osc_progress = None;
        s.last_osc_title.clear();
    }
}

/// Clears any rendered dashboard, resets `OSC 9;4` + `xterm-title`, and
/// restores the terminal cursor in one atomic synchronized write. Never emits `\x1b[0A`.
pub(crate) fn clear_dashboard(out: &mut impl Write, s: &mut LiveState) {
    let prev = s.last_lines.len();
    let has_osc = s.osc_enabled && (s.last_osc_progress.is_some() || !s.last_osc_title.is_empty());
    if prev == 0 && !s.cursor_hidden && !has_osc {
        return;
    }
    let mut buf = String::with_capacity(96);
    buf.push_str(SYNC_START);
    if prev > 0 {
        push_rewind(&mut buf, prev);
        buf.push_str("\x1b[J");
        s.last_lines.clear();
    }
    if s.cursor_hidden {
        buf.push_str(CURSOR_SHOW);
        s.cursor_hidden = false;
    }
    push_osc_reset(&mut buf, s);
    buf.push_str(SYNC_END);
    let _ = out.write_all(buf.as_bytes());
    let _ = out.flush();
}

/// Redraws the live dashboard in-place inside a single atomic synchronized
/// write (`\x1b[?2026h` ... `\x1b[?2026l`), skipping identical frames and only
/// emitting `\x1b[J` after the last line when the dashboard shrinks.
pub(crate) fn draw_dashboard(
    out: &mut impl Write,
    s: &mut LiveState,
    now: Instant,
    style: Style,
    cols: usize,
) -> bool {
    let lines = dashboard_lines(s, now, style, cols);
    if !s.last_lines.is_empty() && lines == s.last_lines {
        return false;
    }
    let prev = s.last_lines.len();
    let mut buf = String::with_capacity(512);
    buf.push_str(SYNC_START);
    if !s.cursor_hidden {
        buf.push_str(CURSOR_HIDE);
        s.cursor_hidden = true;
    }
    push_rewind(&mut buf, prev);
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            buf.push('\n');
        }
        buf.push_str(line);
        buf.push_str("\x1b[K");
    }
    if lines.len() < prev {
        buf.push_str("\x1b[J");
    }
    push_osc_updates(&mut buf, s);
    buf.push_str(SYNC_END);
    let _ = out.write_all(buf.as_bytes());
    let _ = out.flush();
    s.last_lines = lines;
    s.last_draw = Some(now);
    true
}

/// Prints a permanent milestone line above the dashboard and (unless closed)
/// redraws the dashboard below in ONE atomic synchronized write (zero flicker).
pub(crate) fn emit_line_and_draw(
    out: &mut impl Write,
    s: &mut LiveState,
    milestone: &str,
    now: Instant,
    style: Style,
    cols: usize,
) {
    let prev = s.last_lines.len();
    let mut buf = String::with_capacity(512);
    buf.push_str(SYNC_START);
    push_rewind(&mut buf, prev);
    let mut written = 0usize;
    for part in milestone.split('\n') {
        buf.push_str(part);
        buf.push_str("\x1b[K\n");
        written += 1;
    }
    if s.closed {
        if written < prev {
            buf.push_str("\x1b[J");
        }
        s.last_lines.clear();
        if s.cursor_hidden {
            buf.push_str(CURSOR_SHOW);
            s.cursor_hidden = false;
        }
        push_osc_reset(&mut buf, s);
    } else {
        if !s.cursor_hidden {
            buf.push_str(CURSOR_HIDE);
            s.cursor_hidden = true;
        }
        let lines = dashboard_lines(s, now, style, cols);
        for (i, line) in lines.iter().enumerate() {
            if i > 0 {
                buf.push('\n');
            }
            buf.push_str(line);
            buf.push_str("\x1b[K");
        }
        if written + lines.len() < prev {
            buf.push_str("\x1b[J");
        }
        push_osc_updates(&mut buf, s);
        s.last_lines = lines;
        s.last_draw = Some(now);
    }
    buf.push_str(SYNC_END);
    let _ = out.write_all(buf.as_bytes());
    let _ = out.flush();
}

#[cfg(test)]
#[path = "weave_dash_tests.rs"]
mod tests;
