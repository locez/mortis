//! Multi-line vertical-tree live ANSI TTY dashboard state, speed estimation,
//! and width-safe truncation for `mortis weave` (zero external deps, zero `unsafe`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write;
use std::time::{Duration, Instant};

use mortis_exec::ExecEvent;
use mortis_plan::ExecItemOutcome;

use crate::output::{Style, human_bytes};

/// Progress bar width in display columns.
const BAR_WIDTH: usize = 20;
/// Fallback terminal width when `COLUMNS` is unset or unparseable.
const DEFAULT_COLS: usize = 100;
/// Minimum clamped terminal width.
const MIN_COLS: usize = 40;
/// Maximum clamped terminal width.
const MAX_COLS: usize = 400;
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
        }
    }

    fn update(&mut self, bytes: u64, total: Option<u64>, now: Instant) {
        if bytes > self.bytes {
            self.last_progress_at = now;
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

    fn effective_rate(&self, now: Instant) -> f64 {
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
}

/// Live TTY dashboard layout mode (`Weave`: 4+ lines; `Prune`: 2 lines).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum DashMode {
    /// Full 4+ line dashboard (`Progress`, `Fetch`, `Build`, `Merge`).
    #[default]
    Weave,
    /// Compact 2-line dashboard (`Progress` unmerged count + `Unmerge` row).
    Prune,
}

/// Live state tracked for the vertical-tree TTY dashboard.
#[derive(Debug)]
pub(crate) struct LiveState {
    pub(crate) mode: DashMode,
    pub(crate) total: usize,
    pub(crate) max_jobs: usize,
    pub(crate) started_at: Instant,
    pub(crate) outcomes: BTreeMap<String, ExecItemOutcome>,
    pub(crate) active_files: BTreeMap<String, ActiveFile>,
    pub(crate) fetched_files: BTreeSet<String>,
    pub(crate) building: BTreeMap<String, ActiveBuild>,
    pub(crate) barrier: Option<(String, usize)>,
    pub(crate) merging: Option<(String, Instant)>,
    pub(crate) last_lines: Vec<String>,
    pub(crate) cursor_hidden: bool,
    pub(crate) last_draw: Option<Instant>,
    pub(crate) closed: bool,
}

impl LiveState {
    pub(crate) fn new(total: usize, max_jobs: usize, mode: DashMode, now: Instant) -> Self {
        Self {
            mode,
            total,
            max_jobs: max_jobs.max(1),
            started_at: now,
            outcomes: BTreeMap::new(),
            active_files: BTreeMap::new(),
            fetched_files: BTreeSet::new(),
            building: BTreeMap::new(),
            barrier: None,
            merging: None,
            last_lines: Vec::new(),
            cursor_hidden: false,
            last_draw: None,
            closed: false,
        }
    }

    /// Updates state from `event`; returns `true` if a redraw should happen promptly.
    pub(crate) fn apply(&mut self, event: &ExecEvent<'_>, now: Instant) -> bool {
        match *event {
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
            ExecEvent::FetchFinished { cpv, ok } => {
                self.active_files.retain(|_, f| f.cpv != cpv);
                if !ok {
                    self.outcomes
                        .insert(cpv.to_owned(), ExecItemOutcome::Failed);
                }
                true
            }
            ExecEvent::BuildStarted { cpv, .. } => {
                self.building
                    .insert(cpv.to_owned(), ActiveBuild { started_at: now });
                true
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
            ExecEvent::WaveSummary { .. } => {
                self.active_files.clear();
                self.building.clear();
                self.barrier = None;
                self.merging = None;
                self.closed = true;
                true
            }
            ExecEvent::PretendStarted { .. }
            | ExecEvent::PretendProgress { .. }
            | ExecEvent::PretendFinished { .. }
            | ExecEvent::FetchStarted { .. }
            | ExecEvent::FetchRetry { .. }
            | ExecEvent::BuildQueued { .. }
            | ExecEvent::AdmissionStatus { .. }
            | ExecEvent::BuildPhase { .. }
            | ExecEvent::FinalizeStarted
            | ExecEvent::Notice { .. } => false,
        }
    }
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

/// Clears any rendered dashboard and restores the terminal cursor in one
/// atomic synchronized write. Never emits `\x1b[0A`.
pub(crate) fn clear_dashboard(out: &mut impl Write, s: &mut LiveState) {
    let prev = s.last_lines.len();
    if prev == 0 && !s.cursor_hidden {
        return;
    }
    let mut buf = String::with_capacity(64);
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
        s.last_lines = lines;
        s.last_draw = Some(now);
    }
    buf.push_str(SYNC_END);
    let _ = out.write_all(buf.as_bytes());
    let _ = out.flush();
}

/// Formats all width-clipped live dashboard lines (dynamic vertical tree for
/// active fetches & parallel builds; pure function for tests).
pub(crate) fn dashboard_lines(
    s: &LiveState,
    now: Instant,
    style: Style,
    cols: usize,
) -> Vec<String> {
    let limit = cols.saturating_sub(1);
    if s.mode == DashMode::Prune {
        return vec![
            clip_ansi(&progress_line(s, now, style), limit),
            clip_ansi(&merge_line(s, now, style), limit),
        ];
    }
    let mut lines = Vec::with_capacity(4 + s.active_files.len() + s.building.len());
    lines.push(clip_ansi(&progress_line(s, now, style), limit));
    push_fetch_lines(&mut lines, s, now, style, limit);
    push_build_lines(&mut lines, s, now, style, limit);
    lines.push(clip_ansi(&merge_line(s, now, style), limit));
    lines
}

fn tree_branch(is_last: bool, style: Style) -> String {
    style.paint("2", if is_last { "  └─ " } else { "  ├─ " })
}

fn row_label(name: &str, code: &str, style: Style) -> String {
    let pad = 9usize.saturating_sub(name.len());
    format!("{}{}", style.paint(code, name), " ".repeat(pad))
}

fn progress_line(s: &LiveState, now: Instant, style: Style) -> String {
    let mut merged = 0usize;
    let mut unmerged = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    for outcome in s.outcomes.values() {
        match outcome {
            ExecItemOutcome::Merged => merged += 1,
            ExecItemOutcome::Unmerged => unmerged += 1,
            ExecItemOutcome::Failed => failed += 1,
            ExecItemOutcome::Skipped => skipped += 1,
            _ => {}
        }
    }
    let done = (merged + unmerged + failed + skipped).min(s.total);
    let filled = (done * BAR_WIDTH).checked_div(s.total).unwrap_or(0);
    let bar = format!(
        "[{}{}]",
        style.paint("32;1", &"█".repeat(filled)),
        style.paint("2", &"░".repeat(BAR_WIDTH - filled))
    );
    let width = s.total.to_string().len().max(2);
    let failed_text = format!("{failed} failed");
    let failed_col = if failed > 0 {
        style.paint("31;1", &failed_text)
    } else {
        style.paint("2", &failed_text)
    };
    let sep = style.paint("2", "  |  ");
    let mut parts = if s.mode == DashMode::Prune {
        let count_str = format!("{unmerged:>width$}/{} unmerged", s.total);
        let unmerged_col = if unmerged > 0 {
            style.paint("35;1", &count_str)
        } else {
            count_str
        };
        vec![unmerged_col]
    } else {
        let count_str = format!("{merged:>width$}/{} merged", s.total);
        let merged_col = if merged > 0 {
            style.paint("32;1", &count_str)
        } else {
            count_str
        };
        let mut p = vec![merged_col];
        if unmerged > 0 {
            p.push(style.paint("35;1", &format!("{unmerged} unmerged")));
        }
        p
    };
    if skipped > 0 {
        parts.push(style.paint("33;1", &format!("{skipped} skipped")));
    }
    parts.push(failed_col);
    parts.push(style.paint(
        "36",
        &format_secs_short(now.saturating_duration_since(s.started_at)),
    ));
    format!(
        "{}{bar} {}",
        row_label("Progress", "1", style),
        parts.join(&sep)
    )
}

fn push_fetch_lines(
    out: &mut Vec<String>,
    s: &LiveState,
    now: Instant,
    style: Style,
    limit: usize,
) {
    let pfx = row_label("Fetch", "36;1", style);
    if s.active_files.is_empty() {
        let status = if s.fetched_files.is_empty() {
            style.paint("2", "idle")
        } else {
            let n = s.fetched_files.len();
            let noun = if n == 1 { "file" } else { "files" };
            style.paint("32", &format!("done ({n} {noun})"))
        };
        out.push(clip_ansi(&format!("{pfx}{status}"), limit));
        return;
    }
    let badge = style.paint("36;1", &format!("[{} active]", s.active_files.len()));
    out.push(clip_ansi(&format!("{pfx}{badge}"), limit));

    const MAX_SHOWN: usize = 6;
    let shown: Vec<(&String, &ActiveFile)> = s.active_files.iter().take(MAX_SHOWN).collect();
    let extra = s.active_files.len().saturating_sub(shown.len());
    let max_name = limit.saturating_sub(34).max(16);
    let col_w = shown
        .iter()
        .map(|(n, _)| n.chars().count())
        .max()
        .unwrap_or(0)
        .min(max_name)
        .max(24.min(max_name));

    for (idx, (name, f)) in shown.iter().enumerate() {
        let is_last = extra == 0 && idx + 1 == shown.len();
        let short = short_filename(name, col_w);
        let pad = " ".repeat(col_w.saturating_sub(short.chars().count()) + 2);
        let xfer = format_transfer(f.bytes, f.total);
        let rate = f.effective_rate(now);
        let detail = if rate >= 1024.0 {
            format!(
                "{} {}",
                style.paint("36", &xfer),
                style.paint("2", &format!("({}/s)", human_bytes(rate as u64)))
            )
        } else {
            style.paint("36", &xfer)
        };
        out.push(clip_ansi(
            &format!("{}{short}{pad}{detail}", tree_branch(is_last, style)),
            limit,
        ));
    }
    if extra > 0 {
        out.push(clip_ansi(
            &format!(
                "{}{}",
                tree_branch(true, style),
                style.paint("2", &format!("+{extra} more"))
            ),
            limit,
        ));
    }
}

fn push_build_lines(
    out: &mut Vec<String>,
    s: &LiveState,
    now: Instant,
    style: Style,
    limit: usize,
) {
    let pfx = row_label("Build", "36;1", style);
    if s.building.is_empty() {
        out.push(clip_ansi(
            &format!("{pfx}{}", style.paint("2", "idle")),
            limit,
        ));
        return;
    }
    let badge = style.paint(
        "36;1",
        &format!("[{}/{} jobs]", s.building.len(), s.max_jobs),
    );
    out.push(clip_ansi(&format!("{pfx}{badge}"), limit));

    let mut active: Vec<(&String, &ActiveBuild)> = s.building.iter().collect();
    active.sort_by(|(ca, ba), (cb, bb)| ba.started_at.cmp(&bb.started_at).then_with(|| ca.cmp(cb)));
    let elapsed_strs: Vec<String> = active
        .iter()
        .map(|(_, b)| format_secs_short(now.saturating_duration_since(b.started_at)))
        .collect();
    let time_w = elapsed_strs
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(3)
        .max(3);
    let max_name = limit.saturating_sub(7 + time_w).max(16);
    let col_w = active
        .iter()
        .map(|(c, _)| c.chars().count())
        .max()
        .unwrap_or(0)
        .min(max_name)
        .max(32.min(max_name));

    for (idx, ((cpv, _), elapsed)) in active.iter().zip(&elapsed_strs).enumerate() {
        let is_last = idx + 1 == active.len();
        let name = short_filename(cpv, col_w);
        let pad = " ".repeat(col_w.saturating_sub(name.chars().count()) + 2);
        out.push(clip_ansi(
            &format!(
                "{}{}{pad}{}",
                tree_branch(is_last, style),
                style.paint("32", &name),
                style.paint("2", &format!("{elapsed:>time_w$}"))
            ),
            limit,
        ));
    }
}

fn merge_line(s: &LiveState, now: Instant, style: Style) -> String {
    let (pfx, verb, verb_code, cpv_code) = if s.mode == DashMode::Prune {
        (
            row_label("Unmerge", "35;1", style),
            "unmerging",
            "35;1",
            "35",
        )
    } else {
        (row_label("Merge", "32;1", style), "merging", "32;1", "32")
    };
    if let Some((cpv, since)) = &s.merging {
        let secs = now.saturating_duration_since(*since).as_secs_f64();
        return format!(
            "{pfx}{} {} {}",
            style.paint(verb_code, verb),
            style.paint(cpv_code, cpv),
            style.paint("2", &format!("({secs:.1}s)"))
        );
    }
    if let Some((cpv, snapshot)) = &s.barrier {
        let active = if !s.building.is_empty() {
            s.building.len()
        } else {
            *snapshot
        };
        let detail = if active > 0 {
            let noun = if active == 1 { "build" } else { "builds" };
            format!("(draining {active} {noun})")
        } else {
            "(ready)".to_owned()
        };
        return format!(
            "{pfx}{} {} {}",
            style.paint("33;1", "barrier"),
            style.paint("33;1", cpv),
            style.paint("2", &detail)
        );
    }
    format!("{pfx}{}", style.paint("2", "idle"))
}

fn short_filename(name: &str, max_chars: usize) -> String {
    let chars: Vec<char> = name.chars().collect();
    if chars.len() <= max_chars || max_chars < 6 {
        return name.to_owned();
    }
    let tail = 6usize.min(max_chars / 3);
    let head = max_chars - tail - 1;
    let mut out: String = chars[..head].iter().collect();
    out.push('…');
    out.extend(&chars[chars.len() - tail..]);
    out
}

fn format_transfer(bytes: u64, total: Option<u64>) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let Some(t) = total.filter(|&t| t > 0) else {
        return human_bytes(bytes);
    };
    if t as f64 >= GIB {
        format!("{:.1}/{:.1} GiB", bytes as f64 / GIB, t as f64 / GIB)
    } else if t >= 10 * 1024 * 1024 {
        format!("{:.0}/{:.0} MiB", bytes as f64 / MIB, t as f64 / MIB)
    } else if t >= 1024 * 1024 {
        format!("{:.1}/{:.1} MiB", bytes as f64 / MIB, t as f64 / MIB)
    } else if t >= 1024 {
        format!("{:.0}/{:.0} KiB", bytes as f64 / KIB, t as f64 / KIB)
    } else {
        format!("{bytes}/{t} B")
    }
}

fn format_secs_short(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

/// Counts visible display characters, ignoring ANSI CSI escape sequences.
pub(crate) fn visible_len(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut count = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        count += 1;
        i += ch.len_utf8();
    }
    count
}

/// Truncates `s` to at most `max_cols` visible columns, preserving ANSI CSI
/// escapes and appending `…` + `\x1b[0m` if clipped mid-string.
pub(crate) fn clip_ansi(s: &str, max_cols: usize) -> String {
    if visible_len(s) <= max_cols {
        return s.to_owned();
    }
    if max_cols == 0 {
        return String::new();
    }
    let keep = max_cols.saturating_sub(1);
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut vis = 0;
    let mut saw_ansi = false;
    let mut out = String::with_capacity(s.len());
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let start = i;
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            saw_ansi = true;
            out.push_str(&s[start..i]);
            continue;
        }
        if vis >= keep {
            break;
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        vis += 1;
        i += ch.len_utf8();
    }
    out.push('…');
    if saw_ansi {
        out.push_str("\x1b[0m");
    }
    out
}
