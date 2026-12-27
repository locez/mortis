//! Live vertical-tree ANSI TTY dashboard, end-of-run human summary on stderr,
//! and `--json` [`SyncReport`] stdout writer for `mortis sync`.
//!
//! Strictly gated by `crate::output::stderr_interactive_ansi(color)`: when
//! `--color=never`, `NO_COLOR=1`, `TERM=dumb`, or stderr is not a TTY, zero
//! ANSI CSI (`\x1b[`) or OSC (`\x1b]`) escape bytes are emitted anywhere.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use mortis_plan::{RepoSyncResult, RepoSyncStatus, SyncReport};

use super::diff::format_sync_diff;
use crate::args::Verbosity;
use crate::output::{ColorChoice, Style, stderr_interactive_ansi};
use crate::term::{
    AnsiFrame, OscProgress, capped_visible_count, clip_ansi, format_secs_short, more_tree_line,
    render_progress_bar, tree_branch, visible_len,
};
use crate::weave_dash::{term_cols, term_max_rows};

/// Progress bar width in display columns.
const BAR_WIDTH: usize = 16;
/// Background ticker interval for smooth elapsed timers.
const TICK: Duration = Duration::from_millis(250);

/// Active in-flight repository tracked by [`SyncDashState`].
#[derive(Debug, Clone)]
pub(crate) struct ActiveRepo {
    /// Repository name.
    pub(crate) name: String,
    /// Sync backend type label (`git`, `rsync`, ...).
    pub(crate) sync_type: String,
    /// Current stage description (`cloning`, `fetching`, `rsyncing`, ...).
    pub(crate) stage: String,
    /// Timestamp when this repository started syncing.
    pub(crate) started_at: Instant,
}

/// Pure dashboard state for rendering the live vertical-tree sync progress.
#[derive(Debug)]
pub(crate) struct SyncDashState {
    /// Total selected repositories.
    pub(crate) total: usize,
    /// Completed repositories so far.
    pub(crate) done: usize,
    /// Failed repositories so far.
    pub(crate) failed: usize,
    /// Optional row cap from terminal height (`ws_row - 2`).
    pub(crate) max_rows: Option<usize>,
    /// Sync run start timestamp.
    pub(crate) started_at: Instant,
    /// Active repositories keyed by deterministic selection index.
    pub(crate) active: BTreeMap<usize, ActiveRepo>,
    /// Currently running global `postsync.d/<script>` hook, if any.
    pub(crate) global_hook: Option<(String, Instant)>,
    /// Shared synchronized ANSI/OSC frame state.
    pub(crate) frame: AnsiFrame,
    /// True once dashboard has been permanently closed.
    pub(crate) closed: bool,
}

impl SyncDashState {
    /// Creates a new live dashboard state.
    pub(crate) fn new(total: usize, now: Instant, osc_enabled: bool) -> Self {
        Self {
            total,
            done: 0,
            failed: 0,
            max_rows: None,
            started_at: now,
            active: BTreeMap::new(),
            global_hook: None,
            frame: AnsiFrame::new(osc_enabled),
            closed: false,
        }
    }

    /// Records a repository starting sync.
    pub(crate) fn start_repo(
        &mut self,
        index: usize,
        name: String,
        sync_type: String,
        stage: String,
        now: Instant,
    ) {
        self.active.insert(
            index,
            ActiveRepo {
                name,
                sync_type,
                stage,
                started_at: now,
            },
        );
    }

    /// Updates the stage label of an in-flight repository.
    pub(crate) fn update_stage(&mut self, index: usize, stage: &str) -> bool {
        if let Some(entry) = self.active.get_mut(&index)
            && entry.stage != stage
        {
            entry.stage = stage.to_owned();
            return true;
        }
        false
    }

    /// Marks an in-flight repository finished.
    pub(crate) fn finish_repo(&mut self, index: usize, status: RepoSyncStatus) {
        self.active.remove(&index);
        self.done = (self.done + 1).min(self.total);
        if status == RepoSyncStatus::Failed {
            self.failed += 1;
        }
    }

    /// Sets or clears the currently active global `postsync.d/*` hook label.
    pub(crate) fn set_global_hook(&mut self, label: Option<String>, now: Instant) {
        self.global_hook = label.map(|l| (l, now));
    }

    fn osc_progress_state(&self) -> OscProgress {
        if self.global_hook.is_some() {
            return OscProgress::Indeterminate;
        }
        match (self.done.min(self.total) * 100).checked_div(self.total) {
            Some(pct) => OscProgress::Normal(pct as u8),
            None => OscProgress::Indeterminate,
        }
    }

    fn osc_title_text(&self) -> String {
        if let Some((label, _)) = &self.global_hook {
            return format!("mortis sync: {label}");
        }
        if self.active.is_empty() {
            format!("mortis sync: {}/{}", self.done, self.total)
        } else {
            format!(
                "mortis sync: {}/{} ({} active)",
                self.done,
                self.total,
                self.active.len()
            )
        }
    }
}

/// Renders width-clipped, height-capped dashboard lines (pure function for tests).
pub(crate) fn sync_dashboard_lines(
    s: &SyncDashState,
    now: Instant,
    style: Style,
    cols: usize,
) -> Vec<String> {
    let limit = cols.saturating_sub(1);
    let mut out = Vec::with_capacity(1 + s.active.len());

    let done = s.done.min(s.total);
    let filled = (done * BAR_WIDTH).checked_div(s.total).unwrap_or(0);
    let bar = render_progress_bar(filled, BAR_WIDTH, style);
    let elapsed = format_secs_short(now.saturating_duration_since(s.started_at));
    let activity = if s.active.is_empty() && s.global_hook.is_some() {
        "postsync".to_owned()
    } else {
        format!("active: {}", s.active.len())
    };
    let mut header = format!(
        "{} {bar} {}  {}  {}",
        style.paint("36;1", "Sync"),
        style.paint("1", &format!("[{done}/{}]", s.total)),
        style.paint("36", &activity),
        style.paint("2", &elapsed),
    );
    if s.failed > 0 {
        header.push_str(&format!(
            "  {}",
            style.paint("31;1", &format!("{} failed", s.failed))
        ));
    }
    out.push(clip_ansi(&header, limit));

    let child_budget = s.max_rows.map_or(usize::MAX, |cap| cap.saturating_sub(1));
    if !s.active.is_empty() && child_budget > 0 {
        let total_active = s.active.len();
        let show_count = capped_visible_count(total_active, child_budget);
        let shown: Vec<&ActiveRepo> = s.active.values().take(show_count).collect();
        let extra = total_active.saturating_sub(shown.len());

        let labels: Vec<String> = shown
            .iter()
            .map(|r| format!("{} ({})", r.name, r.sync_type))
            .collect();
        let label_w = labels
            .iter()
            .map(|l| visible_len(l))
            .max()
            .unwrap_or(0)
            .min(limit.saturating_sub(26).max(16));
        let stage_w = shown.iter().map(|r| r.stage.len()).max().unwrap_or(0);

        for (idx, (repo, label)) in shown.iter().zip(&labels).enumerate() {
            let is_last = extra == 0 && idx + 1 == shown.len();
            let branch = tree_branch(is_last, style);
            let l_pad = " ".repeat(label_w.saturating_sub(visible_len(label)) + 2);
            let s_pad = " ".repeat(stage_w.saturating_sub(repo.stage.len()) + 2);
            let item_elapsed = format_secs_short(now.saturating_duration_since(repo.started_at));
            let line = format!(
                "{branch}{}{l_pad}{}{s_pad}{}",
                style.paint("32", label),
                style.paint("36", &repo.stage),
                style.paint("2", &item_elapsed),
            );
            out.push(clip_ansi(&line, limit));
        }

        if extra > 0 {
            out.push(more_tree_line(extra, style, limit));
        }
    } else if let Some((label, started_at)) = &s.global_hook
        && child_budget > 0
    {
        let branch = tree_branch(true, style);
        let item_elapsed = format_secs_short(now.saturating_duration_since(*started_at));
        let line = format!(
            "{branch}{}  {}  {}",
            style.paint("32", label),
            style.paint("36", "running"),
            style.paint("2", &item_elapsed),
        );
        out.push(clip_ansi(&line, limit));
    }

    if let Some(cap) = s.max_rows {
        out.truncate(cap.max(1));
    }
    out
}

/// Redraws the live sync dashboard in-place inside a single atomic synchronized
/// write (`\x1b[?2026h`..`\x1b[?2026l`).
pub(crate) fn draw_sync_dashboard(
    out: &mut impl Write,
    s: &mut SyncDashState,
    now: Instant,
    style: Style,
    cols: usize,
) -> bool {
    let lines = sync_dashboard_lines(s, now, style, cols);
    let osc = (s.osc_progress_state(), s.osc_title_text());
    s.frame.draw(out, lines, || osc)
}

/// Erases any rendered live sync dashboard, restores cursor visibility, and
/// emits `osc_reset_all()` in one atomic synchronized write.
pub(crate) fn clear_sync_dashboard(out: &mut impl Write, s: &mut SyncDashState) {
    s.frame.clear(out);
}

/// Live sync dashboard controller shared across parallel repo worker tasks.
#[derive(Debug, Clone)]
pub(crate) struct SyncDashboard(Arc<SyncDashboardInner>);

#[derive(Debug)]
struct SyncDashboardInner {
    tty: bool,
    style: Style,
    state: Mutex<SyncDashState>,
}

impl SyncDashboard {
    /// Creates a new sync dashboard, strictly gating live ANSI/OSC redraws on
    /// `stderr_interactive_ansi(color) && !json && verbosity != Quiet`.
    pub(crate) fn new(total: usize, json: bool, verbosity: Verbosity, color: ColorChoice) -> Self {
        let tty = !json && verbosity != Verbosity::Quiet && stderr_interactive_ansi(color);
        let style = Style::for_stderr(color);
        Self(Arc::new(SyncDashboardInner {
            tty,
            style,
            state: Mutex::new(SyncDashState::new(total, Instant::now(), tty)),
        }))
    }

    /// Starts the 250ms background ticker when interactive TTY mode is active.
    pub(crate) fn start_ticker(&self) -> Option<SyncTickerGuard> {
        if !self.0.tty {
            return None;
        }
        let (tx, rx) = mpsc::channel();
        let inner = Arc::clone(&self.0);
        let handle = thread::spawn(move || {
            while rx.recv_timeout(TICK) == Err(mpsc::RecvTimeoutError::Timeout) {
                if !inner.tick() {
                    break;
                }
            }
        });
        Some(SyncTickerGuard {
            tx: Some(tx),
            handle: Some(handle),
            inner: Arc::clone(&self.0),
        })
    }

    /// Records a repository starting sync and triggers an immediate redraw.
    pub(crate) fn on_started(&self, index: usize, name: &str, sync_type: &str, stage: &str) {
        if !self.0.tty {
            return;
        }
        let now = Instant::now();
        let mut s = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return;
        }
        s.start_repo(
            index,
            name.to_owned(),
            sync_type.to_owned(),
            stage.to_owned(),
            now,
        );
        s.max_rows = term_max_rows();
        let mut err = io::stderr().lock();
        draw_sync_dashboard(&mut err, &mut s, now, self.0.style, term_cols());
    }

    /// Updates an active repository's stage and redraws if it changed.
    pub(crate) fn on_stage(&self, index: usize, stage: &str) {
        if !self.0.tty {
            return;
        }
        let now = Instant::now();
        let mut s = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return;
        }
        if s.update_stage(index, stage) {
            s.max_rows = term_max_rows();
            let mut err = io::stderr().lock();
            draw_sync_dashboard(&mut err, &mut s, now, self.0.style, term_cols());
        }
    }

    /// Records a repository completing sync and updates the dashboard.
    pub(crate) fn on_finished(&self, index: usize, status: RepoSyncStatus) {
        if !self.0.tty {
            return;
        }
        let now = Instant::now();
        let mut s = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return;
        }
        s.finish_repo(index, status);
        s.max_rows = term_max_rows();
        let mut err = io::stderr().lock();
        draw_sync_dashboard(&mut err, &mut s, now, self.0.style, term_cols());
    }

    /// Records a global `postsync.d/*` hook starting and triggers a live redraw.
    pub(crate) fn on_global_hook_started(&self, label: &str) {
        if !self.0.tty {
            return;
        }
        let now = Instant::now();
        let mut s = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return;
        }
        s.set_global_hook(Some(label.to_owned()), now);
        s.max_rows = term_max_rows();
        let mut err = io::stderr().lock();
        draw_sync_dashboard(&mut err, &mut s, now, self.0.style, term_cols());
    }

    /// Clears the active global `postsync.d/*` hook indicator and redraws.
    pub(crate) fn on_global_hook_finished(&self) {
        if !self.0.tty {
            return;
        }
        let now = Instant::now();
        let mut s = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return;
        }
        s.set_global_hook(None, now);
        s.max_rows = term_max_rows();
        let mut err = io::stderr().lock();
        draw_sync_dashboard(&mut err, &mut s, now, self.0.style, term_cols());
    }

    /// Permanently closes and erases the live dashboard (safe to call repeatedly).
    pub(crate) fn close(&self) {
        self.0.close();
    }
}

impl SyncDashboardInner {
    fn tick(&self) -> bool {
        if !self.tty {
            return false;
        }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return false;
        }
        s.max_rows = term_max_rows();
        let mut err = io::stderr().lock();
        draw_sync_dashboard(&mut err, &mut s, Instant::now(), self.style, term_cols());
        true
    }

    fn close(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.closed = true;
        if self.tty {
            let mut err = io::stderr().lock();
            clear_sync_dashboard(&mut err, &mut s);
        }
    }
}

impl Drop for SyncDashboardInner {
    fn drop(&mut self) {
        self.close();
    }
}

/// RAII guard for the 250ms live dashboard ticker thread.
#[derive(Debug)]
pub(crate) struct SyncTickerGuard {
    tx: Option<mpsc::Sender<()>>,
    handle: Option<thread::JoinHandle<()>>,
    inner: Arc<SyncDashboardInner>,
}

impl Drop for SyncTickerGuard {
    fn drop(&mut self) {
        self.inner.close();
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Informational verbose notes rendered only under `-v`, kept strictly
/// separate from [`SyncReport::warnings`] so they never print with `!!!` or
/// pollute `--json` warnings.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct SyncVerboseNotes {
    /// Per-repository notes (e.g. `repo.postsync.d` output, shallow-prune
    /// stats), indexed parallel to `SyncReport::repos`.
    pub(crate) per_repo: Vec<Vec<String>>,
    /// Global notes (e.g. `postsync.d` output), rendered cleanly after the
    /// repository lines under `-v`.
    pub(crate) global: Vec<String>,
    /// True when an updated run created the initial repository snapshot baseline
    /// with no prior cached baseline to diff against.
    pub(crate) baseline_created: bool,
}

/// Formats the final human-readable sync summary (selection-ordered per-repo
/// lines + totals; minimal on `-q`, detailed on `-v`, zero `\x1b` when
/// `style` has color disabled).
pub(crate) fn format_sync_summary(
    report: &SyncReport,
    notes: &SyncVerboseNotes,
    verbosity: Verbosity,
    style: Style,
) -> String {
    let mut lines = Vec::new();
    let pfx = style.paint("32;1", ">>>");
    let warn_pfx = style.paint("33;1", "!!!");

    for w in &report.warnings {
        if verbosity != Verbosity::Quiet {
            lines.push(format!("{warn_pfx} {w}"));
        }
    }

    for (idx, repo) in report.repos.iter().enumerate() {
        let is_failed = repo.status == RepoSyncStatus::Failed;
        if verbosity == Verbosity::Quiet && !is_failed {
            continue;
        }
        lines.push(format_repo_line(repo, &pfx, style));
        if verbosity == Verbosity::Verbose {
            if let Some(uri) = &repo.sync_uri {
                lines.push(format!(
                    "    {} {} -> {}",
                    style.paint("2", "uri:"),
                    uri,
                    repo.location.display()
                ));
            } else {
                lines.push(format!(
                    "    {} {}",
                    style.paint("2", "path:"),
                    repo.location.display()
                ));
            }
            if let Some(repo_notes) = notes.per_repo.get(idx) {
                for note in repo_notes {
                    push_verbose_note(&mut lines, "    ", "note:", note, style);
                }
            }
        }
        for w in &repo.warnings {
            if verbosity != Verbosity::Quiet || is_failed {
                lines.push(format!("    {warn_pfx} {w}"));
            }
        }
    }

    if verbosity == Verbosity::Verbose {
        for note in &notes.global {
            push_verbose_note(&mut lines, "  ", "info:", note, style);
        }
    }

    lines.push(format_totals_line(report, style));
    if verbosity != Verbosity::Quiet {
        if let Some(diff) = &report.diff {
            if let Some(rendered) = format_sync_diff(diff, verbosity, style) {
                lines.push(String::new());
                lines.push(rendered);
            }
        } else if notes.baseline_created {
            lines.push(style.paint(
                "2",
                "  (initial snapshot cached; future syncs will show package changes)",
            ));
        }
    }
    lines.join("\n")
}

fn push_verbose_note(lines: &mut Vec<String>, indent: &str, label: &str, note: &str, style: Style) {
    let mut note_lines = note.lines();
    if let Some(first) = note_lines.next() {
        lines.push(format!("{indent}{} {first}", style.paint("2", label)));
        let cont_indent = format!("{indent}{}", " ".repeat(label.len() + 1));
        for cont in note_lines {
            lines.push(format!("{cont_indent}{cont}"));
        }
    }
}

fn format_repo_line(repo: &RepoSyncResult, pfx: &str, style: Style) -> String {
    let (tag, code) = match repo.status {
        RepoSyncStatus::Updated => ("updated", "32;1"),
        RepoSyncStatus::UpToDate => ("up-to-date", "2"),
        RepoSyncStatus::Skipped => ("skipped", "33"),
        RepoSyncStatus::DryRun => ("dry-run", "36;1"),
        RepoSyncStatus::Failed => ("FAILED", "31;1"),
    };
    let pad = " ".repeat(10usize.saturating_sub(tag.len()));
    let kind = repo.sync_type.as_deref().unwrap_or("none");
    let mut line = format!(
        "{pfx} {}{pad} {} {}",
        style.paint(code, tag),
        style.paint(
            if repo.status == RepoSyncStatus::Failed {
                "31;1"
            } else {
                "1"
            },
            &repo.repo
        ),
        style.paint("2", &format!("({kind})")),
    );
    if let Some(msg) = &repo.message {
        line.push_str(&format!("  {msg}"));
    }
    if repo.status != RepoSyncStatus::DryRun {
        line.push_str(&format!(
            "  {}",
            style.paint("2", &format!("({})", format_ms(repo.elapsed_ms)))
        ));
    }
    line
}

fn format_totals_line(report: &SyncReport, style: Style) -> String {
    let mut updated = 0usize;
    let mut up_to_date = 0usize;
    let mut skipped = 0usize;
    let mut dry_run = 0usize;
    let mut failed = 0usize;
    for r in &report.repos {
        match r.status {
            RepoSyncStatus::Updated => updated += 1,
            RepoSyncStatus::UpToDate => up_to_date += 1,
            RepoSyncStatus::Skipped => skipped += 1,
            RepoSyncStatus::DryRun => dry_run += 1,
            RepoSyncStatus::Failed => failed += 1,
        }
    }
    let mut parts = Vec::new();
    if updated > 0 {
        parts.push(style.paint("32;1", &format!("{updated} updated")));
    }
    if up_to_date > 0 {
        parts.push(format!("{up_to_date} up-to-date"));
    }
    if dry_run > 0 {
        parts.push(style.paint("36;1", &format!("{dry_run} planned")));
    }
    if skipped > 0 {
        parts.push(style.paint("33", &format!("{skipped} skipped")));
    }
    if failed > 0 {
        parts.push(style.paint("31;1", &format!("{failed} failed")));
    }
    let detail = if parts.is_empty() {
        "nothing to do".to_owned()
    } else {
        parts.join(", ")
    };
    let noun = if report.repos.len() == 1 {
        "repo"
    } else {
        "repos"
    };
    format!(
        "{} {} {noun}: {detail} {}",
        style.paint("1", "mortis sync:"),
        report.repos.len(),
        style.paint("2", &format!("({})", format_ms(report.elapsed_ms)))
    )
}

/// Writes `report` as a single valid JSON document to `out`.
pub(crate) fn write_sync_json(out: &mut impl Write, report: &SyncReport) -> Result<(), String> {
    let text = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
    writeln!(out, "{text}").map_err(|e| format!("writing sync JSON report: {e}"))
}

/// Writes the human-readable summary to `out`.
pub(crate) fn write_sync_human(
    out: &mut impl Write,
    report: &SyncReport,
    notes: &SyncVerboseNotes,
    verbosity: Verbosity,
    style: Style,
) -> Result<(), String> {
    let text = format_sync_summary(report, notes, verbosity, style);
    writeln!(out, "{text}").map_err(|e| format!("writing sync summary: {e}"))
}

fn format_ms(ms: u64) -> String {
    if ms >= 60_000 {
        let secs = ms / 1000;
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    }
}
