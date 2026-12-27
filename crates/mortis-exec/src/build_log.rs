//! Build log utilities for [`crate::portage_runner`]: live Portage phase-banner
//! polling ([`crate::ExecEvent::BuildPhase`]), failure phase & headline
//! extraction, and bounded log tailing.

use std::borrow::Cow;
use std::fs;
use std::io::{SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::seam::{ExecEvent, ExecEventSink};

/// Number of trailing log lines scanned for failure headlines and daemon stderr tails.
pub const FAILURE_LOG_TAIL_LINES: usize = 40;

/// Poll interval for watching Portage phase banners in an active build log.
const PHASE_POLL_INTERVAL: Duration = Duration::from_millis(300);

/// Maximum character length for extracted failure headlines.
const MAX_HEADLINE_CHARS: usize = 200;

/// Upper bound on an unterminated single line buffered by the phase watcher.
const MAX_PENDING_LINE_BYTES: usize = 64 * 1024;

/// RAII guard ensuring the background phase-watcher task is always aborted if
/// the build future is cancelled/dropped, and cleanly aborted + joined on
/// normal completion.
pub(crate) struct PhaseWatcherGuard {
    handle: Option<JoinHandle<()>>,
}

impl PhaseWatcherGuard {
    pub(crate) fn spawn(cpv: String, log_path: PathBuf, sink: Arc<dyn ExecEventSink>) -> Self {
        let handle = tokio::spawn(watch_build_phases(cpv, log_path, sink, PHASE_POLL_INTERVAL));
        Self {
            handle: Some(handle),
        }
    }

    pub(crate) async fn stop(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for PhaseWatcherGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Polls `log_path` incrementally for Portage phase banners and emits
/// [`ExecEvent::BuildPhase`] strictly on phase transitions.
async fn watch_build_phases(
    cpv: String,
    log_path: PathBuf,
    sink: Arc<dyn ExecEventSink>,
    poll_interval: Duration,
) {
    let mut ticker =
        tokio::time::interval_at(tokio::time::Instant::now() + poll_interval, poll_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut offset = 0u64;
    let mut pending: Vec<u8> = Vec::new();
    let mut last_phase: Option<&'static str> = None;
    let mut chunk = [0u8; 8192];

    loop {
        ticker.tick().await;
        let Ok(mut file) = tokio::fs::File::open(&log_path).await else {
            continue;
        };
        if file.seek(SeekFrom::Start(offset)).await.is_err() {
            continue;
        }
        loop {
            match file.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    offset = offset.saturating_add(n as u64);
                    pending.extend_from_slice(&chunk[..n]);
                    let mut start = 0usize;
                    while let Some(rel_nl) = pending[start..].iter().position(|&b| b == b'\n') {
                        let end = start + rel_nl;
                        let line = String::from_utf8_lossy(&pending[start..end]);
                        if let Some(phase) = detect_phase_banner(&line)
                            && last_phase != Some(phase)
                        {
                            last_phase = Some(phase);
                            sink.event(&ExecEvent::BuildPhase { cpv: &cpv, phase });
                        }
                        start = end + 1;
                    }
                    if start > 0 {
                        pending.drain(..start);
                    } else if pending.len() > MAX_PENDING_LINE_BYTES {
                        pending.clear();
                    }
                }
            }
        }
    }
}

/// Strips ANSI CSI escape sequences (zero-alloc fast path when no ESC byte).
fn strip_ansi(s: &str) -> Cow<'_, str> {
    if !s.contains('\x1b') {
        return Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != 0x1b {
                i += 1;
            }
            out.push_str(&s[start..i]);
        }
    }
    Cow::Owned(out)
}

/// Detects a Portage phase banner line (`>>> Unpacking`, `>>> Preparing`,
/// `>>> Configuring`, `>>> Compiling`, `>>> Test phase`, `>>> Install`).
pub(crate) fn detect_phase_banner(line: &str) -> Option<&'static str> {
    let clean = strip_ansi(line);
    let rest = clean.trim_start().strip_prefix(">>> ")?;
    if rest.starts_with("Unpacking") {
        Some("unpack")
    } else if rest.starts_with("Preparing") {
        Some("prepare")
    } else if rest.starts_with("Configuring") {
        Some("configure")
    } else if rest.starts_with("Compiling") {
        Some("compile")
    } else if rest.starts_with("Test phase")
        && !rest.starts_with("Test phase [not enabled]")
        && !rest.starts_with("Test phase [disabled")
    {
        Some("test")
    } else if rest.starts_with("Install") {
        Some("install")
    } else if rest.starts_with("Packaging") || rest.starts_with("Building binary") {
        Some("package")
    } else {
        None
    }
}

/// Detects the failing phase from Portage's `* ERROR: ... failed (<phase> phase):` banner.
fn detect_error_phase(line: &str) -> Option<&'static str> {
    let clean = strip_ansi(line);
    let (_, after) = clean.split_once(" failed (")?;
    let (phase, _) = after.split_once(" phase):")?;
    match phase.trim() {
        "pretend" => Some("pretend"),
        "setup" => Some("setup"),
        "unpack" => Some("unpack"),
        "prepare" => Some("prepare"),
        "configure" => Some("configure"),
        "compile" => Some("compile"),
        "test" => Some("test"),
        "install" => Some("install"),
        "package" => Some("package"),
        _ => None,
    }
}

/// Extracts `(detected_phase, concise_headline)` from a failed build log.
pub(crate) fn extract_failure_details(
    log_path: &Path,
    phase_tag: &str,
) -> (Option<String>, Option<String>) {
    let Ok(text) = fs::read_to_string(log_path) else {
        let fallback_phase = (phase_tag == "pretend").then(|| "pretend".to_owned());
        return (fallback_phase, None);
    };
    extract_failure_details_from_str(&text, phase_tag)
}

fn extract_failure_details_from_str(
    text: &str,
    phase_tag: &str,
) -> (Option<String>, Option<String>) {
    let mut last_phase: Option<&'static str> = None;
    for line in text.lines() {
        if let Some(p) = detect_phase_banner(line).or_else(|| detect_error_phase(line)) {
            last_phase = Some(p);
        }
    }
    let phase = last_phase
        .map(str::to_owned)
        .or_else(|| (phase_tag == "pretend").then(|| "pretend".to_owned()));

    let tail = tail_str(text, FAILURE_LOG_TAIL_LINES);
    let headline = extract_headline(&tail).map(truncate_headline);
    (phase, headline)
}

fn extract_headline(tail: &str) -> Option<String> {
    let cleaned: Vec<String> = tail
        .lines()
        .map(|l| strip_ansi(l).trim().to_owned())
        .collect();

    // 1. Check Portage's `* ERROR: <cpv> failed (<phase> phase):` + following `* <die msg>`.
    let mut portage_die: Option<String> = None;
    let mut portage_err_line: Option<String> = None;
    for (i, line) in cleaned.iter().enumerate() {
        if let Some(rest) = line.strip_prefix("* ERROR:") {
            portage_err_line = Some(format!("ERROR:{rest}"));
            if let Some(next) = cleaned.get(i + 1)
                && let Some(msg) = next.strip_prefix('*').map(str::trim)
                && !msg.is_empty()
                && !is_portage_boilerplate(msg)
            {
                portage_die = Some(msg.to_owned());
            }
        }
    }

    // 2. Scan backwards for a concrete compiler/linker/build-system/ERROR/die line.
    let mut tool_error: Option<String> = None;
    for line in cleaned.iter().rev() {
        if line.is_empty() || is_portage_boilerplate(line) {
            continue;
        }
        if let Some(rest) = line.strip_prefix('*').map(str::trim)
            && (rest.is_empty()
                || is_portage_boilerplate(rest)
                || rest.starts_with("ERROR:") && rest.contains(" failed ("))
        {
            continue;
        }
        if is_concrete_error_line(line) {
            tool_error = Some(line.clone());
            break;
        }
    }

    if let Some(die_msg) = &portage_die
        && !is_generic_die_message(die_msg)
    {
        return Some(die_msg.clone());
    }
    tool_error.or(portage_die).or(portage_err_line)
}

fn is_portage_boilerplate(s: &str) -> bool {
    let t = s.trim_start_matches('*').trim();
    t.starts_with("If you need support,")
        || t.starts_with("the complete build log")
        || t.starts_with("The complete build log")
        || t.starts_with("The ebuild environment file")
        || t.starts_with("Working directory:")
        || t.starts_with("S: '")
        || t.starts_with("Call stack:")
        || t.starts_with("ebuild.sh, line ")
}

fn is_generic_die_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "emake failed"
            | "die"
            | "(no error message)"
            | "cargo build failed"
            | "meson compile failed"
            | "ninja failed"
            | "configure failed"
            | "econf failed"
    )
}

fn is_concrete_error_line(line: &str) -> bool {
    line.contains("fatal error:")
        || line.contains("error[")
        || line.contains("error:")
        || line.contains("ERROR:")
        || line.contains("CMake Error")
        || line.contains("undefined reference to")
        || line.starts_with("FAILED:")
        || line.contains(" die:")
        || line.starts_with("die:")
}

fn truncate_headline(s: String) -> String {
    if s.chars().count() <= MAX_HEADLINE_CHARS {
        return s;
    }
    let truncated: String = s
        .chars()
        .take(MAX_HEADLINE_CHARS.saturating_sub(3))
        .collect();
    format!("{truncated}...")
}

pub(crate) fn format_build_failure(
    phase: Option<&str>,
    phase_tag: &str,
    exit_code: Option<i32>,
    headline: Option<&str>,
) -> String {
    let prefix = match (phase, exit_code) {
        (Some(ph), Some(code)) => format!("{ph} phase failed (exit {code})"),
        (Some(ph), None) => format!("{ph} phase terminated by signal"),
        (None, Some(code)) => format!("ebuild {phase_tag} exited with status {code}"),
        (None, None) => format!("ebuild {phase_tag} terminated by signal"),
    };
    match headline {
        Some(hl) if !hl.is_empty() => format!("{prefix}: {hl}"),
        _ => prefix,
    }
}

/// Reads the last `max_lines` lines from a build log file.
pub fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(text) = fs::read_to_string(path) else {
        return String::new();
    };
    tail_str(&text, max_lines)
}

fn tail_str(text: &str, max_lines: usize) -> String {
    if max_lines == 0 {
        return String::new();
    }
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let mut out = String::new();
    for (idx, line) in lines[start..].iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    out
}

/// Appends a diagnostic line to a per-package log file (best-effort helper).
pub fn append_log_note(path: &Path, line: &str) {
    if let Ok(mut f) = fs::OpenOptions::new().append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_tail_returns_at_most_40_lines() {
        let body: String = (1..=60).map(|i| format!("line-{i}\n")).collect();
        let tail = tail_str(&body, FAILURE_LOG_TAIL_LINES);
        let lines: Vec<&str> = tail.lines().collect();
        assert_eq!(lines.len(), 40);
        assert_eq!(lines[0], "line-21");
        assert_eq!(lines[39], "line-60");
    }

    #[test]
    fn phase_banner_and_failure_headline_parsers_handle_ansi_and_die_messages() {
        assert_eq!(
            detect_phase_banner("\x1b[32;01m>>>\x1b[0m Unpacking source..."),
            Some("unpack")
        );
        assert_eq!(
            detect_phase_banner(">>> Preparing source in /var/tmp/work ..."),
            Some("prepare")
        );
        assert_eq!(
            detect_phase_banner(">>> Configuring source in /var/tmp/work ..."),
            Some("configure")
        );
        assert_eq!(
            detect_phase_banner(">>> Compiling source in /var/tmp/work ..."),
            Some("compile")
        );
        assert_eq!(
            detect_phase_banner(">>> Test phase: app-misc/demo-1.0"),
            Some("test")
        );
        assert_eq!(
            detect_phase_banner(">>> Test phase [not enabled]: app-misc/demo-1.0"),
            None
        );
        assert_eq!(
            detect_phase_banner(">>> Test phase [disabled because of RESTRICT=test]: a/b-1"),
            None
        );
        assert_eq!(
            detect_phase_banner(">>> Install app-misc/demo-1.0 into /var/tmp/image"),
            Some("install")
        );

        let specific_die = "\
            >>> Preparing source in /work ...\n\
             * ERROR: sys-devel/gcc-14.2.0::gentoo failed (pretend phase):\n\
             *   Not enough free disk space in /var/tmp/portage\n\
             * If you need support, post the output of `emerge --info`.\n";
        let (phase, headline) = extract_failure_details_from_str(specific_die, "pretend");
        assert_eq!(phase.as_deref(), Some("pretend"));
        assert_eq!(
            headline.as_deref(),
            Some("Not enough free disk space in /var/tmp/portage")
        );
    }
}
