//! Build log utilities for [`crate::portage_runner`]: live Portage phase-banner
//! polling ([`crate::ExecEvent::BuildPhase`]), failure phase & headline
//! extraction, and bounded log tailing.

use std::borrow::Cow;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mortis_store::sys::safe_fs::open_regular_nofollow;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::seam::{BuildPhaseKind, BuildRuntimeHandle, ExecEvent, ExecEventSink};

/// Number of trailing log lines scanned for failure headlines and daemon stderr tails.
pub const FAILURE_LOG_TAIL_LINES: usize = 40;

/// Poll interval for watching Portage phase banners in an active build log.
const PHASE_POLL_INTERVAL: Duration = Duration::from_millis(300);

/// Maximum character length for extracted failure headlines.
const MAX_HEADLINE_CHARS: usize = 200;

/// Upper bound on an unterminated single line buffered by the phase watcher.
const MAX_PENDING_LINE_BYTES: usize = 64 * 1024;

/// Maximum trailing bytes read from EOF when extracting log tails/headlines (`O-02`).
const MAX_TAIL_READ_BYTES: u64 = 256 * 1024;

/// Chunk size for streaming phase-banner scans across arbitrarily large logs (`O-02`).
const PHASE_SCAN_CHUNK_BYTES: usize = 64 * 1024;

/// RAII guard ensuring the background phase-watcher task is always aborted if
/// the build future is cancelled/dropped, and cleanly aborted + joined on
/// normal completion.
pub(crate) struct PhaseWatcherGuard {
    handle: Option<JoinHandle<()>>,
}

impl PhaseWatcherGuard {
    pub(crate) fn spawn(
        cpv: String,
        log_path: PathBuf,
        sink: Option<Arc<dyn ExecEventSink>>,
        runtime: Option<Arc<BuildRuntimeHandle>>,
    ) -> Self {
        let handle = tokio::spawn(watch_build_phases(
            cpv,
            log_path,
            sink,
            runtime,
            PHASE_POLL_INTERVAL,
        ));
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

/// Polls `log_path` incrementally for Portage phase banners, updating `runtime`
/// unconditionally and emitting [`ExecEvent::BuildPhase`] when `sink` is set.
async fn watch_build_phases(
    cpv: String,
    log_path: PathBuf,
    sink: Option<Arc<dyn ExecEventSink>>,
    runtime: Option<Arc<BuildRuntimeHandle>>,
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
        let Ok(mut file) = tokio::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&log_path)
            .await
        else {
            continue;
        };
        if !file.metadata().await.is_ok_and(|m| m.file_type().is_file()) {
            continue;
        }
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
                            if let Some(rt) = &runtime {
                                rt.set_phase(BuildPhaseKind::from_phase_name(phase));
                            }
                            if let Some(s) = &sink {
                                s.event(&ExecEvent::BuildPhase { cpv: &cpv, phase });
                            }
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

/// Extracts `(detected_phase, concise_headline)` from a failed build log using
/// bounded chunked streaming for phase banners and a bounded EOF seek for the
/// trailing headline (never loading multi-hundred-MiB logs into memory, and
/// decoding invalid UTF-8 bytes lossily).
pub(crate) fn extract_failure_details(
    log_path: &Path,
    phase_tag: &str,
) -> (Option<String>, Option<String>) {
    let Ok(mut file) = open_log_for_read(log_path) else {
        let fallback_phase = (phase_tag == "pretend").then(|| "pretend".to_owned());
        return (fallback_phase, None);
    };
    let last_phase = scan_last_phase_streaming(&mut file);
    let tail_text = read_bounded_tail_from_file(&mut file, MAX_TAIL_READ_BYTES).unwrap_or_default();
    let phase = last_phase
        .map(str::to_owned)
        .or_else(|| (phase_tag == "pretend").then(|| "pretend".to_owned()));
    let tail = tail_str(&tail_text, FAILURE_LOG_TAIL_LINES);
    let headline = extract_headline(&tail).map(truncate_headline);
    (phase, headline)
}

fn open_log_for_read(path: &Path) -> io::Result<File> {
    open_regular_nofollow(path)
}

fn scan_last_phase_streaming(file: &mut File) -> Option<&'static str> {
    let _ = file.seek(SeekFrom::Start(0));
    let mut chunk = vec![0u8; PHASE_SCAN_CHUNK_BYTES];
    let mut pending: Vec<u8> = Vec::new();
    let mut last_phase: Option<&'static str> = None;
    let mut inspect_line = |raw: &[u8]| {
        let trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
        let line = String::from_utf8_lossy(trimmed);
        if let Some(p) = detect_phase_banner(&line).or_else(|| detect_error_phase(&line)) {
            last_phase = Some(p);
        }
    };
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                pending.extend_from_slice(&chunk[..n]);
                let mut start = 0usize;
                while let Some(rel_nl) = pending[start..].iter().position(|&b| b == b'\n') {
                    let end = start + rel_nl;
                    inspect_line(&pending[start..end]);
                    start = end + 1;
                }
                if start > 0 {
                    pending.drain(..start);
                } else if pending.len() > MAX_PENDING_LINE_BYTES {
                    pending.clear();
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if !pending.is_empty() {
        inspect_line(&pending);
    }
    last_phase
}

fn read_bounded_tail_from_file(file: &mut File, max_bytes: u64) -> io::Result<String> {
    let len = file.metadata()?.len();
    let truncated = len > max_bytes;
    let read_len = len.min(max_bytes);
    if truncated {
        file.seek(SeekFrom::End(-(read_len as i64)))?;
    } else {
        file.seek(SeekFrom::Start(0))?;
    }
    let mut buf = Vec::with_capacity(read_len as usize);
    file.take(read_len).read_to_end(&mut buf)?;
    let slice = if truncated
        && let Some(first_nl) = buf.iter().position(|&b| b == b'\n')
        && first_nl + 1 < buf.len()
    {
        &buf[first_nl + 1..]
    } else {
        buf.as_slice()
    };
    Ok(String::from_utf8_lossy(slice).into_owned())
}

#[cfg(test)]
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

/// Reads the last `max_lines` lines from a build log file using a bounded EOF
/// seek (last 256 KiB) and lossy UTF-8 decoding.
pub fn read_log_tail(path: &Path, max_lines: usize) -> String {
    if max_lines == 0 {
        return String::new();
    }
    let Ok(mut file) = open_log_for_read(path) else {
        return String::new();
    };
    let Ok(text) = read_bounded_tail_from_file(&mut file, MAX_TAIL_READ_BYTES) else {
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
    if let Ok(mut f) = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        && f.metadata().is_ok_and(|m| m.file_type().is_file())
    {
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

    #[test]
    fn o02_bounded_seek_and_streaming_scan_handle_large_non_utf8_logs() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("mortis-buildlog-o02-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("huge.log");

        // Phase banner at byte 0 (> 300 KiB before EOF) + raw non-UTF-8 bytes in
        // body AND tail + concrete fatal error in last lines.
        let mut raw = Vec::new();
        raw.extend_from_slice(b">>> Unpacking source...\n>>> Compiling source in /work ...\n");
        let pad_line = b"noise-line-\xff\xfe-0123456789abcdef0123456789abcdef\n";
        for _ in 0..7000 {
            raw.extend_from_slice(pad_line);
        }
        assert!(
            raw.len() as u64 > MAX_TAIL_READ_BYTES,
            "test log must exceed 256 KiB EOF seek window"
        );
        raw.extend_from_slice(b"bad-bytes-\x80\xff-in-tail\n");
        raw.extend_from_slice(b"src/foo.c:42: fatal error: missing_hdr.h: No such file\n");
        raw.extend_from_slice(b" * ERROR: app-misc/demo-1.0 failed (compile phase):\n");
        raw.extend_from_slice(b" *   emake failed\n");
        std::fs::write(&log_path, &raw).unwrap();

        let (phase, headline) = extract_failure_details(&log_path, "build");
        assert_eq!(phase.as_deref(), Some("compile"));
        assert_eq!(
            headline.as_deref(),
            Some("src/foo.c:42: fatal error: missing_hdr.h: No such file")
        );

        let tail = read_log_tail(&log_path, 4);
        let tail_lines: Vec<&str> = tail.lines().collect();
        assert_eq!(tail_lines.len(), 4);
        assert!(tail_lines[0].contains("bad-bytes-"));
        assert!(tail_lines[0].contains('\u{FFFD}'));
        assert_eq!(
            tail_lines[1],
            "src/foo.c:42: fatal error: missing_hdr.h: No such file"
        );

        // Also test a log where the ONLY phase banner is > 256 KiB before EOF (no ERROR phase line).
        let banner_only = dir.join("early-banner.log");
        let mut raw2 = Vec::new();
        raw2.extend_from_slice(b">>> Configuring source in /work ...\n");
        for _ in 0..7000 {
            raw2.extend_from_slice(pad_line);
        }
        raw2.extend_from_slice(b"configure: error: missing libfoo\n");
        std::fs::write(&banner_only, &raw2).unwrap();
        let (phase2, headline2) = extract_failure_details(&banner_only, "build");
        assert_eq!(phase2.as_deref(), Some("configure"));
        assert_eq!(
            headline2.as_deref(),
            Some("configure: error: missing libfoo")
        );

        // `append_log_note` must refuse to follow symlinks.
        let target = dir.join("victim.log");
        std::fs::write(&target, "SAFE\n").unwrap();
        let link = dir.join("link.log");
        symlink(&target, &link).unwrap();
        append_log_note(&link, "SHOULD NOT APPEND");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "SAFE\n");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec13_watch_build_phases_and_readers_refuse_fifos_and_symlinks() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        use std::sync::Mutex;

        struct Collector(Mutex<Vec<String>>);
        impl ExecEventSink for Collector {
            fn event(&self, event: &ExecEvent<'_>) {
                if let ExecEvent::BuildPhase { phase, .. } = event {
                    self.0.lock().unwrap().push((*phase).to_owned());
                }
            }
        }

        let dir =
            std::env::temp_dir().join(format!("mortis-buildlog-sec13-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Readerless FIFO must NOT stall `watch_build_phases`, `extract_failure_details`, or `read_log_tail`.
        let fifo = dir.join("build.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        #[allow(unsafe_code)]
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0);

        assert_eq!(extract_failure_details(&fifo, "build"), (None, None));
        assert_eq!(read_log_tail(&fifo, 10), "");

        // 2. Symlink to a real log containing phase banners must NOT be followed.
        let real_log = dir.join("real.log");
        std::fs::write(&real_log, ">>> Compiling source in /work ...\n").unwrap();
        let sym_log = dir.join("build.sym");
        symlink(&real_log, &sym_log).unwrap();

        assert_eq!(extract_failure_details(&sym_log, "build"), (None, None));
        assert_eq!(read_log_tail(&sym_log, 10), "");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            for candidate in [&fifo, &sym_log] {
                let collector = Arc::new(Collector(Mutex::new(Vec::new())));
                let handle = tokio::spawn(watch_build_phases(
                    "app-misc/demo-1.0".to_owned(),
                    candidate.clone(),
                    Some(Arc::clone(&collector) as Arc<dyn ExecEventSink>),
                    None,
                    Duration::from_millis(15),
                ));
                tokio::time::sleep(Duration::from_millis(65)).await;
                handle.abort();
                let _ = tokio::time::timeout(Duration::from_millis(500), handle)
                    .await
                    .expect("SEC-13: watcher must not block a Tokio worker thread on FIFO/symlink");
                assert!(
                    collector.0.lock().unwrap().is_empty(),
                    "SEC-13: watcher must not emit phases from {}",
                    candidate.display()
                );
            }
        });

        let _ = std::fs::remove_dir_all(&dir);
    }
}
