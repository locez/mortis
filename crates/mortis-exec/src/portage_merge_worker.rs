//! Persistent embedded Python merge worker process, stderr ring buffer,
//! system Python resolution, and JSON RPC response/crash decoding.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use mortis_plan::{ElogEntry, PreservedLib};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

use super::PortageMergeConfig;
use crate::portage_runner::FAILURE_LOG_TAIL_LINES;
use crate::safe_fs::{is_executable_file, is_root_slash};
use crate::seam::ExecError;

/// Ambient Python environment variables scrubbed before spawning Gentoo
/// Python tools (`ebuild`) and the embedded `merge_helper.py` daemon (`E1-02`/`E3-02`).
pub(crate) const PYTHON_ENV_SCRUB: &[&str] = &[
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "PYTHONWARNINGS",
    "PYTHONIOENCODING",
    "PYTHONVERBOSE",
    "PYTHONPROFILEIMPORTTIME",
    "PYTHONDEVMODE",
    "PYTHONBREAKPOINT",
];

/// Embedded Portage 3.0.83 merge helper script (supports single-shot & `daemon`).
pub(super) const MERGE_HELPER_PY: &str = include_str!("merge_helper.py");

/// Maximum trailing child `stderr` lines retained per request in the ring buffer.
const STDERR_RING_CAP: usize = 200;

/// Grace period waiting for the daemon to exit cleanly after `{"cmd":"quit"}`.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Resolves the system Python 3 interpreter carrying `portage`, checking
/// `${EPREFIX}/usr/bin/python3`, `/usr/bin/python3`, and `PATH` (skipping empty
/// segments and any active `VIRTUAL_ENV/bin`) (`E1-02`).
pub(crate) fn resolve_system_python(eprefix: &str) -> PathBuf {
    let path_env = std::env::var_os("PATH");
    let virtual_env = std::env::var_os("VIRTUAL_ENV");
    resolve_system_python_with(
        eprefix,
        path_env.as_deref(),
        virtual_env.as_deref(),
        Path::new("/usr/bin/python3"),
    )
}

pub(super) fn resolve_system_python_with(
    eprefix: &str,
    path_env: Option<&OsStr>,
    virtual_env: Option<&OsStr>,
    default_usr_bin: &Path,
) -> PathBuf {
    let ep = eprefix.trim().trim_matches('/');
    if !ep.is_empty() {
        let prefixed = PathBuf::from(format!("/{ep}/usr/bin/python3"));
        if is_executable_file(&prefixed) {
            return prefixed;
        }
    }
    if is_executable_file(default_usr_bin) {
        return default_usr_bin.to_path_buf();
    }
    let venv_bin = virtual_env
        .filter(|v| !v.is_empty())
        .map(|v| PathBuf::from(v).join("bin"));
    let venv_bin_canon = venv_bin.as_deref().and_then(|p| fs::canonicalize(p).ok());
    if let Some(path_var) = path_env {
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            if venv_bin.as_deref() == Some(dir.as_path())
                || venv_bin_canon
                    .as_deref()
                    .is_some_and(|vc| fs::canonicalize(&dir).ok().as_deref() == Some(vc))
            {
                continue;
            }
            let cand = dir.join("python3");
            if is_executable_file(&cand) {
                return cand;
            }
        }
    }
    PathBuf::from("python3")
}

#[derive(Default)]
struct StderrRing {
    lines: VecDeque<String>,
    seq: u64,
}

impl StderrRing {
    fn push(&mut self, line: String) {
        if self.lines.len() >= STDERR_RING_CAP {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
        self.seq = self.seq.wrapping_add(1);
    }

    fn clear(&mut self) {
        self.lines.clear();
    }

    fn tail(&self, max_lines: usize) -> String {
        if max_lines == 0 || self.lines.is_empty() {
            return String::new();
        }
        let skip = self.lines.len().saturating_sub(max_lines);
        let mut out = String::new();
        for (idx, line) in self.lines.iter().skip(skip).enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(line);
        }
        out
    }
}

pub(super) struct MergeWorker {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr_buf: Arc<StdMutex<StderrRing>>,
    stderr_task: JoinHandle<()>,
}

impl std::fmt::Debug for MergeWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MergeWorker")
            .field("pid", &self.child.id())
            .finish()
    }
}

impl Drop for MergeWorker {
    fn drop(&mut self) {
        // Closing stdin signals EOF to an idle daemon; `kill_on_drop(true)`
        // ensures no orphan child process survives drop.
        let _ = self.stdin.take();
        self.stderr_task.abort();
    }
}

impl MergeWorker {
    pub(super) fn spawn(
        config: &PortageMergeConfig,
        subcommand: &str,
        cpv_label: &str,
    ) -> Result<Self, ExecError> {
        let python_bin = if config.python_bin == Path::new("python3") {
            resolve_system_python(&config.eprefix)
        } else {
            config.python_bin.clone()
        };
        let eff_config_root = if config.config_root.as_os_str().is_empty() {
            Path::new("/")
        } else {
            config.config_root.as_path()
        };
        let eff_root = if config.root.as_os_str().is_empty() {
            Path::new("/")
        } else {
            config.root.as_path()
        };

        let mut cmd = Command::new(&python_bin);
        cmd.args(["-I", "-X", "utf8", "-c", MERGE_HELPER_PY, "daemon"])
            .current_dir("/")
            .env("PORTAGE_CONFIGROOT", eff_config_root)
            .env("ROOT", eff_root)
            .env("EPREFIX", &config.eprefix)
            .env("PYTHONNOUSERSITE", "1")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Isolate daemon into its own process group so terminal Ctrl-C
            // (SIGINT) cannot interrupt dblink.merge/unmerge mid-transaction.
            .process_group(0)
            .kill_on_drop(true);
        for key in PYTHON_ENV_SCRUB {
            cmd.env_remove(key);
        }
        if is_root_slash(eff_root) {
            cmd.env("SYSROOT", "/");
        }

        let mut child = {
            let mut attempt = 0u8;
            loop {
                match cmd.spawn() {
                    Ok(child) => break child,
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && attempt < 4 => {
                        attempt += 1;
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(e) => {
                        return Err(ExecError::Merge {
                            cpv: cpv_label.to_owned(),
                            message: format!(
                                "failed to spawn {} daemon for {subcommand}: {e}",
                                config.python_bin.display()
                            ),
                        });
                    }
                }
            }
        };

        let stdin = child.stdin.take().ok_or_else(|| ExecError::Merge {
            cpv: cpv_label.to_owned(),
            message: "merge daemon missing stdin pipe".to_owned(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| ExecError::Merge {
            cpv: cpv_label.to_owned(),
            message: "merge daemon missing stdout pipe".to_owned(),
        })?;
        let stderr = child.stderr.take().ok_or_else(|| ExecError::Merge {
            cpv: cpv_label.to_owned(),
            message: "merge daemon missing stderr pipe".to_owned(),
        })?;

        let stderr_buf = Arc::new(StdMutex::new(StderrRing::default()));
        let bg_buf = Arc::clone(&stderr_buf);
        let stderr_task = tokio::spawn(async move {
            let mut reader = BufReader::new(stderr);
            let mut raw = Vec::new();
            loop {
                raw.clear();
                match reader.read_until(b'\n', &mut raw).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&raw)
                            .trim_end_matches(['\r', '\n'])
                            .to_owned();
                        if let Ok(mut ring) = bg_buf.lock() {
                            ring.push(line);
                        }
                    }
                }
            }
        });

        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            stderr_buf,
            stderr_task,
        })
    }

    pub(super) fn has_exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }

    pub(super) fn clear_stderr(&self) {
        if let Ok(mut ring) = self.stderr_buf.lock() {
            ring.clear();
        }
    }

    fn stderr_seq(&self) -> u64 {
        self.stderr_buf.lock().map(|r| r.seq).unwrap_or(0)
    }

    fn stderr_tail(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|r| r.tail(FAILURE_LOG_TAIL_LINES))
            .unwrap_or_default()
    }

    /// Gives the background stderr drainer a brief window to consume any bytes
    /// already flushed into the OS pipe before formatting a fallback error tail.
    pub(super) async fn settle_stderr_tail(&self) -> String {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
        let mut last_seq = self.stderr_seq();
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let cur_seq = self.stderr_seq();
            if cur_seq == last_seq {
                break;
            }
            last_seq = cur_seq;
        }
        self.stderr_tail()
    }

    pub(super) async fn send_request_line(&mut self, line: &[u8]) -> std::io::Result<()> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "merge daemon stdin already closed",
            ));
        };
        stdin.write_all(line).await?;
        stdin.flush().await
    }

    pub(super) async fn read_response_line(&mut self) -> std::io::Result<Option<String>> {
        let mut raw = Vec::new();
        let n = self.stdout.read_until(b'\n', &mut raw).await?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
    }

    /// Kills and reaps a timed-out worker, draining trailing stderr.
    pub(super) async fn kill_and_reap(mut self) -> String {
        let _ = self.stdin.take();
        let _ = self.child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
        let _ = tokio::time::timeout(Duration::from_secs(1), &mut self.stderr_task).await;
        self.stderr_tail()
    }

    /// Reaps a dead/crashed worker and awaits full stderr drain for diagnostics.
    pub(super) async fn reap_crashed(mut self) -> (Option<i32>, String) {
        let _ = self.stdin.take();
        let code = match tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await {
            Ok(Ok(st)) => st.code(),
            Ok(Err(_)) => None,
            Err(_) => {
                let _ = self.child.kill().await;
                let _ = self.child.wait().await;
                None
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.stderr_task).await;
        let tail = self.stderr_tail();
        (code, tail)
    }

    /// Sends `{"cmd":"quit"}` and cleanly reaps the daemon process.
    pub(super) async fn shutdown(mut self) {
        let _ = self.send_request_line(b"{\"cmd\":\"quit\"}\n").await;
        let _ = self.stdin.take();
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), &mut self.stderr_task).await;
    }
}

#[derive(Debug, Default)]
pub(super) struct HelperResponse {
    pub(super) notices: Vec<String>,
    pub(super) elogs: Vec<ElogEntry>,
    pub(super) protected_files: Vec<String>,
    pub(super) preserved_libs: Vec<PreservedLib>,
    pub(super) world_notices: Vec<String>,
    pub(super) recorded_world: Vec<String>,
    pub(super) deselected_world: Vec<String>,
    pub(super) eroot: Option<PathBuf>,
    pub(super) noinfo: bool,
    pub(super) infopath: Option<String>,
    pub(super) infodir: Option<String>,
}

fn parse_string_vec(val: &serde_json::Value, key: &str) -> Vec<String> {
    val.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_dedup_string_vec(val: &serde_json::Value, key: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
        for item in arr.iter().filter_map(|v| v.as_str()) {
            let trimmed = item.trim();
            if !trimmed.is_empty() && seen.insert(trimmed) {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

pub(super) fn parse_helper_response(parsed: &serde_json::Value) -> HelperResponse {
    let elogs = parsed
        .get("elogs")
        .and_then(|v| serde_json::from_value::<Vec<ElogEntry>>(v.clone()).ok())
        .unwrap_or_default();
    let preserved_libs = parsed
        .get("preserved_libs")
        .and_then(|v| serde_json::from_value::<Vec<PreservedLib>>(v.clone()).ok())
        .unwrap_or_default();
    HelperResponse {
        notices: parse_string_vec(parsed, "notices"),
        elogs,
        protected_files: parse_string_vec(parsed, "protected_files"),
        preserved_libs,
        world_notices: parse_string_vec(parsed, "world_notices"),
        recorded_world: parse_dedup_string_vec(parsed, "recorded_world"),
        deselected_world: parse_dedup_string_vec(parsed, "deselected_world"),
        eroot: parsed
            .get("eroot")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from),
        noinfo: parsed
            .get("noinfo")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        infopath: parsed
            .get("infopath")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        infodir: parsed
            .get("infodir")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    }
}

pub(super) fn format_crash_error(
    subcommand: &str,
    cpv_label: &str,
    code: Option<i32>,
    tail: &str,
    io_detail: Option<&str>,
) -> ExecError {
    let header = match (code, io_detail) {
        (Some(c), _) => format!("merge_helper {subcommand} exited unexpectedly (status {c})"),
        (None, Some(detail)) => {
            format!("merge_helper {subcommand} terminated unexpectedly ({detail})")
        }
        (None, None) => format!("merge_helper {subcommand} terminated unexpectedly (EOF)"),
    };
    let message = if tail.is_empty() {
        header
    } else {
        format!("{header}:\n{tail}")
    };
    ExecError::Merge {
        cpv: cpv_label.to_owned(),
        message,
    }
}
