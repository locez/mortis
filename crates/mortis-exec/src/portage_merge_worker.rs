//! Persistent embedded Python merge worker process, stderr ring buffer,
//! system Python resolution, and JSON RPC response/crash decoding.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use mortis_plan::{ElogEntry, PreservedLib};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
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
    "PYTHONSAFEPATH",
];

/// Ambient shell, sandbox, Make, and Portage CLI variables scrubbed before
/// spawning Gentoo `ebuild` processes and the embedded `merge_helper.py` daemon.
const PORTAGE_SHELL_SANDBOX_SCRUB: &[&str] = &[
    "SANDBOX_ACTIVE",
    "SANDBOX_ON",
    "PORTAGE_QUIET",
    "EBUILD_DEFAULT_OPTS",
    "BASH_ENV",
    "ENV",
    "IFS",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
    "MAKEFLAGS",
    "GNUMAKEFLAGS",
    "MFLAGS",
];

/// Scrubs ambient Python, shell, sandbox, Make, and `BASH_FUNC_*` variables
/// from `cmd` before spawning Portage subprocesses (`MergeWorker`, `emerge --config` and
/// `PortageBuildRunner`).
pub fn scrub_portage_subprocess_env(cmd: &mut std::process::Command) {
    for key in PYTHON_ENV_SCRUB {
        cmd.env_remove(key);
    }
    for key in PORTAGE_SHELL_SANDBOX_SCRUB {
        cmd.env_remove(key);
    }
    // Never export `PYTHONSAFEPATH=1` (it is inherited into descendant
    // `python3 <script.py>` invocations inside ebuild phases / `doebuild` and
    // strips `sys.path[0]`, breaking sibling-module imports like glibc's
    // `gen-as-const.py -> glibcextract` and mesa's `marshal_generated_c.py ->
    // gl_XML`). Likewise do not force `PYTHONDONTWRITEBYTECODE=1` in the
    // process environment, which would override `make.conf`/`package.env`
    // (Portage profiles set `PYTHONDONTWRITEBYTECODE="1"` in `make.defaults`,
    // and our embedded Python helpers pass `-I -B`). Keep `PYTHONNOUSERSITE=1`
    // to block `$HOME/.local` `.pth`/`usercustomize.py` hijacking of
    // `python-exec2` wrappers (`/usr/bin/ebuild`, `/usr/bin/emerge`).
    cmd.env("PYTHONNOUSERSITE", "1").env_remove("EPYTHON");
    let root = crate::safe_fs::current_euid() == 0;
    for (key, _) in std::env::vars_os() {
        if key.as_bytes().starts_with(b"BASH_FUNC_") || (root && key.as_bytes().starts_with(b"LD_"))
        {
            cmd.env_remove(&key);
        }
    }
}

/// Embedded live Portage merge helper script (supports single-shot & `daemon`).
pub(super) const MERGE_HELPER_PY: &str = include_str!("merge_helper.py");

/// Maximum trailing child `stderr` lines retained per request in the ring buffer.
const STDERR_RING_CAP: usize = 200;

/// Maximum bytes retained for a single child `stderr` line before draining to `\n`.
const MAX_STDERR_LINE_BYTES: usize = 16 * 1024;

/// Maximum bytes accepted for a single JSON-RPC response line on child `stdout`.
pub(super) const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Grace period waiting for the daemon to exit cleanly after `{"cmd":"quit"}`.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded wait for a child process to be reaped after `SIGKILL`.
const POST_KILL_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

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
    find_portage_tool("python3", path_env, virtual_env).unwrap_or_else(|| PathBuf::from("python3"))
}

/// Prefer the Prefix installation. Never fall back to execvp's implicit CWD lookup.
pub fn resolve_emerge() -> std::io::Result<PathBuf> {
    let prefix = std::env::var_os("EPREFIX")
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var_os("PORTAGE_OVERRIDE_EPREFIX"));
    if let Some(prefix) = prefix.as_deref().map(Path::new)
        && prefix.is_absolute()
        && prefix != Path::new("/")
    {
        let candidate = prefix.join("usr/bin/emerge");
        if is_executable_file(&candidate) {
            return Ok(candidate);
        }
    }
    find_portage_tool(
        "emerge",
        std::env::var_os("PATH").as_deref(),
        std::env::var_os("VIRTUAL_ENV").as_deref(),
    )
    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
}

fn find_portage_tool(
    name: &str,
    path_env: Option<&OsStr>,
    virtual_env: Option<&OsStr>,
) -> Option<PathBuf> {
    let venv_bin = virtual_env
        .filter(|v| !v.is_empty())
        .map(|v| PathBuf::from(v).join("bin"));
    let venv_bin_canon = venv_bin.as_deref().and_then(|p| fs::canonicalize(p).ok());
    if let Some(path_var) = path_env {
        for dir in std::env::split_paths(path_var) {
            if !dir.is_absolute() {
                continue;
            }
            if venv_bin.as_deref() == Some(dir.as_path())
                || venv_bin_canon
                    .as_deref()
                    .is_some_and(|vc| fs::canonicalize(&dir).ok().as_deref() == Some(vc))
            {
                continue;
            }
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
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

pub(super) enum ResponseLine {
    /// Complete `\n`-terminated JSON-RPC response line.
    Complete(String),
    /// Clean EOF or truncated mid-line EOF (missing trailing `\n`).
    TruncatedEof,
    /// Response exceeded [`MAX_RPC_RESPONSE_BYTES`].
    TooLarge,
}

enum BoundedLine {
    Eof,
    Line {
        bytes: Vec<u8>,
        ended_with_newline: bool,
        truncated: bool,
    },
    TooLarge,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    drain_on_overflow: bool,
) -> std::io::Result<BoundedLine> {
    let mut bytes = Vec::new();
    let mut truncated = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(if bytes.is_empty() && !truncated {
                BoundedLine::Eof
            } else {
                BoundedLine::Line {
                    bytes,
                    ended_with_newline: false,
                    truncated,
                }
            });
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if !truncated {
                if bytes.len() + take <= max_bytes {
                    bytes.extend_from_slice(&available[..take]);
                } else if drain_on_overflow {
                    let rem = max_bytes.saturating_sub(bytes.len());
                    bytes.extend_from_slice(&available[..rem.min(nl_pos)]);
                    truncated = true;
                } else {
                    reader.consume(take);
                    return Ok(BoundedLine::TooLarge);
                }
            }
            reader.consume(take);
            return Ok(BoundedLine::Line {
                bytes,
                ended_with_newline: true,
                truncated,
            });
        }
        let take = available.len();
        if !truncated {
            if bytes.len() + take <= max_bytes {
                bytes.extend_from_slice(available);
            } else if drain_on_overflow {
                let rem = max_bytes.saturating_sub(bytes.len());
                bytes.extend_from_slice(&available[..rem]);
                truncated = true;
            } else {
                reader.consume(take);
                return Ok(BoundedLine::TooLarge);
            }
        }
        reader.consume(take);
    }
}

#[allow(unsafe_code)]
fn is_leader_zombie(pgid: libc::pid_t) -> bool {
    // SAFETY: `waitid(P_PID, pgid, &mut info, WEXITED | WNOHANG | WNOWAIT)`
    // inspects whether the direct child leader has exited WITHOUT reaping it,
    // keeping its PID/PGID pinned against reuse while we kill `-pgid`.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        libc::waitid(
            libc::P_PID,
            pgid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        ) == 0
            && info.si_pid() == pgid
    }
}

async fn wait_leader_zombie_briefly(pgid: libc::pid_t) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(80);
    while !is_leader_zombie(pgid) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

pub(super) struct MergeWorker {
    child: Child,
    pgid: Option<libc::pid_t>,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr_buf: Arc<StdMutex<StderrRing>>,
    stderr_task: JoinHandle<()>,
}

impl std::fmt::Debug for MergeWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MergeWorker")
            .field("pid", &self.child.id())
            .field("pgid", &self.pgid)
            .finish()
    }
}

impl Drop for MergeWorker {
    fn drop(&mut self) {
        // Closing stdin signals EOF to an idle daemon; kill the entire process
        // group before `child` drops/reaps so no root hooks or extractors
        // survive timeout, cancellation, or drop.
        let _ = self.stdin.take();
        self.kill_process_group();
        self.stderr_task.abort();
    }
}

impl MergeWorker {
    #[allow(unsafe_code)]
    fn kill_process_group(&self) {
        if let Some(pgid) = self.pgid
            && pgid > 1
        {
            // SAFETY: `pgid > 1`, so `-pgid <= -2` targets strictly the
            // `.process_group(0)` daemon process group while the direct child
            // leader has not yet been reaped (disarmed immediately after
            // `child.wait()` / `try_wait()` reaps the leader).
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }

    async fn wait_and_disarm(&mut self, timeout: Duration) -> Option<ExitStatus> {
        match tokio::time::timeout(timeout, self.child.wait()).await {
            Ok(Ok(status)) => {
                self.pgid = None;
                Some(status)
            }
            Ok(Err(_)) => {
                self.pgid = None;
                None
            }
            Err(_) => None,
        }
    }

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
        scrub_portage_subprocess_env(cmd.as_std_mut());
        cmd.args(["-I", "-B", "-X", "utf8", "-c", MERGE_HELPER_PY, "daemon"])
            .current_dir("/")
            .env("PORTAGE_CONFIGROOT", eff_config_root)
            .env("ROOT", eff_root)
            .env("EPREFIX", &config.eprefix)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Isolate daemon into its own process group so terminal Ctrl-C
            // (SIGINT) cannot interrupt dblink.merge/unmerge mid-transaction.
            .process_group(0)
            .kill_on_drop(true);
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

        let pgid = child
            .id()
            .and_then(|pid| libc::pid_t::try_from(pid).ok())
            .filter(|&p| p > 1);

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
            loop {
                match read_bounded_line(&mut reader, MAX_STDERR_LINE_BYTES, true).await {
                    Ok(BoundedLine::Eof) | Ok(BoundedLine::TooLarge) | Err(_) => break,
                    Ok(BoundedLine::Line {
                        bytes, truncated, ..
                    }) => {
                        let mut line = String::from_utf8_lossy(&bytes)
                            .trim_end_matches(['\r', '\n'])
                            .to_owned();
                        if truncated {
                            line.push_str(" ... [truncated]");
                        }
                        if let Ok(mut ring) = bg_buf.lock() {
                            ring.push(line);
                        }
                    }
                }
            }
        });

        Ok(Self {
            child,
            pgid,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            stderr_buf,
            stderr_task,
        })
    }

    pub(super) fn has_exited(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(Some(_)) => {
                self.pgid = None;
                true
            }
            _ => false,
        }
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

    pub(super) async fn read_response_line(&mut self) -> std::io::Result<ResponseLine> {
        match read_bounded_line(&mut self.stdout, MAX_RPC_RESPONSE_BYTES, false).await? {
            BoundedLine::Eof => Ok(ResponseLine::TruncatedEof),
            BoundedLine::TooLarge => Ok(ResponseLine::TooLarge),
            BoundedLine::Line {
                bytes,
                ended_with_newline,
                ..
            } => {
                if !ended_with_newline {
                    return Ok(ResponseLine::TruncatedEof);
                }
                Ok(ResponseLine::Complete(
                    String::from_utf8_lossy(&bytes).into_owned(),
                ))
            }
        }
    }

    /// Kills the entire daemon process group (`-pgid`) and reaps a timed-out or
    /// misbehaving worker, draining trailing stderr.
    pub(super) async fn kill_and_reap(mut self) -> String {
        let _ = self.stdin.take();
        self.kill_process_group();
        let _ = self.child.start_kill();
        let _ = self.wait_and_disarm(POST_KILL_WAIT_TIMEOUT).await;
        let _ = tokio::time::timeout(Duration::from_secs(1), &mut self.stderr_task).await;
        self.stderr_tail()
    }

    /// Kills any surviving daemon descendants (`-pgid`), reaps the crashed
    /// leader with a bounded wait, and awaits trailing stderr drain.
    pub(super) async fn reap_crashed(mut self) -> (Option<ExitStatus>, String) {
        let _ = self.stdin.take();
        if let Some(pgid) = self.pgid {
            // Allow a crashing leader that already closed stdout to finish
            // `_exit(status)` into a zombie (without reaping) so its true exit
            // status is preserved while `-pgid` kills all surviving descendants.
            wait_leader_zombie_briefly(pgid).await;
            self.kill_process_group();
            let _ = self.child.start_kill();
        }
        let status = self.wait_and_disarm(POST_KILL_WAIT_TIMEOUT).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.stderr_task).await;
        let tail = self.stderr_tail();
        (status, tail)
    }

    /// Sends `{"cmd":"quit"}` and cleanly reaps the daemon process (escalating
    /// to `-pgid` `SIGKILL` with bounded wait on timeout).
    pub(super) async fn shutdown(mut self) {
        let _ = self.send_request_line(b"{\"cmd\":\"quit\"}\n").await;
        let _ = self.stdin.take();
        if self.wait_and_disarm(SHUTDOWN_TIMEOUT).await.is_none() {
            self.kill_process_group();
            let _ = self.child.start_kill();
            let _ = self.wait_and_disarm(POST_KILL_WAIT_TIMEOUT).await;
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
    pub(super) has_world_fields: bool,
    pub(super) has_protected_files: bool,
    pub(super) has_preserved_libs: bool,
    pub(super) config_protect: Option<Vec<String>>,
    pub(super) config_protect_mask: Option<Vec<String>>,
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

fn parse_opt_string_vec(val: &serde_json::Value, key: &str) -> Option<Vec<String>> {
    val.get(key).and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    })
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

pub(super) fn parse_elogs_field(parsed: &serde_json::Value) -> Vec<ElogEntry> {
    parsed
        .get("elogs")
        .and_then(|v| serde_json::from_value::<Vec<ElogEntry>>(v.clone()).ok())
        .unwrap_or_default()
}

pub(super) fn parse_helper_response(parsed: &serde_json::Value) -> HelperResponse {
    let elogs = parse_elogs_field(parsed);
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
        has_world_fields: parsed.get("recorded_world").is_some()
            || parsed.get("deselected_world").is_some()
            || parsed.get("world_notices").is_some(),
        has_protected_files: parsed.get("protected_files").is_some(),
        has_preserved_libs: parsed.get("preserved_libs").is_some(),
        config_protect: parse_opt_string_vec(parsed, "config_protect"),
        config_protect_mask: parse_opt_string_vec(parsed, "config_protect_mask"),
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
    status: Option<ExitStatus>,
    tail: &str,
    io_detail: Option<&str>,
) -> ExecError {
    let header = match (
        status.and_then(|s| s.signal()),
        status.and_then(|s| s.code()),
        io_detail,
    ) {
        (Some(sig), _, _) if sig == libc::SIGKILL => {
            format!("merge_helper {subcommand} killed by signal {sig} (SIGKILL)")
        }
        (Some(sig), _, _) => {
            format!("merge_helper {subcommand} killed by signal {sig}")
        }
        (None, Some(c), _) => format!("merge_helper {subcommand} exited unexpectedly (status {c})"),
        (None, None, Some(detail)) => {
            format!("merge_helper {subcommand} terminated unexpectedly ({detail})")
        }
        (None, None, None) => format!("merge_helper {subcommand} terminated unexpectedly (EOF)"),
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
