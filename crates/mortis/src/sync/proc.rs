//! Process execution helpers, `sync-user` privilege-drop resolution, active
//! process-group tracking for `SIGINT`/`SIGTERM` cancellation, `PATH` lookup,
//! and ephemeral `0o700` temp-directory guards (100% safe Rust, zero `unsafe`).

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use mortis_store::hooks::{is_effective_root, kill_process_group};
use tokio::process::Command as TokioCommand;

/// Grace period between `SIGTERM` and `SIGKILL` when aborting active child
/// process groups on signal receipt.
const SIGNAL_KILL_GRACE: Duration = Duration::from_millis(300);
/// Poll interval while waiting for `SIGTERM`'d child process groups to exit.
const SIGNAL_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Resolved numeric `(uid, gid)` pair for Portage `sync-user`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SyncUserSpec {
    /// Target user ID.
    pub(crate) uid: u32,
    /// Target primary group ID.
    pub(crate) gid: u32,
}

/// Parses a `sync-user` specifier (`"user"` or `"user:group"`, supporting
/// both account names and numeric IDs) against `/etc/passwd` and `/etc/group`
/// file contents.
pub(crate) fn parse_sync_user_from(
    spec: &str,
    passwd_contents: &str,
    group_contents: &str,
) -> Result<SyncUserSpec, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty sync-user specification".to_owned());
    }
    let mut parts = trimmed.split(':');
    let user_tok = parts.next().unwrap_or("").trim();
    let group_tok = parts.next().map(str::trim);
    if parts.next().is_some() {
        return Err(format!(
            "invalid sync-user '{spec}': expected 'user' or 'user:group'"
        ));
    }
    if user_tok.is_empty() {
        return Err(format!("invalid sync-user '{spec}': missing username"));
    }
    if let Some(g) = group_tok
        && g.is_empty()
    {
        return Err(format!("invalid sync-user '{spec}': empty group after ':'"));
    }

    let (uid, primary_gid) = lookup_passwd_user(user_tok, passwd_contents, group_tok.is_some())?;
    let gid = match group_tok {
        Some(g) => lookup_group_gid(g, group_contents)?,
        None => primary_gid.ok_or_else(|| {
            format!(
                "unknown sync-user '{user_tok}': no matching entry in /etc/passwd to determine primary group"
            )
        })?,
    };
    Ok(SyncUserSpec { uid, gid })
}

fn lookup_passwd_user(
    user_tok: &str,
    passwd_contents: &str,
    has_explicit_group: bool,
) -> Result<(u32, Option<u32>), String> {
    let numeric_uid = user_tok.parse::<u32>().ok();
    let mut numeric_match: Option<(u32, Option<u32>)> = None;
    for line in passwd_contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        let _pw = fields.next();
        let (Some(uid_str), Some(gid_str)) = (fields.next(), fields.next()) else {
            continue;
        };
        let (Ok(uid), Ok(gid)) = (uid_str.parse::<u32>(), gid_str.parse::<u32>()) else {
            continue;
        };
        if name == user_tok {
            return Ok((uid, Some(gid)));
        }
        if numeric_match.is_none() && numeric_uid == Some(uid) {
            numeric_match = Some((uid, Some(gid)));
        }
    }
    if let Some(found) = numeric_match {
        return Ok(found);
    }
    if let Some(uid) = numeric_uid
        && has_explicit_group
    {
        return Ok((uid, None));
    }
    Err(format!(
        "unknown sync-user '{user_tok}': not found in /etc/passwd"
    ))
}

fn lookup_group_gid(group_tok: &str, group_contents: &str) -> Result<u32, String> {
    for line in group_contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        let _pw = fields.next();
        let Some(gid_str) = fields.next() else {
            continue;
        };
        if name == group_tok
            && let Ok(gid) = gid_str.parse::<u32>()
        {
            return Ok(gid);
        }
    }
    if let Ok(numeric_gid) = group_tok.parse::<u32>() {
        return Ok(numeric_gid);
    }
    Err(format!(
        "unknown sync-user group '{group_tok}': not found in /etc/group"
    ))
}

/// Looks up the numeric UID for `user` in `/etc/passwd` contents.
pub(crate) fn lookup_uid_in_passwd(user: &str, passwd_contents: &str) -> Option<u32> {
    lookup_passwd_user(user, passwd_contents, true)
        .ok()
        .map(|(uid, _)| uid)
}

/// Resolves the numeric UID of the system `portage` account from `/etc/passwd`,
/// if present (cached across the process).
pub(crate) fn portage_uid() -> Option<u32> {
    static UID: OnceLock<Option<u32>> = OnceLock::new();
    *UID.get_or_init(|| {
        let passwd = fs::read_to_string("/etc/passwd").ok()?;
        lookup_uid_in_passwd("portage", &passwd)
    })
}

/// Resolves `repo.sync_user` from host `/etc/passwd` (and `/etc/group` when
/// `:group` is given), returning `Ok(None)` when not running as root or when
/// `sync_user` is unset (matching Portage).
pub(crate) fn resolve_effective_sync_user(
    sync_user: Option<&str>,
) -> Result<Option<SyncUserSpec>, String> {
    let Some(spec) = sync_user.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !is_effective_root() {
        return Ok(None);
    }
    let passwd = fs::read_to_string("/etc/passwd")
        .map_err(|e| format!("reading /etc/passwd for sync-user '{spec}': {e}"))?;
    let group = if spec.contains(':') {
        fs::read_to_string("/etc/group")
            .map_err(|e| format!("reading /etc/group for sync-user '{spec}': {e}"))?
    } else {
        String::new()
    };
    parse_sync_user_from(spec, &passwd, &group).map(Some)
}

/// Tracks active child process groups spawned by `mortis sync` so `SIGINT` and
/// `SIGTERM` terminate every in-flight `git`, `rsync`, `emaint`, `gemato`,
/// `gpg`, and `repo.postsync.d/*` process group cleanly.
#[derive(Debug, Default)]
pub(crate) struct ActiveProcessRegistry {
    cancelled: AtomicBool,
    signal_exit_code: AtomicU8,
    pgids: Mutex<BTreeSet<u32>>,
}

impl ActiveProcessRegistry {
    /// Creates an empty active process-group registry.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Returns `true` after cancellation has been requested.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Returns the signal exit code (`130` for `SIGINT`, `143` for `SIGTERM`)
    /// if a termination signal was recorded.
    pub(crate) fn signal_exit_code(&self) -> Option<u8> {
        let code = self.signal_exit_code.load(Ordering::SeqCst);
        (code != 0).then_some(code)
    }

    /// Registers a newly spawned child process group; if cancellation already
    /// happened concurrently with spawn, immediately sends `SIGTERM` to it.
    fn register(&self, pgid: u32) {
        let mut guard = self.pgids.lock().unwrap_or_else(|e| e.into_inner());
        if self.cancelled.load(Ordering::SeqCst) {
            drop(guard);
            let _ = kill_process_group(pgid, false);
            return;
        }
        guard.insert(pgid);
    }

    /// Removes `pgid` after the child process has terminated or been dropped.
    fn unregister(&self, pgid: u32) {
        let mut guard = self.pgids.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&pgid);
    }

    /// Marks the registry cancelled, sends `SIGTERM` to every active child
    /// process group, waits briefly for graceful exit, then sends `SIGKILL` to
    /// any stragglers.
    pub(crate) async fn terminate_all_gracefully(&self, exit_code: u8) {
        self.cancelled.store(true, Ordering::SeqCst);
        let _ = self.signal_exit_code.compare_exchange(
            0,
            exit_code,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );

        let initial: Vec<u32> = {
            let guard = self.pgids.lock().unwrap_or_else(|e| e.into_inner());
            guard.iter().copied().collect()
        };
        for &pgid in &initial {
            let _ = kill_process_group(pgid, false);
        }
        if initial.is_empty() {
            return;
        }

        let deadline = tokio::time::Instant::now() + SIGNAL_KILL_GRACE;
        while tokio::time::Instant::now() < deadline {
            let remaining_empty = {
                let guard = self.pgids.lock().unwrap_or_else(|e| e.into_inner());
                guard.is_empty()
            };
            if remaining_empty {
                return;
            }
            tokio::time::sleep(SIGNAL_POLL_INTERVAL).await;
        }

        let stragglers: Vec<u32> = {
            let guard = self.pgids.lock().unwrap_or_else(|e| e.into_inner());
            guard.iter().copied().collect()
        };
        for pgid in stragglers {
            let _ = kill_process_group(pgid, true);
        }
    }
}

struct PgidGuard {
    registry: Arc<ActiveProcessRegistry>,
    pgid: u32,
}

impl Drop for PgidGuard {
    fn drop(&mut self) {
        self.registry.unregister(self.pgid);
    }
}

/// Shared execution context passed to sync backends and post-sync hooks.
#[derive(Debug, Clone)]
pub(crate) struct SyncCtx {
    /// Portage configuration root (`PORTAGE_CONFIGROOT`).
    pub(crate) config_root: PathBuf,
    /// Target filesystem root (`ROOT`).
    pub(crate) root: PathBuf,
    /// Shared active child process-group registry for signal safety.
    pub(crate) procs: Arc<ActiveProcessRegistry>,
    /// Optional `PATH` override (used by tests to inject mock tools without
    /// mutating global process environment).
    pub(crate) path_override: Option<OsString>,
}

impl SyncCtx {
    /// Looks up `binary` in the effective `PATH` (honoring `path_override`).
    pub(crate) fn find_binary(&self, binary: &str) -> Option<PathBuf> {
        match &self.path_override {
            Some(path) => find_in_path_env(binary, Some(path.as_os_str())),
            None => find_in_path_env(binary, std::env::var_os("PATH").as_deref()),
        }
    }

    /// Runs a command in its own process group (`.process_group(0)`), tracking
    /// its PGID in `self.procs`, capturing stdout/stderr, and optionally
    /// dropping privileges via `sync_user` when running as root.
    pub(crate) async fn run_command(
        &self,
        program: impl AsRef<OsStr>,
        args: &[OsString],
        envs: &[(&str, OsString)],
        sync_user: Option<SyncUserSpec>,
        pass_portage_roots: bool,
    ) -> Result<CmdOutput, CmdSpawnError> {
        if self.procs.is_cancelled() {
            return Ok(CmdOutput::cancelled());
        }

        let prog_os = program.as_ref();
        let resolved_prog = resolve_program_path(prog_os, self.path_override.as_deref());
        let mut std_cmd = StdCommand::new(&resolved_prog);
        std_cmd
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);

        if let Some(path) = &self.path_override {
            std_cmd.env("PATH", path);
        }
        if pass_portage_roots {
            apply_portage_root_env(&mut std_cmd, &self.config_root, &self.root);
        }
        for (k, v) in envs {
            std_cmd.env(k, v);
        }
        if is_effective_root()
            && let Some(user) = sync_user
        {
            std_cmd.uid(user.uid).gid(user.gid);
        }

        let mut tokio_cmd = TokioCommand::from(std_cmd);
        let child = tokio_cmd.spawn().map_err(|source| CmdSpawnError {
            program: prog_os.to_string_lossy().into_owned(),
            source,
        })?;
        let _guard = child.id().map(|pgid| {
            self.procs.register(pgid);
            PgidGuard {
                registry: Arc::clone(&self.procs),
                pgid,
            }
        });

        let output = child
            .wait_with_output()
            .await
            .map_err(|source| CmdSpawnError {
                program: prog_os.to_string_lossy().into_owned(),
                source,
            })?;

        Ok(CmdOutput {
            success: output.status.success(),
            status_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            cancelled: self.procs.is_cancelled(),
        })
    }
}

fn resolve_program_path(program: &OsStr, path_override: Option<&OsStr>) -> OsString {
    let p = Path::new(program);
    if p.components().count() > 1 {
        return program.to_os_string();
    }
    if let Some(path_env) = path_override
        && let Some(name) = program.to_str()
        && let Some(found) = find_in_path_env(name, Some(path_env))
    {
        return found.into_os_string();
    }
    program.to_os_string()
}

/// Applies non-default `PORTAGE_CONFIGROOT` and `ROOT` environment variables
/// to a child command.
pub(crate) fn apply_portage_root_env(cmd: &mut StdCommand, config_root: &Path, root: &Path) {
    if config_root != Path::new("/") {
        cmd.env("PORTAGE_CONFIGROOT", config_root);
    }
    if root != Path::new("/") {
        cmd.env("ROOT", root);
    }
}

/// Pure `PATH` executable search helper.
pub(crate) fn find_in_path_env(binary: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    if binary.is_empty() {
        return None;
    }
    let path_env = path_env?;
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(binary);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
}

/// Captured child process output.
#[derive(Debug, Clone)]
pub(crate) struct CmdOutput {
    /// Whether the child exited with status 0.
    pub(crate) success: bool,
    /// Exit code if terminated normally.
    pub(crate) status_code: Option<i32>,
    /// Captured UTF-8-lossy stdout.
    pub(crate) stdout: String,
    /// Captured UTF-8-lossy stderr.
    pub(crate) stderr: String,
    /// Whether cancellation was active when the command completed.
    pub(crate) cancelled: bool,
}

impl CmdOutput {
    fn cancelled() -> Self {
        Self {
            success: false,
            status_code: None,
            stdout: String::new(),
            stderr: String::new(),
            cancelled: true,
        }
    }

    /// Returns a concise single-line diagnostic excerpt from stderr/stdout.
    pub(crate) fn concise_error(&self) -> String {
        let primary = first_nonempty_tail(&self.stderr)
            .or_else(|| first_nonempty_tail(&self.stdout))
            .unwrap_or_default();
        match (self.status_code, primary.is_empty()) {
            (Some(code), false) => format!("exit status {code}: {primary}"),
            (Some(code), true) => format!("exit status {code}"),
            (None, false) => format!("terminated by signal: {primary}"),
            (None, true) => "terminated by signal".to_owned(),
        }
    }
}

fn first_nonempty_tail(text: &str) -> Option<String> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let tail_start = lines.len().saturating_sub(2);
    Some(lines[tail_start..].join(" | "))
}

/// Error returned when spawning or waiting on a child process fails.
#[derive(Debug)]
pub(crate) struct CmdSpawnError {
    /// Executable name or path.
    pub(crate) program: String,
    /// Underlying OS error.
    pub(crate) source: io::Error,
}

impl CmdSpawnError {
    /// True when the executable could not be found (`ENOENT`).
    pub(crate) fn is_not_found(&self) -> bool {
        self.source.kind() == io::ErrorKind::NotFound
    }

    /// Concise human-readable error message.
    pub(crate) fn format_message(&self) -> String {
        if self.is_not_found() {
            format!("executable '{}' not found in PATH", self.program)
        } else {
            format!("failed to run '{}': {}", self.program, self.source)
        }
    }
}

/// RAII temporary directory with strict `0o700` permissions (e.g. ephemeral
/// `GNUPGHOME`), removed recursively on drop.
#[derive(Debug)]
pub(crate) struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    /// Creates a new uniquely named `0o700` directory under `std::env::temp_dir()`.
    pub(crate) fn create(prefix: &str) -> io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("mortis-{prefix}-{pid}-{seq}"));
            match fs::create_dir(&dir) {
                Ok(()) => {
                    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
                    return Ok(Self { path: dir });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary directory",
        ))
    }

    /// Returns the temporary directory path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
