//! Process execution helpers, active process-group tracking for
//! `SIGINT`/`SIGTERM` cancellation, bounded stream capture & timeouts, `PATH`
//! lookup, and atomic `0o700` temp-directory guards.

use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mortis_store::sys::pgrp::kill_process_group;
use mortis_store::sys::safe_fs::is_effective_root;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command as TokioCommand;

pub(crate) use super::env::{
    SyncUserSpec, ToolEnv, collect_make_conf_proxy_envs, portage_uid, resolve_effective_sync_user,
    resolve_repo_owner_sync_user, resolve_verify_sync_user,
};
#[cfg(test)]
pub(crate) use super::env::{
    apply_portage_root_env, apply_sync_user_drop, apply_tool_env, parse_sync_user_from,
    select_temp_base_for_user,
};
#[cfg(not(test))]
use super::env::{
    apply_portage_root_env, apply_sync_user_drop, apply_tool_env, select_temp_base_for_user,
};

/// Grace period between `SIGTERM` and `SIGKILL` when aborting active child
/// process groups on signal receipt or timeout.
const SIGNAL_KILL_GRACE: Duration = Duration::from_millis(300);
/// Poll interval while waiting for `SIGTERM`'d child process groups to exit.
const SIGNAL_POLL_INTERVAL: Duration = Duration::from_millis(25);
/// Grace timeout for draining stdout/stderr pipes after the direct child exits
/// (prevents infinite hang if a daemonized grandchild inherited pipe fds).
const POST_EXIT_PIPE_GRACE: Duration = Duration::from_secs(2);

/// Maximum captured bytes per child output stream (`stdout` and `stderr`
/// independently); excess output is drained so the child never blocks on a
/// full pipe.
pub(crate) const MAX_CMD_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
/// Default per-command timeout for sync backends (`git`, `rsync`, `emaint`,
/// `gpg`, `gemato`).
pub(crate) const DEFAULT_BACKEND_TIMEOUT: Duration = Duration::from_secs(1800);
/// Default per-command timeout for `repo.postsync.d/*` and `postsync.d/*` hooks.
pub(crate) const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(600);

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

    /// Registers a newly spawned child process group BEFORE checking
    /// cancellation so [`Self::terminate_all_gracefully`] cannot race past it.
    ///
    /// If cancellation was already active, immediately sends `SIGTERM` and
    /// schedules `SIGKILL` escalation after [`SIGNAL_KILL_GRACE`] if `pgid`
    /// remains registered.
    fn register(self: &Arc<Self>, pgid: u32) {
        let already_cancelled = {
            let mut guard = self.pgids.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(pgid);
            self.cancelled.load(Ordering::SeqCst)
        };
        if already_cancelled {
            let _ = kill_process_group(pgid, false);
            let reg = Arc::clone(self);
            tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + SIGNAL_KILL_GRACE;
                while tokio::time::Instant::now() < deadline {
                    let still_alive = {
                        let guard = reg.pgids.lock().unwrap_or_else(|e| e.into_inner());
                        guard.contains(&pgid)
                    };
                    if !still_alive {
                        return;
                    }
                    tokio::time::sleep(SIGNAL_POLL_INTERVAL).await;
                }
                let still_alive = {
                    let guard = reg.pgids.lock().unwrap_or_else(|e| e.into_inner());
                    guard.contains(&pgid)
                };
                if still_alive {
                    let _ = kill_process_group(pgid, true);
                }
            });
        }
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
    /// Gentoo Prefix offset (`EPREFIX`), empty when unset.
    pub(crate) eprefix: String,
    /// Non-overridden proxy env vars from `make.conf` forwarded to sync tools.
    pub(crate) proxy_envs: Vec<(String, OsString)>,
    /// Shared active child process-group registry for signal safety.
    pub(crate) procs: Arc<ActiveProcessRegistry>,
    /// Optional `PATH` override (used by tests to inject mock tools without
    /// mutating global process environment).
    pub(crate) path_override: Option<OsString>,
    /// Optional per-command timeout override (primarily for tests); when
    /// `None`, callers' default timeouts apply.
    pub(crate) command_timeout: Option<Duration>,
}

impl SyncCtx {
    /// Looks up `binary` in the effective `PATH` (honoring `path_override`).
    pub(crate) fn find_binary(&self, binary: &str) -> Option<PathBuf> {
        match &self.path_override {
            Some(path) => find_in_path_env(binary, Some(path.as_os_str())),
            None => find_in_path_env(binary, std::env::var_os("PATH").as_deref()),
        }
    }

    /// Runs a command with [`DEFAULT_BACKEND_TIMEOUT`], bounded stdout/stderr
    /// capture, process-group tracking, tool-specific env hardening, and
    /// optional privilege drop.
    pub(crate) async fn run_command(
        &self,
        program: impl AsRef<OsStr>,
        args: &[OsString],
        envs: &[(&str, OsString)],
        sync_user: Option<&SyncUserSpec>,
        tool_env: ToolEnv,
    ) -> Result<CmdOutput, CmdSpawnError> {
        self.run_command_with_timeout(
            program,
            args,
            envs,
            sync_user,
            tool_env,
            DEFAULT_BACKEND_TIMEOUT,
        )
        .await
    }

    /// Runs a command in its own process group (`.process_group(0)`), tracking
    /// its PGID in `self.procs`, capturing bounded stdout/stderr (draining
    /// excess), enforcing `timeout` with `SIGTERM` -> `SIGKILL` escalation,
    /// applying [`ToolEnv`] hardening, and optionally dropping privileges via
    /// `sync_user` when running as root.
    pub(crate) async fn run_command_with_timeout(
        &self,
        program: impl AsRef<OsStr>,
        args: &[OsString],
        envs: &[(&str, OsString)],
        sync_user: Option<&SyncUserSpec>,
        tool_env: ToolEnv,
        default_timeout: Duration,
    ) -> Result<CmdOutput, CmdSpawnError> {
        if self.procs.is_cancelled() {
            return Ok(CmdOutput::cancelled());
        }

        let prog_os = program.as_ref();
        let prog_label = prog_os.to_string_lossy().into_owned();
        let resolved_prog = resolve_program_path(prog_os, self.path_override.as_deref());
        let mut std_cmd = StdCommand::new(&resolved_prog);
        std_cmd
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        if matches!(tool_env, ToolEnv::Gemato | ToolEnv::Emaint | ToolEnv::Hook) {
            std_cmd.current_dir("/");
        }

        if let Some(path) = &self.path_override {
            std_cmd.env("PATH", path);
        }
        if tool_env.wants_portage_roots() {
            apply_portage_root_env(&mut std_cmd, &self.config_root, &self.root, &self.eprefix);
        }
        let effective_root = is_effective_root();
        if effective_root && let Some(user) = sync_user {
            apply_sync_user_drop(&mut std_cmd, user, 0, true);
        }
        apply_tool_env(&mut std_cmd, tool_env, effective_root);
        if tool_env.wants_proxy_envs() {
            for (k, v) in &self.proxy_envs {
                std_cmd.env(k, v);
            }
        }
        for (k, v) in envs {
            std_cmd.env(k, v);
        }

        let mut tokio_cmd = TokioCommand::from(std_cmd);
        let mut child = tokio_cmd.spawn().map_err(|source| CmdSpawnError {
            program: prog_label.clone(),
            source,
        })?;
        let pgid = child.id();
        let guard = pgid.map(|id| {
            self.procs.register(id);
            PgidGuard {
                registry: Arc::clone(&self.procs),
                pgid: id,
            }
        });

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_task = tokio::spawn(async move {
            match stdout_pipe {
                Some(pipe) => read_pipe_bounded(pipe, MAX_CMD_OUTPUT_BYTES)
                    .await
                    .unwrap_or_default(),
                None => (Vec::new(), false),
            }
        });
        let stderr_task = tokio::spawn(async move {
            match stderr_pipe {
                Some(pipe) => read_pipe_bounded(pipe, MAX_CMD_OUTPUT_BYTES)
                    .await
                    .unwrap_or_default(),
                None => (Vec::new(), false),
            }
        });

        let effective_timeout = self.command_timeout.unwrap_or(default_timeout);
        let wait_res = tokio::time::timeout(effective_timeout, child.wait()).await;

        match wait_res {
            Ok(Ok(status)) => {
                // Child has been reaped; unregister PGID immediately so late
                // cancellation escalations cannot hit a reused PID.
                drop(guard);
                let (stdout_bytes, stdout_trunc) =
                    drain_pipe_task(stdout_task, POST_EXIT_PIPE_GRACE).await;
                let (stderr_bytes, stderr_trunc) =
                    drain_pipe_task(stderr_task, POST_EXIT_PIPE_GRACE).await;
                Ok(CmdOutput {
                    success: status.success(),
                    status_code: status.code(),
                    stdout: decode_captured(&stdout_bytes, stdout_trunc),
                    stderr: decode_captured(&stderr_bytes, stderr_trunc),
                    cancelled: self.procs.is_cancelled(),
                })
            }
            Ok(Err(source)) => {
                drop(guard);
                stdout_task.abort();
                stderr_task.abort();
                Err(CmdSpawnError {
                    program: prog_label,
                    source,
                })
            }
            Err(_) => {
                if let Some(id) = pgid {
                    let _ = kill_process_group(id, false);
                    if tokio::time::timeout(SIGNAL_KILL_GRACE, child.wait())
                        .await
                        .is_err()
                    {
                        let _ = kill_process_group(id, true);
                        let _ =
                            tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                    }
                } else {
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                }
                drop(guard);
                stdout_task.abort();
                stderr_task.abort();
                Ok(CmdOutput {
                    success: false,
                    status_code: None,
                    stdout: String::new(),
                    stderr: format!(
                        "command '{prog_label}' timed out after {:.1}s",
                        effective_timeout.as_secs_f64()
                    ),
                    cancelled: self.procs.is_cancelled(),
                })
            }
        }
    }
}

async fn read_pipe_bounded<R>(mut reader: R, limit: usize) -> io::Result<(Vec<u8>, bool)>
where
    R: AsyncRead + Unpin,
{
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if captured.len() < limit {
            let take = (limit - captured.len()).min(n);
            captured.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((captured, truncated))
}

async fn drain_pipe_task(
    mut handle: tokio::task::JoinHandle<(Vec<u8>, bool)>,
    grace: Duration,
) -> (Vec<u8>, bool) {
    match tokio::time::timeout(grace, &mut handle).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(_)) => (Vec::new(), false),
        Err(_) => {
            handle.abort();
            (Vec::new(), true)
        }
    }
}

fn decode_captured(bytes: &[u8], truncated: bool) -> String {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    if truncated {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str("[output truncated at 2 MiB]");
    }
    text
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
    /// Captured UTF-8-lossy stdout (bounded at [`MAX_CMD_OUTPUT_BYTES`]).
    pub(crate) stdout: String,
    /// Captured UTF-8-lossy stderr (bounded at [`MAX_CMD_OUTPUT_BYTES`]).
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

/// RAII temporary or staging directory created atomically with explicit Unix
/// mode bits and unpredictable `RandomState`+nanosecond suffix, removed
/// recursively on drop unless [`Self::disarm`]ed.
#[derive(Debug)]
pub(crate) struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    /// Creates a new uniquely named `0o700` directory atomically under
    /// `std::env::temp_dir()` (or `/tmp` when `user` is `Some` and cannot
    /// traverse `$TMPDIR`, E1-07).
    pub(crate) fn create_for_user(prefix: &str, user: Option<&SyncUserSpec>) -> io::Result<Self> {
        let base = select_temp_base_for_user(&std::env::temp_dir(), user);
        Self::create_in_with_mode(&base, prefix, 0o700)
    }

    /// Creates a new uniquely named `0o700` directory atomically under
    /// `std::env::temp_dir()` (zero `0755 -> 0700` TOCTOU window).
    #[cfg(test)]
    pub(crate) fn create(prefix: &str) -> io::Result<Self> {
        Self::create_in_with_mode(&std::env::temp_dir(), prefix, 0o700)
    }

    /// Creates a uniquely named sibling staging directory under `base` with
    /// atomic `mode` permissions (e.g. `0o755` for repo staging or `0o700` for
    /// `GNUPGHOME`).
    pub(crate) fn create_in_with_mode(base: &Path, prefix: &str, mode: u32) -> io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let mut builder = fs::DirBuilder::new();
        builder.mode(mode);
        for _ in 0..256 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u32(pid);
            hasher.write_u64(seq);
            hasher.write_u128(nanos);
            let suffix = hasher.finish();
            let dir = base.join(format!(".mortis-{prefix}-{pid}-{suffix:016x}"));
            match builder.create(&dir) {
                Ok(()) => {
                    return Ok(Self {
                        path: dir,
                        armed: true,
                    });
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

    /// Sanitizes an arbitrary repository name into a safe filename tag for
    /// sibling staging directories.
    pub(crate) fn sanitize_tag(name: &str) -> String {
        let clean: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .take(32)
            .collect();
        if clean.is_empty() {
            "repo".to_owned()
        } else {
            clean
        }
    }

    /// Changes ownership of the temporary directory to `user` when running as root.
    pub(crate) fn chown_for_sync_user(&self, user: &SyncUserSpec) -> io::Result<()> {
        if is_effective_root() {
            chown(&self.path, Some(user.uid), Some(user.gid))?;
        }
        Ok(())
    }

    /// Returns the temporary directory path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Disarms automatic recursive removal on drop (used after atomic rename).
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
