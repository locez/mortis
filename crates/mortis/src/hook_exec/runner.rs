//! Low-level lifecycle hook subprocess execution engine (`docs/HOOKS.md` §3.1-3.2).
//!
//! Enforces:
//! - Direct `execve` (never `sh -c`), `cwd = /`, dedicated process group (`process_group(0)`).
//! - Concurrent pipe I/O (`stdin` writer thread with `EPIPE` tolerance, `stdout` hard `1 MiB`
//!   cap triggering `killpg`, `stderr` `64 KiB` capture + full drain with truncation marker).
//! - Wall-clock `timeout` enforcement and synchronous external `SIGINT`/`SIGTERM` forwarding
//!   (`SIGTERM` -> 2 s grace -> `SIGKILL`) strictly separated from internal hook crashes.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::sync::mpsc::Receiver;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use mortis_plan::{HOOK_SCHEMA_VERSION, HookEvent, HookOnError, HookResponse};
use mortis_store::hooks::{
    HookManifest, is_effective_root, kill_process_group, verify_root_safe_target,
};

use crate::output::Style;
use crate::startup::{TermSignals, register_term_channel};

use super::HookContext;

/// Hard cap on hook `stdout` JSON payload size (`1 MiB`, `docs/HOOKS.md` §3.1).
pub(crate) const MAX_HOOK_STDOUT_BYTES: usize = 1_048_576;

/// Captured prefix limit on hook `stderr` diagnostics (`64 KiB`); bytes beyond
/// this cap are drained and discarded until EOF (`docs/HOOKS.md` §3.1).
pub(crate) const MAX_HOOK_STDERR_BYTES: usize = 65_536;

/// Grace period between `SIGTERM` and `SIGKILL` when terminating a hook process group.
const KILL_GRACE_PERIOD: Duration = Duration::from_secs(2);

/// Bounded grace period to drain remaining pipe bytes after `SIGKILL` before
/// detaching stalled readers held open by a `setsid()` grandchild.
const POST_KILL_DRAIN_GRACE: Duration = Duration::from_millis(200);

/// Safety ceiling for reaping the direct hook child after `SIGKILL`.
const POST_KILL_REAP_CAP: Duration = Duration::from_secs(5);

/// Maximum retry attempts on Linux `ETXTBSY` (`ExecutableFileBusy`) during
/// concurrent multi-threaded file writes + `fork`/`exec`.
const SPAWN_ETXTBSY_RETRIES: u8 = 4;

/// Backoff between `ETXTBSY` spawn retries.
const SPAWN_ETXTBSY_BACKOFF: Duration = Duration::from_millis(5);

fn retry_on_etxtbsy<T>(mut op: impl FnMut() -> io::Result<T>, backoff: Duration) -> io::Result<T> {
    let mut attempt = 0u8;
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(err)
                if err.kind() == io::ErrorKind::ExecutableFileBusy
                    && attempt < SPAWN_ETXTBSY_RETRIES =>
            {
                attempt += 1;
                thread::sleep(backoff);
            }
            Err(err) => return Err(err),
        }
    }
}

/// External cancellation signal received by `mortis` and forwarded to the active
/// hook's process group (`docs/HOOKS.md` §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CancelSignal {
    /// `SIGINT` -> exit code `130`.
    SigInt,
    /// `SIGTERM` -> exit code `143`.
    SigTerm,
}

impl CancelSignal {
    /// Human signal name (`"SIGINT"` or `"SIGTERM"`).
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::SigInt => "SIGINT",
            Self::SigTerm => "SIGTERM",
        }
    }

    /// Standard shell exit code (`130` for `SIGINT`, `143` for `SIGTERM`).
    pub(crate) const fn exit_code(self) -> u8 {
        match self {
            Self::SigInt => 130,
            Self::SigTerm => 143,
        }
    }
}

/// Resource limits and grace timings for one hook invocation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExecLimits {
    pub(crate) max_stdout: usize,
    pub(crate) max_stderr: usize,
    pub(crate) kill_grace: Duration,
}

impl ExecLimits {
    pub(crate) const DEFAULT: Self = Self {
        max_stdout: MAX_HOOK_STDOUT_BYTES,
        max_stderr: MAX_HOOK_STDERR_BYTES,
        kill_grace: KILL_GRACE_PERIOD,
    };
}

/// Source of external cancellation signals (`SIGINT`/`SIGTERM`).
#[derive(Debug)]
pub(crate) enum CancelSource {
    /// Production OS signal listeners via `tokio::signal::unix`.
    OsSignals,
    /// Injectable signal channel for deterministic unit tests.
    #[cfg(test)]
    Channel(Receiver<CancelSignal>),
}

/// Successful hook subprocess invocation (`exit 0`, valid JSON, `"ok": true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InvokeOk {
    pub(crate) response: HookResponse,
    pub(crate) stderr_text: String,
}

/// Failed hook subprocess invocation governed by `on_error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InvokeFailure {
    pub(crate) reason: String,
    pub(crate) stderr_text: String,
}

/// Low-level invocation error separating normal hook failures from external cancellation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InvokeError {
    Failed(InvokeFailure),
    Cancelled(CancelSignal),
}

enum StdoutOutcome {
    Ok(Vec<u8>),
    Overflow,
    IoErr(io::Error),
}

enum SupervisorEvent {
    StdinDone,
    StdoutDone(StdoutOutcome),
    StderrDone(io::Result<(Vec<u8>, usize)>),
    Exited(io::Result<ExitStatus>),
    Cancelled(CancelSignal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminationReason {
    Timeout,
    StdoutOverflow,
    Cancelled(CancelSignal),
}

struct SignalGuard {
    _term_signals: TermSignals,
}

/// Subscribes to the process-wide persistent `SIGINT`/`SIGTERM` hub (or
/// forwards a test channel) into `event_tx` synchronously BEFORE spawning the
/// hook child process. Dropping [`SignalGuard`] unsubscribes immediately so
/// subsequent `SIGINT`/`SIGTERM` cleanly interrupts solving and `--ask` prompts.
fn start_cancel_listener(
    source: CancelSource,
    event_tx: Sender<SupervisorEvent>,
) -> Option<SignalGuard> {
    match source {
        CancelSource::OsSignals => {
            let (sig_tx, sig_rx) = mpsc::channel::<&'static str>();
            let term_signals = register_term_channel(sig_tx);
            thread::spawn(move || {
                if let Ok(sig) = sig_rx.recv() {
                    let cancel = if sig == "SIGINT" {
                        CancelSignal::SigInt
                    } else {
                        CancelSignal::SigTerm
                    };
                    let _ = event_tx.send(SupervisorEvent::Cancelled(cancel));
                }
            });
            Some(SignalGuard {
                _term_signals: term_signals,
            })
        }
        #[cfg(test)]
        CancelSource::Channel(rx) => {
            thread::spawn(move || {
                if let Ok(sig) = rx.recv() {
                    let _ = event_tx.send(SupervisorEvent::Cancelled(sig));
                }
            });
            None
        }
    }
}

/// Re-verifies `argv[0]` immediately prior to `execve` under `euid == 0`,
/// closing the multi-hour `pre-resolve` -> `post-weave` TOCTOU window and
/// returning the verified resolved executable path.
pub(crate) fn verify_hook_executable(
    path: &Path,
    enforce_root_security: bool,
) -> Result<PathBuf, String> {
    if !enforce_root_security {
        return Ok(path.to_path_buf());
    }
    let resolved = verify_root_safe_target(path)
        .map_err(|e| format!("hook executable security check failed: {e}"))?;
    let meta = fs::metadata(&resolved)
        .map_err(|e| format!("hook executable metadata {}: {e}", resolved.display()))?;
    let mode = meta.mode() & 0o7777;
    if meta.uid() != 0 {
        return Err(format!(
            "hook executable {} is not owned by root (uid {})",
            resolved.display(),
            meta.uid()
        ));
    }
    if (mode & 0o022) != 0 {
        return Err(format!(
            "hook executable {} is group/world-writable (mode {:04o})",
            resolved.display(),
            mode
        ));
    }
    if (mode & 0o111) == 0 {
        return Err(format!(
            "hook executable {} is not executable (mode {:04o})",
            resolved.display(),
            mode
        ));
    }
    Ok(resolved)
}

/// Shell execution-hijack env vars scrubbed unconditionally before spawning
/// any lifecycle hook (E3-03).
const HOOK_SHELL_SCRUB_VARS: &[&str] =
    &["BASH_ENV", "ENV", "IFS", "CDPATH", "SHELLOPTS", "BASHOPTS"];

/// Linker, glibc, and language-runtime injection env vars additionally scrubbed
/// when spawning verified hooks under `euid == 0` (preserving `docs/HOOKS.md`
/// §2.5 root-safety boundary). All `LD_*` env keys are also scrubbed by prefix.
const HOOK_ROOT_SCRUB_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHONINSPECT",
    "PYTHONBREAKPOINT",
    "EPYTHON",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "NODE_OPTIONS",
    "GCONV_PATH",
    "LOCPATH",
    "NLSPATH",
    "MALLOC_TRACE",
];

fn should_scrub_prefix_env(key: &std::ffi::OsStr, effective_root: bool) -> bool {
    let bytes = key.as_bytes();
    bytes.starts_with(b"BASH_FUNC_") || (effective_root && bytes.starts_with(b"LD_"))
}

/// Canonical subprocess environment scrubber shared by lifecycle hooks, sync
/// tools/hooks, and Portage probe invocations (`AGENTS.md` §2):
/// - Unconditionally removes shell startup/parsing hijack vars and all
///   `BASH_FUNC_*` exported shell functions (both ambient and staged on `cmd`).
/// - When `effective_root` is true, removes all `LD_*` dynamic-linker keys plus
///   glibc and interpreter preload/injection vars (`PYTHONPATH`, `EPYTHON`,
///   `PERL5*`, `RUBY*`, `NODE_OPTIONS`, `GCONV_PATH`, etc.).
pub(crate) fn scrub_subprocess_env(cmd: &mut Command, effective_root: bool) {
    for var in HOOK_SHELL_SCRUB_VARS {
        cmd.env_remove(var);
    }
    for (k, _) in std::env::vars_os() {
        if should_scrub_prefix_env(&k, effective_root) {
            cmd.env_remove(&k);
        }
    }
    let staged_scrub: Vec<std::ffi::OsString> = cmd
        .get_envs()
        .filter(|&(k, v)| v.is_some() && should_scrub_prefix_env(k, effective_root))
        .map(|(k, _)| k.to_os_string())
        .collect();
    for k in staged_scrub {
        cmd.env_remove(&k);
    }
    if effective_root {
        for var in HOOK_ROOT_SCRUB_VARS {
            cmd.env_remove(var);
        }
    }
}

/// Applies E3-03 environment hygiene to a lifecycle hook command via
/// [`scrub_subprocess_env`] and aligns `ROOT` and `PORTAGE_CONFIGROOT` with
/// the resolved `HookContext` roots so CLI `--root`/`--config-root` overrides
/// never conflict with inherited shell values.
pub(crate) fn sanitize_hook_cmd_env(cmd: &mut Command, ctx: &HookContext, effective_root: bool) {
    scrub_subprocess_env(cmd, effective_root);
    cmd.env("ROOT", ctx.root_str())
        .env("PORTAGE_CONFIGROOT", ctx.config_root_str());
}

/// Executes a single lifecycle hook directly via `execve` with full pipe
/// concurrency, `1 MiB` stdout cap, `64 KiB` stderr capture+drain, timeout,
/// and synchronous `SIGINT`/`SIGTERM` process-group forwarding.
pub(crate) fn invoke_hook_bytes(
    hook: &HookManifest,
    event: HookEvent,
    ctx: &HookContext,
    mut json_payload: Vec<u8>,
    limits: ExecLimits,
    cancel_source: CancelSource,
) -> Result<InvokeOk, InvokeError> {
    if !json_payload.ends_with(b"\n") {
        json_payload.push(b'\n');
    }

    let effective_root = is_effective_root();
    let exec_path = verify_hook_executable(hook.argv0(), effective_root).map_err(|reason| {
        InvokeError::Failed(InvokeFailure {
            reason,
            stderr_text: String::new(),
        })
    })?;

    let (event_tx, event_rx) = mpsc::channel::<SupervisorEvent>();
    let _signal_guard = start_cancel_listener(cancel_source, event_tx.clone());

    let mut cmd = Command::new(&exec_path);
    cmd.args(&hook.command[1..])
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    sanitize_hook_cmd_env(&mut cmd, ctx, effective_root);
    cmd.env("MORTIS_HOOK_NAME", &hook.name)
        .env("MORTIS_HOOK_EVENT", event.as_str())
        .env("MORTIS_HOOK_SCHEMA", HOOK_SCHEMA_VERSION.to_string())
        .env("MORTIS_ROOT", ctx.root_str())
        .env("MORTIS_CONFIG_ROOT", ctx.config_root_str())
        .env("MORTIS_COMMAND", &ctx.command)
        .env("MORTIS_NO_HOOKS", "1");

    let mut child = retry_on_etxtbsy(|| cmd.spawn(), SPAWN_ETXTBSY_BACKOFF).map_err(|e| {
        InvokeError::Failed(InvokeFailure {
            reason: format!("failed to spawn {}: {e}", hook.argv0().display()),
            stderr_text: String::new(),
        })
    })?;

    let pgid = child.id();
    let mut stdin = child.stdin.take().expect("stdin configured as piped");
    let mut stdout = child.stdout.take().expect("stdout configured as piped");
    let mut stderr = child.stderr.take().expect("stderr configured as piped");

    // 1. Concurrent stdin writer thread (tolerates BrokenPipe / EPIPE on early hook exit).
    let stdin_tx = event_tx.clone();
    let stdin_handle = thread::spawn(move || {
        match stdin.write_all(&json_payload) {
            Ok(()) => {
                let _ = stdin.flush();
            }
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
            Err(_) => {}
        }
        drop(stdin);
        let _ = stdin_tx.send(SupervisorEvent::StdinDone);
    });

    // 2. Concurrent stdout reader thread enforcing hard `limits.max_stdout` cap.
    let stdout_tx = event_tx.clone();
    let max_stdout = limits.max_stdout;
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => {
                    let _ = stdout_tx.send(SupervisorEvent::StdoutDone(StdoutOutcome::Ok(buf)));
                    break;
                }
                Ok(n) => {
                    if buf.len().saturating_add(n) > max_stdout {
                        drop(stdout);
                        let _ =
                            stdout_tx.send(SupervisorEvent::StdoutDone(StdoutOutcome::Overflow));
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = stdout_tx.send(SupervisorEvent::StdoutDone(StdoutOutcome::IoErr(e)));
                    break;
                }
            }
        }
    });

    // 3. Concurrent stderr reader thread capturing `limits.max_stderr` bytes
    //    and draining all subsequent bytes until EOF to avoid SIGPIPE.
    let stderr_tx = event_tx.clone();
    let max_stderr = limits.max_stderr;
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut discarded: usize = 0;
        let mut chunk = [0u8; 8192];
        loop {
            match stderr.read(&mut chunk) {
                Ok(0) => {
                    let _ = stderr_tx.send(SupervisorEvent::StderrDone(Ok((buf, discarded))));
                    break;
                }
                Ok(n) => {
                    let room = max_stderr.saturating_sub(buf.len());
                    let keep = n.min(room);
                    if keep > 0 {
                        buf.extend_from_slice(&chunk[..keep]);
                    }
                    discarded = discarded.saturating_add(n - keep);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = stderr_tx.send(SupervisorEvent::StderrDone(Err(e)));
                    break;
                }
            }
        }
    });

    // 4. Child process reaper thread.
    let reaped = Arc::new(AtomicBool::new(false));
    let reaped_waiter = Arc::clone(&reaped);
    let waiter_tx = event_tx;
    let waiter_handle = thread::spawn(move || {
        let res = child.wait();
        reaped_waiter.store(true, Ordering::Release);
        let _ = waiter_tx.send(SupervisorEvent::Exited(res));
    });

    let deadline = Instant::now() + Duration::from_secs(hook.timeout);
    let mut stdin_done = false;
    let mut stdout_res: Option<StdoutOutcome> = None;
    let mut stderr_res: Option<io::Result<(Vec<u8>, usize)>> = None;
    let mut exit_res: Option<io::Result<ExitStatus>> = None;
    let mut termination: Option<TerminationReason> = None;

    // Phase 1: wait for normal completion, timeout, stdout cap overflow, or external cancel.
    while !(exit_res.is_some() && stdout_res.is_some() && stderr_res.is_some()) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            termination = Some(TerminationReason::Timeout);
            break;
        }
        match event_rx.recv_timeout(remaining) {
            Ok(SupervisorEvent::StdinDone) => stdin_done = true,
            Ok(SupervisorEvent::StdoutDone(StdoutOutcome::Overflow)) => {
                stdout_res = Some(StdoutOutcome::Overflow);
                termination = Some(TerminationReason::StdoutOverflow);
                break;
            }
            Ok(SupervisorEvent::StdoutDone(out)) => stdout_res = Some(out),
            Ok(SupervisorEvent::StderrDone(err)) => stderr_res = Some(err),
            Ok(SupervisorEvent::Exited(res)) => exit_res = Some(res),
            Ok(SupervisorEvent::Cancelled(sig)) => {
                termination = Some(TerminationReason::Cancelled(sig));
                break;
            }
            Err(RecvTimeoutError::Timeout) => {
                termination = Some(TerminationReason::Timeout);
                break;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    // Phase 2: terminate process group (`SIGTERM` -> grace -> `SIGKILL`) only if
    // the direct child has not already been reaped (avoiding PGID-reuse races),
    // then bound post-kill pipe draining so a `setsid()` grandchild holding
    // stdout/stderr open can never hang the supervisor indefinitely.
    if termination.is_some() {
        let can_signal_pgid = |exit: &Option<io::Result<ExitStatus>>| {
            exit.is_none() && !reaped.load(Ordering::Acquire)
        };
        if can_signal_pgid(&exit_res) {
            let _ = kill_process_group(pgid, false);
            let grace_deadline = Instant::now() + limits.kill_grace;
            while !(exit_res.is_some() && stdout_res.is_some() && stderr_res.is_some()) {
                let rem = grace_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                match event_rx.recv_timeout(rem) {
                    Ok(SupervisorEvent::Cancelled(sig)) => {
                        if !matches!(termination, Some(TerminationReason::Cancelled(_))) {
                            termination = Some(TerminationReason::Cancelled(sig));
                        }
                    }
                    Ok(SupervisorEvent::Exited(res)) => exit_res = Some(res),
                    Ok(SupervisorEvent::StdoutDone(out)) => stdout_res = Some(out),
                    Ok(SupervisorEvent::StderrDone(err)) => stderr_res = Some(err),
                    Ok(SupervisorEvent::StdinDone) => stdin_done = true,
                    Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
                }
            }
        }
        if !(exit_res.is_some() && stdout_res.is_some() && stderr_res.is_some()) {
            if can_signal_pgid(&exit_res) {
                let _ = kill_process_group(pgid, true);
            }
            let drain_deadline = Instant::now() + POST_KILL_DRAIN_GRACE;
            let reap_deadline = Instant::now() + POST_KILL_REAP_CAP;
            while !(exit_res.is_some() && stdout_res.is_some() && stderr_res.is_some()) {
                let now = Instant::now();
                let wait_until = if exit_res.is_none() {
                    reap_deadline
                } else {
                    drain_deadline
                };
                let rem = wait_until.saturating_duration_since(now);
                if rem.is_zero() {
                    break;
                }
                match event_rx.recv_timeout(rem) {
                    Ok(SupervisorEvent::Exited(res)) => exit_res = Some(res),
                    Ok(SupervisorEvent::StdoutDone(out)) => stdout_res = Some(out),
                    Ok(SupervisorEvent::StderrDone(err)) => stderr_res = Some(err),
                    Ok(SupervisorEvent::Cancelled(sig)) => {
                        if !matches!(termination, Some(TerminationReason::Cancelled(_))) {
                            termination = Some(TerminationReason::Cancelled(sig));
                        }
                    }
                    Ok(SupervisorEvent::StdinDone) => stdin_done = true,
                    Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
                }
            }
        }
    }

    // Join completed worker threads cleanly; detach any stalled pipe reader/writer
    // held open by a `setsid()` grandchild so the supervisor always returns.
    if exit_res.is_some() {
        let _ = waiter_handle.join();
    }
    if stdout_res.is_some() {
        let _ = stdout_handle.join();
    }
    if stderr_res.is_some() {
        let _ = stderr_handle.join();
    }
    if stdin_done {
        let _ = stdin_handle.join();
    }

    let stderr_text = match stderr_res {
        Some(Ok((bytes, discarded))) => format_captured_stderr(&bytes, discarded),
        Some(Err(e)) => format!("[failed to read hook stderr: {e}]"),
        None => String::new(),
    };

    if let Some(reason) = termination {
        return match reason {
            TerminationReason::Cancelled(sig) => Err(InvokeError::Cancelled(sig)),
            TerminationReason::Timeout => Err(InvokeError::Failed(InvokeFailure {
                reason: format!("timed out after {}s", hook.timeout),
                stderr_text,
            })),
            TerminationReason::StdoutOverflow => Err(InvokeError::Failed(InvokeFailure {
                reason: format!("stdout exceeded {} byte limit", limits.max_stdout),
                stderr_text,
            })),
        };
    }

    finalize_hook_result(exit_res, stdout_res, stderr_text, limits.max_stdout)
}

fn finalize_hook_result(
    exit_res: Option<io::Result<ExitStatus>>,
    stdout_res: Option<StdoutOutcome>,
    stderr_text: String,
    max_stdout: usize,
) -> Result<InvokeOk, InvokeError> {
    let status = match exit_res {
        Some(Ok(st)) => st,
        Some(Err(e)) => {
            return Err(InvokeError::Failed(InvokeFailure {
                reason: format!("failed waiting for hook process: {e}"),
                stderr_text,
            }));
        }
        None => {
            return Err(InvokeError::Failed(InvokeFailure {
                reason: "hook process exited without status".into(),
                stderr_text,
            }));
        }
    };

    let stdout_bytes = match stdout_res {
        Some(StdoutOutcome::Ok(bytes)) => bytes,
        Some(StdoutOutcome::Overflow) => {
            return Err(InvokeError::Failed(InvokeFailure {
                reason: format!("stdout exceeded {max_stdout} byte limit"),
                stderr_text,
            }));
        }
        Some(StdoutOutcome::IoErr(e)) => {
            return Err(InvokeError::Failed(InvokeFailure {
                reason: format!("failed reading hook stdout: {e}"),
                stderr_text,
            }));
        }
        None => Vec::new(),
    };

    // Best-effort parse stdout JSON even on non-zero exit so `{"ok":false,"message":"..."}`
    // is surfaced cleanly alongside the exit status (`docs/HOOKS.md` §3.1).
    let parsed_resp = std::str::from_utf8(&stdout_bytes)
        .ok()
        .and_then(|s| serde_json::from_str::<HookResponse>(s).ok());

    if !status.success() {
        let base = if let Some(code) = status.code() {
            format!("exited with status {code}")
        } else if let Some(sig) = status.signal() {
            format!("terminated by signal {sig}")
        } else {
            "exited abnormally".to_owned()
        };
        let reason = match parsed_resp
            .and_then(|r| r.message)
            .filter(|m| !m.is_empty())
        {
            Some(msg) => format!("{base}: {msg}"),
            None => base,
        };
        return Err(InvokeError::Failed(InvokeFailure {
            reason,
            stderr_text,
        }));
    }

    let text = std::str::from_utf8(&stdout_bytes).map_err(|_| {
        InvokeError::Failed(InvokeFailure {
            reason: "hook stdout is not valid UTF-8".into(),
            stderr_text: stderr_text.clone(),
        })
    })?;
    let response: HookResponse = serde_json::from_str(text).map_err(|e| {
        InvokeError::Failed(InvokeFailure {
            reason: format!("invalid JSON response on stdout: {e}"),
            stderr_text: stderr_text.clone(),
        })
    })?;

    if !response.ok {
        let detail = response
            .message
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "hook reported ok=false".to_owned());
        return Err(InvokeError::Failed(InvokeFailure {
            reason: detail,
            stderr_text,
        }));
    }

    Ok(InvokeOk {
        response,
        stderr_text,
    })
}

fn format_captured_stderr(bytes: &[u8], discarded: usize) -> String {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    if discarded > 0 {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!(
            "... [stderr truncated: {discarded} additional bytes discarded]"
        ));
    }
    text
}

pub(crate) fn write_hook_stderr(
    hook_name: &str,
    stderr_text: &str,
    out: &mut (impl Write + ?Sized),
) {
    let trimmed = stderr_text.trim_end_matches('\n');
    if trimmed.is_empty() {
        return;
    }
    for line in trimmed.lines() {
        let _ = writeln!(out, "[hook:{hook_name}] {line}");
    }
}

pub(crate) fn write_hook_failure_diag(
    hook_name: &str,
    event: HookEvent,
    policy: HookOnError,
    fail: &InvokeFailure,
    style: Style,
    out: &mut (impl Write + ?Sized),
) {
    write_hook_stderr(hook_name, &fail.stderr_text, out);
    let label = match policy {
        HookOnError::Abort => style.paint("31;1", "!!!"),
        HookOnError::Warn => style.paint("33;1", "!!!"),
    };
    let sev = match policy {
        HookOnError::Abort => "failed",
        HookOnError::Warn => "warning (continuing)",
    };
    let _ = writeln!(
        out,
        "{label} hook '{hook_name}' ({event}) {sev}: {}",
        fail.reason
    );
}

pub(crate) fn write_cancel_diag(
    hook_name: &str,
    event: HookEvent,
    sig: CancelSignal,
    style: Style,
    out: &mut (impl Write + ?Sized),
) {
    let _ = writeln!(
        out,
        "{} hook '{hook_name}' ({event}) cancelled by {}; stopping.",
        style.paint("33;1", "!!!"),
        sig.name()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_on_etxtbsy_retries_only_busy_up_to_limit() {
        let mut calls = 0u8;
        let ok = retry_on_etxtbsy(
            || {
                calls += 1;
                if calls < 3 {
                    Err(io::Error::from(io::ErrorKind::ExecutableFileBusy))
                } else {
                    Ok(42)
                }
            },
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(ok, 42);
        assert_eq!(calls, 3);

        let mut busy_calls = 0u8;
        let err = retry_on_etxtbsy::<()>(
            || {
                busy_calls += 1;
                Err(io::Error::from(io::ErrorKind::ExecutableFileBusy))
            },
            Duration::ZERO,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ExecutableFileBusy);
        assert_eq!(busy_calls, SPAWN_ETXTBSY_RETRIES + 1);

        let mut nf_calls = 0u8;
        let nf = retry_on_etxtbsy::<()>(
            || {
                nf_calls += 1;
                Err(io::Error::from(io::ErrorKind::NotFound))
            },
            Duration::ZERO,
        )
        .unwrap_err();
        assert_eq!(nf.kind(), io::ErrorKind::NotFound);
        assert_eq!(nf_calls, 1);
    }
}
