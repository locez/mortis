//! Lifecycle hook event runners (`pre-resolve`, `post-weave`, `post-prune`,
//! `post-deselect`), opt-out checks, and `--json` / `--ndjson` hook-error
//! helpers (`docs/HOOKS.md` §2.2-2.4, §3.1, §3.4).

use std::ffi::OsStr;
use std::io::{self, Write};

use mortis_plan::{
    ExecItemOutcome, ExecReport, HOOK_SCHEMA_VERSION, HookEvent, HookOnError, PostDeselectRequest,
    PostPruneRequest, PostWeaveRequest, PreResolveRequest,
};
use mortis_store::hooks::{HookDiscovery, WatchVerdict, check_watch_freshness, update_auto_stamp};
use serde_json::json;

use crate::args::Output;
use crate::output::{ColorChoice, Style};

use super::HookContext;
use super::runner::{
    CancelSignal, CancelSource, ExecLimits, InvokeError, invoke_hook_bytes, write_cancel_diag,
    write_hook_failure_diag, write_hook_stderr,
};

/// Returns `true` when lifecycle hooks are globally disabled via `--no-hooks`
/// or `MORTIS_NO_HOOKS=1` (`docs/HOOKS.md` §2.4).
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn hooks_disabled(no_hooks_cli: bool) -> bool {
    hooks_disabled_with(no_hooks_cli, std::env::var_os("MORTIS_NO_HOOKS").as_deref())
}

pub(crate) fn hooks_disabled_with(no_hooks_cli: bool, env_val: Option<&OsStr>) -> bool {
    no_hooks_cli || env_val == Some(OsStr::new("1"))
}

/// Fatal hook execution error terminating the current event batch.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Wired in Stage 4
pub(crate) enum HookRunError {
    /// Hook failed with `on_error = abort` (or root auto-stamp security failure).
    Aborted {
        /// Failing hook name.
        hook: String,
        /// Concise diagnostic reason.
        message: String,
    },
    /// External `SIGINT` / `SIGTERM` received and forwarded to the hook process
    /// group. ALWAYS overrides `on_error`.
    Cancelled {
        /// External signal received.
        signal: CancelSignal,
        /// Standard exit code (`130` or `143`).
        exit_code: u8,
    },
}

/// Outcome of executing subscribed `pre-resolve` hooks (`docs/HOOKS.md` §2.3 & §3.4.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // Wired in Stage 4
pub(crate) struct PreResolveOutcome {
    /// `true` if any executed `pre-resolve` hook returned `"changed": true`.
    pub(crate) any_changed: bool,
    /// Number of `pre-resolve` hooks spawned.
    pub(crate) executed: usize,
    /// Number of `pre-resolve` hooks skipped via the clean `watch`/`stamp` fast-path.
    pub(crate) skipped_clean: usize,
    /// Non-fatal warnings (e.g. `on_error = warn` failures or watch entry-cap warnings).
    pub(crate) warnings: Vec<String>,
}

/// Structured input for `post-weave` hook invocation (`docs/HOOKS.md` §3.4.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // Wired in Stage 4
pub(crate) struct PostWeavePayload {
    /// `true` when `-1`/`--oneshot` was active (`@world` not modified).
    pub(crate) oneshot: bool,
    /// `true` if the wave stopped early (`SIGINT`/`SIGTERM` or fatal abort).
    pub(crate) aborted: bool,
    /// Canonicalized CLI target atoms or `@set` targets.
    pub(crate) explicit_targets: Vec<String>,
    /// All canonical atoms ensured in `<eroot>/var/lib/portage/world` by `finalize_wave()`.
    pub(crate) recorded_world: Vec<String>,
    /// Full CPV strings merged during the wave.
    pub(crate) merged: Vec<String>,
    /// Full CPV strings unmerged during the wave.
    pub(crate) unmerged: Vec<String>,
    /// Full CPV strings that failed during the wave.
    pub(crate) failed: Vec<String>,
}

#[allow(dead_code)] // Wired in Stage 4
impl PostWeavePayload {
    /// Builds a [`PostWeavePayload`] directly from a completed [`ExecReport`].
    pub(crate) fn from_report(
        report: &ExecReport,
        oneshot: bool,
        explicit_targets: Vec<String>,
    ) -> Self {
        let mut merged = Vec::new();
        let mut unmerged = Vec::new();
        let mut failed = Vec::new();
        for item in &report.items {
            match item.outcome {
                ExecItemOutcome::Merged => merged.push(item.cpv.clone()),
                ExecItemOutcome::Unmerged => unmerged.push(item.cpv.clone()),
                ExecItemOutcome::Failed => failed.push(item.cpv.clone()),
                ExecItemOutcome::Planned
                | ExecItemOutcome::Fetched
                | ExecItemOutcome::Built
                | ExecItemOutcome::Skipped => {}
            }
        }
        Self {
            oneshot,
            aborted: report.aborted,
            explicit_targets,
            recorded_world: if oneshot {
                Vec::new()
            } else {
                report.recorded_world.clone()
            },
            merged,
            unmerged,
            failed,
        }
    }
}

/// Structured input for `post-prune` hook invocation (`docs/HOOKS.md` §3.4.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // Wired in Stage 4
pub(crate) struct PostPrunePayload {
    /// `true` if the prune wave aborted early.
    pub(crate) aborted: bool,
    /// Canonicalized CLI target atoms (`[]` for whole-system depclean).
    pub(crate) explicit_targets: Vec<String>,
    /// Full CPV strings unmerged during the wave.
    pub(crate) unmerged: Vec<String>,
    /// Exact `@world` atoms actually removed from disk by `finalize_wave()`.
    pub(crate) deselected: Vec<String>,
    /// Full CPV strings whose unmerge failed.
    pub(crate) failed: Vec<String>,
}

#[allow(dead_code)] // Wired in Stage 4
impl PostPrunePayload {
    /// Builds a [`PostPrunePayload`] directly from a completed prune [`ExecReport`].
    pub(crate) fn from_report(report: &ExecReport, explicit_targets: Vec<String>) -> Self {
        let mut unmerged = Vec::new();
        let mut failed = Vec::new();
        for item in &report.items {
            match item.outcome {
                ExecItemOutcome::Unmerged => unmerged.push(item.cpv.clone()),
                ExecItemOutcome::Failed => failed.push(item.cpv.clone()),
                ExecItemOutcome::Planned
                | ExecItemOutcome::Fetched
                | ExecItemOutcome::Built
                | ExecItemOutcome::Merged
                | ExecItemOutcome::Skipped => {}
            }
        }
        Self {
            aborted: report.aborted,
            explicit_targets,
            unmerged,
            deselected: report.deselected_world.clone(),
            failed,
        }
    }
}

/// One failed `post-*` hook recorded for diagnostics and `--ndjson` error emission.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Wired in Stage 4
pub(crate) struct PostHookFailure {
    /// Logical hook name.
    pub(crate) hook: String,
    /// Concise failure diagnostic.
    pub(crate) message: String,
    /// Effective `on_error` policy (`Abort` vs `Warn`).
    pub(crate) policy: HookOnError,
}

/// Aggregate result of running all subscribed `post-*` hooks (`docs/HOOKS.md` §2.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // Wired in Stage 4
pub(crate) struct PostHookOutcome {
    /// Total number of subscribed hooks executed (including failures).
    pub(crate) executed: usize,
    /// All hook failures recorded in lexicographic execution order.
    pub(crate) failures: Vec<PostHookFailure>,
}

#[allow(dead_code)] // Wired in Stage 4
impl PostHookOutcome {
    /// Returns `true` if any `post-*` hook failed with `on_error = abort`.
    pub(crate) fn has_abort(&self) -> bool {
        self.failures.iter().any(|f| f.policy == HookOnError::Abort)
    }

    /// Iterates over all failing hooks whose effective `on_error` policy was `abort`.
    pub(crate) fn abort_failures(&self) -> impl Iterator<Item = &PostHookFailure> {
        self.failures
            .iter()
            .filter(|f| f.policy == HookOnError::Abort)
    }

    /// Emits one `{"event":"hook_error",...}` NDJSON line per failing `abort` hook.
    pub(crate) fn emit_ndjson_errors_to(&self, out: &mut (impl Write + ?Sized)) {
        for f in self.abort_failures() {
            let line = json!({
                "event": "hook_error",
                "hook": f.hook,
                "message": f.message,
            });
            let _ = writeln!(out, "{line}");
        }
    }
}

/// Emits the stdout machine payload for a `pre-resolve` or `config-writer`
/// `on_error = abort` failure (`docs/HOOKS.md` §3.1).
///
/// - `Output::Json`: single `{"error": {"message": "..."}}` JSON object.
/// - `Output::Ndjson`: single `{"event": "hook_error", "hook": "...", "message": "..."}` line.
/// - `Output::Human`: no-op (diagnostics already rendered on stderr).
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn emit_pre_hook_abort(output: Output, hook: &str, message: &str) {
    emit_pre_hook_abort_to(output, hook, message, &mut io::stdout().lock());
}

pub(crate) fn emit_pre_hook_abort_to(
    output: Output,
    hook: &str,
    message: &str,
    out: &mut (impl Write + ?Sized),
) {
    match output {
        Output::Json => {
            let doc = json!({"error": {"message": format!("hook '{hook}': {message}")}});
            let _ = writeln!(out, "{doc}");
        }
        Output::Ndjson => {
            let doc = json!({
                "event": "hook_error",
                "hook": hook,
                "message": message,
            });
            let _ = writeln!(out, "{doc}");
        }
        Output::Human => {}
    }
}

/// Finalizes exit status and machine stdout after `post-*` hooks finish
/// (`docs/HOOKS.md` §2.2 & §3.1):
///
/// - Under `--json`: emits **ZERO** second JSON document on stdout.
/// - Under `--ndjson`: emits one `{"event":"hook_error",...}` line per `abort` failure.
/// - Returns `1` if any `post-*` hook failed with `on_error = abort` and
///   `base_exit == 0`; otherwise preserves `base_exit`.
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn finish_post_hooks(outcome: &PostHookOutcome, output: Output, base_exit: u8) -> u8 {
    finish_post_hooks_to(outcome, output, base_exit, &mut io::stdout().lock())
}

pub(crate) fn finish_post_hooks_to(
    outcome: &PostHookOutcome,
    output: Output,
    base_exit: u8,
    out: &mut (impl Write + ?Sized),
) -> u8 {
    if !outcome.has_abort() {
        return base_exit;
    }
    if output == Output::Ndjson {
        outcome.emit_ndjson_errors_to(out);
    }
    if base_exit == 0 { 1 } else { base_exit }
}

/// Runs all subscribed `pre-resolve` hooks sequentially in lexicographic order
/// (`docs/HOOKS.md` §2.2, §2.3, §3.4.1).
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn run_pre_resolve(
    discovery: &HookDiscovery,
    ctx: &HookContext,
    read_only: bool,
    targets: &[String],
    initial_config_ok: bool,
    color: ColorChoice,
) -> Result<PreResolveOutcome, HookRunError> {
    let mut err = io::stderr().lock();
    run_pre_resolve_with(
        discovery,
        ctx,
        read_only,
        targets,
        initial_config_ok,
        Style::for_stderr(color),
        &mut err,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_pre_resolve_with(
    discovery: &HookDiscovery,
    ctx: &HookContext,
    read_only: bool,
    targets: &[String],
    initial_config_ok: bool,
    style: Style,
    err_out: &mut (impl Write + ?Sized),
    limits: ExecLimits,
    mut make_cancel: impl FnMut() -> CancelSource,
) -> Result<PreResolveOutcome, HookRunError> {
    let mut outcome = PreResolveOutcome::default();
    let hooks = discovery.for_event(HookEvent::PreResolve);
    if hooks.is_empty() {
        return Ok(outcome);
    }

    let req = PreResolveRequest {
        schema_version: HOOK_SCHEMA_VERSION,
        event: HookEvent::PreResolve,
        command: ctx.command.clone(),
        root: ctx.root_str(),
        config_root: ctx.config_root_str(),
        read_only,
        targets: targets.to_vec(),
        sudo_user: ctx.sudo_user.clone(),
    };
    let payload = serde_json::to_vec(&req).expect("PreResolveRequest serializes");

    for hook in hooks {
        let check = check_watch_freshness(hook, &ctx.config_root, initial_config_ok);
        for w in &check.warnings {
            let _ = writeln!(err_out, "{} {w}", style.paint("33;1", "!!!"));
            outcome.warnings.push(w.clone());
        }
        if check.verdict == WatchVerdict::Clean {
            outcome.skipped_clean += 1;
            continue;
        }

        let policy = hook.effective_on_error(HookEvent::PreResolve);
        match invoke_hook_bytes(
            hook,
            HookEvent::PreResolve,
            ctx,
            payload.clone(),
            limits,
            make_cancel(),
        ) {
            Ok(ok) => {
                write_hook_stderr(&hook.name, &ok.stderr_text, err_out);
                outcome.executed += 1;
                if ok.response.changed {
                    outcome.any_changed = true;
                }
                if let Err(sec_err) = update_auto_stamp(
                    hook,
                    &ctx.config_root,
                    &check,
                    read_only,
                    ok.response.changed,
                ) {
                    let msg = format!("auto-stamp update failed: {sec_err}");
                    let _ = writeln!(
                        err_out,
                        "{} hook '{}' (pre-resolve) failed: {msg}",
                        style.paint("31;1", "!!!"),
                        hook.name
                    );
                    return Err(HookRunError::Aborted {
                        hook: hook.name.clone(),
                        message: msg,
                    });
                }
            }
            Err(InvokeError::Cancelled(sig)) => {
                write_cancel_diag(&hook.name, HookEvent::PreResolve, sig, style, err_out);
                return Err(HookRunError::Cancelled {
                    signal: sig,
                    exit_code: sig.exit_code(),
                });
            }
            Err(InvokeError::Failed(fail)) => {
                write_hook_failure_diag(
                    &hook.name,
                    HookEvent::PreResolve,
                    policy,
                    &fail,
                    style,
                    err_out,
                );
                match policy {
                    HookOnError::Abort => {
                        return Err(HookRunError::Aborted {
                            hook: hook.name.clone(),
                            message: fail.reason,
                        });
                    }
                    HookOnError::Warn => {
                        outcome
                            .warnings
                            .push(format!("hook '{}': {}", hook.name, fail.reason));
                    }
                }
            }
        }
    }

    Ok(outcome)
}

/// Runs all subscribed `post-weave` hooks sequentially in lexicographic order,
/// continuing through remaining hooks even after an `on_error = abort` failure
/// (`docs/HOOKS.md` §2.2 & §3.4.3).
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn run_post_weave(
    discovery: &HookDiscovery,
    ctx: &HookContext,
    payload: &PostWeavePayload,
    color: ColorChoice,
) -> Result<PostHookOutcome, HookRunError> {
    let req = PostWeaveRequest {
        schema_version: HOOK_SCHEMA_VERSION,
        event: HookEvent::PostWeave,
        command: ctx.command.clone(),
        root: ctx.root_str(),
        config_root: ctx.config_root_str(),
        sudo_user: ctx.sudo_user.clone(),
        oneshot: payload.oneshot,
        aborted: payload.aborted,
        explicit_targets: payload.explicit_targets.clone(),
        recorded_world: payload.recorded_world.clone(),
        merged: payload.merged.clone(),
        unmerged: payload.unmerged.clone(),
        failed: payload.failed.clone(),
    };
    let bytes = serde_json::to_vec(&req).expect("PostWeaveRequest serializes");
    let mut err = io::stderr().lock();
    run_post_event_with(
        discovery,
        HookEvent::PostWeave,
        ctx,
        bytes,
        Style::for_stderr(color),
        &mut err,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
}

/// Runs all subscribed `post-prune` hooks sequentially in lexicographic order,
/// continuing through remaining hooks even after an `on_error = abort` failure
/// (`docs/HOOKS.md` §2.2 & §3.4.4).
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn run_post_prune(
    discovery: &HookDiscovery,
    ctx: &HookContext,
    payload: &PostPrunePayload,
    color: ColorChoice,
) -> Result<PostHookOutcome, HookRunError> {
    let req = PostPruneRequest {
        schema_version: HOOK_SCHEMA_VERSION,
        event: HookEvent::PostPrune,
        command: ctx.command.clone(),
        root: ctx.root_str(),
        config_root: ctx.config_root_str(),
        sudo_user: ctx.sudo_user.clone(),
        aborted: payload.aborted,
        explicit_targets: payload.explicit_targets.clone(),
        unmerged: payload.unmerged.clone(),
        deselected: payload.deselected.clone(),
        failed: payload.failed.clone(),
    };
    let bytes = serde_json::to_vec(&req).expect("PostPruneRequest serializes");
    let mut err = io::stderr().lock();
    run_post_event_with(
        discovery,
        HookEvent::PostPrune,
        ctx,
        bytes,
        Style::for_stderr(color),
        &mut err,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
}

/// Runs all subscribed `post-deselect` hooks sequentially in lexicographic order,
/// continuing through remaining hooks even after an `on_error = abort` failure
/// (`docs/HOOKS.md` §2.2 & §3.4.5).
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn run_post_deselect(
    discovery: &HookDiscovery,
    ctx: &HookContext,
    deselected: &[String],
    color: ColorChoice,
) -> Result<PostHookOutcome, HookRunError> {
    let req = PostDeselectRequest {
        schema_version: HOOK_SCHEMA_VERSION,
        event: HookEvent::PostDeselect,
        command: ctx.command.clone(),
        root: ctx.root_str(),
        config_root: ctx.config_root_str(),
        sudo_user: ctx.sudo_user.clone(),
        deselected: deselected.to_vec(),
    };
    let bytes = serde_json::to_vec(&req).expect("PostDeselectRequest serializes");
    let mut err = io::stderr().lock();
    run_post_event_with(
        discovery,
        HookEvent::PostDeselect,
        ctx,
        bytes,
        Style::for_stderr(color),
        &mut err,
        ExecLimits::DEFAULT,
        || CancelSource::OsSignals,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_post_event_with(
    discovery: &HookDiscovery,
    event: HookEvent,
    ctx: &HookContext,
    payload: Vec<u8>,
    style: Style,
    err_out: &mut (impl Write + ?Sized),
    limits: ExecLimits,
    mut make_cancel: impl FnMut() -> CancelSource,
) -> Result<PostHookOutcome, HookRunError> {
    let mut outcome = PostHookOutcome::default();
    let hooks = discovery.for_event(event);
    for hook in hooks {
        let policy = hook.effective_on_error(event);
        match invoke_hook_bytes(hook, event, ctx, payload.clone(), limits, make_cancel()) {
            Ok(ok) => {
                write_hook_stderr(&hook.name, &ok.stderr_text, err_out);
                outcome.executed += 1;
            }
            Err(InvokeError::Cancelled(sig)) => {
                write_cancel_diag(&hook.name, event, sig, style, err_out);
                return Err(HookRunError::Cancelled {
                    signal: sig,
                    exit_code: sig.exit_code(),
                });
            }
            Err(InvokeError::Failed(fail)) => {
                outcome.executed += 1;
                write_hook_failure_diag(&hook.name, event, policy, &fail, style, err_out);
                outcome.failures.push(PostHookFailure {
                    hook: hook.name.clone(),
                    message: fail.reason,
                    policy,
                });
                // §2.2: Even when `on_error = abort`, MUST continue executing all
                // remaining subscribed `post-*` hooks in lexicographic order.
            }
        }
    }
    Ok(outcome)
}
