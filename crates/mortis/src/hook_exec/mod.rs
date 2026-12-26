//! Lifecycle hook execution engine, `config-writer` dispatch + built-in
//! `zz-mortis` fallback writer, and bounded `--autounmask-write` re-solve loop
//! (`docs/HOOKS.md`).

mod autounmask;
mod config_writer;
mod events;
mod runner;

#[cfg(test)]
mod tests_autounmask;
#[cfg(test)]
mod tests_events;
#[cfg(test)]
mod tests_runner;
#[cfg(test)]
mod tests_support;
#[cfg(test)]
mod tests_writer;

use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use mortis_store::hooks::{HookDiscovery, discover_hooks, normalize_abs_path};

use crate::output::{ColorChoice, Style};

#[allow(unused_imports)] // Wired in Stage 4
pub(crate) use autounmask::{
    AutounmaskContinue, AutounmaskOptions, AutounmaskOutcome, MAX_AUTOUNMASK_ROUNDS,
    resolve_with_autounmask,
};
#[allow(unused_imports)] // Wired in Stage 4
pub(crate) use config_writer::{
    BUILTIN_WRITER_LABEL, ConfigWriteOutcome, apply_config_changes, config_writer_target_label,
    write_builtin_zz_mortis,
};
#[allow(unused_imports)] // Wired in Stage 4
pub(crate) use events::{
    HookRunError, PostHookFailure, PostHookOutcome, PostPrunePayload, PostWeavePayload,
    PreResolveOutcome, emit_pre_hook_abort, finish_post_hooks, hooks_disabled, run_post_deselect,
    run_post_prune, run_post_weave, run_pre_resolve,
};
#[allow(unused_imports)] // Wired in Stage 4
pub(crate) use runner::{CancelSignal, MAX_HOOK_STDERR_BYTES, MAX_HOOK_STDOUT_BYTES};

/// Normalized invocation metadata shared across all lifecycle hook events
/// (`docs/HOOKS.md` §3.2 & §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Wired in Stage 4
pub(crate) struct HookContext {
    /// Canonical command name (`upgrade`, `weave`, `prune`, `resolve`, `fetch`, `deselect`).
    pub(crate) command: String,
    /// Lexically normalized absolute target root (`MORTIS_ROOT` / JSON `root`).
    pub(crate) root: PathBuf,
    /// Lexically normalized absolute Portage config root (`MORTIS_CONFIG_ROOT` / JSON `config_root`).
    pub(crate) config_root: PathBuf,
    /// Non-empty `SUDO_USER` (falling back to non-empty `DOAS_USER`), or `None`.
    pub(crate) sudo_user: Option<String>,
}

#[allow(dead_code)] // Wired in Stage 4
impl HookContext {
    /// Builds a [`HookContext`] using the current working directory to lexically
    /// normalize `root` and `config_root` (without `fs::canonicalize`) and
    /// detecting `SUDO_USER` / `DOAS_USER` from the process environment.
    pub(crate) fn new(command: impl Into<String>, root: &Path, config_root: &Path) -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        Self::with_cwd_and_sudo(command, root, config_root, &cwd, detect_sudo_user())
    }

    /// Deterministic constructor accepting explicit `cwd` and `sudo_user`.
    pub(crate) fn with_cwd_and_sudo(
        command: impl Into<String>,
        root: &Path,
        config_root: &Path,
        cwd: &Path,
        sudo_user: Option<String>,
    ) -> Self {
        Self {
            command: command.into(),
            root: normalize_abs_path(root, cwd),
            config_root: normalize_abs_path(config_root, cwd),
            sudo_user,
        }
    }

    /// Returns `self.root` as a UTF-8 string for wire payloads and environment variables.
    pub(crate) fn root_str(&self) -> String {
        self.root.to_string_lossy().into_owned()
    }

    /// Returns `self.config_root` as a UTF-8 string for wire payloads and environment variables.
    pub(crate) fn config_root_str(&self) -> String {
        self.config_root.to_string_lossy().into_owned()
    }
}

/// Detects `sudo_user` from the process environment (`SUDO_USER`, falling back
/// to `DOAS_USER`, ignoring empty values) per `docs/HOOKS.md` §3.3.
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn detect_sudo_user() -> Option<String> {
    resolve_sudo_user(
        std::env::var_os("SUDO_USER").as_deref(),
        std::env::var_os("DOAS_USER").as_deref(),
    )
}

/// Pure `sudo_user` resolution helper (`SUDO_USER` -> `DOAS_USER` -> `None`).
pub(crate) fn resolve_sudo_user(
    sudo_user: Option<&OsStr>,
    doas_user: Option<&OsStr>,
) -> Option<String> {
    let non_empty = |v: Option<&OsStr>| -> Option<String> {
        let s = v?.to_string_lossy();
        (!s.is_empty()).then(|| s.into_owned())
    };
    non_empty(sudo_user).or_else(|| non_empty(doas_user))
}

/// Discovers hooks for a command honoring `--no-hooks` / `MORTIS_NO_HOOKS=1`
/// and printing non-fatal discovery warnings to `stderr` (`docs/HOOKS.md` §2.1 & §2.4).
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn discover_for_command(
    config_root: &Path,
    no_hooks_cli: bool,
    fail_closed: bool,
    color: ColorChoice,
) -> Result<HookDiscovery, String> {
    if hooks_disabled(no_hooks_cli) {
        return Ok(HookDiscovery::default());
    }
    let discovery = discover_hooks(config_root, fail_closed).map_err(|e| e.to_string())?;
    if !discovery.warnings.is_empty() {
        let style = Style::for_stderr(color);
        let mut err = io::stderr().lock();
        for w in &discovery.warnings {
            let _ = writeln!(err, "{} {w}", style.paint("33;1", "!!!"));
        }
    }
    Ok(discovery)
}
