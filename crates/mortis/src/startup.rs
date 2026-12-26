//! Shared startup utilities, root resolution, target canonicalization for
//! lifecycle hooks, probe target extraction, and Tokio signal helpers.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use mortis_plan::{ExecReport, ExecSummary, SCHEMA_VERSION};
use mortis_solver::{SolverConfig, SolverData, canonicalize_target};
use mortis_store::config::PortageConfig;
use mortis_store::hooks::{HookDiscovery, is_effective_root};

use crate::args::prune::{FlagTokenScanner, ScannedToken};
use crate::args::{CommandKind, NativePaths, Output};
use crate::hook_exec::{HookContext, HookRunError, PostHookOutcome, PreResolveOutcome};
use crate::output::{ColorChoice, Style};
use crate::{hook_exec, prompt, weave_out, wiring};

/// Resolves [`SolverConfig`] from explicit CLI overrides, falling back to
/// non-empty `PORTAGE_CONFIGROOT` / `ROOT` process env vars, then `/`.
pub(crate) fn solver_config(paths: &NativePaths) -> SolverConfig {
    solver_config_with(paths, |k| std::env::var_os(k))
}

pub(crate) fn solver_config_with(
    paths: &NativePaths,
    env: impl Fn(&str) -> Option<OsString>,
) -> SolverConfig {
    let resolve_root = |cli: &Option<PathBuf>, var: &str| {
        cli.clone()
            .or_else(|| env(var).filter(|v| !v.is_empty()).map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/"))
    };
    SolverConfig {
        config_root: resolve_root(&paths.config_root, "PORTAGE_CONFIGROOT"),
        root: resolve_root(&paths.root, "ROOT"),
        repo_overrides: paths.repo_overrides.clone(),
    }
}

/// Computes effective `EROOT` (`<root>/<eprefix>` when `EPREFIX` is set).
pub(crate) fn effective_eroot(config: &PortageConfig) -> PathBuf {
    let eprefix = config.var("EPREFIX").unwrap_or("").trim_start_matches('/');
    if eprefix.is_empty() {
        config.root.clone()
    } else {
        config.root.join(eprefix)
    }
}

/// Constructs an empty [`ExecReport`] for no-op plans (`Nothing to merge.` /
/// `Nothing to clean.`).
pub(crate) fn empty_exec_report(dry_run: bool) -> ExecReport {
    ExecReport {
        schema_version: SCHEMA_VERSION,
        dry_run,
        items: Vec::new(),
        summary: ExecSummary::default(),
        aborted: false,
        elogs: Vec::new(),
        protected_files: Vec::new(),
        preserved_libs: Vec::new(),
        world_notices: Vec::new(),
        recorded_world: Vec::new(),
        deselected_world: Vec::new(),
    }
}

/// Outcome of discovering hooks and executing the `pre-resolve` lifecycle phase.
pub(crate) enum PreResolvePhase {
    /// Proceed with execution using the discovered hooks, context, and outcome.
    Continue {
        discovery: HookDiscovery,
        ctx: HookContext,
        outcome: PreResolveOutcome,
    },
    /// Stop immediately with the given exit code (`1`, `130`, or `143`).
    /// Any `--json` / `--ndjson` error payload has already been emitted.
    Stop(u8),
}

/// Runs hook discovery (`fail_closed = euid == 0 || !read_only`) and
/// `pre-resolve` hooks for a command (`docs/HOOKS.md` §2.1, §2.4, §3.1, §3.4.1).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_pre_resolve_phase(
    command: &str,
    cfg: &SolverConfig,
    no_hooks: bool,
    read_only: bool,
    targets: &[String],
    initial_config_ok: bool,
    output: Output,
    color: ColorChoice,
) -> Result<PreResolvePhase, String> {
    let fail_closed = is_effective_root() || !read_only;
    let discovery =
        hook_exec::discover_for_command(&cfg.config_root, no_hooks, fail_closed, color)?;
    let ctx = HookContext::new(command, &cfg.root, &cfg.config_root);
    match hook_exec::run_pre_resolve(
        &discovery,
        &ctx,
        read_only,
        targets,
        initial_config_ok,
        color,
    ) {
        Ok(outcome) => Ok(PreResolvePhase::Continue {
            discovery,
            ctx,
            outcome,
        }),
        Err(HookRunError::Cancelled(sig)) => Ok(PreResolvePhase::Stop(sig.exit_code())),
        Err(HookRunError::Aborted { hook, message }) => {
            hook_exec::emit_pre_hook_abort(output, &hook, &message);
            Ok(PreResolvePhase::Stop(1))
        }
    }
}

/// Resolved startup payload returned inside [`ColdStartOutcome::Ready`].
pub(crate) struct ColdStartReady<A> {
    pub(crate) config: PortageConfig,
    pub(crate) args: A,
    pub(crate) discovery: HookDiscovery,
    pub(crate) ctx: HookContext,
}

/// Outcome of the shared two-phase cold-start startup sequence (`load -> replay
/// -> optional write preflight -> pre-resolve -> conditional reload/replay`).
pub(crate) enum ColdStartOutcome<A> {
    /// Proceed with the resolved `PortageConfig`, finalized args, and hook context.
    Ready(Box<ColdStartReady<A>>),
    /// Stop immediately with the given exit code (`1`, `130`, or `143`).
    Stop(u8),
}

/// Command arguments participating in writable two-phase cold-start recovery
/// (`weave`/`upgrade` and `prune`).
pub(crate) trait WritableStartupArgs: Clone {
    fn command_label(&self) -> &'static str;
    fn targets(&self) -> &[String];
    fn no_hooks(&self) -> bool;
    fn is_read_only(&self) -> bool;
    fn preflight_fields(&mut self) -> (&mut bool, &mut bool, Output, bool, ColorChoice);
    fn replay_defaults(
        baseline: &Self,
        config: &PortageConfig,
        preflight_downgraded_pretend: bool,
    ) -> Self;
}

fn preflight_vdb<A: WritableStartupArgs>(
    args: &mut A,
    eroot: &Path,
    downgraded: &mut bool,
) -> Result<bool, String> {
    let (pretend, ask, output, explicit_ask, color) = args.preflight_fields();
    let ok = prompt::preflight_writable(
        &eroot.join("var/db/pkg"),
        pretend,
        ask,
        output == Output::Human,
        explicit_ask,
        color,
    )?;
    if ok && *pretend {
        *downgraded = true;
    }
    Ok(ok)
}

/// Runs the two-phase writable cold-start sequence (`load -> replay -> write
/// preflight -> optional pre-step (e.g. `upgrade --sync`) -> `pre-resolve` ->
/// conditional reload/replay/re-preflight`) shared by `weave`/`upgrade` and
/// `prune`.
pub(crate) fn cold_start_writable<A: WritableStartupArgs>(
    cfg: &SolverConfig,
    baseline: A,
    before_pre_resolve: impl FnOnce(&A) -> Result<Option<u8>, String>,
) -> Result<ColdStartOutcome<A>, String> {
    let initial_config = wiring::load_portage_config(cfg);
    let initial_config_ok = initial_config.is_ok();
    let mut args = baseline.clone();
    let mut preflight_downgraded_pretend = false;
    let mut checked_eroot: Option<PathBuf> = None;

    let initial_eroot = match &initial_config {
        Ok(config) => {
            args = A::replay_defaults(&baseline, config, false);
            effective_eroot(config)
        }
        Err(_) => cfg.root.clone(),
    };
    if !args.is_read_only() {
        if !preflight_vdb(&mut args, &initial_eroot, &mut preflight_downgraded_pretend)? {
            return Ok(ColdStartOutcome::Stop(1));
        }
        checked_eroot = Some(initial_eroot);
    }

    if let Some(code) = before_pre_resolve(&args)? {
        return Ok(ColdStartOutcome::Stop(code));
    }

    let (_, _, output, _, color) = args.preflight_fields();
    let (discovery, ctx, pre_outcome) = match run_pre_resolve_phase(
        args.command_label(),
        cfg,
        args.no_hooks(),
        args.is_read_only(),
        baseline.targets(),
        initial_config_ok,
        output,
        color,
    )? {
        PreResolvePhase::Continue {
            discovery,
            ctx,
            outcome,
        } => (discovery, ctx, outcome),
        PreResolvePhase::Stop(code) => return Ok(ColdStartOutcome::Stop(code)),
    };

    let config = if pre_outcome.any_changed || !initial_config_ok {
        let reloaded = wiring::load_portage_config(cfg)?;
        args = A::replay_defaults(&baseline, &reloaded, preflight_downgraded_pretend);
        if !args.is_read_only() {
            let eroot = effective_eroot(&reloaded);
            if checked_eroot.as_ref() != Some(&eroot)
                && !preflight_vdb(&mut args, &eroot, &mut preflight_downgraded_pretend)?
            {
                return Ok(ColdStartOutcome::Stop(1));
            }
        }
        reloaded
    } else {
        initial_config.expect("initial_config_ok was true")
    };

    Ok(ColdStartOutcome::Ready(Box::new(ColdStartReady {
        config,
        args,
        discovery,
        ctx,
    })))
}

/// Runs the two-phase read-only cold-start sequence (`load -> replay ->
/// `pre-resolve` -> conditional reload/replay`) shared by `resolve` and native
/// `fetch`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cold_start_readonly<A>(
    command: &str,
    cfg: &SolverConfig,
    no_hooks: bool,
    read_only: bool,
    targets: &[String],
    output: Output,
    mut args: A,
    color_of: impl Fn(&A) -> ColorChoice,
    mut replay: impl FnMut(&PortageConfig) -> A,
) -> Result<ColdStartOutcome<A>, String> {
    let initial_config = wiring::load_portage_config(cfg);
    let initial_config_ok = initial_config.is_ok();
    if let Ok(ref config) = initial_config {
        args = replay(config);
    }

    let (discovery, ctx, pre_outcome) = match run_pre_resolve_phase(
        command,
        cfg,
        no_hooks,
        read_only,
        targets,
        initial_config_ok,
        output,
        color_of(&args),
    )? {
        PreResolvePhase::Continue {
            discovery,
            ctx,
            outcome,
        } => (discovery, ctx, outcome),
        PreResolvePhase::Stop(code) => return Ok(ColdStartOutcome::Stop(code)),
    };

    let config = if pre_outcome.any_changed || !initial_config_ok {
        let reloaded = wiring::load_portage_config(cfg)?;
        args = replay(&reloaded);
        reloaded
    } else {
        initial_config.expect("initial_config_ok was true")
    };

    Ok(ColdStartOutcome::Ready(Box::new(ColdStartReady {
        config,
        args,
        discovery,
        ctx,
    })))
}

/// Maps a `run_post_*` hook batch result to the final process exit code,
/// preserving single-document `--json` purity and `--ndjson` error lines.
pub(crate) fn finish_post_hook_result(
    result: Result<PostHookOutcome, HookRunError>,
    output: Output,
    base_exit: u8,
) -> u8 {
    match result {
        Ok(outcome) => hook_exec::finish_post_hooks(&outcome, output, base_exit),
        Err(HookRunError::Cancelled(sig)) => sig.exit_code(),
        Err(HookRunError::Aborted { .. }) => {
            if base_exit == 0 {
                1
            } else {
                base_exit
            }
        }
    }
}

/// Canonicalizes CLI targets symmetrically for `post-weave` and `post-prune`
/// payloads (`docs/HOOKS.md` §3.4.3 & §3.4.4):
/// - Bare Portage aliases `world` and `system` normalize to `@world` and `@system`.
/// - `@set` targets pass through trimmed.
/// - Bare package names resolve to canonical `cat/pkg[:slot][::repo]` when known.
pub(crate) fn canonicalize_hook_targets(data: &SolverData, targets: &[String]) -> Vec<String> {
    targets
        .iter()
        .filter_map(|t| {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed == "world" {
                return Some("@world".to_owned());
            }
            if trimmed == "system" {
                return Some("@system".to_owned());
            }
            if trimmed.starts_with('@') {
                return Some(trimmed.to_owned());
            }
            Some(canonicalize_target(data, trimmed).unwrap_or_else(|_| trimmed.to_owned()))
        })
        .collect()
}

/// Extracts non-flag target tokens from raw `emerge` arguments passed to
/// `mortis fetch --solver=portage` (`docs/HOOKS.md` §2.4 & §3.4.1).
pub(crate) fn probe_targets(emerge_args: &[OsString]) -> Vec<String> {
    let mut out = Vec::new();
    let mut scanner = FlagTokenScanner::default();
    for raw in emerge_args {
        let tok = raw.to_string_lossy();
        if matches!(
            scanner.classify(Some(tok.as_ref())),
            ScannedToken::Positional
        ) && !tok.is_empty()
        {
            out.push(tok.into_owned());
        }
    }
    out
}

pub(crate) fn emit_signal_notice(
    dash: &Option<weave_out::LiveDashboard>,
    invoked_as: CommandKind,
    color: ColorChoice,
    sig: &str,
) {
    let prefix = format!("mortis {}:", invoked_as.label());
    let msg = format!(
        "{} {sig} received; finishing active merge and stopping...",
        Style::for_stderr(color).paint("33;1", &prefix)
    );
    if let Some(d) = dash {
        d.print_line(&msg);
    } else {
        eprintln!("\n{msg}");
    }
}

pub(crate) type TermSignals = (
    Option<tokio::signal::unix::Signal>,
    Option<tokio::signal::unix::Signal>,
);

/// Synchronously installs `SIGINT` and `SIGTERM` listeners inside the active
/// Tokio runtime so terminal dashboards always clean up on Ctrl-C / `SIGTERM`.
pub(crate) fn register_term_signals() -> TermSignals {
    use tokio::signal::unix::{SignalKind, signal};
    (
        signal(SignalKind::interrupt()).ok(),
        signal(SignalKind::terminate()).ok(),
    )
}

pub(crate) async fn race_term_signal<F, T>(
    fut: F,
    (mut sigint, mut sigterm): TermSignals,
) -> Result<T, &'static str>
where
    F: std::future::Future<Output = T>,
{
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(out) = fut.as_mut().poll(cx) {
            return std::task::Poll::Ready(Ok(out));
        }
        if let Some(s) = sigint.as_mut()
            && s.poll_recv(cx).is_ready()
        {
            return std::task::Poll::Ready(Err("SIGINT"));
        }
        if let Some(s) = sigterm.as_mut()
            && s.poll_recv(cx).is_ready()
        {
            return std::task::Poll::Ready(Err("SIGTERM"));
        }
        std::task::Poll::Pending
    })
    .await
}

/// Maps `"SIGINT"` / `"SIGTERM"` returned by [`race_term_signal`] /
/// [`wait_term_signal`] to standard POSIX shell exit codes (`130` / `143`).
pub(crate) fn term_signal_exit_code(sig: &str) -> u8 {
    if sig == "SIGINT" { 130 } else { 143 }
}

pub(crate) async fn wait_term_signal(sigs: TermSignals) -> &'static str {
    match race_term_signal(std::future::pending::<()>(), sigs).await {
        Ok(()) => unreachable!(),
        Err(sig) => sig,
    }
}

#[cfg(test)]
mod tests {
    use mortis_solver::Engine as SolverEngine;

    use super::*;

    #[test]
    fn solver_config_honors_cli_then_non_empty_env_then_root() {
        let empty = NativePaths::default();
        let from_env = solver_config_with(&empty, |k| match k {
            "PORTAGE_CONFIGROOT" => Some(OsString::from("/env-cr")),
            "ROOT" => Some(OsString::from("/env-root")),
            _ => None,
        });
        assert_eq!(from_env.config_root, PathBuf::from("/env-cr"));
        assert_eq!(from_env.root, PathBuf::from("/env-root"));

        let empty_env = solver_config_with(&empty, |_| Some(OsString::new()));
        assert_eq!(empty_env.config_root, PathBuf::from("/"));
        assert_eq!(empty_env.root, PathBuf::from("/"));

        let cli = NativePaths {
            config_root: Some(PathBuf::from("/cli-cr")),
            root: None,
            repo_overrides: vec![("r".into(), PathBuf::from("/repo"))],
        };
        let merged = solver_config_with(&cli, |k| match k {
            "PORTAGE_CONFIGROOT" => Some(OsString::from("/env-cr")),
            "ROOT" => Some(OsString::from("/env-root")),
            _ => None,
        });
        assert_eq!(merged.config_root, PathBuf::from("/cli-cr"));
        assert_eq!(merged.root, PathBuf::from("/env-root"));
        assert_eq!(merged.repo_overrides.len(), 1);
    }

    #[test]
    fn canonicalize_hook_targets_normalizes_bare_sets_and_atoms() {
        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        fn copy_tree(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let dest = to.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy_tree(&entry.path(), &dest);
                } else {
                    std::fs::copy(entry.path(), dest).unwrap();
                }
            }
        }

        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portage");
        let tmp = TempDir(
            std::env::temp_dir().join(format!("mortis-startup-canon-{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&tmp.0);
        copy_tree(&fixture, &tmp.0);

        let cfg = SolverConfig {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            repo_overrides: vec![("test".into(), tmp.0.join("repo"))],
        };
        let (data, _) = SolverEngine::new(cfg).load_data().unwrap();
        let raw: Vec<String> = [
            "world",
            "system",
            "@world",
            "@selected",
            "delta",
            "delta:0",
            "delta::test",
            "app-misc/alpha",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let canon = canonicalize_hook_targets(&data, &raw);
        assert_eq!(
            canon,
            [
                "@world",
                "@system",
                "@world",
                "@selected",
                "dev-libs/delta",
                "dev-libs/delta:0",
                "dev-libs/delta::test",
                "app-misc/alpha",
            ]
        );
    }

    #[test]
    fn probe_targets_filters_flags_and_option_values() {
        let args: Vec<OsString> = [
            "-uDN",
            "--jobs",
            "4",
            "--backtrack",
            "30",
            "--with-bdeps",
            "y",
            "@world",
            "app-misc/hello",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        assert_eq!(probe_targets(&args), ["@world", "app-misc/hello"]);

        let bare_j: Vec<OsString> = ["-j", "@system"].into_iter().map(OsString::from).collect();
        assert_eq!(probe_targets(&bare_j), ["@system"]);
    }
}
