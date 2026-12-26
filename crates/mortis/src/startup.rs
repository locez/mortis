//! Shared startup utilities, root resolution, target canonicalization for
//! lifecycle hooks, probe target extraction, and Tokio signal helpers.

use std::ffi::OsString;
use std::path::PathBuf;

use mortis_plan::{ExecReport, ExecSummary, SCHEMA_VERSION};
use mortis_solver::{SolverConfig, SolverData, canonicalize_target};
use mortis_store::config::PortageConfig;
use mortis_store::hooks::{HookDiscovery, is_effective_root};

use crate::args::{CommandKind, NativePaths, Output};
use crate::hook_exec::{HookContext, HookRunError, PreResolveOutcome};
use crate::output::{ColorChoice, Style};
use crate::{hook_exec, weave_out};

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
        Err(HookRunError::Cancelled { exit_code, .. }) => Ok(PreResolvePhase::Stop(exit_code)),
        Err(HookRunError::Aborted { hook, message }) => {
            hook_exec::emit_pre_hook_abort(output, &hook, &message);
            Ok(PreResolvePhase::Stop(1))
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
    let mut after_dd = false;
    let mut skip_next = false;
    let mut skip_next_if_digits = false;

    for raw in emerge_args {
        let tok = raw.to_string_lossy();
        if after_dd {
            if !tok.is_empty() {
                out.push(tok.into_owned());
            }
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if skip_next_if_digits {
            skip_next_if_digits = false;
            if !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
        }
        if tok == "--" {
            after_dd = true;
            continue;
        }
        if tok.starts_with('-') {
            if matches!(tok.as_ref(), "-j" | "--jobs") {
                skip_next_if_digits = true;
            } else if matches!(
                tok.as_ref(),
                "--config-root"
                    | "--root"
                    | "--repo-override"
                    | "--exclude"
                    | "--dynamic-deps"
                    | "--with-bdeps"
                    | "--binpkg-respect-use"
                    | "--color"
                    | "--backtrack"
                    | "--load-average"
                    | "-l"
            ) {
                skip_next = true;
            }
            continue;
        }
        if !tok.is_empty() {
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
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portage");
        let cfg = SolverConfig {
            config_root: fixture.clone(),
            root: fixture.clone(),
            repo_overrides: vec![("test".into(), fixture.join("repo"))],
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
