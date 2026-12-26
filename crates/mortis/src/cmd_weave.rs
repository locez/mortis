//! `mortis weave` and `mortis upgrade` command handler + shared wave scheduler
//! runner with cold-start recovery, `upgrade --sync`, `pre-resolve`,
//! `--autounmask-write` / `config-writer`, and `post-weave` hook integration.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use mortis_exec::Scheduler;
use mortis_kernel::Capabilities;
use mortis_plan::{ActionKind, ExecOptions, ExecReport, ResolvePlan};
use mortis_solver::{Engine as SolverEngine, SolverData, canonicalize_target};

use crate::args::{CommandKind, Output, Verbosity, WeaveArgs};
use crate::hook_exec::{AutounmaskOutcome, HookRunError, PostWeavePayload};
use crate::output::ColorChoice;
use crate::spinner::Spinner;
use crate::startup::{
    PreResolvePhase, canonicalize_hook_targets, effective_eroot, emit_signal_notice,
    empty_exec_report, register_term_signals, run_pre_resolve_phase, solver_config,
    wait_term_signal,
};
use crate::sync::{DEFAULT_SYNC_JOBS, SyncOptions, run_sync_for_upgrade};
use crate::weave_dash::DashMode;
use crate::{default_opts, hook_exec, prompt, resolve_out, weave_out, wiring};

/// Runs `mortis weave` / `mortis upgrade`: optional `upgrade --sync`,
/// cold-start `pre-resolve` hooks, native resolve / `--autounmask-write` loop,
/// optional `--ask` confirmation, pipelined wave execution, and `post-weave`.
pub(crate) fn weave_cmd(mut args: WeaveArgs) -> Result<u8, String> {
    let t0 = Instant::now();
    let baseline = args.clone();
    let cfg = solver_config(&args.paths);

    // Best-effort initial PortageConfig load + decoupled write preflight.
    let initial_config = wiring::load_portage_config(&cfg);
    let initial_config_ok = initial_config.is_ok();
    let mut preflight_downgraded_pretend = false;
    let mut checked_eroot: Option<PathBuf> = None;

    if let Ok(ref config) = initial_config {
        args = default_opts::replay_weave_defaults(&baseline, config, false);
        if !args.pretend && !args.exec.dry_run {
            let eroot = effective_eroot(config);
            if !prompt::preflight_writable(
                &eroot.join("var/db/pkg"),
                &mut args.pretend,
                &mut args.ask,
                args.output == Output::Human,
                args.explicit.ask,
                args.color,
            )? {
                return Ok(1);
            }
            if args.pretend {
                preflight_downgraded_pretend = true;
            }
            checked_eroot = Some(eroot);
        }
    } else if !args.pretend && !args.exec.dry_run {
        if !prompt::preflight_writable(
            &cfg.root.join("var/db/pkg"),
            &mut args.pretend,
            &mut args.ask,
            args.output == Output::Human,
            args.explicit.ask,
            args.color,
        )? {
            return Ok(1);
        }
        if args.pretend {
            preflight_downgraded_pretend = true;
        }
        checked_eroot = Some(cfg.root.clone());
    }

    // Strict pipeline order for `mortis upgrade --sync`:
    // sync -> pre-resolve -> resolve/autounmask -> weave -> post-weave.
    if args.sync {
        let sync_jobs = if args.explicit.jobs {
            args.exec.jobs
        } else {
            DEFAULT_SYNC_JOBS
        };
        let sync_code = run_sync_for_upgrade(SyncOptions {
            repos: Vec::new(),
            config_root: cfg.config_root.clone(),
            root: cfg.root.clone(),
            repo_overrides: cfg.repo_overrides.clone(),
            jobs: sync_jobs,
            dry_run: args.pretend || args.exec.dry_run,
            json: false,
            verbosity: args.verbosity,
            color: args.color,
        })?;
        if sync_code != 0 {
            return Ok(sync_code);
        }
    }

    let read_only = args.pretend || args.exec.dry_run;
    let (discovery, hook_ctx, pre_outcome) = match run_pre_resolve_phase(
        args.invoked_as.label(),
        &cfg,
        args.no_hooks,
        read_only,
        &baseline.request.targets,
        initial_config_ok,
        args.output,
        args.color,
    )? {
        PreResolvePhase::Continue {
            discovery,
            ctx,
            outcome,
        } => (discovery, ctx, outcome),
        PreResolvePhase::Stop(code) => return Ok(code),
    };

    let config = if pre_outcome.any_changed || !initial_config_ok {
        let reloaded = wiring::load_portage_config(&cfg)?;
        args =
            default_opts::replay_weave_defaults(&baseline, &reloaded, preflight_downgraded_pretend);
        if !args.pretend && !args.exec.dry_run {
            let eroot = effective_eroot(&reloaded);
            if checked_eroot.as_ref() != Some(&eroot)
                && !prompt::preflight_writable(
                    &eroot.join("var/db/pkg"),
                    &mut args.pretend,
                    &mut args.ask,
                    args.output == Output::Human,
                    args.explicit.ask,
                    args.color,
                )?
            {
                return Ok(1);
            }
        }
        reloaded
    } else {
        initial_config.expect("initial_config_ok was true")
    };

    let read_only = args.pretend || args.exec.dry_run;
    args.request.autounmask_license = Some(args.autounmask.license);

    let mut spin = Spinner::start(
        "Loading repositories...",
        args.output == Output::Human && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let (mut data, load_ms) = wiring::load_solver_data(config, t0)?;
    let solver = SolverEngine::new(cfg);

    let plan = if !read_only && args.autounmask.write {
        spin.stop();
        match hook_exec::resolve_with_autounmask(
            &solver,
            &mut data,
            &args.request,
            load_ms,
            args.autounmask,
            &discovery,
            &hook_ctx,
            read_only,
            args.ask,
            args.output,
            args.verbosity,
            args.color,
        )? {
            AutounmaskOutcome::Resolved(plan) => plan,
            AutounmaskOutcome::Stop { exit_code, .. } => return Ok(exit_code),
        }
    } else {
        spin.set_message("Resolving dependencies...");
        let mut plan = solver.resolve_with_hydration(&mut data, &args.request, load_ms);
        spin.stop();
        if !plan.is_resolved() {
            if !args.autounmask.write {
                resolve_out::append_autounmask_hint(&mut plan);
            }
            match args.output {
                Output::Human => resolve_out::render(&plan, false, args.verbosity, args.color)?,
                Output::Json => resolve_out::render(&plan, true, args.verbosity, args.color)?,
                Output::Ndjson => weave_out::unsat_ndjson(&plan),
            }
            return Ok(1);
        }
        plan
    };

    if args.pretend && !args.exec.dry_run {
        match args.output {
            Output::Human => {
                resolve_out::render(&plan, false, args.verbosity, args.color)?;
                return Ok(0);
            }
            Output::Json => {
                resolve_out::render(&plan, true, args.verbosity, args.color)?;
                return Ok(0);
            }
            Output::Ndjson => args.exec.dry_run = true,
        }
    }
    if args.output == Output::Human && args.ask {
        resolve_out::render(&plan, false, args.verbosity, args.color)?;
    }
    if plan.actions.is_empty() {
        if args.output != Output::Human {
            let report = empty_exec_report(args.exec.dry_run);
            weave_out::finish(
                args.output,
                &report,
                args.invoked_as,
                args.verbosity,
                args.color,
            )?;
        } else if !args.ask {
            resolve_out::render(&plan, false, args.verbosity, args.color)?;
        }
        return Ok(0);
    }
    if args.ask
        && !prompt::confirm_plan(
            "Would you like to merge these packages?",
            &plan,
            args.verbosity,
            args.color,
        )?
    {
        eprintln!("Quitting.");
        return Ok(0);
    }

    args.exec.run_tests |= data.config.features.contains("test");
    let needs_verifier =
        !args.exec.dry_run && plan.actions.iter().any(|a| a.kind == ActionKind::Binpkg);
    let world_targets = explicit_world_targets(&data, &args.request.targets);
    let hook_targets = canonicalize_hook_targets(&data, &args.request.targets);
    let caps = wiring::weave_capabilities(
        &data.config,
        args.merge_backend,
        DashMode::Weave,
        args.invoked_as,
        args.output,
        args.verbosity,
        args.color,
        plan.actions.len(),
        args.exec.jobs,
        needs_verifier,
        world_targets,
        Vec::new(),
    )
    .map_err(|e| e.to_string())?;
    let oneshot = args.exec.oneshot;
    let (base_exit, report) = run_scheduler(
        &data,
        &plan,
        args.exec,
        args.output,
        args.invoked_as,
        args.verbosity,
        args.color,
        &caps,
    )?;
    if report.dry_run {
        return Ok(base_exit);
    }
    let payload = PostWeavePayload::from_report(&report, oneshot, hook_targets);
    match hook_exec::run_post_weave(&discovery, &hook_ctx, &payload, args.color) {
        Ok(outcome) => Ok(hook_exec::finish_post_hooks(
            &outcome,
            args.output,
            base_exit,
        )),
        Err(HookRunError::Cancelled { exit_code, .. }) => Ok(exit_code),
        Err(HookRunError::Aborted { .. }) => Ok(if base_exit == 0 { 1 } else { base_exit }),
    }
}

/// Runs the async execution scheduler with live dashboard & signal handling,
/// renders the final report, and returns `(base_exit, ExecReport)` so callers
/// can run `post-weave` / `post-prune` hooks after `weave_out::finish`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_scheduler(
    data: &SolverData,
    plan: &ResolvePlan,
    exec: ExecOptions,
    output: Output,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    color: ColorChoice,
    caps: &Capabilities,
) -> Result<(u8, ExecReport), String> {
    let dashboard = caps.optional::<weave_out::LiveDashboard>().cloned();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    let cancel = Arc::new(AtomicBool::new(false));
    let dry_run = exec.dry_run;
    let scheduler = Scheduler::new(exec, Arc::clone(&cancel));
    let ticker = if dry_run {
        None
    } else {
        dashboard
            .as_ref()
            .map(weave_out::LiveDashboard::start_ticker)
    };
    let report = runtime
        .block_on(async {
            let sigs = register_term_signals();
            let c = Arc::clone(&cancel);
            let d = dashboard.clone();
            let sig_task = tokio::spawn(async move {
                let sig = wait_term_signal(sigs).await;
                if !c.swap(true, Ordering::SeqCst) {
                    emit_signal_notice(&d, invoked_as, color, sig);
                }
            });
            let res = scheduler.run(data, plan, caps).await;
            sig_task.abort();
            res
        })
        .map_err(|e| e.to_string());
    drop(ticker);
    if let Some(dash) = &dashboard {
        dash.close();
    }
    let report = report?;
    if output == Output::Human && report.dry_run {
        resolve_out::render_dry_run(plan, &report, invoked_as, verbosity, color)?;
    } else {
        weave_out::finish(output, &report, invoked_as, verbosity, color)?;
    }
    let code = if report.is_success() { 0 } else { 1 };
    Ok((code, report))
}

/// Canonicalizes explicit non-set CLI targets against `data` so bare targets
/// (`ripgrep`, `python:3.13`, `mortis-bin::locez`) record canonical `cat/pkg`
/// entries in `@world`.
fn explicit_world_targets(data: &SolverData, targets: &[String]) -> Vec<String> {
    targets
        .iter()
        .filter_map(|t| {
            let trimmed = t.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('@')
                || matches!(trimmed, "world" | "system")
            {
                return None;
            }
            Some(canonicalize_target(data, trimmed).unwrap_or_else(|_| trimmed.to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use mortis_solver::SolverConfig;

    use super::*;

    #[test]
    fn explicit_world_targets_canonicalizes_bare_names_and_skips_sets() {
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portage");
        let cfg = SolverConfig {
            config_root: fixture.clone(),
            root: fixture.clone(),
            repo_overrides: vec![("test".into(), fixture.join("repo"))],
        };
        let (data, _) = SolverEngine::new(cfg).load_data().unwrap();
        let raw: Vec<String> = [
            "@world",
            "world",
            "system",
            "delta",
            "delta:0",
            "delta::test",
            "app-misc/alpha",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let canon = explicit_world_targets(&data, &raw);
        assert_eq!(
            canon,
            [
                "dev-libs/delta",
                "dev-libs/delta:0",
                "dev-libs/delta::test",
                "app-misc/alpha",
            ]
        );
    }
}
