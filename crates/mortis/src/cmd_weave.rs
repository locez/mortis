//! `mortis weave` and `mortis upgrade` command handler + shared wave scheduler
//! runner with cold-start recovery, `upgrade --sync`, `pre-resolve`,
//! `--autounmask-write` / `config-writer`, and `post-weave` hook integration.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use mortis_exec::Scheduler;
use mortis_kernel::Capabilities;
use mortis_plan::{ActionKind, ExecOptions, ExecReport, ResolvePlan};
use mortis_solver::{Engine as SolverEngine, SolverData};
use mortis_store::config::PortageConfig;

use crate::args::{CommandKind, Output, Verbosity, WeaveArgs};
use crate::hook_exec::{AutounmaskOutcome, PostWeavePayload};
use crate::output::ColorChoice;
use crate::spinner::Spinner;
use crate::startup::{
    ColdStartOutcome, WritableStartupArgs, canonicalize_hook_targets, cold_start_writable,
    emit_signal_notice, empty_exec_report, finish_post_hook_result, register_term_signals,
    solver_config, wait_term_signal,
};
use crate::sync::{DEFAULT_SYNC_JOBS, SyncOptions, run_sync_for_upgrade};
use crate::weave_dash::DashMode;
use crate::{default_opts, hook_exec, prompt, resolve_out, weave_out, wiring};

impl WritableStartupArgs for WeaveArgs {
    fn command_label(&self) -> &'static str {
        self.invoked_as.label()
    }
    fn targets(&self) -> &[String] {
        &self.request.targets
    }
    fn no_hooks(&self) -> bool {
        self.no_hooks
    }
    fn is_read_only(&self) -> bool {
        self.pretend || self.exec.dry_run
    }
    fn preflight_fields(&mut self) -> (&mut bool, &mut bool, Output, bool, ColorChoice) {
        (
            &mut self.pretend,
            &mut self.ask,
            self.output,
            self.explicit.ask,
            self.color,
        )
    }
    fn replay_defaults(
        baseline: &Self,
        config: &PortageConfig,
        preflight_downgraded_pretend: bool,
    ) -> Self {
        default_opts::replay_weave_defaults(baseline, config, preflight_downgraded_pretend)
    }
}

/// Runs `mortis weave` / `mortis upgrade`: optional `upgrade --sync`,
/// cold-start `pre-resolve` hooks, native resolve / `--autounmask-write` loop,
/// optional `--ask` confirmation, pipelined wave execution, and `post-weave`.
pub(crate) fn weave_cmd(args: WeaveArgs) -> Result<u8, String> {
    let t0 = Instant::now();
    let cfg = solver_config(&args.paths);

    // Strict pipeline order for `mortis upgrade --sync`:
    // preflight -> sync -> pre-resolve -> resolve/autounmask -> weave -> post-weave.
    let (config, mut args, discovery, hook_ctx) = match cold_start_writable(&cfg, args, |a| {
        if !a.sync {
            return Ok(None);
        }
        let sync_jobs = if a.explicit.jobs {
            a.exec.jobs
        } else {
            DEFAULT_SYNC_JOBS
        };
        let code = run_sync_for_upgrade(SyncOptions {
            repos: Vec::new(),
            config_root: cfg.config_root.clone(),
            root: cfg.root.clone(),
            repo_overrides: cfg.repo_overrides.clone(),
            jobs: sync_jobs,
            dry_run: a.pretend || a.exec.dry_run,
            json: false,
            verbosity: a.verbosity,
            color: a.color,
        })?;
        Ok((code != 0).then_some(code))
    })? {
        ColdStartOutcome::Ready(ready) => (ready.config, ready.args, ready.discovery, ready.ctx),
        ColdStartOutcome::Stop(code) => return Ok(code),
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
            AutounmaskOutcome::Resolved(plan) => *plan,
            AutounmaskOutcome::Stop { exit_code } => return Ok(exit_code),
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
    Ok(finish_post_hook_result(
        hook_exec::run_post_weave(&discovery, &hook_ctx, &payload, args.color),
        args.output,
        base_exit,
    ))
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
    canonicalize_hook_targets(data, targets)
        .into_iter()
        .filter(|t| !t.starts_with('@'))
        .collect()
}
