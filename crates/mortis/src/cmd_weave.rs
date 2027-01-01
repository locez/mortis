//! `mortis weave` and `mortis upgrade` command handler + shared wave scheduler
//! runner with cold-start recovery, `upgrade --sync`, `pre-resolve`,
//! `--autounmask-write` / `config-writer`, and `post-weave` hook integration.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use mortis_exec::mtimedb::MtimeDb;
use mortis_exec::{
    ActionFetcher, AdmissionConfig, BuildProfileCache, BuildRunner, EmergeLog, ExecEventSink,
    HostProbe, MergeProvider, Scheduler, WorldDeselect, WorldTargets,
};
use mortis_kernel::Capabilities;
use mortis_plan::{
    ActionKind, ExecOptions, ExecReport, FetchManifest, ResolvePlan, ResolveRequest,
};
use mortis_solver::{Engine as SolverEngine, SolverData};
use mortis_store::config::PortageConfig;
use mortis_store::hooks::HookDiscovery;
use mortis_store::signature::SignatureVerifier;
use serde_json::Value;

use crate::args::{CommandKind, Output, Verbosity, WeaveArgs};
use crate::completions::{split_atom_op, split_pf};
use crate::hook_exec::{AutounmaskContinue, AutounmaskOutcome, HookContext, PostWeavePayload};
use crate::output::ColorChoice;
use crate::resume::{ResumeTracker, clear_active_resume_locked, warn_mtimedb};
use crate::spinner::Spinner;
use crate::startup::{
    ColdStartOutcome, SignalHub, WritableStartupArgs, canonicalize_hook_targets,
    cold_start_writable, emit_signal_notice, emit_signal_wait_notice, empty_exec_report,
    finish_post_hook_result, glob_match, signal_hub, solver_config, term_signal_exit_code,
};
use crate::sync::{DEFAULT_SYNC_JOBS, SyncOptions, run_sync_for_upgrade};
use crate::weave_dash::DashMode;
use crate::{default_opts, hook_exec, output, prompt, resolve_out, weave_out, wiring};

/// Resumed `mtimedb` state handed from [`crate::resume::run_resume_weave`] to
/// [`execute_resolved_weave`].
pub(crate) struct ResumedContext {
    pub(crate) db: MtimeDb,
    pub(crate) favorites: Vec<String>,
    pub(crate) original_myopts: BTreeMap<String, Value>,
    pub(crate) preserved_binpkgs: Option<Vec<Value>>,
}

/// Controls how [`execute_resolved_weave`] persists `mtimedb` and `@world`
/// targets for a fresh `weave`/`upgrade` vs a `--resume` wave.
pub(crate) enum WeaveResumeContext {
    /// Fresh `weave`/`upgrade`: rotates previous `resume` -> `resume_backup`
    /// and uses `args.request.targets` for `@world` and `post-weave`.
    Fresh,
    /// Resumed wave: preserves `favorites` for `@world`/`post-weave` and
    /// updates `db.resume` in place without clobbering `resume_backup`.
    Resumed(Box<ResumedContext>),
}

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
        self.pretend || self.exec.dry_run || (self.autounmask.only && !self.autounmask.write)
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
            #[cfg(test)]
            ignore_host_env: false,
        })?;
        if code == 1 && a.output != Output::Human {
            return Err("repository sync failed".to_owned());
        }
        Ok((code != 0).then_some(code))
    })? {
        ColdStartOutcome::Ready(ready) => (ready.config, ready.args, ready.discovery, ready.ctx),
        ColdStartOutcome::Stop(code) => return Ok(code),
    };

    let read_only = args.pretend || args.exec.dry_run;
    output::emit_backtrack_notice(args.backtrack, args.verbosity, args.color);
    sync_autounmask_request(&mut args);

    let spin = Spinner::start(
        "Loading repositories...",
        args.output == Output::Human && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let binhost_overrides =
        wiring::refresh_binhosts_phase0(&config, &args.request, args.verbosity, args.color);
    let (mut data, load_ms) = wiring::load_solver_data_readonly(config, &binhost_overrides)?;
    let solver = SolverEngine::new(cfg);

    let plan = match resolve_weave_plan(
        &solver,
        &mut data,
        &args.request,
        load_ms,
        &args,
        &discovery,
        &hook_ctx,
        read_only,
        spin,
    )? {
        AutounmaskOutcome::Resolved(plan) => *plan,
        AutounmaskOutcome::Stop { exit_code } => return Ok(exit_code),
    };

    if args.autounmask.only {
        return finish_autounmask_only_resolved(&plan, &args);
    }

    execute_resolved_weave(
        data,
        plan,
        args,
        discovery,
        hook_ctx,
        WeaveResumeContext::Fresh,
    )
}

/// Synchronizes CLI/default-opts autounmask policy onto `args.request` and
/// emits Portage's `_emerge/actions.py:4044-4052` warning when `--autounmask=n`
/// disables an explicit `--autounmask-continue=y`.
pub(crate) fn sync_autounmask_request(args: &mut WeaveArgs) {
    args.request.autounmask.allow_license = Some(args.autounmask.license);
    if args.request.autounmask.enabled == Some(false)
        && args.autounmask.continue_mode == AutounmaskContinue::Yes
        && args.verbosity != Verbosity::Quiet
    {
        let warn = output::Style::for_stderr(args.color).paint("33;1", "warning:");
        eprintln!("mortis: {warn} --autounmask-continue has been disabled by --autounmask=n");
    }
}

/// Completes a resolved `--autounmask-only` run without merging packages,
/// writing `@world`, or mutating `mtimedb` (matching Portage
/// `_emerge/actions.py:337-340`).
pub(crate) fn finish_autounmask_only_resolved(
    plan: &ResolvePlan,
    args: &WeaveArgs,
) -> Result<u8, String> {
    match args.output {
        Output::Human => Ok(0),
        Output::Json => {
            resolve_out::render(plan, true, args.verbosity, args.tree, args.color)?;
            Ok(0)
        }
        Output::Ndjson => {
            let line = serde_json::json!({"event": "autounmask_only", "plan": plan});
            let _ = writeln!(io::stdout().lock(), "{line}");
            Ok(0)
        }
    }
}

/// Shared resolve + optional bounded `--autounmask-write` orchestration used by
/// both fresh `weave`/`upgrade` and `--resume`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_weave_plan(
    solver: &SolverEngine,
    data: &mut SolverData,
    request: &ResolveRequest,
    load_ms: u64,
    args: &WeaveArgs,
    discovery: &HookDiscovery,
    hook_ctx: &HookContext,
    read_only: bool,
    mut spin: Spinner,
) -> Result<AutounmaskOutcome, String> {
    if !read_only && args.autounmask.write {
        spin.stop();
        return hook_exec::resolve_with_autounmask(
            solver,
            data,
            request,
            load_ms,
            args.autounmask,
            discovery,
            hook_ctx,
            read_only,
            args.ask,
            args.output,
            args.verbosity,
            args.color,
        );
    }
    spin.set_message("Resolving dependencies...");
    let mut plan = solver.resolve_with_hydration(data, request, load_ms);
    spin.stop();
    if !plan.is_resolved() {
        if !args.autounmask.write {
            resolve_out::append_autounmask_hint(&mut plan);
        }
        match args.output {
            Output::Human => {
                resolve_out::render(&plan, false, args.verbosity, args.tree, args.color)?;
            }
            Output::Json => {
                resolve_out::render(&plan, true, args.verbosity, args.tree, args.color)?;
            }
            Output::Ndjson => weave_out::unsat_ndjson(&plan),
        }
        return Ok(AutounmaskOutcome::Stop {
            exit_code: u8::from(!args.autounmask.only),
        });
    }
    Ok(AutounmaskOutcome::Resolved(Box::new(plan)))
}

/// Shared execution pipeline for both `weave`/`upgrade` and `--resume`:
/// handles `-p`/`--pretend`, empty plans, `-a`/`--ask`, capability wiring,
/// live per-merge `mtimedb` persistence, scheduler execution, post-exec
/// `mtimedb` finalization (failed-first promotion / clear-on-success), and
/// `post-weave` lifecycle hooks.
pub(crate) fn execute_resolved_weave(
    data: SolverData,
    plan: ResolvePlan,
    mut args: WeaveArgs,
    discovery: HookDiscovery,
    hook_ctx: HookContext,
    resume_ctx: WeaveResumeContext,
) -> Result<u8, String> {
    if args.pretend && !args.exec.dry_run {
        match args.output {
            Output::Human => {
                resolve_out::render(&plan, false, args.verbosity, args.tree, args.color)?;
                return Ok(0);
            }
            Output::Json => {
                resolve_out::render(&plan, true, args.verbosity, args.tree, args.color)?;
                return Ok(0);
            }
            Output::Ndjson => args.exec.dry_run = true,
        }
    }
    if args.output == Output::Human && args.ask {
        resolve_out::render(&plan, false, args.verbosity, args.tree, args.color)?;
    }
    if plan.actions.is_empty() {
        return execute_empty_plan(
            &data,
            &plan,
            &args,
            &discovery,
            &hook_ctx,
            &resume_ctx,
            |q| prompt::confirm(q, args.color),
        );
    }
    if args.ask
        && !prompt::confirm_plan(
            "Would you like to merge these packages?",
            &plan,
            args.verbosity,
            args.tree,
            args.color,
        )?
    {
        eprintln!("Quitting.");
        return Ok(0);
    }

    args.exec.run_tests |= data.config.features.contains("test");
    let needs_verifier =
        !args.exec.dry_run && plan.actions.iter().any(|a| a.kind == ActionKind::Binpkg);
    let target_source: &[String] = match &resume_ctx {
        WeaveResumeContext::Fresh => &args.request.targets,
        WeaveResumeContext::Resumed(resumed) => &resumed.favorites,
    };
    let world_targets = explicit_world_targets(&data, target_source);
    let hook_targets = canonicalize_hook_targets(&data, target_source);
    let mut caps = wiring::weave_capabilities(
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

    if !args.exec.dry_run
        && mortis_store::sys::safe_fs::is_root_slash(&data.config.root)
        && let Some(path) = default_build_profile_cache_path()
    {
        let _ = caps.provide(BuildProfileCache(path));
    }

    let tracker = if args.exec.dry_run {
        None
    } else {
        let eroot = data.config.eroot();
        match resume_ctx {
            WeaveResumeContext::Fresh => ResumeTracker::begin_fresh(&eroot, &data, &plan, &args),
            WeaveResumeContext::Resumed(resumed) => ResumeTracker::begin_resumed(
                &eroot,
                resumed.db,
                &plan,
                resumed.favorites,
                resumed.original_myopts,
                resumed.preserved_binpkgs,
                &args,
            ),
        }
    };
    if let Some(ref tracker) = tracker {
        let inner = caps.optional::<Arc<dyn ExecEventSink>>().cloned();
        let dash = caps.optional::<weave_out::LiveDashboard>().cloned();
        let wrapped = tracker.observer_sink(inner, dash, args.color);
        caps = replace_exec_sink(&caps, wrapped);
    }

    let oneshot = args.exec.oneshot;
    let (base_exit, report) = run_scheduler_inner(
        &data,
        &plan,
        args.exec,
        args.output,
        args.invoked_as,
        args.verbosity,
        args.tree,
        args.color,
        &caps,
        tracker.as_ref(),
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

fn execute_empty_plan(
    data: &SolverData,
    plan: &ResolvePlan,
    args: &WeaveArgs,
    discovery: &HookDiscovery,
    hook_ctx: &HookContext,
    resume_ctx: &WeaveResumeContext,
    confirm_fn: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<u8, String> {
    let is_resumed = matches!(resume_ctx, WeaveResumeContext::Resumed(_));
    let target_source: &[String] = match resume_ctx {
        WeaveResumeContext::Fresh => &args.request.targets,
        WeaveResumeContext::Resumed(resumed) => &resumed.favorites,
    };
    let to_record = if !args.exec.dry_run && !args.exec.oneshot {
        empty_plan_world_records(data, target_source)
    } else {
        Vec::new()
    };

    if args.ask && !args.exec.dry_run && (!to_record.is_empty() || is_resumed) {
        if args.output == Output::Human && !to_record.is_empty() {
            let style = output::Style::for_stdout(args.color);
            let _ = writeln!(
                io::stdout().lock(),
                "{} {} {}",
                style.paint("32;1", ">>>"),
                style.paint("1", "Would record in @world:"),
                style.paint("36", &to_record.join(" ")),
            );
        }
        let question = match (!to_record.is_empty(), is_resumed) {
            (true, true) => {
                "Would you like to record these targets in @world and clear the saved resume list?"
            }
            (true, false) => "Would you like to record these targets in @world?",
            (false, true) => "Nothing left to merge. Clear saved resume list?",
            (false, false) => unreachable!(),
        };
        if !confirm_fn(question)? {
            eprintln!("Quitting.");
            return Ok(0);
        }
    }

    let mut world_outcome = mortis_merge::finalize::WorldUpdateOutcome::default();
    if !args.exec.dry_run {
        if is_resumed {
            let eroot = data.config.eroot();
            if let Err(err) = clear_active_resume_locked(&eroot) {
                warn_mtimedb(&format!("failed to clear mtimedb: {err}"), args.color);
            }
        }
        if !to_record.is_empty() {
            world_outcome = mortis_merge::finalize::update_world_locked_in_root(
                &data.config.root,
                &data.config.eroot(),
                &to_record,
                &[],
            )
            .map_err(|e| format!("world update: {e}"))?;
        }
    }

    let mut report = empty_exec_report(args.exec.dry_run);
    report.recorded_world = world_outcome.recorded_world;
    report.world_notices = world_outcome.world_notices;
    if args.output != Output::Human {
        weave_out::finish(
            args.output,
            &report,
            args.invoked_as,
            args.verbosity,
            args.color,
        )?;
    } else {
        if !args.ask {
            resolve_out::render(plan, false, args.verbosity, args.tree, args.color)?;
        }
        if !report.world_notices.is_empty() {
            let style = output::Style::for_stdout(args.color);
            let mut out = io::stdout().lock();
            for notice in &report.world_notices {
                let _ = writeln!(out, "{} {notice}", style.paint("32;1", ">>>"));
            }
        }
    }

    if !args.exec.dry_run && !report.recorded_world.is_empty() {
        let hook_targets = canonicalize_hook_targets(data, target_source);
        let payload = PostWeavePayload::from_report(&report, args.exec.oneshot, hook_targets);
        return Ok(finish_post_hook_result(
            hook_exec::run_post_weave(discovery, hook_ctx, &payload, args.color),
            args.output,
            0,
        ));
    }
    Ok(0)
}

fn default_build_profile_cache_path() -> Option<std::path::PathBuf> {
    if mortis_store::sys::safe_fs::is_effective_root() {
        return Some(std::path::PathBuf::from(
            "/var/cache/mortis/build-profiles.json",
        ));
    }
    std::env::var_os("XDG_CACHE_HOME")
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".cache"))
        })
        .map(|dir| dir.join("mortis").join("build-profiles.json"))
}

fn copy_cap<T: 'static + Send + Sync + Clone>(src: &Capabilities, dst: &mut Capabilities) {
    if let Some(val) = src.optional::<T>() {
        let _ = dst.provide(val.clone());
    }
}

/// Clones all scheduler/dashboard capabilities from `src` into a fresh
/// [`Capabilities`] container with `sink` installed as the active
/// `Arc<dyn ExecEventSink>`.
fn replace_exec_sink(src: &Capabilities, sink: Arc<dyn ExecEventSink>) -> Capabilities {
    let mut dst = Capabilities::default();
    copy_cap::<Arc<dyn BuildRunner>>(src, &mut dst);
    copy_cap::<Arc<dyn MergeProvider>>(src, &mut dst);
    copy_cap::<Arc<dyn ActionFetcher>>(src, &mut dst);
    copy_cap::<Arc<dyn SignatureVerifier>>(src, &mut dst);
    copy_cap::<Arc<dyn HostProbe>>(src, &mut dst);
    copy_cap::<Arc<EmergeLog>>(src, &mut dst);
    copy_cap::<WorldTargets>(src, &mut dst);
    copy_cap::<WorldDeselect>(src, &mut dst);
    copy_cap::<AdmissionConfig>(src, &mut dst);
    copy_cap::<BuildProfileCache>(src, &mut dst);
    copy_cap::<FetchManifest>(src, &mut dst);
    copy_cap::<weave_out::LiveDashboard>(src, &mut dst);
    let _ = dst.provide(sink);
    dst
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
    run_scheduler_inner(
        data, plan, exec, output, invoked_as, verbosity, false, color, caps, None,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_scheduler_inner(
    data: &SolverData,
    plan: &ResolvePlan,
    exec: ExecOptions,
    output: Output,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    tree: bool,
    color: ColorChoice,
    caps: &Capabilities,
    tracker: Option<&ResumeTracker>,
) -> Result<(u8, ExecReport), String> {
    run_scheduler_with_hub(
        signal_hub(),
        data,
        plan,
        exec,
        output,
        invoked_as,
        verbosity,
        tree,
        color,
        caps,
        tracker,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_scheduler_with_hub(
    hub: &Arc<SignalHub>,
    data: &SolverData,
    plan: &ResolvePlan,
    exec: ExecOptions,
    output: Output,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    tree: bool,
    color: ColorChoice,
    caps: &Capabilities,
    tracker: Option<&ResumeTracker>,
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
    let received_sig: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));
    // Keep `TermSignals` (`sig_task`) registered across `scheduler.run`,
    // `weave_out::finish`, AND `tracker.finalize` / `finalize_on_err` so a
    // second `SIGINT`/`SIGTERM` cannot hard-exit mid-`mtimedb` persistence.
    let report = runtime.block_on(async {
        let sigs = hub.register(None);
        let c = Arc::clone(&cancel);
        let d = dashboard.clone();
        let first_sig = Arc::clone(&received_sig);
        let sig_task = tokio::spawn(async move {
            loop {
                let sig = sigs.next_signal().await;
                if !c.swap(true, Ordering::SeqCst) {
                    *first_sig.lock().unwrap_or_else(|e| e.into_inner()) = Some(sig);
                    emit_signal_notice(&d, invoked_as, color, sig);
                } else {
                    emit_signal_wait_notice(&d, invoked_as, color, sig);
                }
            }
        });
        let run_res = scheduler.run(data, plan, caps).await;
        drop(ticker);
        if let Some(dash) = &dashboard {
            dash.close();
        }
        let final_res = match run_res {
            Ok(report) => {
                let render_res = if output == Output::Human && report.dry_run {
                    resolve_out::render_dry_run(plan, &report, invoked_as, verbosity, tree, color)
                } else {
                    weave_out::finish(output, &report, invoked_as, verbosity, color)
                };
                if !report.dry_run
                    && let Some(tracker) = tracker
                {
                    tracker.finalize(&report, color);
                }
                render_res.map(|()| report)
            }
            Err(err) => {
                if let Some(tracker) = tracker {
                    tracker.finalize_on_err(color);
                }
                Err(err.to_string())
            }
        };
        sig_task.abort();
        let _ = sig_task.await;
        final_res
    })?;
    let caught_sig = *received_sig.lock().unwrap_or_else(|e| e.into_inner());
    let code = if report.aborted {
        caught_sig.map_or(1, term_signal_exit_code)
    } else if report.is_success() {
        0
    } else {
        1
    };
    Ok((code, report))
}

/// Built-in Portage sets with `world_candidate = False` (never recorded into
/// `/var/lib/portage/world_sets`), matching `mortis_exec::scheduler::tasks`.
const NON_WORLD_CANDIDATE_SETS: &[&str] = &[
    "changed-deps",
    "changed-subslot",
    "deprecated-live-rebuild",
    "downgrade",
    "golang-rebuild",
    "installed",
    "live-rebuild",
    "module-rebuild",
    "preserved-rebuild",
    "profile",
    "rebuilt-binaries",
    "rust-rebuild",
    "security",
    "selected",
    "selected-packages",
    "selected-sets",
    "smart-live-rebuild",
    "system",
    "unavailable",
    "world",
    "x11-module-rebuild",
];

fn is_world_candidate_set(target: &str) -> bool {
    let Some(name) = target.strip_prefix('@') else {
        return false;
    };
    !name.is_empty()
        && !name.chars().any(char::is_whitespace)
        && !NON_WORLD_CANDIDATE_SETS.contains(&name)
}

/// Canonicalizes explicit CLI targets against `data` so bare targets
/// (`ripgrep`, `python:3.13`, `mortis-bin::locez`) and custom `@sets` pass
/// through to `Scheduler` (which filters built-in non-world-candidate sets),
/// excluding unslotted `@system` packages without explicit `:slot` or `::repo`
/// qualifiers (matching Portage `_emerge/create_world_atom.py`).
fn explicit_world_targets(data: &SolverData, targets: &[String]) -> Vec<String> {
    canonicalize_hook_targets(data, targets)
        .into_iter()
        .filter(|t| !is_excluded_system_world_target(data, t))
        .collect()
}

/// Computes `@world` and `@world_sets` entries to record on an empty
/// non-oneshot, non-pretend weave plan (e.g. `--noreplace` on an already
/// installed package, or an already-satisfied `@custom-set`).
fn empty_plan_world_records(data: &SolverData, targets: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for target in explicit_world_targets(data, targets) {
        if target.starts_with('@') {
            if is_world_candidate_set(&target) && seen.insert(target.clone()) {
                out.push(target);
            }
            continue;
        }
        if let Some(atom) = matching_installed_world_atom(data, &target)
            && seen.insert(atom.clone())
        {
            out.push(atom);
        }
    }
    out
}

fn matching_installed_world_atom(data: &SolverData, target: &str) -> Option<String> {
    let trimmed = target.trim();
    let (op, rest) = split_atom_op(trimmed);
    if matches!(op, "!" | "!!") {
        return None;
    }
    let rest = rest.split('[').next().unwrap_or(rest);
    let (rest, req_repo) = match rest.split_once("::") {
        Some((h, r)) if !r.is_empty() => (h, Some(r)),
        _ => (rest, None),
    };
    let (head, req_slot) = match rest.split_once(':') {
        Some((h, s)) => {
            let base = s
                .trim_end_matches(['=', '*'])
                .split('/')
                .next()
                .unwrap_or("");
            (h, (!base.is_empty()).then_some(base))
        }
        None => (rest, None),
    };
    let (cat, tail) = head.split_once('/')?;
    if cat.is_empty() || tail.is_empty() || tail.contains('/') {
        return None;
    }
    let (pn, req_ver, ver_glob) = if op.is_empty() {
        (tail, None, false)
    } else {
        let glob = op == "=" && tail.ends_with('*');
        let stripped = if glob {
            tail.trim_end_matches('*')
        } else {
            tail
        };
        let (name, ver) = split_pf(stripped)?;
        (name, Some(ver), glob)
    };
    let cpn = format!("{cat}/{pn}").parse().ok()?;
    let matched = data.vdb.get(&cpn).any(|pkg| {
        if let Some(r) = req_repo
            && pkg.repo != r
        {
            return false;
        }
        if let Some(s) = req_slot
            && pkg.slot.slot != s
        {
            return false;
        }
        if let Some(want_ver) = req_ver {
            let have = &pkg.cpv.version;
            if ver_glob {
                return want_ver.parse::<mortis_pms::Version>().map_or_else(
                    |_| have.as_str().starts_with(want_ver),
                    |w| have.matches_glob(&w),
                );
            }
            let cmp = want_ver
                .parse::<mortis_pms::Version>()
                .map_or_else(|_| have.as_str().cmp(want_ver), |w| have.cmp(&w));
            let ok = match op {
                "=" => cmp.is_eq(),
                "~" => strip_rev(have.as_str()) == strip_rev(want_ver),
                ">=" => cmp.is_ge(),
                "<=" => cmp.is_le(),
                ">" => cmp.is_gt(),
                "<" => cmp.is_lt(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        true
    });
    if !matched {
        return None;
    }
    Some(match req_slot {
        Some(slot) => format!("{cat}/{pn}:{slot}"),
        None => format!("{cat}/{pn}"),
    })
}

fn strip_rev(v: &str) -> &str {
    v.rsplit_once("-r")
        .filter(|(_, r)| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        .map_or(v, |(b, _)| b)
}

fn is_excluded_system_world_target(data: &SolverData, target: &str) -> bool {
    let Some((cat, pkg)) = parse_unqualified_world_cpn(target) else {
        return false;
    };
    in_system_set(data, cat, pkg) && !is_slotted_cpn(data, cat, pkg)
}

/// Parses a canonical target into `(category, package)` iff it has NO explicit
/// `::repo` suffix, NO explicit `:slot` suffix, is NOT a blocker, and is NOT
/// in category `virtual`.
fn parse_unqualified_world_cpn(target: &str) -> Option<(&str, &str)> {
    let trimmed = target.trim();
    let (op, rest) = split_atom_op(trimmed);
    if matches!(op, "!" | "!!") {
        return None;
    }
    let before_use = rest.split('[').next().unwrap_or(rest);
    if before_use.contains(':') {
        return None;
    }
    let (cat, pkg_or_pf) = before_use.split_once('/')?;
    if cat.is_empty() || pkg_or_pf.is_empty() || pkg_or_pf.contains('/') || cat == "virtual" {
        return None;
    }
    if !op.is_empty() {
        let stripped = pkg_or_pf.trim_end_matches('*');
        let (pn, _) = split_pf(stripped)?;
        return Some((cat, pn));
    }
    Some((cat, pkg_or_pf))
}

fn in_system_set(data: &SolverData, cat: &str, pkg: &str) -> bool {
    for raw in &data.config.sets.system {
        if system_atom_matches_cpn(raw, cat, pkg) {
            return true;
        }
    }
    false
}

fn system_atom_matches_cpn(raw: &str, cat: &str, pkg: &str) -> bool {
    let (op, rest) = split_atom_op(raw.trim());
    if matches!(op, "!" | "!!") {
        return false;
    }
    let rest = rest.split('[').next().unwrap_or(rest);
    let rest = rest.split("::").next().unwrap_or(rest);
    let rest = rest.split(':').next().unwrap_or(rest);
    let Some((sys_cat, sys_tail)) = rest.split_once('/') else {
        return false;
    };
    if sys_cat.is_empty() || sys_tail.is_empty() || sys_cat == "virtual" {
        return false;
    }
    let sys_pkg = if !op.is_empty() {
        if sys_tail.contains("-*") {
            sys_tail.rsplit_once('-').map_or(sys_tail, |(p, _)| p)
        } else {
            let stripped = sys_tail.trim_end_matches('*');
            split_pf(stripped).map_or(stripped, |(p, _)| p)
        }
    } else {
        sys_tail
    };
    glob_match(sys_cat, cat, false, false) && glob_match(sys_pkg, pkg, false, false)
}

/// Returns `true` when `cat/pkg` is slotted across `data.repos`, `data.vdb`, or
/// `data.binpkgs` (`distinct base slots > 1 || (distinct == 1 && !contains("0"))`,
/// matching Portage `_emerge/create_world_atom.py:42-55`).
fn is_slotted_cpn(data: &SolverData, cat: &str, pkg: &str) -> bool {
    let Ok(cpn) = format!("{cat}/{pkg}").parse() else {
        return false;
    };
    slots_indicate_slotted(data.repos.get(&cpn).map(|p| p.slot.slot.as_str()))
        || slots_indicate_slotted(data.vdb.get(&cpn).map(|p| p.slot.slot.as_str()))
        || slots_indicate_slotted(data.binpkgs.get(&cpn).map(|p| p.slot.slot.as_str()))
}

fn slots_indicate_slotted<'a>(slots: impl Iterator<Item = &'a str>) -> bool {
    let mut first: Option<&'a str> = None;
    for slot in slots {
        match first {
            None => first = Some(slot),
            Some(prev) if prev == slot => {}
            Some(_) => return true,
        }
    }
    matches!(first, Some(s) if s != "0")
}

#[cfg(test)]
#[path = "cmd_weave_tests.rs"]
mod tests;
