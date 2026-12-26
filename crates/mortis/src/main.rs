//! `mortis` command-line entry point and composition root: dispatches
//! `mortis upgrade`, `mortis weave`, `mortis prune`, `mortis resolve`,
//! `mortis fetch`, `mortis search`, `mortis why`, `mortis show`, and
//! `mortis completions`, wires capabilities through `mortis_kernel::weave`,
//! and maps results to exit status. No globals.

mod args;
mod completions;
mod default_opts;
mod flag_spec;
mod hook_exec;
mod output;
mod plan_file;
mod probe;
mod prompt;
mod prune_out;
mod query;
mod resolve_out;
mod spinner;
mod sync;
mod term;
mod weave_dash;
mod weave_out;
mod wiring;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use mortis_exec::Scheduler;
use mortis_fetch::http::HttpTransport;
use mortis_fetch::{Engine, EngineOptions};
use mortis_kernel::Capabilities;
use mortis_plan::{
    ActionKind, DepcleanRequest, ExecOptions, ExecReport, ExecSummary, FetchManifest, FetchReport,
    Outcome, PlanSource, ResolvePlan, SCHEMA_VERSION,
};
use mortis_solver::{Engine as SolverEngine, SolverConfig, SolverData, canonicalize_target};
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::packages::BinpkgIndex;
use mortis_store::vdb::load_vdb;

use crate::args::{
    Command, CommandKind, DeselectArgs, FetchArgs, NativePaths, Output, PlanInput, PruneArgs,
    ResolveArgs, Verbosity, WeaveArgs,
};
use crate::output::{ColorChoice, Rejected, Style, format_plan_error};
use crate::plan_file::FilePlan;
use crate::probe::{PortageEnv, PortageProbe};
use crate::spinner::Spinner;
use crate::weave_dash::DashMode;

/// Attempts per candidate URL before moving on.
const RETRIES: u32 = 2;

fn main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let sniffed_color = args::sniff_color_choice(&raw_args);
    let code = match args::parse(raw_args) {
        Ok(Command::UsageHelp) => {
            let text = flag_spec::render_help_with(None, Style::for_stderr(ColorChoice::Auto));
            let _ = writeln!(io::stderr().lock(), "{text}");
            2
        }
        Ok(Command::Help(topic, color)) => {
            let text = flag_spec::render_help_with(topic, Style::for_stdout(color));
            print_stdout(&text)
        }
        Ok(Command::Version) => print_stdout(concat!("mortis ", env!("CARGO_PKG_VERSION"))),
        Ok(Command::Fetch(args)) => {
            let (json_err, color) = (args.output != Output::Human, args.color);
            fetch(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Resolve(args)) => {
            let (json_err, color) = (args.json, args.color);
            resolve(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Weave(args)) => {
            let (json_err, color) = (args.output != Output::Human, args.color);
            weave_cmd(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Prune(args)) => {
            let (json_err, color) = (args.output != Output::Human, args.color);
            prune_cmd(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Deselect(args)) => {
            let (json_err, color) = (args.json, args.color);
            deselect_cmd(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Search(args)) => {
            let (json_err, color) = (args.json, args.color);
            let cfg = solver_config(&args.paths);
            query::run_search(args, cfg).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Why(args)) => {
            let (json_err, color) = (args.json, args.color);
            let cfg = solver_config(&args.paths);
            query::run_why(args, cfg).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Show(args)) => {
            let (json_err, color) = (args.json, args.color);
            let cfg = solver_config(&args.paths);
            query::run_show(args, cfg).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Completions(shell)) => completions::print_script(shell),
        Ok(Command::Complete { shell, words }) => completions::run_complete(shell, &words),
        Err(err) => {
            let style = Style::for_stderr(sniffed_color);
            eprintln!(
                "{}\n{} try 'mortis --help'",
                output::format_cli_error(&err.to_string(), style),
                style.paint("36;1", "hint:")
            );
            2
        }
    };
    ExitCode::from(code)
}

fn report_error(err: &str, json: bool, color: ColorChoice) -> u8 {
    eprintln!(
        "{}",
        output::format_cli_error(err, Style::for_stderr(color))
    );
    if json {
        let doc = serde_json::json!({"error": {"message": err}});
        let _ = writeln!(io::stdout().lock(), "{doc}");
    }
    1
}

fn print_stdout(text: &str) -> u8 {
    let _ = writeln!(io::stdout().lock(), "{text}");
    0
}

/// Resolves `SolverConfig` from explicit CLI overrides, falling back to
/// non-empty `PORTAGE_CONFIGROOT` / `ROOT` process env vars, then `/`.
fn solver_config(paths: &NativePaths) -> SolverConfig {
    solver_config_with(paths, |k| std::env::var_os(k))
}

fn solver_config_with(paths: &NativePaths, env: impl Fn(&str) -> Option<OsString>) -> SolverConfig {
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

/// Runs `mortis resolve`; loads Portage config & indexes once and returns 0 on
/// resolved, 1 on UNSAT/error.
fn resolve(mut args: ResolveArgs) -> Result<u8, String> {
    let t0 = Instant::now();
    let cfg = solver_config(&args.paths);
    let caps = wiring::resolve_capabilities(cfg.clone()).map_err(|e| e.to_string())?;
    let solver = caps
        .inject::<SolverEngine>("resolve")
        .map_err(|e| e.to_string())?;
    let config = wiring::load_portage_config(&cfg)?;
    if !args.explicit.ignore_default_opts {
        default_opts::apply_solver_defaults(
            &config,
            &mut args.request,
            &mut args.verbosity,
            &mut args.color,
            &args.explicit,
        );
    }
    let mut spin = Spinner::start(
        "Loading repositories...",
        !args.json && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let (mut data, load_ms) = wiring::load_solver_data(config, t0)?;
    spin.set_message("Resolving dependencies...");
    let plan = solver.resolve_with_hydration(&mut data, &args.request, load_ms);
    spin.stop();
    resolve_out::render(&plan, args.json, args.verbosity, args.color)?;
    Ok(if plan.is_resolved() { 0 } else { 1 })
}

/// Runs `mortis weave` / `mortis upgrade`: native resolve, optional `--ask`
/// confirmation, then pipelined fetch + parallel build + serialized merge.
fn weave_cmd(mut args: WeaveArgs) -> Result<u8, String> {
    let t0 = Instant::now();
    let cfg = solver_config(&args.paths);
    let config = wiring::load_portage_config(&cfg)?;
    if !args.explicit.ignore_default_opts {
        default_opts::apply_weave_defaults(
            &config,
            &mut args.request,
            &mut args.exec,
            args.pretend,
            &mut args.ask,
            &mut args.verbosity,
            &mut args.color,
            args.output,
            &args.explicit,
        );
    }
    if !args.pretend
        && !args.exec.dry_run
        && !prompt::preflight_writable(
            &effective_eroot(&config).join("var/db/pkg"),
            &mut args.pretend,
            &mut args.ask,
            args.output == Output::Human,
            args.explicit.ask,
            args.color,
        )?
    {
        return Ok(1);
    }
    let mut spin = Spinner::start(
        "Loading repositories...",
        args.output == Output::Human && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let (mut data, load_ms) = wiring::load_solver_data(config, t0)?;
    spin.set_message("Resolving dependencies...");
    let solver = SolverEngine::new(cfg);
    let plan = solver.resolve_with_hydration(&mut data, &args.request, load_ms);
    spin.stop();
    if !plan.is_resolved() {
        match args.output {
            Output::Human => resolve_out::render(&plan, false, args.verbosity, args.color)?,
            Output::Json => resolve_out::render(&plan, true, args.verbosity, args.color)?,
            Output::Ndjson => weave_out::unsat_ndjson(&plan),
        }
        return Ok(1);
    }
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
    run_scheduler(
        &data,
        &plan,
        args.exec,
        args.output,
        args.invoked_as,
        args.verbosity,
        args.color,
        &caps,
    )
}

/// Runs `mortis prune` (`-c` / `--depclean`): fast VDB-only safe reverse-dep
/// analysis, optional `--ask` preview, serialized unmerge, and `@world` deselect.
fn prune_cmd(mut args: PruneArgs) -> Result<u8, String> {
    let t0 = Instant::now();
    let cfg = solver_config(&args.paths);
    let config = wiring::load_portage_config(&cfg)?;
    if !args.explicit.ignore_default_opts {
        default_opts::apply_prune_defaults(
            &config,
            &mut args.request,
            args.dry_run,
            &mut args.keep_going,
            &mut args.ask,
            &mut args.verbosity,
            &mut args.color,
            args.output,
            &args.explicit,
        );
    }
    if !args.dry_run
        && !prompt::preflight_writable(
            &effective_eroot(&config).join("var/db/pkg"),
            &mut args.dry_run,
            &mut args.ask,
            args.output == Output::Human,
            args.explicit.ask,
            args.color,
        )?
    {
        return Ok(1);
    }
    let vdb = load_vdb(&config.root).map_err(|e| format!("vdb: {e}"))?;
    let mut plan =
        SolverEngine::depclean_loaded(&config, &vdb, &args.request).map_err(format_plan_error)?;
    plan.elapsed_ms = t0.elapsed().as_millis() as u64;

    if args.dry_run {
        match args.output {
            Output::Human => prune_out::render(&plan, false, args.verbosity, args.color)?,
            Output::Json => prune_out::render(&plan, true, args.verbosity, args.color)?,
            Output::Ndjson => prune_out::plan_ndjson(&plan),
        }
        return Ok(0);
    }
    if plan.remove.is_empty() {
        match args.output {
            Output::Human => prune_out::render(&plan, false, args.verbosity, args.color)?,
            Output::Json => prune_out::render(&plan, true, args.verbosity, args.color)?,
            Output::Ndjson => {
                prune_out::plan_ndjson(&plan);
                let report = empty_exec_report(false);
                weave_out::finish(
                    Output::Ndjson,
                    &report,
                    CommandKind::Prune,
                    args.verbosity,
                    args.color,
                )?;
            }
        }
        return Ok(if plan.protected.is_empty() { 0 } else { 1 });
    }
    if args.output == Output::Human {
        if args.ask {
            prune_out::render(&plan, false, args.verbosity, args.color)?;
            if !prompt::confirm("Would you like to unmerge these packages?", args.color)? {
                eprintln!("Quitting.");
                return Ok(0);
            }
        } else if !plan.protected.is_empty() {
            prune_out::print_protected_stderr(&plan.protected, args.verbosity, args.color);
        }
    } else if args.output == Output::Ndjson {
        prune_out::plan_ndjson(&plan);
    }

    let resolve_plan = plan.to_uninstall_resolve_plan();
    let caps = wiring::weave_capabilities(
        &config,
        args.merge_backend,
        DashMode::Prune,
        CommandKind::Prune,
        args.output,
        args.verbosity,
        args.color,
        resolve_plan.actions.len(),
        1,
        false,
        Vec::new(),
        plan.deselect_atoms,
    )
    .map_err(|e| e.to_string())?;
    let data = SolverData {
        config,
        repos: RepoIndex::default(),
        vdb,
        binpkgs: BinpkgIndex::default(),
    };
    let exec = ExecOptions {
        dry_run: false,
        keep_going: args.keep_going,
        oneshot: true,
        ..ExecOptions::default()
    };
    run_scheduler(
        &data,
        &resolve_plan,
        exec,
        args.output,
        CommandKind::Prune,
        args.verbosity,
        args.color,
        &caps,
    )
}

/// Runs standalone `mortis --deselect [OPTIONS] <atoms...>`: matches atoms
/// against `@world` (`/var/lib/portage/world`) and removes them cleanly.
fn deselect_cmd(mut args: DeselectArgs) -> Result<u8, String> {
    let cfg = solver_config(&args.paths);
    let config = wiring::load_portage_config(&cfg)?;
    if !args.explicit.ignore_default_opts {
        let mut dummy_req = DepcleanRequest::default();
        let mut dummy_kg = false;
        let out_mode = if args.json {
            Output::Json
        } else {
            Output::Human
        };
        default_opts::apply_prune_defaults(
            &config,
            &mut dummy_req,
            args.dry_run,
            &mut dummy_kg,
            &mut args.ask,
            &mut args.verbosity,
            &mut args.color,
            out_mode,
            &args.explicit,
        );
    }
    let eroot = effective_eroot(&config);
    let world_file = eroot.join("var/lib/portage/world");
    if !args.dry_run {
        let check_target = if world_file.exists() {
            world_file.clone()
        } else {
            eroot.join("var/lib/portage")
        };
        if !prompt::preflight_writable(
            &check_target,
            &mut args.dry_run,
            &mut args.ask,
            !args.json,
            args.explicit.ask,
            args.color,
        )? {
            return Ok(1);
        }
    }
    let (matched, warnings) =
        prune_out::match_deselect_targets(&config.sets.selected, &args.targets)?;
    if args.dry_run || matched.is_empty() {
        prune_out::render_deselect(
            args.dry_run,
            &matched,
            &warnings,
            &[],
            args.json,
            args.color,
        )?;
        return Ok(0);
    }
    if !args.json && args.ask {
        prune_out::render_deselect(true, &matched, &warnings, &[], false, args.color)?;
        if !prompt::confirm(
            "Would you like to deselect these atoms from @world?",
            args.color,
        )? {
            eprintln!("Quitting.");
            return Ok(0);
        }
    }
    let removed = prune_out::deselect_world_file(&world_file, &matched)?;
    let notices: Vec<String> = removed
        .iter()
        .map(|a| format!("deselected {a} from @world"))
        .collect();
    prune_out::render_deselect(false, &removed, &warnings, &notices, args.json, args.color)?;
    Ok(0)
}

fn empty_exec_report(dry_run: bool) -> ExecReport {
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

fn effective_eroot(config: &PortageConfig) -> PathBuf {
    let eprefix = config.var("EPREFIX").unwrap_or("").trim_start_matches('/');
    if eprefix.is_empty() {
        config.root.clone()
    } else {
        config.root.join(eprefix)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_scheduler(
    data: &SolverData,
    plan: &ResolvePlan,
    exec: ExecOptions,
    output: Output,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    color: ColorChoice,
    caps: &Capabilities,
) -> Result<u8, String> {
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
    Ok(if report.is_success() { 0 } else { 1 })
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

fn emit_signal_notice(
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

type TermSignals = (
    Option<tokio::signal::unix::Signal>,
    Option<tokio::signal::unix::Signal>,
);

/// Synchronously installs `SIGINT` and `SIGTERM` listeners inside the active
/// Tokio runtime so terminal dashboards always clean up on Ctrl-C / `SIGTERM`.
fn register_term_signals() -> TermSignals {
    use tokio::signal::unix::{SignalKind, signal};
    (
        signal(SignalKind::interrupt()).ok(),
        signal(SignalKind::terminate()).ok(),
    )
}

async fn race_term_signal<F, T>(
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

async fn wait_term_signal(sigs: TermSignals) -> &'static str {
    match race_term_signal(std::future::pending::<()>(), sigs).await {
        Ok(()) => unreachable!(),
        Err(sig) => sig,
    }
}

/// Runs `mortis fetch`; returns the exit status.
fn fetch(mut args: FetchArgs) -> Result<u8, String> {
    let (config_root, root) = match &args.plan {
        PlanInput::Native { paths, .. } => (paths.config_root.clone(), paths.root.clone()),
        PlanInput::Probe(_) | PlanInput::File(_) => (args.config_root.clone(), args.root.clone()),
    };
    let mut env = PortageEnv {
        config_root,
        distdir: args.distdir.clone(),
        pkgdir: args.pkgdir.clone(),
        extra: Vec::new(),
    };
    if let Some(root) = root {
        env.extra.push(("ROOT".to_owned(), root.into()));
    }
    let mut manifest = match &args.plan {
        PlanInput::File(path) => FilePlan(path.clone()).load().map_err(format_plan_error)?,
        PlanInput::Probe(emerge_args) => {
            let spin_ok = args.output == Output::Human
                && !args.emit_plan
                && args.verbosity != Verbosity::Quiet;
            let mut spin = Spinner::start("Probing Portage...", spin_ok, args.color);
            let res = PortageProbe {
                env: env.clone(),
                args: emerge_args.clone(),
            }
            .load()
            .map_err(format_plan_error);
            spin.stop();
            res?
        }
        PlanInput::Native {
            paths,
            request,
            explicit,
        } => {
            let t0 = Instant::now();
            let cfg = solver_config(paths);
            let config = wiring::load_portage_config(&cfg)?;
            let mut req = request.clone();
            if !explicit.ignore_default_opts {
                default_opts::apply_solver_defaults(
                    &config,
                    &mut req,
                    &mut args.verbosity,
                    &mut args.color,
                    explicit,
                );
            }
            let spin_ok = args.output == Output::Human
                && !args.emit_plan
                && args.verbosity != Verbosity::Quiet;
            let mut spin = Spinner::start("Loading repositories...", spin_ok, args.color);
            let (mut data, load_ms) = wiring::load_solver_data(config, t0)?;
            spin.set_message("Resolving dependencies...");
            let solver = SolverEngine::new(cfg);
            let plan = solver.resolve_with_hydration(&mut data, &req, load_ms);
            spin.stop();
            if !plan.is_resolved() {
                match args.output {
                    Output::Human => {
                        resolve_out::render(&plan, false, args.verbosity, args.color)?;
                    }
                    Output::Json => {
                        let msg = plan.conflict.as_ref().map_or_else(
                            || "dependency resolution failed".to_owned(),
                            |c| resolve_out::format_conflict(c, Style::new(false)),
                        );
                        let doc = serde_json::json!({
                            "error": {"message": msg},
                            "plan": plan,
                        });
                        let _ = writeln!(io::stdout().lock(), "{doc}");
                    }
                    Output::Ndjson => weave_out::unsat_ndjson(&plan),
                }
                return Ok(1);
            }
            SolverEngine::build_manifest_for_plan(&data, &plan).map_err(format_plan_error)?
        }
    };
    if let Some(distdir) = args.distdir {
        manifest.settings.distdir = distdir;
    }
    if let Some(pkgdir) = args.pkgdir {
        manifest.settings.pkgdir = pkgdir;
    }
    if args.emit_plan {
        let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
        return Ok(print_stdout(&text));
    }

    let caps = wiring::capabilities(manifest, args.output, args.verbosity, args.color)
        .map_err(|e| e.to_string())?;
    let manifest = caps
        .inject::<FetchManifest>("fetch")
        .map_err(|e| e.to_string())?;
    let dashboard = caps.optional::<output::FetchDashboard>().cloned();
    let engine = Engine::new(
        HttpTransport::new(),
        EngineOptions {
            jobs: args.jobs,
            per_host: args.per_host,
            retries: RETRIES,
            dry_run: args.dry_run,
        },
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    let ticker = if args.dry_run {
        None
    } else {
        dashboard.as_ref().map(output::FetchDashboard::start_ticker)
    };
    let run_result = runtime.block_on(async {
        let sigs = register_term_signals();
        race_term_signal(engine.run(manifest, &caps), sigs)
            .await
            .map(|res| res.map_err(|e| format!("conflicting fetch plan: {e}")))
    });
    drop(ticker);
    if let Some(dash) = &dashboard {
        dash.close();
    }
    let report = match run_result {
        Ok(res) => res?,
        Err(sig) => {
            if args.output == Output::Human {
                let prefix = Style::for_stderr(args.color).paint("33;1", "mortis fetch:");
                eprintln!("{prefix} {sig} received; cancelled.");
            }
            return Ok(if sig == "SIGINT" { 130 } else { 143 });
        }
    };
    let emerge_args = match &args.plan {
        PlanInput::Probe(emerge_args) => emerge_args.as_slice(),
        PlanInput::Native { .. } | PlanInput::File(_) => &[],
    };
    let rejected = if args.dry_run {
        Vec::new()
    } else {
        register(&env, emerge_args, manifest, &report)?
    };
    output::finish(args.output, &report, &rejected, args.verbosity, args.color);
    Ok(exit_code(&report, &rejected))
}

/// Binpkgs landed under PKGDIR (relative plan paths) must be added to
/// `$PKGDIR/Packages`, as emerge does after its own fetch; otherwise
/// FEATURES=pkgdir-index-trusted hides them and emerge re-downloads.
/// binrepos.conf `location` caches (absolute paths) need no index.
fn register(
    env: &PortageEnv,
    emerge_args: &[OsString],
    manifest: &FetchManifest,
    report: &FetchReport,
) -> Result<Vec<(PathBuf, String)>, String> {
    let landed = |path: &PathBuf| {
        report
            .items
            .iter()
            .any(|i| &i.path == path && matches!(i.outcome, Outcome::Fetched | Outcome::Present))
    };
    let entries: Vec<(String, PathBuf)> = manifest
        .binpkgs
        .iter()
        .filter(|b| b.path.is_relative())
        .map(|b| (b.cpv.clone(), manifest.settings.pkgdir.join(&b.path)))
        .filter(|(_, path)| landed(path))
        .collect();
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut inject_env = env.clone();
    inject_env.pkgdir = Some(manifest.settings.pkgdir.clone());
    inject_env
        .inject(emerge_args, &entries)
        .map_err(|e| format!("registering binpkgs: {}", format_plan_error(e)))
}

/// 4 verification failure > 1 error > 3 manual fetch needed > 0.
fn exit_code(report: &FetchReport, rejected: &Rejected) -> u8 {
    let any = |o: Outcome| report.items.iter().any(|i| i.outcome == o);
    if any(Outcome::Invalid) {
        4
    } else if any(Outcome::Failed) || !rejected.is_empty() {
        1
    } else if any(Outcome::Restricted) {
        3
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use mortis_plan::{ItemKind, ItemReport};

    use super::*;

    fn report(outcomes: &[Outcome]) -> FetchReport {
        let items = outcomes
            .iter()
            .map(|&outcome| ItemReport {
                kind: ItemKind::Distfile,
                name: format!("{outcome:?}"),
                path: PathBuf::from("/d/x"),
                outcome,
                bytes: 0,
                uri: None,
                message: None,
            })
            .collect();
        FetchReport {
            schema_version: 1,
            items,
        }
    }

    #[test]
    fn exit_codes_follow_precedence() {
        let none: &Rejected = &[];
        let rejected = [(PathBuf::from("/p/a.gpkg.tar"), "denied".to_owned())];
        assert_eq!(
            exit_code(&report(&[Outcome::Fetched, Outcome::Present]), none),
            0
        );
        assert_eq!(exit_code(&report(&[Outcome::Planned]), none), 0);
        assert_eq!(
            exit_code(&report(&[Outcome::Restricted, Outcome::Fetched]), none),
            3
        );
        assert_eq!(
            exit_code(&report(&[Outcome::Restricted, Outcome::Failed]), none),
            1
        );
        assert_eq!(exit_code(&report(&[Outcome::Fetched]), &rejected), 1);
        assert_eq!(
            exit_code(&report(&[Outcome::Failed, Outcome::Invalid]), none),
            4
        );
    }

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
