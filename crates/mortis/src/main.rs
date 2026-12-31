//! `mortis` command-line entry point and composition root: dispatches
//! `mortis upgrade`, `mortis weave`, `mortis prune`, `mortis resolve`,
//! `mortis fetch`, `mortis sync`, `mortis search`, `mortis why`, `mortis show`,
//! and `mortis completions`, wires capabilities through `mortis_kernel::weave`,
//! and maps results to exit status. No globals.

mod args;
mod cmd_deps;
mod cmd_doctor;
mod cmd_files;
mod cmd_prune;
mod cmd_replay;
mod cmd_use;
mod cmd_weave;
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
mod resolve_tree;
mod resume;
mod spinner;
mod startup;
mod sync;
mod term;
mod version_art;
mod weave_dash;
mod weave_out;
mod wiring;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use mortis_fetch::http::HttpTransport;
use mortis_fetch::{Engine, EngineOptions};
use mortis_plan::{FetchManifest, FetchReport, Outcome, PlanSource};
use mortis_solver::Engine as SolverEngine;

use crate::args::{
    Command, FetchArgs, NativePaths, Output, PlanInput, ResolveArgs, SyncArgs, Verbosity,
};
use crate::output::{ColorChoice, Rejected, Style, format_plan_error};
use crate::plan_file::FilePlan;
use crate::probe::{PortageEnv, PortageProbe};
use crate::spinner::Spinner;
use crate::startup::{
    ColdStartOutcome, PreResolvePhase, cold_start_readonly, probe_root_overrides, probe_targets,
    race_term_signal, register_term_signals, run_pre_resolve_phase, solver_config,
    term_signal_exit_code,
};

/// Attempts per candidate URL before moving on.
const RETRIES: u32 = 2;

fn main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let sniffed_color = args::sniff_color_choice(&raw_args);
    let long_version = raw_args.iter().any(|a| a == "--version");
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
        Ok(Command::Version) => print_stdout(&version_art::render_version(
            env!("CARGO_PKG_VERSION"),
            long_version,
            sniffed_color,
        )),
        Ok(Command::Fetch(args)) => {
            let (json_err, color) = (args.output != Output::Human, args.color);
            fetch(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Sync(args)) => {
            let (json_err, color) = (args.json, args.color);
            sync_cmd(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Resolve(args)) => {
            let (json_err, color) = (args.json, args.color);
            resolve(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Replay(args)) => {
            let (json_err, color) = (args.json, args.color);
            cmd_replay::replay_cmd(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Weave(args)) => {
            let (json_err, color) = (args.output != Output::Human, args.color);
            let res = if args.resume {
                let cfg = solver_config(&args.paths);
                resume::run_resume_weave(args, cfg)
            } else {
                cmd_weave::weave_cmd(args)
            };
            res.unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Config(args, paths)) => {
            let err = exec_config(args, paths);
            report_error(
                &format!("cannot execute emerge --config: {err}"),
                false,
                sniffed_color,
            )
        }
        Ok(Command::Prune(args)) => {
            let (json_err, color) = (args.output != Output::Human, args.color);
            cmd_prune::prune_cmd(args).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Deselect(args)) => {
            let (json_err, color) = (args.json, args.color);
            cmd_prune::deselect_cmd(args).unwrap_or_else(|err| report_error(&err, json_err, color))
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
        Ok(Command::Deps(args)) => {
            let (json_err, color) = (args.json, args.color);
            let cfg = solver_config(&args.paths);
            cmd_deps::run_deps(args, cfg).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Show(args)) => {
            let (json_err, color) = (args.json, args.color);
            let cfg = solver_config(&args.paths);
            query::run_show(args, cfg).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Files(args)) => {
            let (json_err, color) = (args.json, args.color);
            let cfg = solver_config(&args.paths);
            cmd_files::run_files(args, cfg)
                .unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Belongs(args)) => {
            let (json_err, color) = (args.json, args.color);
            let cfg = solver_config(&args.paths);
            cmd_files::run_belongs(args, cfg)
                .unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Use(args)) => {
            let (json_err, color) = (args.json, args.color);
            let cfg = solver_config(&args.paths);
            cmd_use::run_use(args, cfg).unwrap_or_else(|err| report_error(&err, json_err, color))
        }
        Ok(Command::Doctor(args)) => {
            let (json_err, color) = (args.json, args.color);
            let cfg = solver_config(&args.paths);
            cmd_doctor::run_doctor(args, cfg)
                .unwrap_or_else(|err| report_error(&err, json_err, color))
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

/// Keep the foreground terminal and return Portage's exit status directly.
/// Resolve relative roots before changing directory for the interactive phase.
fn exec_config(args: Vec<OsString>, paths: NativePaths) -> io::Error {
    use mortis_exec::portage_merge::resolve_emerge;
    use mortis_store::sys::env_scrub::{ScrubProfile, scrub_command_env};
    use std::os::unix::process::CommandExt;

    let bin = match resolve_emerge() {
        Ok(bin) => bin,
        Err(err) => return err,
    };
    let mut cmd = std::process::Command::new(bin);
    scrub_command_env(&mut cmd, ScrubProfile::PortageSubprocess);
    cmd.arg("--config");
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    for (key, flag, explicit) in [
        ("ROOT", "--root", paths.root),
        ("PORTAGE_CONFIGROOT", "--config-root", paths.config_root),
    ] {
        if let Some(path) = &explicit {
            cmd.arg(flag).arg(path);
        }
        let effective = explicit
            .or_else(|| startup::normalize_root_opt(std::env::var_os(key).as_deref(), &cwd));
        if key == "ROOT"
            && effective
                .as_deref()
                .is_none_or(|p| p == std::path::Path::new("/"))
        {
            cmd.env("SYSROOT", "/");
        }
        if let Some(path) = effective {
            cmd.env(key, path);
        } else {
            cmd.env_remove(key);
        }
    }
    cmd.current_dir("/").args(args).exec()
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

/// Runs standalone `mortis sync`: honors best-effort display defaults from
/// `EMERGE_DEFAULT_OPTS` and NEVER invokes `hooks.d/` (only `repo.postsync.d/*`).
fn sync_cmd(mut args: SyncArgs) -> Result<u8, String> {
    let cfg = solver_config(&args.paths);
    if let Ok(config) = wiring::load_portage_config(&cfg) {
        default_opts::apply_display_defaults(
            &config,
            &mut args.verbosity,
            &mut args.color,
            &args.explicit,
        );
    }
    sync::run_sync(args.to_options(&cfg))
}

/// Runs `mortis resolve`; runs read-only `pre-resolve` hooks (with cold-start
/// recovery), loads Portage config & indexes once, and returns 0 on resolved,
/// 1 on UNSAT/error.
fn resolve(args: ResolveArgs) -> Result<u8, String> {
    let baseline = args.clone();
    let cfg = solver_config(&args.paths);
    let caps = wiring::resolve_capabilities(cfg.clone()).map_err(|e| e.to_string())?;
    let solver = caps
        .inject::<SolverEngine>("resolve")
        .map_err(|e| e.to_string())?;

    let out_mode = if args.json {
        Output::Json
    } else {
        Output::Human
    };
    let (config, args) = match cold_start_readonly(
        "resolve",
        &cfg,
        args.no_hooks,
        true,
        &baseline.request.targets,
        out_mode,
        args,
        |a| a.color,
        |c| default_opts::replay_resolve_defaults(&baseline, c),
    )? {
        ColdStartOutcome::Ready(ready) => (ready.config, ready.args),
        ColdStartOutcome::Stop(code) => return Ok(code),
    };
    output::emit_backtrack_notice(args.backtrack, args.verbosity, args.color);
    mortis_solver::validate_resolve_filters(&args.request).map_err(format_plan_error)?;

    let mut spin = Spinner::start(
        "Loading repositories...",
        !args.json && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let binhost_overrides =
        wiring::refresh_binhosts_phase0(&config, &args.request, args.verbosity, args.color);
    let (mut data, load_ms) = wiring::load_solver_data_readonly(config, &binhost_overrides)?;
    spin.set_message("Resolving dependencies...");
    let mut plan = if let Some(dump_path) = &args.dump_snapshot {
        let res = cmd_replay::resolve_with_snapshot_dump(
            solver,
            &mut data,
            &args.request,
            load_ms,
            dump_path,
            args.raw_paths,
        );
        spin.stop();
        let p = res?;
        cmd_replay::emit_snapshot_written_note(dump_path, args.verbosity, args.color);
        p
    } else {
        let p = solver.resolve_with_hydration(&mut data, &args.request, load_ms);
        spin.stop();
        p
    };
    if !plan.is_resolved() {
        resolve_out::append_autounmask_hint(&mut plan);
    }
    resolve_out::render(&plan, args.json, args.verbosity, args.tree, args.color)?;
    Ok(if plan.is_resolved() { 0 } else { 1 })
}

/// Runs `mortis fetch`; returns the exit status.
fn fetch(mut args: FetchArgs) -> Result<u8, String> {
    let (config_root, root) = match &args.plan {
        PlanInput::Native { paths, .. } => (paths.config_root.clone(), paths.root.clone()),
        PlanInput::Probe(_) | PlanInput::File(_) => (args.config_root.clone(), args.root.clone()),
    };
    let mut env = PortageEnv {
        config_root,
        root,
        distdir: args.distdir.clone(),
        pkgdir: args.pkgdir.clone(),
        extra: Vec::new(),
        #[cfg(test)]
        scrub_outer_portage_env: false,
    };
    let read_only = args.dry_run || args.emit_plan;
    let (mut manifest, fetch_cfg) = match &args.plan {
        // `fetch --plan <file>` NEVER invokes lifecycle hooks (`docs/HOOKS.md` §2.4)
        // and never trusts arbitrary `base_dir` overrides from external plan JSON.
        PlanInput::File(path) => (
            FilePlan(path.clone()).load().map_err(format_plan_error)?,
            None,
        ),
        PlanInput::Probe(emerge_args) => {
            let (probe_cr, probe_root) = probe_root_overrides(emerge_args);
            let cfg = solver_config(&NativePaths {
                config_root: probe_cr.or_else(|| args.config_root.clone()),
                root: probe_root.or_else(|| args.root.clone()),
                repo_overrides: Vec::new(),
                env_overrides: Default::default(),
            });
            let targets = probe_targets(emerge_args);
            let loaded_cfg = wiring::load_portage_config(&cfg).ok();
            if let PreResolvePhase::Stop(code) = run_pre_resolve_phase(
                "fetch",
                &cfg,
                args.no_hooks,
                read_only,
                &targets,
                loaded_cfg.as_ref(),
                args.output,
                args.color,
            )? {
                return Ok(code);
            }
            env.config_root = Some(cfg.config_root.clone());
            env.root = (!cfg.root.as_os_str().is_empty()).then(|| cfg.root.clone());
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
            let cfg_for_fetch = if !hook_exec::hooks_disabled(args.no_hooks) && !read_only {
                wiring::load_portage_config(&cfg).ok().or(loaded_cfg)
            } else {
                loaded_cfg
            };
            (res?, cfg_for_fetch)
        }
        PlanInput::Native {
            paths,
            request,
            explicit,
            backtrack,
        } => {
            let baseline_req = (**request).clone();
            let baseline_verbosity = args.verbosity;
            let baseline_color = args.color;
            let cfg = solver_config(paths);
            env.config_root = Some(cfg.config_root.clone());
            env.root = (!cfg.root.as_os_str().is_empty()).then(|| cfg.root.clone());

            let (config, (req, verbosity, color)) = match cold_start_readonly(
                "fetch",
                &cfg,
                args.no_hooks,
                read_only,
                &baseline_req.targets,
                args.output,
                (baseline_req.clone(), baseline_verbosity, baseline_color),
                |&(_, _, c)| c,
                |c| {
                    default_opts::replay_solver_defaults(
                        &baseline_req,
                        baseline_verbosity,
                        baseline_color,
                        explicit,
                        c,
                    )
                },
            )? {
                ColdStartOutcome::Ready(ready) => (ready.config, ready.args),
                ColdStartOutcome::Stop(code) => return Ok(code),
            };
            args.verbosity = verbosity;
            args.color = color;
            output::emit_backtrack_notice(*backtrack, args.verbosity, args.color);
            mortis_solver::validate_resolve_filters(&req).map_err(format_plan_error)?;

            let spin_ok = args.output == Output::Human
                && !args.emit_plan
                && args.verbosity != Verbosity::Quiet;
            let mut spin = Spinner::start("Loading repositories...", spin_ok, args.color);
            let binhost_overrides =
                wiring::refresh_binhosts_phase0(&config, &req, args.verbosity, args.color);
            let (mut data, load_ms) =
                wiring::load_solver_data_readonly(config, &binhost_overrides)?;
            spin.set_message("Resolving dependencies...");
            let solver = SolverEngine::new(cfg);
            let plan = solver.resolve_with_hydration(&mut data, &req, load_ms);
            spin.stop();
            if !plan.is_resolved() {
                match args.output {
                    Output::Human => {
                        resolve_out::render(&plan, false, args.verbosity, false, args.color)?;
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
            let manifest =
                SolverEngine::build_manifest_for_plan(&data, &plan).map_err(format_plan_error)?;
            (manifest, Some(data.config))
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
    let allowed_pkgdirs = fetch_cfg
        .as_ref()
        .map(|c| {
            c.binrepos
                .iter()
                .filter_map(|b| b.location.clone())
                .collect()
        })
        .unwrap_or_default();
    let transport = match &fetch_cfg {
        Some(c) => HttpTransport::from_make_conf(&c.make_conf),
        None => HttpTransport::new(),
    };
    let mut engine = Engine::new(
        transport,
        EngineOptions {
            jobs: args.jobs,
            per_host: args.per_host,
            retries: RETRIES,
            dry_run: args.dry_run,
            allowed_pkgdirs,
        },
    );
    if let Some(c) = &fetch_cfg {
        engine = engine
            .with_resume_min_size(c.fetch_resume_min_size())
            .with_checksum_filter(c.checksum_filter());
    }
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
            return Ok(term_signal_exit_code(sig));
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

/// Binpkgs landed under PKGDIR (`base_dir.is_none()`) must be added to
/// `$PKGDIR/Packages`, as emerge does after its own fetch; otherwise
/// FEATURES=pkgdir-index-trusted hides them and emerge re-downloads.
/// binrepos.conf `location` caches (`base_dir.is_some()`) need no index.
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
        .filter(|b| b.base_dir.is_none())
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
}
