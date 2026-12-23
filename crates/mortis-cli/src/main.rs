//! `mortis` command-line entry point and composition root: dispatches
//! `mortis resolve` (native `resolvo` solver via Cordis `Resolver` seam) and
//! `mortis fetch` (Portage probe, native `NativePlanSource`, or plan file via
//! `PlanSource` seam), wires capabilities through `mortis_kernel::weave`, and
//! maps results to exit status. No globals.

mod args;
mod output;
mod plan_file;
mod probe;
mod resolve_out;
mod wiring;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use mortis_fetch::http::HttpTransport;
use mortis_fetch::{Engine, EngineOptions};
use mortis_plan::{FetchManifest, FetchReport, Outcome, PlanSource, Resolver};
use mortis_solver::{NativePlanSource, SolverConfig};

use crate::args::{Command, FetchArgs, Output, PlanInput, ResolveArgs, SolverBackend};
use crate::output::Rejected;
use crate::plan_file::FilePlan;
use crate::probe::{PortageEnv, PortageProbe};

/// Attempts per candidate URL before moving on.
const RETRIES: u32 = 2;

fn main() -> ExitCode {
    let code = match args::parse(std::env::args_os().skip(1)) {
        Ok(Command::Help) => print_stdout(args::USAGE),
        Ok(Command::Version) => print_stdout(concat!("mortis ", env!("CARGO_PKG_VERSION"))),
        Ok(Command::Fetch(args)) => {
            let json_err = args.output != Output::Human;
            fetch(args).unwrap_or_else(|err| report_error(&err, json_err))
        }
        Ok(Command::Resolve(args)) => {
            let json_err = args.json;
            resolve(args).unwrap_or_else(|err| report_error(&err, json_err))
        }
        Err(err) => {
            eprintln!("mortis: {err}\n(try `mortis --help`)");
            2
        }
    };
    ExitCode::from(code)
}

fn report_error(err: &str, json: bool) -> u8 {
    eprintln!("mortis: {err}");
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

/// Runs `mortis resolve`; returns 0 on resolved, 1 on UNSAT/error.
fn resolve(args: ResolveArgs) -> Result<u8, String> {
    let caps = wiring::resolve_capabilities(args.config).map_err(|e| e.to_string())?;
    let resolver = caps
        .inject::<Arc<dyn Resolver>>("resolve")
        .map_err(|e| e.to_string())?;
    let plan = resolver.resolve(&args.request).map_err(|e| e.to_string())?;
    resolve_out::render(&plan, args.json)?;
    Ok(if plan.is_resolved() { 0 } else { 1 })
}

/// Runs `mortis fetch`; returns the exit status.
fn fetch(args: FetchArgs) -> Result<u8, String> {
    let mut env = PortageEnv {
        config_root: args.config_root.clone(),
        distdir: args.distdir.clone(),
        pkgdir: args.pkgdir.clone(),
        extra: Vec::new(),
    };
    if let Some(root) = &args.root {
        env.extra.push(("ROOT".to_owned(), root.clone().into()));
    }
    let source: Box<dyn PlanSource> = match (&args.plan, args.solver) {
        (PlanInput::File(path), _) => Box::new(FilePlan(path.clone())),
        (PlanInput::Probe(emerge_args), SolverBackend::Portage) => Box::new(PortageProbe {
            env: env.clone(),
            args: emerge_args.clone(),
        }),
        (PlanInput::Probe(emerge_args), SolverBackend::Native) => {
            let base = SolverConfig {
                config_root: args
                    .config_root
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("/")),
                root: args.root.clone().unwrap_or_else(|| PathBuf::from("/")),
                repo_overrides: args.repo_overrides.clone(),
            };
            let (config, request) =
                args::parse_native_fetch_args(emerge_args, base).map_err(|e| e.to_string())?;
            Box::new(NativePlanSource::new(config, request))
        }
    };
    let mut manifest = source.load().map_err(|e| e.to_string())?;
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

    let caps = wiring::capabilities(manifest, args.output).map_err(|e| e.to_string())?;
    let manifest = caps
        .inject::<FetchManifest>("fetch")
        .map_err(|e| e.to_string())?;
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
    let report = runtime
        .block_on(engine.run(manifest, &caps))
        .map_err(|e| format!("conflicting fetch plan: {e}"))?;
    let emerge_args = match &args.plan {
        PlanInput::Probe(emerge_args) => emerge_args.as_slice(),
        PlanInput::File(_) => &[],
    };
    let rejected = if args.dry_run {
        Vec::new()
    } else {
        register(&env, emerge_args, manifest, &report)?
    };
    output::finish(args.output, &report, &rejected);
    Ok(exit_code(&report, &rejected))
}

/// Binpkgs landed under PKGDIR (relative plan paths) must be added to
/// `$PKGDIR/Packages`, as emerge does after its own fetch; otherwise
/// FEATURES=pkgdir-index-trusted hides them and emerge re-downloads.
/// binrepos.conf `location` caches (absolute paths) need no index.
fn register(
    env: &PortageEnv,
    emerge_args: &[std::ffi::OsString],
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
        .map_err(|e| format!("registering binpkgs: {e}"))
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
