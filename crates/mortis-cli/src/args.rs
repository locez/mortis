//! Argument parsing (`lexopt`).
//!
//! - `mortis resolve [OPTIONS] [--] <targets...>`: pure-Rust `resolvo` SAT
//!   dependency resolution (accepts familiar emerge solver flags).
//! - `mortis fetch [OPTIONS] [--] <emerge-args...>`: mortis options come first;
//!   the first token that is not a mortis option (or everything after `--`)
//!   starts the emerge arguments (passed to Portage verbatim, or parsed
//!   upfront as native solver arguments when `--solver=native` / `--native`
//!   is set).

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use lexopt::prelude::*;
use mortis_plan::{ExecOptions, ResolveRequest};

/// Top-level usage text.
pub(crate) const USAGE: &str = "\
Usage: mortis resolve [OPTIONS] [--] <targets...>
       mortis weave [OPTIONS] [--] <targets...>
       mortis fetch [OPTIONS] [--] <emerge-args...>
       mortis fetch [OPTIONS] --plan <file.json|->

Subcommands:
  resolve               Resolve dependencies natively (read-only -pv plan)
  weave                 Resolve, prefetch, parallel-build, and serially merge
  fetch                 Concurrently prefetch distfiles and remote binpkgs

Resolve / Weave solver options:
  -u, --update              Update packages to best available versions
  -D, --deep                Traverse entire dependency tree
  -N, --newuse              Rebuild packages whose USE flags changed
  -U, --changed-use         Rebuild on effective USE flag changes only
  -k, --usepkg[=y|n]        Prefer local binary packages
  -g, --getbinpkg[=y|n]     Fetch remote binary packages from binhosts
  -K, --usepkgonly[=y|n]    Use binary packages only
  -G, --getbinpkgonly[=y|n] Fetch and use remote binary packages only
  -1, --oneshot             Do not add targets to @selected
  -e, --emptytree           Assume no packages are installed
  -n, --noreplace           Skip already-installed targets
      --changed-slot        Rebuild on slot/subslot changes
      --with-bdeps=y|n      Include build-time dependencies for installed pkgs
      --binpkg-respect-use=y|n  Require binpkg USE flags to match
      --config-root <DIR>   Alternate PORTAGE_CONFIGROOT
      --root <DIR>          Alternate target ROOT (VDB + world)
      --repo-override <NAME>=<PATH>  Override repository path (repeatable)
      --json                Print structured JSON report on stdout
  -p, --pretend, -v, --verbose  Preview only (resolve: silent; weave: dry-run)

Weave execution options:
  -a, --ask                 Show resolve preview and prompt before merging
      --dry-run             Plan pipelined fetch/build/barrier schedule only
  -j, --jobs <N>            Concurrent source builds [default: 1]
      --fetch-jobs <N>      Concurrent downloads [default: 8]
      --per-host <M>        Concurrent downloads per host [default: 4]
      --load-average <F>    Pause new builds above 1-min load average
      --keep-going[=y|n]    Continue independent branches on failure
      --ndjson              Stream live execution events and report as NDJSON

Fetch options:
      --solver <portage|native>  Plan solver backend [default: portage]
      --native              Shorthand for --solver=native
      --plan <FILE>         Consume a FetchManifest JSON file ('-' = stdin)
      --emit-plan           Print the FetchManifest and exit (no download)
      --dry-run             Report what would be fetched, download nothing
  -j, --jobs <N>            Concurrent downloads [default: 8]
      --per-host <M>        Concurrent downloads per host [default: 3]
      --distdir <DIR>       Override DISTDIR
      --pkgdir <DIR>        Override PKGDIR
      --config-root <DIR>   Alternate PORTAGE_CONFIGROOT
      --root <DIR>          Alternate target ROOT
      --repo-override <NAME>=<PATH>  Override repository path (native solver, repeatable)
      --json                Print the FetchReport as JSON
      --ndjson              Stream progress events and the report as NDJSON

Common:
  -h, --help                Print help
  -V, --version             Print version

Exit status: 0 ok, 1 error/unsat, 2 usage, 3 manual fetch required
(RESTRICT=fetch), 4 verification failure.";

/// Explicit CLI path and repository overrides for the native solver.
/// Unset roots fall back to `PORTAGE_CONFIGROOT` / `ROOT` env vars, then `/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NativePaths {
    /// `--config-root` override.
    pub(crate) config_root: Option<PathBuf>,
    /// `--root` override.
    pub(crate) root: Option<PathBuf>,
    /// `--repo-override <name>=<path>` overrides.
    pub(crate) repo_overrides: Vec<(String, PathBuf)>,
}

/// Which solver produces the `FetchManifest` for `mortis fetch`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SolverBackend {
    /// Embedded Portage Python API probe (`probe.py`).
    #[default]
    Portage,
    /// Pure-Rust `mortis-solver` (`NativePlanSource`).
    Native,
}

/// Where the fetch plan comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlanInput {
    /// Probe Portage with verbatim emerge arguments (e.g. `-uDN @world`).
    Probe(Vec<OsString>),
    /// Resolve natively via `mortis-solver` (`NativePlanSource`).
    Native {
        /// Path and repository overrides (merged pre-`--` and post-`--`).
        paths: NativePaths,
        /// Parsed solver request.
        request: ResolveRequest,
    },
    /// Read a `FetchManifest` JSON file (`-` = stdin).
    File(PathBuf),
}

/// Machine/human output selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Output {
    /// Progress bars (TTY) or plain lines on stderr, summary at the end.
    Human,
    /// One `FetchReport` JSON document on stdout.
    Json,
    /// One JSON event per line on stdout, the report last.
    Ndjson,
}

/// `mortis fetch` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FetchArgs {
    /// Alternate configuration root (`PORTAGE_CONFIGROOT`).
    pub(crate) config_root: Option<PathBuf>,
    /// Alternate target root (`ROOT`).
    pub(crate) root: Option<PathBuf>,
    /// Plan input.
    pub(crate) plan: PlanInput,
    /// Output mode.
    pub(crate) output: Output,
    /// Print the resolved `FetchManifest` and exit.
    pub(crate) emit_plan: bool,
    /// Plan only, no downloads.
    pub(crate) dry_run: bool,
    /// Concurrent downloads.
    pub(crate) jobs: usize,
    /// Concurrent downloads per host.
    pub(crate) per_host: usize,
    /// `DISTDIR` override.
    pub(crate) distdir: Option<PathBuf>,
    /// `PKGDIR` override.
    pub(crate) pkgdir: Option<PathBuf>,
}

/// `mortis resolve` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolveArgs {
    /// Explicit path and repository overrides.
    pub(crate) paths: NativePaths,
    /// Solver request parameters and targets.
    pub(crate) request: ResolveRequest,
    /// Emit `ResolvePlan` as JSON on stdout.
    pub(crate) json: bool,
}

/// `mortis weave` options.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct WeaveArgs {
    /// Explicit path and repository overrides.
    pub(crate) paths: NativePaths,
    /// Solver request parameters and targets.
    pub(crate) request: ResolveRequest,
    /// Scheduler execution options.
    pub(crate) exec: ExecOptions,
    /// Prompt before executing (`-a` / `--ask`, disabled by `-p`/`--dry-run`).
    pub(crate) ask: bool,
    /// Output mode (`Human`, `Json`, `Ndjson`).
    pub(crate) output: Output,
}

/// Parsed command.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Command {
    /// `mortis fetch ...`
    Fetch(FetchArgs),
    /// `mortis resolve ...`
    Resolve(ResolveArgs),
    /// `mortis weave ...`
    Weave(WeaveArgs),
    /// `--help`
    Help,
    /// `--version`
    Version,
}

/// Long options owned by `mortis fetch` (everything else goes to emerge/solver).
const FETCH_LONG_OPTIONS: &[&str] = &[
    "solver",
    "native",
    "plan",
    "emit-plan",
    "dry-run",
    "jobs",
    "per-host",
    "distdir",
    "pkgdir",
    "config-root",
    "root",
    "repo-override",
    "json",
    "ndjson",
    "help",
    "version",
];

/// True if `token` is a `mortis fetch` option rather than emerge args.
fn is_fetch_option(token: &OsStr) -> bool {
    let Some(token) = token.to_str() else {
        return false;
    };
    match token.strip_prefix("--") {
        Some(long) => FETCH_LONG_OPTIONS.contains(&long.split_once('=').map_or(long, |(n, _)| n)),
        None => matches!(token, "-h" | "-V") || token.starts_with("-j"),
    }
}

fn count(parser: &mut lexopt::Parser, name: &str) -> Result<usize, lexopt::Error> {
    let n: usize = parser.value()?.parse()?;
    if n == 0 {
        return Err(format!("--{name} must be at least 1").into());
    }
    Ok(n)
}

fn parse_yes_no(raw: &OsStr, flag: &str) -> Result<bool, lexopt::Error> {
    match raw.to_str() {
        Some("y" | "yes" | "true" | "1") => Ok(true),
        Some("n" | "no" | "false" | "0") => Ok(false),
        _ => Err(format!("invalid value for --{flag}: expected y or n").into()),
    }
}

fn parse_repo_override(raw: OsString) -> Result<(String, PathBuf), lexopt::Error> {
    let text = raw
        .into_string()
        .map_err(|_| lexopt::Error::from("--repo-override must be valid UTF-8"))?;
    let Some((name, path)) = text.split_once('=') else {
        return Err("--repo-override expects <name>=<path>".into());
    };
    if name.is_empty() || path.is_empty() {
        return Err("--repo-override requires non-empty <name> and <path>".into());
    }
    Ok((name.to_owned(), PathBuf::from(path)))
}

fn parse_solver_backend(raw: &OsStr) -> Result<SolverBackend, lexopt::Error> {
    match raw.to_str() {
        Some("portage") => Ok(SolverBackend::Portage),
        Some("native") => Ok(SolverBackend::Native),
        _ => Err("invalid value for --solver: expected portage or native".into()),
    }
}

fn opt_yes_no(parser: &mut lexopt::Parser, flag: &str) -> Result<bool, lexopt::Error> {
    match parser.optional_value() {
        Some(v) => parse_yes_no(&v, flag),
        None => Ok(true),
    }
}

fn parse_load_average(parser: &mut lexopt::Parser) -> Result<f64, lexopt::Error> {
    let val: f64 = parser.value()?.parse()?;
    if !val.is_finite() || val <= 0.0 {
        return Err("--load-average must be a positive finite number".into());
    }
    Ok(val)
}

fn set_output(output: &mut Output, wanted: Output) -> Result<(), lexopt::Error> {
    if *output != Output::Human && *output != wanted {
        return Err("--json and --ndjson are mutually exclusive".into());
    }
    *output = wanted;
    Ok(())
}

/// Parses `mortis` arguments (without the binary name).
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, lexopt::Error> {
    let mut parser = lexopt::Parser::from_args(args);
    match parser.next()? {
        Some(Short('h') | Long("help")) => Ok(Command::Help),
        Some(Short('V') | Long("version")) => Ok(Command::Version),
        Some(Value(cmd)) if cmd == "fetch" => parse_fetch(parser),
        Some(Value(cmd)) if cmd == "resolve" => parse_resolve(parser),
        Some(Value(cmd)) if cmd == "weave" => parse_weave(parser),
        Some(other) => Err(other.unexpected()),
        None => Err("missing command (try `mortis --help`)".into()),
    }
}

fn parse_fetch(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut plan_file = None;
    let mut emerge_args = Vec::new();
    let mut output = Output::Human;
    let mut solver = SolverBackend::Portage;
    let mut solver_explicit = false;
    let mut repo_overrides = Vec::new();
    let mut args = FetchArgs {
        config_root: None,
        root: None,
        plan: PlanInput::Probe(Vec::new()),
        output,
        emit_plan: false,
        dry_run: false,
        jobs: 8,
        per_host: 3,
        distdir: None,
        pkgdir: None,
    };
    loop {
        if let Some(mut raw) = parser.try_raw_args() {
            if raw.next_if(|t| t == "--").is_some() {
                emerge_args.extend(raw);
                break;
            }
            if raw.peek().is_some_and(|t| !is_fetch_option(t)) {
                emerge_args.extend(raw);
                break;
            }
        }
        let Some(arg) = parser.next()? else { break };
        match arg {
            Short('h') | Long("help") => return Ok(Command::Help),
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("solver") => {
                let backend = parse_solver_backend(&parser.value()?)?;
                if solver_explicit && solver != backend {
                    return Err("conflicting --solver/--native options".into());
                }
                solver = backend;
                solver_explicit = true;
            }
            Long("native") => {
                if solver_explicit && solver != SolverBackend::Native {
                    return Err("conflicting --solver/--native options".into());
                }
                solver = SolverBackend::Native;
                solver_explicit = true;
            }
            Long("plan") => plan_file = Some(PathBuf::from(parser.value()?)),
            Long("emit-plan") => args.emit_plan = true,
            Long("dry-run") => args.dry_run = true,
            Short('j') | Long("jobs") => args.jobs = count(&mut parser, "jobs")?,
            Long("per-host") => args.per_host = count(&mut parser, "per-host")?,
            Long("distdir") => args.distdir = Some(parser.value()?.into()),
            Long("pkgdir") => args.pkgdir = Some(parser.value()?.into()),
            Long("config-root") => args.config_root = Some(parser.value()?.into()),
            Long("root") => args.root = Some(parser.value()?.into()),
            Long("repo-override") => {
                repo_overrides.push(parse_repo_override(parser.value()?)?);
            }
            Long(mode @ ("json" | "ndjson")) => {
                set_output(
                    &mut output,
                    if mode == "json" {
                        Output::Json
                    } else {
                        Output::Ndjson
                    },
                )?;
            }
            _ => return Err(arg.unexpected()),
        }
    }
    args.output = output;
    if plan_file.is_some() && solver_explicit {
        return Err("--plan cannot be combined with --solver/--native".into());
    }
    if !repo_overrides.is_empty() && solver != SolverBackend::Native {
        return Err("--repo-override requires --native or --solver=native".into());
    }
    args.plan = match (plan_file, emerge_args.is_empty(), solver) {
        (Some(path), true, _) => PlanInput::File(path),
        (Some(_), false, _) => return Err("--plan cannot be combined with emerge arguments".into()),
        (None, true, _) => return Err("nothing to fetch: give emerge arguments or --plan".into()),
        (None, false, SolverBackend::Portage) => PlanInput::Probe(emerge_args),
        (None, false, SolverBackend::Native) => {
            let base = NativePaths {
                config_root: args.config_root.clone(),
                root: args.root.clone(),
                repo_overrides,
            };
            let parser = lexopt::Parser::from_args(emerge_args);
            match parse_solver_tokens(parser, base, SolverMode::NativeFetch)? {
                SolverParse::Ready(r) => PlanInput::Native {
                    paths: r.paths,
                    request: r.request,
                },
                SolverParse::Help | SolverParse::Version => {
                    return Err("unexpected --help/--version in native fetch arguments".into());
                }
            }
        }
    };
    Ok(Command::Fetch(args))
}

fn parse_resolve(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    match parse_solver_tokens(parser, NativePaths::default(), SolverMode::Resolve)? {
        SolverParse::Help => Ok(Command::Help),
        SolverParse::Version => Ok(Command::Version),
        SolverParse::Ready(r) => Ok(Command::Resolve(ResolveArgs {
            paths: r.paths,
            request: r.request,
            json: r.output == Output::Json,
        })),
    }
}

fn parse_weave(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    match parse_solver_tokens(parser, NativePaths::default(), SolverMode::Weave)? {
        SolverParse::Help => Ok(Command::Help),
        SolverParse::Version => Ok(Command::Version),
        SolverParse::Ready(mut r) => {
            r.exec.oneshot = r.request.oneshot;
            if r.exec.dry_run {
                r.ask = false;
            }
            if r.ask && r.output != Output::Human {
                return Err("--ask cannot be combined with --json/--ndjson".into());
            }
            Ok(Command::Weave(WeaveArgs {
                paths: r.paths,
                request: r.request,
                exec: r.exec,
                ask: r.ask,
                output: r.output,
            }))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SolverMode {
    Resolve,
    NativeFetch,
    Weave,
}

struct ParsedSolver {
    paths: NativePaths,
    request: ResolveRequest,
    exec: ExecOptions,
    ask: bool,
    output: Output,
}

enum SolverParse {
    Help,
    Version,
    Ready(ParsedSolver),
}

fn parse_solver_tokens(
    mut parser: lexopt::Parser,
    mut paths: NativePaths,
    mut mode: SolverMode,
) -> Result<SolverParse, lexopt::Error> {
    let started_as_weave = mode == SolverMode::Weave;
    let mut req = ResolveRequest::default();
    let mut exec = ExecOptions::default();
    let mut ask = false;
    let mut output = Output::Human;
    loop {
        if mode == SolverMode::Weave
            && let Some(mut raw) = parser.try_raw_args()
            && raw.next_if(|t| t == "--").is_some()
        {
            // Allow `mortis weave --dry-run -- -uDN @world` (matching `mortis fetch --native -- ...`).
            let rest: Vec<OsString> = raw.collect();
            parser = lexopt::Parser::from_args(rest);
            mode = SolverMode::NativeFetch;
            continue;
        }
        let Some(arg) = parser.next()? else { break };
        let allow_meta = mode != SolverMode::NativeFetch;
        let is_weave = mode == SolverMode::Weave;
        match arg {
            Short('h') | Long("help") if allow_meta => return Ok(SolverParse::Help),
            Short('V') | Long("version") if allow_meta => return Ok(SolverParse::Version),
            Short('u') | Long("update") => req.update = true,
            Short('D') | Long("deep") => req.deep = true,
            Short('N') | Long("newuse") => req.newuse = true,
            Short('U') | Long("changed-use") => req.changed_use = true,
            Short('1') | Long("oneshot") => req.oneshot = true,
            Short('e') | Long("emptytree") => req.empty_tree = true,
            Short('n') | Long("noreplace") => req.noreplace = true,
            Long("changed-slot") => req.changed_slot = true,
            Short('k') => req.usepkg = true,
            Long("usepkg") => req.usepkg = opt_yes_no(&mut parser, "usepkg")?,
            Short('g') => {
                req.getbinpkg = true;
                req.usepkg = true;
            }
            Long("getbinpkg") => {
                req.getbinpkg = opt_yes_no(&mut parser, "getbinpkg")?;
                req.usepkg |= req.getbinpkg;
            }
            Short('K') => {
                req.usepkgonly = true;
                req.usepkg = true;
            }
            Long("usepkgonly") => {
                req.usepkgonly = opt_yes_no(&mut parser, "usepkgonly")?;
                req.usepkg |= req.usepkgonly;
            }
            Short('G') => {
                req.usepkgonly = true;
                req.getbinpkg = true;
                req.usepkg = true;
            }
            Long("getbinpkgonly") => {
                let on = opt_yes_no(&mut parser, "getbinpkgonly")?;
                req.usepkgonly = on;
                req.getbinpkg = on;
                req.usepkg |= on;
            }
            Long("with-bdeps") => {
                req.with_bdeps = Some(parse_yes_no(&parser.value()?, "with-bdeps")?);
            }
            Long("binpkg-respect-use") => {
                req.binpkg_respect_use =
                    Some(parse_yes_no(&parser.value()?, "binpkg-respect-use")?);
            }
            Long("config-root") => paths.config_root = Some(PathBuf::from(parser.value()?)),
            Long("root") => paths.root = Some(PathBuf::from(parser.value()?)),
            Long("repo-override") => {
                paths
                    .repo_overrides
                    .push(parse_repo_override(parser.value()?)?);
            }
            Long("json") if allow_meta => set_output(&mut output, Output::Json)?,
            Long("ndjson") if is_weave => set_output(&mut output, Output::Ndjson)?,
            Short('a') | Long("ask") if is_weave => ask = true,
            Long("dry-run") if is_weave => exec.dry_run = true,
            Short('j') | Long("jobs") if is_weave => exec.jobs = count(&mut parser, "jobs")?,
            Long("fetch-jobs") if is_weave => {
                exec.fetch_jobs = count(&mut parser, "fetch-jobs")?;
            }
            Long("per-host") if is_weave => exec.per_host = count(&mut parser, "per-host")?,
            Long("load-average") if is_weave => {
                exec.load_average = Some(parse_load_average(&mut parser)?);
            }
            Long("keep-going") if is_weave => {
                exec.keep_going = opt_yes_no(&mut parser, "keep-going")?;
            }
            Short('p') | Long("pretend") => {
                if is_weave {
                    exec.dry_run = true;
                }
            }
            Short('v' | 'q') | Long("verbose" | "quiet") => {}
            Value(target) => {
                let target = target
                    .into_string()
                    .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
                req.targets.push(target);
            }
            _ => return Err(arg.unexpected()),
        }
    }
    if req.targets.is_empty() {
        let noun = if started_as_weave { "weave" } else { "resolve" };
        return Err(format!("nothing to {noun}: give package atoms or sets (e.g. @world)").into());
    }
    Ok(SolverParse::Ready(ParsedSolver {
        paths,
        request: req,
        exec,
        ask,
        output,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fetch(line: &str) -> Result<FetchArgs, String> {
        match parse(line.split_whitespace().map(OsString::from)) {
            Ok(Command::Fetch(a)) => Ok(a),
            Ok(other) => Err(format!("{other:?}")),
            Err(e) => Err(e.to_string()),
        }
    }

    fn resolve(line: &str) -> Result<ResolveArgs, String> {
        match parse(line.split_whitespace().map(OsString::from)) {
            Ok(Command::Resolve(a)) => Ok(a),
            Ok(other) => Err(format!("{other:?}")),
            Err(e) => Err(e.to_string()),
        }
    }

    fn probe(args: &[&str]) -> PlanInput {
        PlanInput::Probe(args.iter().map(OsString::from).collect())
    }

    #[test]
    fn emerge_args_start_at_first_foreign_token() {
        let a = fetch("fetch --jobs 4 --per-host=2 -uDN @world --dry-run").unwrap();
        assert_eq!((a.jobs, a.per_host, a.dry_run), (4, 2, false));
        assert_eq!(a.plan, probe(&["-uDN", "@world", "--dry-run"]));
    }

    #[test]
    fn double_dash_passes_mortis_lookalikes_to_emerge() {
        let a = fetch("fetch --dry-run --json -- --jobs 2 app-misc/hello").unwrap();
        assert!(a.dry_run);
        assert_eq!(a.output, Output::Json);
        assert_eq!(a.plan, probe(&["--jobs", "2", "app-misc/hello"]));
    }

    #[test]
    fn plan_file_and_directory_overrides() {
        let a =
            fetch("fetch --plan - --distdir /tmp/d --pkgdir /tmp/p --config-root /cr -j8 --ndjson")
                .unwrap();
        assert_eq!(a.plan, PlanInput::File("-".into()));
        assert_eq!(a.distdir.as_deref(), Some("/tmp/d".as_ref()));
        assert_eq!(a.pkgdir.as_deref(), Some("/tmp/p".as_ref()));
        assert_eq!(a.config_root.as_deref(), Some("/cr".as_ref()));
        assert_eq!((a.jobs, a.output), (8, Output::Ndjson));
    }

    #[test]
    fn fetch_solver_backend_and_native_bridge() {
        let a =
            fetch("fetch --native --dry-run --repo-override gentoo=/r -- -uDN --root /mnt @world")
                .unwrap();
        assert!(a.dry_run);
        let PlanInput::Native { paths, request } = a.plan else {
            panic!("expected native plan input");
        };
        assert_eq!(paths.root.as_deref(), Some("/mnt".as_ref()));
        assert_eq!(
            paths.repo_overrides,
            [("gentoo".to_owned(), PathBuf::from("/r"))]
        );
        assert!(request.update && request.deep && request.newuse);
        assert_eq!(request.targets, ["@world"]);

        let b = fetch("fetch --solver=portage @system").unwrap();
        assert_eq!(b.plan, probe(&["@system"]));
    }

    #[test]
    fn defaults() {
        let a = fetch("fetch @system").unwrap();
        assert_eq!((a.jobs, a.per_host, a.output), (8, 3, Output::Human));
        assert_eq!(a.plan, probe(&["@system"]));
        assert!(!a.emit_plan && !a.dry_run && a.distdir.is_none());
    }

    #[test]
    fn resolve_parses_all_emerge_solver_flags() {
        let r = resolve(
            "resolve -pv -uDNUk1e --noreplace --changed-slot --with-bdeps=y \
             --binpkg-respect-use=n --config-root /cr --root /mnt \
             --repo-override gentoo=/g --repo-override local=/l --json -- @world dev-libs/foo",
        )
        .unwrap();
        assert!(r.json);
        assert_eq!(r.paths.config_root.as_deref(), Some("/cr".as_ref()));
        assert_eq!(r.paths.root.as_deref(), Some("/mnt".as_ref()));
        assert_eq!(
            r.paths.repo_overrides,
            [
                ("gentoo".to_owned(), PathBuf::from("/g")),
                ("local".to_owned(), PathBuf::from("/l")),
            ]
        );
        let q = &r.request;
        assert!(
            q.update
                && q.deep
                && q.newuse
                && q.changed_use
                && q.usepkg
                && q.oneshot
                && q.empty_tree
                && q.noreplace
                && q.changed_slot
        );
        assert_eq!(q.with_bdeps, Some(true));
        assert_eq!(q.binpkg_respect_use, Some(false));
        assert_eq!(q.targets, ["@world", "dev-libs/foo"]);

        let g = resolve("resolve -G @profile").unwrap();
        assert!(g.request.usepkgonly && g.request.getbinpkg && g.request.usepkg);

        let k = resolve("resolve --usepkgonly --getbinpkg=n @system").unwrap();
        assert!(k.request.usepkgonly && k.request.usepkg && !k.request.getbinpkg);

        let d = resolve("resolve @system").unwrap();
        assert!(d.paths.config_root.is_none() && d.paths.root.is_none());
    }

    #[test]
    fn rejects_bad_combinations() {
        for (line, needle) in [
            ("fetch", "nothing to fetch"),
            ("fetch --plan x.json @world", "cannot be combined"),
            ("fetch --native --plan x.json", "cannot be combined"),
            (
                "fetch --repo-override gentoo=/r @world",
                "requires --native",
            ),
            (
                "fetch --plan x.json --repo-override gentoo=/r",
                "requires --native",
            ),
            ("fetch --native -- -uDN", "nothing to resolve"),
            ("fetch --native -- --bogus @world", "bogus"),
            (
                "fetch --solver=native --solver=portage @world",
                "conflicting",
            ),
            ("fetch --solver=bogus @world", "expected portage or native"),
            ("fetch --json --ndjson @world", "mutually exclusive"),
            ("fetch --jobs 0 @world", "at least 1"),
            ("fetch --jobs x @world", "invalid digit"),
            ("frobnicate", "frobnicate"),
            ("", "missing command"),
        ] {
            let err = fetch(line).unwrap_err();
            assert!(err.contains(needle), "{line:?}: {err}");
        }
        for (line, needle) in [
            ("resolve", "nothing to resolve"),
            ("resolve --with-bdeps=maybe @world", "expected y or n"),
            ("resolve --repo-override noequals @world", "<name>=<path>"),
            ("resolve --repo-override =/p @world", "non-empty"),
        ] {
            let err = resolve(line).unwrap_err();
            assert!(err.contains(needle), "{line:?}: {err}");
        }
    }

    fn weave(line: &str) -> Result<WeaveArgs, String> {
        match parse(line.split_whitespace().map(OsString::from)) {
            Ok(Command::Weave(a)) => Ok(a),
            Ok(other) => Err(format!("{other:?}")),
            Err(e) => Err(e.to_string()),
        }
    }

    #[test]
    fn weave_parses_solver_and_execution_flags() {
        let w = weave(
            "weave -a -j4 --fetch-jobs 12 --per-host 2 --load-average 6.5 \
             --keep-going -uDN1 --config-root /cr --root /mnt -- @world",
        )
        .unwrap();
        assert!(w.ask && !w.exec.dry_run && w.exec.keep_going && w.exec.oneshot);
        assert_eq!(
            (w.exec.jobs, w.exec.fetch_jobs, w.exec.per_host),
            (4, 12, 2)
        );
        assert_eq!(w.exec.load_average, Some(6.5));
        assert_eq!(w.paths.config_root.as_deref(), Some("/cr".as_ref()));
        assert!(w.request.update && w.request.deep && w.request.newuse);
        assert_eq!(w.request.targets, ["@world"]);

        // `-p` / `--dry-run` disables `--ask`; `--` separates weave flags from emerge solver flags.
        let dry = weave("weave -ap --ndjson -- -uDN @system").unwrap();
        assert!(dry.exec.dry_run && !dry.ask && dry.output == Output::Ndjson);
        assert!(dry.request.update && dry.request.deep && dry.request.newuse);
        assert_eq!(dry.request.targets, ["@system"]);

        for (line, needle) in [
            ("weave", "nothing to weave"),
            ("weave --ask --json @world", "cannot be combined"),
            ("weave --json --ndjson @world", "mutually exclusive"),
            ("weave --load-average 0 @world", "positive finite"),
            ("weave --jobs 0 @world", "at least 1"),
        ] {
            let err = weave(line).unwrap_err();
            assert!(err.contains(needle), "{line:?}: {err}");
        }
    }

    #[test]
    fn help_and_version() {
        let parse_line = |l: &str| parse(l.split_whitespace().map(OsString::from)).unwrap();
        assert_eq!(parse_line("--help"), Command::Help);
        assert_eq!(parse_line("fetch -h"), Command::Help);
        assert_eq!(parse_line("resolve -h"), Command::Help);
        assert_eq!(parse_line("weave -h"), Command::Help);
        assert_eq!(parse_line("-V"), Command::Version);
        // After emerge args begin, -h belongs to emerge.
        assert!(matches!(parse_line("fetch @world -h"), Command::Fetch(_)));
    }
}
