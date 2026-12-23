//! Argument parsing (`lexopt`).
//!
//! - `mortis upgrade [OPTIONS] [targets...]`: shorthand for `weave -uDN`
//!   (defaults target to `@world` when omitted).
//! - `mortis weave [OPTIONS] <targets...>`: native resolve + pipelined fetch,
//!   parallel build, and serialized merge.
//! - `mortis resolve [OPTIONS] <targets...>`: pure-Rust `resolvo` SAT
//!   dependency resolution (accepts familiar emerge solver flags).
//! - `mortis fetch [OPTIONS] <targets...>`: concurrently prefetch distfiles and
//!   remote binpkgs (defaults to native pure-Rust solver; `--solver=portage`
//!   falls back to the embedded Portage probe).
//! - Top-level emerge muscle memory: `mortis -pvuDN @world` or
//!   `mortis -auDN @world` dispatches directly to `weave`.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use lexopt::prelude::*;
use mortis_plan::{ExecOptions, ResolveRequest};

use crate::default_opts::ExplicitFlags;

/// Top-level usage text.
pub(crate) const USAGE: &str = "\
Usage: mortis upgrade [OPTIONS] [targets...]
       mortis weave [OPTIONS] <targets...>
       mortis resolve [OPTIONS] <targets...>
       mortis fetch [OPTIONS] <targets...>
       mortis fetch [OPTIONS] --plan <file.json|->
       mortis completions <fish|zsh|bash>
       mortis -pvuDN <targets...>    (emerge shorthand -> weave)

Subcommands:
  upgrade               Shorthand for `weave -uDN` (default target: @world)
  weave                 Resolve, prefetch, parallel-build, and serially merge
  resolve               Resolve dependencies natively (read-only -pv plan)
  fetch                 Concurrently prefetch distfiles and remote binpkgs
  completions           Print shell completion script for fish, zsh, or bash

Resolve / Weave solver options (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):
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
      --ignore-default-opts Ignore EMERGE_DEFAULT_OPTS from make.conf / env
      --config-root <DIR>   Alternate PORTAGE_CONFIGROOT
      --root <DIR>          Alternate target ROOT (VDB + world)
      --repo-override <NAME>=<PATH>  Override repository path (repeatable)
      --json                Print structured JSON report on stdout
  -p, --pretend, -v, --verbose  Preview only (resolve: silent; weave: dry-run)

Weave / Upgrade execution options:
  -a, --ask[=y|n]           Show resolve preview and prompt before merging
      --dry-run             Plan pipelined fetch/build/barrier schedule only
  -j, --jobs <N>            Concurrent source builds [default: EMERGE_DEFAULT_OPTS or 1]
      --fetch-jobs <N>      Concurrent downloads [default: 8]
      --per-host <M>        Concurrent downloads per host [default: 4]
  -l, --load-average <F>    Pause new builds above 1-min load average
      --keep-going[=y|n]    Continue independent branches on failure
      --ndjson              Stream live execution events and report as NDJSON

Fetch options:
      --solver <native|portage>  Plan solver backend [default: native]
      --native              Alias for --solver=native
      --plan <FILE>         Consume a FetchManifest JSON file ('-' = stdin)
      --emit-plan           Print the FetchManifest and exit (no download)
      --dry-run             Report what would be fetched, download nothing
  -j, --jobs <N>            Concurrent downloads [default: 8]
      --per-host <M>        Concurrent downloads per host [default: 3]
      --distdir <DIR>       Override DISTDIR
      --pkgdir <DIR>        Override PKGDIR
      --ignore-default-opts Ignore EMERGE_DEFAULT_OPTS from make.conf / env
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
    Portage,
    /// Pure-Rust `mortis-solver` (`NativePlanSource`, default).
    #[default]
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
        /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
        explicit: ExplicitFlags,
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
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
    /// Emit `ResolvePlan` as JSON on stdout.
    pub(crate) json: bool,
}

/// `mortis weave` / `mortis upgrade` options.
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
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// Supported shells for `mortis completions` and hidden `mortis __complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shell {
    /// Fish shell.
    Fish,
    /// Zsh shell.
    Zsh,
    /// GNU Bash shell.
    Bash,
}

impl Shell {
    fn parse(raw: &OsStr) -> Result<Self, lexopt::Error> {
        match raw.to_str() {
            Some("fish") => Ok(Self::Fish),
            Some("zsh") => Ok(Self::Zsh),
            Some("bash") => Ok(Self::Bash),
            _ => Err("invalid shell: expected fish, zsh, or bash".into()),
        }
    }
}

/// Parsed command.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Command {
    /// `mortis fetch ...`
    Fetch(FetchArgs),
    /// `mortis resolve ...`
    Resolve(ResolveArgs),
    /// `mortis weave ...` / `mortis upgrade ...`
    Weave(WeaveArgs),
    /// `mortis completions <fish|zsh|bash>`
    Completions(Shell),
    /// Hidden dynamic completion engine: `mortis __complete <shell> [words...]`
    Complete {
        /// Target shell formatting protocol.
        shell: Shell,
        /// Command-line tokens up to and including the current token.
        words: Vec<String>,
    },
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
    "ignore-default-opts",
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
    let raw: Vec<OsString> = args.into_iter().collect();
    let Some(first) = raw.first() else {
        return Err("missing command (try `mortis --help`)".into());
    };
    if first == "-h" || first == "--help" {
        return Ok(Command::Help);
    }
    if first == "-V" || first == "--version" {
        return Ok(Command::Version);
    }
    if first == "fetch" {
        return parse_fetch(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "resolve" {
        return parse_resolve(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "weave" {
        return parse_weave(lexopt::Parser::from_args(raw.into_iter().skip(1)), false);
    }
    if first == "upgrade" {
        return parse_weave(lexopt::Parser::from_args(raw.into_iter().skip(1)), true);
    }
    if first == "completions" {
        return parse_completions(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "__complete" {
        return parse_complete(raw.into_iter().skip(1));
    }
    if first.to_str().is_some_and(|s| s.starts_with('-')) {
        // Top-level emerge muscle memory (e.g. `mortis -pvuDN @world`, `mortis -auDN @world`).
        return parse_weave(lexopt::Parser::from_args(raw), false);
    }
    Err(format!("unexpected argument {:?}", first).into())
}

fn parse_completions(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut shell = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => return Ok(Command::Help),
            Short('V') | Long("version") => return Ok(Command::Version),
            Value(val) if shell.is_none() => shell = Some(Shell::parse(&val)?),
            _ => return Err(arg.unexpected()),
        }
    }
    let Some(shell) = shell else {
        return Err("missing shell: expected fish, zsh, or bash".into());
    };
    Ok(Command::Completions(shell))
}

fn parse_complete(mut iter: impl Iterator<Item = OsString>) -> Result<Command, lexopt::Error> {
    let Some(raw_shell) = iter.next() else {
        return Err("missing shell for __complete: expected fish, zsh, or bash".into());
    };
    let shell = Shell::parse(&raw_shell)?;
    let words = iter
        .map(|w| w.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    Ok(Command::Complete { shell, words })
}

fn parse_fetch(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut plan_file = None;
    let mut emerge_args = Vec::new();
    let mut output = Output::Human;
    let mut solver = SolverBackend::Native;
    let mut solver_explicit = false;
    let mut ignore_default_opts = false;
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
            Long("ignore-default-opts") => ignore_default_opts = true,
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
    if !repo_overrides.is_empty() && (plan_file.is_some() || solver != SolverBackend::Native) {
        return Err(
            "--repo-override requires native solver (not --plan or --solver=portage)".into(),
        );
    }
    args.plan = match (plan_file, emerge_args.is_empty(), solver) {
        (Some(path), true, _) => PlanInput::File(path),
        (Some(_), false, _) => return Err("--plan cannot be combined with emerge arguments".into()),
        (None, true, _) => return Err("nothing to fetch: give emerge arguments or --plan".into()),
        (None, false, SolverBackend::Portage) => {
            if ignore_default_opts {
                emerge_args.insert(0, OsString::from("--ignore-default-opts"));
            }
            PlanInput::Probe(emerge_args)
        }
        (None, false, SolverBackend::Native) => {
            let base = NativePaths {
                config_root: args.config_root.clone(),
                root: args.root.clone(),
                repo_overrides,
            };
            let parser = lexopt::Parser::from_args(emerge_args);
            match parse_solver_tokens(parser, base, SolverMode::NativeFetch)? {
                SolverParse::Ready(mut r) => {
                    r.explicit.ignore_default_opts |= ignore_default_opts;
                    PlanInput::Native {
                        paths: r.paths,
                        request: r.request,
                        explicit: r.explicit,
                    }
                }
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
            explicit: r.explicit,
            json: r.output == Output::Json,
        })),
    }
}

fn parse_weave(parser: lexopt::Parser, is_upgrade: bool) -> Result<Command, lexopt::Error> {
    let mode = if is_upgrade {
        SolverMode::Upgrade
    } else {
        SolverMode::Weave
    };
    match parse_solver_tokens(parser, NativePaths::default(), mode)? {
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
                explicit: r.explicit,
            }))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SolverMode {
    Resolve,
    NativeFetch,
    Weave,
    Upgrade,
}

struct ParsedSolver {
    paths: NativePaths,
    request: ResolveRequest,
    exec: ExecOptions,
    ask: bool,
    output: Output,
    explicit: ExplicitFlags,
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
    let started_as_upgrade = mode == SolverMode::Upgrade;
    let started_as_weave = matches!(mode, SolverMode::Weave | SolverMode::Upgrade);
    let mut req = ResolveRequest::default();
    let mut exec = ExecOptions::default();
    let mut explicit = ExplicitFlags::default();
    if started_as_upgrade {
        req.update = true;
        req.deep = true;
        req.newuse = true;
        explicit.update = true;
        explicit.deep = true;
        explicit.newuse = true;
    }
    let mut ask = false;
    let mut output = Output::Human;
    loop {
        if matches!(mode, SolverMode::Weave | SolverMode::Upgrade)
            && let Some(mut raw) = parser.try_raw_args()
            && raw.next_if(|t| t == "--").is_some()
        {
            // Allow `mortis weave --dry-run -- -uDN @world` (matching `mortis fetch -- ...`).
            let rest: Vec<OsString> = raw.collect();
            parser = lexopt::Parser::from_args(rest);
            mode = SolverMode::NativeFetch;
            continue;
        }
        let Some(arg) = parser.next()? else { break };
        let allow_meta = mode != SolverMode::NativeFetch;
        let is_weave = matches!(mode, SolverMode::Weave | SolverMode::Upgrade);
        match arg {
            Short('h') | Long("help") if allow_meta => return Ok(SolverParse::Help),
            Short('V') | Long("version") if allow_meta => return Ok(SolverParse::Version),
            Short('u') | Long("update") => {
                req.update = true;
                explicit.update = true;
            }
            Short('D') | Long("deep") => {
                req.deep = true;
                explicit.deep = true;
            }
            Short('N') | Long("newuse") => {
                req.newuse = true;
                explicit.newuse = true;
            }
            Short('U') | Long("changed-use") => {
                req.changed_use = true;
                explicit.changed_use = true;
            }
            Short('1') | Long("oneshot") => {
                req.oneshot = true;
                explicit.oneshot = true;
            }
            Short('e') | Long("emptytree") => req.empty_tree = true,
            Short('n') | Long("noreplace") => {
                req.noreplace = true;
                explicit.noreplace = true;
            }
            Long("changed-slot") => {
                req.changed_slot = true;
                explicit.changed_slot = true;
            }
            Short('k') => {
                req.usepkg = true;
                explicit.usepkg = true;
            }
            Long("usepkg") => {
                req.usepkg = opt_yes_no(&mut parser, "usepkg")?;
                explicit.usepkg = true;
            }
            Short('g') => {
                req.getbinpkg = true;
                req.usepkg = true;
                explicit.getbinpkg = true;
            }
            Long("getbinpkg") => {
                req.getbinpkg = opt_yes_no(&mut parser, "getbinpkg")?;
                req.usepkg |= req.getbinpkg;
                explicit.getbinpkg = true;
            }
            Short('K') => {
                req.usepkgonly = true;
                req.usepkg = true;
                explicit.usepkgonly = true;
            }
            Long("usepkgonly") => {
                req.usepkgonly = opt_yes_no(&mut parser, "usepkgonly")?;
                req.usepkg |= req.usepkgonly;
                explicit.usepkgonly = true;
            }
            Short('G') => {
                req.usepkgonly = true;
                req.getbinpkg = true;
                req.usepkg = true;
                explicit.getbinpkgonly = true;
            }
            Long("getbinpkgonly") => {
                let on = opt_yes_no(&mut parser, "getbinpkgonly")?;
                req.usepkgonly = on;
                req.getbinpkg = on;
                req.usepkg |= on;
                explicit.getbinpkgonly = true;
            }
            Long("with-bdeps") => {
                req.with_bdeps = Some(parse_yes_no(&parser.value()?, "with-bdeps")?);
                explicit.with_bdeps = true;
            }
            Long("binpkg-respect-use") => {
                req.binpkg_respect_use =
                    Some(parse_yes_no(&parser.value()?, "binpkg-respect-use")?);
                explicit.binpkg_respect_use = true;
            }
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("config-root") => paths.config_root = Some(PathBuf::from(parser.value()?)),
            Long("root") => paths.root = Some(PathBuf::from(parser.value()?)),
            Long("repo-override") => {
                paths
                    .repo_overrides
                    .push(parse_repo_override(parser.value()?)?);
            }
            Long("json") if allow_meta => set_output(&mut output, Output::Json)?,
            Long("ndjson") if is_weave => set_output(&mut output, Output::Ndjson)?,
            Short('a') if started_as_weave => {
                ask = true;
                explicit.ask = true;
            }
            Long("ask") if started_as_weave => {
                ask = opt_yes_no(&mut parser, "ask")?;
                explicit.ask = true;
            }
            Long("dry-run") if is_weave => {
                exec.dry_run = true;
                explicit.dry_run = true;
            }
            Short('j') | Long("jobs") if is_weave => {
                exec.jobs = count(&mut parser, "jobs")?;
                explicit.jobs = true;
            }
            Long("fetch-jobs") if is_weave => {
                exec.fetch_jobs = count(&mut parser, "fetch-jobs")?;
            }
            Long("per-host") if is_weave => exec.per_host = count(&mut parser, "per-host")?,
            Short('l') | Long("load-average") if is_weave => {
                exec.load_average = Some(parse_load_average(&mut parser)?);
                explicit.load_average = true;
            }
            Long("keep-going") if is_weave => {
                exec.keep_going = opt_yes_no(&mut parser, "keep-going")?;
                explicit.keep_going = true;
            }
            Short('p') | Long("pretend") => {
                if started_as_weave {
                    exec.dry_run = true;
                    explicit.dry_run = true;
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
        if started_as_upgrade {
            req.targets.push("@world".to_owned());
        } else {
            let noun = if started_as_weave { "weave" } else { "resolve" };
            return Err(
                format!("nothing to {noun}: give package atoms or sets (e.g. @world)").into(),
            );
        }
    }
    Ok(SolverParse::Ready(ParsedSolver {
        paths,
        request: req,
        exec,
        ask,
        output,
        explicit,
    }))
}

#[cfg(test)]
#[path = "args_tests.rs"]
mod tests;
