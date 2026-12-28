//! Argument parsing (`lexopt`).
//!
//! - `mortis upgrade [OPTIONS] [targets...]`: shorthand for `weave -uDN`
//!   (defaults target to `@world` when omitted).
//! - `mortis weave [OPTIONS] <targets...>`: native resolve + pipelined fetch,
//!   parallel build, and serialized merge.
//! - `mortis prune [OPTIONS] [targets...]`: safe VDB-only reverse-dep checked
//!   removal (`-c`/`--depclean`).
//! - `mortis resolve [OPTIONS] <targets...>`: pure-Rust `resolvo` SAT
//!   dependency resolution (accepts familiar emerge solver flags).
//! - `mortis fetch [OPTIONS] <targets...>`: concurrently prefetch distfiles and
//!   remote binpkgs (defaults to native pure-Rust solver; `--solver=portage`
//!   falls back to the embedded Portage probe).
//! - `mortis search` (`-s`/`-S`), `mortis why`, `mortis show`: pure-Rust
//!   read-only query subcommands.
//! - Top-level emerge muscle memory: `mortis -pvuDN @world`, `mortis -auDNG`,
//!   `mortis -pc`/`-ac`, `mortis --deselect`, and `mortis -s`/`-S`.

#[path = "args_extra.rs"]
mod extra;
#[path = "args_fetch.rs"]
pub(crate) mod fetch;
#[path = "args_prune.rs"]
pub(crate) mod prune;
#[path = "args_query.rs"]
pub(crate) mod query;
#[path = "args_sync.rs"]
pub(crate) mod sync;

pub(crate) use extra::{
    BelongsArgs, DepsArgs, DoctorArgs, FilesArgs, Shell, UseArgs, push_filter_atoms,
    sniff_color_choice,
};
pub(crate) use fetch::has_fetchonly_flag_str;
pub(crate) use prune::{
    DeselectArgs, PruneArgs, has_depclean_flag_str, has_standalone_deselect_str,
};
pub(crate) use query::{
    SearchArgs, SearchScope, ShowArgs, WhyArgs, has_top_level_search_trigger_str,
};
pub(crate) use sync::{SyncArgs, has_standalone_sync_str};

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use lexopt::prelude::*;
use mortis_plan::{ExecOptions, ResolveRequest};

use crate::default_opts::ExplicitFlags;
use crate::flag_spec::HelpTopic;
use crate::hook_exec::{AutounmaskContinue, AutounmaskOptions};
use crate::output::ColorChoice;

/// Human output verbosity level (`-q`/`--quiet`, default, `-v`/`--verbose`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Verbosity {
    /// Compact / minimal output (`-q` / `--quiet`).
    Quiet,
    /// Standard output (default).
    #[default]
    Normal,
    /// Detailed output (`-v` / `--verbose`).
    Verbose,
}

/// Invoked execution verb for human summaries and signal notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommandKind {
    /// `mortis upgrade`
    Upgrade,
    /// `mortis weave` (or top-level emerge shorthand)
    Weave,
    /// `mortis prune` (or `-c` / `--depclean`)
    Prune,
}

impl CommandKind {
    /// Canonical subcommand label (`"upgrade"`, `"weave"`, `"prune"`).
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Upgrade => "upgrade",
            Self::Weave => "weave",
            Self::Prune => "prune",
        }
    }
}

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

/// Which merge backend installs/unmerges packages for `mortis weave`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum MergeBackend {
    /// Persistent Portage Python daemon (`PortageMergeProvider`).
    Portage,
    /// Pure-Rust `mortis-merge` engine with lazy Portage hooks (`NativeMergeProvider`, default).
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
        request: Box<ResolveRequest>,
        /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
        explicit: ExplicitFlags,
        /// Explicit CLI `--backtrack=<N>` (compat no-op with stderr SAT notice).
        backtrack: Option<usize>,
    },
    /// Read a `FetchManifest` JSON file (`-` = stdin).
    File(PathBuf),
}

/// Machine/human output selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Output {
    /// Progress bars (TTY) or plain lines on stderr, summary at the end.
    Human,
    /// One JSON document on stdout.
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
    /// Plan only, no downloads (`--dry-run` or `-p`/`--pretend`).
    pub(crate) dry_run: bool,
    /// Concurrent downloads.
    pub(crate) jobs: usize,
    /// Concurrent downloads per host.
    pub(crate) per_host: usize,
    /// `DISTDIR` override.
    pub(crate) distdir: Option<PathBuf>,
    /// `PKGDIR` override.
    pub(crate) pkgdir: Option<PathBuf>,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Disable `/etc/mortis/hooks.d` lifecycle hooks (`--no-hooks`).
    pub(crate) no_hooks: bool,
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
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Disable `/etc/mortis/hooks.d` lifecycle hooks (`--no-hooks`).
    pub(crate) no_hooks: bool,
    /// Display dependency plan as an indented tree (`-t` / `--tree[=y|n]`).
    pub(crate) tree: bool,
    /// Explicit CLI `--backtrack=<N>` (compat no-op with stderr SAT notice).
    pub(crate) backtrack: Option<usize>,
}

/// `mortis weave` / `mortis upgrade` options.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct WeaveArgs {
    /// Invoked verb (`CommandKind::Upgrade` vs `CommandKind::Weave`).
    pub(crate) invoked_as: CommandKind,
    /// Explicit path and repository overrides.
    pub(crate) paths: NativePaths,
    /// Solver request parameters and targets.
    pub(crate) request: ResolveRequest,
    /// Scheduler execution options.
    pub(crate) exec: ExecOptions,
    /// Clean emerge `-pv` preview (`-p`/`--pretend`, distinct from `--dry-run`).
    pub(crate) pretend: bool,
    /// Merge backend (`--merge=native|portage`, default `native`).
    pub(crate) merge_backend: MergeBackend,
    /// Prompt before executing (`-a` / `--ask`, disabled by `-p`/`--dry-run`/`-y`).
    pub(crate) ask: bool,
    /// Output mode (`Human`, `Json`, `Ndjson`).
    pub(crate) output: Output,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
    /// `--autounmask-*` configuration writer & loop options.
    pub(crate) autounmask: AutounmaskOptions,
    /// Disable `/etc/mortis/hooks.d` lifecycle hooks (`--no-hooks`).
    pub(crate) no_hooks: bool,
    /// Sync configured repositories before resolving (`mortis upgrade --sync`).
    pub(crate) sync: bool,
    /// Display dependency plan as an indented tree (`-t` / `--tree[=y|n]`).
    pub(crate) tree: bool,
    /// Resume the last interrupted weave/upgrade from `/var/cache/edb/mtimedb` (`--resume`).
    pub(crate) resume: bool,
    /// With `--resume`, skip the first remaining package and its dependents (`--skipfirst`).
    pub(crate) skipfirst: bool,
    /// Explicit CLI `--backtrack=<N>` (compat no-op with stderr SAT notice).
    pub(crate) backtrack: Option<usize>,
}

/// Parsed command.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Command {
    /// `mortis fetch ...` / `mortis -f ...` / `mortis --fetchonly ...`
    Fetch(FetchArgs),
    /// `mortis sync ...` / `mortis --sync ...`
    Sync(SyncArgs),
    /// `mortis resolve ...`
    Resolve(ResolveArgs),
    /// `mortis weave ...` / `mortis upgrade ...`
    Weave(WeaveArgs),
    /// `mortis prune ...` / `mortis -c ...` / `mortis --depclean ...`
    Prune(PruneArgs),
    /// Standalone `mortis --deselect [OPTIONS] <atoms...>`
    Deselect(DeselectArgs),
    /// `mortis search ...` / `mortis -s` / `-S` / `-I` / `--upgradable` / `--overlay` / `--repo`
    Search(SearchArgs),
    /// `mortis why <pkg>`
    Why(WhyArgs),
    /// `mortis deps <pkg>`
    Deps(DepsArgs),
    /// `mortis show <pkg>`
    Show(ShowArgs),
    /// `mortis files <pkg>`
    Files(FilesArgs),
    /// `mortis belongs <path...>`
    Belongs(BelongsArgs),
    /// `mortis use <flag>`
    Use(UseArgs),
    /// `mortis doctor`
    Doctor(DoctorArgs),
    /// `mortis completions <fish|zsh|bash>`
    Completions(Shell),
    /// Hidden dynamic completion engine: `mortis __complete <shell> [words...]`
    Complete {
        /// Target shell formatting protocol.
        shell: Shell,
        /// Command-line tokens up to and including the current token.
        words: Vec<String>,
    },
    /// Bare `mortis` with no arguments: print concise top-level help to stderr and exit 2.
    UsageHelp,
    /// `--help` (top-level `None` or per-subcommand `Some(topic)`) with parsed color choice.
    Help(Option<HelpTopic>, ColorChoice),
    /// `--version`
    Version,
}

pub(crate) fn count(parser: &mut lexopt::Parser, name: &str) -> Result<usize, lexopt::Error> {
    let n: usize = parser.value()?.parse()?;
    if n == 0 {
        return Err(format!("--{name} must be at least 1").into());
    }
    Ok(n)
}

/// Parses `-j` / `--jobs` allowing an optional numeric argument (`-j4`,
/// `-j 4`, `--jobs=4`, `--jobs 4`, or bare `-j` / `--jobs` -> CPU count).
pub(crate) fn opt_jobs(parser: &mut lexopt::Parser) -> Result<usize, lexopt::Error> {
    if let Some(val) = parser.optional_value() {
        let n: usize = val.parse()?;
        if n == 0 {
            return Err("--jobs must be at least 1".into());
        }
        return Ok(n);
    }
    if let Some(mut raw) = parser.try_raw_args()
        && let Some(next) = raw.peek()
        && next
            .to_str()
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        let tok = raw.next().expect("peeked token exists");
        let n: usize = tok.parse()?;
        if n == 0 {
            return Err("--jobs must be at least 1".into());
        }
        return Ok(n);
    }
    Ok(std::thread::available_parallelism().map_or(1, usize::from))
}

pub(crate) fn parse_yes_no(raw: &OsStr, flag: &str) -> Result<bool, lexopt::Error> {
    match raw.to_str() {
        Some("y" | "yes" | "true" | "1") => Ok(true),
        Some("n" | "no" | "false" | "0") => Ok(false),
        _ => Err(format!("invalid value for --{flag}: expected y or n").into()),
    }
}

pub(crate) fn parse_color(raw: &OsStr) -> Result<ColorChoice, lexopt::Error> {
    raw.to_str()
        .and_then(ColorChoice::parse)
        .ok_or_else(|| "invalid value for --color: expected y, n, auto, always, or never".into())
}

pub(crate) fn parse_repo_override(raw: OsString) -> Result<(String, PathBuf), lexopt::Error> {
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

pub(crate) fn parse_merge_backend(raw: &OsStr) -> Result<MergeBackend, lexopt::Error> {
    match raw.to_str() {
        Some("portage") => Ok(MergeBackend::Portage),
        Some("native") => Ok(MergeBackend::Native),
        _ => Err("invalid value for --merge: expected native or portage".into()),
    }
}

pub(crate) fn opt_yes_no(parser: &mut lexopt::Parser, flag: &str) -> Result<bool, lexopt::Error> {
    if let Some(v) = parser.optional_value() {
        return parse_yes_no(&v, flag);
    }
    if let Some(mut raw) = parser.try_raw_args()
        && let Some(next) = raw.peek()
        && matches!(next.to_str(), Some("y" | "n"))
    {
        let tok = raw.next().expect("peeked token exists");
        return parse_yes_no(&tok, flag);
    }
    Ok(true)
}

fn opt_autounmask_continue(
    parser: &mut lexopt::Parser,
) -> Result<AutounmaskContinue, lexopt::Error> {
    let raw_val = if let Some(v) = parser.optional_value() {
        Some(v)
    } else if let Some(mut raw) = parser.try_raw_args()
        && let Some(next) = raw.peek()
        && matches!(next.to_str(), Some("y" | "n" | "auto"))
    {
        raw.next()
    } else {
        None
    };
    match raw_val {
        Some(v) => match v.to_str() {
            Some("y" | "yes" | "true" | "1") => Ok(AutounmaskContinue::Yes),
            Some("n" | "no" | "false" | "0") => Ok(AutounmaskContinue::No),
            Some("auto") => Ok(AutounmaskContinue::Auto),
            _ => Err("invalid value for --autounmask-continue: expected y, n, or auto".into()),
        },
        None => Ok(AutounmaskContinue::Yes),
    }
}

/// Owned token classification for `-v`/`--verbose` and `-q`/`--quiet` so
/// callers release the `lexopt::Arg` borrow before reading optional values.
#[derive(Clone, Copy)]
pub(crate) enum VerbosityToken {
    ShortVerbose,
    ShortQuiet,
    LongVerbose,
    LongQuiet,
}

pub(crate) fn match_verbosity_token(arg: &lexopt::Arg<'_>) -> Option<VerbosityToken> {
    match arg {
        Short('v') => Some(VerbosityToken::ShortVerbose),
        Short('q') => Some(VerbosityToken::ShortQuiet),
        Long("verbose") => Some(VerbosityToken::LongVerbose),
        Long("quiet") => Some(VerbosityToken::LongQuiet),
        _ => None,
    }
}

pub(crate) fn apply_verbosity_token(
    tok: VerbosityToken,
    parser: &mut lexopt::Parser,
    verbosity: &mut Verbosity,
    explicit: &mut bool,
) -> Result<(), lexopt::Error> {
    *verbosity = match tok {
        VerbosityToken::ShortVerbose => Verbosity::Verbose,
        VerbosityToken::ShortQuiet => Verbosity::Quiet,
        VerbosityToken::LongVerbose => {
            if opt_yes_no(parser, "verbose")? {
                Verbosity::Verbose
            } else {
                Verbosity::Normal
            }
        }
        VerbosityToken::LongQuiet => {
            if opt_yes_no(parser, "quiet")? {
                Verbosity::Quiet
            } else {
                Verbosity::Normal
            }
        }
    };
    *explicit = true;
    Ok(())
}

pub(crate) fn set_output(output: &mut Output, wanted: Output) -> Result<(), lexopt::Error> {
    if *output != Output::Human && *output != wanted {
        return Err("--json and --ndjson are mutually exclusive".into());
    }
    *output = wanted;
    Ok(())
}

/// Parses `mortis` arguments (without the binary name).
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, lexopt::Error> {
    let raw: Vec<OsString> = args.into_iter().collect();
    let sniffed = extra::sniff_color_opt(&raw);
    match parse_inner(raw)? {
        Command::Help(topic, color) => Ok(Command::Help(topic, sniffed.unwrap_or(color))),
        cmd => Ok(cmd),
    }
}

fn parse_inner(raw: Vec<OsString>) -> Result<Command, lexopt::Error> {
    let raw = extra::normalize_clustered_short_j(raw);
    let Some(first) = raw.first() else {
        return Ok(Command::UsageHelp);
    };
    if let Some(res) = extra::try_parse_top_level_meta(&raw) {
        return res;
    }
    if first == "-h" || first == "--help" {
        return Ok(Command::Help(None, ColorChoice::Auto));
    }
    if first == "-V" || first == "--version" {
        return Ok(Command::Version);
    }
    if first == "fetch" {
        return fetch::parse_fetch(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "sync" {
        return sync::parse_sync(lexopt::Parser::from_args(raw.into_iter().skip(1)));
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
    if first == "prune" {
        return prune::parse_prune(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "search" {
        return query::parse_search(
            lexopt::Parser::from_args(raw.into_iter().skip(1)),
            SearchScope::NameAndDesc,
        );
    }
    if first == "why" {
        return query::parse_why(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "deps" {
        return extra::parse_deps(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "show" {
        return query::parse_show(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "files" {
        return extra::parse_files(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "belongs" {
        return extra::parse_belongs(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "use" {
        return extra::parse_use(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "doctor" {
        return extra::parse_doctor(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "completions" {
        return extra::parse_completions(lexopt::Parser::from_args(raw.into_iter().skip(1)));
    }
    if first == "__complete" {
        return extra::parse_complete(raw.into_iter().skip(1));
    }
    if first.to_str().is_some_and(|s| s.starts_with('-')) {
        // Top-level emerge/eix muscle memory:
        // 1. `-c`/`--depclean` -> `prune`
        // 2. standalone `--deselect` -> `deselect`
        // 3. standalone `--sync` -> `sync`
        // 4. `-f`/`--fetchonly` -> `fetch`
        // 5. search triggers (`-s`/`-S`/`-I`/`--installed`/`--upgradable`/`--overlay`/`--repo`) -> `search`
        // 6. else -> `weave`
        if prune::has_depclean_flag(&raw) {
            return prune::parse_prune(lexopt::Parser::from_args(raw));
        }
        if prune::has_standalone_deselect(&raw) {
            return prune::parse_deselect(lexopt::Parser::from_args(raw));
        }
        if sync::has_standalone_sync(&raw) {
            return sync::parse_sync(lexopt::Parser::from_args(raw));
        }
        if fetch::has_fetchonly_flag(&raw) {
            return fetch::parse_fetch(lexopt::Parser::from_args(raw));
        }
        if query::has_top_level_search_trigger(&raw) {
            let scope = query::top_level_search_scope(&raw).unwrap_or(SearchScope::NameAndDesc);
            return query::parse_search(lexopt::Parser::from_args(raw), scope);
        }
        return parse_weave(lexopt::Parser::from_args(raw), false);
    }
    Err(extra::unknown_bare_error(first))
}

fn parse_resolve(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    match parse_solver_tokens(parser, NativePaths::default(), SolverMode::Resolve)? {
        SolverParse::Help(color) => Ok(Command::Help(Some(HelpTopic::Resolve), color)),
        SolverParse::Version => Ok(Command::Version),
        SolverParse::Ready(r) => {
            let r = *r;
            Ok(Command::Resolve(ResolveArgs {
                paths: r.paths,
                request: r.request,
                explicit: r.explicit,
                json: r.output == Output::Json,
                verbosity: r.verbosity,
                color: r.color,
                no_hooks: r.no_hooks,
                tree: r.tree,
                backtrack: r.backtrack,
            }))
        }
    }
}

fn parse_weave(parser: lexopt::Parser, is_upgrade: bool) -> Result<Command, lexopt::Error> {
    let mode = if is_upgrade {
        SolverMode::Upgrade
    } else {
        SolverMode::Weave
    };
    let help_topic = if is_upgrade {
        HelpTopic::Upgrade
    } else {
        HelpTopic::Weave
    };
    let invoked_as = if is_upgrade {
        CommandKind::Upgrade
    } else {
        CommandKind::Weave
    };
    match parse_solver_tokens(parser, NativePaths::default(), mode)? {
        SolverParse::Help(color) => Ok(Command::Help(Some(help_topic), color)),
        SolverParse::Version => Ok(Command::Version),
        SolverParse::Ready(r) => {
            let mut r = *r;
            r.exec.oneshot = r.request.oneshot;
            if r.pretend || r.exec.dry_run {
                r.ask = false;
            }
            if r.ask && r.output != Output::Human {
                return Err("--ask cannot be combined with --json/--ndjson".into());
            }
            Ok(Command::Weave(WeaveArgs {
                invoked_as,
                paths: r.paths,
                request: r.request,
                exec: r.exec,
                pretend: r.pretend,
                merge_backend: r.merge_backend,
                ask: r.ask,
                output: r.output,
                verbosity: r.verbosity,
                color: r.color,
                explicit: r.explicit,
                autounmask: r.autounmask,
                no_hooks: r.no_hooks,
                sync: r.sync,
                tree: r.tree,
                resume: r.resume,
                skipfirst: r.skipfirst,
                backtrack: r.backtrack,
            }))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SolverMode {
    Resolve,
    NativeFetch,
    Weave,
    Upgrade,
}

pub(crate) struct ParsedSolver {
    pub(crate) paths: NativePaths,
    pub(crate) request: ResolveRequest,
    pub(crate) exec: ExecOptions,
    pub(crate) pretend: bool,
    pub(crate) merge_backend: MergeBackend,
    pub(crate) ask: bool,
    pub(crate) output: Output,
    pub(crate) verbosity: Verbosity,
    pub(crate) color: ColorChoice,
    pub(crate) explicit: ExplicitFlags,
    pub(crate) autounmask: AutounmaskOptions,
    pub(crate) no_hooks: bool,
    pub(crate) sync: bool,
    pub(crate) tree: bool,
    pub(crate) resume: bool,
    pub(crate) skipfirst: bool,
    pub(crate) backtrack: Option<usize>,
}

pub(crate) enum SolverParse {
    Help(ColorChoice),
    Version,
    Ready(Box<ParsedSolver>),
}

pub(crate) fn parse_solver_tokens(
    mut parser: lexopt::Parser,
    mut paths: NativePaths,
    mode: SolverMode,
) -> Result<SolverParse, lexopt::Error> {
    let started_as_upgrade = mode == SolverMode::Upgrade;
    let started_as_weave = matches!(mode, SolverMode::Weave | SolverMode::Upgrade);
    let allow_meta = mode != SolverMode::NativeFetch;
    let is_weave = started_as_weave;
    let mut req = ResolveRequest::default();
    let mut exec = ExecOptions::default();
    let mut pretend = false;
    let mut merge_backend = MergeBackend::default();
    let mut explicit = ExplicitFlags::default();
    let mut autounmask = AutounmaskOptions::default();
    let mut no_hooks = false;
    let mut sync = false;
    let mut tree = false;
    let mut resume = false;
    let mut skipfirst = false;
    let mut backtrack = None;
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
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") if allow_meta => return Ok(SolverParse::Help(color)),
            Short('V') | Long("version") if allow_meta => return Ok(SolverParse::Version),
            Short('C') | Long("unmerge") => return Err(prune::UNMERGE_REFUSED.into()),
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
                let on = opt_yes_no(&mut parser, "usepkg")?;
                req.usepkg = on;
                if !on {
                    req.getbinpkg = false;
                    req.usepkgonly = false;
                }
                explicit.usepkg = true;
            }
            Short('g') => {
                req.getbinpkg = true;
                req.usepkg = true;
                explicit.getbinpkg = true;
            }
            Long("getbinpkg") => {
                let on = opt_yes_no(&mut parser, "getbinpkg")?;
                req.getbinpkg = on;
                if on {
                    req.usepkg = true;
                } else if explicit.getbinpkgonly && !explicit.usepkgonly {
                    req.usepkgonly = false;
                }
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
            Long("dynamic-deps") => {
                req.dynamic_deps = parse_yes_no(&parser.value()?, "dynamic-deps")?;
                explicit.dynamic_deps = true;
            }
            Long("verbose-conflicts") => {
                req.verbose_conflicts = true;
                explicit.verbose_conflicts = true;
            }
            Long("backtrack") => {
                backtrack = Some(extra::parse_nonneg_usize(&mut parser, "backtrack")?);
            }
            Long("binpkg-respect-use") => {
                req.binpkg_respect_use =
                    Some(parse_yes_no(&parser.value()?, "binpkg-respect-use")?);
                explicit.binpkg_respect_use = true;
            }
            Long("rebuilt-binaries") => {
                req.rebuilt_binaries = Some(opt_yes_no(&mut parser, "rebuilt-binaries")?);
                explicit.rebuilt_binaries = true;
            }
            Long("binpkg-changed-deps") => {
                req.binpkg_changed_deps = Some(opt_yes_no(&mut parser, "binpkg-changed-deps")?);
                explicit.binpkg_changed_deps = true;
            }
            Long("exclude") => {
                push_filter_atoms(&mut req.exclude, parser.value()?, "exclude")?;
            }
            Long("usepkg-exclude") => {
                push_filter_atoms(&mut req.usepkg_exclude, parser.value()?, "usepkg-exclude")?;
            }
            Long("usepkg-include") => {
                push_filter_atoms(&mut req.usepkg_include, parser.value()?, "usepkg-include")?;
            }
            Long("getbinpkg-exclude") => {
                push_filter_atoms(
                    &mut req.getbinpkg_exclude,
                    parser.value()?,
                    "getbinpkg-exclude",
                )?;
            }
            Long("getbinpkg-include") => {
                push_filter_atoms(
                    &mut req.getbinpkg_include,
                    parser.value()?,
                    "getbinpkg-include",
                )?;
            }
            Long("usepkg-exclude-live") => {
                req.usepkg_exclude_live = Some(opt_yes_no(&mut parser, "usepkg-exclude-live")?);
                explicit.usepkg_exclude_live = true;
            }
            Short('f') | Long("fetchonly")
                if mode == SolverMode::NativeFetch && !started_as_weave => {}
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("no-hooks") => no_hooks = true,
            Short('t') if mode == SolverMode::Resolve || started_as_weave => {
                tree = true;
                explicit.tree = true;
            }
            Long("tree") if mode == SolverMode::Resolve || started_as_weave => {
                tree = opt_yes_no(&mut parser, "tree")?;
                explicit.tree = true;
            }
            Long("resume") if started_as_weave => resume = true,
            Long("skipfirst") if started_as_weave => skipfirst = true,
            Long("sync") if is_weave && started_as_upgrade => sync = true,
            Long("autounmask-write") if started_as_weave => {
                autounmask.write = opt_yes_no(&mut parser, "autounmask-write")?;
                explicit.autounmask_write = true;
            }
            Long("autounmask-continue") if started_as_weave => {
                autounmask.continue_mode = opt_autounmask_continue(&mut parser)?;
                explicit.autounmask_continue = true;
            }
            Long("autounmask-license") if started_as_weave => {
                autounmask.license = opt_yes_no(&mut parser, "autounmask-license")?;
                explicit.autounmask_license = true;
            }
            Long("config-root") => paths.config_root = Some(PathBuf::from(parser.value()?)),
            Long("root") => paths.root = Some(PathBuf::from(parser.value()?)),
            Long("repo-override") => {
                paths
                    .repo_overrides
                    .push(parse_repo_override(parser.value()?)?);
            }
            Long("color") => {
                color = parse_color(&parser.value()?)?;
                explicit.color = true;
            }
            Long("json")
                if allow_meta || (mode == SolverMode::NativeFetch && !started_as_weave) =>
            {
                set_output(&mut output, Output::Json)?;
            }
            Long("ndjson")
                if is_weave || (mode == SolverMode::NativeFetch && !started_as_weave) =>
            {
                set_output(&mut output, Output::Ndjson)?;
            }
            Short('a') if started_as_weave => {
                ask = true;
                explicit.ask = true;
            }
            Long("ask") if started_as_weave => {
                ask = opt_yes_no(&mut parser, "ask")?;
                explicit.ask = true;
            }
            Short('y') | Long("yes") if started_as_weave => {
                ask = false;
                explicit.ask = true;
            }
            Long("dry-run") if is_weave => {
                exec.dry_run = true;
                explicit.dry_run = true;
            }
            Long("dry-run") if mode == SolverMode::NativeFetch && !started_as_weave => {
                pretend = true;
                explicit.dry_run = true;
            }
            Short('j') | Long("jobs")
                if is_weave || (mode == SolverMode::NativeFetch && !started_as_weave) =>
            {
                exec.jobs = opt_jobs(&mut parser)?;
                explicit.jobs = true;
            }
            Long("fetch-jobs") if is_weave => {
                exec.fetch_jobs = count(&mut parser, "fetch-jobs")?;
            }
            Long("per-host") if is_weave => exec.per_host = count(&mut parser, "per-host")?,
            Short('l') | Long("load-average") if is_weave => {
                exec.load_average = Some(extra::parse_load_average(&mut parser)?);
                explicit.load_average = true;
            }
            Long("keep-going") if is_weave => {
                exec.keep_going = opt_yes_no(&mut parser, "keep-going")?;
                explicit.keep_going = true;
            }
            Long("merge") if is_weave => {
                merge_backend = parse_merge_backend(&parser.value()?)?;
            }
            Short('p') | Long("pretend") => {
                if started_as_weave || mode == SolverMode::NativeFetch {
                    pretend = true;
                    explicit.dry_run = true;
                }
            }
            Value(target) => {
                let target = target
                    .into_string()
                    .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
                req.targets.push(target);
            }
            other => match match_verbosity_token(&other) {
                Some(tok) => apply_verbosity_token(
                    tok,
                    &mut parser,
                    &mut verbosity,
                    &mut explicit.verbosity,
                )?,
                None => return Err(other.unexpected()),
            },
        }
    }
    if skipfirst && !resume {
        return Err("--skipfirst requires --resume".into());
    }
    if sync && resume {
        return Err("--sync cannot be combined with --resume".into());
    }
    if resume && !req.targets.is_empty() {
        return Err("--resume does not accept package targets".into());
    }
    if req.targets.is_empty() && !resume {
        if started_as_upgrade {
            req.targets.push("@world".to_owned());
        } else {
            let noun = if started_as_weave { "weave" } else { "resolve" };
            return Err(
                format!("nothing to {noun}: give package atoms or sets (e.g. @world)").into(),
            );
        }
    }
    Ok(SolverParse::Ready(Box::new(ParsedSolver {
        paths,
        request: req,
        exec,
        pretend,
        merge_backend,
        ask,
        output,
        verbosity,
        color,
        explicit,
        autounmask,
        no_hooks,
        sync,
        tree,
        resume,
        skipfirst,
        backtrack,
    })))
}

#[cfg(test)]
#[path = "args_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "args_tests_extra.rs"]
mod tests_extra;
