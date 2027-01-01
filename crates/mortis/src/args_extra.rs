//! Additional CLI argument parsers, shared filter-atom helpers, shell
//! completion command parsing, and top-level help/error helpers split out of
//! `args.rs` to keep every module compact.

use std::ffi::{OsStr, OsString};

use lexopt::prelude::*;
use mortis_store::fuzzy::suggest;

use crate::args::prune::UNMERGE_REFUSED;
use crate::args::{
    Command, NativePaths, Verbosity, apply_verbosity_token, match_verbosity_token, opt_yes_no,
    parse_color, parse_repo_override,
};
use crate::default_opts::ExplicitFlags;
use crate::flag_spec::{HelpTopic, SUBCOMMANDS};
use crate::output::ColorChoice;

/// `mortis deps [OPTIONS] <pkg>` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepsArgs {
    /// Explicit path and repository overrides (`--config-root`, `--root`, `--repo-override`).
    pub(crate) paths: NativePaths,
    /// Target package atom or bare name.
    pub(crate) target: String,
    /// Maximum dependency tree depth (`-d` / `--depth <N>`, `None` = unlimited).
    pub(crate) max_depth: Option<usize>,
    /// Include build-time dependencies (`--with-bdeps[=y|n]`).
    pub(crate) with_bdeps: bool,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis files [OPTIONS] <pkg>` options (VDB-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilesArgs {
    /// Explicit path overrides (`--config-root`, `--root`).
    pub(crate) paths: NativePaths,
    /// Target installed package atom or bare name.
    pub(crate) target: String,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis belongs [OPTIONS] <path...>` options (VDB-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BelongsArgs {
    /// Explicit path overrides (`--config-root`, `--root`).
    pub(crate) paths: NativePaths,
    /// File paths or basenames to look up in VDB `CONTENTS`.
    pub(crate) queries: Vec<String>,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis use [OPTIONS] <flag>` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UseArgs {
    /// Explicit path and repository overrides (`--config-root`, `--root`, `--repo-override`).
    pub(crate) paths: NativePaths,
    /// USE flag name to describe.
    pub(crate) flag: String,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis doctor [OPTIONS]` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DoctorArgs {
    /// Explicit path and repository overrides (`--config-root`, `--root`, `--repo-override`).
    pub(crate) paths: NativePaths,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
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

/// Parses a non-negative integer flag value (`--depth`, `--backtrack`).
pub(crate) fn parse_nonneg_usize(
    parser: &mut lexopt::Parser,
    flag: &str,
) -> Result<usize, lexopt::Error> {
    let raw = parser.value()?;
    let text = raw
        .to_str()
        .ok_or_else(|| lexopt::Error::from(format!("--{flag} must be a non-negative integer")))?;
    text.parse::<usize>().map_err(|_| {
        lexopt::Error::from(format!(
            "invalid value '{text}' for --{flag}: expected a non-negative integer"
        ))
    })
}

pub(crate) fn parse_load_average(parser: &mut lexopt::Parser) -> Result<f64, lexopt::Error> {
    let val: f64 = parser.value()?.parse()?;
    if !val.is_finite() || val <= 0.0 {
        return Err("--load-average must be a positive finite number".into());
    }
    Ok(val)
}

/// Parses a filter-atom option value (`--exclude`, `--usepkg-exclude`, etc.),
/// splitting whitespace-separated atoms inside a single quoted argument and
/// rejecting empty/whitespace-only inputs.
pub(crate) fn push_filter_atoms(
    dst: &mut Vec<String>,
    raw: OsString,
    flag: &str,
) -> Result<(), lexopt::Error> {
    let text = raw
        .into_string()
        .map_err(|_| lexopt::Error::from(format!("--{flag} must be valid UTF-8")))?;
    let mut added = false;
    for atom in text.split_ascii_whitespace() {
        dst.push(atom.to_owned());
        added = true;
    }
    if !added {
        return Err(format!("--{flag} requires a non-empty package atom").into());
    }
    Ok(())
}

#[derive(Default)]
struct CommonQueryOpts {
    paths: NativePaths,
    json: bool,
    verbosity: Verbosity,
    color: ColorChoice,
    explicit: ExplicitFlags,
}

enum CommonParse {
    Help(ColorChoice),
    Version,
    Ready(CommonQueryOpts, Vec<OsString>),
}

fn parse_common_query(
    mut parser: lexopt::Parser,
    allow_repo_override: bool,
    max_values: Option<usize>,
) -> Result<CommonParse, lexopt::Error> {
    let mut opts = CommonQueryOpts::default();
    let mut values = Vec::new();
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => return Ok(CommonParse::Help(opts.color)),
            Short('V') | Long("version") => return Ok(CommonParse::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Long("json") => opts.json = true,
            Long("ignore-default-opts") => opts.explicit.ignore_default_opts = true,
            Long("config-root") => {
                opts.paths.config_root = Some(crate::startup::parse_cli_root_path(parser.value()?))
            }
            Long("root") => {
                opts.paths.root = Some(crate::startup::parse_cli_root_path(parser.value()?))
            }
            Long("repo-override") if allow_repo_override => {
                opts.paths
                    .repo_overrides
                    .push(parse_repo_override(parser.value()?)?);
            }
            Long("color") => {
                opts.color = parse_color(&parser.value()?)?;
                opts.explicit.color = true;
            }
            Value(val) => {
                if max_values.is_some_and(|max| values.len() >= max) {
                    return Err(Value(val).unexpected());
                }
                values.push(val);
            }
            other => match match_verbosity_token(&other) {
                Some(tok) => apply_verbosity_token(
                    tok,
                    &mut parser,
                    &mut opts.verbosity,
                    &mut opts.explicit.verbosity,
                )?,
                None => return Err(other.unexpected()),
            },
        }
    }
    Ok(CommonParse::Ready(opts, values))
}

pub(crate) fn parse_deps(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut target = None;
    let mut max_depth = None;
    let mut with_bdeps = false;
    let mut json = false;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let mut explicit = ExplicitFlags::default();

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Deps), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Short('d') | Long("depth") => {
                max_depth = Some(parse_nonneg_usize(&mut parser, "depth")?)
            }
            Long("with-bdeps") => {
                with_bdeps = opt_yes_no(&mut parser, "with-bdeps")?;
                explicit.with_bdeps = true;
            }
            Long("json") => json = true,
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("config-root") => {
                paths.config_root = Some(crate::startup::parse_cli_root_path(parser.value()?))
            }
            Long("root") => paths.root = Some(crate::startup::parse_cli_root_path(parser.value()?)),
            Long("repo-override") => {
                paths
                    .repo_overrides
                    .push(parse_repo_override(parser.value()?)?);
            }
            Long("color") => {
                color = parse_color(&parser.value()?)?;
                explicit.color = true;
            }
            Value(val) if target.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
                if s.is_empty() {
                    return Err("missing package target (e.g. `mortis deps ripgrep`)".into());
                }
                target = Some(s);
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

    let Some(target) = target else {
        return Err("missing package target (e.g. `mortis deps ripgrep`)".into());
    };
    Ok(Command::Deps(DepsArgs {
        paths,
        target,
        max_depth,
        with_bdeps,
        json,
        verbosity,
        color,
        explicit,
    }))
}

pub(crate) fn parse_files(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let (opts, values) = match parse_common_query(parser, false, Some(1))? {
        CommonParse::Help(color) => return Ok(Command::Help(Some(HelpTopic::Files), color)),
        CommonParse::Version => return Ok(Command::Version),
        CommonParse::Ready(opts, values) => (opts, values),
    };
    let Some(raw) = values.into_iter().next() else {
        return Err("missing package target (e.g. `mortis files ripgrep`)".into());
    };
    let target = raw
        .into_string()
        .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
    if target.is_empty() {
        return Err("missing package target (e.g. `mortis files ripgrep`)".into());
    }
    Ok(Command::Files(FilesArgs {
        paths: opts.paths,
        target,
        json: opts.json,
        verbosity: opts.verbosity,
        color: opts.color,
        explicit: opts.explicit,
    }))
}

pub(crate) fn parse_belongs(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let (opts, values) = match parse_common_query(parser, false, None)? {
        CommonParse::Help(color) => return Ok(Command::Help(Some(HelpTopic::Belongs), color)),
        CommonParse::Version => return Ok(Command::Version),
        CommonParse::Ready(opts, values) => (opts, values),
    };
    let mut queries = Vec::with_capacity(values.len());
    for val in values {
        let s = val
            .into_string()
            .map_err(|_| lexopt::Error::from("file path query must be valid UTF-8"))?;
        if !s.is_empty() {
            queries.push(s);
        }
    }
    if queries.is_empty() {
        return Err("missing file path query (e.g. `mortis belongs /usr/bin/rg`)".into());
    }
    Ok(Command::Belongs(BelongsArgs {
        paths: opts.paths,
        queries,
        json: opts.json,
        verbosity: opts.verbosity,
        color: opts.color,
        explicit: opts.explicit,
    }))
}

pub(crate) fn parse_use(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let (opts, values) = match parse_common_query(parser, true, Some(1))? {
        CommonParse::Help(color) => return Ok(Command::Help(Some(HelpTopic::Use), color)),
        CommonParse::Version => return Ok(Command::Version),
        CommonParse::Ready(opts, values) => (opts, values),
    };
    let Some(raw) = values.into_iter().next() else {
        return Err("missing USE flag name (e.g. `mortis use wayland`)".into());
    };
    let flag = raw
        .into_string()
        .map_err(|_| lexopt::Error::from("USE flag must be valid UTF-8"))?;
    if flag.is_empty() {
        return Err("missing USE flag name (e.g. `mortis use wayland`)".into());
    }
    Ok(Command::Use(UseArgs {
        paths: opts.paths,
        flag,
        json: opts.json,
        verbosity: opts.verbosity,
        color: opts.color,
        explicit: opts.explicit,
    }))
}

pub(crate) fn parse_doctor(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let (opts, _) = match parse_common_query(parser, true, Some(0))? {
        CommonParse::Help(color) => return Ok(Command::Help(Some(HelpTopic::Doctor), color)),
        CommonParse::Version => return Ok(Command::Version),
        CommonParse::Ready(opts, values) => (opts, values),
    };
    Ok(Command::Doctor(DoctorArgs {
        paths: opts.paths,
        json: opts.json,
        verbosity: opts.verbosity,
        color: opts.color,
        explicit: opts.explicit,
    }))
}

pub(crate) fn parse_completions(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut shell = None;
    let mut color = ColorChoice::Auto;
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Completions), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("color") => color = parse_color(&parser.value()?)?,
            Value(val) if shell.is_none() => shell = Some(Shell::parse(&val)?),
            _ => return Err(arg.unexpected()),
        }
    }
    let Some(shell) = shell else {
        return Err("missing shell: expected fish, zsh, or bash".into());
    };
    Ok(Command::Completions(shell))
}

pub(crate) fn parse_complete(
    mut iter: impl Iterator<Item = OsString>,
) -> Result<Command, lexopt::Error> {
    let Some(raw_shell) = iter.next() else {
        return Err("missing shell for __complete: expected fish, zsh, or bash".into());
    };
    let shell = Shell::parse(&raw_shell)?;
    let words = iter
        .map(|w| w.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    Ok(Command::Complete { shell, words })
}

fn looks_like_target(arg: &str) -> bool {
    if arg.starts_with('@') || arg.starts_with(['=', '<', '>', '~', '!']) {
        return true;
    }
    if let Some((cat, pkg)) = arg.split_once('/') {
        return !cat.is_empty() && !pkg.is_empty() && !pkg.contains('/');
    }
    false
}

pub(crate) fn unknown_bare_error(first: &OsStr) -> lexopt::Error {
    let arg = first.to_string_lossy();
    let subcmds = SUBCOMMANDS.iter().map(|s| s.name);
    if let Some(best) = suggest(&arg, subcmds, 1).into_iter().next() {
        return format!("unknown command '{arg}' (did you mean '{best}'?)").into();
    }
    if looks_like_target(&arg) {
        return format!(
            "unexpected target '{arg}' without a command (did you mean 'mortis weave {arg}'?)"
        )
        .into();
    }
    format!("unknown command '{arg}'").into()
}

/// Best-effort scan of raw CLI tokens for the last valid `--color=<val>` /
/// `--color <val>` flag so `--help` and parse errors honor explicit `--color`
/// regardless of token order.
pub(crate) fn sniff_color_choice(raw: &[OsString]) -> ColorChoice {
    sniff_color_opt(raw).unwrap_or(ColorChoice::Auto)
}

pub(crate) fn sniff_color_opt(raw: &[OsString]) -> Option<ColorChoice> {
    let mut choice = None;
    let mut iter = raw.iter();
    while let Some(tok) = iter.next() {
        let Some(s) = tok.to_str() else { continue };
        if let Some(val) = s.strip_prefix("--color=") {
            if let Some(parsed) = ColorChoice::parse(val) {
                choice = Some(parsed);
            }
        } else if s == "--color"
            && let Some(val) = iter.next().and_then(|v| v.to_str())
            && let Some(parsed) = ColorChoice::parse(val)
        {
            choice = Some(parsed);
        }
    }
    choice
}

/// Splits bare `-j` short-option clusters (e.g. `-jp`, `-jauDN`, `-uDNjp`)
/// into `-{before}` (when non-empty), `"-j"`, `-{rest}` so `lexopt` does not
/// misread trailing alphabetic short flags as a numeric `-j` value. Skips
/// `__complete`, stops at `"--"`, ignores value-taking prefixes (`-rjoe`,
/// `-Ujit`, `-d2`, `-l8`), and leaves digit-leading tails (`-j4`, `-j0`,
/// `-j4p`) untouched for strict numeric validation.
pub(crate) fn normalize_clustered_short_j(raw: Vec<OsString>) -> Vec<OsString> {
    const BARE_BEFORE_J: &[u8] = b"payuDNkgKG1tvqenfc";
    if raw.first().is_some_and(|f| f == "__complete") {
        return raw;
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut iter = raw.into_iter();
    while let Some(tok) = iter.next() {
        if tok == "--" {
            out.push(tok);
            out.extend(iter);
            break;
        }
        if let Some(s) = tok.to_str()
            && let Some(cluster) = s.strip_prefix('-')
            && !cluster.starts_with('-')
            && let Some(j_pos) = cluster.bytes().position(|b| b == b'j')
            && cluster.as_bytes()[..j_pos]
                .iter()
                .all(|b| BARE_BEFORE_J.contains(b))
        {
            let rest = &cluster[j_pos + 1..];
            if rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
                if j_pos > 0 {
                    out.push(OsString::from(format!("-{}", &cluster[..j_pos])));
                }
                out.push(OsString::from("-j"));
                out.push(OsString::from(format!("-{rest}")));
                continue;
            }
        }
        out.push(tok);
    }
    out
}

/// If `raw` is a top-level help or version invocation (only `-h`/`--help` or
/// `-V`/`--version` and optional `--color[=VAL]`), returns the resolved
/// `Command::Help(None, color)` / `Command::Version` or an invalid-`--color`
/// error instead of falling through into `parse_weave`.
pub(crate) fn try_parse_top_level_meta(raw: &[OsString]) -> Option<Result<Command, lexopt::Error>> {
    let mut saw_help = false;
    let mut saw_version = false;
    let mut color = ColorChoice::Auto;
    let mut i = 0;
    while i < raw.len() {
        let s = raw[i].to_str()?;
        if s == "-h" || s == "--help" {
            saw_help = true;
            i += 1;
        } else if s == "-V" || s == "--version" {
            saw_version = true;
            i += 1;
        } else if let Some(val) = s.strip_prefix("--color=") {
            match parse_color(OsStr::new(val)) {
                Ok(c) => color = c,
                Err(e) => return Some(Err(e)),
            }
            i += 1;
        } else if s == "--color" {
            let Some(val) = raw.get(i + 1) else {
                return Some(Err("missing argument for option '--color'".into()));
            };
            match parse_color(val) {
                Ok(c) => color = c,
                Err(e) => return Some(Err(e)),
            }
            i += 2;
        } else {
            return None;
        }
    }
    if saw_help {
        Some(Ok(Command::Help(None, color)))
    } else if saw_version {
        Some(Ok(Command::Version))
    } else {
        None
    }
}

#[cfg(test)]
#[path = "args_extra_tests.rs"]
mod tests;
