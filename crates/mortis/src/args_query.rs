//! Argument parsing for read-only query subcommands:
//! - `mortis search [OPTIONS] <query...>` / `mortis -s` (`--search`) / `mortis -S` (`--searchdesc`)
//! - `mortis why [OPTIONS] <pkg>`
//! - `mortis show [OPTIONS] <pkg>`

use std::ffi::OsString;
use std::path::PathBuf;

use lexopt::prelude::*;

use crate::args::prune::{UNMERGE_REFUSED, scan_flag};
use crate::args::{
    Command, NativePaths, Verbosity, apply_verbosity_token, match_verbosity_token, parse_color,
    parse_repo_override,
};
use crate::default_opts::ExplicitFlags;
use crate::flag_spec::HelpTopic;
use crate::output::ColorChoice;

/// Matching scope for `mortis search` / `-s` / `-S`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchScope {
    /// Match package names and descriptions (`mortis search` / `-S` / `--searchdesc`).
    NameAndDesc,
    /// Match package names only (`mortis -s` / `--search`).
    NameOnly,
}

/// `mortis search` / `-s` / `-S` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SearchArgs {
    /// Explicit path and repository overrides.
    pub(crate) paths: NativePaths,
    /// Query tokens.
    pub(crate) queries: Vec<String>,
    /// Name-only (`-s`) vs name + description (`search` / `-S`).
    pub(crate) scope: SearchScope,
    /// Restrict results to installed VDB packages only (`--installed`).
    pub(crate) installed_only: bool,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` prints `cat/pkg` one per line).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis why <pkg>` options (strictly VDB-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WhyArgs {
    /// Explicit path overrides (`--config-root`, `--root`).
    pub(crate) paths: NativePaths,
    /// Target package atom or bare name.
    pub(crate) target: String,
    /// Emit `WhyReport` as JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-v` includes dependency classes and full chains).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis show <pkg>` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShowArgs {
    /// Explicit path and repository overrides.
    pub(crate) paths: NativePaths,
    /// Target package atom, bare name, `pkg:slot`, `pkg::repo`, or `=cpv`.
    pub(crate) target: String,
    /// Emit structured JSON package card on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity.
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// True if top-level emerge-style tokens specify `-s`, `-S`, `--search`, or
/// `--searchdesc` before any `--` separator.
pub(crate) fn has_search_flag(tokens: &[OsString]) -> bool {
    scan_flag(tokens.iter().map(|s| s.to_str()), is_search_tok)
}

/// String-slice variant shared with `completions` for top-level `-s`/`-S`.
pub(crate) fn has_search_flag_str(tokens: &[String]) -> bool {
    scan_flag(tokens.iter().map(|s| Some(s.as_str())), is_search_tok)
}

fn is_search_tok(tok: &str) -> bool {
    if matches!(tok, "--search" | "--searchdesc") {
        return true;
    }
    tok.strip_prefix('-')
        .is_some_and(|c| !c.starts_with('-') && !c.is_empty() && short_cluster_has_search(c))
}

fn short_cluster_has_search(cluster: &str) -> bool {
    for ch in cluster.chars() {
        if matches!(ch, 's' | 'S') {
            return true;
        }
        if matches!(ch, 'j' | 'l') {
            return false;
        }
    }
    false
}

pub(crate) fn parse_search(
    mut parser: lexopt::Parser,
    default_scope: SearchScope,
) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut queries = Vec::new();
    let mut scope = default_scope;
    let mut installed_only = false;
    let mut json = false;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let mut explicit = ExplicitFlags::default();

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Search), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Short('s') | Long("search") => scope = SearchScope::NameOnly,
            Short('S') | Long("searchdesc") => scope = SearchScope::NameAndDesc,
            Long("installed") => installed_only = true,
            Long("json") => json = true,
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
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
            Value(term) => {
                let term = term
                    .into_string()
                    .map_err(|_| lexopt::Error::from("search query must be valid UTF-8"))?;
                if !term.is_empty() {
                    queries.push(term);
                }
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

    if queries.is_empty() && !installed_only {
        return Err("missing search query (e.g. `mortis search ripgrep`)".into());
    }
    Ok(Command::Search(SearchArgs {
        paths,
        queries,
        scope,
        installed_only,
        json,
        verbosity,
        color,
        explicit,
    }))
}

pub(crate) fn parse_why(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut target = None;
    let mut json = false;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let mut explicit = ExplicitFlags::default();

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Why), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Long("json") => json = true,
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("config-root") => paths.config_root = Some(PathBuf::from(parser.value()?)),
            Long("root") => paths.root = Some(PathBuf::from(parser.value()?)),
            Long("color") => {
                color = parse_color(&parser.value()?)?;
                explicit.color = true;
            }
            Value(val) if target.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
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
        return Err("missing package target (e.g. `mortis why pcre2`)".into());
    };
    Ok(Command::Why(WhyArgs {
        paths,
        target,
        json,
        verbosity,
        color,
        explicit,
    }))
}

pub(crate) fn parse_show(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut target = None;
    let mut json = false;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let mut explicit = ExplicitFlags::default();

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Show), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Long("json") => json = true,
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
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
            Value(val) if target.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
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
        return Err("missing package target (e.g. `mortis show ripgrep`)".into());
    };
    Ok(Command::Show(ShowArgs {
        paths,
        target,
        json,
        verbosity,
        color,
        explicit,
    }))
}
