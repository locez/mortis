//! Argument parsing for read-only query subcommands:
//! - `mortis search [OPTIONS] <query...>` / `mortis -s` (`--search`) / `mortis -S` (`--searchdesc`)
//! - `mortis why [OPTIONS] <pkg>`
//! - `mortis show [OPTIONS] <pkg>`

use std::ffi::OsString;

use lexopt::prelude::*;

use crate::args::prune::{FlagTokenScanner, ScannedToken, UNMERGE_REFUSED};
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

/// `mortis search` / `-s` / `-S` / `-I` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SearchArgs {
    /// Explicit path and repository overrides.
    pub(crate) paths: NativePaths,
    /// Query tokens.
    pub(crate) queries: Vec<String>,
    /// Name-only (`-s` / top-level `-I`) vs name + description (`search` / `-S`).
    pub(crate) scope: SearchScope,
    /// Restrict results to installed VDB packages only (`-I` / `--installed`).
    pub(crate) installed_only: bool,
    /// Restrict results to installed packages with newer versions available (`-u` / `--upgradable`).
    pub(crate) upgradable: bool,
    /// Restrict results to packages in a specific repository (`-r` / `--repo <NAME>`).
    pub(crate) repo: Option<String>,
    /// Restrict results to non-main (overlay) repositories (`--overlay`).
    pub(crate) overlay_only: bool,
    /// Restrict results to packages in `@world` (`--world`).
    pub(crate) world_only: bool,
    /// Restrict results to packages declaring a USE flag (`-U` / `--use <FLAG>`).
    pub(crate) use_flag: Option<String>,
    /// Require exact package name match (`-e` / `--exact`).
    pub(crate) exact: bool,
    /// Compact single-line-per-package output (`--compact`).
    pub(crate) compact: bool,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` prints `cat/pkg` one per line).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis why [OPTIONS] <pkg>` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WhyArgs {
    /// Explicit path and repository overrides (`--config-root`, `--root`, `--repo-override`).
    pub(crate) paths: NativePaths,
    /// Target package atom or bare name.
    pub(crate) target: String,
    /// Search all repository packages, not just installed VDB (`-a` / `--all`).
    pub(crate) all_packages: bool,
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

/// Returns the default [`SearchScope`] if top-level tokens contain a search
/// trigger before `--` (`-s`/`-S`/`--search`/`--searchdesc`, `-I`/`--installed`,
/// `--upgradable`, `--overlay`, or exact `--repo` / `--repo=...`, never
/// matching `--repo-override`).
pub(crate) fn top_level_search_scope(tokens: &[OsString]) -> Option<SearchScope> {
    scan_top_level_search(tokens.iter().map(|s| s.to_str()))
}

/// True if top-level tokens trigger search mode before `--`.
pub(crate) fn has_top_level_search_trigger(tokens: &[OsString]) -> bool {
    top_level_search_scope(tokens).is_some()
}

/// String-slice variant shared with `completions` for top-level search triggers.
pub(crate) fn has_top_level_search_trigger_str(tokens: &[String]) -> bool {
    scan_top_level_search(tokens.iter().map(|s| Some(s.as_str()))).is_some()
}

fn scan_top_level_search<'a>(
    tokens: impl IntoIterator<Item = Option<&'a str>>,
) -> Option<SearchScope> {
    let mut scanner = FlagTokenScanner::default();
    let mut triggered = false;
    let mut saw_desc = false;
    let mut saw_name_only = false;
    for raw in tokens {
        match scanner.classify(raw) {
            ScannedToken::DoubleDash => break,
            ScannedToken::Flag => {
                let Some(tok) = raw else { continue };
                if tok == "--searchdesc" {
                    triggered = true;
                    saw_desc = true;
                } else if matches!(tok, "--search" | "--installed") {
                    triggered = true;
                    saw_name_only = true;
                } else if matches!(tok, "--upgradable" | "--overlay" | "--repo")
                    || tok.starts_with("--repo=")
                {
                    triggered = true;
                } else if let Some(cluster) = tok.strip_prefix('-')
                    && !cluster.starts_with('-')
                    && !cluster.is_empty()
                {
                    for ch in cluster.chars() {
                        match ch {
                            'S' => {
                                triggered = true;
                                saw_desc = true;
                            }
                            's' | 'I' => {
                                triggered = true;
                                saw_name_only = true;
                            }
                            'j' | 'l' => break,
                            _ => {}
                        }
                    }
                }
            }
            ScannedToken::FlagValue | ScannedToken::Positional => {}
        }
    }
    if !triggered {
        return None;
    }
    if saw_desc {
        Some(SearchScope::NameAndDesc)
    } else if saw_name_only {
        Some(SearchScope::NameOnly)
    } else {
        Some(SearchScope::NameAndDesc)
    }
}

pub(crate) fn parse_search(
    mut parser: lexopt::Parser,
    default_scope: SearchScope,
) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut queries = Vec::new();
    let mut scope = default_scope;
    let mut installed_only = false;
    let mut upgradable = false;
    let mut repo = None;
    let mut overlay_only = false;
    let mut world_only = false;
    let mut use_flag = None;
    let mut exact = false;
    let mut compact = false;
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
            Short('I') | Long("installed") => installed_only = true,
            Short('u') | Long("upgradable") => {
                upgradable = true;
                installed_only = true;
            }
            Short('r') | Long("repo") => {
                let name = parser
                    .value()?
                    .into_string()
                    .map_err(|_| lexopt::Error::from("--repo must be valid UTF-8"))?;
                if name.is_empty() {
                    return Err("--repo requires a non-empty repository name".into());
                }
                repo = Some(name);
            }
            Long("overlay") => overlay_only = true,
            Long("world") => world_only = true,
            Short('U') | Long("use") => {
                let flag = parser
                    .value()?
                    .into_string()
                    .map_err(|_| lexopt::Error::from("--use must be valid UTF-8"))?;
                if flag.is_empty() {
                    return Err("--use requires a non-empty USE flag name".into());
                }
                use_flag = Some(flag);
            }
            Short('e') | Long("exact") => exact = true,
            Long("compact") => compact = true,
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

    let has_filter = installed_only
        || upgradable
        || repo.is_some()
        || overlay_only
        || world_only
        || use_flag.is_some();
    if queries.is_empty() && !has_filter {
        return Err("missing search query (e.g. `mortis search ripgrep`)".into());
    }
    Ok(Command::Search(SearchArgs {
        paths,
        queries,
        scope,
        installed_only,
        upgradable,
        repo,
        overlay_only,
        world_only,
        use_flag,
        exact,
        compact,
        json,
        verbosity,
        color,
        explicit,
    }))
}

pub(crate) fn parse_why(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut target = None;
    let mut all_packages = false;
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
            Short('a') | Long("all") => all_packages = true,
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
        all_packages,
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
