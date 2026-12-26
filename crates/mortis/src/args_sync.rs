//! Argument parsing for `mortis sync [OPTIONS] [repos...]`.

use std::path::PathBuf;

use lexopt::prelude::*;
use mortis_solver::SolverConfig;

use crate::args::prune::UNMERGE_REFUSED;
use crate::args::{
    Command, NativePaths, Verbosity, apply_verbosity_token, match_verbosity_token, opt_jobs,
    parse_color, parse_repo_override,
};
use crate::default_opts::ExplicitFlags;
use crate::flag_spec::HelpTopic;
use crate::output::ColorChoice;
use crate::sync::{DEFAULT_SYNC_JOBS, SyncOptions};

/// `mortis sync [OPTIONS] [repos...]` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyncArgs {
    /// Explicit path and repository overrides (`--config-root`, `--root`, `--repo-override`).
    pub(crate) paths: NativePaths,
    /// Explicitly requested repository names (empty = all `auto-sync` repos).
    pub(crate) repos: Vec<String>,
    /// Maximum concurrent repository syncs (`-j` / `--jobs`, default `4`, bare = CPUs).
    pub(crate) jobs: usize,
    /// Plan only without modifying repositories (`-p` / `--pretend` / `--dry-run`).
    pub(crate) dry_run: bool,
    /// Emit `SyncReport` JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference (`--color`).
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

impl SyncArgs {
    /// Converts parsed CLI arguments + resolved roots into [`SyncOptions`].
    pub(crate) fn to_options(&self, cfg: &SolverConfig) -> SyncOptions {
        SyncOptions {
            repos: self.repos.clone(),
            config_root: cfg.config_root.clone(),
            root: cfg.root.clone(),
            repo_overrides: cfg.repo_overrides.clone(),
            jobs: self.jobs,
            dry_run: self.dry_run,
            json: self.json,
            verbosity: self.verbosity,
            color: self.color,
        }
    }
}

pub(crate) fn parse_sync(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut repos = Vec::new();
    let mut jobs = DEFAULT_SYNC_JOBS;
    let mut dry_run = false;
    let mut json = false;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let mut explicit = ExplicitFlags::default();

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Sync), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Short('p') | Long("pretend") | Long("dry-run") => {
                dry_run = true;
                explicit.dry_run = true;
            }
            Short('j') | Long("jobs") => {
                jobs = opt_jobs(&mut parser)?;
                explicit.jobs = true;
            }
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("config-root") => paths.config_root = Some(PathBuf::from(parser.value()?)),
            Long("root") => paths.root = Some(PathBuf::from(parser.value()?)),
            Long("repo-override") => {
                paths
                    .repo_overrides
                    .push(parse_repo_override(parser.value()?)?);
            }
            Long("json") => json = true,
            Long("color") => {
                color = parse_color(&parser.value()?)?;
                explicit.color = true;
            }
            Value(val) => {
                let name = val
                    .into_string()
                    .map_err(|_| lexopt::Error::from("repository name must be valid UTF-8"))?;
                if !name.is_empty() {
                    repos.push(name);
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

    Ok(Command::Sync(SyncArgs {
        paths,
        repos,
        jobs,
        dry_run,
        json,
        verbosity,
        color,
        explicit,
    }))
}
