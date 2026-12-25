//! Argument parsing for safe `mortis prune` / `-c` / `--depclean`, plus
//! intentional refusal of unsafe `-C` / `--unmerge`.

use std::ffi::OsString;
use std::path::PathBuf;

use lexopt::prelude::*;
use mortis_plan::DepcleanRequest;

use crate::args::{
    Command, MergeBackend, NativePaths, Output, opt_yes_no, parse_merge_backend, parse_yes_no,
    set_output,
};
use crate::default_opts::ExplicitFlags;
use crate::flag_spec::HelpTopic;

/// Intentional refusal message when `-C` or `--unmerge` is passed.
pub(crate) const UNMERGE_REFUSED: &str = "--unmerge (-C) is intentionally omitted to prevent dependency breakage; use 'mortis prune <pkg>' (-c/--depclean) for safe reverse-dependency-checked removal";

/// `mortis prune` / `-c` / `--depclean` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PruneArgs {
    /// Explicit path overrides (`--config-root`, `--root`).
    pub(crate) paths: NativePaths,
    /// Depclean request parameters and optional target atoms/sets.
    pub(crate) request: DepcleanRequest,
    /// Preview only (`-p` / `--pretend` / `--dry-run`).
    pub(crate) dry_run: bool,
    /// Continue independent unmerges on failure (`--keep-going[=y|n]`).
    pub(crate) keep_going: bool,
    /// Merge backend (`--merge=native|portage`, default `native`).
    pub(crate) merge_backend: MergeBackend,
    /// Prompt before unmerging (`-a` / `--ask`, disabled by `-p`/`--dry-run`).
    pub(crate) ask: bool,
    /// Output mode (`Human`, `Json`, `Ndjson`).
    pub(crate) output: Output,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// True if top-level emerge-style tokens contain `-c` (standalone or clustered
/// like `-pc`/`-pvc`/`-ac`/`-avc`) or `--depclean` before any `--` separator.
pub(crate) fn has_depclean_flag(tokens: &[OsString]) -> bool {
    let mut skip_next = false;
    for raw in tokens {
        if skip_next {
            skip_next = false;
            continue;
        }
        let Some(tok) = raw.to_str() else {
            continue;
        };
        if tok == "--" {
            break;
        }
        if tok == "--depclean" {
            return true;
        }
        if takes_separate_value(tok) {
            skip_next = true;
            continue;
        }
        if let Some(cluster) = tok.strip_prefix('-')
            && !cluster.starts_with('-')
            && !cluster.is_empty()
            && short_cluster_has_depclean(cluster)
        {
            return true;
        }
    }
    false
}

/// String-slice variant shared with `completions` for top-level `-c`/`--depclean`.
pub(crate) fn has_depclean_flag_str(tokens: &[String]) -> bool {
    let mut skip_next = false;
    for tok in tokens {
        if skip_next {
            skip_next = false;
            continue;
        }
        if tok == "--" {
            break;
        }
        if tok == "--depclean" {
            return true;
        }
        if takes_separate_value(tok) {
            skip_next = true;
            continue;
        }
        if let Some(cluster) = tok.strip_prefix('-')
            && !cluster.starts_with('-')
            && !cluster.is_empty()
            && short_cluster_has_depclean(cluster)
        {
            return true;
        }
    }
    false
}

fn short_cluster_has_depclean(cluster: &str) -> bool {
    for ch in cluster.chars() {
        if ch == 'c' {
            return true;
        }
        // `-j4` / `-l4.0` consume the rest of the cluster as their numeric argument.
        if matches!(ch, 'j' | 'l') {
            return false;
        }
    }
    false
}

fn takes_separate_value(tok: &str) -> bool {
    matches!(
        tok,
        "--config-root"
            | "--root"
            | "--repo-override"
            | "--exclude"
            | "--dynamic-deps"
            | "--merge"
            | "--with-bdeps"
            | "--binpkg-respect-use"
            | "--jobs"
            | "-j"
            | "--fetch-jobs"
            | "--per-host"
            | "--load-average"
            | "-l"
    )
}

pub(crate) fn parse_prune(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut req = DepcleanRequest::default();
    let mut dry_run = false;
    let mut keep_going = false;
    let mut merge_backend = MergeBackend::default();
    let mut ask = false;
    let mut output = Output::Human;
    let mut explicit = ExplicitFlags::default();

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => return Ok(Command::Help(Some(HelpTopic::Prune))),
            Short('V') | Long("version") => return Ok(Command::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Short('c') | Long("depclean") => {}
            Long("deselect") => {
                req.deselect = opt_yes_no(&mut parser, "deselect")?;
            }
            Long("dynamic-deps") => {
                req.dynamic_deps = parse_yes_no(&parser.value()?, "dynamic-deps")?;
                explicit.dynamic_deps = true;
            }
            Long("exclude") => {
                let atom = parser
                    .value()?
                    .into_string()
                    .map_err(|_| lexopt::Error::from("--exclude must be valid UTF-8"))?;
                if atom.is_empty() {
                    return Err("--exclude requires a non-empty package atom".into());
                }
                req.exclude.push(atom);
            }
            Long("with-bdeps") => {
                req.with_bdeps = Some(parse_yes_no(&parser.value()?, "with-bdeps")?);
                explicit.with_bdeps = true;
            }
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("config-root") => paths.config_root = Some(PathBuf::from(parser.value()?)),
            Long("root") => paths.root = Some(PathBuf::from(parser.value()?)),
            Long("json") => set_output(&mut output, Output::Json)?,
            Long("ndjson") => set_output(&mut output, Output::Ndjson)?,
            Short('a') => {
                ask = true;
                explicit.ask = true;
            }
            Long("ask") => {
                ask = opt_yes_no(&mut parser, "ask")?;
                explicit.ask = true;
            }
            Short('p') | Long("pretend") | Long("dry-run") => {
                dry_run = true;
                explicit.dry_run = true;
            }
            Long("keep-going") => {
                keep_going = opt_yes_no(&mut parser, "keep-going")?;
                explicit.keep_going = true;
            }
            Long("merge") => {
                merge_backend = parse_merge_backend(&parser.value()?)?;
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

    if dry_run {
        ask = false;
    }
    if ask && output != Output::Human {
        return Err("--ask cannot be combined with --json/--ndjson".into());
    }
    Ok(Command::Prune(PruneArgs {
        paths,
        request: req,
        dry_run,
        keep_going,
        merge_backend,
        ask,
        output,
        explicit,
    }))
}
