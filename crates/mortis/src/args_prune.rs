//! Argument parsing for safe `mortis prune` / `-c` / `--depclean`, plus
//! intentional refusal of unsafe `-C` / `--unmerge`.

use std::ffi::OsString;
use std::path::PathBuf;

use lexopt::prelude::*;
use mortis_plan::DepcleanRequest;

use crate::args::{
    Command, MergeBackend, NativePaths, Output, Verbosity, apply_verbosity_token,
    match_verbosity_token, opt_yes_no, parse_color, parse_merge_backend, parse_yes_no,
    push_filter_atoms, set_output,
};
use crate::default_opts::ExplicitFlags;
use crate::flag_spec::HelpTopic;
use crate::output::ColorChoice;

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
    /// Prompt before unmerging (`-a` / `--ask`, disabled by `-p`/`--dry-run`/`-y`).
    pub(crate) ask: bool,
    /// Output mode (`Human`, `Json`, `Ndjson`).
    pub(crate) output: Output,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
    /// Disable `/etc/mortis/hooks.d` lifecycle hooks (`--no-hooks`).
    pub(crate) no_hooks: bool,
    /// Optional path to write a sanitized offline `ResolveSnapshot` bundle (`--dump-snapshot`).
    pub(crate) dump_snapshot: Option<PathBuf>,
    /// Retain real host paths inside `--dump-snapshot` bundles (`--raw-paths`).
    pub(crate) raw_paths: bool,
}

/// Standalone `mortis --deselect [OPTIONS] <atoms...>` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeselectArgs {
    /// Explicit path overrides (`--config-root`, `--root`).
    pub(crate) paths: NativePaths,
    /// Target atoms or bare package names to remove from `@world`.
    pub(crate) targets: Vec<String>,
    /// Preview only (`-p` / `--pretend` / `--dry-run`).
    pub(crate) dry_run: bool,
    /// Prompt before deselecting (`-a` / `--ask`, disabled by `-p`/`--dry-run`/`-y`).
    pub(crate) ask: bool,
    /// Emit structured JSON output.
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
    /// Disable `/etc/mortis/hooks.d` lifecycle hooks (`--no-hooks`).
    pub(crate) no_hooks: bool,
}

/// True if top-level tokens specify standalone `--deselect` (including
/// `--deselect=y` / `--deselect=...`, without `-c`/`--depclean`) before `--`.
pub(crate) fn has_standalone_deselect(tokens: &[OsString]) -> bool {
    !has_depclean_flag(tokens) && scan_flag(tokens.iter().map(|s| s.to_str()), is_deselect_tok)
}

/// String-slice variant shared with `completions` for standalone `--deselect`.
pub(crate) fn has_standalone_deselect_str(tokens: &[String]) -> bool {
    !has_depclean_flag_str(tokens)
        && scan_flag(tokens.iter().map(|s| Some(s.as_str())), is_deselect_tok)
}

fn is_deselect_tok(tok: &str) -> bool {
    tok == "--deselect" || tok.starts_with("--deselect=")
}

/// True if top-level emerge-style tokens contain `-c` (standalone or clustered
/// like `-pc`/`-pvc`/`-ac`/`-avc`) or `--depclean` before any `--` separator.
pub(crate) fn has_depclean_flag(tokens: &[OsString]) -> bool {
    scan_flag(tokens.iter().map(|s| s.to_str()), is_depclean_tok)
}

/// String-slice variant shared with `completions` for top-level `-c`/`--depclean`.
pub(crate) fn has_depclean_flag_str(tokens: &[String]) -> bool {
    scan_flag(tokens.iter().map(|s| Some(s.as_str())), is_depclean_tok)
}

/// Classification of a single token in an emerge-style argv stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScannedToken {
    /// `--` separator (all subsequent tokens are positional).
    DoubleDash,
    /// Option flag (`-...`) before `--`.
    Flag,
    /// Separate value argument consumed by the preceding flag.
    FlagValue,
    /// Positional target token (or any token after `--`).
    Positional,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum PendingValue {
    #[default]
    None,
    Always,
    Digits,
    YesNo,
    AutounmaskContinue,
}

/// Stateful scanner for emerge-style top-level flags and positional targets,
/// handling `--`, separate-value flags, optional numeric arguments after bare
/// `-j`/`--jobs`, and optional `y`/`n`/`auto` lookahead matching `opt_yes_no`
/// and `opt_autounmask_continue`.
#[derive(Debug, Default)]
pub(crate) struct FlagTokenScanner {
    after_dd: bool,
    pending: PendingValue,
}

impl FlagTokenScanner {
    /// Classifies the next token in the argv stream.
    pub(crate) fn classify(&mut self, tok: Option<&str>) -> ScannedToken {
        if self.after_dd {
            return ScannedToken::Positional;
        }
        match std::mem::take(&mut self.pending) {
            PendingValue::Always => return ScannedToken::FlagValue,
            PendingValue::Digits => {
                if let Some(t) = tok
                    && !t.is_empty()
                    && t.bytes().all(|b| b.is_ascii_digit())
                {
                    return ScannedToken::FlagValue;
                }
            }
            PendingValue::YesNo => {
                if let Some(t) = tok
                    && matches!(t, "y" | "n")
                {
                    return ScannedToken::FlagValue;
                }
            }
            PendingValue::AutounmaskContinue => {
                if let Some(t) = tok
                    && matches!(t, "y" | "n" | "auto")
                {
                    return ScannedToken::FlagValue;
                }
            }
            PendingValue::None => {}
        }
        let Some(tok) = tok else {
            return ScannedToken::Positional;
        };
        if tok == "--" {
            self.after_dd = true;
            return ScannedToken::DoubleDash;
        }
        if tok.starts_with('-') {
            if matches!(tok, "-j" | "--jobs" | "-D" | "--deep") {
                self.pending = PendingValue::Digits;
            } else if tok == "--autounmask-continue" {
                self.pending = PendingValue::AutounmaskContinue;
            } else if takes_optional_yes_no(tok) {
                self.pending = PendingValue::YesNo;
            } else if takes_separate_value(tok) {
                self.pending = PendingValue::Always;
            }
            return ScannedToken::Flag;
        }
        ScannedToken::Positional
    }
}

/// Scans top-level flag tokens up to `--`, skipping separate-value option
/// arguments (and skipping numeric args after bare `-j`/`--jobs`).
pub(crate) fn scan_flag<'a>(
    tokens: impl IntoIterator<Item = Option<&'a str>>,
    pred: impl Fn(&str) -> bool,
) -> bool {
    let mut scanner = FlagTokenScanner::default();
    for raw in tokens {
        match scanner.classify(raw) {
            ScannedToken::DoubleDash => break,
            ScannedToken::Flag | ScannedToken::Positional => {
                if let Some(tok) = raw
                    && pred(tok)
                {
                    return true;
                }
            }
            ScannedToken::FlagValue => {}
        }
    }
    false
}

fn is_depclean_tok(tok: &str) -> bool {
    if tok == "--depclean" {
        return true;
    }
    tok.strip_prefix('-')
        .is_some_and(|c| !c.starts_with('-') && !c.is_empty() && short_cluster_has_depclean(c))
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

fn takes_optional_yes_no(tok: &str) -> bool {
    matches!(
        tok,
        "--ask"
            | "--verbose"
            | "--quiet"
            | "--deselect"
            | "--keep-going"
            | "--usepkg"
            | "--getbinpkg"
            | "--usepkgonly"
            | "--getbinpkgonly"
            | "--rebuilt-binaries"
            | "--binpkg-changed-deps"
            | "--usepkg-exclude-live"
            | "--tree"
            | "--autounmask"
            | "--autounmask-write"
            | "--autounmask-license"
            | "--autounmask-keep-masks"
            | "--autounmask-keep-keywords"
            | "--autounmask-use"
            | "--autounmask-backtrack"
            | "--autounmask-unrestricted-atoms"
            | "--autounmask-only"
            | "--changed-slot"
            | "--changed-deps"
            | "--complete-graph"
            | "--selective"
            | "--select"
            | "--rebuild-if-new-slot"
            | "--binpkg-respect-user-patches"
            | "--ignore-built-slot-operator-deps"
    )
}

fn takes_separate_value(tok: &str) -> bool {
    matches!(
        tok,
        "--config-root"
            | "--root"
            | "--repo-override"
            | "--accept-properties"
            | "--accept-restrict"
            | "--exclude"
            | "--usepkg-exclude"
            | "--usepkg-include"
            | "--getbinpkg-exclude"
            | "--getbinpkg-include"
            | "--buildpkg-exclude"
            | "--dynamic-deps"
            | "--merge"
            | "--color"
            | "--with-bdeps"
            | "--with-bdeps-auto"
            | "--binpkg-respect-use"
            | "--rebuilt-binaries-timestamp"
            | "--fetch-jobs"
            | "--per-host"
            | "--backtrack"
            | "--load-average"
            | "-l"
            | "--repo"
            | "-r"
            | "--use"
            | "--solver"
            | "--plan"
            | "--dump-snapshot"
            | "--distdir"
            | "--pkgdir"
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
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let mut explicit = ExplicitFlags::default();
    let mut no_hooks = false;
    let mut dump_snapshot = None;
    let mut raw_paths = false;

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Prune), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Short('c') | Long("depclean") => {}
            Long("no-hooks") => no_hooks = true,
            Long("dump-snapshot") => dump_snapshot = Some(PathBuf::from(parser.value()?)),
            Long("raw-paths") => raw_paths = true,
            Long("deselect") => {
                req.deselect = opt_yes_no(&mut parser, "deselect")?;
            }
            Long("dynamic-deps") => {
                req.dynamic_deps = parse_yes_no(&parser.value()?, "dynamic-deps")?;
                explicit.dynamic_deps = true;
            }
            Long("exclude") => {
                push_filter_atoms(&mut req.exclude, parser.value()?, "exclude")?;
            }
            Long("with-bdeps") => {
                req.with_bdeps = Some(parse_yes_no(&parser.value()?, "with-bdeps")?);
                explicit.with_bdeps = true;
            }
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("config-root") => {
                paths.config_root = Some(crate::startup::parse_cli_root_path(parser.value()?))
            }
            Long("root") => paths.root = Some(crate::startup::parse_cli_root_path(parser.value()?)),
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
            Short('y') | Long("yes") => {
                ask = false;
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
            Long("color") => {
                color = parse_color(&parser.value()?)?;
                explicit.color = true;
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

    if dry_run {
        ask = false;
    }
    if ask && output != Output::Human {
        return Err("--ask cannot be combined with --json/--ndjson".into());
    }
    if raw_paths && dump_snapshot.is_none() {
        return Err("--raw-paths requires --dump-snapshot".into());
    }
    Ok(Command::Prune(PruneArgs {
        paths,
        request: req,
        dry_run,
        keep_going,
        merge_backend,
        ask,
        output,
        verbosity,
        color,
        explicit,
        no_hooks,
        dump_snapshot,
        raw_paths,
    }))
}

pub(crate) fn parse_deselect(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut targets = Vec::new();
    let mut dry_run = false;
    let mut ask = false;
    let mut json = false;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let mut explicit = ExplicitFlags::default();
    let mut no_hooks = false;

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Deselect), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Long("no-hooks") => no_hooks = true,
            Long("deselect") => {
                if !opt_yes_no(&mut parser, "deselect")? {
                    return Err(
                        "standalone --deselect=n is not supported (use --deselect=n with -c/--depclean)"
                            .into(),
                    );
                }
            }
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("config-root") => {
                paths.config_root = Some(crate::startup::parse_cli_root_path(parser.value()?))
            }
            Long("root") => paths.root = Some(crate::startup::parse_cli_root_path(parser.value()?)),
            Long("json") => json = true,
            Short('a') => {
                ask = true;
                explicit.ask = true;
            }
            Long("ask") => {
                ask = opt_yes_no(&mut parser, "ask")?;
                explicit.ask = true;
            }
            Short('y') | Long("yes") => {
                ask = false;
                explicit.ask = true;
            }
            Short('p') | Long("pretend") | Long("dry-run") => {
                dry_run = true;
                explicit.dry_run = true;
            }
            Long("color") => {
                color = parse_color(&parser.value()?)?;
                explicit.color = true;
            }
            Value(target) => {
                let target = target
                    .into_string()
                    .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
                targets.push(target);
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

    if dry_run {
        ask = false;
    }
    if ask && json {
        return Err("--ask cannot be combined with --json/--ndjson".into());
    }
    if targets.is_empty() {
        return Err("nothing to deselect: give package atoms from @world".into());
    }
    Ok(Command::Deselect(DeselectArgs {
        paths,
        targets,
        dry_run,
        ask,
        json,
        verbosity,
        color,
        explicit,
        no_hooks,
    }))
}
