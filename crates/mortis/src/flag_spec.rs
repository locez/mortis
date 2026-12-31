//! Single source of truth for `mortis` CLI metadata: subcommands, flags,
//! value kinds, generated top-level & per-subcommand `--help`, and shared
//! metadata consumed by `args.rs` and `completions.rs`.

#[path = "flag_defs.rs"]
mod defs;
#[path = "flag_help.rs"]
mod help;
#[path = "flag_tables.rs"]
mod tables;

pub(crate) use defs::FLAGS;
#[cfg(test)]
pub(crate) use help::render_help;
pub(crate) use help::render_help_with;
pub(crate) use tables::{
    AUTOUNMASK_CONTINUE_VALUES, BOOL_YN_VALUES, COLOR_VALUES, MERGE_VALUES, SHELL_VALUES,
    SOLVER_VALUES, SUBCOMMANDS,
};

/// Scope bitmask constants describing which subcommands accept a flag.
pub(crate) const RESOLVE: u32 = 1 << 0;
pub(crate) const WEAVE: u32 = 1 << 1;
pub(crate) const UPGRADE: u32 = 1 << 2;
pub(crate) const FETCH: u32 = 1 << 3;
pub(crate) const COMPLETIONS: u32 = 1 << 4;
/// Flag parsed directly by `parse_fetch` before handing off to the solver.
pub(crate) const FETCH_OWNED: u32 = 1 << 5;
pub(crate) const PRUNE: u32 = 1 << 6;
pub(crate) const DESELECT: u32 = 1 << 7;
pub(crate) const SEARCH: u32 = 1 << 8;
pub(crate) const WHY: u32 = 1 << 9;
pub(crate) const SHOW: u32 = 1 << 10;
pub(crate) const SYNC: u32 = 1 << 11;
pub(crate) const FILES: u32 = 1 << 12;
pub(crate) const BELONGS: u32 = 1 << 13;
pub(crate) const USE: u32 = 1 << 14;
pub(crate) const DOCTOR: u32 = 1 << 15;
pub(crate) const DEPS: u32 = 1 << 16;
pub(crate) const CONFIG: u32 = 1 << 17;
pub(crate) const REPLAY: u32 = 1 << 18;

pub(crate) const QUERY: u32 = SEARCH | WHY | SHOW | DEPS;
pub(crate) const SOLVER: u32 = RESOLVE | WEAVE | UPGRADE | FETCH;
pub(crate) const EXEC: u32 = WEAVE | UPGRADE;
pub(crate) const ALL_OUTPUT: u32 =
    SOLVER | FETCH_OWNED | PRUNE | DESELECT | QUERY | SYNC | FILES | BELONGS | USE | DOCTOR;
pub(crate) const COMMON: u32 = ALL_OUTPUT | CONFIG | COMPLETIONS | REPLAY;

/// Help output topic (`None` = top-level `mortis --help`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HelpTopic {
    /// `mortis upgrade --help`
    Upgrade,
    /// `mortis weave --help`
    Weave,
    /// `mortis prune --help`
    Prune,
    /// `mortis config --help`
    Config,
    /// `mortis --deselect --help`
    Deselect,
    /// `mortis resolve --help`
    Resolve,
    /// `mortis replay --help`
    Replay,
    /// `mortis fetch --help`
    Fetch,
    /// `mortis sync --help`
    Sync,
    /// `mortis search --help`
    Search,
    /// `mortis why --help`
    Why,
    /// `mortis deps --help`
    Deps,
    /// `mortis show --help`
    Show,
    /// `mortis files --help`
    Files,
    /// `mortis belongs --help`
    Belongs,
    /// `mortis use --help`
    Use,
    /// `mortis doctor --help`
    Doctor,
    /// `mortis completions --help`
    Completions,
}

impl HelpTopic {
    /// Bitmask scope for this subcommand.
    pub(crate) const fn scope(self) -> u32 {
        match self {
            Self::Upgrade => UPGRADE,
            Self::Weave => WEAVE,
            Self::Prune => PRUNE,
            Self::Config => CONFIG,
            Self::Deselect => DESELECT,
            Self::Resolve => RESOLVE,
            Self::Replay => REPLAY,
            Self::Fetch => FETCH,
            Self::Sync => SYNC,
            Self::Search => SEARCH,
            Self::Why => WHY,
            Self::Deps => DEPS,
            Self::Show => SHOW,
            Self::Files => FILES,
            Self::Belongs => BELONGS,
            Self::Use => USE,
            Self::Doctor => DOCTOR,
            Self::Completions => COMPLETIONS,
        }
    }
}

/// Per-subcommand help prominence tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlagTier {
    /// Frequently used options shown under `Common options:`.
    Common,
    /// Low-level, backend, override, or machine-plumbing options shown under `Advanced / Plumbing:`.
    Advanced,
}

/// Semantic value type for a flag (used by completions and drift tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValueKind {
    /// Bare boolean flag taking no value.
    None,
    /// Required `y` or `n` (`--with-bdeps=y|n`).
    BoolYn,
    /// Optional `=y|n` (`--ask[=y|n]`, `--usepkg[=y|n]`).
    OptBoolYn,
    /// Fixed set of `(value, description)` choices (e.g. `--solver`, `--merge`, `--color`).
    Choices(&'static [(&'static str, &'static str)]),
    /// Optional `=choice` from a fixed set (e.g. `--autounmask-continue[=y|n|auto]`).
    OptChoices(&'static [(&'static str, &'static str)]),
    /// Directory path (shell completes directories).
    Dir,
    /// File path (shell completes files).
    File,
    /// Non-negative or positive integer (e.g. `--depth`, `--fetch-jobs`).
    Num,
    /// Optional positive integer (`-j [N]` / `--jobs[=N]`, omitted = CPU count).
    OptNum,
    /// Positive finite float.
    Float,
    /// `<name>=<path>` repository override.
    RepoOverride,
    /// Configured repository name (`--repo`/`-r`).
    RepoName,
    /// Portage USE flag name (`--use`/`-U`).
    UseFlag,
    /// Package atom or bare package name (`--exclude <ATOM>`).
    Atom,
    /// Arbitrary string value (`--accept-properties`, `--accept-restrict`).
    Text,
}

/// Subcommand specification.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SubcommandSpec {
    /// Subcommand token.
    pub(crate) name: &'static str,
    /// Help topic variant.
    pub(crate) topic: HelpTopic,
    /// One-line usage synopsis (after `mortis `).
    pub(crate) usage: &'static str,
    /// Short description shown in `--help` and shell completions.
    pub(crate) help: &'static str,
}

/// Flag specification shared by `--help`, `args`, and dynamic completions.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FlagSpec {
    /// Optional short flag (`-u`).
    pub(crate) short: Option<char>,
    /// Long flag name without leading `--` (`update`).
    pub(crate) long: &'static str,
    /// Value placeholder in `--help` (e.g. `=y|n`, `[=y|n]`, ` <N>`).
    pub(crate) value_hint: Option<&'static str>,
    /// Semantic value kind for completion & validation.
    pub(crate) value_kind: ValueKind,
    /// Bitmask of scopes accepting this flag (`RESOLVE | WEAVE | ...`).
    pub(crate) scopes: u32,
    /// Per-subcommand help prominence (`Common` vs `Advanced / Plumbing`).
    pub(crate) tier: FlagTier,
    /// One-line description.
    pub(crate) help: &'static str,
}

/// True if `long` (without `--`) is parsed directly by `mortis fetch` before
/// handing remaining tokens off to the solver.
pub(crate) fn is_fetch_owned_long(long: &str) -> bool {
    FLAGS
        .iter()
        .any(|f| (f.scopes & FETCH_OWNED) != 0 && f.long == long)
}

/// True if short flag `-ch` is parsed directly by `mortis fetch`.
pub(crate) fn is_fetch_owned_short(ch: char) -> bool {
    FLAGS
        .iter()
        .any(|f| (f.scopes & FETCH_OWNED) != 0 && f.short == Some(ch))
}

/// Finds a flag specification by long name (without `--`), scoped to `scope`.
pub(crate) fn find_long(scope: u32, long: &str) -> Option<&'static FlagSpec> {
    FLAGS
        .iter()
        .find(|f| (f.scopes & scope) != 0 && f.long == long)
}

/// Finds a flag specification by CLI token (`--long` or `-s`), scoped to `scope`.
pub(crate) fn find_token(scope: u32, token: &str) -> Option<&'static FlagSpec> {
    if let Some(long) = token.strip_prefix("--") {
        return find_long(scope, long);
    }
    let mut chars = token.strip_prefix('-')?.chars();
    let ch = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    FLAGS
        .iter()
        .find(|f| (f.scopes & scope) != 0 && f.short == Some(ch))
}
