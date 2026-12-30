//! Single source of truth for `mortis` CLI metadata: subcommands, flags,
//! value kinds, generated top-level & per-subcommand `--help`, and shared
//! metadata consumed by `args.rs` and `completions.rs`.

#[path = "flag_help.rs"]
mod help;
#[path = "flag_tables.rs"]
mod tables;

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

pub(crate) const QUERY: u32 = SEARCH | WHY | SHOW | DEPS;
pub(crate) const SOLVER: u32 = RESOLVE | WEAVE | UPGRADE | FETCH;
pub(crate) const EXEC: u32 = WEAVE | UPGRADE;
pub(crate) const ALL_OUTPUT: u32 =
    SOLVER | FETCH_OWNED | PRUNE | DESELECT | QUERY | SYNC | FILES | BELONGS | USE | DOCTOR;
pub(crate) const COMMON: u32 = ALL_OUTPUT | CONFIG | COMPLETIONS;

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

const fn flag(
    short: Option<char>,
    long: &'static str,
    value_hint: Option<&'static str>,
    value_kind: ValueKind,
    scopes: u32,
    tier: FlagTier,
    help: &'static str,
) -> FlagSpec {
    FlagSpec {
        short,
        long,
        value_hint,
        value_kind,
        scopes,
        tier,
        help,
    }
}

const fn bare(
    short: Option<char>,
    long: &'static str,
    scopes: u32,
    tier: FlagTier,
    help: &'static str,
) -> FlagSpec {
    flag(short, long, None, ValueKind::None, scopes, tier, help)
}

const fn opt_yn(
    short: Option<char>,
    long: &'static str,
    scopes: u32,
    tier: FlagTier,
    help: &'static str,
) -> FlagSpec {
    flag(
        short,
        long,
        Some("[=y|n]"),
        ValueKind::OptBoolYn,
        scopes,
        tier,
        help,
    )
}

const fn bool_yn(long: &'static str, scopes: u32, help: &'static str) -> FlagSpec {
    flag(
        None,
        long,
        Some("=y|n"),
        ValueKind::BoolYn,
        scopes,
        FlagTier::Advanced,
        help,
    )
}

const fn atom_flag(
    long: &'static str,
    scopes: u32,
    tier: FlagTier,
    help: &'static str,
) -> FlagSpec {
    flag(
        None,
        long,
        Some(" <ATOM>"),
        ValueKind::Atom,
        scopes,
        tier,
        help,
    )
}

const fn dir_flag(long: &'static str, scopes: u32, help: &'static str) -> FlagSpec {
    flag(
        None,
        long,
        Some(" <DIR>"),
        ValueKind::Dir,
        scopes,
        FlagTier::Advanced,
        help,
    )
}

const fn opt_yn_adv(long: &'static str, scopes: u32, help: &'static str) -> FlagSpec {
    opt_yn(None, long, scopes, FlagTier::Advanced, help)
}

const fn text_flag(long: &'static str, scopes: u32, help: &'static str) -> FlagSpec {
    flag(
        None,
        long,
        Some(" <VAL>"),
        ValueKind::Text,
        scopes,
        FlagTier::Advanced,
        help,
    )
}

use FlagTier::{Advanced as Adv, Common as Com};

/// Canonical flag table (single source of truth for help, args, and completions).
pub(crate) const FLAGS: &[FlagSpec] = &[
    // --- Common solver & execution options ---
    bare(
        Some('p'),
        "pretend",
        SOLVER | FETCH_OWNED | PRUNE | DESELECT | SYNC,
        Com,
        "Preview only (weave: clean plan; prune/fetch/sync/deselect: dry-run)",
    ),
    bare(
        None,
        "sync",
        UPGRADE,
        Com,
        "Sync repositories before resolving and upgrading",
    ),
    bare(
        None,
        "sync",
        SYNC,
        Com,
        "Synchronize configured repositories (top-level shorthand: mortis --sync)",
    ),
    opt_yn(
        None,
        "autounmask-write",
        EXEC,
        Com,
        "Write Portage config fixes on fixable conflicts [default: n]",
    ),
    flag(
        None,
        "autounmask-continue",
        Some("[=y|n|auto]"),
        ValueKind::OptChoices(AUTOUNMASK_CONTINUE_VALUES),
        EXEC,
        Com,
        "Continue after --autounmask-write [default: auto (y with --ask, else n)]",
    ),
    opt_yn(
        Some('a'),
        "ask",
        EXEC | PRUNE | DESELECT | CONFIG,
        Com,
        "Prompt before merging, unmerging or configuring",
    ),
    bare(
        Some('y'),
        "yes",
        EXEC | PRUNE | DESELECT | CONFIG,
        Com,
        "Skip confirmation prompt (overrides EMERGE_DEFAULT_OPTS --ask)",
    ),
    bare(
        Some('u'),
        "update",
        SOLVER,
        Com,
        "Update packages to best available versions",
    ),
    bare(
        Some('D'),
        "deep",
        SOLVER,
        Com,
        "Traverse entire dependency tree",
    ),
    bare(
        Some('N'),
        "newuse",
        SOLVER,
        Com,
        "Rebuild packages whose USE flags changed",
    ),
    bare(
        None,
        "newrepo",
        SOLVER,
        Adv,
        "Rebuild when the preferred repository changes",
    ),
    bare(
        Some('U'),
        "changed-use",
        SOLVER,
        Com,
        "Rebuild on effective USE flag changes only",
    ),
    opt_yn(
        Some('k'),
        "usepkg",
        SOLVER,
        Com,
        "Prefer local binary packages",
    ),
    opt_yn(
        Some('g'),
        "getbinpkg",
        SOLVER,
        Com,
        "Fetch remote binary packages from binhosts",
    ),
    opt_yn(
        Some('K'),
        "usepkgonly",
        SOLVER,
        Com,
        "Use binary packages only",
    ),
    opt_yn(
        Some('G'),
        "getbinpkgonly",
        SOLVER,
        Com,
        "Fetch and use remote binary packages only",
    ),
    bare(
        Some('1'),
        "oneshot",
        SOLVER,
        Com,
        "Do not add targets to @selected",
    ),
    opt_yn(
        Some('t'),
        "tree",
        RESOLVE | EXEC,
        Com,
        "Display dependency plan as an indented tree",
    ),
    bare(
        None,
        "resume",
        EXEC,
        Com,
        "Resume the last interrupted weave/upgrade from /var/cache/edb/mtimedb",
    ),
    bare(
        None,
        "skipfirst",
        EXEC,
        Com,
        "With --resume, skip the first remaining package and its dependents",
    ),
    bare(
        Some('f'),
        "fetchonly",
        FETCH | FETCH_OWNED,
        Com,
        "Fetch distfiles and binpkgs only (top-level shorthand: -f / -fuDN)",
    ),
    flag(
        Some('j'),
        "jobs",
        Some("[=N]"),
        ValueKind::OptNum,
        EXEC,
        Com,
        "Concurrent source builds [bare: CPUs; default: EMERGE_DEFAULT_OPTS or auto (1..8 by CPU/RAM)]",
    ),
    flag(
        Some('j'),
        "jobs",
        Some("[=N]"),
        ValueKind::OptNum,
        FETCH | FETCH_OWNED,
        Com,
        "Concurrent downloads [bare: CPUs; default: 8]",
    ),
    flag(
        Some('j'),
        "jobs",
        Some("[=N]"),
        ValueKind::OptNum,
        SYNC,
        Com,
        "Concurrent repository syncs [bare: CPUs; default: 4]",
    ),
    bare(
        None,
        "config",
        CONFIG,
        Com,
        "Run pkg_config via emerge for one installed package",
    ),
    // --- Prune & exclude common options ---
    bare(
        Some('c'),
        "depclean",
        PRUNE,
        Com,
        "Safe depclean mode (top-level shorthand: -pc / -ac)",
    ),
    opt_yn(
        None,
        "deselect",
        PRUNE | DESELECT,
        Com,
        "Remove targeted atoms from @world (standalone: mortis --deselect <pkgs>)",
    ),
    atom_flag(
        "exclude",
        SOLVER | FETCH_OWNED | PRUNE,
        Com,
        "Exclude matching package atom from merge/removal (repeatable)",
    ),
    // --- Search common options ---
    bare(
        Some('s'),
        "search",
        SEARCH,
        Com,
        "Match package names only (emerge -s shorthand)",
    ),
    bare(
        Some('S'),
        "searchdesc",
        SEARCH,
        Com,
        "Match package names and descriptions (emerge -S shorthand)",
    ),
    bare(
        Some('I'),
        "installed",
        SEARCH,
        Com,
        "Search installed VDB packages only",
    ),
    bare(
        Some('u'),
        "upgradable",
        SEARCH,
        Com,
        "Show installed packages with newer versions available",
    ),
    flag(
        Some('r'),
        "repo",
        Some(" <NAME>"),
        ValueKind::RepoName,
        SEARCH,
        Com,
        "Restrict results to packages in repository <NAME>",
    ),
    bare(
        None,
        "overlay",
        SEARCH,
        Com,
        "Restrict results to non-main (overlay) repositories",
    ),
    bare(
        None,
        "world",
        SEARCH,
        Com,
        "Restrict results to packages in @world",
    ),
    flag(
        Some('U'),
        "use",
        Some(" <FLAG>"),
        ValueKind::UseFlag,
        SEARCH,
        Com,
        "Restrict results to packages declaring USE flag <FLAG>",
    ),
    bare(
        Some('e'),
        "exact",
        SEARCH,
        Com,
        "Require exact package name match",
    ),
    bare(
        None,
        "compact",
        SEARCH,
        Com,
        "Compact single-line-per-package output",
    ),
    // --- Why & deps common options ---
    bare(
        Some('a'),
        "all",
        WHY,
        Com,
        "Search all repository packages, not just installed VDB",
    ),
    flag(
        Some('d'),
        "depth",
        Some(" <N>"),
        ValueKind::Num,
        DEPS,
        Com,
        "Maximum dependency tree depth (0 = root only)",
    ),
    opt_yn(
        None,
        "with-bdeps",
        DEPS,
        Com,
        "Include build-time dependencies (BDEPEND/DEPEND)",
    ),
    // --- Shared display / output options ---
    opt_yn(
        Some('v'),
        "verbose",
        ALL_OUTPUT | CONFIG,
        Com,
        "Verbose output (full USE flags, detailed chains)",
    ),
    opt_yn(
        Some('q'),
        "quiet",
        ALL_OUTPUT | CONFIG,
        Com,
        "Quiet/compact output",
    ),
    flag(
        None,
        "color",
        Some("=y|n|auto"),
        ValueKind::Choices(COLOR_VALUES),
        ALL_OUTPUT | CONFIG,
        Com,
        "Color output (auto, y/always, n/never) [inherits EMERGE_DEFAULT_OPTS]",
    ),
    bare(
        None,
        "json",
        ALL_OUTPUT,
        Com,
        "Print structured JSON output on stdout",
    ),
    // --- Advanced / Plumbing options ---
    bare(
        Some('e'),
        "emptytree",
        SOLVER,
        Adv,
        "Assume no packages are installed",
    ),
    bare(
        Some('n'),
        "noreplace",
        SOLVER,
        Adv,
        "Skip already-installed targets",
    ),
    opt_yn(
        None,
        "changed-slot",
        SOLVER,
        Adv,
        "Rebuild on slot/subslot changes",
    ),
    opt_yn(
        None,
        "changed-deps",
        SOLVER,
        Adv,
        "Rebuild installed packages whose dependencies changed [default: n]",
    ),
    opt_yn(
        None,
        "complete-graph",
        SOLVER,
        Adv,
        "Include reverse dependencies of updated packages in the calculation",
    ),
    opt_yn(
        None,
        "selective",
        SOLVER,
        Adv,
        "Avoid reinstalling already-installed targets [default: auto]",
    ),
    bool_yn(
        "with-bdeps",
        SOLVER | PRUNE,
        "Include build-time dependencies for installed pkgs",
    ),
    bool_yn(
        "binpkg-respect-use",
        SOLVER,
        "Require binpkg USE flags to match",
    ),
    opt_yn(
        None,
        "rebuilt-binaries",
        SOLVER,
        Adv,
        "Replace installed pkgs with rebuilt binpkgs [default: auto on -uDK/-uDG]",
    ),
    opt_yn(
        None,
        "binpkg-changed-deps",
        SOLVER,
        Adv,
        "Ignore binpkgs whose deps differ from live ebuilds [default: auto unless -K/-G]",
    ),
    atom_flag(
        "usepkg-exclude",
        SOLVER | FETCH_OWNED,
        Adv,
        "Ignore binary packages matching atom (repeatable)",
    ),
    atom_flag(
        "usepkg-include",
        SOLVER | FETCH_OWNED,
        Adv,
        "Only allow binary packages matching atom (repeatable)",
    ),
    atom_flag(
        "getbinpkg-exclude",
        SOLVER | FETCH_OWNED,
        Adv,
        "Ignore remote binary packages matching atom (repeatable)",
    ),
    atom_flag(
        "getbinpkg-include",
        SOLVER | FETCH_OWNED,
        Adv,
        "Only allow remote binary packages matching atom (repeatable)",
    ),
    opt_yn(
        None,
        "usepkg-exclude-live",
        SOLVER | FETCH_OWNED,
        Adv,
        "Ignore binary packages with PROPERTIES=live [default: n]",
    ),
    bool_yn(
        "dynamic-deps",
        SOLVER | PRUNE,
        "Use live repo deps for installed pkgs [default: y]",
    ),
    bare(
        None,
        "verbose-conflicts",
        SOLVER,
        Adv,
        "Show full expanded conflict and skipped-update details",
    ),
    flag(
        None,
        "backtrack",
        Some("=<N>"),
        ValueKind::Num,
        SOLVER,
        Adv,
        "Accepted for emerge compatibility (ignored: CDCL SAT needs no limit)",
    ),
    bare(
        None,
        "dry-run",
        EXEC | PRUNE | DESELECT,
        Adv,
        "Plan execution / removal barrier schedule only",
    ),
    bare(
        None,
        "dry-run",
        FETCH | FETCH_OWNED,
        Com,
        "Report what would be fetched, download nothing",
    ),
    bare(
        None,
        "dry-run",
        SYNC,
        Com,
        "Report planned sync actions without modifying repositories",
    ),
    opt_yn_adv(
        "autounmask",
        SOLVER,
        "Allow autounmask proposals (pass =n to disable all autounmasking)",
    ),
    opt_yn_adv(
        "autounmask-license",
        SOLVER,
        "Allow license changes during autounmask [default: y]",
    ),
    opt_yn_adv(
        "autounmask-keep-masks",
        SOLVER,
        "Prevent package.unmask and ** missing-keyword autounmask changes",
    ),
    opt_yn_adv(
        "autounmask-keep-keywords",
        SOLVER,
        "Prevent package.accept_keywords autounmask changes",
    ),
    opt_yn_adv(
        "autounmask-use",
        SOLVER,
        "Allow package.use changes during autounmask [default: y]",
    ),
    opt_yn_adv(
        "autounmask-backtrack",
        SOLVER,
        "Accepted for emerge compatibility (CDCL SAT needs no backtrack cutoff)",
    ),
    opt_yn_adv(
        "autounmask-unrestricted-atoms",
        SOLVER,
        "Emit >= atoms instead of = atoms when possible for autounmask",
    ),
    opt_yn_adv(
        "autounmask-only",
        EXEC,
        "Perform autounmask resolution/writing only without merging packages",
    ),
    text_flag(
        "accept-properties",
        SOLVER,
        "Temporarily override ACCEPT_PROPERTIES",
    ),
    text_flag(
        "accept-restrict",
        SOLVER,
        "Temporarily override ACCEPT_RESTRICT",
    ),
    bare(
        None,
        "no-hooks",
        SOLVER | FETCH_OWNED | PRUNE | DESELECT,
        Adv,
        "Disable /etc/mortis/hooks.d lifecycle hooks",
    ),
    flag(
        None,
        "fetch-jobs",
        Some(" <N>"),
        ValueKind::Num,
        EXEC,
        Adv,
        "Concurrent downloads [default: 8]",
    ),
    flag(
        None,
        "per-host",
        Some(" <M>"),
        ValueKind::Num,
        EXEC | FETCH | FETCH_OWNED,
        Adv,
        "Concurrent downloads per host [default: 4]",
    ),
    flag(
        Some('l'),
        "load-average",
        Some(" <F>"),
        ValueKind::Float,
        EXEC,
        Adv,
        "Pause new builds above 1-min load average",
    ),
    opt_yn(
        None,
        "keep-going",
        EXEC | PRUNE,
        Adv,
        "Continue independent branches on failure",
    ),
    flag(
        None,
        "merge",
        Some("=<native|portage>"),
        ValueKind::Choices(MERGE_VALUES),
        EXEC | PRUNE,
        Adv,
        "Merge backend [default: native]",
    ),
    bare(
        None,
        "ndjson",
        EXEC | PRUNE | FETCH | FETCH_OWNED,
        Adv,
        "Stream live progress events and final report as NDJSON",
    ),
    flag(
        None,
        "solver",
        Some("=<native|portage>"),
        ValueKind::Choices(SOLVER_VALUES),
        FETCH | FETCH_OWNED,
        Adv,
        "Plan solver backend [default: native]",
    ),
    bare(
        None,
        "native",
        FETCH | FETCH_OWNED,
        Adv,
        "Alias for --solver=native",
    ),
    flag(
        None,
        "plan",
        Some(" <FILE>"),
        ValueKind::File,
        FETCH | FETCH_OWNED,
        Adv,
        "Consume a FetchManifest JSON file ('-' = stdin)",
    ),
    bare(
        None,
        "emit-plan",
        FETCH | FETCH_OWNED,
        Adv,
        "Print the FetchManifest JSON and exit (no download)",
    ),
    dir_flag("distdir", FETCH | FETCH_OWNED, "Override DISTDIR directory"),
    dir_flag("pkgdir", FETCH | FETCH_OWNED, "Override PKGDIR directory"),
    bare(
        None,
        "ignore-default-opts",
        ALL_OUTPUT | CONFIG,
        Adv,
        "Ignore EMERGE_DEFAULT_OPTS from make.conf / env",
    ),
    dir_flag(
        "config-root",
        ALL_OUTPUT | CONFIG,
        "Alternate PORTAGE_CONFIGROOT directory",
    ),
    dir_flag(
        "root",
        ALL_OUTPUT | CONFIG,
        "Alternate target ROOT (VDB + world)",
    ),
    flag(
        None,
        "repo-override",
        Some(" <NAME>=<PATH>"),
        ValueKind::RepoOverride,
        SOLVER | FETCH_OWNED | QUERY | SYNC | USE | DOCTOR,
        Adv,
        "Override repository path (repeatable)",
    ),
    // --- Universal ---
    bare(Some('h'), "help", COMMON, Com, "Print help"),
    bare(Some('V'), "version", COMMON, Com, "Print version"),
];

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
