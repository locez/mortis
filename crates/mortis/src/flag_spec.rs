//! Single source of truth for `mortis` CLI metadata: subcommands, flags,
//! value kinds, generated top-level & per-subcommand `--help`, and shared
//! metadata consumed by `args.rs` and `completions.rs`.

#[path = "flag_help.rs"]
mod help;

#[cfg(test)]
pub(crate) use help::render_help;
pub(crate) use help::render_help_with;

/// Scope bitmask constants describing which subcommands accept a flag.
pub(crate) const RESOLVE: u16 = 1 << 0;
pub(crate) const WEAVE: u16 = 1 << 1;
pub(crate) const UPGRADE: u16 = 1 << 2;
pub(crate) const FETCH: u16 = 1 << 3;
pub(crate) const COMPLETIONS: u16 = 1 << 4;
/// Flag parsed directly by `parse_fetch` before handing off to the solver.
pub(crate) const FETCH_OWNED: u16 = 1 << 5;
pub(crate) const PRUNE: u16 = 1 << 6;
pub(crate) const DESELECT: u16 = 1 << 7;
pub(crate) const SEARCH: u16 = 1 << 8;
pub(crate) const WHY: u16 = 1 << 9;
pub(crate) const SHOW: u16 = 1 << 10;
pub(crate) const SYNC: u16 = 1 << 11;

pub(crate) const QUERY: u16 = SEARCH | WHY | SHOW;
pub(crate) const SOLVER: u16 = RESOLVE | WEAVE | UPGRADE | FETCH;
pub(crate) const EXEC: u16 = WEAVE | UPGRADE;
pub(crate) const ALL_OUTPUT: u16 = SOLVER | FETCH_OWNED | PRUNE | DESELECT | QUERY | SYNC;
pub(crate) const COMMON: u16 = ALL_OUTPUT | COMPLETIONS;

/// Help output topic (`None` = top-level `mortis --help`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HelpTopic {
    /// `mortis upgrade --help`
    Upgrade,
    /// `mortis weave --help`
    Weave,
    /// `mortis prune --help`
    Prune,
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
    /// `mortis show --help`
    Show,
    /// `mortis completions --help`
    Completions,
}

impl HelpTopic {
    /// Bitmask scope for this subcommand.
    pub(crate) const fn scope(self) -> u16 {
        match self {
            Self::Upgrade => UPGRADE,
            Self::Weave => WEAVE,
            Self::Prune => PRUNE,
            Self::Deselect => DESELECT,
            Self::Resolve => RESOLVE,
            Self::Fetch => FETCH,
            Self::Sync => SYNC,
            Self::Search => SEARCH,
            Self::Why => WHY,
            Self::Show => SHOW,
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
    /// Positive integer (`>= 1`).
    Num,
    /// Optional positive integer (`-j [N]` / `--jobs[=N]`, omitted = CPU count).
    OptNum,
    /// Positive finite float.
    Float,
    /// `<name>=<path>` repository override.
    RepoOverride,
    /// Package atom or bare package name (`--exclude <ATOM>`).
    Atom,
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
    pub(crate) scopes: u16,
    /// Per-subcommand help prominence (`Common` vs `Advanced / Plumbing`).
    pub(crate) tier: FlagTier,
    /// One-line description.
    pub(crate) help: &'static str,
}

/// All public subcommands (order preserved in top-level `--help`).
pub(crate) const SUBCOMMANDS: &[SubcommandSpec] = &[
    SubcommandSpec {
        name: "upgrade",
        topic: HelpTopic::Upgrade,
        usage: "upgrade [OPTIONS] [targets...]",
        help: "Shorthand for `weave -uDN` (default target: @world)",
    },
    SubcommandSpec {
        name: "weave",
        topic: HelpTopic::Weave,
        usage: "weave [OPTIONS] <targets...>",
        help: "Resolve, prefetch, parallel-build, and serially merge",
    },
    SubcommandSpec {
        name: "prune",
        topic: HelpTopic::Prune,
        usage: "prune [OPTIONS] [targets...]",
        help: "Safely remove unused packages (-c/--depclean)",
    },
    SubcommandSpec {
        name: "resolve",
        topic: HelpTopic::Resolve,
        usage: "resolve [OPTIONS] <targets...>",
        help: "Resolve dependencies natively (read-only plan)",
    },
    SubcommandSpec {
        name: "fetch",
        topic: HelpTopic::Fetch,
        usage: "fetch [OPTIONS] <targets...>",
        help: "Concurrently prefetch distfiles and remote binpkgs",
    },
    SubcommandSpec {
        name: "sync",
        topic: HelpTopic::Sync,
        usage: "sync [OPTIONS] [repos...]",
        help: "Synchronize configured ebuild repositories in parallel",
    },
    SubcommandSpec {
        name: "search",
        topic: HelpTopic::Search,
        usage: "search [OPTIONS] <query...>",
        help: "Search packages by name and description (-s/-S)",
    },
    SubcommandSpec {
        name: "why",
        topic: HelpTopic::Why,
        usage: "why [OPTIONS] <pkg>",
        help: "Trace reverse dependencies keeping an installed package",
    },
    SubcommandSpec {
        name: "show",
        topic: HelpTopic::Show,
        usage: "show [OPTIONS] <pkg>",
        help: "Show versions, slots, binpkgs, and effective USE flags",
    },
    SubcommandSpec {
        name: "completions",
        topic: HelpTopic::Completions,
        usage: "completions <fish|zsh|bash>",
        help: "Print shell completion script for fish, zsh, or bash",
    },
];

/// Supported values for `mortis completions <shell>`.
pub(crate) const SHELL_VALUES: &[(&str, &str)] = &[
    ("bash", "GNU Bash completion script"),
    ("fish", "Fish shell completion script"),
    ("zsh", "Zsh completion script (#compdef)"),
];

/// Supported values for `--solver`.
pub(crate) const SOLVER_VALUES: &[(&str, &str)] = &[
    ("native", "Pure-Rust resolvo solver (default)"),
    ("portage", "Embedded Portage Python API probe"),
];

/// Supported values for `--merge`.
pub(crate) const MERGE_VALUES: &[(&str, &str)] = &[
    ("native", "Pure-Rust mortis-merge engine (default)"),
    ("portage", "Persistent Portage Python daemon"),
];

/// Supported values for `--color`.
pub(crate) const COLOR_VALUES: &[(&str, &str)] = &[
    ("auto", "Enable color on TTY (default)"),
    ("y", "Always enable ANSI colors"),
    ("n", "Disable ANSI colors"),
    ("always", "Always enable ANSI colors"),
    ("never", "Disable ANSI colors"),
];

/// Supported values for `ValueKind::BoolYn` / `OptBoolYn`.
pub(crate) const BOOL_YN_VALUES: &[(&str, &str)] = &[("y", "Enable"), ("n", "Disable")];

/// Supported values for `--autounmask-continue[=y|n|auto]`.
pub(crate) const AUTOUNMASK_CONTINUE_VALUES: &[(&str, &str)] = &[
    ("y", "Continue after writing config changes"),
    ("n", "Stop after writing config changes"),
    (
        "auto",
        "Continue when --ask is active, stop otherwise (default)",
    ),
];

/// Canonical flag table (single source of truth for help, args, and completions).
pub(crate) const FLAGS: &[FlagSpec] = &[
    // --- Common solver & execution options ---
    FlagSpec {
        short: Some('p'),
        long: "pretend",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER | FETCH_OWNED | PRUNE | DESELECT | SYNC,
        tier: FlagTier::Common,
        help: "Preview only (weave: clean plan; prune/fetch/sync/deselect: dry-run)",
    },
    FlagSpec {
        short: None,
        long: "sync",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: UPGRADE,
        tier: FlagTier::Common,
        help: "Sync repositories before resolving and upgrading",
    },
    FlagSpec {
        short: None,
        long: "autounmask-write",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: EXEC,
        tier: FlagTier::Common,
        help: "Write Portage config fixes on fixable conflicts [default: n]",
    },
    FlagSpec {
        short: None,
        long: "autounmask-continue",
        value_hint: Some("[=y|n|auto]"),
        value_kind: ValueKind::OptChoices(AUTOUNMASK_CONTINUE_VALUES),
        scopes: EXEC,
        tier: FlagTier::Common,
        help: "Continue after --autounmask-write [default: auto (y with --ask, else n)]",
    },
    FlagSpec {
        short: Some('a'),
        long: "ask",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: EXEC | PRUNE | DESELECT,
        tier: FlagTier::Common,
        help: "Show preview and prompt before merging/unmerging",
    },
    FlagSpec {
        short: Some('y'),
        long: "yes",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: EXEC | PRUNE | DESELECT,
        tier: FlagTier::Common,
        help: "Skip confirmation prompt (overrides EMERGE_DEFAULT_OPTS --ask)",
    },
    FlagSpec {
        short: Some('u'),
        long: "update",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        tier: FlagTier::Common,
        help: "Update packages to best available versions",
    },
    FlagSpec {
        short: Some('D'),
        long: "deep",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        tier: FlagTier::Common,
        help: "Traverse entire dependency tree",
    },
    FlagSpec {
        short: Some('N'),
        long: "newuse",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        tier: FlagTier::Common,
        help: "Rebuild packages whose USE flags changed",
    },
    FlagSpec {
        short: Some('U'),
        long: "changed-use",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        tier: FlagTier::Common,
        help: "Rebuild on effective USE flag changes only",
    },
    FlagSpec {
        short: Some('k'),
        long: "usepkg",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        tier: FlagTier::Common,
        help: "Prefer local binary packages",
    },
    FlagSpec {
        short: Some('g'),
        long: "getbinpkg",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        tier: FlagTier::Common,
        help: "Fetch remote binary packages from binhosts",
    },
    FlagSpec {
        short: Some('K'),
        long: "usepkgonly",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        tier: FlagTier::Common,
        help: "Use binary packages only",
    },
    FlagSpec {
        short: Some('G'),
        long: "getbinpkgonly",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        tier: FlagTier::Common,
        help: "Fetch and use remote binary packages only",
    },
    FlagSpec {
        short: Some('1'),
        long: "oneshot",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        tier: FlagTier::Common,
        help: "Do not add targets to @selected",
    },
    FlagSpec {
        short: Some('j'),
        long: "jobs",
        value_hint: Some("[=N]"),
        value_kind: ValueKind::OptNum,
        scopes: EXEC,
        tier: FlagTier::Common,
        help: "Concurrent source builds [bare: CPUs; default: EMERGE_DEFAULT_OPTS or 1]",
    },
    FlagSpec {
        short: Some('j'),
        long: "jobs",
        value_hint: Some("[=N]"),
        value_kind: ValueKind::OptNum,
        scopes: FETCH | FETCH_OWNED,
        tier: FlagTier::Common,
        help: "Concurrent downloads [bare: CPUs; default: 8]",
    },
    FlagSpec {
        short: Some('j'),
        long: "jobs",
        value_hint: Some("[=N]"),
        value_kind: ValueKind::OptNum,
        scopes: SYNC,
        tier: FlagTier::Common,
        help: "Concurrent repository syncs [bare: CPUs; default: 4]",
    },
    // --- Prune common options ---
    FlagSpec {
        short: Some('c'),
        long: "depclean",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: PRUNE,
        tier: FlagTier::Common,
        help: "Safe depclean mode (top-level shorthand: -pc / -ac)",
    },
    FlagSpec {
        short: None,
        long: "deselect",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: PRUNE | DESELECT,
        tier: FlagTier::Common,
        help: "Remove targeted atoms from @world (standalone: mortis --deselect <pkgs>)",
    },
    FlagSpec {
        short: None,
        long: "exclude",
        value_hint: Some(" <ATOM>"),
        value_kind: ValueKind::Atom,
        scopes: PRUNE,
        tier: FlagTier::Common,
        help: "Protect matching package from removal (repeatable)",
    },
    // --- Search common options ---
    FlagSpec {
        short: Some('s'),
        long: "search",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SEARCH,
        tier: FlagTier::Common,
        help: "Match package names only (emerge -s shorthand)",
    },
    FlagSpec {
        short: Some('S'),
        long: "searchdesc",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SEARCH,
        tier: FlagTier::Common,
        help: "Match package names and descriptions (emerge -S shorthand)",
    },
    FlagSpec {
        short: None,
        long: "installed",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SEARCH,
        tier: FlagTier::Common,
        help: "Search installed VDB packages only",
    },
    // --- Shared display / output options ---
    FlagSpec {
        short: Some('v'),
        long: "verbose",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: ALL_OUTPUT,
        tier: FlagTier::Common,
        help: "Verbose output (full USE flags, detailed chains)",
    },
    FlagSpec {
        short: Some('q'),
        long: "quiet",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: ALL_OUTPUT,
        tier: FlagTier::Common,
        help: "Quiet/compact output",
    },
    FlagSpec {
        short: None,
        long: "color",
        value_hint: Some("=y|n|auto"),
        value_kind: ValueKind::Choices(COLOR_VALUES),
        scopes: ALL_OUTPUT,
        tier: FlagTier::Common,
        help: "Color output (auto, y/always, n/never) [inherits EMERGE_DEFAULT_OPTS]",
    },
    FlagSpec {
        short: None,
        long: "json",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: ALL_OUTPUT,
        tier: FlagTier::Common,
        help: "Print structured JSON output on stdout",
    },
    // --- Advanced / Plumbing options ---
    FlagSpec {
        short: Some('e'),
        long: "emptytree",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        tier: FlagTier::Advanced,
        help: "Assume no packages are installed",
    },
    FlagSpec {
        short: Some('n'),
        long: "noreplace",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        tier: FlagTier::Advanced,
        help: "Skip already-installed targets",
    },
    FlagSpec {
        short: None,
        long: "changed-slot",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        tier: FlagTier::Advanced,
        help: "Rebuild on slot/subslot changes",
    },
    FlagSpec {
        short: None,
        long: "with-bdeps",
        value_hint: Some("=y|n"),
        value_kind: ValueKind::BoolYn,
        scopes: SOLVER | PRUNE,
        tier: FlagTier::Advanced,
        help: "Include build-time dependencies for installed pkgs",
    },
    FlagSpec {
        short: None,
        long: "binpkg-respect-use",
        value_hint: Some("=y|n"),
        value_kind: ValueKind::BoolYn,
        scopes: SOLVER,
        tier: FlagTier::Advanced,
        help: "Require binpkg USE flags to match",
    },
    FlagSpec {
        short: None,
        long: "rebuilt-binaries",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        tier: FlagTier::Advanced,
        help: "Replace installed pkgs with rebuilt binpkgs [default: auto on -uDK/-uDG]",
    },
    FlagSpec {
        short: None,
        long: "binpkg-changed-deps",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        tier: FlagTier::Advanced,
        help: "Ignore binpkgs whose deps differ from live ebuilds [default: auto unless -K/-G]",
    },
    FlagSpec {
        short: None,
        long: "dynamic-deps",
        value_hint: Some("=y|n"),
        value_kind: ValueKind::BoolYn,
        scopes: PRUNE,
        tier: FlagTier::Advanced,
        help: "Use live repo deps for installed pkgs [default: y]",
    },
    FlagSpec {
        short: None,
        long: "dynamic-deps",
        value_hint: Some("=y|n"),
        value_kind: ValueKind::BoolYn,
        scopes: SOLVER,
        tier: FlagTier::Advanced,
        help: "Use live repo deps for installed pkgs [default: n]",
    },
    FlagSpec {
        short: None,
        long: "dry-run",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: EXEC | PRUNE | DESELECT,
        tier: FlagTier::Advanced,
        help: "Plan execution / removal barrier schedule only",
    },
    FlagSpec {
        short: None,
        long: "dry-run",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: FETCH | FETCH_OWNED,
        tier: FlagTier::Common,
        help: "Report what would be fetched, download nothing",
    },
    FlagSpec {
        short: None,
        long: "dry-run",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SYNC,
        tier: FlagTier::Common,
        help: "Report planned sync actions without modifying repositories",
    },
    FlagSpec {
        short: None,
        long: "autounmask-license",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: EXEC,
        tier: FlagTier::Advanced,
        help: "Allow license changes during --autounmask-write [default: y]",
    },
    FlagSpec {
        short: None,
        long: "no-hooks",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER | FETCH_OWNED | PRUNE | DESELECT,
        tier: FlagTier::Advanced,
        help: "Disable /etc/mortis/hooks.d lifecycle hooks",
    },
    FlagSpec {
        short: None,
        long: "fetch-jobs",
        value_hint: Some(" <N>"),
        value_kind: ValueKind::Num,
        scopes: EXEC,
        tier: FlagTier::Advanced,
        help: "Concurrent downloads [default: 8]",
    },
    FlagSpec {
        short: None,
        long: "per-host",
        value_hint: Some(" <M>"),
        value_kind: ValueKind::Num,
        scopes: EXEC | FETCH | FETCH_OWNED,
        tier: FlagTier::Advanced,
        help: "Concurrent downloads per host [default: 4]",
    },
    FlagSpec {
        short: Some('l'),
        long: "load-average",
        value_hint: Some(" <F>"),
        value_kind: ValueKind::Float,
        scopes: EXEC,
        tier: FlagTier::Advanced,
        help: "Pause new builds above 1-min load average",
    },
    FlagSpec {
        short: None,
        long: "keep-going",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: EXEC | PRUNE,
        tier: FlagTier::Advanced,
        help: "Continue independent branches on failure",
    },
    FlagSpec {
        short: None,
        long: "merge",
        value_hint: Some("=<native|portage>"),
        value_kind: ValueKind::Choices(MERGE_VALUES),
        scopes: EXEC | PRUNE,
        tier: FlagTier::Advanced,
        help: "Merge backend [default: native]",
    },
    FlagSpec {
        short: None,
        long: "ndjson",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: EXEC | PRUNE | FETCH | FETCH_OWNED,
        tier: FlagTier::Advanced,
        help: "Stream live progress events and final report as NDJSON",
    },
    FlagSpec {
        short: None,
        long: "solver",
        value_hint: Some("=<native|portage>"),
        value_kind: ValueKind::Choices(SOLVER_VALUES),
        scopes: FETCH | FETCH_OWNED,
        tier: FlagTier::Advanced,
        help: "Plan solver backend [default: native]",
    },
    FlagSpec {
        short: None,
        long: "native",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: FETCH | FETCH_OWNED,
        tier: FlagTier::Advanced,
        help: "Alias for --solver=native",
    },
    FlagSpec {
        short: None,
        long: "plan",
        value_hint: Some(" <FILE>"),
        value_kind: ValueKind::File,
        scopes: FETCH | FETCH_OWNED,
        tier: FlagTier::Advanced,
        help: "Consume a FetchManifest JSON file ('-' = stdin)",
    },
    FlagSpec {
        short: None,
        long: "emit-plan",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: FETCH | FETCH_OWNED,
        tier: FlagTier::Advanced,
        help: "Print the FetchManifest JSON and exit (no download)",
    },
    FlagSpec {
        short: None,
        long: "distdir",
        value_hint: Some(" <DIR>"),
        value_kind: ValueKind::Dir,
        scopes: FETCH | FETCH_OWNED,
        tier: FlagTier::Advanced,
        help: "Override DISTDIR directory",
    },
    FlagSpec {
        short: None,
        long: "pkgdir",
        value_hint: Some(" <DIR>"),
        value_kind: ValueKind::Dir,
        scopes: FETCH | FETCH_OWNED,
        tier: FlagTier::Advanced,
        help: "Override PKGDIR directory",
    },
    FlagSpec {
        short: None,
        long: "ignore-default-opts",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: ALL_OUTPUT,
        tier: FlagTier::Advanced,
        help: "Ignore EMERGE_DEFAULT_OPTS from make.conf / env",
    },
    FlagSpec {
        short: None,
        long: "config-root",
        value_hint: Some(" <DIR>"),
        value_kind: ValueKind::Dir,
        scopes: ALL_OUTPUT,
        tier: FlagTier::Advanced,
        help: "Alternate PORTAGE_CONFIGROOT directory",
    },
    FlagSpec {
        short: None,
        long: "root",
        value_hint: Some(" <DIR>"),
        value_kind: ValueKind::Dir,
        scopes: ALL_OUTPUT,
        tier: FlagTier::Advanced,
        help: "Alternate target ROOT (VDB + world)",
    },
    FlagSpec {
        short: None,
        long: "repo-override",
        value_hint: Some(" <NAME>=<PATH>"),
        value_kind: ValueKind::RepoOverride,
        scopes: SOLVER | FETCH_OWNED | SEARCH | SHOW | SYNC,
        tier: FlagTier::Advanced,
        help: "Override repository path (repeatable)",
    },
    // --- Universal ---
    FlagSpec {
        short: Some('h'),
        long: "help",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: COMMON,
        tier: FlagTier::Common,
        help: "Print help",
    },
    FlagSpec {
        short: Some('V'),
        long: "version",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: COMMON,
        tier: FlagTier::Common,
        help: "Print version",
    },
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
pub(crate) fn find_long(scope: u16, long: &str) -> Option<&'static FlagSpec> {
    FLAGS
        .iter()
        .find(|f| (f.scopes & scope) != 0 && f.long == long)
}

/// Finds a flag specification by CLI token (`--long` or `-s`), scoped to `scope`.
pub(crate) fn find_token(scope: u16, token: &str) -> Option<&'static FlagSpec> {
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
