//! Single source of truth for `mortis` CLI metadata: subcommands, flags,
//! value kinds, generated top-level & per-subcommand `--help`, and shared
//! metadata consumed by `args.rs` and `completions.rs`.

#[path = "flag_help.rs"]
mod help;

pub(crate) use help::render_help;

/// Scope bitmask constants describing which subcommands accept a flag.
pub(crate) const RESOLVE: u8 = 1 << 0;
pub(crate) const WEAVE: u8 = 1 << 1;
pub(crate) const UPGRADE: u8 = 1 << 2;
pub(crate) const FETCH: u8 = 1 << 3;
pub(crate) const COMPLETIONS: u8 = 1 << 4;
/// Flag parsed directly by `parse_fetch` before handing off to the solver.
pub(crate) const FETCH_OWNED: u8 = 1 << 5;
pub(crate) const PRUNE: u8 = 1 << 6;
pub(crate) const DESELECT: u8 = 1 << 7;

pub(crate) const COMMON: u8 =
    RESOLVE | WEAVE | UPGRADE | FETCH | COMPLETIONS | FETCH_OWNED | PRUNE | DESELECT;
pub(crate) const SOLVER: u8 = RESOLVE | WEAVE | UPGRADE | FETCH;
pub(crate) const EXEC: u8 = WEAVE | UPGRADE;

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
    /// `mortis completions --help`
    Completions,
}

impl HelpTopic {
    /// Bitmask scope for this subcommand.
    pub(crate) const fn scope(self) -> u8 {
        match self {
            Self::Upgrade => UPGRADE,
            Self::Weave => WEAVE,
            Self::Prune => PRUNE,
            Self::Deselect => DESELECT,
            Self::Resolve => RESOLVE,
            Self::Fetch => FETCH,
            Self::Completions => COMPLETIONS,
        }
    }
}

/// Grouping section for generated `--help` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    /// Dependency solver options shared across `resolve`, `weave`, `upgrade`, `fetch`.
    Solver,
    /// Execution options for `weave`, `upgrade`, and `prune`.
    Weave,
    /// Safe depclean options for `prune` (`-c`/`--depclean`).
    Prune,
    /// Fetch-specific options for `fetch`.
    Fetch,
    /// Universal `--help` / `--version` options.
    Common,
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
    /// Fixed set of `(value, description)` choices (e.g. `--solver`, `--merge`).
    Choices(&'static [(&'static str, &'static str)]),
    /// Directory path (shell completes directories).
    Dir,
    /// File path (shell completes files).
    File,
    /// Positive integer (`>= 1`).
    Num,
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
    pub(crate) scopes: u8,
    /// Help grouping section.
    pub(crate) section: Section,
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
        help: "Resolve dependencies natively (read-only -pv plan)",
    },
    SubcommandSpec {
        name: "fetch",
        topic: HelpTopic::Fetch,
        usage: "fetch [OPTIONS] <targets...>",
        help: "Concurrently prefetch distfiles and remote binpkgs",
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

/// Supported values for `ValueKind::BoolYn` / `OptBoolYn`.
pub(crate) const BOOL_YN_VALUES: &[(&str, &str)] = &[("y", "Enable"), ("n", "Disable")];

/// Canonical flag table (single source of truth for help, args, and completions).
pub(crate) const FLAGS: &[FlagSpec] = &[
    // --- Solver options ---
    FlagSpec {
        short: Some('u'),
        long: "update",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Update packages to best available versions",
    },
    FlagSpec {
        short: Some('D'),
        long: "deep",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Traverse entire dependency tree",
    },
    FlagSpec {
        short: Some('N'),
        long: "newuse",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Rebuild packages whose USE flags changed",
    },
    FlagSpec {
        short: Some('U'),
        long: "changed-use",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Rebuild on effective USE flag changes only",
    },
    FlagSpec {
        short: Some('k'),
        long: "usepkg",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Prefer local binary packages",
    },
    FlagSpec {
        short: Some('g'),
        long: "getbinpkg",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Fetch remote binary packages from binhosts",
    },
    FlagSpec {
        short: Some('K'),
        long: "usepkgonly",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Use binary packages only",
    },
    FlagSpec {
        short: Some('G'),
        long: "getbinpkgonly",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Fetch and use remote binary packages only",
    },
    FlagSpec {
        short: Some('1'),
        long: "oneshot",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Do not add targets to @selected",
    },
    FlagSpec {
        short: Some('e'),
        long: "emptytree",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Assume no packages are installed",
    },
    FlagSpec {
        short: Some('n'),
        long: "noreplace",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Skip already-installed targets",
    },
    FlagSpec {
        short: None,
        long: "changed-slot",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Rebuild on slot/subslot changes",
    },
    FlagSpec {
        short: None,
        long: "with-bdeps",
        value_hint: Some("=y|n"),
        value_kind: ValueKind::BoolYn,
        scopes: SOLVER | PRUNE,
        section: Section::Solver,
        help: "Include build-time dependencies for installed pkgs",
    },
    FlagSpec {
        short: None,
        long: "binpkg-respect-use",
        value_hint: Some("=y|n"),
        value_kind: ValueKind::BoolYn,
        scopes: SOLVER,
        section: Section::Solver,
        help: "Require binpkg USE flags to match",
    },
    FlagSpec {
        short: None,
        long: "ignore-default-opts",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER | FETCH_OWNED | PRUNE | DESELECT,
        section: Section::Solver,
        help: "Ignore EMERGE_DEFAULT_OPTS from make.conf / env",
    },
    FlagSpec {
        short: None,
        long: "config-root",
        value_hint: Some(" <DIR>"),
        value_kind: ValueKind::Dir,
        scopes: SOLVER | FETCH_OWNED | PRUNE | DESELECT,
        section: Section::Solver,
        help: "Alternate PORTAGE_CONFIGROOT directory",
    },
    FlagSpec {
        short: None,
        long: "root",
        value_hint: Some(" <DIR>"),
        value_kind: ValueKind::Dir,
        scopes: SOLVER | FETCH_OWNED | PRUNE | DESELECT,
        section: Section::Solver,
        help: "Alternate target ROOT (VDB + world)",
    },
    FlagSpec {
        short: None,
        long: "repo-override",
        value_hint: Some(" <NAME>=<PATH>"),
        value_kind: ValueKind::RepoOverride,
        scopes: SOLVER | FETCH_OWNED,
        section: Section::Solver,
        help: "Override repository path (repeatable)",
    },
    FlagSpec {
        short: None,
        long: "json",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER | FETCH_OWNED | PRUNE | DESELECT,
        section: Section::Solver,
        help: "Print structured JSON report on stdout",
    },
    FlagSpec {
        short: Some('p'),
        long: "pretend",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER | PRUNE | DESELECT,
        section: Section::Solver,
        help: "Preview only (resolve/weave: clean -pv; prune/deselect: dry-run)",
    },
    FlagSpec {
        short: Some('v'),
        long: "verbose",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER | PRUNE | DESELECT,
        section: Section::Solver,
        help: "Verbose output (accepted for emerge compatibility)",
    },
    FlagSpec {
        short: Some('q'),
        long: "quiet",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: SOLVER | PRUNE | DESELECT,
        section: Section::Solver,
        help: "Quiet output (accepted for emerge compatibility)",
    },
    // --- Weave / Upgrade / Prune execution options ---
    FlagSpec {
        short: Some('a'),
        long: "ask",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: EXEC | PRUNE | DESELECT,
        section: Section::Weave,
        help: "Show preview and prompt before merging/unmerging",
    },
    FlagSpec {
        short: None,
        long: "dry-run",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: EXEC | PRUNE | DESELECT,
        section: Section::Weave,
        help: "Plan execution / removal schedule only",
    },
    FlagSpec {
        short: Some('j'),
        long: "jobs",
        value_hint: Some(" <N>"),
        value_kind: ValueKind::Num,
        scopes: EXEC,
        section: Section::Weave,
        help: "Concurrent source builds [default: EMERGE_DEFAULT_OPTS or 1]",
    },
    FlagSpec {
        short: None,
        long: "fetch-jobs",
        value_hint: Some(" <N>"),
        value_kind: ValueKind::Num,
        scopes: EXEC,
        section: Section::Weave,
        help: "Concurrent downloads [default: 8]",
    },
    FlagSpec {
        short: None,
        long: "per-host",
        value_hint: Some(" <M>"),
        value_kind: ValueKind::Num,
        scopes: EXEC,
        section: Section::Weave,
        help: "Concurrent downloads per host [default: 4]",
    },
    FlagSpec {
        short: Some('l'),
        long: "load-average",
        value_hint: Some(" <F>"),
        value_kind: ValueKind::Float,
        scopes: EXEC,
        section: Section::Weave,
        help: "Pause new builds above 1-min load average",
    },
    FlagSpec {
        short: None,
        long: "keep-going",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: EXEC | PRUNE,
        section: Section::Weave,
        help: "Continue independent branches on failure",
    },
    FlagSpec {
        short: None,
        long: "merge",
        value_hint: Some("=<native|portage>"),
        value_kind: ValueKind::Choices(MERGE_VALUES),
        scopes: EXEC | PRUNE | DESELECT,
        section: Section::Weave,
        help: "Merge backend [default: native]",
    },
    FlagSpec {
        short: None,
        long: "ndjson",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: EXEC | PRUNE,
        section: Section::Weave,
        help: "Stream live execution events and report as NDJSON",
    },
    // --- Prune / Depclean options ---
    FlagSpec {
        short: Some('c'),
        long: "depclean",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: PRUNE,
        section: Section::Prune,
        help: "Safe depclean mode (top-level shorthand: -pc / -ac)",
    },
    FlagSpec {
        short: None,
        long: "deselect",
        value_hint: Some("[=y|n]"),
        value_kind: ValueKind::OptBoolYn,
        scopes: PRUNE | DESELECT,
        section: Section::Prune,
        help: "Remove targeted atoms from @world (or standalone: mortis --deselect <pkgs>)",
    },
    FlagSpec {
        short: None,
        long: "dynamic-deps",
        value_hint: Some("=y|n"),
        value_kind: ValueKind::BoolYn,
        scopes: PRUNE,
        section: Section::Prune,
        help: "Use live repo deps for installed pkgs [default: y]",
    },
    FlagSpec {
        short: None,
        long: "exclude",
        value_hint: Some(" <ATOM>"),
        value_kind: ValueKind::Atom,
        scopes: PRUNE,
        section: Section::Prune,
        help: "Protect matching package from removal (repeatable)",
    },
    // --- Fetch options ---
    FlagSpec {
        short: None,
        long: "solver",
        value_hint: Some("=<native|portage>"),
        value_kind: ValueKind::Choices(SOLVER_VALUES),
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Plan solver backend [default: native]",
    },
    FlagSpec {
        short: None,
        long: "native",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Alias for --solver=native",
    },
    FlagSpec {
        short: None,
        long: "plan",
        value_hint: Some(" <FILE>"),
        value_kind: ValueKind::File,
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Consume a FetchManifest JSON file ('-' = stdin)",
    },
    FlagSpec {
        short: None,
        long: "emit-plan",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Print the FetchManifest JSON and exit (no download)",
    },
    FlagSpec {
        short: None,
        long: "dry-run",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Report what would be fetched, download nothing",
    },
    FlagSpec {
        short: Some('j'),
        long: "jobs",
        value_hint: Some(" <N>"),
        value_kind: ValueKind::Num,
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Concurrent downloads [default: 8]",
    },
    FlagSpec {
        short: None,
        long: "per-host",
        value_hint: Some(" <M>"),
        value_kind: ValueKind::Num,
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Concurrent downloads per host [default: 3]",
    },
    FlagSpec {
        short: None,
        long: "distdir",
        value_hint: Some(" <DIR>"),
        value_kind: ValueKind::Dir,
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Override DISTDIR directory",
    },
    FlagSpec {
        short: None,
        long: "pkgdir",
        value_hint: Some(" <DIR>"),
        value_kind: ValueKind::Dir,
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Override PKGDIR directory",
    },
    FlagSpec {
        short: None,
        long: "ndjson",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: FETCH | FETCH_OWNED,
        section: Section::Fetch,
        help: "Stream progress events and the report as NDJSON",
    },
    // --- Common ---
    FlagSpec {
        short: Some('h'),
        long: "help",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: COMMON,
        section: Section::Common,
        help: "Print help",
    },
    FlagSpec {
        short: Some('V'),
        long: "version",
        value_hint: None,
        value_kind: ValueKind::None,
        scopes: COMMON,
        section: Section::Common,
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
pub(crate) fn find_long(scope: u8, long: &str) -> Option<&'static FlagSpec> {
    FLAGS
        .iter()
        .find(|f| (f.scopes & scope) != 0 && f.long == long)
}

/// Finds a flag specification by CLI token (`--long` or `-s`), scoped to `scope`.
pub(crate) fn find_token(scope: u8, token: &str) -> Option<&'static FlagSpec> {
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
