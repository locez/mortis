//! Canonical CLI flag table (`FLAGS`) shared by `flag_spec`, `flag_help`,
//! `args_solver`, `default_opts`, `resume_opts`, and dynamic shell completions.

use super::{
    ALL_OUTPUT, AUTOUNMASK_CONTINUE_VALUES, AtomListFlag, BinpkgFlag, COLOR_VALUES, COMMON, CONFIG,
    DEPS, DESELECT, DOCTOR, EXEC, FETCH, FETCH_OWNED, FieldLens, FlagSpec, FlagTier, MERGE_VALUES,
    MyoptFormat, OptBinding, PRUNE, QUERY, REPLAY, RESOLVE, ResumePolicy, SEARCH, SOLVER,
    SOLVER_VALUES, SYNC, UPGRADE, USE, ValueKind, WHY,
};

macro_rules! lens {
    ($grp:ident . $field:ident) => {
        lens!($grp.$field, $field)
    };
    ($grp:ident . $field:ident, $exp:ident) => {
        FieldLens {
            get: |r| &r.$grp.$field,
            get_mut: |r| &mut r.$grp.$field,
            exp: |e| e.$exp,
            mark: |e| e.$exp = true,
        }
    };
}

macro_rules! rb {
    ($grp:ident . $field:ident) => {
        OptBinding::ReqBool(lens!($grp.$field))
    };
}

macro_rules! rob {
    ($grp:ident . $field:ident) => {
        OptBinding::ReqOptBool(lens!($grp.$field))
    };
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
        binding: None,
        resume: ResumePolicy::Unmanaged,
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
    slot: AtomListFlag,
    lens: FieldLens<Vec<String>>,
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
    .opt(
        OptBinding::AtomList(slot, lens),
        ResumePolicy::Persist(MyoptFormat::AtomList),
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

const fn au_bool(
    long: &'static str,
    help: &'static str,
    lens: FieldLens<Option<bool>>,
) -> FlagSpec {
    opt_yn_adv(long, SOLVER, help).bind(OptBinding::ReqOptBool(lens))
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
use MyoptFormat::{AlwaysYn, Bool as MvBool, Deep as MvDeep, OptBoolPortage, OptU64, OptYn};
use OptBinding as Ob;
use ResumePolicy::{Ephemeral, Persist, RestoreOnly};

/// Canonical flag table (single source of truth for help, args, default_opts,
/// resume_opts, and shell completions).
pub(crate) const FLAGS: &[FlagSpec] = &[
    // --- Common solver & execution options ---
    bare(
        Some('p'),
        "pretend",
        SOLVER | FETCH_OWNED | PRUNE | DESELECT | SYNC,
        Com,
        "Preview only (weave: clean plan; prune/fetch/sync/deselect: dry-run)",
    )
    .opt(Ob::Pretend, Ephemeral),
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
    )
    .bind(Ob::AutounmaskWrite),
    flag(
        None,
        "autounmask-continue",
        Some("[=y|n|auto]"),
        ValueKind::OptChoices(AUTOUNMASK_CONTINUE_VALUES),
        EXEC,
        Com,
        "Continue after --autounmask-write [default: auto (y with --ask, else n)]",
    )
    .bind(Ob::AutounmaskContinue),
    opt_yn(
        Some('a'),
        "ask",
        EXEC | PRUNE | DESELECT | CONFIG,
        Com,
        "Prompt before merging, unmerging or configuring",
    )
    .opt(Ob::Ask, Ephemeral),
    bare(
        Some('y'),
        "yes",
        EXEC | PRUNE | DESELECT | CONFIG,
        Com,
        "Skip confirmation prompt (overrides EMERGE_DEFAULT_OPTS --ask)",
    )
    .bind(Ob::Yes),
    bare(
        Some('u'),
        "update",
        SOLVER,
        Com,
        "Update packages to best available versions",
    )
    .opt(rb!(upgrade.update), Persist(MvBool)),
    flag(
        Some('D'),
        "deep",
        Some("[=N]"),
        ValueKind::OptNum,
        SOLVER,
        Com,
        "Traverse entire dependency tree (or up to depth N)",
    )
    .opt(Ob::Deep, Persist(MvDeep)),
    bare(
        Some('N'),
        "newuse",
        SOLVER,
        Com,
        "Rebuild packages whose USE flags changed",
    )
    .opt(rb!(upgrade.newuse), Persist(MvBool)),
    bare(
        None,
        "newrepo",
        SOLVER,
        Adv,
        "Rebuild when the preferred repository changes",
    )
    .opt(rb!(upgrade.newrepo), Persist(MvBool)),
    bare(
        Some('U'),
        "changed-use",
        SOLVER,
        Com,
        "Rebuild on effective USE flag changes only",
    )
    .opt(rb!(upgrade.changed_use), Persist(MvBool)),
    opt_yn(
        Some('k'),
        "usepkg",
        SOLVER,
        Com,
        "Prefer local binary packages",
    )
    .opt(Ob::Binpkg(BinpkgFlag::Usepkg), Persist(MvBool)),
    opt_yn(
        Some('g'),
        "getbinpkg",
        SOLVER,
        Com,
        "Fetch remote binary packages from binhosts",
    )
    .opt(Ob::Binpkg(BinpkgFlag::Getbinpkg), Persist(MvBool)),
    opt_yn(
        Some('K'),
        "usepkgonly",
        SOLVER,
        Com,
        "Use binary packages only",
    )
    .opt(Ob::Binpkg(BinpkgFlag::Usepkgonly), Persist(MvBool)),
    opt_yn(
        Some('G'),
        "getbinpkgonly",
        SOLVER,
        Com,
        "Fetch and use remote binary packages only",
    )
    .opt(Ob::Binpkg(BinpkgFlag::Getbinpkgonly), Persist(MvBool)),
    bare(
        Some('1'),
        "oneshot",
        SOLVER,
        Com,
        "Do not add targets to @selected",
    )
    .opt(rb!(selection.oneshot), Persist(MvBool)),
    opt_yn_adv(
        "select",
        SOLVER,
        "Add targets to @selected [default: y; =n implies --oneshot]",
    )
    .opt(Ob::Select, RestoreOnly),
    opt_yn(
        Some('t'),
        "tree",
        RESOLVE | EXEC | REPLAY,
        Com,
        "Display dependency plan as an indented tree",
    )
    .opt(Ob::Tree, Ephemeral),
    bare(
        None,
        "resume",
        EXEC,
        Com,
        "Resume the last interrupted weave/upgrade from /var/cache/edb/mtimedb",
    )
    .with_resume(Ephemeral),
    bare(
        None,
        "skipfirst",
        EXEC,
        Com,
        "With --resume, skip the first remaining package and its dependents",
    )
    .with_resume(Ephemeral),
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
    )
    .bind(Ob::Jobs),
    flag(
        Some('j'),
        "jobs",
        Some("[=N]"),
        ValueKind::OptNum,
        FETCH | FETCH_OWNED,
        Com,
        "Concurrent downloads [bare: CPUs; default: 8]",
    )
    .bind(Ob::Jobs),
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
        AtomListFlag::Exclude,
        lens!(selection.exclude),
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
        ALL_OUTPUT | CONFIG | REPLAY,
        Com,
        "Verbose output (full USE flags, detailed chains)",
    )
    .opt(Ob::Verbose, Ephemeral),
    opt_yn(
        Some('q'),
        "quiet",
        ALL_OUTPUT | CONFIG | REPLAY,
        Com,
        "Quiet/compact output",
    )
    .opt(Ob::Quiet, Ephemeral),
    flag(
        None,
        "color",
        Some("=y|n|auto"),
        ValueKind::Choices(COLOR_VALUES),
        ALL_OUTPUT | CONFIG,
        Com,
        "Color output (auto, y/always, n/never) [inherits EMERGE_DEFAULT_OPTS]",
    )
    .opt(Ob::Color, Ephemeral),
    flag(
        None,
        "color",
        Some("=y|n|auto"),
        ValueKind::Choices(COLOR_VALUES),
        REPLAY,
        Com,
        "Color output (auto, y/always, n/never)",
    ),
    bare(
        None,
        "json",
        ALL_OUTPUT | REPLAY,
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
    )
    .opt(rb!(upgrade.empty_tree), Persist(MvBool)),
    bare(
        Some('n'),
        "noreplace",
        SOLVER,
        Adv,
        "Skip already-installed targets",
    )
    .opt(rb!(selection.noreplace), Persist(MvBool)),
    opt_yn_adv("changed-slot", SOLVER, "Rebuild on slot/subslot changes")
        .opt(rb!(upgrade.changed_slot), Persist(MvBool)),
    opt_yn_adv(
        "changed-deps",
        SOLVER,
        "Rebuild installed packages whose dependencies changed [default: n]",
    )
    .opt(rb!(upgrade.changed_deps), Persist(MvBool)),
    opt_yn_adv(
        "complete-graph",
        SOLVER,
        "Include reverse dependencies of updated packages in the calculation",
    )
    .opt(rob!(graph.complete_graph), Persist(OptBoolPortage)),
    opt_yn_adv(
        "selective",
        SOLVER,
        "Avoid reinstalling already-installed targets [default: auto]",
    )
    .opt(rob!(selection.selective), Persist(OptBoolPortage)),
    bool_yn(
        "with-bdeps",
        SOLVER | PRUNE,
        "Include build-time dependencies for installed pkgs",
    )
    .opt(rob!(graph.with_bdeps), Persist(OptYn)),
    bool_yn(
        "with-bdeps-auto",
        SOLVER,
        "Enable automatic --with-bdeps under --deep [default: y]",
    )
    .opt(rob!(graph.with_bdeps_auto), Persist(OptYn)),
    opt_yn_adv(
        "rebuild-if-new-slot",
        SOLVER,
        "Rebuild := consumers onto newly available higher slots [default: y]",
    )
    .opt(rob!(upgrade.rebuild_if_new_slot), Persist(OptYn)),
    opt_yn_adv(
        "ignore-built-slot-operator-deps",
        SOLVER,
        "Ignore built := slot-operator deps on VDB/binpkgs [default: n]",
    )
    .opt(rb!(upgrade.ignore_built_slot_operator_deps), Persist(MvBool)),
    bool_yn(
        "binpkg-respect-use",
        SOLVER,
        "Require binpkg USE flags to match",
    )
    .opt(rob!(binpkg.binpkg_respect_use), Persist(OptYn)),
    opt_yn_adv(
        "binpkg-respect-user-patches",
        SOLVER,
        "Require binpkg USER_PATCHES to match /etc/portage/patches [default: y]",
    )
    .opt(rob!(binpkg.binpkg_respect_user_patches), Persist(OptYn)),
    opt_yn_adv(
        "rebuilt-binaries",
        SOLVER,
        "Replace installed pkgs with rebuilt binpkgs [default: auto on -uDK/-uDG]",
    )
    .opt(rob!(binpkg.rebuilt_binaries), Persist(OptBoolPortage)),
    flag(
        None,
        "rebuilt-binaries-timestamp",
        Some("=<SECS>"),
        ValueKind::Num,
        SOLVER,
        Adv,
        "Only replace installed pkgs with binpkgs built at or after UNIX timestamp <SECS>",
    )
    .opt(Ob::RebuiltBinariesTimestamp, Persist(OptU64)),
    opt_yn_adv(
        "binpkg-changed-deps",
        SOLVER,
        "Ignore binpkgs whose deps differ from live ebuilds [default: auto unless -K/-G]",
    )
    .opt(rob!(binpkg.binpkg_changed_deps), Persist(OptYn)),
    atom_flag(
        "usepkg-exclude",
        SOLVER | FETCH_OWNED,
        Adv,
        "Ignore binary packages matching atom (repeatable)",
        AtomListFlag::UsepkgExclude,
        lens!(selection.usepkg_exclude),
    ),
    atom_flag(
        "usepkg-include",
        SOLVER | FETCH_OWNED,
        Adv,
        "Only allow binary packages matching atom (repeatable)",
        AtomListFlag::UsepkgInclude,
        lens!(selection.usepkg_include),
    ),
    atom_flag(
        "getbinpkg-exclude",
        SOLVER | FETCH_OWNED,
        Adv,
        "Ignore remote binary packages matching atom (repeatable)",
        AtomListFlag::GetbinpkgExclude,
        lens!(selection.getbinpkg_exclude),
    ),
    atom_flag(
        "getbinpkg-include",
        SOLVER | FETCH_OWNED,
        Adv,
        "Only allow remote binary packages matching atom (repeatable)",
        AtomListFlag::GetbinpkgInclude,
        lens!(selection.getbinpkg_include),
    ),
    atom_flag(
        "buildpkg-exclude",
        SOLVER,
        Adv,
        "Exclude matching atoms from proactive binary package builds (repeatable)",
        AtomListFlag::BuildpkgExclude,
        lens!(selection.buildpkg_exclude),
    ),
    opt_yn_adv(
        "usepkg-exclude-live",
        SOLVER | FETCH_OWNED,
        "Ignore binary packages with PROPERTIES=live [default: n]",
    )
    .opt(rob!(selection.usepkg_exclude_live), Persist(OptBoolPortage)),
    bool_yn(
        "dynamic-deps",
        SOLVER | PRUNE,
        "Use live repo deps for installed pkgs [default: y]",
    )
    .opt(rb!(graph.dynamic_deps), Persist(AlwaysYn)),
    bare(
        None,
        "verbose-conflicts",
        SOLVER | REPLAY,
        Adv,
        "Show full expanded conflict and skipped-update details",
    )
    .opt(rb!(graph.verbose_conflicts), Ephemeral),
    flag(
        None,
        "dump-snapshot",
        Some(" <FILE>"),
        ValueKind::File,
        RESOLVE | PRUNE,
        Adv,
        "Write a sanitized offline ResolveSnapshot bundle (.json.zst) before Phase 1",
    ),
    bare(
        None,
        "raw-paths",
        RESOLVE | PRUNE,
        Adv,
        "Retain host filesystem paths inside --dump-snapshot bundles",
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
    )
    .opt(Ob::DryRun, Ephemeral),
    bare(
        None,
        "dry-run",
        FETCH | FETCH_OWNED,
        Com,
        "Report what would be fetched, download nothing",
    )
    .bind(Ob::DryRun),
    bare(
        None,
        "dry-run",
        SYNC,
        Com,
        "Report planned sync actions without modifying repositories",
    ),
    au_bool(
        "autounmask",
        "Allow autounmask proposals (pass =n to disable all autounmasking)",
        lens!(autounmask.enabled, autounmask),
    ),
    au_bool(
        "autounmask-license",
        "Allow license changes during autounmask [default: y]",
        lens!(autounmask.allow_license, autounmask_license),
    ),
    au_bool(
        "autounmask-keep-masks",
        "Prevent package.unmask and ** missing-keyword autounmask changes",
        lens!(autounmask.keep_masks, autounmask_keep_masks),
    ),
    au_bool(
        "autounmask-keep-keywords",
        "Prevent package.accept_keywords autounmask changes",
        lens!(autounmask.keep_keywords, autounmask_keep_keywords),
    ),
    au_bool(
        "autounmask-use",
        "Allow package.use changes during autounmask [default: y]",
        lens!(autounmask.allow_use, autounmask_use),
    ),
    au_bool(
        "autounmask-backtrack",
        "Accepted for emerge compatibility (CDCL SAT needs no backtrack cutoff)",
        lens!(autounmask.backtrack, autounmask_backtrack),
    ),
    au_bool(
        "autounmask-unrestricted-atoms",
        "Emit >= atoms instead of = atoms when possible for autounmask",
        lens!(autounmask.unrestricted_atoms, autounmask_unrestricted_atoms),
    ),
    opt_yn_adv(
        "autounmask-only",
        EXEC,
        "Perform autounmask resolution/writing only without merging packages",
    )
    .bind(Ob::AutounmaskOnly),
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
    )
    .bind(Ob::LoadAverage),
    opt_yn_adv(
        "keep-going",
        EXEC | PRUNE,
        "Continue independent branches on failure",
    )
    .opt(Ob::KeepGoing, Persist(MvBool)),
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
