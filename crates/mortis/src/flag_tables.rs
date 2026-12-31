//! Static subcommand and enum-choice tables shared by `flag_spec`,
//! `flag_help`, and `completions`.

use super::{HelpTopic, SubcommandSpec};

const fn sub(
    name: &'static str,
    topic: HelpTopic,
    usage: &'static str,
    help: &'static str,
) -> SubcommandSpec {
    SubcommandSpec {
        name,
        topic,
        usage,
        help,
    }
}

/// All public subcommands (order preserved in top-level `--help`).
pub(crate) const SUBCOMMANDS: &[SubcommandSpec] = &[
    sub(
        "upgrade",
        HelpTopic::Upgrade,
        "upgrade [OPTIONS] [targets...]",
        "Shorthand for `weave -uDN` (default target: @world)",
    ),
    sub(
        "weave",
        HelpTopic::Weave,
        "weave [OPTIONS] <targets...>",
        "Resolve, prefetch, parallel-build, and serially merge",
    ),
    sub(
        "config",
        HelpTopic::Config,
        "config [OPTIONS] <atom>",
        "Run an installed package's pkg_config via emerge",
    ),
    sub(
        "prune",
        HelpTopic::Prune,
        "prune [OPTIONS] [targets...]",
        "Safely remove unused packages (-c/--depclean)",
    ),
    sub(
        "resolve",
        HelpTopic::Resolve,
        "resolve [OPTIONS] <targets...>",
        "Resolve dependencies natively (read-only plan)",
    ),
    sub(
        "replay",
        HelpTopic::Replay,
        "replay [OPTIONS] <snapshot>",
        "Replay a saved ResolveSnapshot bundle offline (zero host I/O)",
    ),
    sub(
        "fetch",
        HelpTopic::Fetch,
        "fetch [OPTIONS] <targets...>",
        "Concurrently prefetch distfiles and remote binpkgs",
    ),
    sub(
        "sync",
        HelpTopic::Sync,
        "sync [OPTIONS] [repos...]",
        "Synchronize configured ebuild repositories in parallel",
    ),
    sub(
        "search",
        HelpTopic::Search,
        "search [OPTIONS] [query...]",
        "Search packages by name and description (-s/-S/-I)",
    ),
    sub(
        "why",
        HelpTopic::Why,
        "why [OPTIONS] <pkg>",
        "Trace reverse dependencies keeping an installed package",
    ),
    sub(
        "deps",
        HelpTopic::Deps,
        "deps [OPTIONS] <pkg>",
        "Show forward dependency tree for a package",
    ),
    sub(
        "show",
        HelpTopic::Show,
        "show [OPTIONS] <pkg>",
        "Show versions, slots, binpkgs, and effective USE flags",
    ),
    sub(
        "files",
        HelpTopic::Files,
        "files [OPTIONS] <pkg>",
        "List files owned by an installed package",
    ),
    sub(
        "belongs",
        HelpTopic::Belongs,
        "belongs [OPTIONS] <path...>",
        "Find which installed package owns a file",
    ),
    sub(
        "use",
        HelpTopic::Use,
        "use [OPTIONS] <flag>",
        "Describe a USE flag from profiles/use.desc",
    ),
    sub(
        "doctor",
        HelpTopic::Doctor,
        "doctor [OPTIONS]",
        "Audit obsolete package.* rules, orphans, preserved libs, and configs",
    ),
    sub(
        "completions",
        HelpTopic::Completions,
        "completions <fish|zsh|bash>",
        "Print shell completion script for fish, zsh, or bash",
    ),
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
