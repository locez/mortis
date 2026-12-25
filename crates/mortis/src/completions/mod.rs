//! Fast dynamic shell completion engine (`mortis __complete <shell> [words...]`)
//! and completion script generator (`mortis completions <fish|zsh|bash>`).
//!
//! Designed to complete in milliseconds without loading `md5-cache`: inspects
//! `repos.conf`, `/etc/portage/sets/`, `/var/db/pkg` (for `prune` and
//! `[installed]` tags), and parallel shallow `fs::read_dir` listings with
//! 5-tier fuzzy package-name ranking.

mod atoms;
mod spec;

pub(crate) use atoms::{split_atom_op, split_pf};

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::args::{Shell, has_depclean_flag_str, has_search_flag_str, has_standalone_deselect_str};
use crate::flag_spec::{
    self, BOOL_YN_VALUES, COMPLETIONS, DESELECT, FETCH, FLAGS, PRUNE, RESOLVE, SEARCH,
    SHELL_VALUES, SHOW, SUBCOMMANDS, UPGRADE, ValueKind, WEAVE, WHY,
};

/// Built-in Gentoo package sets.
const BUILTIN_SETS: &[(&str, &str)] = &[
    ("@installed", "All installed packages"),
    ("@preserved-rebuild", "Packages linking preserved libraries"),
    ("@profile", "Profile system/default packages"),
    (
        "@selected",
        "User-selected packages (/var/lib/portage/world)",
    ),
    ("@system", "Base system packages"),
    ("@world", "Selected packages + system + profile"),
];

/// Single completion candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) value: String,
    pub(crate) desc: String,
}

impl Candidate {
    pub(super) fn new(value: impl Into<String>, desc: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            desc: desc.into(),
        }
    }
}

/// Prints the completion setup script for `shell` to stdout.
pub(crate) fn print_script(shell: Shell) -> u8 {
    let mut out = io::stdout().lock();
    let _ = write!(out, "{}", script(shell));
    0
}

/// Returns the completion script for `shell`.
pub(crate) fn script(shell: Shell) -> &'static str {
    match shell {
        Shell::Fish => FISH_SCRIPT,
        Shell::Zsh => ZSH_SCRIPT,
        Shell::Bash => BASH_SCRIPT,
    }
}

/// Runs hidden `mortis __complete <shell> [words...]` and prints candidates.
pub(crate) fn run_complete(shell: Shell, words: &[String]) -> u8 {
    let env_cr = std::env::var_os("PORTAGE_CONFIGROOT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let env_root = std::env::var_os("ROOT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let items = complete_words(words, env_cr.as_deref(), env_root.as_deref());
    let mut out = io::stdout().lock();
    let _ = write!(out, "{}", format_candidates(shell, &items));
    0
}

/// Formats candidates according to the requesting shell's protocol.
pub(crate) fn format_candidates(shell: Shell, items: &[Candidate]) -> String {
    let mut buf = String::new();
    for item in items {
        match shell {
            Shell::Bash => {
                buf.push_str(&item.value);
                buf.push('\n');
            }
            Shell::Fish | Shell::Zsh => {
                buf.push_str(&item.value);
                if !item.desc.is_empty() {
                    buf.push('\t');
                    buf.push_str(&item.desc);
                }
                buf.push('\n');
            }
        }
    }
    buf
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    Root,
    Weave,
    Upgrade,
    Prune,
    Deselect,
    Resolve,
    Fetch,
    Search,
    Why,
    Show,
    Completions,
}

impl Context {
    const fn scope(self) -> u16 {
        match self {
            Self::Root | Self::Weave => WEAVE,
            Self::Upgrade => UPGRADE,
            Self::Prune => PRUNE,
            Self::Deselect => DESELECT,
            Self::Resolve => RESOLVE,
            Self::Fetch => FETCH,
            Self::Search => SEARCH,
            Self::Why => WHY,
            Self::Show => SHOW,
            Self::Completions => COMPLETIONS,
        }
    }
}

/// Computes completion candidates for `words` (pure over filesystem/config).
pub(crate) fn complete_words(
    words: &[String],
    env_config_root: Option<&Path>,
    env_root: Option<&Path>,
) -> Vec<Candidate> {
    let slice = match words.first().map(String::as_str) {
        Some(w) if w == "mortis" || w.ends_with("/mortis") => &words[1..],
        _ => words,
    };
    let (prev, cur) = match slice.split_last() {
        Some((last, rest)) => (rest, last.as_str()),
        None => (&[][..], ""),
    };

    let (ctx, sub_args) = detect_context(prev);
    let scope = ctx.scope();
    let (config_root, root, repo_overrides) = extract_paths(prev, env_config_root, env_root);

    // 1. Inline `--opt=val` completion (Fish/Zsh/unbroken Bash token).
    if let Some((opt, val)) = cur.split_once('=')
        && let Some(long) = opt.strip_prefix("--")
    {
        return complete_inline_value(
            ctx,
            scope,
            Some(opt),
            long,
            val,
            &config_root,
            &root,
            &repo_overrides,
        );
    }

    // 1b. Bash `COMP_WORDBREAKS` splits `--opt=val` into `[..., "--opt", "=", "val"]`.
    if prev.len() >= 2
        && prev[prev.len() - 1] == "="
        && let Some(long) = prev[prev.len() - 2].strip_prefix("--")
    {
        return complete_inline_value(
            ctx,
            scope,
            None,
            long,
            cur,
            &config_root,
            &root,
            &repo_overrides,
        );
    }

    // 2. Previous token expects a separate value.
    if let Some(last) = prev.last().map(String::as_str)
        && let Some(vals) = complete_prev_value(scope, last, cur)
    {
        return vals;
    }

    // 3. Subcommand position or `mortis completions <shell>`.
    match ctx {
        Context::Root => {
            if cur.starts_with('-') {
                return complete_flags(WEAVE | PRUNE | SEARCH, cur);
            }
            let mut subs: Vec<Candidate> = SUBCOMMANDS
                .iter()
                .filter(|s| s.name.starts_with(cur))
                .map(|s| Candidate::new(s.name, s.help))
                .collect();
            subs.sort_by(|a, b| a.value.cmp(&b.value));
            return subs;
        }
        Context::Completions => {
            if cur.starts_with('-') {
                return complete_flags(COMPLETIONS, cur);
            }
            let has_shell = sub_args.iter().any(|t| !t.starts_with('-'));
            return if has_shell {
                Vec::new()
            } else {
                filter_pairs(SHELL_VALUES, cur)
            };
        }
        Context::Weave
        | Context::Upgrade
        | Context::Prune
        | Context::Deselect
        | Context::Resolve
        | Context::Fetch
        | Context::Search
        | Context::Why
        | Context::Show => {}
    }

    // 4. Flag completion when current token starts with `-`.
    //    Top-level emerge shorthand (`mortis -a --des<TAB>`) offers prune/deselect/search flags too.
    if cur.starts_with('-') {
        let flag_scope =
            if ctx == Context::Weave && prev.first().is_some_and(|s| s.starts_with('-')) {
                WEAVE | PRUNE | SEARCH
            } else {
                scope
            };
        return complete_flags(flag_scope, cur);
    }

    // 5. Gentoo `@sets` completion (not for `--deselect`, `why`, `show`, `search`).
    if cur.starts_with('@')
        && !matches!(
            ctx,
            Context::Deselect | Context::Why | Context::Show | Context::Search
        )
    {
        return complete_sets(&config_root, cur);
    }

    // 6. `@world` for `--deselect`, VDB-only for `prune`/`why`/`search --installed`,
    //    installed-prioritized repo atoms for `upgrade`/`show`, repo atoms otherwise.
    match ctx {
        Context::Deselect => spec::complete_world_atoms(&root, cur),
        Context::Prune | Context::Why => atoms::complete_vdb_atoms(&root, cur),
        Context::Search if sub_args.iter().any(|a| a == "--installed") => {
            atoms::complete_vdb_atoms(&root, cur)
        }
        Context::Upgrade | Context::Show => {
            atoms::complete_repo_atoms(&config_root, &root, &repo_overrides, cur, true)
        }
        _ => atoms::complete_repo_atoms(&config_root, &root, &repo_overrides, cur, false),
    }
}

fn detect_context(prev: &[String]) -> (Context, &[String]) {
    let Some(first) = prev.first().map(String::as_str) else {
        return (Context::Root, prev);
    };
    match first {
        "upgrade" => (Context::Upgrade, &prev[1..]),
        "weave" => (Context::Weave, &prev[1..]),
        "prune" => (Context::Prune, &prev[1..]),
        "resolve" => (Context::Resolve, &prev[1..]),
        "fetch" => (Context::Fetch, &prev[1..]),
        "search" => (Context::Search, &prev[1..]),
        "why" => (Context::Why, &prev[1..]),
        "show" => (Context::Show, &prev[1..]),
        "completions" => (Context::Completions, &prev[1..]),
        s if s.starts_with('-') => {
            if has_depclean_flag_str(prev) {
                (Context::Prune, prev)
            } else if has_standalone_deselect_str(prev) {
                (Context::Deselect, prev)
            } else if has_search_flag_str(prev) {
                (Context::Search, prev)
            } else {
                (Context::Weave, prev)
            }
        }
        _ => (Context::Root, prev),
    }
}

fn extract_paths(
    prev: &[String],
    env_config_root: Option<&Path>,
    env_root: Option<&Path>,
) -> (PathBuf, PathBuf, Vec<(String, PathBuf)>) {
    let mut config_root = env_config_root.map(Path::to_path_buf);
    let mut root = env_root.map(Path::to_path_buf);
    let mut overrides = Vec::new();
    let mut i = 0;
    while i < prev.len() {
        let tok = prev[i].as_str();
        if let Some(val) = tok.strip_prefix("--config-root=") {
            if !val.is_empty() {
                config_root = Some(PathBuf::from(val));
            }
        } else if tok == "--config-root" {
            read_flag_path(prev, &mut i, &mut config_root);
        } else if let Some(val) = tok.strip_prefix("--root=") {
            if !val.is_empty() {
                root = Some(PathBuf::from(val));
            }
        } else if tok == "--root" {
            read_flag_path(prev, &mut i, &mut root);
        } else if let Some(val) = tok.strip_prefix("--repo-override=") {
            push_repo_override(val, &mut overrides);
        } else if tok == "--repo-override"
            && let Some(next) = prev.get(i + 1)
        {
            push_repo_override(next, &mut overrides);
            i += 1;
        }
        i += 1;
    }
    (
        config_root.unwrap_or_else(|| PathBuf::from("/")),
        root.unwrap_or_else(|| PathBuf::from("/")),
        overrides,
    )
}

fn read_flag_path(prev: &[String], i: &mut usize, slot: &mut Option<PathBuf>) {
    if prev.get(*i + 1).map(String::as_str) == Some("=") {
        if let Some(val) = prev.get(*i + 2) {
            *slot = Some(PathBuf::from(val));
            *i += 2;
        }
    } else if let Some(next) = prev.get(*i + 1) {
        *slot = Some(PathBuf::from(next));
        *i += 1;
    }
}

fn push_repo_override(raw: &str, out: &mut Vec<(String, PathBuf)>) {
    if let Some((name, path)) = raw.split_once('=')
        && !name.is_empty()
        && !path.is_empty()
    {
        out.push((name.to_owned(), PathBuf::from(path)));
    }
}

#[allow(clippy::too_many_arguments)]
fn complete_inline_value(
    ctx: Context,
    scope: u16,
    prefix_opt: Option<&str>,
    long: &str,
    val: &str,
    config_root: &Path,
    root: &Path,
    overrides: &[(String, PathBuf)],
) -> Vec<Candidate> {
    let Some(spec) = flag_spec::find_long(scope, long) else {
        return Vec::new();
    };
    if spec.value_kind == ValueKind::Atom {
        let items = if ctx == Context::Prune {
            atoms::complete_vdb_atoms(root, val)
        } else {
            atoms::complete_repo_atoms(config_root, root, overrides, val, false)
        };
        return match prefix_opt {
            Some(opt) => items
                .into_iter()
                .map(|c| Candidate::new(format!("{opt}={}", c.value), c.desc))
                .collect(),
            None => items,
        };
    }
    let choices: &[(&str, &str)] = match spec.value_kind {
        ValueKind::Choices(choices) => choices,
        ValueKind::BoolYn | ValueKind::OptBoolYn => BOOL_YN_VALUES,
        // Path / numeric / custom-value options defer to native shell completion.
        ValueKind::None
        | ValueKind::Dir
        | ValueKind::File
        | ValueKind::Num
        | ValueKind::OptNum
        | ValueKind::Float
        | ValueKind::RepoOverride
        | ValueKind::Atom => return Vec::new(),
    };
    choices
        .iter()
        .filter(|(c, _)| c.starts_with(val))
        .map(|(c, desc)| match prefix_opt {
            Some(opt) => Candidate::new(format!("{opt}={c}"), *desc),
            None => Candidate::new(*c, *desc),
        })
        .collect()
}

fn complete_prev_value(scope: u16, prev: &str, cur: &str) -> Option<Vec<Candidate>> {
    let spec = flag_spec::find_token(scope, prev)?;
    match spec.value_kind {
        ValueKind::Choices(choices) => Some(filter_pairs(choices, cur)),
        ValueKind::BoolYn => Some(filter_pairs(BOOL_YN_VALUES, cur)),
        ValueKind::Dir
        | ValueKind::File
        | ValueKind::Num
        | ValueKind::Float
        | ValueKind::RepoOverride => Some(Vec::new()),
        // `Atom` and optional values fall through so positional targets still complete.
        ValueKind::None | ValueKind::OptBoolYn | ValueKind::OptNum | ValueKind::Atom => None,
    }
}

fn complete_flags(scope: u16, cur: &str) -> Vec<Candidate> {
    let mut map: BTreeMap<String, &'static str> = BTreeMap::new();
    for spec in FLAGS.iter().filter(|f| (f.scopes & scope) != 0) {
        if let Some(sh) = spec.short {
            map.insert(format!("-{sh}"), spec.help);
        }
        let long = if matches!(spec.value_kind, ValueKind::BoolYn | ValueKind::Choices(_)) {
            format!("--{}=", spec.long)
        } else {
            format!("--{}", spec.long)
        };
        map.insert(long, spec.help);
    }
    map.into_iter()
        .filter(|(flag, _)| flag.starts_with(cur))
        .map(|(flag, desc)| Candidate::new(flag, desc))
        .collect()
}

fn filter_pairs(pairs: &[(&str, &str)], prefix: &str) -> Vec<Candidate> {
    pairs
        .iter()
        .filter(|(val, _)| val.starts_with(prefix))
        .map(|(val, desc)| Candidate::new(*val, *desc))
        .collect()
}

fn complete_sets(config_root: &Path, cur: &str) -> Vec<Candidate> {
    let mut sets: BTreeMap<String, String> = BUILTIN_SETS
        .iter()
        .map(|(k, d)| ((*k).to_owned(), (*d).to_owned()))
        .collect();
    let sets_dir = config_root.join("etc/portage/sets");
    if let Ok(entries) = fs::read_dir(&sets_dir) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.is_empty() || name.starts_with('.') {
                continue;
            }
            sets.entry(format!("@{name}"))
                .or_insert_with(|| "Custom Portage set".to_owned());
        }
    }
    sets.into_iter()
        .filter(|(name, _)| name.starts_with(cur))
        .map(|(name, desc)| Candidate::new(name, desc))
        .collect()
}

const FISH_SCRIPT: &str = include_str!("mortis.fish");
const ZSH_SCRIPT: &str = include_str!("mortis.zsh");
const BASH_SCRIPT: &str = include_str!("mortis.bash");

#[cfg(test)]
mod tests;
