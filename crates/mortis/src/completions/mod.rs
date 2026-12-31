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
pub(crate) use spec::cmp_pms_version;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::args::prune::{FlagTokenScanner, ScannedToken};
use crate::args::{
    Shell, has_depclean_flag_str, has_fetchonly_flag_str, has_standalone_deselect_str,
    has_standalone_sync_str, has_top_level_search_trigger_str,
};
use crate::flag_spec::{
    self, BELONGS, BOOL_YN_VALUES, COMPLETIONS, CONFIG, DEPS, DESELECT, DOCTOR, FETCH, FILES,
    FLAGS, PRUNE, REPLAY, RESOLVE, SEARCH, SHELL_VALUES, SHOW, SUBCOMMANDS, SYNC, UPGRADE, USE,
    ValueKind, WEAVE, WHY,
};
use crate::startup::normalize_root_opt;

const TOP_LEVEL_FLAG_SCOPE: u32 = WEAVE | PRUNE | CONFIG | DESELECT | SEARCH | SYNC;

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
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let env_cr = normalize_root_opt(std::env::var_os("PORTAGE_CONFIGROOT").as_deref(), &cwd)
        .or_else(|| {
            normalize_root_opt(
                std::env::var_os("PORTAGE_OVERRIDE_EPREFIX").as_deref(),
                &cwd,
            )
        });
    let env_root = normalize_root_opt(std::env::var_os("ROOT").as_deref(), &cwd);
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
    Config,
    Deselect,
    Resolve,
    Replay,
    Fetch,
    Sync,
    Search,
    Why,
    Deps,
    Show,
    Files,
    Belongs,
    Use,
    Doctor,
    Completions,
}

impl Context {
    const fn scope(self) -> u32 {
        match self {
            Self::Root | Self::Weave => WEAVE,
            Self::Upgrade => UPGRADE,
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
    let is_top_shorthand = ctx == Context::Root
        || (ctx == Context::Weave && prev.first().is_some_and(|s| s.starts_with('-')));
    let lookup_scope = if ctx == Context::Root {
        TOP_LEVEL_FLAG_SCOPE
    } else if is_top_shorthand {
        top_shorthand_scope(prev)
    } else {
        scope
    };
    let (config_root, root, repo_overrides) = extract_paths(prev, env_config_root, env_root);

    // 1. Inline `--opt=val` completion (Fish/Zsh/unbroken Bash token).
    if let Some((opt, val)) = cur.split_once('=')
        && let Some(long) = opt.strip_prefix("--")
    {
        return complete_inline_value(
            ctx,
            lookup_scope,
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
            lookup_scope,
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
        && let Some(vals) = complete_prev_value(
            ctx,
            lookup_scope,
            last,
            cur,
            &config_root,
            &root,
            &repo_overrides,
        )
    {
        return vals;
    }

    // 3. Subcommand position or `mortis completions <shell>`.
    match ctx {
        Context::Root => {
            if cur.starts_with('-') {
                return complete_root_flags(cur);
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
        | Context::Config
        | Context::Deselect
        | Context::Resolve
        | Context::Replay
        | Context::Fetch
        | Context::Sync
        | Context::Search
        | Context::Why
        | Context::Deps
        | Context::Show
        | Context::Files
        | Context::Belongs
        | Context::Use
        | Context::Doctor => {}
    }

    // 4. Flag completion when current token starts with `-`.
    //    Top-level emerge shorthand offers only flags compatible with every
    //    prior flag already on the command line (e.g. `-a` keeps `--deselect`
    //    and `-c`, drops `--sync`; weave-only flags drop all other triggers).
    if cur.starts_with('-') {
        return complete_flags(lookup_scope, cur);
    }

    // 5. Gentoo `@sets` completion (only for solver/prune commands; never after `--resume`).
    if cur.starts_with('@')
        && matches!(
            ctx,
            Context::Weave | Context::Upgrade | Context::Prune | Context::Resolve | Context::Fetch
        )
    {
        if matches!(ctx, Context::Weave | Context::Upgrade) && has_resume_flag(sub_args) {
            return Vec::new();
        }
        return complete_sets(&config_root, cur);
    }

    // 6. Subcommand-specific positional completion:
    //    - `sync`: configured repos
    //    - `--deselect`: `@world`
    //    - `weave` / `upgrade` with `--resume`: takes no package targets
    //    - `prune` / `config` / `files` / `why` (without `-a`) / `search -I|-u|--installed|--upgradable`: VDB-only
    //    - `belongs` / `use` / `doctor`: defer to shell files (`belongs`) or no package atoms
    //    - `upgrade` / `show` / `deps` / `why -a`: installed-prioritized repo atoms
    //    - others: repo atoms
    match ctx {
        Context::Sync => spec::complete_sync_repos(&config_root, &root, &repo_overrides, cur),
        Context::Deselect => spec::complete_world_atoms(&root, cur),
        Context::Weave | Context::Upgrade if has_resume_flag(sub_args) => Vec::new(),
        Context::Prune | Context::Config | Context::Files => atoms::complete_vdb_atoms(&root, cur),
        Context::Why if why_args_all_packages(sub_args) => {
            atoms::complete_repo_atoms(&config_root, &root, &repo_overrides, cur, true)
        }
        Context::Why => atoms::complete_vdb_atoms(&root, cur),
        Context::Use => spec::complete_use_flags(&config_root, &root, &repo_overrides, cur),
        Context::Belongs | Context::Doctor | Context::Replay => Vec::new(),
        Context::Search if search_args_restrict_vdb(sub_args) => {
            atoms::complete_vdb_atoms(&root, cur)
        }
        Context::Upgrade | Context::Show | Context::Deps => {
            atoms::complete_repo_atoms(&config_root, &root, &repo_overrides, cur, true)
        }
        _ => atoms::complete_repo_atoms(&config_root, &root, &repo_overrides, cur, false),
    }
}

fn why_args_all_packages(args: &[String]) -> bool {
    let mut scanner = FlagTokenScanner::default();
    for tok in args {
        match scanner.classify(Some(tok.as_str())) {
            ScannedToken::DoubleDash => break,
            ScannedToken::Flag => {
                if tok == "--all" {
                    return true;
                }
                if let Some(cluster) = tok.strip_prefix('-')
                    && !cluster.starts_with('-')
                    && cluster.contains('a')
                {
                    return true;
                }
            }
            ScannedToken::FlagValue | ScannedToken::Positional => {}
        }
    }
    false
}

fn has_resume_flag(args: &[String]) -> bool {
    let mut scanner = FlagTokenScanner::default();
    for tok in args {
        match scanner.classify(Some(tok.as_str())) {
            ScannedToken::DoubleDash => break,
            ScannedToken::Flag if tok == "--resume" => return true,
            ScannedToken::Flag | ScannedToken::FlagValue | ScannedToken::Positional => {}
        }
    }
    false
}

fn search_args_restrict_vdb(args: &[String]) -> bool {
    let mut scanner = FlagTokenScanner::default();
    for tok in args {
        match scanner.classify(Some(tok.as_str())) {
            ScannedToken::DoubleDash => break,
            ScannedToken::Flag => {
                if matches!(tok.as_str(), "--installed" | "--upgradable") {
                    return true;
                }
                if let Some(cluster) = tok.strip_prefix('-')
                    && !cluster.starts_with('-')
                {
                    for ch in cluster.chars() {
                        if matches!(ch, 'I' | 'u') {
                            return true;
                        }
                        if matches!(ch, 'r' | 'U') {
                            break;
                        }
                    }
                }
            }
            ScannedToken::FlagValue | ScannedToken::Positional => {}
        }
    }
    false
}

fn detect_context(prev: &[String]) -> (Context, &[String]) {
    let Some(first) = prev.first().map(String::as_str) else {
        return (Context::Root, prev);
    };
    match first {
        "upgrade" => (Context::Upgrade, &prev[1..]),
        "weave" => (Context::Weave, &prev[1..]),
        "config" => (Context::Config, &prev[1..]),
        "prune" => (Context::Prune, &prev[1..]),
        "resolve" => (Context::Resolve, &prev[1..]),
        "replay" => (Context::Replay, &prev[1..]),
        "fetch" => (Context::Fetch, &prev[1..]),
        "sync" => (Context::Sync, &prev[1..]),
        "search" => (Context::Search, &prev[1..]),
        "why" => (Context::Why, &prev[1..]),
        "deps" => (Context::Deps, &prev[1..]),
        "show" => (Context::Show, &prev[1..]),
        "files" => (Context::Files, &prev[1..]),
        "belongs" => (Context::Belongs, &prev[1..]),
        "use" => (Context::Use, &prev[1..]),
        "doctor" => (Context::Doctor, &prev[1..]),
        "completions" => (Context::Completions, &prev[1..]),
        s if s.starts_with('-') => {
            if crate::args::prune::scan_flag(prev.iter().map(|s| Some(s.as_str())), |tok| {
                tok == "--config"
            }) {
                (Context::Config, prev)
            } else if has_depclean_flag_str(prev) {
                (Context::Prune, prev)
            } else if has_standalone_deselect_str(prev) {
                (Context::Deselect, prev)
            } else if has_standalone_sync_str(prev) {
                (Context::Sync, prev)
            } else if has_fetchonly_flag_str(prev) {
                (Context::Fetch, prev)
            } else if has_top_level_search_trigger_str(prev) {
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
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut config_root =
        env_config_root.and_then(|p| normalize_root_opt(Some(p.as_os_str()), &cwd));
    let mut root = env_root.and_then(|p| normalize_root_opt(Some(p.as_os_str()), &cwd));
    let mut overrides = Vec::new();
    let mut i = 0;
    while i < prev.len() {
        let tok = prev[i].as_str();
        if let Some(val) = tok.strip_prefix("--config-root=") {
            config_root = Some(
                normalize_root_opt(Some(OsStr::new(val)), &cwd)
                    .unwrap_or_else(|| PathBuf::from("/")),
            );
        } else if tok == "--config-root" {
            read_flag_path(prev, &mut i, &mut config_root, &cwd);
        } else if let Some(val) = tok.strip_prefix("--root=") {
            root = Some(
                normalize_root_opt(Some(OsStr::new(val)), &cwd)
                    .unwrap_or_else(|| PathBuf::from("/")),
            );
        } else if tok == "--root" {
            read_flag_path(prev, &mut i, &mut root, &cwd);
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

fn read_flag_path(prev: &[String], i: &mut usize, slot: &mut Option<PathBuf>, cwd: &Path) {
    if prev.get(*i + 1).map(String::as_str) == Some("=") {
        if let Some(val) = prev.get(*i + 2) {
            *slot = Some(
                normalize_root_opt(Some(OsStr::new(val)), cwd)
                    .unwrap_or_else(|| PathBuf::from("/")),
            );
            *i += 2;
        }
    } else if let Some(next) = prev.get(*i + 1) {
        *slot = Some(
            normalize_root_opt(Some(OsStr::new(next)), cwd).unwrap_or_else(|| PathBuf::from("/")),
        );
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

fn complete_atom_value(
    ctx: Context,
    config_root: &Path,
    root: &Path,
    overrides: &[(String, PathBuf)],
    val: &str,
) -> Vec<Candidate> {
    if ctx == Context::Prune {
        atoms::complete_vdb_atoms(root, val)
    } else {
        atoms::complete_repo_atoms(config_root, root, overrides, val, false)
    }
}

#[allow(clippy::too_many_arguments)]
fn complete_inline_value(
    ctx: Context,
    scope: u32,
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
        let items = complete_atom_value(ctx, config_root, root, overrides, val);
        return match prefix_opt {
            Some(opt) => items
                .into_iter()
                .map(|c| Candidate::new(format!("{opt}={}", c.value), c.desc))
                .collect(),
            None => items,
        };
    }
    if spec.value_kind == ValueKind::RepoName {
        let items = spec::complete_sync_repos(config_root, root, overrides, val);
        return match prefix_opt {
            Some(opt) => items
                .into_iter()
                .map(|c| Candidate::new(format!("{opt}={}", c.value), c.desc))
                .collect(),
            None => items,
        };
    }
    if spec.value_kind == ValueKind::UseFlag {
        let items = spec::complete_use_flags(config_root, root, overrides, val);
        return match prefix_opt {
            Some(opt) => items
                .into_iter()
                .map(|c| Candidate::new(format!("{opt}={}", c.value), c.desc))
                .collect(),
            None => items,
        };
    }
    let choices: &[(&str, &str)] = match spec.value_kind {
        ValueKind::Choices(choices) | ValueKind::OptChoices(choices) => choices,
        ValueKind::BoolYn | ValueKind::OptBoolYn => BOOL_YN_VALUES,
        // Path / numeric / custom-value options defer to native shell completion.
        ValueKind::None
        | ValueKind::Dir
        | ValueKind::File
        | ValueKind::Num
        | ValueKind::OptNum
        | ValueKind::Float
        | ValueKind::RepoOverride
        | ValueKind::RepoName
        | ValueKind::UseFlag
        | ValueKind::Atom
        | ValueKind::Text => return Vec::new(),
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

fn complete_prev_value(
    ctx: Context,
    scope: u32,
    prev: &str,
    cur: &str,
    config_root: &Path,
    root: &Path,
    overrides: &[(String, PathBuf)],
) -> Option<Vec<Candidate>> {
    let spec = flag_spec::find_token(scope, prev)?;
    match spec.value_kind {
        ValueKind::Choices(choices) => Some(filter_pairs(choices, cur)),
        ValueKind::BoolYn => Some(filter_pairs(BOOL_YN_VALUES, cur)),
        ValueKind::RepoName => Some(spec::complete_sync_repos(config_root, root, overrides, cur)),
        ValueKind::Atom => Some(complete_atom_value(ctx, config_root, root, overrides, cur)),
        ValueKind::UseFlag => Some(spec::complete_use_flags(config_root, root, overrides, cur)),
        ValueKind::Dir
        | ValueKind::File
        | ValueKind::Num
        | ValueKind::Float
        | ValueKind::RepoOverride
        | ValueKind::Text => Some(Vec::new()),
        // Optional values fall through so positional targets still complete.
        ValueKind::None | ValueKind::OptBoolYn | ValueKind::OptChoices(_) | ValueKind::OptNum => {
            None
        }
    }
}

fn insert_flag_spec(map: &mut BTreeMap<String, &'static str>, spec: &flag_spec::FlagSpec) {
    if let Some(sh) = spec.short {
        map.entry(format!("-{sh}")).or_insert(spec.help);
    }
    let long = if matches!(spec.value_kind, ValueKind::BoolYn | ValueKind::Choices(_)) {
        format!("--{}=", spec.long)
    } else {
        format!("--{}", spec.long)
    };
    map.entry(long).or_insert(spec.help);
}

/// Computes the intersection of top-level dispatch scopes compatible with
/// every flag already present in `prev` (disabling incompatible top-level
/// triggers once weave-only or non-sync flags appear).
fn top_shorthand_scope(prev: &[String]) -> u32 {
    let mut compat = TOP_LEVEL_FLAG_SCOPE;
    let mut scanner = FlagTokenScanner::default();
    for tok in prev {
        match scanner.classify(Some(tok.as_str())) {
            ScannedToken::DoubleDash => break,
            ScannedToken::Flag => {
                if let Some(long) = tok.strip_prefix("--") {
                    let name = long.split_once('=').map_or(long, |(n, _)| n);
                    let mask = FLAGS
                        .iter()
                        .filter(|f| f.long == name)
                        .fold(0u32, |acc, f| acc | f.scopes);
                    if mask != 0 {
                        compat &= mask;
                    }
                } else if let Some(cluster) = tok.strip_prefix('-') {
                    for ch in cluster.chars() {
                        let mask = FLAGS
                            .iter()
                            .filter(|f| f.short == Some(ch))
                            .fold(0u32, |acc, f| acc | f.scopes);
                        if mask != 0 {
                            compat &= mask;
                        }
                        if matches!(ch, 'j' | 'l') {
                            break;
                        }
                    }
                }
            }
            ScannedToken::FlagValue | ScannedToken::Positional => {}
        }
    }
    if compat == 0 { WEAVE } else { compat }
}

fn complete_flags(scope: u32, cur: &str) -> Vec<Candidate> {
    let mut map: BTreeMap<String, &'static str> = BTreeMap::new();
    for spec in FLAGS.iter().filter(|f| (f.scopes & scope) != 0) {
        insert_flag_spec(&mut map, spec);
    }
    map.into_iter()
        .filter(|(flag, _)| flag.starts_with(cur))
        .map(|(flag, desc)| Candidate::new(flag, desc))
        .collect()
}

fn complete_root_flags(cur: &str) -> Vec<Candidate> {
    let mut map: BTreeMap<String, &'static str> = BTreeMap::new();
    for spec in FLAGS
        .iter()
        .filter(|f| (f.scopes & TOP_LEVEL_FLAG_SCOPE) != 0 || f.long == "fetchonly")
    {
        insert_flag_spec(&mut map, spec);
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
    let prefix = cur.strip_prefix('@').unwrap_or(cur);
    mortis_store::config::discover_set_names(config_root)
        .into_iter()
        .filter(|(name, _)| name.starts_with(prefix))
        .map(|(name, desc)| Candidate::new(format!("@{name}"), desc))
        .collect()
}

const FISH_SCRIPT: &str = include_str!("mortis.fish");
const ZSH_SCRIPT: &str = include_str!("mortis.zsh");
const BASH_SCRIPT: &str = include_str!("mortis.bash");

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_extra;
