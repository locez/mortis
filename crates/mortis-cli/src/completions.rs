//! Fast dynamic shell completion engine (`mortis __complete <shell> [words...]`)
//! and completion script generator (`mortis completions <fish|zsh|bash>`).
//!
//! Designed to complete in <10 ms without loading `md5-cache`: inspects only
//! `repos.conf` locations, `/etc/portage/sets/`, and shallow `fs::read_dir`
//! listings for Gentoo `category/` and `category/package` atoms.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::args::Shell;

/// Maximum dynamic atom completions emitted per invocation.
const MAX_ATOMS: usize = 256;

/// Non-category top-level directories present in Gentoo ebuild repositories.
const IGNORED_REPO_DIRS: &[&str] = &[
    "distfiles",
    "eclass",
    "licenses",
    "metadata",
    "packages",
    "profiles",
    "scripts",
];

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

/// Top-level subcommands with descriptions.
const SUBCOMMANDS: &[(&str, &str)] = &[
    (
        "completions",
        "Print shell completion script (fish, zsh, bash)",
    ),
    (
        "fetch",
        "Concurrently prefetch distfiles and remote binpkgs",
    ),
    ("resolve", "Resolve dependencies natively (read-only -pv)"),
    ("upgrade", "Shorthand for `weave -uDN` (default: @world)"),
    (
        "weave",
        "Resolve, prefetch, parallel-build, and serially merge",
    ),
];

/// Supported shell names for `mortis completions <shell>`.
const SHELLS: &[(&str, &str)] = &[
    ("bash", "GNU Bash completion script"),
    ("fish", "Fish shell completion script"),
    ("zsh", "Zsh completion script (#compdef)"),
];

/// Shared solver flags accepted by `upgrade`, `weave`, `resolve`, and `fetch`.
const SOLVER_FLAGS: &[(&str, &str)] = &[
    ("-1", "Do not add targets to @selected"),
    ("-D", "Traverse entire dependency tree"),
    ("-G", "Fetch and use remote binary packages only"),
    ("-K", "Use binary packages only"),
    ("-N", "Rebuild packages whose USE flags changed"),
    ("-U", "Rebuild on effective USE flag changes only"),
    ("-e", "Assume no packages are installed"),
    ("-g", "Fetch remote binary packages from binhosts"),
    ("-h", "Print help"),
    ("-k", "Prefer local binary packages"),
    ("-n", "Skip already-installed targets"),
    ("-p", "Preview only (dry-run on weave/upgrade)"),
    ("-q", "Quiet output"),
    ("-u", "Update packages to best available versions"),
    ("-v", "Verbose output"),
    ("-V", "Print version"),
    ("--binpkg-respect-use=", "Require binpkg USE flags to match"),
    ("--changed-slot", "Rebuild on slot/subslot changes"),
    ("--changed-use", "Rebuild on effective USE flag changes"),
    ("--config-root", "Alternate PORTAGE_CONFIGROOT directory"),
    ("--deep", "Traverse entire dependency tree"),
    ("--emptytree", "Assume no packages are installed"),
    ("--getbinpkg", "Fetch remote binary packages"),
    ("--getbinpkgonly", "Fetch and use remote binpkgs only"),
    ("--help", "Print help"),
    ("--ignore-default-opts", "Ignore EMERGE_DEFAULT_OPTS"),
    ("--json", "Print structured JSON output on stdout"),
    ("--newuse", "Rebuild packages whose USE flags changed"),
    ("--noreplace", "Skip already-installed targets"),
    ("--oneshot", "Do not add targets to @selected"),
    ("--pretend", "Preview only (dry-run on weave/upgrade)"),
    ("--quiet", "Quiet output"),
    (
        "--repo-override",
        "Override repository path (<name>=<path>)",
    ),
    ("--root", "Alternate target ROOT directory"),
    ("--update", "Update packages to best available versions"),
    ("--usepkg", "Prefer local binary packages"),
    ("--usepkgonly", "Use binary packages only"),
    ("--verbose", "Verbose output"),
    ("--version", "Print version"),
    ("--with-bdeps=", "Include build deps for installed pkgs"),
];

/// Extra execution flags for `weave`, `upgrade`, and top-level emerge shorthand.
const WEAVE_FLAGS: &[(&str, &str)] = &[
    ("-a", "Prompt before merging"),
    ("-j", "Concurrent source builds"),
    ("-l", "Pause new builds above 1-min load average"),
    ("--ask", "Prompt before merging (--ask[=y|n])"),
    ("--dry-run", "Plan schedule without fetching or merging"),
    ("--fetch-jobs", "Concurrent downloads"),
    ("--jobs", "Concurrent source builds"),
    ("--keep-going", "Continue independent branches on failure"),
    ("--load-average", "Pause new builds above load average"),
    ("--ndjson", "Stream live execution events as NDJSON"),
    ("--per-host", "Concurrent downloads per host"),
];

/// Extra flags for `mortis fetch`.
const FETCH_FLAGS: &[(&str, &str)] = &[
    ("-j", "Concurrent downloads"),
    ("--distdir", "Override DISTDIR directory"),
    ("--dry-run", "Plan fetch without downloading"),
    ("--emit-plan", "Print FetchManifest JSON and exit"),
    ("--jobs", "Concurrent downloads"),
    ("--native", "Alias for --solver=native"),
    ("--ndjson", "Stream fetch events as NDJSON"),
    ("--per-host", "Concurrent downloads per host"),
    ("--pkgdir", "Override PKGDIR directory"),
    ("--plan", "Consume a FetchManifest JSON file ('-' = stdin)"),
    ("--solver=", "Plan solver backend (native or portage)"),
];

/// Single completion candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) value: String,
    pub(crate) desc: String,
}

impl Candidate {
    fn new(value: impl Into<String>, desc: impl Into<String>) -> Self {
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
    let items = complete_words(words, env_cr.as_deref());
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
    Resolve,
    Fetch,
    Completions,
}

/// Computes completion candidates for `words` (pure over filesystem/config).
pub(crate) fn complete_words(words: &[String], env_config_root: Option<&Path>) -> Vec<Candidate> {
    let slice = match words.first().map(String::as_str) {
        Some(w) if w == "mortis" || w.ends_with("/mortis") => &words[1..],
        _ => words,
    };
    let (prev, cur) = match slice.split_last() {
        Some((last, rest)) => (rest, last.as_str()),
        None => (&[][..], ""),
    };

    let (ctx, sub_args) = detect_context(prev);
    let (config_root, repo_overrides) = extract_paths(prev, env_config_root);

    // 1. Inline `--opt=val` completion (highest priority).
    if let Some((opt, val)) = cur.split_once('=')
        && opt.starts_with("--")
    {
        return complete_inline_value(opt, val);
    }

    // 2. Previous token expects a separate value.
    if let Some(last) = prev.last().map(String::as_str)
        && let Some(vals) = complete_prev_value(last, cur)
    {
        return vals;
    }

    // 3. Subcommand position or `mortis completions <shell>`.
    match ctx {
        Context::Root => {
            if cur.starts_with('-') {
                return complete_flags(Context::Weave, cur);
            }
            return filter_pairs(SUBCOMMANDS, cur);
        }
        Context::Completions => {
            if cur.starts_with('-') {
                return filter_pairs(&[("-h", "Print help"), ("--help", "Print help")], cur);
            }
            let has_shell = sub_args.iter().any(|t| !t.starts_with('-'));
            return if has_shell {
                Vec::new()
            } else {
                filter_pairs(SHELLS, cur)
            };
        }
        Context::Weave | Context::Resolve | Context::Fetch => {}
    }

    // 4. Flag completion when current token starts with `-`.
    if cur.starts_with('-') {
        return complete_flags(ctx, cur);
    }

    // 5. Gentoo `@sets` completion.
    if cur.starts_with('@') {
        return complete_sets(&config_root, cur);
    }

    // 6. Live `category/` and `category/package` atoms from repos.conf.
    complete_atoms(&config_root, &repo_overrides, cur)
}

fn detect_context(prev: &[String]) -> (Context, &[String]) {
    let Some(first) = prev.first().map(String::as_str) else {
        return (Context::Root, prev);
    };
    match first {
        "upgrade" | "weave" => (Context::Weave, &prev[1..]),
        "resolve" => (Context::Resolve, &prev[1..]),
        "fetch" => (Context::Fetch, &prev[1..]),
        "completions" => (Context::Completions, &prev[1..]),
        s if s.starts_with('-') => (Context::Weave, prev),
        _ => (Context::Root, prev),
    }
}

fn extract_paths(
    prev: &[String],
    env_config_root: Option<&Path>,
) -> (PathBuf, Vec<(String, PathBuf)>) {
    let mut config_root = env_config_root.map(Path::to_path_buf);
    let mut overrides = Vec::new();
    let mut i = 0;
    while i < prev.len() {
        let tok = prev[i].as_str();
        if let Some(val) = tok.strip_prefix("--config-root=") {
            if !val.is_empty() {
                config_root = Some(PathBuf::from(val));
            }
        } else if tok == "--config-root" {
            if let Some(next) = prev.get(i + 1) {
                config_root = Some(PathBuf::from(next));
                i += 1;
            }
        } else if let Some(val) = tok.strip_prefix("--repo-override=") {
            if let Some((name, path)) = val.split_once('=')
                && !name.is_empty()
                && !path.is_empty()
            {
                overrides.push((name.to_owned(), PathBuf::from(path)));
            }
        } else if tok == "--repo-override"
            && let Some(next) = prev.get(i + 1)
        {
            if let Some((name, path)) = next.split_once('=')
                && !name.is_empty()
                && !path.is_empty()
            {
                overrides.push((name.to_owned(), PathBuf::from(path)));
            }
            i += 1;
        }
        i += 1;
    }
    (config_root.unwrap_or_else(|| PathBuf::from("/")), overrides)
}

fn complete_inline_value(opt: &str, val: &str) -> Vec<Candidate> {
    let choices: &[(&str, &str)] = match opt {
        "--solver" => &[
            ("native", "Pure-Rust resolvo solver (default)"),
            ("portage", "Embedded Portage Python API probe"),
        ],
        "--with-bdeps"
        | "--binpkg-respect-use"
        | "--ask"
        | "--keep-going"
        | "--usepkg"
        | "--getbinpkg"
        | "--usepkgonly"
        | "--getbinpkgonly" => &[("y", "Enable"), ("n", "Disable")],
        // Path options defer to the shell's native path completion.
        _ => return Vec::new(),
    };
    choices
        .iter()
        .filter(|(c, _)| c.starts_with(val))
        .map(|(c, desc)| Candidate::new(format!("{opt}={c}"), *desc))
        .collect()
}

fn complete_prev_value(prev: &str, cur: &str) -> Option<Vec<Candidate>> {
    match prev {
        "--solver" => Some(filter_pairs(
            &[
                ("native", "Pure-Rust resolvo solver (default)"),
                ("portage", "Embedded Portage Python API probe"),
            ],
            cur,
        )),
        "--with-bdeps" | "--binpkg-respect-use" => {
            Some(filter_pairs(&[("y", "Enable"), ("n", "Disable")], cur))
        }
        // Path / numeric / custom-value flags defer to shell or empty list.
        "--config-root" | "--root" | "--distdir" | "--pkgdir" | "--plan" | "--repo-override"
        | "--jobs" | "-j" | "--fetch-jobs" | "--per-host" | "--load-average" | "-l" => {
            Some(Vec::new())
        }
        _ => None,
    }
}

fn complete_flags(ctx: Context, cur: &str) -> Vec<Candidate> {
    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    for &(flag, desc) in SOLVER_FLAGS {
        map.insert(flag, desc);
    }
    match ctx {
        Context::Weave | Context::Root => {
            for &(flag, desc) in WEAVE_FLAGS {
                map.insert(flag, desc);
            }
        }
        Context::Fetch => {
            for &(flag, desc) in FETCH_FLAGS {
                map.insert(flag, desc);
            }
        }
        Context::Resolve | Context::Completions => {}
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

fn split_atom_op(cur: &str) -> (&str, &str) {
    for op in ["!!", ">=", "<=", "=", ">", "<", "~", "!"] {
        if let Some(rest) = cur.strip_prefix(op) {
            return (op, rest);
        }
    }
    ("", cur)
}

fn complete_atoms(
    config_root: &Path,
    overrides: &[(String, PathBuf)],
    cur: &str,
) -> Vec<Candidate> {
    let (op, atom) = split_atom_op(cur);
    let repos = discover_repo_paths(config_root, overrides);
    if repos.is_empty() {
        return Vec::new();
    }
    if let Some((cat, pkg_prefix)) = atom.split_once('/') {
        if cat.is_empty()
            || cat == "."
            || cat == ".."
            || cat.contains('/')
            || pkg_prefix.contains('/')
        {
            return Vec::new();
        }
        let mut pkgs = BTreeSet::new();
        for repo in &repos {
            let Ok(entries) = fs::read_dir(repo.join(cat)) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else { continue };
                if !ft.is_dir() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if !name.starts_with('.') && name.starts_with(pkg_prefix) {
                    pkgs.insert(name);
                }
            }
        }
        pkgs.into_iter()
            .take(MAX_ATOMS)
            .map(|pkg| Candidate::new(format!("{op}{cat}/{pkg}"), ""))
            .collect()
    } else {
        let mut cats = BTreeSet::new();
        for repo in &repos {
            let Ok(entries) = fs::read_dir(repo) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else { continue };
                if !ft.is_dir() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if !name.starts_with('.')
                    && !IGNORED_REPO_DIRS.contains(&name.as_str())
                    && name.starts_with(atom)
                {
                    cats.insert(name);
                }
            }
        }
        cats.into_iter()
            .take(MAX_ATOMS)
            .map(|cat| Candidate::new(format!("{op}{cat}/"), "category"))
            .collect()
    }
}

/// Fast `<1ms` repository path discovery from `repos.conf` + `--repo-override`.
fn discover_repo_paths(config_root: &Path, overrides: &[(String, PathBuf)]) -> Vec<PathBuf> {
    let mut by_name: BTreeMap<String, PathBuf> = BTreeMap::new();
    let repos_conf = config_root.join("etc/portage/repos.conf");
    if repos_conf.is_file() {
        parse_repos_conf_file(&repos_conf, &mut by_name);
    } else if repos_conf.is_dir()
        && let Ok(entries) = fs::read_dir(&repos_conf)
    {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| !n.starts_with('.'))
            })
            .collect();
        files.sort();
        for path in files {
            parse_repos_conf_file(&path, &mut by_name);
        }
    }
    for (name, path) in overrides {
        by_name.insert(name.clone(), path.clone());
    }
    let mut paths: Vec<PathBuf> = by_name.into_values().filter(|p| p.is_dir()).collect();
    if paths.is_empty() {
        let fallback = PathBuf::from("/var/db/repos/gentoo");
        if fallback.is_dir() {
            paths.push(fallback);
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn parse_repos_conf_file(path: &Path, out: &mut BTreeMap<String, PathBuf>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let mut section: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = inner.trim();
            section = if name.is_empty() || name.eq_ignore_ascii_case("DEFAULT") {
                None
            } else {
                Some(name.to_owned())
            };
            continue;
        }
        if let Some(sec) = &section
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("location")
        {
            let loc = v.trim().trim_matches('"').trim_matches('\'');
            if !loc.is_empty() {
                out.insert(sec.clone(), PathBuf::from(loc));
            }
        }
    }
}

const FISH_SCRIPT: &str = include_str!("completions/mortis.fish");
const ZSH_SCRIPT: &str = include_str!("completions/mortis.zsh");
const BASH_SCRIPT: &str = include_str!("completions/mortis.bash");

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn values(items: &[Candidate]) -> Vec<&str> {
        items.iter().map(|c| c.value.as_str()).collect()
    }

    #[test]
    fn scripts_contain_expected_shell_hooks() {
        assert!(script(Shell::Fish).contains("mortis __complete fish"));
        assert!(script(Shell::Zsh).starts_with("#compdef mortis"));
        assert!(script(Shell::Zsh).contains("mortis __complete zsh"));
        assert!(script(Shell::Bash).contains("complete -F _mortis mortis"));
        assert!(script(Shell::Bash).contains("mortis __complete bash"));
    }

    #[test]
    fn completes_subcommands_flags_option_values_and_shells() {
        let root = complete_words(&vec_s(&["mortis", ""]), None);
        let root_vals = values(&root);
        for sub in ["upgrade", "weave", "resolve", "fetch", "completions"] {
            assert!(root_vals.contains(&sub), "{root_vals:?}");
        }

        // Context-aware flags: fetch gets --solver=, weave gets --ask, resolve omits both.
        let fetch_f = complete_words(&vec_s(&["mortis", "fetch", "--s"]), None);
        assert!(values(&fetch_f).contains(&"--solver="), "{fetch_f:?}");
        let weave_f = complete_words(&vec_s(&["mortis", "weave", "--a"]), None);
        assert!(values(&weave_f).contains(&"--ask"), "{weave_f:?}");
        let res_f = complete_words(&vec_s(&["mortis", "resolve", "--a"]), None);
        assert!(res_f.is_empty(), "{res_f:?}");

        // Top-level emerge shorthand completes weave/solver flags.
        let top_f = complete_words(&vec_s(&["mortis", "--lo"]), None);
        assert!(values(&top_f).contains(&"--load-average"), "{top_f:?}");

        // Option values: --solver, --with-bdeps=, completions <shell>, and path deferral.
        let solver_v = complete_words(&vec_s(&["mortis", "fetch", "--solver", ""]), None);
        assert_eq!(values(&solver_v), ["native", "portage"]);
        let inline_v = complete_words(&vec_s(&["mortis", "weave", "--with-bdeps="]), None);
        assert_eq!(values(&inline_v), ["--with-bdeps=y", "--with-bdeps=n"]);
        let shells = complete_words(&vec_s(&["mortis", "completions", ""]), None);
        assert_eq!(values(&shells), ["bash", "fish", "zsh"]);
        let path_def = complete_words(&vec_s(&["mortis", "weave", "--config-root", ""]), None);
        assert!(path_def.is_empty());

        // Formatting: bash omits descriptions, fish/zsh include tab-separated descriptions.
        let bash_out = format_candidates(Shell::Bash, &shells);
        assert_eq!(bash_out, "bash\nfish\nzsh\n");
        let fish_out = format_candidates(Shell::Fish, &shells);
        assert!(fish_out.contains("fish\tFish shell completion script\n"));
    }

    #[test]
    fn completes_builtin_and_custom_sets_plus_dynamic_repo_atoms() {
        let dir = std::env::temp_dir().join(format!("mortis-comp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sets_dir = dir.join("etc/portage/sets");
        let repos_dir = dir.join("etc/portage/repos.conf");
        let repo_a = dir.join("repos/gentoo");
        let repo_b = dir.join("repos/overlay");
        fs::create_dir_all(&sets_dir).unwrap();
        fs::create_dir_all(&repos_dir).unwrap();
        fs::write(sets_dir.join("desktop"), "app-misc/foo\n").unwrap();
        fs::write(sets_dir.join(".hidden"), "ignored\n").unwrap();
        fs::write(
            repos_dir.join("repos.conf"),
            format!(
                "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[overlay]\nlocation = {}\n",
                repo_a.display(),
                repo_b.display()
            ),
        )
        .unwrap();
        for p in [
            repo_a.join("app-i18n/librime"),
            repo_a.join("app-i18n/opencc"),
            repo_a.join("virtual/editor"),
            repo_a.join("metadata/md5-cache"),
            repo_a.join("profiles/default"),
            repo_b.join("app-i18n/librime-lua"),
            repo_b.join("dev-util/custom-tool"),
        ] {
            fs::create_dir_all(p).unwrap();
        }

        // @sets include built-ins + custom sets under --config-root (no hidden dotfiles).
        let sets = complete_words(
            &vec_s(&[
                "mortis",
                "weave",
                "--config-root",
                dir.to_str().unwrap(),
                "@",
            ]),
            None,
        );
        let svals = values(&sets);
        assert!(
            svals.contains(&"@world") && svals.contains(&"@desktop"),
            "{svals:?}"
        );
        assert!(!svals.contains(&"@.hidden"), "{svals:?}");

        // Categories merge both repos, include `virtual/`, and skip `metadata`/`profiles`.
        let cats = complete_words(&vec_s(&["mortis", "weave", ""]), Some(&dir));
        assert_eq!(values(&cats), ["app-i18n/", "dev-util/", "virtual/"]);

        // Category/package merges both repos and preserves leading version operator `>=`.
        let pkgs = complete_words(&vec_s(&["mortis", "resolve", ">=app-i18n/lib"]), Some(&dir));
        assert_eq!(
            values(&pkgs),
            [">=app-i18n/librime", ">=app-i18n/librime-lua"]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
