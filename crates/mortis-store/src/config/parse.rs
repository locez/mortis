//! Low-level config file parsers (shell-style `make.conf`/`make.defaults`,
//! INI `repos.conf`/`binrepos.conf`, Portage `grabfile` + recursive directory
//! walker, and `/var/lib/portage/preserved_libs_registry` JSON).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::StoreError;

/// One entry from `/var/lib/portage/preserved_libs_registry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreservedLib {
    /// Registry key (`cat/pkg:slot`).
    pub key: String,
    /// Owning package CPV string.
    pub cpv: String,
    /// VDB counter string.
    pub counter: String,
    /// Preserved shared library paths.
    pub paths: Vec<String>,
}

pub(crate) const VCS_DIRS: [&str; 8] = [
    "CVS", "RCS", "SCCS", ".svn", ".git", ".hg", "_darcs", ".bzr",
];

/// Portage internal/ebuild environment blacklist (`portage/package/ebuild/config.py`
/// `config._env_blacklist`, excluding `EPREFIX` which `PortageConfig::load` resolves
/// explicitly before applying).
pub(crate) const ENV_BLACKLIST: &[&str] = &[
    "_",
    "A",
    "AA",
    "BDEPEND",
    "BROOT",
    "CATEGORY",
    "DEPEND",
    "DESCRIPTION",
    "DOCS",
    "EAPI",
    "EBUILD_FORCE_TEST",
    "EBUILD_PHASE",
    "EBUILD_PHASE_FUNC",
    "EBUILD_SKIP_MANIFEST",
    "ED",
    "EMERGE_FROM",
    "EROOT",
    "GREP_OPTIONS",
    "HOMEPAGE",
    "IDEPEND",
    "INHERITED",
    "IUSE",
    "IUSE_EFFECTIVE",
    "KEYWORDS",
    "LICENSE",
    "MERGE_TYPE",
    "PDEPEND",
    "PF",
    "PKGUSE",
    "PORTAGE_BACKGROUND",
    "PORTAGE_BACKGROUND_UNMERGE",
    "PORTAGE_BUILDDIR_LOCKED",
    "PORTAGE_BUILT_USE",
    "PORTAGE_CONFIGROOT",
    "PORTAGE_EBUILD_EXIT_FD",
    "PORTAGE_EXPLICIT_INHERIT",
    "PORTAGE_INTERNAL_CALLER",
    "PORTAGE_IPC_ALIVE_FD",
    "PORTAGE_IUSE",
    "PORTAGE_NONFATAL",
    "PORTAGE_PIPE_FD",
    "PORTAGE_REPO_NAME",
    "PORTAGE_USE",
    "PROPERTIES",
    "RDEPEND",
    "REPOSITORY",
    "REQUIRED_USE",
    "RESTRICT",
    "ROOT",
    "SANDBOX_LOG",
    "SLOT",
    "SRC_URI",
];

pub(crate) fn is_env_blacklisted(key: &str) -> bool {
    ENV_BLACKLIST.contains(&key)
}

fn is_non_portage_host_env(key: &str) -> bool {
    const EXACT: &[&str] = &[
        "ALL_PROXY",
        "CI",
        "COLORTERM",
        "DISPLAY",
        "EDITOR",
        "FORCE_COLOR",
        "GNUPGHOME",
        "HOME",
        "HOSTNAME",
        "HOSTTYPE",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "INFODIR",
        "INFOPATH",
        "LANG",
        "LOGNAME",
        "LS_COLORS",
        "MACHTYPE",
        "MAIL",
        "MAKEFLAGS",
        "MANPATH",
        "NO_COLOR",
        "NO_PROXY",
        "OLDPWD",
        "OSTYPE",
        "PAGER",
        "PATH",
        "PS1",
        "PS2",
        "PWD",
        "PYTHONHOME",
        "PYTHONIOENCODING",
        "PYTHONPATH",
        "PYTHONUNBUFFERED",
        "PYTHON_COLORS",
        "REQUESTS_CA_BUNDLE",
        "SHELL",
        "SHELLOPTS",
        "SHLVL",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "TZ",
        "USER",
        "VIRTUAL_ENV",
        "VISUAL",
        "WAYLAND_DISPLAY",
        "WINDOWID",
    ];
    const PREFIXES: &[&str] = &[
        "ACTIONS_",
        "ALSA_CONFIG_",
        "BASH_",
        "CARGO_",
        "CLICOLOR",
        "CONDA_",
        "DBUS_",
        "DESKTOP_",
        "FISH_",
        "GDK_",
        "GITHUB_",
        "GPG_",
        "GTK_",
        "HIST",
        "KDE_",
        "KWIN_",
        "LC_",
        "LESS",
        "MORTIS_",
        "MOZ_",
        "PLASMA_",
        "PROMPT_",
        "QT_",
        "RUNNER_",
        "RUSTC",
        "RUSTDOC",
        "RUSTFLAGS",
        "RUSTUP_",
        "RUST_BACKTRACE",
        "RUST_LOG",
        "SDL_",
        "SESSION_",
        "SSH_",
        "SSL_CERT_",
        "SUDO_",
        "TMUX",
        "XDG_",
        "ZSH_",
    ];
    EXACT.contains(&key) || PREFIXES.iter().any(|p| key.starts_with(p))
}

pub(crate) fn is_host_portage_var(key: &str) -> bool {
    let mut b = key.bytes();
    let valid_upper = b.next().is_some_and(|c| c.is_ascii_uppercase())
        && b.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
    valid_upper && !is_env_blacklisted(key) && !is_non_portage_host_env(key)
}

/// Splits a quote-aware token string (`'...'`, `"..."` with `\"`/`\\`, and
/// outside-quote backslash escapes) into arguments or paths without invoking a
/// shell. Used by both `repos.conf` extra-opts fields and hook manifests
/// (`docs/HOOKS.md` §2.2).
pub(crate) fn split_quoted_tokens(input: &str) -> Result<Vec<String>, &'static str> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_ascii_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    cur.push(c);
                }
                if !closed {
                    return Err("unterminated single quote");
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => match chars.next() {
                            Some('"') => cur.push('"'),
                            Some('\\') => cur.push('\\'),
                            Some(other) => {
                                cur.push('\\');
                                cur.push(other);
                            }
                            None => return Err("unterminated double quote"),
                        },
                        other => cur.push(other),
                    }
                }
                if !closed {
                    return Err("unterminated double quote");
                }
            }
            '\\' => {
                in_token = true;
                match chars.next() {
                    Some(escaped) => cur.push(escaped),
                    None => return Err("trailing backslash escape"),
                }
            }
            other => {
                in_token = true;
                cur.push(other);
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn basename_allowed(name: &str) -> bool {
    !name.starts_with('.') && !name.ends_with('~')
}

/// Walks a Portage config path (regular file or directory) in exact Portage
/// `_recursive_file_list` lexicographic DFS order, skipping dotfiles, `*~`
/// backup files, VCS directories, and dangling symlinks.
///
/// Missing paths return `Ok(Vec::new())`.
pub(crate) fn walk_config_files(path: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(StoreError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if meta.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !meta.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut stack = vec![(path.to_path_buf(), true)];
    while let Some((cur, is_dir)) = stack.pop() {
        if !is_dir {
            out.push(cur);
            continue;
        }
        let Ok(st) = fs::metadata(&cur) else {
            continue;
        };
        if !visited_dirs.insert((st.dev(), st.ino())) {
            continue;
        }
        let entries = match fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(StoreError::Io { path: cur, source });
            }
        };
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if basename_allowed(&name) {
                children.push((name, entry.path()));
            }
        }
        // Sort in reverse and push both files and directories onto the stack so
        // popping visits files and subdirectories interleaved in ascending
        // lexicographic DFS order (matching Portage `_recursive_file_list`).
        children.sort_by(|a, b| b.0.cmp(&a.0));
        for (name, child) in children {
            let Ok(st) = fs::metadata(&child) else {
                continue;
            };
            if st.is_dir() {
                if !VCS_DIRS.contains(&name.as_str()) {
                    stack.push((child, true));
                }
            } else if st.is_file() {
                stack.push((child, false));
            }
        }
    }
    Ok(out)
}

fn parse_logical_line_tokens(line: &str) -> Option<Vec<&str>> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let tokens: Vec<&str> = trimmed
        .split_whitespace()
        .take_while(|tok| !tok.starts_with('#'))
        .collect();
    (!tokens.is_empty()).then_some(tokens)
}

/// Parses non-empty, `#`-comment-stripped logical lines from Portage
/// configuration text (e.g. `package.use`, `package.mask`, `package.license`).
///
/// Blank lines and full-line `#` comments are skipped; any whitespace-separated
/// token starting with `#` begins an inline comment for the remainder of the
/// line, matching Portage `grabfile` semantics.
pub fn parse_logical_lines(text: &str) -> Vec<Vec<String>> {
    text.lines()
        .filter_map(parse_logical_line_tokens)
        .map(|tokens| tokens.into_iter().map(str::to_owned).collect())
        .collect()
}

/// Reads all non-empty, `#`-comment-stripped logical lines from a file or
/// directory (Portage `grabfile` semantics: whitespace normalized, tokens
/// starting with `#` begin an inline comment).
pub(crate) fn grab_file(path: &Path, recursive: bool) -> Result<Vec<String>, StoreError> {
    let files = if recursive {
        walk_config_files(path)?
    } else if path.is_file() {
        vec![path.to_path_buf()]
    } else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for file in files {
        let text = read_lossy(&file)?;
        for line in text.lines() {
            if let Some(tokens) = parse_logical_line_tokens(line) {
                out.push(tokens.join(" "));
            }
        }
    }
    Ok(out)
}

/// Reads a file as UTF-8 (lossy, matching Portage `errors="replace"`).
pub(crate) fn read_lossy(path: &Path) -> Result<String, StoreError> {
    let bytes = fs::read(path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Parses shell-style Portage variable assignments (`make.globals`,
/// `make.conf`, `make.defaults`, `/etc/portage/env/*`), resolving `$VAR` and
/// `${VAR}` against `base` and earlier assignments in the same file, plus
/// `source <path>` directives (with cycle guard).
pub(crate) fn parse_shell_file(
    path: &Path,
    base: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, StoreError> {
    let mut visited = BTreeSet::new();
    let mut out = BTreeMap::new();
    parse_shell_file_inner(path, base, &mut out, &mut visited)?;
    Ok(out)
}

fn parse_shell_file_inner(
    path: &Path,
    base: &BTreeMap<String, String>,
    out: &mut BTreeMap<String, String>,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<(), StoreError> {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canon) {
        return Ok(());
    }
    let text = match fs::read(path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(StoreError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let dir = path.parent().unwrap_or(Path::new("."));
    parse_shell_str_inner(&text, Some(dir), base, out, visited)
}

/// Pure string variant of [`parse_shell_file`] (ignores `source` directives).
#[cfg(test)]
pub(crate) fn parse_shell_vars(
    text: &str,
    base: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let _ = parse_shell_str_inner(text, None, base, &mut out, &mut visited);
    out
}

fn parse_shell_str_inner(
    text: &str,
    base_dir: Option<&Path>,
    base: &BTreeMap<String, String>,
    out: &mut BTreeMap<String, String>,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<(), StoreError> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Skip leading whitespace and newlines.
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // Full-line comment.
        if bytes[i] == b'#' {
            skip_to_eol(bytes, &mut i);
            continue;
        }
        // Optional `export ` or `source ` prefix.
        let word_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let word = &text[word_start..i];
        if word == "export" {
            skip_hspaces(bytes, &mut i);
            let kstart = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
                i += 1;
            }
            let key = &text[kstart..i];
            if i < bytes.len() && bytes[i] == b'=' && is_shell_ident(key) {
                i += 1;
                let val = read_shell_value(text, &mut i, base, out);
                out.insert(key.to_owned(), val);
            } else {
                skip_to_eol(bytes, &mut i);
            }
            continue;
        }
        if word == "source" || word == "." {
            skip_hspaces(bytes, &mut i);
            let target = read_shell_value(text, &mut i, base, out);
            if let Some(dir) = base_dir
                && !target.is_empty()
            {
                let p = if Path::new(&target).is_absolute() {
                    PathBuf::from(&target)
                } else {
                    dir.join(&target)
                };
                let _ = parse_shell_file_inner(&p, base, out, visited);
            }
            continue;
        }
        if i < bytes.len() && bytes[i] == b'=' && is_shell_ident(word) {
            i += 1;
            let val = read_shell_value(text, &mut i, base, out);
            out.insert(word.to_owned(), val);
        } else {
            skip_to_eol(bytes, &mut i);
        }
    }
    Ok(())
}

fn is_shell_ident(s: &str) -> bool {
    let mut b = s.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn skip_hspaces(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t') {
        *i += 1;
    }
}

fn skip_to_eol(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && bytes[*i] != b'\n' {
        *i += 1;
    }
    if *i < bytes.len() {
        *i += 1;
    }
}

fn read_shell_value(
    text: &str,
    i: &mut usize,
    base: &BTreeMap<String, String>,
    local: &BTreeMap<String, String>,
) -> String {
    let bytes = text.as_bytes();
    let mut val = String::new();
    let mut at_token_start = true;
    while *i < bytes.len() {
        match bytes[*i] {
            b'\n' => {
                *i += 1;
                break;
            }
            b'\r' => {
                *i += 1;
            }
            b'#' if at_token_start => {
                // Unquoted `#` starts a trailing comment only at start of token
                // or after whitespace (never mid-word such as `URL=https://a/b#c`).
                skip_to_eol(bytes, i);
                break;
            }
            b' ' | b'\t' => {
                // Skip trailing whitespace before `#` or EOL, otherwise preserve
                // and mark the next character as start-of-token.
                let start = *i;
                skip_hspaces(bytes, i);
                if *i >= bytes.len() || matches!(bytes[*i], b'\n' | b'\r' | b'#') {
                    if *i < bytes.len() && bytes[*i] == b'#' {
                        skip_to_eol(bytes, i);
                    } else if *i < bytes.len() && bytes[*i] == b'\n' {
                        *i += 1;
                    }
                    break;
                }
                val.push_str(&text[start..*i]);
                at_token_start = true;
            }
            b'\'' => {
                at_token_start = false;
                *i += 1;
                let start = *i;
                while *i < bytes.len() && bytes[*i] != b'\'' {
                    *i += 1;
                }
                val.push_str(&text[start..*i]);
                if *i < bytes.len() {
                    *i += 1;
                }
            }
            b'"' => {
                at_token_start = false;
                *i += 1;
                while *i < bytes.len() && bytes[*i] != b'"' {
                    match bytes[*i] {
                        b'\\' if *i + 1 < bytes.len() => {
                            let next = bytes[*i + 1];
                            if next == b'\n' {
                                *i += 2;
                            } else if next == b'\r' && bytes.get(*i + 2) == Some(&b'\n') {
                                *i += 3;
                            } else if matches!(next, b'"' | b'\\' | b'$' | b'`') {
                                val.push(char::from(next));
                                *i += 2;
                            } else {
                                val.push('\\');
                                *i += 1;
                            }
                        }
                        b'$' => expand_var(text, i, base, local, &mut val),
                        b'\r' => *i += 1,
                        _ => {
                            let ch = text[*i..].chars().next().unwrap();
                            val.push(ch);
                            *i += ch.len_utf8();
                        }
                    }
                }
                if *i < bytes.len() {
                    *i += 1;
                }
            }
            b'\\' if *i + 1 < bytes.len() => {
                let next = bytes[*i + 1];
                if next == b'\n' {
                    *i += 2;
                } else if next == b'\r' && bytes.get(*i + 2) == Some(&b'\n') {
                    *i += 3;
                } else if let Some(ch) = text[*i + 1..].chars().next() {
                    at_token_start = false;
                    val.push(ch);
                    *i += 1 + ch.len_utf8();
                } else {
                    *i += 1;
                }
            }
            b'$' => {
                at_token_start = false;
                expand_var(text, i, base, local, &mut val);
            }
            _ => {
                at_token_start = false;
                let ch = text[*i..].chars().next().unwrap();
                val.push(ch);
                *i += ch.len_utf8();
            }
        }
    }
    val
}

fn expand_var(
    text: &str,
    i: &mut usize,
    base: &BTreeMap<String, String>,
    local: &BTreeMap<String, String>,
    out: &mut String,
) {
    let bytes = text.as_bytes();
    *i += 1; // consume `$`
    if *i >= bytes.len() {
        out.push('$');
        return;
    }
    let name = if bytes[*i] == b'{' {
        *i += 1;
        let start = *i;
        while *i < bytes.len() && bytes[*i] != b'}' {
            *i += 1;
        }
        let n = &text[start..*i];
        if *i < bytes.len() {
            *i += 1;
        }
        n
    } else if bytes[*i].is_ascii_alphabetic() || bytes[*i] == b'_' {
        let start = *i;
        while *i < bytes.len() && (bytes[*i].is_ascii_alphanumeric() || bytes[*i] == b'_') {
            *i += 1;
        }
        &text[start..*i]
    } else {
        out.push('$');
        return;
    };
    if let Some(v) = local.get(name).or_else(|| base.get(name)) {
        out.push_str(v);
    }
}

/// Merges an INI file (`repos.conf`, `binrepos.conf`, `sets.conf`) into `out`
/// (`section -> lowercase_key -> value`), overriding prior values on collision.
pub(crate) fn merge_ini(text: &str, out: &mut BTreeMap<String, BTreeMap<String, String>>) {
    let mut section: Option<String> = None;
    let mut last_key: Option<String> = None;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let is_indented = raw.starts_with([' ', '\t']);
        if is_indented
            && let (Some(sec), Some(k)) = (&section, &last_key)
            && let Some(val) = out.get_mut(sec).and_then(|m| m.get_mut(k))
        {
            if !val.is_empty() {
                val.push('\n');
            }
            val.push_str(trimmed);
            continue;
        }
        if let Some(name) = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            section = Some(name.to_owned());
            out.entry(name.to_owned()).or_default();
            last_key = None;
            continue;
        }
        if let Some(sec) = &section
            && let Some(pos) = trimmed.find(['=', ':'])
        {
            let key = trimmed[..pos].trim().to_ascii_lowercase();
            let val = trimmed[pos + 1..].trim().to_owned();
            if !key.is_empty() {
                out.entry(sec.clone()).or_default().insert(key.clone(), val);
                last_key = Some(key);
            }
        }
    }
}

/// Parses `<repo>/metadata/layout.conf` (`key = value` lines without sections).
pub(crate) fn parse_kv_file(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            if !key.is_empty() {
                map.insert(key, v.trim().to_owned());
            }
        }
    }
    map
}

/// Parses `/var/lib/portage/preserved_libs_registry` JSON
/// (`{"cat/pkg:slot": ["cpv", "counter", ["/path", ...]]}`).
pub(crate) fn parse_preserved_libs_json(text: &str) -> Result<Vec<PreservedLib>, StoreError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut p = JsonCursor::new(trimmed, "preserved_libs_registry");
    p.expect(b'{')?;
    let mut out = Vec::new();
    p.ws();
    if p.eat(b'}') {
        return Ok(out);
    }
    loop {
        let key = p.string()?;
        p.expect(b':')?;
        p.expect(b'[')?;
        let cpv = p.string()?;
        p.expect(b',')?;
        let counter = p.string_or_int()?;
        p.expect(b',')?;
        p.expect(b'[')?;
        let mut paths = Vec::new();
        p.ws();
        if !p.eat(b']') {
            loop {
                paths.push(p.string()?);
                p.ws();
                if p.eat(b',') {
                    continue;
                }
                p.expect(b']')?;
                break;
            }
        }
        p.expect(b']')?;
        out.push(PreservedLib {
            key,
            cpv,
            counter,
            paths,
        });
        p.ws();
        if p.eat(b',') {
            continue;
        }
        p.expect(b'}')?;
        break;
    }
    Ok(out)
}

pub(super) struct JsonCursor<'a> {
    src_str: &'a str,
    src: &'a [u8],
    pos: usize,
    what: &'static str,
}

impl<'a> JsonCursor<'a> {
    pub(super) fn new(s: &'a str, what: &'static str) -> Self {
        Self {
            src_str: s,
            src: s.as_bytes(),
            pos: 0,
            what,
        }
    }

    pub(super) fn err(&self, reason: &str) -> StoreError {
        StoreError::Parse {
            what: self.what.to_owned(),
            line: None,
            reason: format!("{reason} at byte {}", self.pos),
        }
    }

    pub(super) fn ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    pub(super) fn is_eof(&mut self) -> bool {
        self.ws();
        self.pos >= self.src.len()
    }

    pub(super) fn eat(&mut self, b: u8) -> bool {
        self.ws();
        if self.src.get(self.pos) == Some(&b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    pub(super) fn expect(&mut self, b: u8) -> Result<(), StoreError> {
        if self.eat(b) {
            Ok(())
        } else {
            Err(self.err(&format!("expected '{}'", char::from(b))))
        }
    }

    fn string_or_int(&mut self) -> Result<String, StoreError> {
        self.ws();
        if self.src.get(self.pos) == Some(&b'"') {
            return self.string();
        }
        let start = self.pos;
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.err("expected string or integer"));
        }
        Ok(std::str::from_utf8(&self.src[start..self.pos])
            .unwrap()
            .to_owned())
    }

    fn parse_hex_u16(&mut self) -> Result<u16, StoreError> {
        let slice = self
            .src
            .get(self.pos..self.pos + 4)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| self.err("invalid \\u escape"))?;
        let val = u16::from_str_radix(slice, 16).map_err(|_| self.err("invalid \\u escape"))?;
        self.pos += 4;
        Ok(val)
    }

    pub(super) fn string(&mut self) -> Result<String, StoreError> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .src
                        .get(self.pos)
                        .ok_or_else(|| self.err("truncated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'u' => {
                            let unit = self.parse_hex_u16()?;
                            if (0xD800..=0xDBFF).contains(&unit) {
                                if self.src.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(self.err("unpaired UTF-16 high surrogate"));
                                }
                                self.pos += 2;
                                let low = self.parse_hex_u16()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid UTF-16 low surrogate"));
                                }
                                let cp = 0x10000
                                    + ((u32::from(unit) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| self.err("invalid surrogate scalar"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&unit) {
                                return Err(self.err("unpaired UTF-16 low surrogate"));
                            } else {
                                let ch = char::from_u32(u32::from(unit))
                                    .ok_or_else(|| self.err("invalid \\u escape"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("unknown JSON escape")),
                    }
                }
                0x00..=0x7F => out.push(char::from(b)),
                _ => {
                    // `self.src_str` is already validated UTF-8, so decoding the
                    // next scalar is O(1) instead of re-validating the tail.
                    let ch = self.src_str[self.pos - 1..]
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("invalid UTF-8"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8() - 1;
                }
            }
        }
        Err(self.err("unterminated string"))
    }
}
