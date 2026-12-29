//! Low-level config file parsers (INI `repos.conf`/`binrepos.conf`, Portage
//! `grabfile` + recursive directory walker, capped regular-file reader, and
//! `/var/lib/portage/preserved_libs_registry` JSON).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::StoreError;

/// Hard size ceiling for individual Portage config files (`make.conf`,
/// `repos.conf`, `package.*`, `sets.conf`, `preserved_libs_registry`).
pub(super) const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(test)]
pub(crate) use super::shell::parse_shell_vars;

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
    // Respect explicit user parallelism cap for Rust/Cargo builds (`E2-10`).
    if key == "CARGO_BUILD_JOBS" {
        return false;
    }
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

/// Opens `path` non-blockingly, verifies it is a regular file (`S_IFREG`),
/// optionally filters on `(dev, ino)` before reading, and enforces a hard
/// `max_bytes` upper bound on both `fstat` size and bytes streamed (blocking
/// FIFO hangs and `/dev/zero` or oversized-file OOM).
pub(super) fn read_regular_file_capped(
    path: &Path,
    max_bytes: u64,
    what: &str,
    accept_inode: impl FnOnce((u64, u64)) -> bool,
) -> Result<Option<Vec<u8>>, StoreError> {
    let io_err = |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(io_err)?;
    let meta = file.metadata().map_err(io_err)?;
    if !meta.is_file() {
        return Err(StoreError::Parse {
            what: what.to_owned(),
            line: None,
            reason: format!("{} is not a regular file", path.display()),
        });
    }
    if !accept_inode((meta.dev(), meta.ino())) {
        return Ok(None);
    }
    if meta.len() > max_bytes {
        return Err(StoreError::Parse {
            what: what.to_owned(),
            line: None,
            reason: format!(
                "{} exceeds {max_bytes}-byte size limit ({} bytes)",
                path.display(),
                meta.len()
            ),
        });
    }
    let cap = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() as u64 > max_bytes {
        return Err(StoreError::Parse {
            what: what.to_owned(),
            line: None,
            reason: format!("{} exceeds {max_bytes}-byte size limit", path.display()),
        });
    }
    Ok(Some(buf))
}

/// Reads a regular config file as UTF-8 (lossy, matching Portage
/// `errors="replace"`), enforcing [`MAX_CONFIG_FILE_BYTES`] and rejecting
/// non-regular files (FIFOs, devices, directories).
pub(crate) fn read_lossy(path: &Path) -> Result<String, StoreError> {
    let bytes = read_regular_file_capped(path, MAX_CONFIG_FILE_BYTES, "config file", |_| true)?
        .unwrap_or_default();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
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
        if !p.is_eof() {
            return Err(p.err("trailing bytes after JSON object"));
        }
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
        if !p.is_eof() {
            return Err(p.err("trailing bytes after JSON object"));
        }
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
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| self.err("invalid \\u escape"))?;
        let slice = self
            .src
            .get(self.pos..end)
            .filter(|s| s.iter().all(u8::is_ascii_hexdigit))
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| self.err("invalid \\u escape"))?;
        let val = u16::from_str_radix(slice, 16).map_err(|_| self.err("invalid \\u escape"))?;
        self.pos = end;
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
                                let pair_end = self
                                    .pos
                                    .checked_add(2)
                                    .ok_or_else(|| self.err("unpaired UTF-16 high surrogate"))?;
                                if self.src.get(self.pos..pair_end) != Some(b"\\u") {
                                    return Err(self.err("unpaired UTF-16 high surrogate"));
                                }
                                self.pos = pair_end;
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
