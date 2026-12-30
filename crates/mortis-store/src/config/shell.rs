//! Shell-style Portage config file parser (`make.globals`, `make.conf`,
//! `make.defaults`, `/etc/portage/env/*`) with bounded variable expansion,
//! `source` / `.` recursion & inode cycle guards, and Portage-compatible quote
//! and `${VAR}` handling.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::StoreError;

use super::parse::{MAX_CONFIG_FILE_BYTES, read_regular_file_capped};

/// Maximum nesting depth for shell `source` / `.` directives.
const MAX_SOURCE_DEPTH: usize = 32;

/// Maximum distinct files parsed via `source` / `.` within one top-level shell parse.
const MAX_SOURCE_FILES: usize = 256;

/// Maximum byte length of a single expanded variable value (blocks exponential
/// "billion laughs" and quadratic expansion bombs).
pub(crate) const MAX_SHELL_VALUE_BYTES: usize = 1024 * 1024;

/// Maximum cumulative bytes produced across variable values in one shell parse
/// or multi-file config load (`make.conf/`, `make.defaults/`, `env/`).
pub(crate) const MAX_SHELL_TOTAL_BYTES: usize = 16 * 1024 * 1024;

struct ShellCtx<'a> {
    base: &'a BTreeMap<String, String>,
    out: &'a mut BTreeMap<String, String>,
    visited_inodes: BTreeSet<(u64, u64)>,
    total_bytes: &'a mut usize,
    depth: usize,
    files_parsed: usize,
}

/// Parses shell-style Portage variable assignments (`make.globals`,
/// `make.conf`, `make.defaults`, `/etc/portage/env/*`), resolving `$VAR` and
/// `${VAR}` against `base` and earlier assignments in the same file, plus
/// `source <path>` / `. <path>` directives with inode cycle, depth, file-type,
/// and expansion-size guards.
pub(crate) fn parse_shell_file(
    path: &Path,
    base: &BTreeMap<String, String>,
    total_bytes: &mut usize,
) -> Result<BTreeMap<String, String>, StoreError> {
    let mut out = BTreeMap::new();
    let mut ctx = ShellCtx {
        base,
        out: &mut out,
        visited_inodes: BTreeSet::new(),
        total_bytes,
        depth: 0,
        files_parsed: 0,
    };
    parse_shell_file_inner(path, &mut ctx)?;
    Ok(out)
}

fn parse_shell_file_inner(path: &Path, ctx: &mut ShellCtx<'_>) -> Result<(), StoreError> {
    let what = path.display().to_string();
    if ctx.depth > MAX_SOURCE_DEPTH {
        return Err(StoreError::Parse {
            what,
            line: None,
            reason: format!("source nesting depth exceeds limit ({MAX_SOURCE_DEPTH})"),
        });
    }
    if ctx.files_parsed >= MAX_SOURCE_FILES {
        return Err(StoreError::Parse {
            what,
            line: None,
            reason: format!("sourced file count exceeds limit ({MAX_SOURCE_FILES})"),
        });
    }

    let bytes = match read_regular_file_capped(path, MAX_CONFIG_FILE_BYTES, &what, |dev_ino| {
        ctx.visited_inodes.insert(dev_ino)
    }) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(()),
        Err(StoreError::Io { source, .. })
            if matches!(
                source.kind(),
                ErrorKind::NotFound | ErrorKind::NotADirectory
            ) =>
        {
            if ctx.depth > 0 {
                return Err(StoreError::Parse {
                    what,
                    line: None,
                    reason: format!("sourced file not found: {}", path.display()),
                });
            }
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    ctx.files_parsed += 1;

    let text = String::from_utf8_lossy(&bytes);
    let dir = path.parent().unwrap_or(Path::new("."));
    parse_shell_str_inner(&text, &what, Some(dir), ctx)
}

/// Parses in-memory shell config text as if located at `path` (preserving
/// relative `source` resolution and inode cycle guards against `path`).
pub(crate) fn parse_shell_str_with_dir(
    text: &str,
    path: &Path,
    base: &BTreeMap<String, String>,
    total_bytes: &mut usize,
) -> Result<BTreeMap<String, String>, StoreError> {
    use std::os::unix::fs::MetadataExt;

    let mut out = BTreeMap::new();
    let mut visited_inodes = BTreeSet::new();
    if let Ok(meta) = std::fs::metadata(path) {
        visited_inodes.insert((meta.dev(), meta.ino()));
    }
    let mut ctx = ShellCtx {
        base,
        out: &mut out,
        visited_inodes,
        total_bytes,
        depth: 0,
        files_parsed: 1,
    };
    let what = path.display().to_string();
    let dir = path.parent().unwrap_or(Path::new("."));
    parse_shell_str_inner(text, &what, Some(dir), &mut ctx)?;
    Ok(out)
}

/// Pure string variant of [`parse_shell_file`] (ignores `source` directives).
#[cfg(test)]
pub(crate) fn parse_shell_vars(
    text: &str,
    base: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut total_bytes = 0usize;
    let mut ctx = ShellCtx {
        base,
        out: &mut out,
        visited_inodes: BTreeSet::new(),
        total_bytes: &mut total_bytes,
        depth: 0,
        files_parsed: 0,
    };
    let _ = parse_shell_str_inner(text, "<inline>", None, &mut ctx);
    out
}

fn parse_shell_str_inner(
    text: &str,
    what: &str,
    base_dir: Option<&Path>,
    ctx: &mut ShellCtx<'_>,
) -> Result<(), StoreError> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Skip leading whitespace, newlines, and `;` statement separators.
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b';') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // Comment extending to end of line.
        if bytes[i] == b'#' {
            skip_to_eol(bytes, &mut i);
            continue;
        }
        let word_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b';' | b'#')
        {
            i += 1;
        }
        let word = &text[word_start..i];
        // Direct assignment takes precedence over keyword dispatch so
        // `export=1` and `source=2` assign variables instead of invoking
        // `export`/`source` commands.
        if i < bytes.len() && bytes[i] == b'=' && is_shell_ident(word) {
            i += 1;
            let val = read_shell_value(text, &mut i, what, ctx)?;
            ctx.out.insert(word.to_owned(), val);
            continue;
        }
        if word == "export" {
            skip_hspaces(bytes, &mut i);
            let kstart = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'=' | b';' | b'#')
            {
                i += 1;
            }
            let key = &text[kstart..i];
            if i < bytes.len() && bytes[i] == b'=' && is_shell_ident(key) {
                i += 1;
                let val = read_shell_value(text, &mut i, what, ctx)?;
                ctx.out.insert(key.to_owned(), val);
            } else {
                skip_to_eol(bytes, &mut i);
            }
            continue;
        }
        if word == "source" || word == "." {
            if i < bytes.len() && bytes[i] == b'=' {
                // Reject malformed `.=val` instead of sourcing `./=val`.
                skip_to_eol(bytes, &mut i);
                continue;
            }
            skip_hspaces(bytes, &mut i);
            let target = read_shell_value(text, &mut i, what, ctx)?;
            if let Some(dir) = base_dir
                && !target.is_empty()
            {
                let p = if Path::new(&target).is_absolute() {
                    PathBuf::from(&target)
                } else {
                    dir.join(&target)
                };
                ctx.depth += 1;
                let res = parse_shell_file_inner(&p, ctx);
                ctx.depth -= 1;
                res?;
            }
            continue;
        }
        skip_to_eol(bytes, &mut i);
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

fn charge_shell_bytes(
    cur_val_len: usize,
    add: usize,
    what: &str,
    total_bytes: &mut usize,
) -> Result<(), StoreError> {
    if cur_val_len.saturating_add(add) > MAX_SHELL_VALUE_BYTES {
        return Err(StoreError::Parse {
            what: what.to_owned(),
            line: None,
            reason: format!("shell variable value exceeds {MAX_SHELL_VALUE_BYTES}-byte limit"),
        });
    }
    let next_total = total_bytes.saturating_add(add);
    if next_total > MAX_SHELL_TOTAL_BYTES {
        return Err(StoreError::Parse {
            what: what.to_owned(),
            line: None,
            reason: format!(
                "cumulative shell variable expansion exceeds {MAX_SHELL_TOTAL_BYTES}-byte limit"
            ),
        });
    }
    *total_bytes = next_total;
    Ok(())
}

fn push_shell_str(
    val: &mut String,
    s: &str,
    what: &str,
    total_bytes: &mut usize,
) -> Result<(), StoreError> {
    charge_shell_bytes(val.len(), s.len(), what, total_bytes)?;
    val.push_str(s);
    Ok(())
}

fn push_shell_char(
    val: &mut String,
    ch: char,
    what: &str,
    total_bytes: &mut usize,
) -> Result<(), StoreError> {
    charge_shell_bytes(val.len(), ch.len_utf8(), what, total_bytes)?;
    val.push(ch);
    Ok(())
}

fn read_shell_value(
    text: &str,
    i: &mut usize,
    what: &str,
    ctx: &mut ShellCtx<'_>,
) -> Result<String, StoreError> {
    let bytes = text.as_bytes();
    let mut val = String::new();
    while *i < bytes.len() {
        match bytes[*i] {
            b'\n' => {
                *i += 1;
                break;
            }
            b'\r' => {
                *i += 1;
            }
            b'#' => {
                // Any unquoted `#` begins a comment to EOL (matching Portage
                // `getconfig` / Python `shlex`).
                skip_to_eol(bytes, i);
                break;
            }
            b' ' | b'\t' | b';' => {
                // Unquoted whitespace or `;` terminates this value word so
                // subsequent assignments on the same line (`FOO="a" BAR="b"`)
                // are parsed by the outer statement loop.
                break;
            }
            b'\'' => {
                *i += 1;
                let start = *i;
                while *i < bytes.len() && bytes[*i] != b'\'' {
                    *i += 1;
                }
                if *i >= bytes.len() {
                    return Err(StoreError::Parse {
                        what: what.to_owned(),
                        line: None,
                        reason: "unterminated single quote".to_owned(),
                    });
                }
                push_shell_str(&mut val, &text[start..*i], what, ctx.total_bytes)?;
                *i += 1;
            }
            b'"' => {
                *i += 1;
                let mut closed = false;
                while *i < bytes.len() {
                    if bytes[*i] == b'"' {
                        *i += 1;
                        closed = true;
                        break;
                    }
                    match bytes[*i] {
                        b'\\' if *i + 1 < bytes.len() => {
                            let next = bytes[*i + 1];
                            if next == b'\n' {
                                *i += 2;
                            } else if next == b'\r' && bytes.get(*i + 2) == Some(&b'\n') {
                                *i += 3;
                            } else if matches!(next, b'"' | b'\\' | b'$' | b'`') {
                                push_shell_char(&mut val, char::from(next), what, ctx.total_bytes)?;
                                *i += 2;
                            } else {
                                push_shell_char(&mut val, '\\', what, ctx.total_bytes)?;
                                *i += 1;
                            }
                        }
                        b'$' => expand_var(text, i, what, ctx, &mut val)?,
                        b'\n' => {
                            // Match Portage `varexpand` (`portage/util/__init__.py:936-939`):
                            // fold unescaped multiline newlines inside double quotes to spaces.
                            push_shell_char(&mut val, ' ', what, ctx.total_bytes)?;
                            *i += 1;
                        }
                        b'\r' => *i += 1,
                        _ => {
                            let ch = text[*i..].chars().next().unwrap();
                            push_shell_char(&mut val, ch, what, ctx.total_bytes)?;
                            *i += ch.len_utf8();
                        }
                    }
                }
                if !closed {
                    return Err(StoreError::Parse {
                        what: what.to_owned(),
                        line: None,
                        reason: "unterminated double quote".to_owned(),
                    });
                }
            }
            b'\\' if *i + 1 < bytes.len() => {
                let next = bytes[*i + 1];
                if next == b'\n' {
                    *i += 2;
                } else if next == b'\r' && bytes.get(*i + 2) == Some(&b'\n') {
                    *i += 3;
                } else if let Some(ch) = text[*i + 1..].chars().next() {
                    push_shell_char(&mut val, ch, what, ctx.total_bytes)?;
                    *i += 1 + ch.len_utf8();
                } else {
                    *i += 1;
                }
            }
            b'$' => {
                expand_var(text, i, what, ctx, &mut val)?;
            }
            _ => {
                let ch = text[*i..].chars().next().unwrap();
                push_shell_char(&mut val, ch, what, ctx.total_bytes)?;
                *i += ch.len_utf8();
            }
        }
    }
    Ok(val)
}

fn expand_var(
    text: &str,
    i: &mut usize,
    what: &str,
    ctx: &mut ShellCtx<'_>,
    out: &mut String,
) -> Result<(), StoreError> {
    let bytes = text.as_bytes();
    *i += 1; // consume `$`
    if *i >= bytes.len() {
        return push_shell_char(out, '$', what, ctx.total_bytes);
    }
    let name = if bytes[*i] == b'{' {
        *i += 1;
        let start = *i;
        // Match Portage `varexpand`: scan only identifier chars `[A-Za-z0-9_]`
        // so an unclosed `${` never swallows quotes, newlines, or later lines.
        while *i < bytes.len() && (bytes[*i].is_ascii_alphanumeric() || bytes[*i] == b'_') {
            *i += 1;
        }
        let n = &text[start..*i];
        if bytes.get(*i) == Some(&b'}') {
            *i += 1;
            n
        } else {
            return Ok(());
        }
    } else if bytes[*i].is_ascii_alphabetic() || bytes[*i] == b'_' {
        let start = *i;
        while *i < bytes.len() && (bytes[*i].is_ascii_alphanumeric() || bytes[*i] == b'_') {
            *i += 1;
        }
        &text[start..*i]
    } else {
        return push_shell_char(out, '$', what, ctx.total_bytes);
    };
    if !name.is_empty()
        && let Some(v) = ctx.out.get(name).or_else(|| ctx.base.get(name))
    {
        push_shell_str(out, v, what, ctx.total_bytes)?;
    }
    Ok(())
}
