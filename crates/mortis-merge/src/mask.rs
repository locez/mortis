//! Pure-Rust `INSTALL_MASK` (`nodoc`/`noman`/`noinfo`) and `FEATURES=sfperms`
//! image filters matching Portage 3.0.83 `install_mask.py` and
//! `misc-functions.sh:preinst_sfperms`.

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::MergeError;
use crate::sys_unix::fnmatch_bytes;

#[derive(Debug, Clone)]
struct MaskRule {
    inclusive: bool,
    anchored: bool,
    pattern: String,
}

/// Restores read-only directory modes bottom-up on scope exit (silently
/// skipping directories that were successfully removed by `INSTALL_MASK`).
struct DirModeRestore(Vec<(PathBuf, u32)>);

impl DirModeRestore {
    fn unlock_if_readonly(&mut self, dir: &Path) {
        if let Ok(meta) = fs::symlink_metadata(dir) {
            let mode = meta.mode() & 0o7777;
            if (mode & 0o200) == 0
                && fs::set_permissions(dir, Permissions::from_mode(mode | 0o300)).is_ok()
            {
                self.0.push((dir.to_path_buf(), mode));
            }
        }
    }
}

impl Drop for DirModeRestore {
    fn drop(&mut self) {
        for (dir, mode) in self.0.iter().rev() {
            let _ = fs::set_permissions(dir, Permissions::from_mode(*mode));
        }
    }
}

/// Removes files, symlinks, and empty directories under `${ED}` matching
/// Portage `INSTALL_MASK` rules (path prefixes `/usr/share/doc`, globs `*.la`,
/// and `-pattern` negations, evaluated in order).
pub fn apply_install_mask(
    image_dir: &Path,
    eprefix: &str,
    patterns: &[String],
) -> Result<(), MergeError> {
    let eprefix_clean = eprefix.trim_matches('/');
    let rules = parse_rules(patterns, eprefix_clean);
    if rules.is_empty() {
        return Ok(());
    }
    let ed_dir = if eprefix_clean.is_empty() {
        image_dir.to_path_buf()
    } else {
        image_dir.join(eprefix_clean)
    };
    if !ed_dir.is_dir() {
        return Ok(());
    }

    let mut mode_guard = DirModeRestore(Vec::new());
    mode_guard.unlock_if_readonly(&ed_dir);
    let mut todo: Vec<(PathBuf, String)> = vec![(ed_dir.clone(), String::new())];
    let mut dir_stack: Vec<(PathBuf, String)> = Vec::new();
    while let Some((dir, rel_prefix)) = todo.pop() {
        if !rel_prefix.is_empty() {
            dir_stack.push((dir.clone(), rel_prefix.clone()));
        }
        let entries = fs::read_dir(&dir).map_err(|e| io_err(&dir, e))?;
        for entry in entries {
            let entry = entry.map_err(|e| io_err(&dir, e))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let meta = fs::symlink_metadata(&path).map_err(|e| io_err(&path, e))?;
            if meta.file_type().is_dir() {
                mode_guard.unlock_if_readonly(&path);
                todo.push((path, rel));
            } else if matches_rules(&rules, &rel, false) {
                fs::remove_file(&path).map_err(|e| io_err(&path, e))?;
            }
        }
    }

    // Remove matched directories bottom-up (silently leaving non-empty dirs
    // whose children were retained by a `-negation` rule).
    while let Some((dir_path, rel)) = dir_stack.pop() {
        let dir_rel = format!("{rel}/");
        if matches_rules(&rules, &dir_rel, true) {
            let _ = fs::remove_dir(&dir_path);
        }
    }

    // Match `vartree.py:4536-4539`: clean empty `usr/share` when nodoc/noman/noinfo ran.
    if rules.iter().any(|r| {
        r.inclusive
            && r.anchored
            && matches!(
                r.pattern.trim_end_matches('/'),
                "usr/share/doc" | "usr/share/man" | "usr/share/info"
            )
    }) {
        let _ = fs::remove_dir(ed_dir.join("usr/share"));
    }
    Ok(())
}

/// Applies Portage `FEATURES=sfperms` (`preinst_sfperms`) on regular files under
/// `image_dir`: strips `o+r` on setgid or setuid+setgid files (`& !0o004`), and
/// strips `go+r` on setuid-only files (`& !0o044`).
pub fn apply_sfperms(image_dir: &Path) -> Result<(), MergeError> {
    if !image_dir.is_dir() {
        return Ok(());
    }
    let mut stack = vec![image_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| io_err(&dir, e))? {
            let entry = entry.map_err(|e| io_err(&dir, e))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| io_err(&path, e))?;
            let ft = meta.file_type();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let mode = meta.mode() & 0o7777;
                let masked = sfperms_mode(mode);
                if masked != mode {
                    fs::set_permissions(&path, Permissions::from_mode(masked))
                        .map_err(|e| io_err(&path, e))?;
                }
            }
        }
    }
    Ok(())
}

fn sfperms_mode(mode: u32) -> u32 {
    let suid = mode & 0o4000 != 0;
    let sgid = mode & 0o2000 != 0;
    match (suid, sgid) {
        (true, true) | (false, true) => mode & !0o004,
        (true, false) => mode & !0o044,
        (false, false) => mode,
    }
}

fn parse_rules(patterns: &[String], eprefix_clean: &str) -> Vec<MaskRule> {
    let mut rules = Vec::new();
    for raw in patterns {
        for tok in raw.split_whitespace() {
            let (inclusive, rest) = match tok.strip_prefix('-') {
                Some(r) => (false, r),
                None => (true, tok),
            };
            if rest.is_empty() {
                continue;
            }
            if let Some(abs) = rest.strip_prefix('/') {
                let stripped = strip_synthetic_eprefix(abs, eprefix_clean).trim_start_matches('/');
                if !stripped.is_empty() {
                    rules.push(MaskRule {
                        inclusive,
                        anchored: true,
                        pattern: stripped.to_owned(),
                    });
                }
            } else {
                rules.push(MaskRule {
                    inclusive,
                    anchored: false,
                    pattern: rest.to_owned(),
                });
            }
        }
    }
    rules
}

/// User `INSTALL_MASK` patterns are always `${ED}`-relative (Portage
/// `install_mask.py:100`), so never strip `eprefix` from arbitrary user paths
/// (e.g. `INSTALL_MASK="/opt/app"` under `EPREFIX=/opt`). Only strip `eprefix`
/// for the synthetic `nodoc`/`noman`/`noinfo` tokens emitted with `${EPREFIX}`
/// (`misc-functions.sh:392`, `lib.rs:180`, `transaction.rs:757`).
fn strip_synthetic_eprefix<'a>(abs_no_slash: &'a str, eprefix_clean: &str) -> &'a str {
    if eprefix_clean.is_empty() {
        return abs_no_slash;
    }
    if let Some(rest) = abs_no_slash
        .strip_prefix(eprefix_clean)
        .and_then(|r| r.strip_prefix('/'))
    {
        let sub = rest.trim_start_matches('/');
        if matches!(
            sub.trim_end_matches('/'),
            "usr/share/doc" | "usr/share/man" | "usr/share/info"
        ) {
            return sub;
        }
    }
    abs_no_slash
}

fn matches_rules(rules: &[MaskRule], rel: &str, is_dir: bool) -> bool {
    let mut matched = false;
    let basename = if is_dir {
        ""
    } else {
        rel.rsplit('/').next().unwrap_or(rel)
    };
    for rule in rules {
        let hit = if rule.anchored {
            let trimmed = rule.pattern.trim_end_matches('/');
            let exact = if is_dir {
                format!("{trimmed}/")
            } else {
                rule.pattern.clone()
            };
            let under = format!("{trimmed}/*");
            fnmatch_bytes(exact.as_bytes(), rel.as_bytes())
                || fnmatch_bytes(under.as_bytes(), rel.as_bytes())
        } else {
            // For directories `basename` is `""`, matching Portage
            // `install_mask.py` `fnmatch("", pattern)` (e.g. `*` removes empty dirs).
            fnmatch_bytes(rule.pattern.as_bytes(), basename.as_bytes())
        };
        if hit {
            matched = rule.inclusive;
        }
    }
    matched
}

fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sfperms_bitmasks_match_portage_preinst_sfperms() {
        assert_eq!(sfperms_mode(0o4755), 0o4711);
        assert_eq!(sfperms_mode(0o2755), 0o2751);
        assert_eq!(sfperms_mode(0o6755), 0o6751);
        assert_eq!(sfperms_mode(0o0755), 0o0755);
        assert_eq!(sfperms_mode(0o0644), 0o0644);
    }

    #[test]
    fn fnmatch_handles_globs_and_character_classes() {
        assert!(fnmatch_bytes(b"*.la", b"libfoo.la"));
        assert!(fnmatch_bytes(b"*.py[co]", b"mod.pyc"));
        assert!(fnmatch_bytes(b"*.py[co]", b"mod.pyo"));
        assert!(!fnmatch_bytes(b"*.py[co]", b"mod.py"));
        assert!(fnmatch_bytes(
            b"usr/share/doc/*",
            b"usr/share/doc/pkg/README"
        ));
        assert!(fnmatch_bytes(b"[!a-z]*.txt", b"1abc.txt"));
        assert!(!fnmatch_bytes(b"[!a-z]*.txt", b"abc.txt"));
    }
}
