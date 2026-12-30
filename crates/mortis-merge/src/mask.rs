//! Pure-Rust `INSTALL_MASK` (`nodoc`/`noman`/`noinfo`) and `FEATURES=sfperms`
//! image filters matching Portage 3.0.83 `install_mask.py` and
//! `misc-functions.sh:preinst_sfperms`.

use std::ffi::{CString, OsStr};
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::MergeError;
use crate::safe_fs::{
    dup_cloexec, fchmod_fd, fchmod_regular_at_nofollow, fstat_fd, fstatat_nofollow,
    open_dir_nofollow, openat_dir_nofollow, read_dir_names_fd, unlinkat_entry,
};
use crate::sys_unix::fnmatch_bytes;

#[derive(Debug, Clone)]
struct MaskRule {
    inclusive: bool,
    anchored: bool,
    pattern: String,
}

/// Restores read-only directory modes bottom-up on scope exit via `fchmod(2)` on
/// pinned `O_NOFOLLOW` directory descriptors (zero symlink-following `chmod`
/// TOCTOU window, `SEC-4`).
struct DirModeRestore(Vec<(OwnedFd, u32)>);

impl DirModeRestore {
    fn unlock_if_readonly(&mut self, dir_fd: &OwnedFd, path_ctx: &Path) {
        if let Ok(st) = fstat_fd(dir_fd.as_raw_fd(), path_ctx) {
            let mode = st.st_mode & 0o7777;
            if (mode & 0o200) == 0
                && fchmod_fd(dir_fd.as_raw_fd(), mode | 0o300, path_ctx).is_ok()
                && let Ok(dup) = dup_cloexec(dir_fd.as_raw_fd(), path_ctx)
            {
                self.0.push((dup, mode));
            }
        }
    }
}

impl Drop for DirModeRestore {
    fn drop(&mut self) {
        for (fd, mode) in self.0.iter().rev() {
            let _ = fchmod_fd(fd.as_raw_fd(), *mode, Path::new(""));
        }
    }
}

/// Removes files, symlinks, and empty directories under `${ED}` matching
/// Portage `INSTALL_MASK` rules (path prefixes `/usr/share/doc`, globs `*.la`,
/// and `-pattern` negations, evaluated in order) using `openat(O_NOFOLLOW)` +
/// `fchmod` + `unlinkat` (`SEC-4`).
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
    let ed_fd = match open_dir_nofollow(&ed_dir) {
        Ok(fd) => fd,
        Err(MergeError::Io { ref source, .. })
            if matches!(
                source.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
            ) =>
        {
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    let mut mode_guard = DirModeRestore(Vec::new());
    mode_guard.unlock_if_readonly(&ed_fd, &ed_dir);
    let mut todo: Vec<(OwnedFd, PathBuf, String)> = vec![(
        dup_cloexec(ed_fd.as_raw_fd(), &ed_dir)?,
        ed_dir.clone(),
        String::new(),
    )];
    let mut dir_stack: Vec<(OwnedFd, CString, PathBuf, String)> = Vec::new();

    while let Some((dir_fd, dir_path, rel_prefix)) = todo.pop() {
        let names = read_dir_names_fd(dir_fd.as_raw_fd(), &dir_path)?;
        for name in names {
            let child_path = dir_path.join(OsStr::from_bytes(name.as_bytes()));
            let name_str = String::from_utf8_lossy(name.as_bytes());
            let rel = if rel_prefix.is_empty() {
                name_str.into_owned()
            } else {
                format!("{rel_prefix}/{name_str}")
            };
            let st = match fstatat_nofollow(dir_fd.as_raw_fd(), &name, &child_path) {
                Ok(s) => s,
                Err(MergeError::Io { ref source, .. }) if source.kind() == ErrorKind::NotFound => {
                    continue;
                }
                Err(e) => return Err(e),
            };
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                match openat_dir_nofollow(dir_fd.as_raw_fd(), &name, &child_path) {
                    Ok(sub_fd) => {
                        mode_guard.unlock_if_readonly(&sub_fd, &child_path);
                        let parent_dup = dup_cloexec(dir_fd.as_raw_fd(), &dir_path)?;
                        dir_stack.push((parent_dup, name, child_path.clone(), rel.clone()));
                        todo.push((sub_fd, child_path, rel));
                    }
                    Err(MergeError::Io { ref source, .. })
                        if matches!(
                            source.raw_os_error(),
                            Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
                        ) => {}
                    Err(e) => return Err(e),
                }
            } else if matches_rules(&rules, &rel, false) {
                unlinkat_entry(dir_fd.as_raw_fd(), &name, false, &child_path)?;
            }
        }
    }

    // Remove matched directories bottom-up via `unlinkat(..., AT_REMOVEDIR)`
    // (silently leaving non-empty dirs retained by a `-negation` rule).
    while let Some((parent_fd, name, dir_path, rel)) = dir_stack.pop() {
        let dir_rel = format!("{rel}/");
        if matches_rules(&rules, &dir_rel, true) {
            let _ = unlinkat_entry(parent_fd.as_raw_fd(), &name, true, &dir_path);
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
        let usr_c = CString::new("usr").unwrap();
        let share_c = CString::new("share").unwrap();
        let usr_path = ed_dir.join("usr");
        if let Ok(usr_fd) = openat_dir_nofollow(ed_fd.as_raw_fd(), &usr_c, &usr_path) {
            let _ = unlinkat_entry(usr_fd.as_raw_fd(), &share_c, true, &usr_path.join("share"));
        }
    }
    Ok(())
}

/// Applies Portage `FEATURES=sfperms` (`preinst_sfperms`) on regular files under
/// `image_dir` using `openat(O_NOFOLLOW)` + `fchmod(2)` (`SEC-4`): strips `o+r`
/// on setgid or setuid+setgid files (`& !0o004`), and strips `go+r` on
/// setuid-only files (`& !0o044`).
pub fn apply_sfperms(image_dir: &Path) -> Result<(), MergeError> {
    let root_fd = match open_dir_nofollow(image_dir) {
        Ok(fd) => fd,
        Err(MergeError::Io { ref source, .. })
            if matches!(
                source.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
            ) =>
        {
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let mut stack = vec![(root_fd, image_dir.to_path_buf())];
    while let Some((dir_fd, dir_path)) = stack.pop() {
        for name in read_dir_names_fd(dir_fd.as_raw_fd(), &dir_path)? {
            let child_path = dir_path.join(OsStr::from_bytes(name.as_bytes()));
            let st = match fstatat_nofollow(dir_fd.as_raw_fd(), &name, &child_path) {
                Ok(s) => s,
                Err(MergeError::Io { ref source, .. }) if source.kind() == ErrorKind::NotFound => {
                    continue;
                }
                Err(e) => return Err(e),
            };
            match st.st_mode & libc::S_IFMT {
                libc::S_IFDIR => {
                    match openat_dir_nofollow(dir_fd.as_raw_fd(), &name, &child_path) {
                        Ok(sub_fd) => stack.push((sub_fd, child_path)),
                        Err(MergeError::Io { ref source, .. })
                            if matches!(
                                source.raw_os_error(),
                                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
                            ) => {}
                        Err(e) => return Err(e),
                    }
                }
                libc::S_IFREG => {
                    let mode = st.st_mode & 0o7777;
                    if sfperms_mode(mode) != mode {
                        fchmod_regular_at_nofollow(
                            dir_fd.as_raw_fd(),
                            &name,
                            &child_path,
                            sfperms_mode,
                        )?;
                    }
                }
                _ => {}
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
