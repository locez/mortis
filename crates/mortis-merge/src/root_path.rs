//! `ROOT`-confined path resolution and lexical `..` sanitization.
//!
//! Ensures operations against `ROOT != /` (e.g. `ROOT=/mnt/gentoo`) never
//! escape onto the host filesystem when traversing absolute symlinks such as
//! `/var/run -> /run`, `/bin -> /usr/bin`, or `/etc/mtab -> /proc/self/mounts`,
//! or malformed `..` components in VDB `CONTENTS`.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::MergeError;

/// Linux `MAXSYMLINK` (`MAXSYMLINKS`) upper bound for confined symlink traversal.
pub(crate) const MAX_SYMLINK_HOPS: usize = 40;

/// Merged-usr parent directory + filename identity key.
pub(crate) type ParentKey = (u64, u64, OsString);

/// Lexically normalizes `path` (collapsing `.` and `..` without touching disk).
pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Normalizes a root-relative path string into a clean leading-`/` path,
/// clamping `..` at `/` so it can never escape above `ROOT`.
pub(crate) fn normalize_rel_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(s) => {
                if let Some(t) = s.to_str() {
                    parts.push(t);
                }
            }
            Component::ParentDir => {
                parts.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Resolves root-relative path `rel` strictly inside `root`.
///
/// Intermediate symlinks (and the final component when `follow_final` is true)
/// are expanded iteratively:
/// - Absolute symlink targets reset resolution to `root` (never host `/`).
/// - `..` components clamp at `root` (never escaping above `root`).
/// - Exceeding [`MAX_SYMLINK_HOPS`] when encountering another symlink fails
///   closed with `ELOOP` (never pushing an unexpanded symlink onto the path).
/// - Non-existent trailing components are preserved lexically inside `root`.
pub(crate) fn resolve_in_root_rel(
    root: &Path,
    rel: &str,
    follow_final: bool,
) -> Result<PathBuf, MergeError> {
    let root_norm = normalize_lexical(root);
    let mut pending = VecDeque::new();
    push_path_components_back(&mut pending, Path::new(rel));
    let mut hops = 0usize;
    resolve_pending(&root_norm, pending, follow_final, &mut hops)
}

/// Resolves `path` strictly inside `root` when `path` is under `root` (or
/// relative). Absolute paths outside `root` fail closed with `PermissionDenied`.
///
/// Intermediate symlinks (and the final component when `follow_final` is `true`)
/// are expanded iteratively while confining absolute targets and `..` clamping
/// strictly inside `root`, failing closed with `ELOOP` if symlink hops exceed
/// the kernel symlink limit.
pub fn resolve_in_root_path(
    root: &Path,
    path: &Path,
    follow_final: bool,
) -> Result<PathBuf, MergeError> {
    let mut hops = 0usize;
    resolve_in_root_path_budget(root, path, follow_final, &mut hops)
}

/// Like [`resolve_in_root_path`], sharing a caller-owned symlink hop counter so
/// multi-segment directory walks enforce one combined [`MAX_SYMLINK_HOPS`] budget.
pub(crate) fn resolve_in_root_path_budget(
    root: &Path,
    path: &Path,
    follow_final: bool,
    hops: &mut usize,
) -> Result<PathBuf, MergeError> {
    let root_norm = normalize_lexical(root);
    let path_norm = normalize_lexical(path);
    if let Ok(rel) = path_norm.strip_prefix(&root_norm) {
        let mut pending = VecDeque::new();
        push_path_components_back(&mut pending, rel);
        resolve_pending(&root_norm, pending, follow_final, hops)
    } else if !path.is_absolute() {
        let mut pending = VecDeque::new();
        push_path_components_back(&mut pending, path);
        resolve_pending(&root_norm, pending, follow_final, hops)
    } else {
        Err(MergeError::Io {
            path: path_norm,
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("path escapes root '{}'", root_norm.display()),
            ),
        })
    }
}

/// Computes the merged-usr `(parent_dev, parent_ino, basename)` key for a
/// root-relative path without allowing symlinks inside `root` to escape onto
/// the host filesystem.
pub(crate) fn parent_key_in_root(root: &Path, rel: &str) -> Option<ParentKey> {
    let resolved = resolve_in_root_rel(root, rel, false).ok()?;
    let root_norm = normalize_lexical(root);
    if resolved == root_norm {
        return None;
    }
    let basename = resolved.file_name()?.to_os_string();
    let parent = resolved.parent()?;
    // `parent` has every symlink inside `root` already expanded by `resolve_in_root_rel`,
    // so `fs::metadata(parent)` only traverses `root`'s own host prefix, never escaping.
    let meta = fs::metadata(parent).ok()?;
    Some((meta.dev(), meta.ino(), basename))
}

/// Computes the merged-usr `ParentKey` for an already-`resolve_in_root`-confined path.
pub(crate) fn parent_key_confined(resolved: &Path) -> Option<ParentKey> {
    let basename = resolved.file_name()?.to_os_string();
    let parent = resolved.parent()?;
    let meta = fs::metadata(parent).ok()?;
    Some((meta.dev(), meta.ino(), basename))
}

/// Joins a root-relative path string lexically beneath `root_norm` WITHOUT
/// resolving intermediate symlinks (matching Portage `ConfigProtect`'s lexical
/// `normalize_path(os.path.join(myroot, ...))`).
pub(crate) fn join_logical_in_root(root_norm: &Path, rel: &str) -> PathBuf {
    let norm = normalize_rel_path(rel);
    if norm == "/" {
        root_norm.to_path_buf()
    } else {
        root_norm.join(norm.trim_start_matches('/'))
    }
}

/// Resolves `rel_under_eroot` under `eroot` strictly confined inside `root`,
/// failing closed if `eroot` escapes `root`, if symlink traversal exceeds
/// [`MAX_SYMLINK_HOPS`], OR if the resolved final leaf itself is a symlink (`SEC-5`).
pub(crate) fn resolve_state_path_in_root(
    root: &Path,
    eroot: &Path,
    rel_under_eroot: &str,
) -> Result<PathBuf, MergeError> {
    let root_norm = normalize_lexical(root);
    let eroot_norm = normalize_lexical(eroot);
    if eroot_norm.strip_prefix(&root_norm).is_err() {
        return Err(MergeError::InvalidInput(format!(
            "eroot '{}' is not under root '{}'",
            eroot_norm.display(),
            root_norm.display()
        )));
    }
    let candidate = eroot_norm.join(rel_under_eroot.trim_start_matches('/'));
    let resolved = resolve_in_root_path(&root_norm, &candidate, false)?;
    if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(MergeError::Io {
            path: resolved,
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink state leaf for '{rel_under_eroot}'"),
            ),
        });
    }
    Ok(resolved)
}

/// Resolves `vdb_dir` strictly inside `root` whenever `vdb_dir` lies under
/// `root`, rejecting symlink leaves (`SEC-5`).
pub(crate) fn resolve_vdb_dir_in_root(root: &Path, vdb_dir: &Path) -> Result<PathBuf, MergeError> {
    let root_norm = normalize_lexical(root);
    let vdb_norm = normalize_lexical(vdb_dir);
    let resolved = if vdb_norm.starts_with(&root_norm) {
        resolve_in_root_path(&root_norm, &vdb_norm, false)?
    } else {
        vdb_norm
    };
    if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(MergeError::Io {
            path: resolved,
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing symlink VDB directory",
            ),
        });
    }
    Ok(resolved)
}

/// Strips `root` from a confined path and returns a clean leading-`/` string.
pub(crate) fn strip_root_rel(root: &Path, abs: &Path) -> String {
    let root_norm = normalize_lexical(root);
    let abs_norm = normalize_lexical(abs);
    let rel = abs_norm
        .strip_prefix(&root_norm)
        .unwrap_or(&abs_norm)
        .to_string_lossy();
    normalize_rel_path(&rel)
}

pub(crate) fn eprefix_for(config: &crate::MergeConfig) -> String {
    config
        .eroot
        .strip_prefix(&config.root)
        .ok()
        .map(|p| p.to_string_lossy().trim_matches('/').to_owned())
        .unwrap_or_default()
}

fn is_under_eroot_dir(path: &str, eprefix: &str, dir_comps: &[&str]) -> bool {
    fn has_dir_prefix<'a>(mut it: impl Iterator<Item = &'a str>, dir_comps: &[&str]) -> bool {
        for &want in dir_comps {
            if it.next() != Some(want) {
                return false;
            }
        }
        it.next().is_some()
    }

    let comps = || path.split('/').filter(|s| !s.is_empty());
    if has_dir_prefix(comps(), dir_comps) {
        return true;
    }
    let mut ep_it = eprefix.split('/').filter(|s| !s.is_empty()).peekable();
    if ep_it.peek().is_none() {
        return false;
    }
    let mut it = comps();
    for ep_comp in ep_it {
        if it.next() != Some(ep_comp) {
            return false;
        }
    }
    has_dir_prefix(it, dir_comps)
}

fn is_exact_eroot_file(path: &str, eprefix: &str, file_comps: &[&str]) -> bool {
    fn eq_comps<'a>(mut it: impl Iterator<Item = &'a str>, want: &[&str]) -> bool {
        for &w in want {
            if it.next() != Some(w) {
                return false;
            }
        }
        it.next().is_none()
    }

    let comps = || path.split('/').filter(|s| !s.is_empty());
    if eq_comps(comps(), file_comps) {
        return true;
    }
    let mut ep_it = eprefix.split('/').filter(|s| !s.is_empty()).peekable();
    if ep_it.peek().is_none() {
        return false;
    }
    let mut it = comps();
    for ep_comp in ep_it {
        if it.next() != Some(ep_comp) {
            return false;
        }
    }
    eq_comps(it, file_comps)
}

pub(crate) fn is_env_d_path(path: &str, eprefix: &str) -> bool {
    is_under_eroot_dir(path, eprefix, &["etc", "env.d"])
}

pub(crate) fn is_ld_so_conf_path(path: &str, eprefix: &str) -> bool {
    is_exact_eroot_file(path, eprefix, &["etc", "ld.so.conf"])
        || is_under_eroot_dir(path, eprefix, &["etc", "ld.so.conf.d"])
}

pub(crate) fn is_info_dir_path(path: &str, eprefix: &str) -> bool {
    is_info_dir_path_with(path, eprefix, &[])
}

pub(crate) fn is_info_dir_path_with(path: &str, eprefix: &str, extra_info_dirs: &[String]) -> bool {
    if is_under_eroot_dir(path, eprefix, &["usr", "share", "info"]) {
        return true;
    }
    for raw_dir in extra_info_dirs {
        let comps: Vec<&str> = raw_dir
            .trim()
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if !comps.is_empty() && is_under_eroot_dir(path, eprefix, &comps) {
            return true;
        }
    }
    false
}

pub(crate) fn is_shared_lib_path(path: &str) -> bool {
    let Some(name) = Path::new(path).file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.ends_with(".so") || name.contains(".so.")
}

/// Returns true when `eprefix` is non-empty and `path` equals `eprefix` or is
/// an ancestor directory above `eprefix` (Portage never records or unmerges the
/// prefix offset directories themselves in VDB `CONTENTS`, `vartree.py:2969`).
pub(crate) fn is_eprefix_or_ancestor(path: &str, eprefix: &str) -> bool {
    let ep = eprefix.trim_matches('/');
    if ep.is_empty() {
        return false;
    }
    let norm = normalize_rel_path(path);
    let rel = norm.trim_start_matches('/');
    rel.is_empty()
        || rel == ep
        || ep
            .strip_prefix(rel)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub(crate) fn symlink_target_exists(root_norm: &Path, dest: &Path, target: &Path) -> bool {
    let resolved = if target.is_absolute() {
        resolve_in_root_rel(root_norm, &target.to_string_lossy(), false)
    } else {
        let base_rel = dest
            .parent()
            .and_then(|p| p.strip_prefix(root_norm).ok())
            .unwrap_or(Path::new(""));
        let joined = base_rel.join(target);
        resolve_in_root_rel(root_norm, &joined.to_string_lossy(), false)
    };
    resolved.is_ok_and(|p| fs::symlink_metadata(p).is_ok())
}

#[derive(Debug, Clone)]
enum PendingComp {
    Parent,
    Normal(OsString),
}

fn push_path_components_back(queue: &mut VecDeque<PendingComp>, path: &Path) {
    for comp in path.components() {
        match comp {
            Component::Normal(s) => queue.push_back(PendingComp::Normal(s.to_os_string())),
            Component::ParentDir => queue.push_back(PendingComp::Parent),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
}

fn push_path_components_front(queue: &mut VecDeque<PendingComp>, path: &Path) {
    let mut items = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => items.push(PendingComp::Normal(s.to_os_string())),
            Component::ParentDir => items.push(PendingComp::Parent),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    for item in items.into_iter().rev() {
        queue.push_front(item);
    }
}

fn resolve_pending(
    root_norm: &Path,
    mut pending: VecDeque<PendingComp>,
    follow_final: bool,
    hops: &mut usize,
) -> Result<PathBuf, MergeError> {
    let mut stack: Vec<OsString> = Vec::new();

    while let Some(comp) = pending.pop_front() {
        match comp {
            PendingComp::Parent => {
                stack.pop();
            }
            PendingComp::Normal(seg) => {
                let should_follow = follow_final || !pending.is_empty();
                if should_follow {
                    let cand = join_stack(root_norm, &stack, Some(&seg));
                    match fs::symlink_metadata(&cand) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            if *hops >= MAX_SYMLINK_HOPS {
                                return Err(MergeError::Io {
                                    path: cand,
                                    source: io::Error::from_raw_os_error(libc::ELOOP),
                                });
                            }
                            let target = fs::read_link(&cand).map_err(|source| MergeError::Io {
                                path: cand.clone(),
                                source,
                            })?;
                            *hops += 1;
                            if target.is_absolute() {
                                stack.clear();
                            }
                            push_path_components_front(&mut pending, &target);
                            continue;
                        }
                        Ok(_) => {}
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                            ) => {}
                        Err(source) => {
                            return Err(MergeError::Io { path: cand, source });
                        }
                    }
                }
                stack.push(seg);
            }
        }
    }

    Ok(join_stack(root_norm, &stack, None))
}

fn join_stack(root_norm: &Path, stack: &[OsString], extra: Option<&OsString>) -> PathBuf {
    let mut out = root_norm.to_path_buf();
    for seg in stack {
        out.push(seg);
    }
    if let Some(seg) = extra {
        out.push(seg);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn mk_tmp(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-rootpath-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn absolute_symlinks_and_parent_traversal_stay_confined_to_root() {
        let root = mk_tmp("jail");
        fs::create_dir_all(root.join("var")).unwrap();
        fs::create_dir_all(root.join("run")).unwrap();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        symlink("/run", root.join("var/run")).unwrap();
        symlink("/usr/bin", root.join("bin")).unwrap();
        symlink("/proc/self/mounts", root.join("mtab")).unwrap();
        symlink("../../../etc/passwd", root.join("var/escape")).unwrap();

        assert_eq!(
            resolve_in_root_rel(&root, "/var/run/daemon.pid", false).unwrap(),
            root.join("run/daemon.pid")
        );
        assert_eq!(
            resolve_in_root_rel(&root, "/bin/sh", false).unwrap(),
            root.join("usr/bin/sh")
        );
        assert_eq!(
            resolve_in_root_rel(&root, "/mtab", false).unwrap(),
            root.join("mtab")
        );
        assert_eq!(
            resolve_in_root_rel(&root, "/mtab", true).unwrap(),
            root.join("proc/self/mounts")
        );
        assert_eq!(
            resolve_in_root_rel(&root, "/var/escape", true).unwrap(),
            root.join("etc/passwd")
        );
        assert_eq!(
            resolve_in_root_rel(&root, "/../../etc/shadow", false).unwrap(),
            root.join("etc/shadow")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn symlink_loops_and_40_hop_overflow_fail_closed_with_eloop() {
        let root = mk_tmp("loop");
        symlink("/b", root.join("a")).unwrap();
        symlink("/a", root.join("b")).unwrap();

        let err = resolve_in_root_rel(&root, "/a/file", false).unwrap_err();
        assert!(
            matches!(&err, MergeError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)),
            "expected ELOOP on symlink cycle, got {err:?}"
        );

        // Exact M-01 40-hop chain: d0 -> d1 -> ... -> d39 -> real_dir, real_dir/escape -> /outside.
        fs::create_dir_all(root.join("real_dir")).unwrap();
        for i in 0..MAX_SYMLINK_HOPS {
            let target = if i + 1 == MAX_SYMLINK_HOPS {
                "real_dir".to_owned()
            } else {
                format!("d{}", i + 1)
            };
            symlink(&target, root.join(format!("d{i}"))).unwrap();
        }
        symlink("/outside", root.join("real_dir/escape")).unwrap();

        // 40 hops alone (no further symlink) resolves cleanly inside root.
        assert_eq!(
            resolve_in_root_rel(&root, "/d0/file", false).unwrap(),
            root.join("real_dir/file")
        );
        // 41st hop (`escape`) MUST fail closed with ELOOP (never leave unexpanded symlink).
        let err41 = resolve_in_root_rel(&root, "/d0/escape/pwn", false).unwrap_err();
        assert!(
            matches!(&err41, MergeError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)),
            "expected ELOOP on 41st symlink hop, got {err41:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
