//! `ROOT`-confined path resolution and lexical `..` sanitization.
//!
//! Ensures operations against `ROOT != /` (e.g. `ROOT=/mnt/sys`) never escape
//! onto the host filesystem when traversing absolute symlinks such as
//! `/var/run -> /run`, `/bin -> /usr/bin`, or `/etc/mtab -> /proc/self/mounts`,
//! or malformed `..` components.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Linux `MAXSYMLINKS` upper bound for confined symlink traversal.
pub const MAX_SYMLINK_HOPS: usize = 40;

/// Parent directory identity `(dev, ino)` paired with entry basename.
pub type ParentKey = (u64, u64, OsString);

/// Lexically normalizes `path` (collapsing `.` and `..` without touching disk).
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                None | Some(Component::ParentDir | Component::CurDir) => {
                    out.push("..");
                }
            },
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
pub fn normalize_rel_path(raw: &str) -> String {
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
pub fn resolve_in_root_rel(root: &Path, rel: &str, follow_final: bool) -> io::Result<PathBuf> {
    let root_norm = normalize_lexical(root);
    let mut pending = VecDeque::new();
    push_path_components_back(&mut pending, Path::new(rel));
    let mut hops = 0usize;
    resolve_pending(&root_norm, pending, follow_final, &mut hops)
}

/// Resolves `path` strictly inside `root` when `path` is under `root` (or
/// relative). Absolute paths outside `root` fail closed with
/// [`io::ErrorKind::PermissionDenied`].
///
/// Intermediate symlinks (and the final component when `follow_final` is `true`)
/// are expanded iteratively while confining absolute targets and `..` clamping
/// strictly inside `root`, failing closed with `ELOOP` if symlink hops exceed
/// [`MAX_SYMLINK_HOPS`].
pub fn resolve_in_root_path(root: &Path, path: &Path, follow_final: bool) -> io::Result<PathBuf> {
    let mut hops = 0usize;
    resolve_in_root_path_budget(root, path, follow_final, &mut hops)
}

/// Like [`resolve_in_root_path`], sharing a caller-owned symlink hop counter so
/// multi-segment directory walks enforce one combined [`MAX_SYMLINK_HOPS`] budget.
pub fn resolve_in_root_path_budget(
    root: &Path,
    path: &Path,
    follow_final: bool,
    hops: &mut usize,
) -> io::Result<PathBuf> {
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
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "path '{}' escapes root '{}'",
                path_norm.display(),
                root_norm.display()
            ),
        ))
    }
}

/// Resolves `path` strictly inside `root` without following the final leaf and
/// fails closed with [`io::ErrorKind::PermissionDenied`] if the resolved leaf
/// itself is a symlink.
pub fn resolve_in_root_non_symlink(root: &Path, path: &Path) -> io::Result<PathBuf> {
    let resolved = resolve_in_root_path(root, path, false)?;
    if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing symlink leaf '{}'", resolved.display()),
        ));
    }
    Ok(resolved)
}

/// Computes the `(parent_dev, parent_ino, basename)` key for a root-relative
/// path without allowing symlinks inside `root` to escape onto the host
/// filesystem.
pub fn parent_key_in_root(root: &Path, rel: &str) -> Option<ParentKey> {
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

/// Computes the [`ParentKey`] for an already-confined path returned by
/// [`resolve_in_root_rel`] or [`resolve_in_root_path`].
pub fn parent_key_confined(resolved: &Path) -> Option<ParentKey> {
    let basename = resolved.file_name()?.to_os_string();
    let parent = resolved.parent()?;
    let meta = fs::metadata(parent).ok()?;
    Some((meta.dev(), meta.ino(), basename))
}

/// Joins a root-relative path string lexically beneath `root_norm` without
/// resolving intermediate symlinks.
pub fn join_logical_in_root(root_norm: &Path, rel: &str) -> PathBuf {
    let norm = normalize_rel_path(rel);
    if norm == "/" {
        root_norm.to_path_buf()
    } else {
        root_norm.join(norm.trim_start_matches('/'))
    }
}

/// Strips `root` from a confined path and returns a clean leading-`/` string.
pub fn strip_root_rel(root: &Path, abs: &Path) -> String {
    let root_norm = normalize_lexical(root);
    let abs_norm = normalize_lexical(abs);
    let rel = abs_norm
        .strip_prefix(&root_norm)
        .unwrap_or(&abs_norm)
        .to_string_lossy();
    normalize_rel_path(&rel)
}

/// Returns `true` when symlink `dest -> target` resolves inside `root_norm` to
/// an existing filesystem entry (checked via `lstat`).
pub fn symlink_target_exists(root_norm: &Path, dest: &Path, target: &Path) -> bool {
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
) -> io::Result<PathBuf> {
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
                                return Err(io::Error::from_raw_os_error(libc::ELOOP));
                            }
                            let target = fs::read_link(&cand)?;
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
                        Err(source) => return Err(source),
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
            "mortis-sys-rootpath-{tag}-{}-{}",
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
        assert_eq!(
            strip_root_rel(&root, &root.join("usr/bin/sh")),
            "/usr/bin/sh"
        );
        assert_eq!(
            join_logical_in_root(&root, "/../../var/run/foo"),
            root.join("var/run/foo")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn symlink_loops_and_40_hop_overflow_fail_closed_with_eloop() {
        let root = mk_tmp("loop");
        symlink("/b", root.join("a")).unwrap();
        symlink("/a", root.join("b")).unwrap();

        let err = resolve_in_root_rel(&root, "/a/file", false).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));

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

        // Exact 40 hops succeed.
        assert_eq!(
            resolve_in_root_rel(&root, "/d0/file", false).unwrap(),
            root.join("real_dir/file")
        );
        // 41st hop fails closed with ELOOP.
        let err41 = resolve_in_root_rel(&root, "/d0/escape/pwn", false).unwrap_err();
        assert_eq!(err41.raw_os_error(), Some(libc::ELOOP));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn out_of_root_and_non_symlink_leaf_and_root_slash() {
        let root = mk_tmp("non-symlink");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/real"), b"ok").unwrap();
        symlink("real", root.join("etc/link")).unwrap();

        // Absolute path escaping `root` fails closed with PermissionDenied.
        let esc = resolve_in_root_path(&root, Path::new("/etc/passwd"), false).unwrap_err();
        assert_eq!(esc.kind(), io::ErrorKind::PermissionDenied);

        let dotdot_esc =
            resolve_in_root_path(&root, &root.join("../../etc/passwd"), false).unwrap_err();
        assert_eq!(dotdot_esc.kind(), io::ErrorKind::PermissionDenied);

        // `resolve_in_root_non_symlink` accepts regular & missing leaves, rejects symlinks.
        assert_eq!(
            resolve_in_root_non_symlink(&root, &root.join("etc/real")).unwrap(),
            root.join("etc/real")
        );
        assert_eq!(
            resolve_in_root_non_symlink(&root, &root.join("etc/missing")).unwrap(),
            root.join("etc/missing")
        );
        let sym_err = resolve_in_root_non_symlink(&root, &root.join("etc/link")).unwrap_err();
        assert_eq!(sym_err.kind(), io::ErrorKind::PermissionDenied);

        // `parent_key_in_root`, `parent_key_confined`, and `symlink_target_exists`.
        let pk1 = parent_key_in_root(&root, "/etc/real").unwrap();
        let pk2 = parent_key_confined(&root.join("etc/real")).unwrap();
        assert_eq!(pk1, pk2);
        assert!(symlink_target_exists(
            &root,
            &root.join("etc/link"),
            Path::new("real")
        ));
        assert!(!symlink_target_exists(
            &root,
            &root.join("etc/link"),
            Path::new("/nonexistent")
        ));

        // `ROOT = /` works cleanly for both existing and non-existent paths.
        let slash = Path::new("/");
        assert_eq!(
            resolve_in_root_rel(slash, "/nonexistent-mortis-dir/file", false).unwrap(),
            PathBuf::from("/nonexistent-mortis-dir/file")
        );
        assert_eq!(
            resolve_in_root_path(slash, Path::new("/nonexistent-mortis-dir/a/../b"), false)
                .unwrap(),
            PathBuf::from("/nonexistent-mortis-dir/b")
        );
        assert_eq!(
            strip_root_rel(slash, Path::new("/usr/bin/env")),
            "/usr/bin/env"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn normalize_lexical_preserves_leading_parent_dirs_on_relative_paths() {
        for (input, expected) in [
            ("../chroot", "../chroot"),
            ("a/../../b", "../b"),
            ("../../a/b/../c", "../../a/c"),
            ("./../chroot/./sub/..", "../chroot"),
            ("/../a", "/a"),
            ("/../../..", "/"),
            ("/a/b/../../..", "/"),
            ("a/b/../c", "a/c"),
            ("a/..", "."),
            (".", "."),
            ("", "."),
            ("/", "/"),
            ("/var//db/./pkg/", "/var/db/pkg"),
        ] {
            assert_eq!(
                normalize_lexical(Path::new(input)),
                PathBuf::from(expected),
                "normalize_lexical({input:?})"
            );
        }
    }
}
