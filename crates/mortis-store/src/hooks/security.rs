//! Security verification and syscall boundaries for lifecycle hooks
//! (`docs/HOOKS.md` §2.5 & §4.3).
//!
//! All `unsafe` blocks in this module are strictly scoped to direct Linux/POSIX
//! syscall calls (`geteuid`, `lstat`, `stat`, `fstat`, `open(O_NOFOLLOW)`,
//! `mkdir`, `futimens`, `kill`) with explicit `// SAFETY:` proofs.

use std::collections::VecDeque;
use std::ffi::{CString, OsString};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use super::watch::FileTimestamp;

/// Maximum symlink indirections followed before reporting a loop (matches Linux `MAXSYMLINKS`).
const MAX_SYMLINKS: usize = 40;

/// Ownership and permission policy applied to protected paths (`docs/HOOKS.md` §2.5).
#[derive(Debug, Clone, Copy)]
pub(crate) struct OwnerPolicy {
    pub(crate) required_uid: u32,
    pub(crate) forbid_mode_bits: libc::mode_t,
    /// Optional test-only subtree root; production [`Self::ROOT`] is always `None`
    /// so every ancestor up to `/` is checked.
    #[cfg(test)]
    pub(crate) enforce_from: Option<&'static Path>,
}

impl OwnerPolicy {
    /// Normative §2.5 root policy: owned by `uid 0` and neither group- nor
    /// world-writable (`mode & 0o022 == 0`).
    pub(crate) const ROOT: Self = Self {
        required_uid: 0,
        forbid_mode_bits: 0o022,
        #[cfg(test)]
        enforce_from: None,
    };

    fn applies_to(&self, path: &Path) -> bool {
        #[cfg(test)]
        if let Some(prefix) = self.enforce_from {
            return path.starts_with(prefix);
        }
        let _ = path;
        true
    }
}

/// Security verification failure under `docs/HOOKS.md` §2.5.
#[derive(Debug)]
pub enum HookSecurityError {
    /// Expected an absolute path starting with `/`.
    NotAbsolute {
        /// Offending path.
        path: PathBuf,
    },
    /// Syscall or filesystem error while inspecting or opening `path`.
    Io {
        /// Path being inspected.
        path: PathBuf,
        /// Underlying OS error.
        source: io::Error,
    },
    /// Expected a directory at `path`.
    NotADirectory {
        /// Non-directory path.
        path: PathBuf,
    },
    /// Expected a regular file at `path`.
    NotARegularFile {
        /// Non-regular path.
        path: PathBuf,
    },
    /// Hook executable has no execute permission bits set (`mode & 0o111 == 0`).
    NotExecutable {
        /// Offending executable path.
        path: PathBuf,
        /// Mode bits observed on disk.
        mode: u32,
    },
    /// Path is not owned by the required UID (typically `uid 0`).
    UnsafeOwner {
        /// Offending path.
        path: PathBuf,
        /// Actual owner UID.
        uid: u32,
        /// Required owner UID.
        expected_uid: u32,
    },
    /// Path is group- or world-writable (`mode & 0o022 != 0`).
    UnsafePermissions {
        /// Offending path.
        path: PathBuf,
        /// Actual permission bits (`st_mode & 0o7777`).
        mode: u32,
    },
    /// Symlink resolution exceeded the maximum hop limit.
    SymlinkLoop {
        /// Path that looped.
        path: PathBuf,
    },
    /// Symlink encountered where `O_NOFOLLOW` forbids symlinks (e.g. stamp file
    /// or TOCTOU leaf swap).
    SymlinkNotAllowed {
        /// Symlink path refused.
        path: PathBuf,
    },
}

impl fmt::Display for HookSecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute { path } => {
                write!(
                    f,
                    "security check requires absolute path: {}",
                    path.display()
                )
            }
            Self::Io { path, source } => {
                write!(f, "security check failed on {}: {source}", path.display())
            }
            Self::NotADirectory { path } => {
                write!(f, "expected directory at {}", path.display())
            }
            Self::NotARegularFile { path } => {
                write!(f, "expected regular file at {}", path.display())
            }
            Self::NotExecutable { path, mode } => write!(
                f,
                "hook executable {} is not executable (mode {:04o})",
                path.display(),
                mode
            ),
            Self::UnsafeOwner {
                path,
                uid,
                expected_uid,
            } => write!(
                f,
                "unsafe ownership on {}: owned by uid {uid} (expected uid {expected_uid})",
                path.display()
            ),
            Self::UnsafePermissions { path, mode } => write!(
                f,
                "unsafe permissions on {}: mode {:04o} is group- or world-writable",
                path.display(),
                mode
            ),
            Self::SymlinkLoop { path } => {
                write!(f, "too many symlink levels resolving {}", path.display())
            }
            Self::SymlinkNotAllowed { path } => {
                write!(f, "refusing to follow symlink at {}", path.display())
            }
        }
    }
}

impl std::error::Error for HookSecurityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Returns `true` when the current process effective UID is `0` (root).
pub fn is_effective_root() -> bool {
    current_euid() == 0
}

/// Sends `SIGTERM` (when `force == false`) or `SIGKILL` (when `force == true`)
/// to every process in POSIX process group `pgid` (`kill(-pgid, sig)`).
///
/// Rejects `pgid <= 1` (since `0` targets the caller's own group and `-1`
/// broadcasts to every process on the system) or `pgid > i32::MAX as u32` with
/// [`ErrorKind::InvalidInput`]. Treats `ESRCH` as `Ok(())` so already-exited
/// process groups do not fail cleanup.
#[allow(unsafe_code)]
pub fn kill_process_group(pgid: u32, force: bool) -> io::Result<()> {
    if pgid <= 1 || pgid > i32::MAX as u32 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid process group id: {pgid}"),
        ));
    }
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    let target = -(pgid as libc::pid_t);
    // SAFETY: `pgid` is validated to lie in `2..=i32::MAX`, so `target` is
    // strictly `< -1` (targeting only process group `pgid`, never `0` or `-1`)
    // and `sig` is a valid POSIX signal constant (`SIGTERM` or `SIGKILL`).
    if unsafe { libc::kill(target, sig) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(err)
    }
}

#[allow(unsafe_code)]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, has no preconditions, and always succeeds.
    unsafe { libc::geteuid() }
}

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "path contains interior NUL byte"))
}

#[allow(unsafe_code)]
pub(crate) fn lstat_raw(path: &Path) -> io::Result<libc::stat> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `libc::stat` is a plain C struct for which all-zero is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `&mut st` is valid writable memory.
    if unsafe { libc::lstat(c_path.as_ptr(), &mut st) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[allow(unsafe_code)]
pub(crate) fn stat_raw(path: &Path) -> io::Result<libc::stat> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `libc::stat` is a plain C struct for which all-zero is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `&mut st` is valid writable memory.
    if unsafe { libc::stat(c_path.as_ptr(), &mut st) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[allow(unsafe_code)]
pub(crate) fn fstat_raw(fd: RawFd) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is a plain C struct for which all-zero is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open file descriptor and `&mut st` is valid writable memory.
    if unsafe { libc::fstat(fd, &mut st) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[allow(unsafe_code)]
pub(crate) fn open_nofollow(
    path: &Path,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<File> {
    let c_path = path_to_cstring(path)?;
    let fd = loop {
        // SAFETY: `c_path` is NUL-terminated; `O_NOFOLLOW | O_CLOEXEC` are
        // always OR'd in so symlinks are refused and fds do not leak across exec.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode,
            )
        };
        if fd >= 0 {
            break fd;
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(err);
        }
    };
    // SAFETY: `fd` is a newly created, exclusively owned open file descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[allow(unsafe_code)]
fn mkdir_0755(path: &Path) -> io::Result<()> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated path and `0o755` is a valid mode.
    if unsafe { libc::mkdir(c_path.as_ptr(), 0o755) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[allow(unsafe_code)]
pub(crate) fn futimens_mtime(file: &File, ts: FileTimestamp) -> io::Result<()> {
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: ts.secs as _,
            tv_nsec: ts.nanos as libc::c_long,
        },
    ];
    // SAFETY: `file` holds a valid open file descriptor and `times` is an
    // initialized 2-element `timespec` array as specified by POSIX `futimens`.
    if unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn check_owner(path: &Path, st: &libc::stat, policy: OwnerPolicy) -> Result<(), HookSecurityError> {
    if !policy.applies_to(path) {
        return Ok(());
    }
    if st.st_uid != policy.required_uid {
        return Err(HookSecurityError::UnsafeOwner {
            path: path.to_path_buf(),
            uid: st.st_uid,
            expected_uid: policy.required_uid,
        });
    }
    Ok(())
}

fn check_owner_and_mode(
    path: &Path,
    st: &libc::stat,
    policy: OwnerPolicy,
) -> Result<(), HookSecurityError> {
    check_owner(path, st, policy)?;
    if !policy.applies_to(path) {
        return Ok(());
    }
    if (st.st_mode & policy.forbid_mode_bits) != 0 {
        return Err(HookSecurityError::UnsafePermissions {
            path: path.to_path_buf(),
            mode: st.st_mode & 0o7777,
        });
    }
    Ok(())
}

fn push_components_front(target: &Path, pending: &mut VecDeque<OsString>) {
    let mut parts: Vec<OsString> = Vec::new();
    for comp in target.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => parts.push(OsString::from("..")),
            Component::Normal(seg) => parts.push(seg.to_os_string()),
        }
    }
    for seg in parts.into_iter().rev() {
        pending.push_front(seg);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MissingMode {
    Error,
    CreateDirs,
    StopAtMissing,
}

/// Walks `path` component by component from `/`, following symlinks up to
/// [`MAX_SYMLINKS`] hops and verifying every ancestor directory, every symlink
/// component (`lstat` ownership), and every resolved target + its ancestors
/// against `policy` (`docs/HOOKS.md` §2.5 rule 1).
fn walk_and_verify_chain(
    path: &Path,
    policy: Option<OwnerPolicy>,
    missing_mode: MissingMode,
) -> Result<(PathBuf, libc::stat), HookSecurityError> {
    if !path.is_absolute() {
        return Err(HookSecurityError::NotAbsolute {
            path: path.to_path_buf(),
        });
    }

    let root = Path::new("/");
    let root_st = lstat_raw(root).map_err(|source| HookSecurityError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    if (root_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(HookSecurityError::NotADirectory {
            path: root.to_path_buf(),
        });
    }
    if let Some(pol) = policy {
        check_owner_and_mode(root, &root_st, pol)?;
    }

    let mut pending = VecDeque::new();
    push_components_front(path, &mut pending);
    if pending.is_empty() {
        return Ok((root.to_path_buf(), root_st));
    }

    let mut current = PathBuf::from("/");
    let mut current_st = root_st;
    let mut symlink_hops = 0usize;

    while let Some(comp) = pending.pop_front() {
        if comp == "." {
            continue;
        }
        if comp == ".." {
            let _ = current.pop();
            continue;
        }

        let next = current.join(&comp);
        let lst = match lstat_raw(&next) {
            Ok(st) => st,
            Err(e)
                if missing_mode == MissingMode::StopAtMissing
                    && e.kind() == ErrorKind::NotFound =>
            {
                return Ok((current, current_st));
            }
            Err(e)
                if missing_mode == MissingMode::CreateDirs && e.kind() == ErrorKind::NotFound =>
            {
                match mkdir_0755(&next) {
                    Ok(()) => {}
                    Err(me) if me.kind() == ErrorKind::AlreadyExists => {}
                    Err(source) => {
                        return Err(HookSecurityError::Io { path: next, source });
                    }
                }
                lstat_raw(&next).map_err(|source| HookSecurityError::Io {
                    path: next.clone(),
                    source,
                })?
            }
            Err(source) => {
                return Err(HookSecurityError::Io { path: next, source });
            }
        };
        let file_type = lst.st_mode & libc::S_IFMT;

        if file_type == libc::S_IFLNK {
            symlink_hops += 1;
            if symlink_hops > MAX_SYMLINKS {
                return Err(HookSecurityError::SymlinkLoop {
                    path: path.to_path_buf(),
                });
            }
            if let Some(pol) = policy {
                check_owner(&next, &lst, pol)?;
            }
            let target = fs::read_link(&next).map_err(|source| HookSecurityError::Io {
                path: next.clone(),
                source,
            })?;
            if target.is_absolute() {
                current = PathBuf::from("/");
                current_st = root_st;
            }
            push_components_front(&target, &mut pending);
            continue;
        }

        if let Some(pol) = policy {
            check_owner_and_mode(&next, &lst, pol)?;
        }

        if pending.is_empty() {
            if missing_mode == MissingMode::CreateDirs && file_type != libc::S_IFDIR {
                return Err(HookSecurityError::NotADirectory { path: next });
            }
            return Ok((next, lst));
        }

        if file_type != libc::S_IFDIR {
            return Err(HookSecurityError::NotADirectory { path: next });
        }
        current = next;
        current_st = lst;
    }

    // Reached only when a trailing `..` collapsed back to an already-verified dir.
    let final_st = lstat_raw(&current).map_err(|source| HookSecurityError::Io {
        path: current.clone(),
        source,
    })?;
    Ok((current, final_st))
}

pub(crate) fn resolve_and_verify_chain(
    path: &Path,
    policy: Option<OwnerPolicy>,
) -> Result<(PathBuf, libc::stat), HookSecurityError> {
    walk_and_verify_chain(path, policy, MissingMode::Error)
}

fn open_regular_nofollow(
    path: &Path,
    flags: libc::c_int,
    mode: libc::mode_t,
    policy: Option<OwnerPolicy>,
) -> Result<File, HookSecurityError> {
    let file = open_nofollow(path, flags, mode).map_err(|source| {
        if source.raw_os_error() == Some(libc::ELOOP) {
            HookSecurityError::SymlinkNotAllowed {
                path: path.to_path_buf(),
            }
        } else {
            HookSecurityError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    let fst = fstat_raw(file.as_raw_fd()).map_err(|source| HookSecurityError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(HookSecurityError::NotARegularFile {
            path: path.to_path_buf(),
        });
    }
    if let Some(pol) = policy {
        check_owner_and_mode(path, &fst, pol)?;
    }
    Ok(file)
}

pub(crate) fn verify_dir_with_policy(
    path: &Path,
    policy: Option<OwnerPolicy>,
) -> Result<PathBuf, HookSecurityError> {
    let (resolved, st) = resolve_and_verify_chain(path, policy)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(HookSecurityError::NotADirectory { path: resolved });
    }
    Ok(resolved)
}

/// TOCTOU-safe manifest open (`docs/HOOKS.md` §2.5 rule 3): verifies the full
/// ancestor/symlink chain, opens the resolved regular leaf with
/// `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`, and verifies `fstat(fd)`
/// before returning the open descriptor.
pub(crate) fn open_manifest_with_policy(
    path: &Path,
    policy: Option<OwnerPolicy>,
) -> Result<File, HookSecurityError> {
    let (resolved, st) = resolve_and_verify_chain(path, policy)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(HookSecurityError::NotARegularFile { path: resolved });
    }
    open_regular_nofollow(&resolved, libc::O_RDONLY | libc::O_NONBLOCK, 0, policy)
}

pub(crate) fn verify_executable_with_policy(
    path: &Path,
    policy: Option<OwnerPolicy>,
) -> Result<PathBuf, HookSecurityError> {
    let (resolved, st) = resolve_and_verify_chain(path, policy)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(HookSecurityError::NotARegularFile { path: resolved });
    }
    if (st.st_mode & 0o111) == 0 {
        return Err(HookSecurityError::NotExecutable {
            path: resolved,
            mode: st.st_mode & 0o7777,
        });
    }
    Ok(resolved)
}

/// Verifies that `path` (directory or symlink pointing to a directory, such as
/// a symlinked `/etc/portage/package.*` directory) satisfies the full §2.5 root
/// security chain and returns its resolved directory path (`docs/HOOKS.md`
/// §2.5 & §4.3).
///
/// Unconditionally enforces `uid 0` and `mode & 0o022 == 0` on all ancestors,
/// symlinks, and the resolved directory; callers running unprivileged should
/// gate on [`is_effective_root()`] when relaxing root-only checks.
pub fn verify_root_safe_dir(path: &Path) -> Result<PathBuf, HookSecurityError> {
    verify_dir_with_policy(path, Some(OwnerPolicy::ROOT))
}

/// Verifies that `path` (regular file or symlink pointing to a regular file,
/// such as a flat-file `/etc/portage/package.*` target) satisfies the full §2.5
/// root security chain and returns its resolved leaf path (`docs/HOOKS.md`
/// §2.5 & §4.3).
///
/// Unconditionally enforces `uid 0` and `mode & 0o022 == 0` on all ancestors,
/// symlinks, and the resolved regular file; callers running unprivileged should
/// gate on [`is_effective_root()`] when relaxing root-only checks.
pub fn verify_root_safe_target(path: &Path) -> Result<PathBuf, HookSecurityError> {
    let (resolved, st) = resolve_and_verify_chain(path, Some(OwnerPolicy::ROOT))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(HookSecurityError::NotARegularFile { path: resolved });
    }
    Ok(resolved)
}

/// Verifies that every existing ancestor, symlink component, and resolved
/// target along `path` satisfies the full §2.5 root security chain (`uid 0`
/// and `mode & 0o022 == 0`), stopping cleanly if trailing non-existent
/// components have not been created yet.
///
/// Unconditionally enforces root ownership and non-group/world-writable modes;
/// callers running unprivileged should gate on [`is_effective_root()`].
pub fn verify_root_safe_ancestry(path: &Path) -> Result<(), HookSecurityError> {
    walk_and_verify_chain(path, Some(OwnerPolicy::ROOT), MissingMode::StopAtMissing).map(|_| ())
}

/// Inspects an auto-managed `pre-resolve` stamp file without following leaf
/// symlinks (`docs/HOOKS.md` §2.3 rule 4 & §2.5 rule 5).
///
/// Rejects symlinks and non-regular files unconditionally. When `policy` is
/// `Some` (e.g. `euid == 0`), also verifies the full parent directory chain
/// (all ancestors and intermediate symlinks up to `/`) and requires the stamp
/// leaf to satisfy `policy` ownership and mode constraints. Any missing path
/// or security violation returns `None` so callers treat the hook as dirty and
/// reach fail-closed [`open_auto_stamp_with_policy`].
pub(crate) fn inspect_auto_stamp_with_policy(
    stamp_path: &Path,
    policy: Option<OwnerPolicy>,
) -> Option<libc::stat> {
    if !stamp_path.is_absolute() {
        return None;
    }
    let parent = stamp_path.parent()?;
    let file_name = stamp_path.file_name()?;
    let leaf = if let Some(pol) = policy {
        let verified_parent = verify_dir_with_policy(parent, Some(pol)).ok()?;
        verified_parent.join(file_name)
    } else {
        stamp_path.to_path_buf()
    };
    let st = lstat_raw(&leaf).ok()?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    if let Some(pol) = policy {
        check_owner_and_mode(&leaf, &st, pol).ok()?;
    }
    Some(st)
}

/// Ensures every ancestor directory of `stamp_path` exists safely (creating
/// missing components with mode `0755` after verifying existing ancestors under
/// `policy`) and opens/creates the stamp file itself with
/// `O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// (`docs/HOOKS.md` §2.5 rule 5).
pub(crate) fn open_auto_stamp_with_policy(
    stamp_path: &Path,
    policy: Option<OwnerPolicy>,
) -> Result<File, HookSecurityError> {
    if !stamp_path.is_absolute() {
        return Err(HookSecurityError::NotAbsolute {
            path: stamp_path.to_path_buf(),
        });
    }
    let Some(parent) = stamp_path.parent() else {
        return Err(HookSecurityError::NotARegularFile {
            path: stamp_path.to_path_buf(),
        });
    };
    let Some(file_name) = stamp_path.file_name() else {
        return Err(HookSecurityError::NotARegularFile {
            path: stamp_path.to_path_buf(),
        });
    };

    let (verified_parent, _) = walk_and_verify_chain(parent, policy, MissingMode::CreateDirs)?;
    let leaf = verified_parent.join(file_name);
    open_regular_nofollow(
        &leaf,
        libc::O_WRONLY | libc::O_CREAT | libc::O_NONBLOCK,
        0o644,
        policy,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn subtree_policy(root: &'static Path) -> OwnerPolicy {
        OwnerPolicy {
            required_uid: current_euid(),
            forbid_mode_bits: 0o022,
            enforce_from: Some(root),
        }
    }

    #[test]
    fn enforces_ancestor_mode_symlink_target_and_exec_bits() {
        let root: &'static Path = Box::leak(super::super::tmp_dir("sec-chain").into_boxed_path());
        let pol = subtree_policy(root);

        let safe_dir = root.join("safe");
        fs::create_dir_all(&safe_dir).unwrap();
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            verify_dir_with_policy(&safe_dir, Some(pol)).unwrap(),
            safe_dir
        );

        let bin = safe_dir.join("hook.sh");
        fs::write(&bin, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            verify_dir_with_policy(&bin, Some(pol)),
            Err(HookSecurityError::NotADirectory { .. })
        ));

        // Non-executable rejected.
        assert!(matches!(
            verify_executable_with_policy(&bin, Some(pol)),
            Err(HookSecurityError::NotExecutable { .. })
        ));

        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(verify_executable_with_policy(&bin, Some(pol)).unwrap(), bin);

        // Group-writable executable rejected.
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            verify_executable_with_policy(&bin, Some(pol)),
            Err(HookSecurityError::UnsafePermissions { .. })
        ));
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

        // Symlink pointing into a world-writable directory rejected.
        let unsafe_dir = root.join("unsafe");
        fs::create_dir_all(&unsafe_dir).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let target_file = unsafe_dir.join("target.conf");
        fs::write(&target_file, "[hook]\n").unwrap();
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o644)).unwrap();

        let link = safe_dir.join("10-link.conf");
        symlink(&target_file, &link).unwrap();
        assert!(matches!(
            open_manifest_with_policy(&link, Some(pol)),
            Err(HookSecurityError::UnsafePermissions { path, .. }) if path == unsafe_dir
        ));

        // Symlink loop rejected.
        let loop_a = safe_dir.join("loop-a");
        let loop_b = safe_dir.join("loop-b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        assert!(matches!(
            resolve_and_verify_chain(&loop_a, Some(pol)),
            Err(HookSecurityError::SymlinkLoop { .. })
        ));

        // Stamp refuses symlink leaf via O_NOFOLLOW.
        let real_stamp = safe_dir.join("real.stamp");
        fs::write(&real_stamp, b"").unwrap();
        let link_stamp = safe_dir.join("cache/hooks/demo.stamp");
        fs::create_dir_all(link_stamp.parent().unwrap()).unwrap();
        fs::set_permissions(
            link_stamp.parent().unwrap(),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::set_permissions(safe_dir.join("cache"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&real_stamp, &link_stamp).unwrap();
        assert!(matches!(
            open_auto_stamp_with_policy(&link_stamp, Some(pol)),
            Err(HookSecurityError::SymlinkNotAllowed { .. })
        ));

        // Wrong required UID rejected.
        let wrong_uid = OwnerPolicy {
            required_uid: current_euid().wrapping_add(1),
            forbid_mode_bits: 0o022,
            enforce_from: Some(root),
        };
        assert!(matches!(
            verify_executable_with_policy(&bin, Some(wrong_uid)),
            Err(HookSecurityError::UnsafeOwner { .. })
        ));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn kill_process_group_rejects_invalid_pgids() {
        for bad in [0, 1, u32::MAX] {
            for force in [false, true] {
                let err = kill_process_group(bad, force).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidInput, "pgid={bad}");
            }
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn auto_stamp_fifo_fails_immediately_with_o_nonblock_and_ancestry_checks_root() {
        let root: &'static Path = Box::leak(super::super::tmp_dir("fifo-sec").into_boxed_path());
        let pol = subtree_policy(root);

        let stamp_dir = root.join("cache/hooks");
        fs::create_dir_all(&stamp_dir).unwrap();
        fs::set_permissions(root.join("cache"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&stamp_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let fifo_path = stamp_dir.join("demo.stamp");
        let c_fifo = path_to_cstring(&fifo_path).unwrap();
        // SAFETY: `c_fifo` is NUL-terminated and `0o644` is a valid FIFO mode.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);

        // Opening a readerless FIFO with O_WRONLY | O_NONBLOCK must return ENXIO
        // immediately (or NotARegularFile if a reader existed), never hanging.
        let err = open_auto_stamp_with_policy(&fifo_path, Some(pol)).unwrap_err();
        assert!(
            matches!(
                err,
                HookSecurityError::Io { .. } | HookSecurityError::NotARegularFile { .. }
            ),
            "unexpected FIFO stamp outcome: {err:?}"
        );

        // verify_root_safe_ancestry rejects relative paths and paths under /tmp
        // even when the trailing leaf does not exist yet.
        assert!(matches!(
            verify_root_safe_ancestry(Path::new("relative/path")),
            Err(HookSecurityError::NotAbsolute { .. })
        ));
        let under_tmp = root.join("nonexistent-dir/zz-mortis");
        assert!(matches!(
            verify_root_safe_ancestry(&under_tmp),
            Err(HookSecurityError::UnsafePermissions { .. } | HookSecurityError::UnsafeOwner { .. })
        ));

        let _ = fs::remove_dir_all(root);
    }
}
