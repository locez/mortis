//! Shared fail-closed Unix filesystem helpers (`O_NOFOLLOW | O_NONBLOCK`,
//! `fstat(S_ISREG)`, symlink-free directory chains, and CSPRNG nonces).

use std::collections::hash_map::RandomState;
use std::ffi::{CStr, CString};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::jobserver::lookup_portage_ids;

/// Returns `true` when `path` denotes the host root directory (`/`).
pub(crate) fn is_root_slash(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(
        (comps.next(), comps.next()),
        (Some(Component::RootDir), None)
    )
}

/// Returns `true` when `path` resolves via `stat(2)` to an executable regular file.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

/// Returns the calling process's effective UID.
#[allow(unsafe_code)]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid(2)` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// Returns a 64-bit random nonce sourced from Linux `getrandom(2)`, falling
/// back to a process/time-seeded `RandomState` if `getrandom` is unavailable.
#[allow(unsafe_code)]
pub(crate) fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    // SAFETY: `buf` is a writable 8-byte stack buffer.
    let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n == 8 {
        return u64::from_ne_bytes(buf);
    }
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
        hasher.write_u128(d.as_nanos());
    }
    hasher.finish()
}

/// Opens `path` read-only without following a final symlink (`O_NOFOLLOW`) and
/// without blocking on FIFOs (`O_NONBLOCK`), verifying via `fstat` that the
/// opened descriptor refers to a regular file (`S_ISREG`).
pub(crate) fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing non-regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Reads a bounded regular file into a UTF-8 `String` without following a final
/// symlink or blocking on FIFOs.
pub(crate) fn read_regular_to_string_nofollow(path: &Path, max_bytes: u64) -> io::Result<String> {
    let file = open_regular_nofollow(path)?;
    let len = file.metadata()?.len();
    if len > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds {max_bytes}-byte limit: {}", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds {max_bytes}-byte limit: {}", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

/// Verifies that `dir` itself is an existing non-symlink directory via `lstat`.
pub(crate) fn verify_real_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing symlink or non-directory: {}", dir.display()),
        ));
    }
    Ok(())
}

/// Validates that every component of `rel` is strictly [`Component::Normal`].
pub(crate) fn validate_normal_rel_path(rel: &Path) -> io::Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "path must contain only normal relative components: {}",
                        rel.display()
                    ),
                ));
            }
        }
    }
    Ok(out)
}

/// Walks `base` followed by every normal component of `rel` using `lstat`.
///
/// - Returns `Ok(Some(full_path))` if `base` and every component of `rel` exist
///   and are real non-symlink directories.
/// - Returns `Ok(None)` if some component of `rel` does not exist yet (and all
///   existing ancestors are real non-symlink directories).
/// - Fails closed (`Err(PermissionDenied)`) if `base` or any existing component
///   is a symlink or non-directory.
pub(crate) fn verify_existing_real_dir_chain(
    base: &Path,
    rel: &Path,
) -> io::Result<Option<PathBuf>> {
    verify_real_dir(base)?;
    let clean_rel = validate_normal_rel_path(rel)?;
    let mut cur = base.to_path_buf();
    for comp in clean_rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlink or non-directory component: {}",
                            cur.display()
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }
    Ok(Some(cur))
}

/// Like [`verify_existing_real_dir_chain`], creating missing single-level
/// directories along `rel` without following any symlink component.
pub(crate) fn ensure_real_dir_chain(base: &Path, rel: &Path) -> io::Result<PathBuf> {
    verify_real_dir(base)?;
    let clean_rel = validate_normal_rel_path(rel)?;
    let mut cur = base.to_path_buf();
    for comp in clean_rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlink or non-directory component: {}",
                            cur.display()
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    match fs::create_dir(&cur) {
                        Ok(()) => {}
                        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                        Err(err) => return Err(err),
                    }
                    verify_real_dir(&cur)?;
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(cur)
}

/// Ensures `dir` exists and is a safe, non-symlink, non-world-writable build
/// log directory owned by a trusted user (`S-03`).
pub(crate) fn ensure_safe_log_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            match DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {
                    fs::set_permissions(dir, Permissions::from_mode(0o700))?;
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(e) => return Err(e),
    }

    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing symlink or non-directory log dir: {}",
                dir.display()
            ),
        ));
    }
    let mode = meta.mode();
    if (mode & 0o002) != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing world-writable log dir: {}", dir.display()),
        ));
    }
    let euid = current_euid();
    let portage_ids = lookup_portage_ids();
    let portage_uid = portage_ids.and_then(|(u, _)| u);
    let portage_gid = portage_ids.map(|(_, g)| g);
    if euid == 0 {
        if meta.uid() != 0 && Some(meta.uid()) != portage_uid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing log dir owned by untrusted uid {}: {}",
                    meta.uid(),
                    dir.display()
                ),
            ));
        }
        if (mode & 0o020) != 0 && meta.gid() != 0 && Some(meta.gid()) != portage_gid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing group-writable log dir with untrusted gid {}: {}",
                    meta.gid(),
                    dir.display()
                ),
            ));
        }
    } else if meta.uid() != euid && meta.uid() != 0 && Some(meta.uid()) != portage_uid {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing log dir owned by uid {}: {}",
                meta.uid(),
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Validates and normalizes `EPREFIX` to a relative path containing strictly
/// [`Component::Normal`] segments (empty when unprefixed) (`S-06`).
pub(crate) fn sanitize_eprefix(raw: &str) -> io::Result<PathBuf> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(PathBuf::new());
    }
    validate_normal_rel_path(Path::new(trimmed))
}

/// Validates `build-info/BUILD_ID`: empty -> `Ok(None)`, strictly ASCII digits
/// -> `Ok(Some(digits))`, anything else -> `Err(InvalidInput)` (`S-06`).
pub(crate) fn validate_build_id(raw: &str) -> io::Result<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid build-info/BUILD_ID (must be ASCII digits): '{trimmed}'"),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Converts a `Path` to a NUL-terminated `CString` for direct Unix syscalls.
fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "path contains interior NUL byte"))
}

/// Opens `path` as a real directory without following a final symlink
/// (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
#[allow(unsafe_code)]
pub(crate) fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated C string; `open(2)` returns a
    // new file descriptor or `-1` with `errno` set.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly opened owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens child directory `name` relative to `parent_fd` without following
/// symlinks (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
#[allow(unsafe_code)]
pub(crate) fn open_dir_at_nofollow(parent_fd: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `name` is a valid NUL-terminated C string; `openat(2)` returns a
    // new file descriptor or `-1` with `errno` set.
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly opened owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens regular file `name` relative to `dir_fd` read-only without following
/// symlinks (`O_NOFOLLOW`) or blocking on FIFOs (`O_NONBLOCK`), verifying via
/// `fstat` that the opened descriptor is a regular file (`S_ISREG`).
#[allow(unsafe_code)]
pub(crate) fn open_regular_at_nofollow(dir_fd: RawFd, name: &CStr) -> io::Result<File> {
    // SAFETY: `name` is a valid NUL-terminated C string; `openat(2)` returns a
    // new file descriptor or `-1` with `errno` set.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly opened owned descriptor.
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing non-regular file",
        ));
    }
    Ok(file)
}

/// Queries `fstatat(dir_fd, name, AT_SYMLINK_NOFOLLOW)`.
#[allow(unsafe_code)]
pub(crate) fn fstatat_nofollow(dir_fd: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `name` is a valid NUL-terminated C string and `st` is valid writable memory.
    let rc = unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

/// Invokes `unlinkat(dir_fd, name, flags)`.
#[allow(unsafe_code)]
pub(crate) fn unlink_at(dir_fd: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    // SAFETY: `name` is a valid NUL-terminated C string.
    let rc = unsafe { libc::unlinkat(dir_fd, name.as_ptr(), flags) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(unsafe_code)]
fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is valid writable memory.
    if unsafe { libc::fstat(fd, &mut st) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

#[allow(unsafe_code)]
fn fchmod_fd(fd: RawFd, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: `fchmod(2)` operates on a live open file descriptor.
    if unsafe { libc::fchmod(fd, mode) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Opens child directory `name` relative to `parent_fd` with `O_NOFOLLOW |
/// O_DIRECTORY` and ensures owner `rwx` (`0o700`) solely via fd-bound `fchmod`
/// (or `/proc/self/fd/<O_PATH>` when initially unreadable by a non-root owner),
/// never calling path-based symlink-following `chmod` (`SEC-4`).
#[allow(unsafe_code)]
fn open_dir_at_writable(parent_fd: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    let dfd = match open_dir_at_nofollow(parent_fd, name) {
        Ok(fd) => fd,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            // SAFETY: `O_PATH | O_DIRECTORY | O_NOFOLLOW` pins the exact
            // non-symlink directory inode without requiring read permission.
            let raw_opath = unsafe {
                libc::openat(
                    parent_fd,
                    name.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw_opath < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw_opath >= 0` is a freshly opened owned descriptor.
            let opath = unsafe { OwnedFd::from_raw_fd(raw_opath) };
            let st = fstat_fd(opath.as_raw_fd())?;
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err(io::Error::new(
                    ErrorKind::NotADirectory,
                    "refusing non-directory",
                ));
            }
            let proc_fd = CString::new(format!("/proc/self/fd/{}", opath.as_raw_fd()))
                .map_err(|_| io::Error::other("invalid proc fd path"))?;
            let new_mode = (st.st_mode & 0o7777) | 0o700;
            // SAFETY: `/proc/self/fd/<opath>` refers directly to the pinned
            // `O_PATH` directory inode (no path traversal or symlink following).
            if unsafe { libc::chmod(proc_fd.as_ptr(), new_mode) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let raw_rd = unsafe {
                libc::open(
                    proc_fd.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if raw_rd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw_rd >= 0` is a freshly opened owned descriptor.
            unsafe { OwnedFd::from_raw_fd(raw_rd) }
        }
        Err(err) => return Err(err),
    };
    let st = fstat_fd(dfd.as_raw_fd())?;
    if (st.st_mode & 0o700) != 0o700 {
        let _ = fchmod_fd(dfd.as_raw_fd(), (st.st_mode & 0o7777) | 0o700);
    }
    Ok(dfd)
}

#[allow(unsafe_code)]
fn read_dir_names_fd(dir_fd: RawFd) -> io::Result<Vec<CString>> {
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `fdopendir` and is closed once.
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
    }

    // SAFETY: `F_DUPFD_CLOEXEC` duplicates an open directory descriptor.
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup_fd` is a valid owned directory fd transferred to `fdopendir`.
    let dp = unsafe { libc::fdopendir(dup_fd) };
    if dp.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so `dup_fd` is still owned by us.
        unsafe {
            libc::close(dup_fd);
        }
        return Err(err);
    }
    let guard = DirGuard(dp);
    let mut names = Vec::new();
    loop {
        // SAFETY: `guard.0` is a valid open `DIR*`.
        let ent = unsafe { libc::readdir(guard.0) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated string inside the dirent returned by `readdir`.
        let c_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        if c_name == c"." || c_name == c".." {
            continue;
        }
        names.push(c_name.to_owned());
    }
    Ok(names)
}

fn clear_dir_fd_recursive(dir_fd: RawFd) -> io::Result<()> {
    let names = read_dir_names_fd(dir_fd)?;
    for name in names {
        remove_entry_at_nofollow(dir_fd, &name)?;
    }
    Ok(())
}

fn remove_entry_at_nofollow(parent_fd: RawFd, name: &CStr) -> io::Result<()> {
    let st = match fstatat_nofollow(parent_fd, name) {
        Ok(st) => st,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return match unlink_at(parent_fd, name, 0) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                if let Ok(pst) = fstat_fd(parent_fd) {
                    let _ = fchmod_fd(parent_fd, (pst.st_mode & 0o7777) | 0o700);
                }
                match unlink_at(parent_fd, name, 0) {
                    Ok(()) => Ok(()),
                    Err(e2) if e2.kind() == ErrorKind::NotFound => Ok(()),
                    Err(e2) => Err(e2),
                }
            }
            Err(e) => Err(e),
        };
    }

    let child_fd = open_dir_at_writable(parent_fd, name)?;
    clear_dir_fd_recursive(child_fd.as_raw_fd())?;
    drop(child_fd);
    match unlink_at(parent_fd, name, libc::AT_REMOVEDIR) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            if let Ok(pst) = fstat_fd(parent_fd) {
                let _ = fchmod_fd(parent_fd, (pst.st_mode & 0o7777) | 0o700);
            }
            match unlink_at(parent_fd, name, libc::AT_REMOVEDIR) {
                Ok(()) => Ok(()),
                Err(e2) if e2.kind() == ErrorKind::NotFound => Ok(()),
                Err(e2) => Err(e2),
            }
        }
        Err(e) => Err(e),
    }
}

#[allow(unsafe_code)]
fn open_parent_and_leaf(path: &Path) -> io::Result<(OwnedFd, CString)> {
    let leaf = path.file_name().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing path without leaf component: {}", path.display()),
        )
    })?;
    let c_leaf = CString::new(leaf.as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "leaf contains NUL byte"))?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let c_parent = path_to_cstring(parent)?;
    // SAFETY: `c_parent` is a valid NUL-terminated C string.
    let fd = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly opened owned descriptor.
    Ok((unsafe { OwnedFd::from_raw_fd(fd) }, c_leaf))
}

/// Removes `dir` recursively after making read-only subdirectories writable
/// strictly via `openat(..., O_NOFOLLOW | O_DIRECTORY)`, `fchmod`, and
/// `unlinkat` — never calling path-based symlink-following `chmod` (`SEC-4`).
pub(crate) fn remove_dir_all_writable(dir: &Path) -> io::Result<()> {
    let (parent_fd, leaf) = open_parent_and_leaf(dir)?;
    // Verify existence before delegating so missing top-level paths return `NotFound`.
    let _ = fstatat_nofollow(parent_fd.as_raw_fd(), &leaf)?;
    remove_entry_at_nofollow(parent_fd.as_raw_fd(), &leaf)
}

/// Removes `path` without following symlinks (`fstatat(AT_SYMLINK_NOFOLLOW)` +
/// fd-relative `unlinkat`, returning `Ok(())` when `path` does not exist).
pub(crate) fn remove_path_nofollow(path: &Path) -> io::Result<()> {
    match remove_dir_all_writable(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Cleans a Portage source `PORTAGE_BUILDDIR` honoring `FEATURES="keepwork"`
/// and `FEATURES="keeptemp"` (matching Portage 3.0.83
/// `phase-functions.sh::dyn_clean`) using fd-safe `openat`/`unlinkat` (`PAR-5`).
///
/// - Neither `keepwork` nor `keeptemp`: removes the entire `build_dir`.
/// - `keeptemp` only: preserves `${T}` (`temp/`) and removes `image/`,
///   `homedir/`, `empty/`, `distdir/`, `work/`, `build-info/`, `.ipc/`,
///   `files`, and phase stamp files.
/// - `keepwork` (implies keeping `${T}`): preserves `${T}`, `${WORKDIR}`
///   (`work/`), `build-info/`, `.ipc/`, `files`, and phase stamps while
///   removing `image/`, `homedir/`, `empty/`, `distdir/`, and `.installed`.
pub(crate) fn clean_build_dir_for_features(
    build_dir: &Path,
    keepwork: bool,
    keeptemp: bool,
) -> io::Result<()> {
    if !keepwork && !keeptemp {
        return remove_path_nofollow(build_dir);
    }
    let (parent_fd, leaf) = open_parent_and_leaf(build_dir)?;
    let bdir_fd = match open_dir_at_writable(parent_fd.as_raw_fd(), &leaf) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let raw_fd = bdir_fd.as_raw_fd();

    for name in [c"image", c"homedir", c"empty", c"distdir", c".installed"] {
        let _ = remove_entry_at_nofollow(raw_fd, name);
    }

    if !keepwork {
        for name in [
            c"build-info",
            c".ipc",
            c"work",
            c"files",
            c".ebuild_changed",
            c".logid",
            c".pretended",
            c".setuped",
            c".unpacked",
            c".prepared",
            c".configured",
            c".compiled",
            c".tested",
            c".packaged",
            c".instprepped",
            c".die_hooks",
            c".exit_status",
            c".src_patches",
        ] {
            let _ = remove_entry_at_nofollow(raw_fd, name);
        }
    }

    drop(bdir_fd);
    // Remove `build_dir` itself only if it became completely empty (matches `dyn_clean`).
    let _ = unlink_at(parent_fd.as_raw_fd(), &leaf, libc::AT_REMOVEDIR);
    Ok(())
}

/// Creates a private `0700` temporary directory owned by the current effective
/// UID inside `std::env::temp_dir()` using a CSPRNG nonce (`SEC-4`).
pub(crate) fn create_private_temp_dir(prefix: &str) -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    let euid = current_euid();
    for _ in 0..64 {
        let cand = base.join(format!("{prefix}-{pid}-{:016x}", random_u64()));
        match DirBuilder::new().mode(0o700).create(&cand) {
            Ok(()) => {
                let dfd = open_dir_nofollow(&cand)?;
                let st = fstat_fd(dfd.as_raw_fd())?;
                if st.st_uid != euid || (st.st_mode & 0o077) != 0 {
                    let _ = fchmod_fd(dfd.as_raw_fd(), 0o700);
                }
                return Ok(cand);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        format!("exhausted unique temp dir attempts for '{prefix}'"),
    ))
}

#[allow(unsafe_code)]
fn ensure_subdir_at_nofollow(
    parent_fd: RawFd,
    name: &CStr,
    mode: libc::mode_t,
) -> io::Result<OwnedFd> {
    match open_dir_at_nofollow(parent_fd, name) {
        Ok(fd) => Ok(fd),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // SAFETY: `name` is a valid NUL-terminated C string.
            if unsafe { libc::mkdirat(parent_fd, name.as_ptr(), mode) } < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != ErrorKind::AlreadyExists {
                    return Err(err);
                }
            }
            open_dir_at_nofollow(parent_fd, name)
        }
        Err(e) => Err(e),
    }
}

fn validate_single_normal_segment(seg: &str) -> io::Result<CString> {
    let mut comps = Path::new(seg).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("expected single normal path segment, got '{seg}'"),
        ));
    }
    CString::new(seg)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "segment contains NUL byte"))
}

/// Safely installs a `packdebug` tarball produced in a private `0700` staging
/// directory into `<ed_dir>/usr/lib/debug/.tarball/<cat>/<pn>/<tar_name>`
/// strictly via `openat(..., O_NOFOLLOW | O_DIRECTORY)`, `mkdirat`, and
/// `renameat` (with an `EXDEV` `O_CREAT | O_EXCL | O_NOFOLLOW` copy fallback),
/// refusing to overwrite an existing `.tarball` entry (`SEC-4`).
#[allow(unsafe_code)]
pub(crate) fn install_packdebug_tarball_nofollow(
    ed_dir: &Path,
    cat: &str,
    pn: &str,
    tar_name: &str,
    staged_tarfile: &Path,
) -> io::Result<()> {
    let c_cat = validate_single_normal_segment(cat)?;
    let c_pn = validate_single_normal_segment(pn)?;
    let c_tar = validate_single_normal_segment(tar_name)?;

    let ed_fd = open_dir_nofollow(ed_dir)?;
    let usr_fd = ensure_subdir_at_nofollow(ed_fd.as_raw_fd(), c"usr", 0o755)?;
    let lib_fd = ensure_subdir_at_nofollow(usr_fd.as_raw_fd(), c"lib", 0o755)?;
    let debug_fd = ensure_subdir_at_nofollow(lib_fd.as_raw_fd(), c"debug", 0o755)?;

    // Fail closed if `.tarball` already exists (directory, file, or symlink).
    // SAFETY: `c".tarball"` is a valid NUL-terminated C string.
    if unsafe { libc::mkdirat(debug_fd.as_raw_fd(), c".tarball".as_ptr(), 0o755) } < 0 {
        let err = io::Error::last_os_error();
        return Err(if err.kind() == ErrorKind::AlreadyExists {
            io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "refusing to overwrite existing .tarball in {}",
                    ed_dir.display()
                ),
            )
        } else {
            err
        });
    }

    let result = (|| -> io::Result<()> {
        let tb_fd = open_dir_at_nofollow(debug_fd.as_raw_fd(), c".tarball")?;
        let cat_fd = ensure_subdir_at_nofollow(tb_fd.as_raw_fd(), &c_cat, 0o755)?;
        let pn_fd = ensure_subdir_at_nofollow(cat_fd.as_raw_fd(), &c_pn, 0o755)?;

        let (stage_parent_fd, stage_leaf) = open_parent_and_leaf(staged_tarfile)?;
        // SAFETY: both dir fds are valid and both names are valid NUL-terminated C strings.
        let rc = unsafe {
            libc::renameat(
                stage_parent_fd.as_raw_fd(),
                stage_leaf.as_ptr(),
                pn_fd.as_raw_fd(),
                c_tar.as_ptr(),
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EXDEV) {
            return Err(err);
        }
        // Cross-filesystem fallback: copy strictly into an `O_CREAT | O_EXCL | O_NOFOLLOW` fd.
        let mut src = open_regular_nofollow(staged_tarfile)?;
        // SAFETY: `pn_fd` is a verified `O_NOFOLLOW | O_DIRECTORY` fd and `c_tar` is valid.
        let raw_dst = unsafe {
            libc::openat(
                pn_fd.as_raw_fd(),
                c_tar.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if raw_dst < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_dst >= 0` is a freshly created regular file descriptor.
        let mut dst = File::from(unsafe { OwnedFd::from_raw_fd(raw_dst) });
        io::copy(&mut src, &mut dst)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = remove_entry_at_nofollow(debug_fd.as_raw_fd(), c".tarball");
    }
    result
}

#[cfg(test)]
#[path = "safe_fs_tests.rs"]
mod tests;
