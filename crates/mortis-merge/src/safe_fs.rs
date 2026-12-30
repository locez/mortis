//! Race-free `dir_fd` / `O_NOFOLLOW` / `O_NONBLOCK` filesystem primitives for
//! `mortis-merge` (`SEC-4` TOCTOU hardening and `SEC-9` bounded regular-file reads).

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::ptr;

use crate::MergeError;
use crate::sys_unix::fnmatch_bytes;

const XATTR_ERANGE_RETRIES: usize = 4;

/// Linux `fchmodat2(2)` syscall number (Linux 6.6+, unified UAPI number 452).
///
/// `libc` 0.2.191 omits `SYS_fchmodat2` on several Linux targets (including
/// `aarch64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `arm`, `riscv64`,
/// and `powerpc64`), so we define the canonical kernel ABI number explicitly.
#[cfg(all(target_arch = "x86_64", target_pointer_width = "32"))]
const SYS_FCHMODAT2: libc::c_long = 0x4000_0000 + 452;
#[cfg(target_arch = "mips")]
const SYS_FCHMODAT2: libc::c_long = 4000 + 452;
#[cfg(all(target_arch = "mips64", target_pointer_width = "64"))]
const SYS_FCHMODAT2: libc::c_long = 5000 + 452;
#[cfg(all(target_arch = "mips64", target_pointer_width = "32"))]
const SYS_FCHMODAT2: libc::c_long = 6000 + 452;
#[cfg(not(any(
    all(target_arch = "x86_64", target_pointer_width = "32"),
    target_arch = "mips",
    target_arch = "mips64",
)))]
const SYS_FCHMODAT2: libc::c_long = 452;

fn io_err(path: &Path, source: io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}

pub(crate) fn c_path(path: &Path) -> Result<CString, MergeError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io_err(
            path,
            io::Error::new(ErrorKind::InvalidInput, "path contains NUL byte"),
        )
    })
}

/// Returns the process's current effective UID (`geteuid(2)`).
#[allow(unsafe_code)]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid(2)` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// Opens `path` as a directory without following a symlink leaf.
#[allow(unsafe_code)]
pub(crate) fn open_dir_nofollow(path: &Path) -> Result<OwnedFd, MergeError> {
    let c = c_path(path)?;
    // SAFETY: `c` is NUL-terminated; `O_DIRECTORY | O_NOFOLLOW` never follows symlink leaves.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io_err(path, io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a valid newly opened descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens child directory `name` relative to `dir_fd` without following symlinks.
#[allow(unsafe_code)]
pub(crate) fn openat_dir_nofollow(
    dir_fd: RawFd,
    name: &CStr,
    path_ctx: &Path,
) -> Result<OwnedFd, MergeError> {
    // SAFETY: `dir_fd` is an open directory fd and `name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io_err(path_ctx, io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a valid newly opened descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Duplicates `fd` with `FD_CLOEXEC`.
#[allow(unsafe_code)]
pub(crate) fn dup_cloexec(fd: RawFd, path_ctx: &Path) -> Result<OwnedFd, MergeError> {
    // SAFETY: `fd` is a valid open descriptor.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io_err(path_ctx, io::Error::last_os_error()));
    }
    // SAFETY: `dup` is a valid newly duplicated descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

/// `fstat(2)` on an open file descriptor.
#[allow(unsafe_code)]
pub(crate) fn fstat_fd(fd: RawFd, path_ctx: &Path) -> Result<libc::stat, MergeError> {
    // SAFETY: `libc::stat` is initialized by `fstat(2)`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io_err(path_ctx, io::Error::last_os_error()));
    }
    Ok(st)
}

/// `fstatat(2)` with `AT_SYMLINK_NOFOLLOW`.
#[allow(unsafe_code)]
pub(crate) fn fstatat_nofollow(
    dir_fd: RawFd,
    name: &CStr,
    path_ctx: &Path,
) -> Result<libc::stat, MergeError> {
    // SAFETY: `libc::stat` is initialized by `fstatat(2)`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(io_err(path_ctx, io::Error::last_os_error()));
    }
    Ok(st)
}

/// `fchmod(2)` on an open file or directory descriptor (never follows symlinks).
#[allow(unsafe_code)]
pub(crate) fn fchmod_fd(fd: RawFd, mode: u32, path_ctx: &Path) -> Result<(), MergeError> {
    // SAFETY: `fd` is a valid open descriptor.
    if unsafe { libc::fchmod(fd, (mode & 0o7777) as libc::mode_t) } != 0 {
        return Err(io_err(path_ctx, io::Error::last_os_error()));
    }
    Ok(())
}

/// Applies `transform` to the mode of a regular file entry under `dir_fd`
/// without following symlinks (`openat(O_NOFOLLOW | O_NONBLOCK)` + `fstat`
/// `S_ISREG` + `fchmod`, with `fchmodat2(..., AT_SYMLINK_NOFOLLOW)` fallback
/// for non-root unreadable regular files).
#[allow(unsafe_code)]
pub(crate) fn fchmod_regular_at_nofollow(
    dir_fd: RawFd,
    name: &CStr,
    path_ctx: &Path,
    transform: impl FnOnce(u32) -> u32,
) -> Result<(), MergeError> {
    // SAFETY: `dir_fd` is a valid open directory fd and `name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        // SAFETY: `fd` is a valid newly opened descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let st = fstat_fd(owned.as_raw_fd(), path_ctx)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Ok(());
        }
        let cur = st.st_mode & 0o7777;
        let next = transform(cur) & 0o7777;
        if next != cur {
            fchmod_fd(owned.as_raw_fd(), next, path_ctx)?;
        }
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOENT)) {
        return Ok(());
    }
    if err.raw_os_error() == Some(libc::EACCES) {
        let st = match fstatat_nofollow(dir_fd, name, path_ctx) {
            Ok(st) => st,
            Err(MergeError::Io { ref source, .. }) if source.kind() == ErrorKind::NotFound => {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Ok(());
        }
        let cur = st.st_mode & 0o7777;
        let next = transform(cur) & 0o7777;
        if next != cur {
            // SAFETY: `dir_fd` is open and `name` is NUL-terminated; Linux `fchmodat2`
            // supports `AT_SYMLINK_NOFOLLOW` atomically without symlink traversal.
            // Integer args are widened to `libc::c_long` for musl/glibc variadic `syscall(2)`.
            let rc = unsafe {
                libc::syscall(
                    SYS_FCHMODAT2,
                    dir_fd as libc::c_long,
                    name.as_ptr(),
                    next as libc::c_long,
                    libc::AT_SYMLINK_NOFOLLOW as libc::c_long,
                )
            };
            if rc != 0 {
                let e2 = io::Error::last_os_error();
                if matches!(e2.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOENT)) {
                    return Ok(());
                }
                return Err(io_err(path_ctx, e2));
            }
        }
        return Ok(());
    }
    Err(io_err(path_ctx, err))
}

/// `unlinkat(2)` relative to `dir_fd` (`0` for non-dir, `AT_REMOVEDIR` for dir).
#[allow(unsafe_code)]
pub(crate) fn unlinkat_entry(
    dir_fd: RawFd,
    name: &CStr,
    is_dir: bool,
    path_ctx: &Path,
) -> Result<(), MergeError> {
    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: `dir_fd` is an open directory fd and `name` is NUL-terminated.
    if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), flags) } != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == ErrorKind::NotFound {
            return Ok(());
        }
        return Err(io_err(path_ctx, err));
    }
    Ok(())
}

/// Lists all entry basenames (excluding `.` and `..`) of open directory `dir_fd`
/// in deterministic byte order without closing `dir_fd`.
#[allow(unsafe_code)]
pub(crate) fn read_dir_names_fd(
    dir_fd: RawFd,
    path_ctx: &Path,
) -> Result<Vec<CString>, MergeError> {
    let dup = dup_cloexec(dir_fd, path_ctx)?;
    // SAFETY: `dup` is an independent directory fd; rewind to offset 0 for re-scans.
    unsafe {
        libc::lseek(dup.as_raw_fd(), 0, libc::SEEK_SET);
    }
    let raw_dup = std::os::fd::IntoRawFd::into_raw_fd(dup);
    // SAFETY: `raw_dup` is a valid open directory fd transferred to `fdopendir(3)`.
    let dirp = unsafe { libc::fdopendir(raw_dup) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so we still own `raw_dup`.
        unsafe { libc::close(raw_dup) };
        return Err(io_err(path_ctx, err));
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid non-null `DIR*` from `fdopendir`.
            unsafe { libc::closedir(self.0) };
        }
    }
    let _guard = DirGuard(dirp);
    let mut names = Vec::new();
    loop {
        // SAFETY: reset errno before `readdir(3)` to distinguish EOF from error.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `dirp` is a valid open directory stream.
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            // SAFETY: reading thread-local errno immediately after `readdir`.
            let errno = unsafe { *libc::__errno_location() };
            if errno != 0 {
                return Err(io_err(path_ctx, io::Error::from_raw_os_error(errno)));
            }
            break;
        }
        // SAFETY: `(*ent).d_name` is a NUL-terminated entry name valid until next `readdir`.
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(name.to_owned());
    }
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(names)
}

/// Recursively removes `dir` (making read-only subdirectories writable via
/// `fchmod` on open directory fds) using strictly `openat(O_NOFOLLOW)` +
/// `fchmod` + `unlinkat`, never following symlinks (`SEC-4`).
pub(crate) fn remove_dir_all_writable_nofollow(dir: &Path) -> Result<(), MergeError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(dir, e)),
    };
    if !meta.file_type().is_dir() {
        return match fs::remove_file(dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(dir, e)),
        };
    }
    let root_fd = match open_dir_nofollow(dir) {
        Ok(fd) => fd,
        Err(MergeError::Io { ref source, .. })
            if matches!(
                source.raw_os_error(),
                Some(libc::ELOOP | libc::ENOTDIR | libc::ENOENT)
            ) =>
        {
            return match fs::remove_file(dir) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                Err(e) => Err(io_err(dir, e)),
            };
        }
        Err(e) => return Err(e),
    };
    clear_dir_fd(&root_fd, dir)?;
    drop(root_fd);
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(dir, e)),
    }
}

fn clear_dir_fd(dir_fd: &OwnedFd, dir_path: &Path) -> Result<(), MergeError> {
    let raw = dir_fd.as_raw_fd();
    let st = fstat_fd(raw, dir_path)?;
    let mode = st.st_mode & 0o7777;
    if (mode & 0o700) != 0o700 {
        let _ = fchmod_fd(raw, mode | 0o700, dir_path);
    }
    let names = read_dir_names_fd(raw, dir_path)?;
    for name in names {
        let child_path = dir_path.join(OsStr::from_bytes(name.as_bytes()));
        let child_st = match fstatat_nofollow(raw, &name, &child_path) {
            Ok(s) => s,
            Err(MergeError::Io { ref source, .. }) if source.kind() == ErrorKind::NotFound => {
                continue;
            }
            Err(e) => return Err(e),
        };
        if (child_st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            match openat_dir_nofollow(raw, &name, &child_path) {
                Ok(sub_fd) => {
                    clear_dir_fd(&sub_fd, &child_path)?;
                    drop(sub_fd);
                    unlinkat_entry(raw, &name, true, &child_path)?;
                }
                Err(MergeError::Io { ref source, .. })
                    if matches!(source.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) =>
                {
                    unlinkat_entry(raw, &name, false, &child_path)?;
                }
                Err(MergeError::Io { ref source, .. }) if source.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        } else {
            unlinkat_entry(raw, &name, false, &child_path)?;
        }
    }
    Ok(())
}

/// Opens a regular source file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and
/// verifies via `fstat` that it is still a regular file matching `(dev, ino)` (`SEC-4`).
pub(crate) fn open_regular_verified(
    src: &Path,
    expected_dev: u64,
    expected_ino: u64,
) -> Result<File, MergeError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(src)
        .map_err(|e| io_err(src, e))?;
    let meta = file.metadata().map_err(|e| io_err(src, e))?;
    if !meta.file_type().is_file() || meta.dev() != expected_dev || meta.ino() != expected_ino {
        return Err(io_err(
            src,
            io::Error::new(
                ErrorKind::PermissionDenied,
                "source file changed or is not a regular file during merge",
            ),
        ));
    }
    Ok(file)
}

/// Reads a regular file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, rejecting
/// symlinks, FIFOs/special files, and payloads larger than `max_bytes` (`SEC-9`).
pub(crate) fn read_regular_file_capped(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing to read non-regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds maximum size limit ({max_bytes} bytes)"),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds maximum size limit ({max_bytes} bytes)"),
        ));
    }
    Ok(buf)
}

/// Reads extended attributes from an open [`File`] descriptor via `flistxattr`
/// / `fgetxattr`, avoiding path-based symlink TOCTOU races (`SEC-4`).
#[allow(unsafe_code)]
pub(crate) fn read_xattrs_fd(file: &File, exclude: &[String]) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let fd = file.as_raw_fd();
    let Some(names) = flist_xattr_names_retry(fd) else {
        return out;
    };
    for raw in names.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        if exclude.iter().any(|pat| fnmatch_bytes(pat.as_bytes(), raw)) {
            continue;
        }
        let Ok(name_str) = std::str::from_utf8(raw) else {
            continue;
        };
        let Ok(c_name) = CString::new(raw) else {
            continue;
        };
        if let Some(val) = fget_xattr_value_retry(fd, c_name.as_ptr()) {
            out.insert(name_str.to_owned(), val);
        }
    }
    out
}

#[allow(unsafe_code)]
fn flist_xattr_names_retry(fd: RawFd) -> Option<Vec<u8>> {
    for _ in 0..XATTR_ERANGE_RETRIES {
        // SAFETY: NULL buffer + len 0 queries required xattr list size.
        let len = unsafe { libc::flistxattr(fd, ptr::null_mut(), 0) };
        if len <= 0 {
            return None;
        }
        let mut names = vec![0u8; len as usize];
        // SAFETY: `names` has `len` writable bytes matching the queried size.
        let n = unsafe { libc::flistxattr(fd, names.as_mut_ptr().cast(), names.len()) };
        if n >= 0 {
            names.truncate(n as usize);
            return Some(names);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) {
            return None;
        }
    }
    None
}

#[allow(unsafe_code)]
fn fget_xattr_value_retry(fd: RawFd, np: *const libc::c_char) -> Option<Vec<u8>> {
    for _ in 0..XATTR_ERANGE_RETRIES {
        // SAFETY: NULL buffer + len 0 queries attribute value size.
        let vlen = unsafe { libc::fgetxattr(fd, np, ptr::null_mut(), 0) };
        if vlen < 0 {
            return None;
        }
        if vlen == 0 {
            return Some(Vec::new());
        }
        let mut val = vec![0u8; vlen as usize];
        // SAFETY: `val` has `vlen` writable bytes matching the queried size.
        let got = unsafe { libc::fgetxattr(fd, np, val.as_mut_ptr().cast(), val.len()) };
        if got >= 0 {
            val.truncate(got as usize);
            return Some(val);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) {
            return None;
        }
    }
    None
}

/// Returns `true` when `image_dir` is safe as a same-FS `rename(2)` source tree
/// for `euid` (`SEC-4`). When `euid == 0`, requires `image_dir` to be a
/// root-owned non-group/world-writable non-symlink directory and every ancestor
/// up to `/` to be root-owned and either non-group/world-writable or sticky
/// (blocking same-FS rename races from `portage`-owned `userpriv` `${D}`).
pub(crate) fn is_staging_dir_trusted_for_rename(image_dir: &Path) -> bool {
    is_staging_dir_trusted_for_rename_with_euid(image_dir, current_euid())
}

pub(crate) fn is_staging_dir_trusted_for_rename_with_euid(image_dir: &Path, euid: u32) -> bool {
    if euid != 0 {
        return true;
    }
    let Ok(meta) = fs::symlink_metadata(image_dir) else {
        return false;
    };
    if !meta.file_type().is_dir() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return false;
    }
    for anc in image_dir.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            break;
        }
        let Ok(am) = fs::symlink_metadata(anc) else {
            return false;
        };
        if !am.file_type().is_dir() {
            return false;
        }
        let mode = am.mode();
        if am.uid() != 0 || ((mode & 0o022) != 0 && (mode & 0o1000) == 0) {
            return false;
        }
    }
    true
}

/// Returns `true` when a specific staged file under `image_dir` may safely use
/// the same-FS `rename(2)` fast path under `euid` (`SEC-4`), verifying `src`
/// and every directory between `src` and `image_dir` are root-owned and
/// non-group/world-writable when `euid == 0`.
pub(crate) fn is_rename_source_path_trusted(
    image_dir: &Path,
    src: &Path,
    meta: &fs::Metadata,
    staging_trusted: bool,
) -> bool {
    is_rename_source_path_trusted_with_euid(current_euid(), image_dir, src, meta, staging_trusted)
}

pub(crate) fn is_rename_source_path_trusted_with_euid(
    euid: u32,
    image_dir: &Path,
    src: &Path,
    meta: &fs::Metadata,
    staging_trusted: bool,
) -> bool {
    if euid != 0 {
        return true;
    }
    if !staging_trusted || meta.uid() != 0 {
        return false;
    }
    let Some(mut cur) = src.parent() else {
        return false;
    };
    while cur != image_dir {
        let Ok(pm) = fs::symlink_metadata(cur) else {
            return false;
        };
        if !pm.file_type().is_dir() || pm.uid() != 0 || (pm.mode() & 0o022) != 0 {
            return false;
        }
        let Some(next) = cur.parent() else {
            return false;
        };
        cur = next;
    }
    true
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn mk_tmp(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-safefs-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sec4_open_regular_verified_rejects_symlinks_and_inode_swaps() {
        let tmp = mk_tmp("open-verified");
        let real = tmp.join("real");
        let other = tmp.join("other");
        let link = tmp.join("link");
        fs::write(&real, b"hello").unwrap();
        fs::write(&other, b"swapped").unwrap();
        symlink(&real, &link).unwrap();

        let meta_real = fs::symlink_metadata(&real).unwrap();
        let meta_other = fs::symlink_metadata(&other).unwrap();

        assert!(open_regular_verified(&real, meta_real.dev(), meta_real.ino()).is_ok());
        // Symlink leaf rejected by O_NOFOLLOW (ELOOP).
        assert!(open_regular_verified(&link, meta_real.dev(), meta_real.ino()).is_err());
        // Inode swap rejected with PermissionDenied.
        let err = open_regular_verified(&real, meta_other.dev(), meta_other.ino()).unwrap_err();
        assert!(
            matches!(err, MergeError::Io { ref source, .. } if source.kind() == ErrorKind::PermissionDenied),
            "expected PermissionDenied on inode mismatch, got {err:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sec4_remove_dir_all_writable_nofollow_cleans_ro_dirs_without_touching_symlink_target() {
        let tmp = mk_tmp("rm-nofollow");
        let victim_dir = tmp.join("victim-dir");
        let victim_file = victim_dir.join("secret");
        fs::create_dir_all(&victim_dir).unwrap();
        fs::write(&victim_file, b"keep").unwrap();
        fs::set_permissions(&victim_dir, Permissions::from_mode(0o500)).unwrap();

        let target = tmp.join("build-dir");
        let nested_ro = target.join("a/b");
        fs::create_dir_all(&nested_ro).unwrap();
        fs::write(nested_ro.join("f"), b"drop").unwrap();
        symlink(&victim_dir, target.join("link-to-victim")).unwrap();
        fs::set_permissions(&nested_ro, Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(target.join("a"), Permissions::from_mode(0o500)).unwrap();

        remove_dir_all_writable_nofollow(&target).unwrap();
        assert!(!target.exists());
        assert_eq!(
            fs::symlink_metadata(&victim_dir).unwrap().mode() & 0o777,
            0o500,
            "victim directory mode must not be widened through symlink"
        );
        fs::set_permissions(&victim_dir, Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::read(&victim_file).unwrap(), b"keep");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sec4_rename_source_trust_disables_root_rename_from_non_root_or_writable_staging() {
        let tmp = mk_tmp("rename-trust");
        let img = tmp.join("image");
        let nested = img.join("usr/bin");
        fs::create_dir_all(&nested).unwrap();
        let file = nested.join("tool");
        fs::write(&file, b"bin").unwrap();
        let meta = fs::symlink_metadata(&file).unwrap();

        // Non-root user keeps fast rename regardless of staging trust.
        assert!(is_staging_dir_trusted_for_rename_with_euid(&img, 1000));
        assert!(is_rename_source_path_trusted_with_euid(
            1000, &img, &file, &meta, false
        ));

        // Under euid == 0, an untrusted staging flag always disables same-FS rename.
        assert!(!is_rename_source_path_trusted_with_euid(
            0, &img, &file, &meta, false
        ));
        // Under euid == 0, a group/world-writable intermediate subdir disables rename
        // even if `staging_trusted` were true (and if running non-root, `meta.uid() != 0`
        // also rejects).
        fs::set_permissions(img.join("usr"), Permissions::from_mode(0o775)).unwrap();
        assert!(!is_rename_source_path_trusted_with_euid(
            0, &img, &file, &meta, true
        ));
        // Under euid == 0, a group/world-writable `image_dir` itself is untrusted.
        fs::set_permissions(&img, Permissions::from_mode(0o775)).unwrap();
        assert!(!is_staging_dir_trusted_for_rename_with_euid(&img, 0));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sec9_read_regular_file_capped_rejects_fifo_symlink_and_oversized_sparse() {
        let tmp = mk_tmp("capped-read");
        let ok = tmp.join("ok.json");
        fs::write(&ok, b"{}").unwrap();
        assert_eq!(read_regular_file_capped(&ok, 16).unwrap(), b"{}");

        // Reject symlink.
        let link = tmp.join("link");
        symlink(&ok, &link).unwrap();
        assert!(read_regular_file_capped(&link, 16).is_err());

        // Reject FIFO without blocking (`O_NONBLOCK`).
        let fifo = tmp.join("pipe");
        crate::sys_unix::mkfifo_path(&fifo, 0o600).unwrap();
        let err = read_regular_file_capped(&fifo, 16).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        // Reject oversized sparse file without allocating it.
        let big = tmp.join("big.sparse");
        let f = File::create(&big).unwrap();
        f.set_len(1024 * 1024).unwrap();
        let err = read_regular_file_capped(&big, 1024).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sec4_fchmod_regular_at_nofollow_handles_unreadable_file_and_ignores_symlink() {
        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
        assert_eq!(SYS_FCHMODAT2, libc::SYS_fchmodat2);

        let tmp = mk_tmp("fchmod-unreadable");
        let unreadable = tmp.join("unreadable");
        let target = tmp.join("victim");
        let link = tmp.join("link");
        fs::write(&unreadable, b"x").unwrap();
        fs::write(&target, b"y").unwrap();
        fs::set_permissions(&unreadable, Permissions::from_mode(0o004)).unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o004)).unwrap();
        symlink(&target, &link).unwrap();

        let dir_fd = open_dir_nofollow(&tmp).unwrap();
        let res = fchmod_regular_at_nofollow(dir_fd.as_raw_fd(), c"unreadable", &unreadable, |m| {
            m & !0o004
        });
        match res {
            Ok(()) => {
                assert_eq!(
                    fs::symlink_metadata(&unreadable).unwrap().mode() & 0o777,
                    0o000
                );
            }
            Err(MergeError::Io { ref source, .. })
                if source.raw_os_error() == Some(libc::ENOSYS) => {}
            Err(err) => panic!("unexpected fchmod_regular_at_nofollow error: {err}"),
        }

        fchmod_regular_at_nofollow(dir_fd.as_raw_fd(), c"link", &link, |m| m & !0o004).unwrap();
        assert_eq!(
            fs::symlink_metadata(&target).unwrap().mode() & 0o777,
            0o004,
            "symlink target must never be modified"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
