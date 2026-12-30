//! Directory-tree traversal, symlink-safe recursive removal, directory-chain
//! validation, private temp dirs, timestamps, xattrs, and rename-source trust
//! checks re-exported from [`super`].

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::ptr;

use super::{
    current_euid, dup_cloexec, fchmod_fd, fstat_fd, fstatat_nofollow, open_dir_nofollow,
    openat_dir_nofollow, path_to_cstring, random_u64, unlinkat_raw,
};

const XATTR_ERANGE_RETRIES: usize = 4;

/// Lists all entry basenames (excluding `.` and `..`) of open directory `dir_fd`
/// in deterministic byte order without closing `dir_fd`.
#[allow(unsafe_code)]
pub fn read_dir_names_fd(dir_fd: RawFd) -> io::Result<Vec<CString>> {
    let dup = dup_cloexec(dir_fd)?;
    // SAFETY: `dup` is an independent directory fd; rewind to offset 0 for re-scans.
    unsafe {
        libc::lseek(dup.as_raw_fd(), 0, libc::SEEK_SET);
    }
    let raw_dup = dup.into_raw_fd();
    // SAFETY: `raw_dup` is a valid open directory fd transferred to `fdopendir(3)`.
    let dirp = unsafe { libc::fdopendir(raw_dup) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so we still own `raw_dup`.
        unsafe { libc::close(raw_dup) };
        return Err(err);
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
                return Err(io::Error::from_raw_os_error(errno));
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

/// Opens child directory `name` relative to `parent_fd` with `O_NOFOLLOW | O_DIRECTORY`
/// and ensures owner `rwx` (`0o700`) solely via fd-bound `fchmod` (or
/// `/proc/self/fd/<O_PATH>` when initially unreadable by a non-root owner),
/// never calling path-based symlink-following `chmod`.
#[allow(unsafe_code)]
pub fn open_dir_at_writable(parent_fd: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    let dfd = match openat_dir_nofollow(parent_fd, name) {
        Ok(fd) => fd,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            let opath_flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let raw_opath = loop {
                // SAFETY: `O_PATH | O_DIRECTORY | O_NOFOLLOW` pins the exact
                // non-symlink directory inode without requiring read permission.
                let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), opath_flags) };
                if fd >= 0 {
                    break fd;
                }
                let err = io::Error::last_os_error();
                if err.kind() != ErrorKind::Interrupted {
                    return Err(err);
                }
            };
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
            let rd_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
            let raw_rd = loop {
                // SAFETY: `proc_fd` refers directly to the pinned `O_PATH` directory inode.
                let fd = unsafe { libc::open(proc_fd.as_ptr(), rd_flags) };
                if fd >= 0 {
                    break fd;
                }
                let err = io::Error::last_os_error();
                if err.kind() != ErrorKind::Interrupted {
                    return Err(err);
                }
            };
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

/// Opens the parent directory of `path` and returns `(parent_fd, leaf_cstr)`.
#[allow(unsafe_code)]
pub fn open_parent_and_leaf(path: &Path) -> io::Result<(OwnedFd, CString)> {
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
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let fd = loop {
        // SAFETY: `c_parent` is a valid NUL-terminated C string.
        let fd = unsafe { libc::open(c_parent.as_ptr(), flags) };
        if fd >= 0 {
            break fd;
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(err);
        }
    };
    // SAFETY: `fd >= 0` is a freshly opened owned descriptor.
    Ok((unsafe { OwnedFd::from_raw_fd(fd) }, c_leaf))
}

fn unlink_with_parent_chmod(parent_fd: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    match unlinkat_raw(parent_fd, name, flags) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            if let Ok(pst) = fstat_fd(parent_fd) {
                let _ = fchmod_fd(parent_fd, (pst.st_mode & 0o7777) | 0o700);
            }
            match unlinkat_raw(parent_fd, name, flags) {
                Ok(()) => Ok(()),
                Err(e2) if e2.kind() == ErrorKind::NotFound => Ok(()),
                Err(e2) => Err(e2),
            }
        }
        Err(e) => Err(e),
    }
}

/// Removes entry `name` under `parent_fd` (recursively if a real directory)
/// without following symlinks, making read-only/`0000` directories writable via
/// fd-bound chmod before unlinking.
pub fn remove_entry_at_nofollow(parent_fd: RawFd, name: &CStr) -> io::Result<()> {
    let st = match fstatat_nofollow(parent_fd, name) {
        Ok(st) => st,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return unlink_with_parent_chmod(parent_fd, name, 0);
    }

    let child_fd = match open_dir_at_writable(parent_fd, name) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            return unlink_with_parent_chmod(parent_fd, name, 0);
        }
        Err(e) => return Err(e),
    };
    for child_name in read_dir_names_fd(child_fd.as_raw_fd())? {
        remove_entry_at_nofollow(child_fd.as_raw_fd(), &child_name)?;
    }
    drop(child_fd);
    unlink_with_parent_chmod(parent_fd, name, libc::AT_REMOVEDIR)
}

/// Recursively removes `dir` after making read-only/`0000` subdirectories
/// writable strictly via `openat(..., O_NOFOLLOW | O_DIRECTORY)`, `fchmod`, and
/// `unlinkat` without following symlinks.
///
/// Returns [`ErrorKind::NotFound`] if `dir` does not exist; unlinks a top-level
/// symlink without touching its target.
pub fn remove_dir_all_writable(dir: &Path) -> io::Result<()> {
    let (parent_fd, leaf) = open_parent_and_leaf(dir)?;
    let _ = fstatat_nofollow(parent_fd.as_raw_fd(), &leaf)?;
    remove_entry_at_nofollow(parent_fd.as_raw_fd(), &leaf)
}

/// Removes `path` without following symlinks, treating `NotFound` as `Ok(())`.
pub fn remove_path_nofollow(path: &Path) -> io::Result<()> {
    match remove_dir_all_writable(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Verifies that `dir` itself is an existing non-symlink directory via `lstat`.
pub fn verify_real_dir(dir: &Path) -> io::Result<()> {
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
pub fn validate_normal_rel_path(rel: &Path) -> io::Result<PathBuf> {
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

/// Validates that `seg` is a single [`Component::Normal`] path segment with no
/// interior NUL bytes and returns it as a [`CString`].
pub fn validate_single_normal_segment(seg: &str) -> io::Result<CString> {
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

/// Walks `base` followed by every normal component of `rel` using `lstat`.
///
/// - Returns `Ok(Some(full_path))` if `base` and every component of `rel` exist
///   and are real non-symlink directories.
/// - Returns `Ok(None)` if some component of `rel` does not exist yet (and all
///   existing ancestors are real non-symlink directories).
/// - Fails closed (`Err(PermissionDenied)`) if `base` or any existing component
///   is a symlink or non-directory.
pub fn verify_existing_real_dir_chain(base: &Path, rel: &Path) -> io::Result<Option<PathBuf>> {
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
pub fn ensure_real_dir_chain(base: &Path, rel: &Path) -> io::Result<PathBuf> {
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

pub(super) fn enforce_private_dir_fd(dfd: RawFd, expected_euid: u32) -> io::Result<()> {
    let st = fstat_fd(dfd)?;
    if st.st_uid != expected_euid {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "private temp dir owned by uid {}, expected {expected_euid}",
                st.st_uid
            ),
        ));
    }
    if (st.st_mode & 0o077) != 0 {
        fchmod_fd(dfd, 0o700)?;
        let st_after = fstat_fd(dfd)?;
        if st_after.st_uid != expected_euid || (st_after.st_mode & 0o077) != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "private temp dir failed mode/ownership verification (uid={}, mode={:#o})",
                    st_after.st_uid,
                    st_after.st_mode & 0o7777
                ),
            ));
        }
    }
    Ok(())
}

/// Creates a private `0700` temporary directory owned by the current effective
/// UID inside [`std::env::temp_dir()`] using a CSPRNG nonce.
///
/// Rejects empty prefixes, `"."`, or prefixes containing `'/'`, `'\0'`, or
/// `".."` with [`ErrorKind::InvalidInput`], and fails closed on ownership or
/// mode errors.
pub fn create_private_temp_dir(prefix: &str) -> io::Result<PathBuf> {
    if validate_single_normal_segment(prefix).is_err()
        || prefix.contains('/')
        || prefix.contains("..")
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid private temp dir prefix: {prefix:?}"),
        ));
    }
    let base = std::env::temp_dir();
    let pid = std::process::id();
    let euid = current_euid();
    for _ in 0..64 {
        let cand = base.join(format!("{prefix}-{pid}-{:016x}", random_u64()));
        match DirBuilder::new().mode(0o700).create(&cand) {
            Ok(()) => {
                let dfd = open_dir_nofollow(&cand)?;
                if let Err(err) = enforce_private_dir_fd(dfd.as_raw_fd(), euid) {
                    if fstat_fd(dfd.as_raw_fd()).is_ok_and(|st| st.st_uid == euid) {
                        let _ = fs::remove_dir(&cand);
                    }
                    return Err(err);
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

/// Sets the modification time (`mtime`) of open descriptor `fd` via `futimens(2)`,
/// leaving `atime` unchanged (`UTIME_OMIT`).
#[allow(unsafe_code)]
pub fn futimens_mtime_raw(fd: RawFd, secs: i64, nanos: u32) -> io::Result<()> {
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: secs as _,
            tv_nsec: nanos as _,
        },
    ];
    // SAFETY: `fd` is a valid open file descriptor and `times` is an initialized
    // 2-element `timespec` array as specified by POSIX `futimens`.
    if unsafe { libc::futimens(fd, times.as_ptr()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Reads extended attributes from an open [`File`] descriptor via `flistxattr`
/// / `fgetxattr`, skipping attributes for which `exclude(name_bytes)` is `true`.
#[allow(unsafe_code)]
pub fn read_xattrs_fd(file: &File, exclude: impl Fn(&[u8]) -> bool) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let fd = file.as_raw_fd();
    let Some(names) = flist_xattr_names_retry(fd) else {
        return out;
    };
    for raw in names.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        if exclude(raw) {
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

fn is_clean_absolute_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute() || (bytes.len() > 1 && bytes.ends_with(b"/")) {
        return false;
    }
    !path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        && !bytes
            .split(|&b| b == b'/')
            .any(|seg| seg == b"." || seg == b"..")
}

/// Returns `true` when `dir` is safe as a same-FS `rename(2)` source tree for
/// the current effective UID.
pub fn is_staging_dir_trusted_for_rename(dir: &Path) -> bool {
    is_staging_dir_trusted_for_rename_with_euid(dir, current_euid())
}

/// Returns `true` when `dir` is safe as a same-FS `rename(2)` source tree for
/// `euid`. When `euid == 0`, requires `dir` to be a clean absolute path (no
/// relative paths, `.`, or `..`) pointing to a root-owned non-group/world-
/// writable non-symlink directory whose every ancestor up to `/` is root-owned
/// and either non-group/world-writable or sticky.
pub fn is_staging_dir_trusted_for_rename_with_euid(dir: &Path, euid: u32) -> bool {
    if euid != 0 {
        return true;
    }
    if !is_clean_absolute_path(dir) {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if !meta.file_type().is_dir() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return false;
    }
    for anc in dir.ancestors().skip(1) {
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

/// Returns `true` when a specific staged file `src` under `staging_dir` may
/// safely use the same-FS `rename(2)` fast path under the current effective UID.
pub fn is_rename_source_path_trusted(
    staging_dir: &Path,
    src: &Path,
    meta: &fs::Metadata,
    staging_trusted: bool,
) -> bool {
    is_rename_source_path_trusted_with_euid(current_euid(), staging_dir, src, meta, staging_trusted)
}

/// Returns `true` when a specific staged file `src` under `staging_dir` may
/// safely use the same-FS `rename(2)` fast path under `euid`, verifying clean
/// absolute paths, `src` containment strictly beneath `staging_dir`, and that
/// `src` plus every directory between `src` and `staging_dir` are root-owned
/// and non-group/world-writable when `euid == 0`.
pub fn is_rename_source_path_trusted_with_euid(
    euid: u32,
    staging_dir: &Path,
    src: &Path,
    meta: &fs::Metadata,
    staging_trusted: bool,
) -> bool {
    if euid != 0 {
        return true;
    }
    if !staging_trusted
        || meta.uid() != 0
        || !is_clean_absolute_path(staging_dir)
        || !is_clean_absolute_path(src)
        || !src.starts_with(staging_dir)
        || src == staging_dir
    {
        return false;
    }
    let Some(mut cur) = src.parent() else {
        return false;
    };
    while cur != staging_dir {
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
