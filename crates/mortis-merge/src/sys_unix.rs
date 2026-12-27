//! Narrowly scoped POSIX syscall wrappers (`lchown`, `fchown`, `utimensat`,
//! `futimens`, `mkfifo`, `faccessat`, `llistxattr`/`lgetxattr`/`lsetxattr`/
//! `fsetxattr`, `getrandom`, directory `fsync`) isolated from safe merge logic.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::ptr;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::MergeError;

const XATTR_ERANGE_RETRIES: usize = 4;

fn io_err(path: &Path, source: io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn c_path(path: &Path) -> Result<CString, MergeError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io_err(
            path,
            io::Error::new(io::ErrorKind::InvalidInput, "NUL byte"),
        )
    })
}

fn check_rc_ignore_eperm(path: &Path, rc: libc::c_int) -> Result<(), MergeError> {
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    (err.raw_os_error() == Some(libc::EPERM))
        .then_some(())
        .ok_or_else(|| io_err(path, err))
}

fn check_lchown_err(path: &Path, err: io::Error) -> Result<(), MergeError> {
    matches!(err.raw_os_error(), Some(libc::EPERM | libc::EINVAL))
        .then_some(())
        .ok_or_else(|| io_err(path, err))
}

/// Narrowly scoped POSIX `lchown(2)`; skips when unprivileged (`geteuid != 0`)
/// and degrades cleanly on `EPERM`/`EINVAL` (e.g. unmapped UID/GID in user
/// namespaces), matching Portage `tarfile.chown` + `apply_permissions`.
#[allow(unsafe_code)]
pub(crate) fn lchown_best_effort(path: &Path, uid: u32, gid: u32) -> Result<(), MergeError> {
    // SAFETY: `geteuid(2)` takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let c = c_path(path)?;
    // SAFETY: `c` is a valid NUL-terminated path; `lchown` does not follow symlinks.
    let rc = unsafe { libc::lchown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) };
    if rc == 0 {
        Ok(())
    } else {
        check_lchown_err(path, io::Error::last_os_error())
    }
}

/// Narrowly scoped POSIX `fchown(2)` on an open file descriptor; mirrors
/// [`lchown_best_effort`] without path-based TOCTOU windows.
#[allow(unsafe_code)]
pub(crate) fn fchown_best_effort(
    file: &File,
    path: &Path,
    uid: u32,
    gid: u32,
) -> Result<(), MergeError> {
    // SAFETY: `geteuid(2)` takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
    let rc = unsafe { libc::fchown(file.as_raw_fd(), uid as libc::uid_t, gid as libc::gid_t) };
    if rc == 0 {
        Ok(())
    } else {
        check_lchown_err(path, io::Error::last_os_error())
    }
}

fn timespecs_from_meta(meta: &Metadata) -> [libc::timespec; 2] {
    [
        libc::timespec {
            tv_sec: meta.atime() as _,
            tv_nsec: meta.atime_nsec() as _,
        },
        libc::timespec {
            tv_sec: meta.mtime() as _,
            tv_nsec: meta.mtime_nsec() as _,
        },
    ]
}

/// Narrowly scoped POSIX `utimensat(2)` with `AT_SYMLINK_NOFOLLOW` (ns precision).
#[allow(unsafe_code)]
pub(crate) fn set_times_nofollow(path: &Path, meta: &Metadata) -> Result<(), MergeError> {
    let c = c_path(path)?;
    let ts = timespecs_from_meta(meta);
    // SAFETY: `c` is NUL-terminated and `ts` is a valid 2-element `timespec` array.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            ts.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    check_rc_ignore_eperm(path, rc)
}

/// Narrowly scoped POSIX `futimens(3)` on an open file descriptor (ns precision).
#[allow(unsafe_code)]
pub(crate) fn set_times_fd(file: &File, path: &Path, meta: &Metadata) -> Result<(), MergeError> {
    let ts = timespecs_from_meta(meta);
    // SAFETY: `file.as_raw_fd()` is a valid open fd and `ts` is a 2-element `timespec` array.
    let rc = unsafe { libc::futimens(file.as_raw_fd(), ts.as_ptr()) };
    check_rc_ignore_eperm(path, rc)
}

/// Sets mtime (leaving atime unchanged via `UTIME_OMIT`) without following symlinks.
#[allow(unsafe_code)]
pub(crate) fn set_mtime_nofollow(path: &Path, mtime: SystemTime) -> Result<(), MergeError> {
    let dur = mtime.duration_since(UNIX_EPOCH).unwrap_or_default();
    let Ok(secs) = libc::time_t::try_from(dur.as_secs()) else {
        return Ok(());
    };
    let c = c_path(path)?;
    let ts = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: secs,
            tv_nsec: dur.subsec_nanos() as _,
        },
    ];
    // SAFETY: `c` is NUL-terminated and `ts` is a valid 2-element `timespec` array.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            ts.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    check_rc_ignore_eperm(path, rc)
}

/// Narrowly scoped POSIX `mkfifo(3)`.
#[allow(unsafe_code)]
pub(crate) fn mkfifo_path(path: &Path, mode: u32) -> Result<(), MergeError> {
    let c = c_path(path)?;
    // SAFETY: `c` is a valid NUL-terminated path string.
    let ok = unsafe { libc::mkfifo(c.as_ptr(), (mode & 0o7777) as libc::mode_t) } == 0;
    ok.then_some(())
        .ok_or_else(|| io_err(path, io::Error::last_os_error()))
}

/// Checks effective write permission using POSIX `faccessat(..., AT_EACCESS)`.
#[allow(unsafe_code)]
pub(crate) fn is_writable(path: &Path) -> bool {
    let Ok(c) = c_path(path) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated path string; `faccessat` is read-only.
    unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::W_OK, libc::AT_EACCESS) == 0 }
}

/// Returns 64 bits of unpredictable entropy from Linux `getrandom(2)` (falling
/// back to a per-call `RandomState` + monotonic clock mix when unavailable).
#[allow(unsafe_code)]
pub(crate) fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    // SAFETY: `buf` is an 8-byte writable stack buffer; `getrandom` writes up to 8 bytes.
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

/// `fsync`s a directory fd so prior renames/unlinks are durable on crash,
/// ignoring benign errors on virtual filesystems that disallow directory fsync.
pub(crate) fn fsync_dir(dir: &Path) -> io::Result<()> {
    let file = File::open(dir)?;
    match file.sync_all() {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EINVAL | libc::EROFS | libc::EBADF | libc::EOPNOTSUPP)
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// GID of group `portage` from `/etc/group` (Portage `portage_gid`).
pub(crate) fn portage_gid() -> Option<u32> {
    static GID: OnceLock<Option<u32>> = OnceLock::new();
    *GID.get_or_init(|| {
        let groups = std::fs::read_to_string("/etc/group").ok()?;
        groups.lines().find_map(|line| {
            let mut fields = line.split(':');
            (fields.next()? == "portage")
                .then(|| fields.nth(1)?.parse().ok())
                .flatten()
        })
    })
}

/// Reads extended attributes from `path`, retrying on `ERANGE`, skipping
/// `exclude` patterns, and returning an empty map on unsupported filesystems.
#[allow(unsafe_code)]
pub(crate) fn read_xattrs(path: &Path, exclude: &[String]) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(c_src) = c_path(path) else {
        return out;
    };
    let sp = c_src.as_ptr();
    let Some(names) = list_xattr_names_retry(sp) else {
        return out;
    };
    for raw in names.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        if exclude.iter().any(|pat| glob_match(pat.as_bytes(), raw)) {
            continue;
        }
        let Ok(name_str) = std::str::from_utf8(raw) else {
            continue;
        };
        let Ok(c_name) = CString::new(raw) else {
            continue;
        };
        if let Some(val) = get_xattr_value_retry(sp, c_name.as_ptr()) {
            out.insert(name_str.to_owned(), val);
        }
    }
    out
}

#[allow(unsafe_code)]
fn list_xattr_names_retry(sp: *const libc::c_char) -> Option<Vec<u8>> {
    for _ in 0..XATTR_ERANGE_RETRIES {
        // SAFETY: NULL buffer + len 0 queries required xattr list size.
        let len = unsafe { libc::llistxattr(sp, ptr::null_mut(), 0) };
        if len <= 0 {
            return None;
        }
        let mut names = vec![0u8; len as usize];
        // SAFETY: `names` has `len` writable bytes matching the queried size.
        let n = unsafe { libc::llistxattr(sp, names.as_mut_ptr().cast(), names.len()) };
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
fn get_xattr_value_retry(sp: *const libc::c_char, np: *const libc::c_char) -> Option<Vec<u8>> {
    for _ in 0..XATTR_ERANGE_RETRIES {
        // SAFETY: NULL buffer + len 0 queries attribute value size.
        let vlen = unsafe { libc::lgetxattr(sp, np, ptr::null_mut(), 0) };
        if vlen < 0 {
            return None;
        }
        if vlen == 0 {
            return Some(Vec::new());
        }
        let mut val = vec![0u8; vlen as usize];
        // SAFETY: `val` has `vlen` writable bytes matching the queried size.
        let got = unsafe { libc::lgetxattr(sp, np, val.as_mut_ptr().cast(), val.len()) };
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

/// Copies xattrs from `src` to `dest`, skipping `exclude` patterns and recording
/// non-fatal warnings when `security.capability` fails to apply.
pub(crate) fn copy_xattrs(
    src: &Path,
    dest: &Path,
    exclude: &[String],
    warnings: &mut Vec<String>,
) -> Result<(), MergeError> {
    let attrs = read_xattrs(src, exclude);
    if attrs.is_empty() {
        return Ok(());
    }
    set_xattr_entries(dest, &attrs, exclude, warnings)
}

/// Copies xattrs from `src` onto open fd `dest_file` (`fsetxattr`), skipping
/// `exclude` patterns and recording non-fatal `security.capability` warnings.
pub(crate) fn copy_xattrs_to_fd(
    src: &Path,
    dest_file: &File,
    dest_path: &Path,
    exclude: &[String],
    warnings: &mut Vec<String>,
) -> Result<(), MergeError> {
    let attrs = read_xattrs(src, exclude);
    if attrs.is_empty() {
        return Ok(());
    }
    set_xattr_entries_fd(dest_file, dest_path, &attrs, exclude, warnings)
}

/// Applies PAX-extracted xattrs (`SCHILY.xattr.*`, e.g. `security.capability`)
/// to `dest` via `lsetxattr`.
pub(crate) fn set_xattr_entries(
    dest: &Path,
    attrs: &BTreeMap<String, Vec<u8>>,
    exclude: &[String],
    warnings: &mut Vec<String>,
) -> Result<(), MergeError> {
    let c_dest = c_path(dest)?;
    for (name, val) in attrs {
        let raw = name.as_bytes();
        if exclude.iter().any(|pat| glob_match(pat.as_bytes(), raw)) {
            continue;
        }
        let Ok(c_name) = CString::new(raw) else {
            continue;
        };
        set_one_xattr(dest, name, c_dest.as_ptr(), c_name.as_ptr(), val, warnings)?;
    }
    Ok(())
}

/// Applies PAX-extracted xattrs onto an open file descriptor via `fsetxattr`.
pub(crate) fn set_xattr_entries_fd(
    dest_file: &File,
    dest_path: &Path,
    attrs: &BTreeMap<String, Vec<u8>>,
    exclude: &[String],
    warnings: &mut Vec<String>,
) -> Result<(), MergeError> {
    let fd = dest_file.as_raw_fd();
    for (name, val) in attrs {
        let raw = name.as_bytes();
        if exclude.iter().any(|pat| glob_match(pat.as_bytes(), raw)) {
            continue;
        }
        let Ok(c_name) = CString::new(raw) else {
            continue;
        };
        fset_one_xattr(dest_path, fd, name, c_name.as_ptr(), val, warnings)?;
    }
    Ok(())
}

#[allow(unsafe_code)]
fn set_one_xattr(
    dest: &Path,
    name: &str,
    dp: *const libc::c_char,
    np: *const libc::c_char,
    val: &[u8],
    warnings: &mut Vec<String>,
) -> Result<(), MergeError> {
    // SAFETY: `dp`, `np`, and `val` are valid pointers for `lsetxattr`.
    let rc = unsafe { libc::lsetxattr(dp, np, val.as_ptr().cast(), val.len(), 0) };
    handle_setxattr_rc(dest, name, rc, warnings)
}

#[allow(unsafe_code)]
fn fset_one_xattr(
    dest: &Path,
    fd: libc::c_int,
    name: &str,
    np: *const libc::c_char,
    val: &[u8],
    warnings: &mut Vec<String>,
) -> Result<(), MergeError> {
    // SAFETY: `fd` is an open file descriptor and `np`/`val` are valid pointers.
    let rc = unsafe { libc::fsetxattr(fd, np, val.as_ptr().cast(), val.len(), 0) };
    handle_setxattr_rc(dest, name, rc, warnings)
}

fn handle_setxattr_rc(
    dest: &Path,
    name: &str,
    rc: libc::c_int,
    warnings: &mut Vec<String>,
) -> Result<(), MergeError> {
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    let ign = matches!(
        err.raw_os_error(),
        Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS | libc::EROFS | libc::ENODATA)
    );
    if ign {
        if name == "security.capability" {
            warnings.push(format!(
                "warning: failed to set xattr '{name}' on {}: {err}",
                dest.display()
            ));
        }
        Ok(())
    } else {
        Err(io_err(dest, err))
    }
}

fn glob_match(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti, mut sp, mut st) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            (pi, ti) = (pi + 1, ti + 1);
        } else if pi < p.len() && p[pi] == b'*' {
            (sp, st, pi) = (Some(pi), ti, pi + 1);
        } else if let Some(s) = sp {
            (pi, st, ti) = (s + 1, st + 1, st + 1);
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::Path;

    #[test]
    fn glob_match_handles_xattr_exclude_patterns() {
        assert!(super::glob_match(b"security.evm", b"security.evm"));
        assert!(super::glob_match(b"user.pax.*", b"user.pax.flags"));
        assert!(!super::glob_match(b"security.evm", b"security.capability"));
    }

    #[test]
    fn lchown_best_effort_degrades_on_unprivileged_and_userns_einval() {
        let path = std::env::temp_dir().join(format!("mortis-lchown-test-{}", std::process::id()));
        fs::write(&path, b"x").unwrap();
        let res = super::lchown_best_effort(&path, u32::MAX - 1, u32::MAX - 1);
        let _ = fs::remove_file(&path);
        assert!(res.is_ok(), "unexpected lchown error: {res:?}");

        assert!(
            super::check_lchown_err(Path::new("/x"), io::Error::from_raw_os_error(libc::EPERM))
                .is_ok()
        );
        assert!(
            super::check_lchown_err(Path::new("/x"), io::Error::from_raw_os_error(libc::EINVAL))
                .is_ok()
        );
        assert!(
            super::check_lchown_err(Path::new("/x"), io::Error::from_raw_os_error(libc::ENOENT))
                .is_err()
        );
    }
}
