//! Narrowly scoped POSIX syscall wrappers (`lchown`, `utimensat`, `mkfifo`,
//! `llistxattr`/`lgetxattr`/`lsetxattr`) isolated from safe merge logic.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::Metadata;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::ptr;

use crate::MergeError;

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

/// Narrowly scoped POSIX `utimensat(2)` with `AT_SYMLINK_NOFOLLOW` (ns precision).
#[allow(unsafe_code)]
pub(crate) fn set_times_nofollow(path: &Path, meta: &Metadata) -> Result<(), MergeError> {
    let c = c_path(path)?;
    let ts = [
        libc::timespec {
            tv_sec: meta.atime() as _,
            tv_nsec: meta.atime_nsec() as _,
        },
        libc::timespec {
            tv_sec: meta.mtime() as _,
            tv_nsec: meta.mtime_nsec() as _,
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

/// Narrowly scoped POSIX `access(path, W_OK)` matching Python's `os.access(path, os.W_OK)`.
#[allow(unsafe_code)]
pub(crate) fn is_writable(path: &Path) -> bool {
    let Ok(c) = c_path(path) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated path string.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

/// Reads extended attributes from `path`, skipping `exclude` patterns and
/// returning an empty map on unsupported filesystems or inaccessible paths.
#[allow(unsafe_code)]
pub(crate) fn read_xattrs(path: &Path, exclude: &[String]) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(c_src) = c_path(path) else {
        return out;
    };
    let sp = c_src.as_ptr();
    // SAFETY: NULL buffer + len 0 queries required xattr list size.
    let len = unsafe { libc::llistxattr(sp, ptr::null_mut(), 0) };
    if len <= 0 {
        return out;
    }
    let mut names = vec![0u8; len as usize];
    // SAFETY: `names` has `len` writable bytes matching the queried size.
    let n = unsafe { libc::llistxattr(sp, names.as_mut_ptr().cast(), names.len()) };
    if n <= 0 {
        return out;
    }
    for raw in names[..n as usize]
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
    {
        if exclude.iter().any(|pat| glob_match(pat.as_bytes(), raw)) {
            continue;
        }
        let Ok(name_str) = std::str::from_utf8(raw) else {
            continue;
        };
        let Ok(c_name) = CString::new(raw) else {
            continue;
        };
        let np = c_name.as_ptr();
        // SAFETY: NULL buffer + len 0 queries attribute value size.
        let vlen = unsafe { libc::lgetxattr(sp, np, ptr::null_mut(), 0) };
        if vlen < 0 {
            continue;
        }
        let mut val = vec![0u8; vlen as usize];
        // SAFETY: `val` has `vlen` writable bytes (noop when vlen == 0).
        let got = if vlen == 0 {
            0
        } else {
            unsafe { libc::lgetxattr(sp, np, val.as_mut_ptr().cast(), val.len()) }
        };
        if got < 0 {
            continue;
        }
        val.truncate(got as usize);
        out.insert(name_str.to_owned(), val);
    }
    out
}

/// Copies xattrs from `src` to `dest`, skipping `exclude` patterns and degrading
/// gracefully on unsupported filesystems or `EPERM`.
pub(crate) fn copy_xattrs(src: &Path, dest: &Path, exclude: &[String]) -> Result<(), MergeError> {
    let attrs = read_xattrs(src, exclude);
    if attrs.is_empty() {
        return Ok(());
    }
    set_xattr_entries(dest, &attrs, exclude)
}

/// Applies PAX-extracted xattrs (`SCHILY.xattr.*`, e.g. `security.capability`).
pub(crate) fn set_xattr_entries(
    dest: &Path,
    attrs: &BTreeMap<String, Vec<u8>>,
    exclude: &[String],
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
        set_one_xattr(dest, c_dest.as_ptr(), c_name.as_ptr(), val)?;
    }
    Ok(())
}

#[allow(unsafe_code)]
fn set_one_xattr(
    dest: &Path,
    dp: *const libc::c_char,
    np: *const libc::c_char,
    val: &[u8],
) -> Result<(), MergeError> {
    // SAFETY: `dp`, `np`, and `val` are valid pointers for `lsetxattr`.
    let rc = unsafe { libc::lsetxattr(dp, np, val.as_ptr().cast(), val.len(), 0) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    let ign = matches!(
        err.raw_os_error(),
        Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS | libc::EROFS | libc::ENODATA)
    );
    if ign { Ok(()) } else { Err(io_err(dest, err)) }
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
