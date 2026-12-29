//! Narrowly scoped POSIX syscall wrappers (`lchown`, `fchown`, `utimensat`,
//! `futimens`, `mkfifo`, `faccessat`, `llistxattr`/`lgetxattr`/`lsetxattr`/
//! `fsetxattr`, `getrandom`, directory `fsync`) isolated from safe merge logic.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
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
#[cfg_attr(target_env = "musl", allow(deprecated))]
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

/// Narrowly scoped POSIX `mknod(2)` for character/block device nodes.
/// Creates the node with `0o600` permission bits initially (before `apply_attrs`).
#[allow(unsafe_code)]
pub(crate) fn mknod_dev(path: &Path, mode: u32, rdev: u64) -> Result<(), MergeError> {
    let c = c_path(path)?;
    let node_mode = ((mode & libc::S_IFMT) | 0o600) as libc::mode_t;
    // SAFETY: `c` is a valid NUL-terminated path string.
    let ok = unsafe { libc::mknod(c.as_ptr(), node_mode, rdev as libc::dev_t) } == 0;
    ok.then_some(())
        .ok_or_else(|| io_err(path, io::Error::last_os_error()))
}

/// Atomically exchanges two directory entries via Linux
/// `renameat2(AT_FDCWD, a, AT_FDCWD, b, RENAME_EXCHANGE)`.
///
/// Returns `Ok(true)` if the swap succeeded, `Ok(false)` only when the kernel
/// or filesystem does not support `RENAME_EXCHANGE`
/// (`ENOSYS`/`EINVAL`/`EOPNOTSUPP`), and `Err` on any other OS failure.
#[allow(unsafe_code)]
pub(crate) fn renameat2_exchange(a: &Path, b: &Path) -> Result<bool, MergeError> {
    let ca = c_path(a)?;
    let cb = c_path(b)?;
    // SAFETY: `ca` and `cb` are valid NUL-terminated path strings for Linux `SYS_renameat2`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            ca.as_ptr(),
            libc::AT_FDCWD,
            cb.as_ptr(),
            libc::RENAME_EXCHANGE as libc::c_uint,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if is_rename_exchange_unsupported(&err) {
        return Ok(false);
    }
    Err(io_err(b, err))
}

fn is_rename_exchange_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
    )
}

/// Disarms a SUID/SGID regular file by opening with `O_RDONLY | O_NOFOLLOW |
/// O_NONBLOCK | O_CLOEXEC`, verifying `S_ISREG` via `fstat(2)`, and calling
/// `fchmod(fd, 0)` before unlink (eliminating symlink-following `chmod` races).
#[allow(unsafe_code)]
pub(crate) fn disarm_suid_nofollow(path: &Path) {
    let Ok(c) = c_path(path) else {
        return;
    };
    // SAFETY: `c` is NUL-terminated; `O_NOFOLLOW | O_NONBLOCK` never follows
    // symlinks and never blocks on FIFOs.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return;
    }
    // SAFETY: `fd` is a valid newly opened descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `libc::stat` is initialized by `fstat(2)` on valid `owned`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && (st.st_mode & 0o6000) != 0
    {
        // SAFETY: `owned` is a valid open regular-file descriptor.
        let _ = unsafe { libc::fchmod(owned.as_raw_fd(), 0) };
    }
}

/// Opens `canon_rel` strictly inside `real_root` by walking component-by-component
/// with `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
/// Guarantees zero symlink traversal when applying deferred directory metadata.
#[allow(unsafe_code)]
pub(crate) fn open_dir_confined_nofollow(
    real_root: &Path,
    canon_rel: &Path,
) -> Result<File, MergeError> {
    let c_root = c_path(real_root)?;
    // SAFETY: `c_root` is a valid NUL-terminated path string.
    let root_fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(io_err(real_root, io::Error::last_os_error()));
    }
    // SAFETY: `root_fd` is a newly opened valid file descriptor.
    let mut cur = unsafe { OwnedFd::from_raw_fd(root_fd) };
    let mut walked = real_root.to_path_buf();

    for comp in canon_rel.components() {
        let seg = match comp {
            Component::Normal(s) => s,
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MergeError::Archive(format!(
                    "non-relative deferred dir component: '{}'",
                    canon_rel.display()
                )));
            }
        };
        walked.push(seg);
        let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
            io_err(
                &walked,
                io::Error::new(io::ErrorKind::InvalidInput, "NUL byte"),
            )
        })?;
        // SAFETY: `cur` is a valid open directory fd and `c_seg` is NUL-terminated.
        let next_fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                return Err(MergeError::Archive(format!(
                    "symlink or non-directory encountered in deferred dir '{}'",
                    canon_rel.display()
                )));
            }
            return Err(io_err(&walked, err));
        }
        // SAFETY: `next_fd` is a newly opened valid file descriptor.
        cur = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }
    Ok(File::from(cur))
}

/// Copies `src` to `dst`, preserving sparse holes via `SEEK_DATA`/`SEEK_HOLE`
/// (matching Portage `file_copy.py`), falling back seamlessly to sequential
/// copy when the filesystem does not support sparse seeking.
#[allow(unsafe_code)]
pub(crate) fn copy_file_sparse(
    src: &mut File,
    src_path: &Path,
    dst: &mut File,
    dst_path: &Path,
    buf: &mut [u8],
) -> Result<(), MergeError> {
    let file_len = src.metadata().map_err(|e| io_err(src_path, e))?.len();
    if file_len == 0 {
        return Ok(());
    }
    let src_fd = src.as_raw_fd();
    let mut off: i64 = 0;
    let end_i64 = i64::try_from(file_len).unwrap_or(i64::MAX);
    let mut used_sparse = false;

    while off < end_i64 {
        // SAFETY: `src_fd` is a valid open file descriptor.
        let data_off = unsafe { libc::lseek(src_fd, off as libc::off_t, libc::SEEK_DATA) } as i64;
        if data_off < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENXIO) => {
                    // Remaining tail of file is a trailing hole.
                    dst.set_len(file_len).map_err(|e| io_err(dst_path, e))?;
                    return Ok(());
                }
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) if !used_sparse => {
                    return copy_file_plain(src, src_path, dst, dst_path, buf);
                }
                _ => return Err(io_err(src_path, err)),
            }
        }
        // SAFETY: `src_fd` is a valid open file descriptor.
        let hole_off =
            unsafe { libc::lseek(src_fd, data_off as libc::off_t, libc::SEEK_HOLE) } as i64;
        if hole_off < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
            ) && !used_sparse
            {
                return copy_file_plain(src, src_path, dst, dst_path, buf);
            }
            return Err(io_err(src_path, err));
        }
        if hole_off <= data_off {
            if !used_sparse {
                return copy_file_plain(src, src_path, dst, dst_path, buf);
            }
            break;
        }
        used_sparse = true;
        let data_u64 = data_off as u64;
        let mut rem = (hole_off - data_off) as u64;
        src.seek(SeekFrom::Start(data_u64))
            .map_err(|e| io_err(src_path, e))?;
        dst.seek(SeekFrom::Start(data_u64))
            .map_err(|e| io_err(dst_path, e))?;
        while rem > 0 {
            let want = (rem as usize).min(buf.len());
            let n = src
                .read(&mut buf[..want])
                .map_err(|e| io_err(src_path, e))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).map_err(|e| io_err(dst_path, e))?;
            rem -= n as u64;
        }
        off = hole_off;
    }

    if dst.metadata().map_err(|e| io_err(dst_path, e))?.len() < file_len {
        dst.set_len(file_len).map_err(|e| io_err(dst_path, e))?;
    }
    Ok(())
}

fn copy_file_plain(
    src: &mut File,
    src_path: &Path,
    dst: &mut File,
    dst_path: &Path,
    buf: &mut [u8],
) -> Result<(), MergeError> {
    src.seek(SeekFrom::Start(0))
        .map_err(|e| io_err(src_path, e))?;
    dst.seek(SeekFrom::Start(0))
        .map_err(|e| io_err(dst_path, e))?;
    loop {
        let n = src.read(buf).map_err(|e| io_err(src_path, e))?;
        if n == 0 {
            return Ok(());
        }
        dst.write_all(&buf[..n]).map_err(|e| io_err(dst_path, e))?;
    }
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
        if exclude.iter().any(|pat| fnmatch_bytes(pat.as_bytes(), raw)) {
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
        if exclude.iter().any(|pat| fnmatch_bytes(pat.as_bytes(), raw)) {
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
        if exclude.iter().any(|pat| fnmatch_bytes(pat.as_bytes(), raw)) {
            continue;
        }
        let Ok(c_name) = CString::new(raw) else {
            continue;
        };
        fset_one_xattr(dest_path, fd, name, c_name.as_ptr(), val, warnings)?;
    }
    Ok(())
}

/// Splits xattrs into `(user.*, non-user.*)` so `user.*` can be written while
/// the file is still owner-writable (`0600`) and `security.*`/`system.posix_acl_*`
/// can be applied after `chmod`.
pub(crate) fn split_user_xattrs(
    attrs: impl IntoIterator<Item = (String, Vec<u8>)>,
) -> (BTreeMap<String, Vec<u8>>, BTreeMap<String, Vec<u8>>) {
    let (mut user, mut post) = (BTreeMap::new(), BTreeMap::new());
    for (k, v) in attrs {
        if k.starts_with("user.") {
            user.insert(k, v);
        } else {
            post.insert(k, v);
        }
    }
    (user, post)
}

/// Combines PAX `extra_xattrs` (filtered by `exclude`) with live xattrs from
/// `src` (live `src` winning over stale PAX values).
pub(crate) fn effective_xattrs(
    src: &Path,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    exclude: &[String],
) -> BTreeMap<String, Vec<u8>> {
    let mut combined = BTreeMap::new();
    if let Some(attrs) = extra_xattrs {
        for (name, val) in attrs {
            if !exclude
                .iter()
                .any(|pat| fnmatch_bytes(pat.as_bytes(), name.as_bytes()))
            {
                combined.insert(name.clone(), val.clone());
            }
        }
    }
    combined.extend(read_xattrs(src, exclude));
    combined
}

/// Combines PAX `extra_xattrs` with live xattrs from `src` (live `src` winning
/// over stale PAX values) and partitions them via [`split_user_xattrs`].
pub(crate) fn partition_xattrs(
    src: &Path,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    enabled: bool,
    exclude: &[String],
) -> (BTreeMap<String, Vec<u8>>, BTreeMap<String, Vec<u8>>) {
    if !enabled {
        return Default::default();
    }
    split_user_xattrs(effective_xattrs(src, extra_xattrs, exclude))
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

/// POSIX `fnmatch`-style byte-glob matcher (`*`, `?`, `[abc]`, `[a-z]`, `[!a]`/`[^a]`),
/// shared by `PORTAGE_XATTR_EXCLUDE` and `INSTALL_MASK`.
pub(crate) fn fnmatch_bytes(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti, mut sp, mut st) = (0usize, 0usize, None, 0usize);
    while ti < text.len() {
        if pi < pat.len() && pat[pi] == b'*' {
            (sp, st, pi) = (Some(pi), ti, pi + 1);
        } else if pi < pat.len() && pat[pi] == b'?' {
            (pi, ti) = (pi + 1, ti + 1);
        } else if pi < pat.len()
            && pat[pi] == b'['
            && let Some((matched, next_pi)) = match_byte_class(pat, pi, text[ti])
        {
            if matched {
                (pi, ti) = (next_pi, ti + 1);
            } else if let Some(s) = sp {
                (pi, st, ti) = (s + 1, st + 1, st + 1);
            } else {
                return false;
            }
        } else if pi < pat.len() && pat[pi] == text[ti] {
            (pi, ti) = (pi + 1, ti + 1);
        } else if let Some(s) = sp {
            (pi, st, ti) = (s + 1, st + 1, st + 1);
        } else {
            return false;
        }
    }
    pat[pi..].iter().all(|&c| c == b'*')
}

fn match_byte_class(pat: &[u8], start: usize, ch: u8) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= pat.len() {
        return None;
    }
    let negate = matches!(pat[i], b'!' | b'^');
    if negate {
        i += 1;
    }
    let mut found = false;
    let first = i;
    while i < pat.len() {
        if pat[i] == b']' && i > first {
            return Some((if negate { !found } else { found }, i + 1));
        }
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            if ch >= pat[i] && ch <= pat[i + 2] {
                found = true;
            }
            i += 3;
        } else {
            if ch == pat[i] {
                found = true;
            }
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::Path;

    #[test]
    fn fnmatch_bytes_handles_xattr_exclude_patterns_and_char_classes() {
        assert!(super::fnmatch_bytes(b"security.evm", b"security.evm"));
        assert!(super::fnmatch_bytes(b"user.pax.*", b"user.pax.flags"));
        assert!(!super::fnmatch_bytes(
            b"security.evm",
            b"security.capability"
        ));
        assert!(super::fnmatch_bytes(b"user.slot[0-9]", b"user.slot7"));
        assert!(!super::fnmatch_bytes(b"user.slot[0-9]", b"user.slota"));
        assert!(super::fnmatch_bytes(b"user.[!a-z]*", b"user.1cap"));
        assert!(!super::fnmatch_bytes(b"user.[!a-z]*", b"user.acap"));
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

    #[test]
    fn renameat2_exchange_swaps_dirs_atomically_and_disarm_suid_ignores_symlinks() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let base = std::env::temp_dir().join(format!("mortis-sysunix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir_a = base.join("a");
        let dir_b = base.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join("tag"), b"from-a").unwrap();
        fs::write(dir_b.join("tag"), b"from-b").unwrap();

        if super::renameat2_exchange(&dir_a, &dir_b).unwrap() {
            assert_eq!(fs::read(dir_a.join("tag")).unwrap(), b"from-b");
            assert_eq!(fs::read(dir_b.join("tag")).unwrap(), b"from-a");
        }

        // M-10: `disarm_suid_nofollow` disarms regular SGID file but NEVER follows a symlink.
        let target = base.join("victim");
        let link = base.join("link");
        let regular = base.join("regular");
        fs::write(&target, b"victim").unwrap();
        fs::write(&regular, b"reg").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o2755)).unwrap();
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o2755)).unwrap();
        symlink(&target, &link).unwrap();

        super::disarm_suid_nofollow(&link);
        assert_eq!(
            fs::symlink_metadata(&target).unwrap().mode() & 0o7777,
            0o2755,
            "disarm_suid_nofollow must never follow symlinks"
        );
        super::disarm_suid_nofollow(&regular);
        assert_eq!(
            fs::symlink_metadata(&regular).unwrap().mode() & 0o7777,
            0o000,
            "disarm_suid_nofollow must zero mode on regular SGID file"
        );
        let _ = fs::set_permissions(&regular, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn renameat2_exchange_treats_eopnotsupp_enosys_einval_as_unsupported() {
        for errno in [libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP] {
            assert!(
                super::is_rename_exchange_unsupported(&io::Error::from_raw_os_error(errno)),
                "errno {errno} must fall back"
            );
        }
        for errno in [libc::EACCES, libc::EXDEV, libc::ENOENT, libc::EROFS] {
            assert!(
                !super::is_rename_exchange_unsupported(&io::Error::from_raw_os_error(errno)),
                "errno {errno} must propagate as error"
            );
        }
    }
}
