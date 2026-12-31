//! Race-free Unix/Linux `dir_fd`, `O_NOFOLLOW`, `O_NONBLOCK`, and bounded
//! filesystem primitives with zero domain dependencies.

#[path = "safe_fs_tree.rs"]
mod tree;

use std::collections::hash_map::RandomState;
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};
use std::time::{SystemTime, UNIX_EPOCH};

pub use tree::{
    create_private_temp_dir, ensure_real_dir_chain, futimens_mtime_raw,
    is_rename_source_path_trusted, is_rename_source_path_trusted_with_euid,
    is_staging_dir_trusted_for_rename, is_staging_dir_trusted_for_rename_with_euid,
    open_dir_at_writable, open_parent_and_leaf, read_dir_names_fd, read_xattrs_fd,
    remove_dir_all_writable, remove_entry_at_nofollow, remove_path_nofollow,
    validate_normal_rel_path, validate_single_normal_segment, verify_existing_real_dir_chain,
    verify_real_dir,
};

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

/// Returns the calling process's effective UID (`geteuid(2)`).
#[allow(unsafe_code)]
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid(2)` takes no arguments, has no preconditions, and cannot fail.
    unsafe { libc::geteuid() }
}

/// Returns `true` when the current process effective UID is `0` (root).
pub fn is_effective_root() -> bool {
    current_euid() == 0
}

/// Returns `true` when `path` denotes the host root directory (`/`).
pub fn is_root_slash(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(
        (comps.next(), comps.next()),
        (Some(Component::RootDir), None)
    )
}

/// Returns `true` when `path` resolves via `stat(2)` to an executable regular file.
pub fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

/// Returns a 64-bit random nonce sourced from Linux `getrandom(2)`, falling
/// back to a process/time-seeded `RandomState` if `getrandom` is unavailable.
#[allow(unsafe_code)]
pub fn random_u64() -> u64 {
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

/// Converts `path` to a NUL-terminated [`CString`] for direct Unix syscalls.
pub fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "path contains interior NUL byte"))
}

/// Opens `path` as a real directory without following a final symlink
/// (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), retrying on `EINTR`.
#[allow(unsafe_code)]
pub fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = path_to_cstring(path)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    loop {
        // SAFETY: `c_path` is a valid NUL-terminated path; `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
        // refuses symlinks and non-directories atomically without leaking fds across exec.
        let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: `fd >= 0` is a freshly opened owned directory descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Opens child directory `name` relative to `dir_fd` without following symlinks
/// (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), retrying on `EINTR`.
#[allow(unsafe_code)]
pub fn openat_dir_nofollow(dir_fd: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    loop {
        // SAFETY: `dir_fd` is a valid open directory descriptor and `name` is NUL-terminated.
        let fd = unsafe { libc::openat(dir_fd, name.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: `fd >= 0` is a freshly opened owned directory descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Opens `path` with `flags | O_NOFOLLOW | O_CLOEXEC` and `mode`, retrying on `EINTR`.
#[allow(unsafe_code)]
pub fn open_nofollow(path: &Path, flags: libc::c_int, mode: libc::mode_t) -> io::Result<File> {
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

/// Opens `path` read-only with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// and verifies via `fstat` that the descriptor refers to a regular file (`S_ISREG`).
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let file = open_nofollow(path, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing non-regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Opens `name` relative to `dir_fd` with `flags | O_NOFOLLOW | O_CLOEXEC` and
/// `mode`, retrying on `EINTR`.
#[allow(unsafe_code)]
pub fn openat_nofollow(
    dir_fd: RawFd,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<File> {
    let full_flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = loop {
        // SAFETY: `dir_fd` is an open directory fd, `name` is NUL-terminated,
        // and `O_NOFOLLOW | O_CLOEXEC` are unconditionally OR'd in.
        let fd = unsafe { libc::openat(dir_fd, name.as_ptr(), full_flags, mode) };
        if fd >= 0 {
            break fd;
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(err);
        }
    };
    // SAFETY: `fd >= 0` is a freshly opened exclusively owned descriptor.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Opens regular file `name` relative to `dir_fd` read-only with
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and verifies `S_ISREG`.
pub fn openat_regular_nofollow(dir_fd: RawFd, name: &CStr) -> io::Result<File> {
    let file = openat_nofollow(dir_fd, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing non-regular file",
        ));
    }
    Ok(file)
}

/// Opens a regular file with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// and verifies via `fstat` that it is a regular file matching `(expected_dev, expected_ino)`.
pub fn open_regular_verified(
    path: &Path,
    expected_dev: u64,
    expected_ino: u64,
) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.dev() != expected_dev || meta.ino() != expected_ino {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "file changed or is not a regular file",
        ));
    }
    Ok(file)
}

/// Reads a regular file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, rejecting
/// symlinks, FIFOs/special files, and payloads larger than `max_bytes`.
pub fn read_regular_file_capped(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open_regular_nofollow(path)?;
    let meta = file.metadata()?;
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

/// Reads a bounded regular file into a UTF-8 `String` without following a final
/// symlink or blocking on FIFOs.
pub fn read_regular_to_string_nofollow(path: &Path, max_bytes: u64) -> io::Result<String> {
    let buf = read_regular_file_capped(path, max_bytes)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

/// Duplicates `fd` atomically with `FD_CLOEXEC`.
#[allow(unsafe_code)]
pub fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fd` is a valid open descriptor.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup` is a valid newly duplicated descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

/// Invokes `lstat(2)` on `path`.
#[allow(unsafe_code)]
pub fn lstat_raw(path: &Path) -> io::Result<libc::stat> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `libc::stat` is a plain C struct for which all-zero is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `&mut st` is writable.
    if unsafe { libc::lstat(c_path.as_ptr(), &mut st) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Invokes `stat(2)` on `path`.
#[allow(unsafe_code)]
pub fn stat_raw(path: &Path) -> io::Result<libc::stat> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `libc::stat` is a plain C struct for which all-zero is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `&mut st` is writable.
    if unsafe { libc::stat(c_path.as_ptr(), &mut st) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Invokes `fstat(2)` on an open file descriptor.
#[allow(unsafe_code)]
pub fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is a plain C struct for which all-zero is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open descriptor and `&mut st` is writable.
    if unsafe { libc::fstat(fd, &mut st) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Invokes `fstatat(2)` with `AT_SYMLINK_NOFOLLOW`.
#[allow(unsafe_code)]
pub fn fstatat_nofollow(dir_fd: RawFd, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is a plain C struct for which all-zero is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is open, `name` is NUL-terminated, and `&mut st` is writable.
    if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Invokes `fchmod(2)` on an open file or directory descriptor (never follows symlinks).
#[allow(unsafe_code)]
pub fn fchmod_fd(fd: RawFd, mode: u32) -> io::Result<()> {
    // SAFETY: `fd` is a valid open descriptor.
    if unsafe { libc::fchmod(fd, (mode & 0o7777) as libc::mode_t) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Invokes `fchown(2)` on an open file or directory descriptor.
#[allow(unsafe_code)]
pub fn fchown_fd(fd: RawFd, uid: libc::uid_t, gid: libc::gid_t) -> io::Result<()> {
    // SAFETY: `fd` is a valid open descriptor.
    if unsafe { libc::fchown(fd, uid, gid) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Applies `transform` to the mode of a regular file entry under `dir_fd`
/// without following symlinks (`openat(O_NOFOLLOW | O_NONBLOCK)` + `fstat`
/// `S_ISREG` + `fchmod`, with `fchmodat2(..., AT_SYMLINK_NOFOLLOW)` fallback
/// for non-root unreadable regular files).
#[allow(unsafe_code)]
pub fn fchmod_regular_at_nofollow(
    dir_fd: RawFd,
    name: &CStr,
    transform: impl FnOnce(u32) -> u32,
) -> io::Result<()> {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let open_res = loop {
        // SAFETY: `dir_fd` is a valid open directory fd and `name` is NUL-terminated.
        let fd = unsafe { libc::openat(dir_fd, name.as_ptr(), flags) };
        if fd >= 0 {
            break Ok(fd);
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            break Err(err);
        }
    };
    let err = match open_res {
        Ok(fd) => {
            // SAFETY: `fd` is a valid newly opened descriptor.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let st = fstat_fd(owned.as_raw_fd())?;
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Ok(());
            }
            let cur = st.st_mode & 0o7777;
            let next = transform(cur) & 0o7777;
            if next != cur {
                fchmod_fd(owned.as_raw_fd(), next)?;
            }
            return Ok(());
        }
        Err(err) => err,
    };
    if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOENT)) {
        return Ok(());
    }
    if err.raw_os_error() == Some(libc::EACCES) {
        let st = match fstatat_nofollow(dir_fd, name) {
            Ok(st) => st,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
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
                return Err(e2);
            }
        }
        return Ok(());
    }
    Err(err)
}

/// Invokes `mkdir(2)` with `mode`.
#[allow(unsafe_code)]
pub fn mkdir_mode(path: &Path, mode: libc::mode_t) -> io::Result<()> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated path and `mode` is a valid mode.
    if unsafe { libc::mkdir(c_path.as_ptr(), mode) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Invokes `mkdirat(2)` relative to `dir_fd` with `mode`.
#[allow(unsafe_code)]
pub fn mkdirat_mode(dir_fd: RawFd, name: &CStr, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: `dir_fd` is open and `name` is NUL-terminated.
    if unsafe { libc::mkdirat(dir_fd, name.as_ptr(), mode) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opens existing child directory `name` under `parent_fd` without following
/// symlinks, creating it with `mode` via `mkdirat(2)` if absent.
pub fn ensure_subdir_at_nofollow(
    parent_fd: RawFd,
    name: &CStr,
    mode: libc::mode_t,
) -> io::Result<OwnedFd> {
    match openat_dir_nofollow(parent_fd, name) {
        Ok(fd) => Ok(fd),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            match mkdirat_mode(parent_fd, name, mode) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
            openat_dir_nofollow(parent_fd, name)
        }
        Err(e) => Err(e),
    }
}

/// Invokes `unlinkat(dir_fd, name, flags)`.
#[allow(unsafe_code)]
pub fn unlinkat_raw(dir_fd: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    // SAFETY: `dir_fd` is open and `name` is NUL-terminated.
    if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), flags) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Unlinks `name` relative to `dir_fd` (`0` for non-dir, `AT_REMOVEDIR` for
/// dir), treating `ENOENT` as `Ok(())`.
pub fn unlinkat_entry(dir_fd: RawFd, name: &CStr, is_dir: bool) -> io::Result<()> {
    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    match unlinkat_raw(dir_fd, name, flags) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Invokes `renameat(olddirfd, oldname, newdirfd, newname)`.
#[allow(unsafe_code)]
pub fn renameat_raw(
    olddirfd: RawFd,
    oldname: &CStr,
    newdirfd: RawFd,
    newname: &CStr,
) -> io::Result<()> {
    // SAFETY: both dirfds are valid open directory descriptors and both names
    // are valid NUL-terminated single path segments.
    if unsafe { libc::renameat(olddirfd, oldname.as_ptr(), newdirfd, newname.as_ptr()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Atomically renames `olddirfd/oldname` to `newdirfd/newname` without
/// overwriting an existing destination entry (`RENAME_NOREPLACE` via raw
/// `SYS_renameat2` on Linux, falling back to `fstatat_nofollow` + `renameat`).
///
/// Returns `Ok(true)` if moved, `Ok(false)` if destination already exists.
#[allow(unsafe_code)]
pub fn renameat_noreplace(
    olddirfd: RawFd,
    oldname: &CStr,
    newdirfd: RawFd,
    newname: &CStr,
) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        const RENAME_NOREPLACE: libc::c_uint = 1;
        // SAFETY: both dirfds are valid open descriptors, both names are
        // NUL-terminated single path segments, and `SYS_renameat2` takes
        // `(int, const char*, int, const char*, unsigned int)` widened to `c_long`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                olddirfd as libc::c_long,
                oldname.as_ptr(),
                newdirfd as libc::c_long,
                newname.as_ptr(),
                RENAME_NOREPLACE as libc::c_long,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Ok(false);
        }
        if !matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
        ) {
            return Err(err);
        }
    }

    match fstatat_nofollow(newdirfd, newname) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            renameat_raw(olddirfd, oldname, newdirfd, newname)?;
            Ok(true)
        }
        Err(e) => Err(e),
    }
}

/// Atomically exchanges two existing paths on the same filesystem via Linux
/// `renameat2(AT_FDCWD, a, AT_FDCWD, b, RENAME_EXCHANGE)`.
///
/// Returns `Ok(true)` if exchanged atomically, `Ok(false)` ONLY when the kernel
/// or filesystem does not support `RENAME_EXCHANGE` (`ENOSYS`/`EINVAL`/
/// `EOPNOTSUPP`), and `Err` on any other OS failure (including `EPERM`/`EXDEV`).
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn renameat2_exchange(a: &Path, b: &Path) -> io::Result<bool> {
    const RENAME_EXCHANGE: libc::c_uint = 2;

    let c_a = path_to_cstring(a)?;
    let c_b = path_to_cstring(b)?;
    // SAFETY: `c_a` and `c_b` are valid NUL-terminated C strings live for the
    // duration of the call; `AT_FDCWD` and `RENAME_EXCHANGE` are Linux ABI constants
    // widened to `libc::c_long` for variadic `syscall(2)`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD as libc::c_long,
            c_a.as_ptr(),
            libc::AT_FDCWD as libc::c_long,
            c_b.as_ptr(),
            RENAME_EXCHANGE as libc::c_long,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
    ) {
        return Ok(false);
    }
    Err(err)
}

/// Stub on non-Linux targets where `RENAME_EXCHANGE` is unavailable.
#[cfg(not(target_os = "linux"))]
pub fn renameat2_exchange(_a: &Path, _b: &Path) -> io::Result<bool> {
    Ok(false)
}

/// Best-effort atomic `renameat2(..., RENAME_EXCHANGE)` swap that also treats
/// `EPERM`/`EXDEV` as `Ok(false)` so callers can fall back to non-atomic swap.
pub fn try_rename_exchange(a: &Path, b: &Path) -> io::Result<bool> {
    match renameat2_exchange(a, b) {
        Ok(swapped) => Ok(swapped),
        Err(err) if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EXDEV)) => Ok(false),
        Err(err) => Err(err),
    }
}

/// Classified failure from `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW)`.
#[derive(Debug)]
pub enum OpenDirErr {
    /// Entry does not exist (`ENOENT`).
    NotFound,
    /// Entry is a symlink (or raced concurrently; fail closed).
    Symlink,
    /// Entry exists and is a real non-directory (not a symlink).
    NotDir,
    /// Unexpected I/O error.
    Io(io::Error),
}

/// Classifies an `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW)` failure.
///
/// On Linux, `O_DIRECTORY` takes precedence over `O_NOFOLLOW` so symlinks
/// return `ENOTDIR` rather than `ELOOP`; checking `fstatat(..., AT_SYMLINK_NOFOLLOW)`
/// against the same pinned `dirfd` distinguishes symlinks from real non-dirs
/// and fails closed on concurrent races.
pub fn classify_openat_err(dirfd: RawFd, seg: &CStr, err: io::Error) -> OpenDirErr {
    match err.raw_os_error() {
        Some(libc::ENOENT) => OpenDirErr::NotFound,
        Some(libc::ELOOP) => OpenDirErr::Symlink,
        Some(libc::ENOTDIR) => match fstatat_nofollow(dirfd, seg) {
            Ok(st) if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK => OpenDirErr::Symlink,
            Ok(st) if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR => OpenDirErr::NotDir,
            // Entry changed concurrently (e.g. swapped to dir or vanished) — fail closed.
            _ => OpenDirErr::Symlink,
        },
        _ => OpenDirErr::Io(err),
    }
}

#[cfg(test)]
#[path = "safe_fs_tests.rs"]
mod tests;
