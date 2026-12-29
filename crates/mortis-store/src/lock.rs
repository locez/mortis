//! Portage-compatible advisory locks (`locks.py` `lockfile(path,
//! wantnewlockfile=True/False)`):
//! - [`LockGuard::acquire`] / [`LockGuard::try_acquire`] (`wantnewlockfile=True`):
//!   locks `<dir>/.<name>.portage_lockfile`, creates it `0660` (group `portage`
//!   when it exists), and unlinks it on release.
//! - [`LockGuard::acquire_direct`] / [`LockGuard::try_acquire_direct`]
//!   (`wantnewlockfile=False`): locks `target` itself (matching Portage for
//!   `preserved_libs_registry`, `var/lib/portage/config`, and `emerge.log`) and
//!   never unlinks `target` on release.
//!
//! Linux open-file-description (OFD) locks are used: they conflict with the
//! classic POSIX `lockf` locks Portage takes from other processes, and —
//! unlike classic locks — also between two guards inside one process.

use std::ffi::CString;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::StoreError;

/// Held lock; released on drop (and lockfile cleaned up when created as a
/// separate `.portage_lockfile`).
#[derive(Debug)]
pub struct LockGuard {
    path: PathBuf,
    file: File,
    unlink_on_drop: bool,
}

impl LockGuard {
    /// Blocks until the Portage-compatible `.portage_lockfile` lock for
    /// `target` is held (`wantnewlockfile=True`). This blocks the calling
    /// thread (use `spawn_blocking` from async code).
    pub fn acquire(target: &Path) -> Result<Self, StoreError> {
        Self::lock_path_with(Self::lock_path(target), true, true)
            .map(|guard| guard.expect("blocking lock always returns a guard"))
    }

    /// Non-blocking `.portage_lockfile` variant (`wantnewlockfile=True`);
    /// `Ok(None)` when another holder has it.
    pub fn try_acquire(target: &Path) -> Result<Option<Self>, StoreError> {
        Self::lock_path_with(Self::lock_path(target), false, true)
    }

    /// Blocks until a Portage-compatible direct lock on `target` itself is
    /// held (`wantnewlockfile=False`), matching Portage for
    /// `preserved_libs_registry`, `var/lib/portage/config`, and `emerge.log`.
    /// Never unlinks `target` on drop.
    pub fn acquire_direct(target: &Path) -> Result<Self, StoreError> {
        Self::lock_path_with(target.to_path_buf(), true, false)
            .map(|guard| guard.expect("blocking lock always returns a guard"))
    }

    /// Non-blocking direct-lock variant (`wantnewlockfile=False`); `Ok(None)`
    /// when another holder has `target` locked. Never unlinks `target` on drop.
    pub fn try_acquire_direct(target: &Path) -> Result<Option<Self>, StoreError> {
        Self::lock_path_with(target.to_path_buf(), false, false)
    }

    /// The lock file guarding `target`.
    pub fn lock_path(target: &Path) -> PathBuf {
        let name = target.file_name().unwrap_or_default().to_string_lossy();
        target.with_file_name(format!(".{name}.portage_lockfile"))
    }

    fn lock_path_with(
        path: PathBuf,
        wait: bool,
        unlink_on_drop: bool,
    ) -> Result<Option<Self>, StoreError> {
        let io_err = |source| StoreError::Io {
            path: path.clone(),
            source,
        };
        let parent = path.parent().unwrap_or(Path::new("."));
        let create_mode = if unlink_on_drop { 0o660 } else { 0o644 };
        loop {
            if !parent.is_dir() {
                return Err(io_err(io::Error::new(
                    ErrorKind::NotFound,
                    "lock directory does not exist",
                )));
            }
            // Atomically distinguish fresh creation (`O_CREAT | O_EXCL`) from
            // opening an existing regular file, refusing symlinks (`O_NOFOLLOW`)
            // and never blocking on FIFOs (`O_NONBLOCK`).
            let (file, created) = match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(create_mode)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)
            {
                Ok(file) => (file, true),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    match OpenOptions::new()
                        .read(true)
                        .write(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                        .open(&path)
                    {
                        Ok(file) => (file, false),
                        // Raced with an unlinking holder (or NFS, bug 636798): retry.
                        Err(e) if e.kind() == ErrorKind::NotFound => continue,
                        Err(e) => return Err(io_err(e)),
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err(e)),
            };
            let ours = file.metadata().map_err(io_err)?;
            if !ours.file_type().is_file() {
                return Err(io_err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "lock path is not a regular file",
                )));
            }
            if created {
                // Portage creates under umask 0 and chgrps to `portage`;
                // failures are only warnings there, so they are ignored here.
                let _ = file.set_permissions(Permissions::from_mode(create_mode));
                if let Some(gid) = portage_gid() {
                    let _ = fchown(&file, None, Some(gid));
                }
            }
            let cmd = if wait {
                libc::F_OFD_SETLKW
            } else {
                libc::F_OFD_SETLK
            };
            match set_lock(&file, cmd, libc::F_WRLCK) {
                Ok(()) => {}
                Err(e) if !wait && is_contended(&e) => return Ok(None),
                Err(e) => return Err(io_err(e)),
            }
            // The previous holder may have unlinked or atomically replaced the
            // file while we waited; re-acquire on the live inode if so, without
            // following symlinks.
            match std::fs::symlink_metadata(&path) {
                Ok(m)
                    if m.file_type().is_file()
                        && m.dev() == ours.dev()
                        && m.ino() == ours.ino() =>
                {
                    return Ok(Some(Self {
                        path,
                        file,
                        unlink_on_drop,
                    }));
                }
                Ok(m) if !m.file_type().is_file() => {
                    return Err(io_err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "lock path is not a regular file",
                    )));
                }
                Ok(_) => continue,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err(e)),
            }
        }
    }
}

impl Drop for LockGuard {
    /// Unlinks a separate `.portage_lockfile` while still holding the lock
    /// (waiters notice the unlinked inode and retry, as in Portage), then
    /// releases the lock by closing. Direct locks (`wantnewlockfile=False`)
    /// never unlink their target file.
    fn drop(&mut self) {
        if self.unlink_on_drop
            && let Ok(ours) = self.file.metadata()
            && ours.nlink() == 1
            && std::fs::symlink_metadata(&self.path).is_ok_and(|m| {
                m.file_type().is_file() && m.dev() == ours.dev() && m.ino() == ours.ino()
            })
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn is_contended(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EACCES))
}

/// Whole-file `fcntl` record lock operation (`cmd` = `F_[OFD_]SETLK[W]`).
#[allow(unsafe_code)]
fn set_lock(file: &File, cmd: libc::c_int, kind: libc::c_int) -> io::Result<()> {
    // SAFETY: `flock` is a plain C struct for which all-zero is valid
    // (start = len = 0 means the whole file; pid must be 0 for OFD locks).
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = kind as libc::c_short;
    fl.l_whence = libc::SEEK_SET as libc::c_short;
    loop {
        // SAFETY: valid open fd and a properly initialised `flock`.
        if unsafe { libc::fcntl(file.as_raw_fd(), cmd, &mut fl) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Returns whether the current effective user/group can write to `path`
/// (or, when `path` does not exist yet, its deepest existing ancestor)
/// without writing to disk or altering directory mtimes.
#[allow(unsafe_code)]
pub fn is_path_writable(path: &Path) -> bool {
    let Some(target) = path
        .ancestors()
        .map(|p| {
            if p.as_os_str().is_empty() {
                Path::new(".")
            } else {
                p
            }
        })
        .find(|p| p.exists())
    else {
        return false;
    };
    let Ok(c_path) = CString::new(target.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; `faccessat` with
    // `AT_FDCWD` and `AT_EACCESS` performs a read-only effective permission
    // check without modifying the filesystem.
    unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::W_OK,
            libc::AT_EACCESS,
        ) == 0
    }
}

/// Gid of group `portage` from `/etc/group` (Portage `portage_gid`).
fn portage_gid() -> Option<u32> {
    static GID: OnceLock<Option<u32>> = OnceLock::new();
    *GID.get_or_init(|| crate::user_db::lookup_gid(Path::new("/"), "portage"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    const CHILD_ENV: &str = "MORTIS_LOCKF_CHILD";

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mortis-lock-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn lock_path_matches_portage_naming() {
        assert_eq!(
            LockGuard::lock_path(Path::new("/var/cache/distfiles/foo-1.tar.gz")),
            Path::new("/var/cache/distfiles/.foo-1.tar.gz.portage_lockfile")
        );
    }

    #[test]
    fn guards_conflict_in_process_and_clean_up() {
        let dir = tempdir("inproc");
        let target = dir.join("f.tar");
        let held = LockGuard::acquire(&target).unwrap();
        let lockfile = LockGuard::lock_path(&target);
        let mode = std::fs::metadata(&lockfile).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o660);
        assert!(LockGuard::try_acquire(&target).unwrap().is_none());
        drop(held);
        assert!(!lockfile.exists(), "lock file unlinked on release");
        assert!(LockGuard::try_acquire(&target).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn blocked_waiter_retries_after_holder_unlinks() {
        let dir = tempdir("retry");
        let target = dir.join("f.tar");
        let held = LockGuard::acquire(&target).unwrap();
        let (tx, rx) = mpsc::channel();
        let waiter = {
            let target = target.clone();
            std::thread::spawn(move || {
                let guard = LockGuard::acquire(&target).unwrap();
                tx.send(()).unwrap();
                guard
            })
        };
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        drop(held);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let guard = waiter.join().unwrap();
        let on_disk = std::fs::metadata(LockGuard::lock_path(&target)).unwrap();
        let held_inode = guard.file.metadata().unwrap();
        assert_eq!(
            on_disk.ino(),
            held_inode.ino(),
            "waiter holds the live file"
        );
        drop(guard);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_directory_is_an_error() {
        let err = LockGuard::try_acquire(Path::new("/nonexistent/mortis/x")).unwrap_err();
        assert!(matches!(err, StoreError::Io { .. }));
    }

    /// Cross-process interop: a child process holds a classic POSIX `lockf`
    /// lock (what Portage's `fcntl.lockf` takes); our OFD lock must see it.
    #[test]
    fn conflicts_with_classic_lockf_in_other_process() {
        let dir = tempdir("lockf");
        let target = dir.join("f.tar");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "lock::tests::lockf_child", "--nocapture"])
            .env(CHILD_ENV, &target)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = lines.by_ref().map_while(Result::ok).any(|l| l == "locked");
        assert!(ready, "child did not take the lock");
        assert!(LockGuard::try_acquire(&target).unwrap().is_none());
        drop(child.stdin.take());
        lines.for_each(drop);
        assert!(child.wait().unwrap().success());
        assert!(LockGuard::try_acquire(&target).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Helper process for the interop test; a no-op in normal runs.
    #[test]
    fn lockf_child() {
        let Some(target) = std::env::var_os(CHILD_ENV) else {
            return;
        };
        let path = LockGuard::lock_path(Path::new(&target));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap();
        set_lock(&file, libc::F_SETLKW, libc::F_WRLCK).unwrap();
        writeln!(io::stdout(), "\nlocked").unwrap();
        io::stdout().flush().unwrap();
        let mut sink = String::new();
        while io::stdin().read_line(&mut sink).unwrap() > 0 {}
    }

    #[test]
    fn is_path_writable_checks_existing_ancestors_and_readonly_dirs() {
        let dir = tempdir("writable");
        assert!(is_path_writable(&dir));
        assert!(is_path_writable(&dir.join("missing/nested/file")));

        let ro = dir.join("readonly");
        std::fs::create_dir(&ro).unwrap();
        std::fs::set_permissions(&ro, Permissions::from_mode(0o555)).unwrap();

        #[allow(unsafe_code)]
        // SAFETY: `geteuid` has no preconditions and is always safe to call.
        let is_root = unsafe { libc::geteuid() == 0 };
        let ro_writable = is_path_writable(&ro);
        let ro_child_writable = is_path_writable(&ro.join("missing/child"));

        std::fs::set_permissions(&ro, Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        if !is_root {
            assert!(!ro_writable, "0555 directory must not report writable");
            assert!(
                !ro_child_writable,
                "missing child under 0555 dir must not report writable"
            );
        }
    }
}
