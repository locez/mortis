//! Portage-compatible `emerge.log` sync completion logger (`qlop -s` / `emlop`
//! parity) with atomic `O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK` hardening.

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use mortis_exec::EmergeLog;
use mortis_store::config::PortageConfig;
use mortis_store::lock::LockGuard;
use mortis_store::sys::safe_fs::is_effective_root;
use mortis_store::user_db;

/// Best-effort Portage-compatible `emerge.log` sync completion recorder
/// targeting [`EmergeLog::from_config`]'s resolved path.
#[derive(Debug)]
pub(super) struct SyncEmergeLogger {
    path: PathBuf,
    last_ts: Mutex<u64>,
}

impl SyncEmergeLogger {
    pub(super) fn from_config(cfg: &PortageConfig) -> Self {
        Self {
            path: EmergeLog::from_config(cfg).path().to_path_buf(),
            last_ts: Mutex::new(0),
        }
    }

    #[cfg(test)]
    pub(super) fn for_path(path: PathBuf) -> Self {
        Self {
            path,
            last_ts: Mutex::new(0),
        }
    }

    /// Appends a monotonic `( === sync, === Sync completed for <repo>)` pair
    /// under Portage's direct `emerge.log` OFD lock (`wantnewlockfile=False`)
    /// for `qlop -s` / `emlop` parity. Best-effort: unwritable paths, symlinks,
    /// and non-regular files (e.g. FIFOs) degrade cleanly without following
    /// symlinks or modifying existing inode permissions/ownership.
    pub(super) fn log_sync_completed(&self, repo_name: &str, started_ts: u64) {
        let Ok(mut last) = self.last_ts.lock() else {
            return;
        };
        let end_ts = now_unix_secs();
        let start = started_ts.max(*last);
        let end = end_ts.max(start);
        *last = end;

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && fs::create_dir_all(parent).is_err()
        {
            return;
        }
        // Atomically distinguish fresh creation (`O_CREAT | O_EXCL`) from
        // opening an existing regular file, refusing symlinks (`O_NOFOLLOW`)
        // and never blocking on FIFOs (`O_NONBLOCK`).
        let (mut file, created) = match OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o660)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => (file, true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match OpenOptions::new()
                .append(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&self.path)
            {
                Ok(file) => (file, false),
                Err(_) => return,
            },
            Err(_) => return,
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        if !meta.file_type().is_file() {
            return;
        }
        if created && is_effective_root() {
            let root = Path::new("/");
            let uid = user_db::lookup_uid(root, "portage");
            if let Some(gid) = user_db::lookup_gid(root, "portage") {
                let _ = fchown(&file, uid, Some(gid));
            }
            let _ = file.set_permissions(Permissions::from_mode(0o660));
        }
        let Ok(_lock) = LockGuard::acquire_direct(&self.path) else {
            return;
        };
        let entry = format!("{start}:  === sync\n{end}: === Sync completed for {repo_name}\n");
        let _ = file.write_all(entry.as_bytes());
        let _ = file.flush();
    }
}

pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
