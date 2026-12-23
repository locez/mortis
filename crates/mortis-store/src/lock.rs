//! Portage-compatible advisory locks (`<file>.portage_lockfile`, `lockf`).

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::StoreError;

/// Held lock; released (and lockfile cleaned up like Portage) on drop.
#[derive(Debug)]
pub struct LockGuard {
    path: PathBuf,
    file: File,
}

impl LockGuard {
    /// Blocks until the Portage-compatible lock for `target` is held.
    pub fn acquire(_target: &Path) -> Result<Self, StoreError> {
        todo!("store: Portage locks.lockfile(wantnewlockfile=True) semantics")
    }

    /// Non-blocking variant; `Ok(None)` when another process holds it.
    pub fn try_acquire(_target: &Path) -> Result<Option<Self>, StoreError> {
        let _ = |g: Self| (g.path, g.file);
        todo!("store")
    }
}
