//! Canonical Portage advisory lock hierarchy (`AGENTS.md` §3):
//! `CONFMEM (1) -> PLIB (2) -> VDB (3)` and typed rank-bound acquisition helpers.

use std::fs;
use std::path::Path;

use mortis_kernel::{DirectLock, LockScope, RankedLock};
use mortis_store::StoreError;
use mortis_store::lock::LockGuard;

use crate::MergeError;
use crate::elf::{PlibGuard, PreservedLibRegistry};
use crate::protect::{ConfMem, ConfMemGuard};

/// Direct inode lock on `<EROOT>/var/lib/portage/config` (`confmem`).
pub(crate) const CONFMEM: u8 = 1;
/// Direct inode lock on `<EROOT>/var/lib/portage/preserved_libs_registry`.
pub(crate) const PLIB: u8 = 2;
/// Directory lockfile on `<EROOT>/var/db/pkg/.portage_lockfile`.
pub(crate) const VDB: u8 = 3;

/// Acquires `CONFMEM (1)` and loads `confmem`.
pub(crate) fn lock_confmem<'s, const MAX_RANK: u8>(
    scope: LockScope<'s, MAX_RANK>,
    cm_path: &Path,
) -> Result<
    (
        LockScope<'s, CONFMEM>,
        DirectLock<'s, ConfMem, ConfMemGuard, CONFMEM>,
    ),
    MergeError,
> {
    scope.lock_direct::<CONFMEM, _, _, _>(|| ConfMem::load_locked(cm_path))
}

/// Acquires `PLIB (2)` and loads `preserved_libs_registry`.
pub(crate) fn lock_plib<'s, const MAX_RANK: u8>(
    scope: LockScope<'s, MAX_RANK>,
    root: &Path,
    reg_path: &Path,
) -> Result<
    (
        LockScope<'s, PLIB>,
        DirectLock<'s, PreservedLibRegistry, PlibGuard, PLIB>,
    ),
    MergeError,
> {
    scope.lock_direct::<PLIB, _, _, _>(|| PreservedLibRegistry::load_locked(root, reg_path))
}

/// Conditionally acquires `PLIB (2)` while advancing the rank floor to `PLIB`
/// in both branches.
pub(crate) fn lock_plib_if<'s, const MAX_RANK: u8>(
    scope: LockScope<'s, MAX_RANK>,
    cond: bool,
    root: &Path,
    reg_path: &Path,
) -> Result<
    (
        LockScope<'s, PLIB>,
        Option<DirectLock<'s, PreservedLibRegistry, PlibGuard, PLIB>>,
    ),
    MergeError,
> {
    scope
        .lock_direct_if::<PLIB, _, _, _>(cond, || PreservedLibRegistry::load_locked(root, reg_path))
}

/// Acquires `VDB (3)` directory lockfile (`.portage_lockfile`).
pub(crate) fn lock_vdb<'s, const MAX_RANK: u8>(
    scope: LockScope<'s, MAX_RANK>,
    vdb_dir: &Path,
) -> Result<(LockScope<'s, VDB>, RankedLock<'s, LockGuard, VDB>), MergeError> {
    scope.lock::<VDB, _, _>(|| {
        let parent = vdb_dir.parent().unwrap_or(vdb_dir);
        fs::create_dir_all(parent).map_err(|source| MergeError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        Ok(LockGuard::acquire(vdb_dir)?)
    })
}

/// Takes a best-effort direct OFD read lock on `path` when its parent
/// directory exists, tolerating read-only, unprivileged, or lock-unsupported
/// filesystems on read-only inspection paths (`ConfMem::load`,
/// `PreservedLibRegistry::load`).
pub(crate) fn acquire_best_effort_read_lock(path: &Path) -> Result<Option<LockGuard>, MergeError> {
    if !path.parent().is_some_and(Path::is_dir) {
        return Ok(None);
    }
    match LockGuard::acquire_direct(path) {
        Ok(guard) => Ok(Some(guard)),
        Err(StoreError::Io { source, .. })
            if matches!(
                source.raw_os_error(),
                Some(
                    libc::EACCES
                        | libc::EPERM
                        | libc::EROFS
                        | libc::ENOSYS
                        | libc::EOPNOTSUPP
                        | libc::ENOLCK
                )
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(MergeError::Store(err)),
    }
}
