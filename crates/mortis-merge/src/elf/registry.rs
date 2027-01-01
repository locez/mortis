//! Portage `<EROOT>/var/lib/portage/preserved_libs_registry` JSON manager
//! with OFD advisory locking, multi-hop symlink chain pruning, and merged-usr
//! path reconciliation.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_kernel::{DirectCommitToken, DurableTx};
use mortis_store::lock::LockGuard;
use mortis_store::sys::root_path::{
    ParentKey, normalize_rel_path, parent_key_confined, resolve_in_root_rel,
};
use mortis_store::sys::safe_fs::{random_u64, read_regular_file_capped};
use serde::Serialize;
use serde_json::ser::PrettyFormatter;

use crate::MergeError;
use crate::lock_rank::{PLIB, acquire_best_effort_read_lock};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
pub(super) const MAX_SYMLINK_CHAIN_HOPS: usize = 16;
const MAX_PLIB_REGISTRY_BYTES: u64 = 32 * 1024 * 1024;

/// One package slot's preserved library record in `preserved_libs_registry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreservedLibEntry {
    /// Owning package CPV.
    pub cpv: String,
    /// Owning package VDB `COUNTER`.
    pub counter: u64,
    /// Preserved shared-library paths.
    pub paths: Vec<String>,
}

/// Opaque direct-lock guard for `<EROOT>/var/lib/portage/preserved_libs_registry`.
/// Its private inner field prevents constructing a guard outside `elf/registry.rs`
/// to forge [`DirectCommitToken`].
#[derive(Debug)]
pub(crate) struct PlibGuard {
    _guard: LockGuard,
}

/// Portage `<EROOT>/var/lib/portage/preserved_libs_registry` JSON store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreservedLibRegistry {
    /// Map of `"cat/pkg:slot"` to its preserved library record.
    pub entries: BTreeMap<String, PreservedLibEntry>,
}

impl PreservedLibRegistry {
    /// Loads and prunes non-existing paths from `registry_path` under `root`,
    /// taking a best-effort Portage advisory lock when the parent directory exists.
    pub fn load(root: &Path, registry_path: &Path) -> Result<Self, MergeError> {
        let _guard = acquire_best_effort_read_lock(registry_path)?;
        Self::load_unlocked(root, registry_path)
    }

    /// Acquires the Portage advisory lock on `registry_path` (creating its
    /// parent directory if needed) and loads the registry with its opaque
    /// [`PlibGuard`] so callers can perform atomic load-modify-store operations
    /// without lost updates.
    pub(crate) fn load_locked(
        root: &Path,
        registry_path: &Path,
    ) -> Result<(Self, PlibGuard), MergeError> {
        let guard = acquire_plib_guard(registry_path)?;
        let reg = Self::load_unlocked(root, registry_path)?;
        Ok((reg, guard))
    }

    fn load_unlocked(root: &Path, registry_path: &Path) -> Result<Self, MergeError> {
        reject_symlink_leaf(registry_path)?;
        let bytes = match read_regular_file_capped(registry_path, MAX_PLIB_REGISTRY_BYTES) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(MergeError::Io {
                    path: registry_path.to_path_buf(),
                    source,
                });
            }
        };
        let raw = std::str::from_utf8(&bytes).map_err(|e| {
            MergeError::Vdb(format!("invalid UTF-8 in preserved_libs_registry: {e}"))
        })?;
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        let parsed: BTreeMap<String, serde_json::Value> = serde_json::from_str(raw)
            .map_err(|e| MergeError::Vdb(format!("invalid preserved_libs_registry JSON: {e}")))?;

        let mut entries = BTreeMap::new();
        for (cp_slot, val) in parsed {
            let Some(arr) = val.as_array() else { continue };
            if arr.len() < 3 {
                continue;
            }
            let Some(cpv) = arr[0].as_str().map(str::to_owned) else {
                continue;
            };
            let counter = match &arr[1] {
                serde_json::Value::String(s) => s.trim().parse::<u64>().unwrap_or(0),
                serde_json::Value::Number(n) => n.as_u64().unwrap_or(0),
                _ => 0,
            };
            let paths: Vec<String> = arr[2]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(normalize_rel_path))
                        .collect()
                })
                .unwrap_or_default();
            if !paths.is_empty() {
                entries.insert(
                    cp_slot,
                    PreservedLibEntry {
                        cpv,
                        counter,
                        paths,
                    },
                );
            }
        }
        let mut reg = Self { entries };
        reg.prune_non_existing(root);
        Ok(reg)
    }

    /// Removes records for objects no longer present under `root`, matching
    /// `PreservedLibsRegistry.py::pruneNonExisting` with multi-hop symlink
    /// chains and merged-usr normalization.
    pub fn prune_non_existing(&mut self, root: &Path) {
        self.entries.retain(|_, entry| {
            let mut reg_paths: Vec<String> = Vec::new();
            let mut reg_seen: HashSet<String> = HashSet::new();
            let mut hardlink_paths: HashSet<String> = HashSet::new();
            let mut hardlink_canon: HashSet<PathBuf> = HashSet::new();
            let mut hardlink_inodes: HashSet<(u64, u64)> = HashSet::new();
            let mut symlinks: Vec<String> = Vec::new();

            for raw in &entry.paths {
                let p = normalize_rel_path(raw);
                let Ok(abs) = resolve_in_root_rel(root, &p, false) else {
                    continue;
                };
                let Ok(meta) = fs::symlink_metadata(&abs) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    symlinks.push(p);
                } else if meta.is_file() {
                    hardlink_paths.insert(p.clone());
                    if let Ok(canon) = resolve_in_root_rel(root, &p, true) {
                        hardlink_canon.insert(canon);
                    }
                    hardlink_inodes.insert((meta.dev(), meta.ino()));
                    if reg_seen.insert(p.clone()) {
                        reg_paths.push(p);
                    }
                }
            }
            for sym_path in symlinks {
                let points_to_live_preserved = resolve_live_symlink_in_root(root, &sym_path)
                    .is_some_and(|(rel_target, abs_target, ino)| {
                        hardlink_paths.contains(&rel_target)
                            || hardlink_canon.contains(&abs_target)
                            || ino.is_some_and(|k| hardlink_inodes.contains(&k))
                    });
                if points_to_live_preserved && reg_seen.insert(sym_path.clone()) {
                    reg_paths.push(sym_path);
                }
            }
            entry.paths = reg_paths;
            !entry.paths.is_empty()
        });
    }

    /// Atomically writes tab-indented sorted JSON matching `PreservedLibsRegistry.py`.
    ///
    /// Standalone unlocked entrypoint: acquires a fresh direct OFD lock on
    /// `registry_path` inside its own [`DurableTx`]. Intentionally an
    /// associated function (no `&self` receiver) so a
    /// `DirectLock<'_, PreservedLibRegistry, _, _>` cannot resolve `.store(...)`
    /// or `.store_standalone(...)` via `Deref` and self-deadlock Linux
    /// `F_OFD_SETLKW`. Locked callers MUST persist via
    /// `DirectLock::commit_and_unlock` + `store_unlocked`.
    ///
    /// ```compile_fail,E0599
    /// use std::path::Path;
    /// use mortis_kernel::DurableTx;
    /// use mortis_merge::elf::PreservedLibRegistry;
    ///
    /// let _: Result<(), ()> = DurableTx::new(()).with_locked(|scope, ()| {
    ///     let (_scope, locked) =
    ///         scope.lock_direct::<2, _, _, ()>(|| Ok((PreservedLibRegistry::default(), ())))?;
    ///     let _ = locked.store(Path::new("/tmp/preserved_libs_registry"));
    ///     let _ = locked.unchanged_unlock();
    ///     Ok(())
    /// });
    /// ```
    /// ```compile_fail,E0599
    /// use std::path::Path;
    /// use mortis_kernel::DurableTx;
    /// use mortis_merge::elf::PreservedLibRegistry;
    ///
    /// let _: Result<(), ()> = DurableTx::new(()).with_locked(|scope, ()| {
    ///     let (_scope, locked) =
    ///         scope.lock_direct::<2, _, _, ()>(|| Ok((PreservedLibRegistry::default(), ())))?;
    ///     let _ = locked.store_standalone(Path::new("/tmp/preserved_libs_registry"));
    ///     let _ = locked.unchanged_unlock();
    ///     Ok(())
    /// });
    /// ```
    pub fn store_standalone(reg: &Self, registry_path: &Path) -> Result<(), MergeError> {
        DurableTx::new(()).with_locked(|scope, ()| {
            let (_scope, locked) = scope.lock_direct::<PLIB, _, _, MergeError>(|| {
                Ok((reg, acquire_plib_guard(registry_path)?))
            })?;
            locked.commit_and_unlock(|reg, tok| reg.store_unlocked(registry_path, tok))
        })
    }

    /// Writes `preserved_libs_registry` atomically immediately before its direct
    /// lock releases (proof-gated by a guard- and rank-bound [`DirectCommitToken`]
    /// minted solely by `DirectLock::commit_and_unlock`).
    pub(crate) fn store_unlocked(
        &self,
        registry_path: &Path,
        _tok: DirectCommitToken<'_, PlibGuard, PLIB>,
    ) -> Result<(), MergeError> {
        reject_symlink_leaf(registry_path)?;
        let parent = registry_path.parent().unwrap_or_else(|| Path::new("/"));
        fs::create_dir_all(parent).map_err(|source| MergeError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

        let serializable: BTreeMap<&str, (&str, String, &[String])> = self
            .entries
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str(),
                    (v.cpv.as_str(), v.counter.to_string(), v.paths.as_slice()),
                )
            })
            .collect();
        let mut buf = Vec::new();
        let mut ser =
            serde_json::Serializer::with_formatter(&mut buf, PrettyFormatter::with_indent(b"\t"));
        serializable.serialize(&mut ser).map_err(|e| {
            MergeError::Vdb(format!("failed to serialize preserved_libs_registry: {e}"))
        })?;

        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let rand = random_u64();
        let name = registry_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        let tmp = parent.join(format!(
            ".{name}.mortis-tmp.{}.{seq}.{rand:016x}",
            std::process::id()
        ));
        let write_res = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?;
            f.write_all(&buf)?;
            f.set_permissions(fs::Permissions::from_mode(0o644))?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, registry_path)?;
            crate::sys_unix::fsync_dir(parent)?;
            Ok(())
        })();
        if let Err(source) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(MergeError::Io {
                path: registry_path.to_path_buf(),
                source,
            });
        }
        Ok(())
    }

    /// Registers preserved library paths for `cp_slot`, merging with any
    /// existing tracked paths for that slot instead of overwriting them.
    pub fn register(&mut self, cp_slot: String, entry: PreservedLibEntry) {
        if entry.paths.is_empty() {
            self.entries.remove(&cp_slot);
            return;
        }
        match self.entries.get_mut(&cp_slot) {
            Some(existing) => {
                existing.cpv = entry.cpv;
                existing.counter = entry.counter;
                let merged: BTreeSet<String> = existing
                    .paths
                    .drain(..)
                    .chain(entry.paths)
                    .map(|p| normalize_rel_path(&p))
                    .collect();
                existing.paths = merged.into_iter().collect();
            }
            None => {
                let normalized: BTreeSet<String> = entry
                    .paths
                    .into_iter()
                    .map(|p| normalize_rel_path(&p))
                    .collect();
                self.entries.insert(
                    cp_slot,
                    PreservedLibEntry {
                        cpv: entry.cpv,
                        counter: entry.counter,
                        paths: normalized.into_iter().collect(),
                    },
                );
            }
        }
    }

    /// Removes overwritten `paths` from any existing preserved-lib owner.
    pub fn unregister_paths(&mut self, paths: &[String]) {
        let rm: HashSet<String> = paths.iter().map(|p| normalize_rel_path(p)).collect();
        self.entries.retain(|_, entry| {
            entry.paths.retain(|p| !rm.contains(&normalize_rel_path(p)));
            !entry.paths.is_empty()
        });
    }

    /// Like [`Self::unregister_paths`], additionally matching merged-usr
    /// equivalent paths (`/lib64/...` vs `/usr/lib64/...`) under `root`.
    pub(crate) fn unregister_paths_in_root(&mut self, root: &Path, paths: &[String]) {
        let rm_norm: HashSet<String> = paths.iter().map(|p| normalize_rel_path(p)).collect();
        let rm_resolved: HashSet<PathBuf> = rm_norm
            .iter()
            .filter_map(|p| resolve_in_root_rel(root, p, false).ok())
            .collect();
        let rm_keys: HashSet<ParentKey> = rm_resolved
            .iter()
            .filter_map(|p| parent_key_confined(p))
            .collect();
        self.entries.retain(|_, entry| {
            entry.paths.retain(|p| {
                let norm = normalize_rel_path(p);
                if rm_norm.contains(&norm) {
                    return false;
                }
                let Ok(res) = resolve_in_root_rel(root, &norm, false) else {
                    return true;
                };
                if rm_resolved.contains(&res) {
                    return false;
                }
                !parent_key_confined(&res).is_some_and(|k| rm_keys.contains(&k))
            });
            !entry.paths.is_empty()
        });
    }
}

pub(super) type ResolvedSymlinkTarget = (String, PathBuf, Option<(u64, u64)>);

/// Resolves a live symlink on disk strictly inside `root` across up to
/// [`MAX_SYMLINK_CHAIN_HOPS`] hops with cycle detection.
pub(super) fn resolve_live_symlink_in_root(
    root: &Path,
    start: &str,
) -> Option<ResolvedSymlinkTarget> {
    let mut cur = normalize_rel_path(start);
    let mut visited: HashSet<String> = HashSet::new();

    for _ in 0..=MAX_SYMLINK_CHAIN_HOPS {
        if !visited.insert(cur.clone()) {
            return None;
        }
        let abs = resolve_in_root_rel(root, &cur, false).ok()?;
        let meta = fs::symlink_metadata(&abs).ok()?;
        if !meta.file_type().is_symlink() {
            let canon = resolve_in_root_rel(root, &cur, true).ok()?;
            return Some((cur, canon, Some((meta.dev(), meta.ino()))));
        }
        let target = fs::read_link(&abs).ok()?;
        cur = resolve_symlink_rel(&cur, &target.to_string_lossy());
    }
    None
}

/// Follows a symlink chain starting at `start` (up to [`MAX_SYMLINK_CHAIN_HOPS`]
/// with cycle detection), returning `(final_target_rel, visited_owned_hops)`.
pub(super) fn resolve_symlink_chain_hops(
    root: &Path,
    start: &str,
    syms: &std::collections::HashMap<String, String>,
) -> Option<(String, Vec<String>)> {
    let mut cur = normalize_rel_path(start);
    let mut visited: HashSet<String> = HashSet::new();
    let mut hops: Vec<String> = Vec::new();

    for _ in 0..=MAX_SYMLINK_CHAIN_HOPS {
        if !visited.insert(cur.clone()) {
            return None;
        }
        let target = if let Some(t) = syms.get(&cur) {
            hops.push(cur.clone());
            t.clone()
        } else {
            let abs = resolve_in_root_rel(root, &cur, false).ok()?;
            if fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink())
                && let Ok(t) = fs::read_link(&abs)
            {
                t.to_string_lossy().into_owned()
            } else {
                return (!hops.is_empty()).then_some((cur, hops));
            }
        };
        cur = resolve_symlink_rel(&cur, &target);
    }
    None
}

pub(super) fn resolve_symlink_rel(sym_path: &str, target: &str) -> String {
    if target.starts_with('/') {
        normalize_rel_path(target)
    } else {
        let parent = Path::new(sym_path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".to_owned());
        normalize_rel_path(&format!("{parent}/{target}"))
    }
}

fn reject_symlink_leaf(path: &Path) -> Result<(), MergeError> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(MergeError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing symlink preserved_libs_registry leaf",
            ),
        });
    }
    Ok(())
}

fn acquire_plib_guard(registry_path: &Path) -> Result<PlibGuard, MergeError> {
    reject_symlink_leaf(registry_path)?;
    let parent = registry_path.parent().unwrap_or_else(|| Path::new("/"));
    fs::create_dir_all(parent).map_err(|source| MergeError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let guard = LockGuard::acquire_direct(registry_path)?;
    reject_symlink_leaf(registry_path)?;
    Ok(PlibGuard { _guard: guard })
}
