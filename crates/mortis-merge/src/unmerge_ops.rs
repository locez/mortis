//! Safe Portage-compatible unmerge diffing, foreign VDB owner protection,
//! `!obj`/`!md5`/`!sym`/`!fif`/`!dev` integrity checks, bottom-up empty dir
//! pruning, and stale `ConfMem` pruning.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::fs_ops::{
    compute_md5, eprefix_for, is_env_d_path, is_eprefix_or_ancestor, is_info_dir_path,
    is_ld_so_conf_path, is_shared_lib_path,
};
use crate::protect::{ConfMem, ConfigProtect, is_protected};
use crate::root_path::{
    ParentKey, normalize_lexical, normalize_rel_path, parent_key_confined, parent_key_in_root,
    resolve_in_root_path, resolve_in_root_rel,
};
use crate::vdb_write::ContentsEntry;
use crate::{MergeConfig, MergeError};

/// Result of unmerging a package's files from `ROOT`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnmergeReport {
    /// Number of regular files, symlinks, FIFOs, and device nodes removed.
    pub removed_files: usize,
    /// Number of empty directories removed bottom-up.
    pub removed_dirs: usize,
    /// Files retained (modified/type-mismatched paths or preserved shared libs).
    pub preserved_files: Vec<PathBuf>,
    /// Non-fatal lifecycle notices (e.g. `pkg_prerm`/`pkg_postrm` warnings).
    pub notices: Vec<String>,
    /// True if any removed non-directory entry lay under `/etc/env.d/` (or `<EPREFIX>/etc/env.d/`).
    pub touched_env_d: bool,
    /// True if any removed non-directory entry looked like a shared library or
    /// `/etc/ld.so.conf*`, or `preserved_libs_registry` changed.
    pub touched_shared_libs: bool,
    /// True if any removed non-directory entry lay under `/usr/share/info/`
    /// (or `<EPREFIX>/usr/share/info/`).
    pub touched_info_dir: bool,
}

/// Foreign VDB ownership index across all installed packages NOT being removed
/// or replaced in the current transaction.
#[derive(Default)]
pub(crate) struct ForeignVdbOwners {
    pub(crate) file_paths: HashSet<String>,
    pub(crate) file_keys: HashSet<ParentKey>,
    pub(crate) dir_paths: HashSet<String>,
    pub(crate) dir_keys: HashSet<ParentKey>,
    pub(crate) dir_inodes: HashSet<(u64, u64)>,
}

impl ForeignVdbOwners {
    /// Scans all installed VDB packages except those in `exclude_cpvs` and
    /// collects ownership information for every path that could overlap
    /// `candidate_old` (matching Portage `vartree.dbapi._owners`).
    ///
    /// Uses a basename pre-filter for non-directory entries so even huge VDBs
    /// only stat relevant live paths, while deduplicating all foreign directory
    /// paths for merged-usr inode matching.
    pub(crate) fn scan_vdb(
        vdb_dir: &Path,
        root: &Path,
        exclude_cpvs: &HashSet<&str>,
        candidate_old: &[ContentsEntry],
    ) -> Result<Self, MergeError> {
        let mut out = Self::default();
        if candidate_old.is_empty() {
            return Ok(out);
        }

        let mut old_file_basenames: HashSet<OsString> = HashSet::new();
        let mut old_file_paths: HashSet<String> = HashSet::new();
        let mut has_old_dirs = false;
        for entry in candidate_old {
            let norm = normalize_rel_path(entry.path());
            if matches!(entry, ContentsEntry::Dir { .. }) {
                has_old_dirs = true;
            } else {
                if let Some(base) = Path::new(&norm).file_name() {
                    old_file_basenames.insert(base.to_os_string());
                }
                old_file_paths.insert(norm);
            }
        }

        let cats = match fs::read_dir(vdb_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(out),
            Err(source) => {
                return Err(MergeError::Io {
                    path: vdb_dir.to_path_buf(),
                    source,
                });
            }
        };

        let mut foreign_dirs: HashSet<String> = HashSet::new();
        for cat_ent in cats.flatten() {
            let cat = cat_ent.file_name().to_string_lossy().into_owned();
            if cat.starts_with('.') || !cat_ent.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let Ok(pkgs) = fs::read_dir(cat_ent.path()) else {
                continue;
            };
            for pkg_ent in pkgs.flatten() {
                let pf = pkg_ent.file_name().to_string_lossy().into_owned();
                if pf.starts_with('.')
                    || pf.starts_with("-MERGING-")
                    || !pkg_ent.file_type().is_ok_and(|t| t.is_dir())
                {
                    continue;
                }
                let cpv = format!("{cat}/{pf}");
                if exclude_cpvs.contains(cpv.as_str()) {
                    continue;
                }
                let Ok(text) = fs::read_to_string(pkg_ent.path().join("CONTENTS")) else {
                    continue;
                };
                for raw in text.lines() {
                    let line = raw.trim_end_matches('\r');
                    if let Some(dir_path) = line.strip_prefix("dir ") {
                        if has_old_dirs && !dir_path.is_empty() {
                            foreign_dirs.insert(normalize_rel_path(dir_path));
                        }
                    } else if let Some(rel) = parse_non_dir_contents_path(line) {
                        let base_hit = Path::new(&rel)
                            .file_name()
                            .is_some_and(|b| old_file_basenames.contains(b));
                        if base_hit || old_file_paths.contains(&rel) {
                            if let Some(k) = parent_key_in_root(root, &rel) {
                                out.file_keys.insert(k);
                            }
                            out.file_paths.insert(rel);
                        }
                    }
                }
            }
        }

        for dir in foreign_dirs {
            if let Some(k) = parent_key_in_root(root, &dir) {
                out.dir_keys.insert(k);
            }
            let resolved = resolve_in_root_rel(root, &dir, true);
            if let Ok(meta) = fs::symlink_metadata(&resolved)
                && meta.file_type().is_dir()
            {
                out.dir_inodes.insert((meta.dev(), meta.ino()));
            }
            out.dir_paths.insert(dir);
        }

        Ok(out)
    }

    pub(crate) fn owns_file(&self, norm_rel: &str, key: Option<&ParentKey>) -> bool {
        self.file_paths.contains(norm_rel) || key.is_some_and(|k| self.file_keys.contains(k))
    }

    pub(crate) fn owns_dir(
        &self,
        norm_rel: &str,
        key: Option<&ParentKey>,
        inode: Option<(u64, u64)>,
    ) -> bool {
        self.dir_paths.contains(norm_rel)
            || key.is_some_and(|k| self.dir_keys.contains(k))
            || inode.is_some_and(|ino| self.dir_inodes.contains(&ino))
    }
}

fn parse_non_dir_contents_path(line: &str) -> Option<String> {
    if let Some(rest) = line.strip_prefix("obj ") {
        let (before_mtime, _) = rest.rsplit_once(' ')?;
        let (path, _) = before_mtime.rsplit_once(' ')?;
        (!path.is_empty()).then(|| normalize_rel_path(path))
    } else if let Some(rest) = line.strip_prefix("sym ") {
        let (before_mtime, _) = rest.rsplit_once(' ')?;
        let (path, _) = before_mtime.rsplit_once(" -> ")?;
        (!path.is_empty()).then(|| normalize_rel_path(path))
    } else if let Some(rest) = line
        .strip_prefix("fif ")
        .or_else(|| line.strip_prefix("dev "))
    {
        (!rest.is_empty()).then(|| normalize_rel_path(rest))
    } else {
        None
    }
}

/// Unmerges entries from `old_contents` that are not superseded by
/// `keep_contents`, respecting `preserve_paths` and Portage `!obj`/`!md5`/
/// `!sym`/`!fif`/`!dev` integrity checks, then prunes empty directories
/// bottom-up strictly inside `config.root`.
pub fn unmerge_contents_diff(
    config: &MergeConfig,
    old_contents: &[ContentsEntry],
    keep_contents: &[ContentsEntry],
    preserve_paths: &[PathBuf],
    protect: &ConfigProtect,
) -> Result<UnmergeReport, MergeError> {
    unmerge_contents_diff_with_owners(
        config,
        old_contents,
        keep_contents,
        None,
        preserve_paths,
        protect,
    )
}

pub(crate) fn unmerge_contents_diff_with_owners(
    config: &MergeConfig,
    old_contents: &[ContentsEntry],
    keep_contents: &[ContentsEntry],
    foreign_owners: Option<&ForeignVdbOwners>,
    preserve_paths: &[PathBuf],
    protect: &ConfigProtect,
) -> Result<UnmergeReport, MergeError> {
    let root_norm = normalize_lexical(&config.root);
    let keep_paths: HashSet<String> = keep_contents
        .iter()
        .map(|e| normalize_rel_path(e.path()))
        .collect();
    let keep_keys: HashSet<ParentKey> = keep_contents
        .iter()
        .filter_map(|e| parent_key_in_root(&root_norm, e.path()))
        .collect();
    let keep_dir_inodes: HashSet<(u64, u64)> = keep_contents
        .iter()
        .filter(|e| matches!(e, ContentsEntry::Dir { .. }))
        .filter_map(|e| {
            let resolved = resolve_in_root_rel(&root_norm, e.path(), true);
            fs::symlink_metadata(&resolved)
                .ok()
                .filter(|m| m.file_type().is_dir())
                .map(|m| (m.dev(), m.ino()))
        })
        .collect();
    let to_live = |p: &PathBuf| -> PathBuf {
        let p_norm = normalize_lexical(p);
        if p_norm.starts_with(&root_norm) {
            resolve_in_root_path(&root_norm, &p_norm, false)
        } else {
            resolve_in_root_rel(&root_norm, &p.to_string_lossy(), false)
        }
    };
    let preserve_live: HashSet<PathBuf> = preserve_paths.iter().map(to_live).collect();
    let preserve_keys: HashSet<ParentKey> = preserve_live
        .iter()
        .filter_map(|p| parent_key_confined(p))
        .collect();

    let eprefix = eprefix_for(config);
    let (mut report, mut dirs) = (UnmergeReport::default(), Vec::new());

    for entry in old_contents {
        if let ContentsEntry::Dir { path } = entry {
            dirs.push(normalize_rel_path(path));
            continue;
        }
        let norm_rel = normalize_rel_path(entry.path());
        let live = resolve_in_root_rel(&root_norm, &norm_rel, false);
        if live == root_norm {
            continue;
        }
        let meta = match fs::symlink_metadata(&live) {
            Ok(m) if !m.file_type().is_dir() => m,
            Ok(_) => continue,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err(&live, e)),
        };
        let key = parent_key_confined(&live);
        if keep_paths.contains(&norm_rel)
            || key.as_ref().is_some_and(|k| keep_keys.contains(k))
            || foreign_owners.is_some_and(|fo| fo.owns_file(&norm_rel, key.as_ref()))
        {
            continue;
        }
        if preserve_live.contains(&live) || key.as_ref().is_some_and(|k| preserve_keys.contains(k))
        {
            report.preserved_files.push(live);
            continue;
        }
        let is_dir_symlink = meta.file_type().is_symlink()
            && fs::symlink_metadata(resolve_in_root_path(&root_norm, &live, true))
                .is_ok_and(|rm| rm.file_type().is_dir());
        let force_orphan_unlink =
            config.features.unmerge_orphans && !is_dir_symlink && !is_protected(protect, &live);
        if !force_orphan_unlink && !entry_matches_live_object(entry, &live, &meta)? {
            report.preserved_files.push(live);
            continue;
        }
        match fs::remove_file(&live) {
            Ok(()) => {
                report.removed_files += 1;
                if is_env_d_path(&norm_rel, &eprefix) {
                    report.touched_env_d = true;
                }
                if is_shared_lib_path(&norm_rel) || is_ld_so_conf_path(&norm_rel, &eprefix) {
                    report.touched_shared_libs = true;
                }
                if is_info_dir_path(&norm_rel, &eprefix) {
                    report.touched_info_dir = true;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&live, e)),
        }
    }

    // Prune empty directories bottom-up (longest paths first); never unlink symlinks
    // or directories still owned by `keep_contents` or foreign VDB packages
    // (matching `vartree.py:3005-3078`).
    dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    dirs.dedup();
    for dir_path in dirs {
        if keep_paths.contains(&dir_path) || is_eprefix_or_ancestor(&dir_path, &eprefix) {
            continue;
        }
        let live = resolve_in_root_rel(&root_norm, &dir_path, false);
        let key = parent_key_confined(&live);
        if live == root_norm || key.as_ref().is_some_and(|k| keep_keys.contains(k)) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&live) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let ino = (meta.dev(), meta.ino());
        if keep_dir_inodes.contains(&ino)
            || foreign_owners.is_some_and(|fo| fo.owns_dir(&dir_path, key.as_ref(), Some(ino)))
        {
            continue;
        }
        // Matching Portage `vartree.py::_unmerge_dirs` (`_infodir_cleanup`):
        // if an `info` directory only has leftover `dir` / `dir.old` index
        // files after all `.info*` files are gone, unlink them before `rmdir`.
        if live.file_name().is_some_and(|n| n == "info") {
            cleanup_stale_info_dir_index(&live);
        }
        if fs::remove_dir(&live).is_ok() {
            report.removed_dirs += 1;
        }
    }
    Ok(report)
}

fn cleanup_stale_info_dir_index(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut candidates = Vec::new();
    for entry in rd {
        let Ok(entry) = entry else {
            return;
        };
        let name = entry.file_name();
        if name != "dir" && name != "dir.old" {
            return;
        }
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
            candidates.push(path);
        } else {
            return;
        }
    }
    for path in candidates {
        let _ = fs::remove_file(&path);
    }
}

/// Verifies Portage unmerge safety invariants (`!obj`, `!md5`, `!sym`, `!fif`,
/// `!dev`): returns `true` only when the live object matches both the recorded
/// file type and integrity digest/symlink target in VDB `CONTENTS`.
fn entry_matches_live_object(
    entry: &ContentsEntry,
    live: &Path,
    meta: &Metadata,
) -> Result<bool, MergeError> {
    let ft = meta.file_type();
    match entry {
        ContentsEntry::Obj { md5, .. } => {
            if !ft.is_file() {
                return Ok(false);
            }
            Ok(compute_md5(live)? == *md5)
        }
        ContentsEntry::Sym { target, .. } => {
            if !ft.is_symlink() {
                return Ok(false);
            }
            let cur = fs::read_link(live).map_err(|e| io_err(live, e))?;
            Ok(cur.to_string_lossy() == target.as_str())
        }
        ContentsEntry::Fif { .. } => Ok(ft.is_fifo()),
        ContentsEntry::Dev { .. } => Ok(ft.is_char_device() || ft.is_block_device()),
        ContentsEntry::Dir { .. } => Ok(false),
    }
}

/// Collects `ConfMem` keys from `old_contents` that become stale on unmerge
/// (matching Portage `vartree.py::dblink._unmerge_pkgfiles`): the live path
/// exists under `EROOT` (`lstat` succeeds) and is not owned by any surviving
/// replacement instance (`keep_contents`) or foreign VDB package.
pub(crate) fn collect_stale_confmem(
    config: &MergeConfig,
    confmem: &ConfMem,
    old_contents: &[ContentsEntry],
    keep_contents: &[ContentsEntry],
    foreign_owners: Option<&ForeignVdbOwners>,
) -> Vec<String> {
    if confmem.entries.is_empty() {
        return Vec::new();
    }
    let root_norm = normalize_lexical(&config.root);
    let eroot_norm = normalize_lexical(&config.eroot);
    let mut keep_paths: Option<HashSet<String>> = None;
    let mut keep_keys: Option<HashSet<ParentKey>> = None;
    let mut stale = Vec::new();

    for entry in old_contents {
        let rel = entry.path();
        if !confmem.entries.contains_key(rel) {
            continue;
        }
        let norm_rel = normalize_rel_path(rel);
        let live = resolve_in_root_rel(&root_norm, &norm_rel, false);
        if !live.starts_with(&eroot_norm) || live == eroot_norm {
            continue;
        }
        if fs::symlink_metadata(&live).is_err() {
            continue;
        }
        let live_key = parent_key_confined(&live);
        if foreign_owners.is_some_and(|fo| fo.owns_file(&norm_rel, live_key.as_ref())) {
            continue;
        }
        if !keep_contents.is_empty() {
            let paths = keep_paths.get_or_insert_with(|| {
                keep_contents
                    .iter()
                    .map(|e| normalize_rel_path(e.path()))
                    .collect()
            });
            if paths.contains(&norm_rel) {
                continue;
            }
            let keys = keep_keys.get_or_insert_with(|| {
                keep_contents
                    .iter()
                    .filter_map(|e| parent_key_in_root(&root_norm, e.path()))
                    .collect()
            });
            if live_key.as_ref().is_some_and(|k| keys.contains(k)) {
                continue;
            }
        }
        stale.push(rel.to_owned());
    }
    stale
}

fn io_err(path: &Path, source: io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
