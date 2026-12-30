//! Safe Portage-compatible unmerge diffing, foreign VDB owner protection,
//! `!obj`/`!md5`/`!sym`/`!fif`/`!dev` integrity checks, bottom-up empty dir
//! pruning, and stale `ConfMem` pruning.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mortis_store::sys::root_path::{
    ParentKey, join_logical_in_root, normalize_lexical, normalize_rel_path, parent_key_confined,
    parent_key_in_root, resolve_in_root_path, resolve_in_root_rel, strip_root_rel,
};

use crate::collision::glob_matches;
use crate::fs_ops::{
    compute_md5, eprefix_for, is_env_d_path, is_eprefix_or_ancestor, is_ld_so_conf_path,
    is_shared_lib_path,
};
use crate::protect::{ConfMem, ConfigProtect, is_protected};
use crate::root_path::is_info_dir_path_with;
use crate::sys_unix::disarm_suid_nofollow;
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
                // A `dir` CONTENTS entry backed by a live symlink on disk may
                // be owned as a `sym` entry by another installed package (e.g.
                // `baselayout`), so include it in non-dir owner pre-filtering.
                if resolve_in_root_rel(root, &norm, false)
                    .ok()
                    .and_then(|p| fs::symlink_metadata(p).ok())
                    .is_some_and(|m| m.file_type().is_symlink())
                {
                    if let Some(base) = Path::new(&norm).file_name() {
                        old_file_basenames.insert(base.to_os_string());
                    }
                    old_file_paths.insert(norm);
                }
            } else {
                if matches!(entry, ContentsEntry::Sym { .. }) {
                    // Symlinks to directories need foreign directory ownership checks.
                    has_old_dirs = true;
                }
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
                            let norm = normalize_rel_path(dir_path);
                            insert_ancestors(&mut foreign_dirs, &norm);
                            foreign_dirs.insert(norm);
                        }
                    } else if let Some(rel) = parse_non_dir_contents_path(line) {
                        if has_old_dirs {
                            // Match Portage `dblink.getcontents()`: every entry
                            // implicitly owns its ancestor directories.
                            insert_ancestors(&mut foreign_dirs, &rel);
                        }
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
            if let Ok(resolved) = resolve_in_root_rel(root, &dir, true)
                && let Ok(meta) = fs::symlink_metadata(&resolved)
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
    let eroot_norm = normalize_lexical(&config.eroot);
    let mut keep_paths: HashSet<String> = HashSet::new();
    let mut keep_dirs: HashSet<String> = HashSet::new();
    for entry in keep_contents {
        let norm = normalize_rel_path(entry.path());
        insert_ancestors(&mut keep_dirs, &norm);
        if matches!(entry, ContentsEntry::Dir { .. }) {
            keep_dirs.insert(norm.clone());
        }
        keep_paths.insert(norm);
    }
    keep_paths.extend(keep_dirs.iter().cloned());
    let keep_keys: HashSet<ParentKey> = keep_paths
        .iter()
        .filter_map(|p| parent_key_in_root(&root_norm, p))
        .collect();
    let keep_dir_inodes: HashSet<(u64, u64)> = keep_dirs
        .iter()
        .filter_map(|d| {
            let resolved = resolve_in_root_rel(&root_norm, d, true).ok()?;
            fs::symlink_metadata(&resolved)
                .ok()
                .filter(|m| m.file_type().is_dir())
                .map(|m| (m.dev(), m.ino()))
        })
        .collect();
    let to_live = |p: &PathBuf| -> Option<PathBuf> {
        let p_norm = normalize_lexical(p);
        if p_norm.starts_with(&root_norm) {
            resolve_in_root_path(&root_norm, &p_norm, false).ok()
        } else {
            resolve_in_root_rel(&root_norm, &p.to_string_lossy(), false).ok()
        }
    };
    let preserve_live: HashSet<PathBuf> = preserve_paths.iter().filter_map(to_live).collect();
    let preserve_keys: HashSet<ParentKey> = preserve_live
        .iter()
        .filter_map(|p| parent_key_confined(p))
        .collect();

    let eprefix = eprefix_for(config);
    let (mut report, mut dirs) = (UnmergeReport::default(), Vec::new());
    let mut deferred_dir_symlinks: Vec<(&ContentsEntry, String, PathBuf)> = Vec::new();

    for entry in old_contents {
        let norm_rel = normalize_rel_path(entry.path());
        let is_dir_entry = matches!(entry, ContentsEntry::Dir { .. });
        if is_dir_entry && is_eprefix_or_ancestor(&norm_rel, &eprefix) {
            continue;
        }
        let live = resolve_in_root_rel(&root_norm, &norm_rel, false)
            .map_err(|e| io_err(&root_norm.join(norm_rel.trim_start_matches('/')), e))?;
        if live == root_norm || live == eroot_norm {
            continue;
        }
        let meta = match fs::symlink_metadata(&live) {
            Ok(m) if is_dir_entry && m.file_type().is_dir() => {
                dirs.push(norm_rel);
                continue;
            }
            Ok(m) if is_dir_entry && !m.file_type().is_symlink() => continue,
            Ok(m) if !is_dir_entry && m.file_type().is_dir() => continue,
            Ok(m) => m,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                continue;
            }
            Err(e) => return Err(io_err(&live, e)),
        };

        // Honor `UNINSTALL_IGNORE` (default `/lib/modules/*`, `vartree.py:2990-3002`)
        // and unconditionally protect `/lib`, `/usr/lib`, `/usr/local/lib` symlinks
        // (bug #423127, `vartree.py:2996`).
        let logical_live = join_logical_in_root(&root_norm, &norm_rel);
        let eroot_rel = strip_root_rel(&eroot_norm, &live);
        let logical_eroot_rel = strip_root_rel(&eroot_norm, &logical_live);
        if matches_uninstall_ignore(
            &config.features.uninstall_ignore,
            &eroot_rel,
            &logical_eroot_rel,
            &norm_rel,
        ) || (meta.file_type().is_symlink()
            && is_protected_libdir_symlink(&eroot_rel, &logical_eroot_rel))
        {
            report.preserved_files.push(live);
            continue;
        }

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

        // Route `ContentsEntry::Dir` backed by a live symlink (`vartree.py:3077`:
        // `file_type == "dir" and islink`) and `ContentsEntry::Sym` pointing to a
        // directory through `deferred_dir_symlinks` (bug #326685, `vartree.py:3090-3135,
        // 3240-3325`): check VDB ownership of the symlink path itself `(parent_inode,
        // basename)` (NEVER target dir inode or target non-emptiness), preserving only
        // when another surviving package owns the symlink path itself.
        let defer_symlink = is_dir_entry
            || (meta.file_type().is_symlink()
                && resolve_in_root_path(&root_norm, &live, true)
                    .ok()
                    .and_then(|resolved| fs::symlink_metadata(&resolved).ok())
                    .is_some_and(|rm| rm.file_type().is_dir()));
        if defer_symlink {
            if foreign_owners.is_some_and(|fo| fo.owns_dir(&norm_rel, key.as_ref(), None)) {
                report.preserved_files.push(live);
            } else {
                deferred_dir_symlinks.push((entry, norm_rel, live));
            }
            continue;
        }

        let force_orphan_unlink =
            config.features.unmerge_orphans && !is_protected(protect, &logical_live);
        if !force_orphan_unlink && !entry_matches_live_object(entry, &live, &meta)? {
            report.preserved_files.push(live);
            continue;
        }

        // Disarm any external hardlinks to unmerged SUID/SGID regular files
        // before unlinking (`vartree.py:2898-2902`) without following symlinks.
        if meta.file_type().is_file() && (meta.mode() & 0o6000) != 0 {
            disarm_suid_nofollow(&live);
        }

        unlink_unmerged_entry(&live, &norm_rel, &eprefix, config, &mut report)?;
    }

    // Prune empty directories bottom-up (longest paths first); never unlink symlinks
    // or directories still owned by `keep_contents` or foreign VDB packages
    // (matching `vartree.py:3005-3078`).
    dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    dirs.dedup();
    prune_empty_dirs_bottom_up(
        &dirs,
        &root_norm,
        &eroot_norm,
        &eprefix,
        &keep_paths,
        &keep_keys,
        &keep_dir_inodes,
        foreign_owners,
        config,
        &mut report,
    )?;

    // Unlink deferred unowned directory symlinks now that owned files and empty
    // subdirectories have been removed (`vartree.py:3240-3325`), checking ONLY
    // ownership of the symlink path `(parent_inode, basename)` itself.
    if !deferred_dir_symlinks.is_empty() {
        deferred_dir_symlinks.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| b.1.cmp(&a.1)));
        let mut removed_any_dir_sym = false;
        for (entry, norm_rel, live) in deferred_dir_symlinks {
            let meta = match fs::symlink_metadata(&live) {
                Ok(m) if m.file_type().is_symlink() => m,
                Ok(_) => continue,
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    continue;
                }
                Err(e) => return Err(io_err(&live, e)),
            };
            let key = parent_key_confined(&live);
            let sym_path_owned = keep_paths.contains(&norm_rel)
                || key.as_ref().is_some_and(|k| keep_keys.contains(k))
                || foreign_owners.is_some_and(|fo| {
                    fo.owns_file(&norm_rel, key.as_ref())
                        || fo.owns_dir(&norm_rel, key.as_ref(), None)
                });
            // Match Portage `vartree.py:3055, 3066`: `unmerge-orphans` never bypasses
            // `!mtime` on directory symlinks (`ContentsEntry::Sym`), while `dir`-typed
            // symlinks (`ContentsEntry::Dir`) carry no mtime/target metadata to verify.
            let integrity_ok = matches!(entry, ContentsEntry::Dir { .. })
                || entry_matches_live_object(entry, &live, &meta)?;
            if sym_path_owned || !integrity_ok {
                report.preserved_files.push(live);
                continue;
            }
            if unlink_unmerged_entry(&live, &norm_rel, &eprefix, config, &mut report)? {
                removed_any_dir_sym = true;
                // Match `vartree.py:3297-3306`: queue the unlinked symlink's ancestor
                // directories for bottom-up empty-dir cleanup even if omitted from `dir` entries.
                let mut parent = Path::new(&norm_rel).parent();
                while let Some(p) = parent {
                    let s = p.to_string_lossy();
                    if s.is_empty() || s == "/" {
                        break;
                    }
                    dirs.push(normalize_rel_path(&s));
                    parent = p.parent();
                }
            }
        }
        // Retry bottom-up `rmdir` if removing a directory symlink emptied its parent dir.
        if removed_any_dir_sym {
            dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
            dirs.dedup();
            prune_empty_dirs_bottom_up(
                &dirs,
                &root_norm,
                &eroot_norm,
                &eprefix,
                &keep_paths,
                &keep_keys,
                &keep_dir_inodes,
                foreign_owners,
                config,
                &mut report,
            )?;
        }
    }
    Ok(report)
}

fn unlink_unmerged_entry(
    live: &Path,
    norm_rel: &str,
    eprefix: &str,
    config: &MergeConfig,
    report: &mut UnmergeReport,
) -> Result<bool, MergeError> {
    match fs::remove_file(live) {
        Ok(()) => {
            report.removed_files += 1;
            if is_env_d_path(norm_rel, eprefix) {
                report.touched_env_d = true;
            }
            if is_shared_lib_path(norm_rel) || is_ld_so_conf_path(norm_rel, eprefix) {
                report.touched_shared_libs = true;
            }
            if is_info_dir_path_with(norm_rel, eprefix, &config.features.infopath) {
                report.touched_info_dir = true;
            }
            Ok(true)
        }
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(false),
        Err(e) => Err(io_err(live, e)),
    }
}

#[allow(clippy::too_many_arguments)]
fn prune_empty_dirs_bottom_up(
    dirs: &[String],
    root_norm: &Path,
    eroot_norm: &Path,
    eprefix: &str,
    keep_paths: &HashSet<String>,
    keep_keys: &HashSet<ParentKey>,
    keep_dir_inodes: &HashSet<(u64, u64)>,
    foreign_owners: Option<&ForeignVdbOwners>,
    config: &MergeConfig,
    report: &mut UnmergeReport,
) -> Result<(), MergeError> {
    for dir_path in dirs {
        if keep_paths.contains(dir_path) || is_eprefix_or_ancestor(dir_path, eprefix) {
            continue;
        }
        let live = resolve_in_root_rel(root_norm, dir_path, false)
            .map_err(|e| io_err(&root_norm.join(dir_path.trim_start_matches('/')), e))?;
        let logical_live = join_logical_in_root(root_norm, dir_path);
        let eroot_rel = strip_root_rel(eroot_norm, &live);
        let logical_eroot_rel = strip_root_rel(eroot_norm, &logical_live);
        if matches_uninstall_ignore(
            &config.features.uninstall_ignore,
            &eroot_rel,
            &logical_eroot_rel,
            dir_path,
        ) {
            continue;
        }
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
            || foreign_owners.is_some_and(|fo| fo.owns_dir(dir_path, key.as_ref(), Some(ino)))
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
    Ok(())
}

fn insert_ancestors(set: &mut HashSet<String>, norm_rel: &str) {
    let mut cur = Path::new(norm_rel).parent();
    while let Some(p) = cur {
        let s = p.to_string_lossy();
        if s.is_empty() || s == "/" {
            break;
        }
        if !set.insert(s.into_owned()) {
            break;
        }
        cur = p.parent();
    }
}

fn is_protected_libdir_symlink(eroot_rel: &str, logical_eroot_rel: &str) -> bool {
    matches!(eroot_rel, "/lib" | "/usr/lib" | "/usr/local/lib")
        || matches!(logical_eroot_rel, "/lib" | "/usr/lib" | "/usr/local/lib")
}

fn matches_uninstall_ignore(
    patterns: &[String],
    eroot_rel: &str,
    logical_eroot_rel: &str,
    norm_rel: &str,
) -> bool {
    patterns.iter().any(|raw| {
        let pat = raw.trim();
        !pat.is_empty()
            && (glob_matches(pat, eroot_rel)
                || glob_matches(pat, logical_eroot_rel)
                || glob_matches(pat, norm_rel))
    })
}

/// Portage `vartree.py:4151-4202` `_security_check`: aborts upgrades if any
/// installed SUID/SGID regular file owned by the replaced package(s) has
/// unaccounted external hardlinks (`st_nlink > owned_paths_on_inode`).
pub(crate) fn security_check_replacing(
    root: &Path,
    replacing_contents: &[ContentsEntry],
) -> Result<(), MergeError> {
    if replacing_contents.is_empty() {
        return Ok(());
    }
    let root_norm = normalize_lexical(root);
    let mut seen_real: HashSet<PathBuf> = HashSet::new();
    let mut by_inode: HashMap<(u64, u64), (u64, Vec<PathBuf>)> = HashMap::new();

    for entry in replacing_contents {
        if matches!(entry, ContentsEntry::Dir { .. }) {
            continue;
        }
        let live = resolve_in_root_rel(&root_norm, entry.path(), false)
            .map_err(|e| io_err(&root_norm.join(entry.path().trim_start_matches('/')), e))?;
        let Ok(meta) = fs::symlink_metadata(&live) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let real = resolve_in_root_path(&root_norm, &live, true).map_err(|e| io_err(&live, e))?;
        if !seen_real.insert(real.clone()) {
            continue;
        }
        if meta.nlink() > 1 && (meta.mode() & 0o6000) != 0 {
            let entry_slot = by_inode
                .entry((meta.dev(), meta.ino()))
                .or_insert_with(|| (meta.nlink(), Vec::new()));
            entry_slot.1.push(real);
        }
    }

    let mut suspicious: Vec<String> = Vec::new();
    for (nlink, paths) in by_inode.into_values() {
        if (paths.len() as u64) < nlink {
            for p in paths {
                suspicious.push(p.display().to_string());
            }
        }
    }
    if suspicious.is_empty() {
        return Ok(());
    }
    suspicious.sort();
    Err(MergeError::Vdb(format!(
        "suid/sgid file(s) with suspicious external hardlink(s): {}",
        suspicious.join(", ")
    )))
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

/// Verifies Portage unmerge safety invariants (`!mtime`, `!obj`, `!md5`,
/// `!sym`, and preserving `fif`/`dev` unless `unmerge-orphans`): returns `true`
/// only when the live object matches recorded type, mtime, and digest/target.
fn entry_matches_live_object(
    entry: &ContentsEntry,
    live: &Path,
    meta: &Metadata,
) -> Result<bool, MergeError> {
    let ft = meta.file_type();
    match entry {
        ContentsEntry::Obj { md5, mtime_sec, .. } => {
            if !ft.is_file() || meta.mtime() != *mtime_sec {
                return Ok(false);
            }
            Ok(compute_md5(live)? == *md5)
        }
        ContentsEntry::Sym {
            target, mtime_sec, ..
        } => {
            if !ft.is_symlink() || meta.mtime() != *mtime_sec {
                return Ok(false);
            }
            let cur = fs::read_link(live).map_err(|e| io_err(live, e))?;
            Ok(cur.as_os_str().as_bytes() == target.as_bytes())
        }
        // Portage (`vartree.py:3153-3159`) never unlinks `fif` or `dev` during
        // normal unmerge; only `unmerge-orphans` removes them.
        ContentsEntry::Fif { .. } | ContentsEntry::Dev { .. } | ContentsEntry::Dir { .. } => {
            Ok(false)
        }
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
        let Ok(live) = resolve_in_root_rel(&root_norm, &norm_rel, false) else {
            continue;
        };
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
