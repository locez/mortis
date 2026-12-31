//! Preserved shared-library VDB reconciliation and recursive cleanup helpers
//! shared by [`crate::transaction`].

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mortis_kernel::DurableTx;
use mortis_pms::Cpv;
use mortis_store::sys::root_path::{
    ParentKey, normalize_lexical, normalize_rel_path, parent_key_confined, resolve_in_root_rel,
    strip_root_rel,
};

use crate::collision::CollisionItem;
use crate::elf::{
    LinkageMap, PreservedLibEntry, PreservedLibRegistry, format_needed_elf_2,
    parse_needed_elf_2_lenient,
};
use crate::fs_ops::{UnmergeReport, eprefix_for, is_eprefix_or_ancestor};
use crate::lock_rank::{PLIB, VDB};
use crate::preflight::InstalledInstance;
use crate::transaction::{MergeTxCtx, acquire_vdb_lock};
use crate::unmerge_ops::ForeignVdbOwners;
use crate::vdb_write::{
    ContentsEntry, commit_vdb_dir_with_notices, consolidate_metadata_file, parse_contents,
    try_format_contents, write_atomic_file,
};
use crate::{MergeConfig, MergeError};

pub(crate) fn collect_slot_preserved_paths(
    reg: &PreservedLibRegistry,
    cp_slot: &str,
    replacing_cpvs: &[String],
) -> Vec<String> {
    let replacing: HashSet<&str> = replacing_cpvs.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for (slot_key, entry) in &reg.entries {
        if slot_key == cp_slot || replacing.contains(entry.cpv.as_str()) {
            out.extend(entry.paths.iter().cloned());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Acquires `PLIB(2) -> VDB(3)` under [`DurableTx`], prunes any preserved
/// libraries that no longer have live consumers in VDB, and commits or unlocks
/// `preserved_libs_registry` cleanly.
pub(crate) fn prune_unused_preserved_locked<H>(
    tx: &mut DurableTx<MergeTxCtx, H>,
) -> Result<bool, MergeError> {
    tx.with_locked(|scope, ctx| {
        let (scope, mut plib) = scope.lock_direct::<PLIB, _, _, _>(|| {
            PreservedLibRegistry::load_locked(&ctx.config.root, &ctx.reg_path)
        })?;
        let (_scope, vdb) = scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&ctx.config.vdb_dir))?;
        let dirty = !plib.entries.is_empty()
            && prune_unused_preserved(&ctx.config, &mut plib, &mut ctx.notices)?;
        if dirty {
            plib.commit_and_unlock(|reg, tok| reg.store_unlocked(&ctx.reg_path, tok))?;
        } else {
            let _ = plib.unchanged_unlock();
        }
        vdb.unlock();
        Ok(dirty)
    })
}

fn prune_unused_preserved(
    config: &MergeConfig,
    reg: &mut PreservedLibRegistry,
    notices: &mut Vec<String>,
) -> Result<bool, MergeError> {
    let linkage = LinkageMap::from_vdb(&config.vdb_dir)?;
    let unused = linkage.find_unused_preserved_libs_in_eroot(reg, &config.root, &config.eroot, &[]);
    if unused.is_empty() {
        return Ok(false);
    }
    let root_norm = normalize_lexical(&config.root);
    let eprefix = eprefix_for(config);
    let mut all_removed = Vec::new();
    let mut candidate_dirs: HashSet<String> = HashSet::new();
    for (owner_cpv, paths) in unused {
        let candidates: Vec<ContentsEntry> = paths
            .iter()
            .map(|p| ContentsEntry::Obj {
                path: normalize_rel_path(p),
                md5: String::new(),
                mtime_sec: 0,
            })
            .collect();
        let mut exclude_owner = HashSet::new();
        exclude_owner.insert(owner_cpv.as_str());
        let foreign_owners =
            ForeignVdbOwners::scan_vdb(&config.vdb_dir, &root_norm, &exclude_owner, &candidates)?;

        let mut removed_paths = Vec::new();
        for rel in &paths {
            let norm = normalize_rel_path(rel);
            let live = match resolve_in_root_rel(&root_norm, &norm, false) {
                Ok(p) => p,
                Err(err) => {
                    notices.push(format!(
                        "warning: failed to resolve unused preserved library '{norm}': {err}"
                    ));
                    continue;
                }
            };
            let key = parent_key_confined(&live);
            // If another live VDB package owns this path (e.g. crash between
            // Step 8a VDB commit and Step 8b handoff reconciliation), never
            // unlink the live file; only strip stale tracking (`M-01`).
            if foreign_owners.owns_file(&norm, key.as_ref()) {
                removed_paths.push(rel.clone());
                continue;
            }
            let unlinked_or_absent = match fs::symlink_metadata(&live) {
                Ok(m) if m.file_type().is_dir() => true,
                Ok(_) => match fs::remove_file(&live) {
                    Ok(()) => true,
                    Err(e)
                        if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
                    {
                        true
                    }
                    Err(e) => {
                        notices.push(format!(
                            "warning: failed to remove unused preserved library '{}': {e}",
                            live.display()
                        ));
                        false
                    }
                },
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    true
                }
                Err(e) => {
                    notices.push(format!(
                        "warning: failed to inspect unused preserved library '{}': {e}",
                        live.display()
                    ));
                    false
                }
            };
            if unlinked_or_absent {
                removed_paths.push(rel.clone());
                for anc in Path::new(&norm).ancestors().skip(1) {
                    let s = anc.to_string_lossy();
                    if s.is_empty() || s == "/" {
                        break;
                    }
                    candidate_dirs.insert(s.into_owned());
                }
            }
        }
        if !removed_paths.is_empty() {
            remove_paths_from_vdb_contents_inner(config, &owner_cpv, &removed_paths, true)?;
            all_removed.extend(removed_paths);
        }
    }
    if all_removed.is_empty() {
        return Ok(false);
    }
    reg.unregister_paths_in_root(&config.root, &all_removed);

    // Prune newly empty parent directories left behind by removed preserved
    // libraries, matching live Portage `_remove_preserved_libs` while
    // respecting VDB directory ownership and EPREFIX ancestors.
    if !candidate_dirs.is_empty() {
        let dir_entries: Vec<ContentsEntry> = candidate_dirs
            .iter()
            .map(|p| ContentsEntry::Dir { path: p.clone() })
            .collect();
        let owned =
            ForeignVdbOwners::scan_vdb(&config.vdb_dir, &root_norm, &HashSet::new(), &dir_entries)?;
        let mut sorted_dirs: Vec<String> = candidate_dirs.into_iter().collect();
        sorted_dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
        for dir_rel in sorted_dirs {
            if is_eprefix_or_ancestor(&dir_rel, &eprefix) {
                continue;
            }
            let Ok(live) = resolve_in_root_rel(&root_norm, &dir_rel, false) else {
                continue;
            };
            if live == root_norm {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&live) else {
                continue;
            };
            if !meta.file_type().is_dir() {
                continue;
            }
            let key = parent_key_confined(&live);
            let ino = (meta.dev(), meta.ino());
            if owned.owns_dir(&dir_rel, key.as_ref(), Some(ino)) {
                continue;
            }
            let _ = fs::remove_dir(&live);
        }
    }
    Ok(true)
}

/// Phase 3 of `unmerge`: persists `preserved_libs_registry` via
/// `commit_and_unlock` (releasing its direct inode lock strictly after atomic
/// rename) BEFORE removing `vdb_dir` and `fsync`ing the category directory
/// while `VDB(3)` stays held (`M-01`).
pub(crate) fn commit_unmerge_vdb_and_preserved<H>(
    tx: &mut DurableTx<MergeTxCtx, H>,
    vdb_dir: &Path,
    cp_slot: String,
    cpv: &str,
    counter: u64,
    preserve_strings: Vec<String>,
    report: &mut UnmergeReport,
) -> Result<(bool, bool), MergeError> {
    tx.with_locked(|scope, ctx| {
        let (scope, mut plib) = scope.lock_direct::<PLIB, _, _, _>(|| {
            PreservedLibRegistry::load_locked(&ctx.config.root, &ctx.reg_path)
        })?;
        let (_scope, vdb) = scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&ctx.config.vdb_dir))?;

        let before_reg = plib.entries.clone();
        plib.prune_non_existing(&ctx.config.root);
        let mut reg_dirty = plib.entries != before_reg;
        if !preserve_strings.is_empty() {
            plib.register(
                cp_slot,
                PreservedLibEntry {
                    cpv: cpv.to_owned(),
                    counter,
                    paths: preserve_strings,
                },
            );
            reg_dirty = true;
        }
        let has_entries = !plib.entries.is_empty();
        if reg_dirty {
            plib.commit_and_unlock(|reg, tok| reg.store_unlocked(&ctx.reg_path, tok))?;
            report.touched_shared_libs = true;
        } else {
            let _ = plib.unchanged_unlock();
        }

        remove_dir_all_writable(vdb_dir)?;
        if let Some(cat_dir) = vdb_dir.parent()
            && cat_dir.is_dir()
        {
            crate::sys_unix::fsync_dir(cat_dir).map_err(|e| io_err(cat_dir, e))?;
        }
        vdb.unlock();
        // Match Portage `vartree.py:2355-2445, 3552-3570` (`MERGE-6`): still prune
        // already-tracked unused preserved libs whenever `has_entries` is true even
        // when `FEATURES=-preserve-libs`.
        Ok((report.touched_env_d && has_entries, has_entries))
    })
}

pub(crate) struct MergeCommitCtx<'a> {
    pub(crate) cpv: &'a str,
    pub(crate) cp_slot: String,
    pub(crate) counter: u64,
    pub(crate) merging_dir: &'a Path,
    pub(crate) final_vdb_dir: &'a Path,
    pub(crate) replacing: &'a [InstalledInstance],
    pub(crate) replacing_cpvs: &'a [String],
    pub(crate) live_soft_blockers: &'a [String],
    pub(crate) keep_contents: &'a [ContentsEntry],
    pub(crate) handoffs: &'a [CollisionItem],
    pub(crate) slot_preserved: Vec<String>,
}

/// Two-phase Step 8 commit maintaining strict `PLIB(2) -> VDB(3)` lock order (`M-01`):
/// - **Step 8a:** conditionally acquires `PLIB(2)` via `lock_direct_if`, acquires
///   `VDB(3)`, persists newly preserved libraries via `commit_and_unlock` BEFORE
///   committing `final_vdb_dir`, deleting cross-version old VDB dirs + `fsync_dir`,
///   and stripping soft blockers while `VDB(3)` stays held.
/// - **Step 8b:** opens a fresh `PLIB(2) -> VDB(3)` locked window to reconcile
///   preserved-lib handoffs and prune non-existing paths post-VDB-commit.
pub(crate) fn commit_merge_vdb_and_preserved<H>(
    tx: &mut DurableTx<MergeTxCtx, H>,
    ctx: MergeCommitCtx<'_>,
    merging_guard_active: &mut bool,
) -> Result<(bool, bool, Vec<String>), MergeError> {
    let mut reg_dirty = false;
    let mut unmerged_old_cpvs = Vec::new();
    let need_plib = !ctx.slot_preserved.is_empty();
    let cp_slot = ctx.cp_slot;
    let slot_preserved = ctx.slot_preserved;

    tx.with_locked(|scope, tx_ctx| -> Result<(), MergeError> {
        let (scope, pending_plib) = scope.lock_direct_if::<PLIB, _, _, _>(need_plib, || {
            PreservedLibRegistry::load_locked(&tx_ctx.config.root, &tx_ctx.reg_path)
        })?;
        let (_scope, vdb) = scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&tx_ctx.config.vdb_dir))?;

        if let Some(mut plib) = pending_plib {
            plib.register(
                cp_slot,
                PreservedLibEntry {
                    cpv: ctx.cpv.to_owned(),
                    counter: ctx.counter,
                    paths: slot_preserved,
                },
            );
            plib.commit_and_unlock(|reg, tok| reg.store_unlocked(&tx_ctx.reg_path, tok))?;
            reg_dirty = true;
        }

        commit_vdb_dir_with_notices(ctx.merging_dir, ctx.final_vdb_dir, &mut tx_ctx.notices)?;
        *merging_guard_active = false;

        let mut synced_cats: HashSet<PathBuf> = HashSet::new();
        for old in ctx.replacing {
            if old.cpv != ctx.cpv {
                remove_dir_all_writable(&old.vdb_dir)?;
                if let Some(cat_dir) = old.vdb_dir.parent()
                    && cat_dir.is_dir()
                {
                    synced_cats.insert(cat_dir.to_path_buf());
                }
                unmerged_old_cpvs.push(old.cpv.clone());
            }
        }
        for cat_dir in synced_cats {
            crate::sys_unix::fsync_dir(&cat_dir).map_err(|e| io_err(&cat_dir, e))?;
        }

        // Strip files taken over from surviving PMS soft-blocker packages (`FS-11`).
        if !ctx.live_soft_blockers.is_empty() {
            let merged_non_dirs: Vec<String> = ctx
                .keep_contents
                .iter()
                .filter(|e| !matches!(e, ContentsEntry::Dir { .. }))
                .map(|e| normalize_rel_path(e.path()))
                .collect();
            for blocker_cpv in ctx.live_soft_blockers {
                if blocker_cpv != ctx.cpv && !ctx.replacing_cpvs.contains(blocker_cpv) {
                    remove_paths_from_vdb_contents(&tx_ctx.config, blocker_cpv, &merged_non_dirs)?;
                }
            }
        }
        vdb.unlock();
        Ok(())
    })?;

    let has_preserved_entries = tx.with_locked(|scope, tx_ctx| -> Result<bool, MergeError> {
        let (scope, mut plib) = scope.lock_direct::<PLIB, _, _, _>(|| {
            PreservedLibRegistry::load_locked(&tx_ctx.config.root, &tx_ctx.reg_path)
        })?;
        let (_scope, vdb) = scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&tx_ctx.config.vdb_dir))?;
        let mut dirty = reconcile_preserved_handoffs(
            &tx_ctx.config,
            &mut plib,
            ctx.keep_contents,
            ctx.handoffs,
            ctx.cpv,
            ctx.replacing_cpvs,
        )?;
        let before_prune = plib.entries.clone();
        plib.prune_non_existing(&tx_ctx.config.root);
        dirty |= plib.entries != before_prune;
        let has_entries = !plib.entries.is_empty();
        if dirty {
            plib.commit_and_unlock(|reg, tok| reg.store_unlocked(&tx_ctx.reg_path, tok))?;
            reg_dirty = true;
        } else {
            let _ = plib.unchanged_unlock();
        }
        vdb.unlock();
        Ok(has_entries)
    })?;

    Ok((reg_dirty, has_preserved_entries, unmerged_old_cpvs))
}

pub(crate) fn append_preserved_contents(
    dest: &mut Vec<ContentsEntry>,
    old_contents: &[ContentsEntry],
    preserved_paths: &[String],
) {
    let preserve_set: HashSet<String> = preserved_paths
        .iter()
        .map(|p| normalize_rel_path(p))
        .collect();
    let mut seen: HashSet<String> = dest.iter().map(|e| normalize_rel_path(e.path())).collect();
    for entry in old_contents
        .iter()
        .filter(|e| preserve_set.contains(&normalize_rel_path(e.path())))
    {
        let norm_entry = normalize_rel_path(entry.path());
        let ancestors: Vec<String> = Path::new(&norm_entry)
            .ancestors()
            .skip(1)
            .map(|p| p.to_string_lossy().into_owned())
            .take_while(|s| !s.is_empty() && s != "/")
            .collect();
        for anc in ancestors.into_iter().rev() {
            if seen.insert(anc.clone()) {
                dest.push(ContentsEntry::Dir { path: anc });
            }
        }
        if seen.insert(norm_entry) {
            dest.push(entry.clone());
        }
    }
}

pub(crate) fn reconcile_preserved_handoffs(
    config: &MergeConfig,
    preserved_reg: &mut PreservedLibRegistry,
    keep_contents: &[ContentsEntry],
    handoffs: &[CollisionItem],
    new_cpv: &str,
    replacing_cpvs: &[String],
) -> Result<bool, MergeError> {
    if preserved_reg.entries.is_empty() {
        return Ok(false);
    }
    let mut handoffs_by_owner: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unregister: Vec<String> = keep_contents
        .iter()
        .filter(|e| !matches!(e, ContentsEntry::Dir { .. }))
        .map(|e| normalize_rel_path(e.path()))
        .collect();
    for item in handoffs {
        let rel = strip_root_rel(&config.root, &item.path);
        if let Some(owner) = &item.preserved_lib_owner {
            handoffs_by_owner
                .entry(owner.clone())
                .or_default()
                .push(rel.clone());
        }
        unregister.push(rel);
    }
    let before = preserved_reg.entries.clone();
    preserved_reg.unregister_paths_in_root(&config.root, &unregister);
    let dirty = preserved_reg.entries != before;
    for (owner_cpv, paths) in handoffs_by_owner {
        if owner_cpv != new_cpv && !replacing_cpvs.contains(&owner_cpv) {
            remove_paths_from_vdb_contents(config, &owner_cpv, &paths)?;
        }
    }
    Ok(dirty)
}

pub(crate) fn remove_paths_from_vdb_contents(
    config: &MergeConfig,
    owner_cpv: &str,
    remove_paths: &[String],
) -> Result<(), MergeError> {
    remove_paths_from_vdb_contents_inner(config, owner_cpv, remove_paths, false)
}

fn remove_paths_from_vdb_contents_inner(
    config: &MergeConfig,
    owner_cpv: &str,
    remove_paths: &[String],
    prune_empty_ancestors: bool,
) -> Result<(), MergeError> {
    let Ok(parsed) = owner_cpv.parse::<Cpv>() else {
        return Ok(());
    };
    let vdb_dir = config.vdb_dir.join(&parsed.category).join(parsed.pf());
    if !vdb_dir.is_dir() {
        return Ok(());
    }
    let orig = read_vdb_contents(&vdb_dir)?;
    let rm_set: HashSet<String> = remove_paths.iter().map(|p| normalize_rel_path(p)).collect();
    let rm_resolved: HashSet<PathBuf> = rm_set
        .iter()
        .filter_map(|p| resolve_in_root_rel(&config.root, p, false).ok())
        .collect();
    let rm_keys: HashSet<ParentKey> = rm_resolved
        .iter()
        .filter_map(|p| parent_key_confined(p))
        .collect();
    let mut filtered: Vec<ContentsEntry> = orig
        .iter()
        .filter(|e| {
            if matches!(e, ContentsEntry::Dir { .. }) {
                return true;
            }
            let norm = normalize_rel_path(e.path());
            if rm_set.contains(&norm) {
                return false;
            }
            let Ok(res) = resolve_in_root_rel(&config.root, &norm, false) else {
                return true;
            };
            if rm_resolved.contains(&res) {
                return false;
            }
            !parent_key_confined(&res).is_some_and(|k| rm_keys.contains(&k))
        })
        .cloned()
        .collect();

    if prune_empty_ancestors && filtered.len() != orig.len() {
        let mut rm_ancestors: HashSet<String> = HashSet::new();
        for p in &rm_set {
            for anc in Path::new(p).ancestors().skip(1) {
                let s = anc.to_string_lossy();
                if s.is_empty() || s == "/" {
                    break;
                }
                rm_ancestors.insert(normalize_rel_path(&s));
            }
        }
        let remaining_non_dirs: Vec<String> = filtered
            .iter()
            .filter(|e| !matches!(e, ContentsEntry::Dir { .. }))
            .map(|e| normalize_rel_path(e.path()))
            .collect();
        filtered.retain(|e| {
            let ContentsEntry::Dir { path } = e else {
                return true;
            };
            let norm = normalize_rel_path(path);
            if !rm_ancestors.contains(&norm) {
                return true;
            }
            // Keep ancestor dir if this package still owns any non-dir entry beneath it.
            let prefix = format!("{norm}/");
            remaining_non_dirs.iter().any(|p| p.starts_with(&prefix))
        });
    }
    if filtered.len() != orig.len() {
        let p = vdb_dir.join("CONTENTS");
        let body = try_format_contents(&filtered)?;
        write_atomic_file(&p, body.as_bytes(), 0o644)?;

        // Also prune corresponding NEEDED.ELF.2 entries atomically so stale
        // linkage records do not corrupt LinkageMap data (`vartree.py:1445-1499`).
        let needed_path = vdb_dir.join("NEEDED.ELF.2");
        if let Ok(bytes) = fs::read(&needed_path) {
            let text = String::from_utf8_lossy(&bytes);
            let orig_needed = parse_needed_elf_2_lenient(&text);
            let keep_norm: HashSet<String> = filtered
                .iter()
                .filter(|e| !matches!(e, ContentsEntry::Dir { .. }))
                .map(|e| normalize_rel_path(e.path()))
                .collect();
            let keep_res: HashSet<PathBuf> = keep_norm
                .iter()
                .filter_map(|r| resolve_in_root_rel(&config.root, r, false).ok())
                .collect();
            let keep_keys: HashSet<ParentKey> = keep_res
                .iter()
                .filter_map(|r| parent_key_confined(r))
                .collect();
            let filtered_needed: Vec<_> = orig_needed
                .iter()
                .filter(|ne| {
                    let norm = normalize_rel_path(&ne.filename);
                    if keep_norm.contains(&norm) {
                        return true;
                    }
                    let Ok(res) = resolve_in_root_rel(&config.root, &norm, false) else {
                        return false;
                    };
                    keep_res.contains(&res)
                        || parent_key_confined(&res).is_some_and(|k| keep_keys.contains(&k))
                })
                .cloned()
                .collect();
            if filtered_needed.len() != orig_needed.len() {
                write_atomic_file(
                    &needed_path,
                    format_needed_elf_2(&filtered_needed).as_bytes(),
                    0o644,
                )?;
            }
        }

        consolidate_metadata_file(&vdb_dir)?;
    }
    Ok(())
}

pub(crate) fn read_vdb_contents(vdb_dir: &Path) -> Result<Vec<ContentsEntry>, MergeError> {
    let p = vdb_dir.join("CONTENTS");
    match fs::read_to_string(&p) {
        Ok(text) => parse_contents(&text),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(io_err(&p, e)),
    }
}

pub(crate) fn remove_dir_all_writable(dir: &Path) -> Result<(), MergeError> {
    mortis_store::sys::safe_fs::remove_path_nofollow(dir).map_err(|e| io_err(dir, e))
}

fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
