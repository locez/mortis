//! Preserved shared-library VDB reconciliation and recursive cleanup helpers
//! shared by [`crate::transaction`].

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use mortis_pms::Cpv;

use crate::collision::CollisionItem;
use crate::elf::{
    LinkageMap, PreservedLibRegistry, format_needed_elf_2, parse_needed_elf_2_lenient,
};
use crate::fs_ops::{eprefix_for, is_eprefix_or_ancestor};
use crate::root_path::{
    ParentKey, normalize_lexical, normalize_rel_path, parent_key_confined, resolve_in_root_rel,
    strip_root_rel,
};
use crate::unmerge_ops::ForeignVdbOwners;
use crate::vdb_write::{
    ContentsEntry, consolidate_metadata_file, parse_contents, try_format_contents,
    write_atomic_file,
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

pub(crate) fn prune_unused_preserved(
    config: &MergeConfig,
    reg: &mut PreservedLibRegistry,
) -> Result<bool, MergeError> {
    let linkage = LinkageMap::from_vdb(&config.vdb_dir)?;
    let unused = linkage.find_unused_preserved_libs_in_eroot(reg, &config.root, &config.eroot, &[]);
    if unused.is_empty() {
        return Ok(false);
    }
    let root_norm = normalize_lexical(&config.root);
    let eprefix = eprefix_for(config);
    let mut all_unused = Vec::new();
    let mut candidate_dirs: HashSet<String> = HashSet::new();
    for (owner_cpv, paths) in unused {
        for rel in &paths {
            if let Ok(live) = resolve_in_root_rel(&root_norm, rel, false)
                && fs::symlink_metadata(&live).is_ok_and(|m| !m.file_type().is_dir())
            {
                let _ = fs::remove_file(&live);
            }
            let norm = normalize_rel_path(rel);
            for anc in Path::new(&norm).ancestors().skip(1) {
                let s = anc.to_string_lossy();
                if s.is_empty() || s == "/" {
                    break;
                }
                candidate_dirs.insert(s.into_owned());
            }
        }
        remove_paths_from_vdb_contents_inner(config, &owner_cpv, &paths, true)?;
        all_unused.extend(paths);
    }
    reg.unregister_paths_in_root(&config.root, &all_unused);

    // Prune newly empty parent directories left behind by removed preserved
    // libraries, matching Portage `_remove_preserved_libs` (`vartree.py:3895-3930`)
    // while respecting VDB directory ownership and EPREFIX ancestors.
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
    fn make_writable(p: &Path) {
        let _ = fs::set_permissions(p, Permissions::from_mode(0o700));
        if let Ok(rd) = fs::read_dir(p) {
            for entry in rd.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    make_writable(&entry.path());
                }
            }
        }
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return Ok(());
    };
    if !meta.file_type().is_dir() {
        return fs::remove_file(dir).map_err(|e| io_err(dir, e));
    }
    make_writable(dir);
    fs::remove_dir_all(dir).map_err(|e| io_err(dir, e))
}

fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
