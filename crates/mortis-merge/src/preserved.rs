//! Preserved shared-library VDB reconciliation and recursive cleanup helpers
//! shared by [`crate::transaction`].

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use mortis_pms::Cpv;

use crate::collision::CollisionItem;
use crate::elf::{LinkageMap, PreservedLibRegistry};
use crate::vdb_write::{ContentsEntry, consolidate_metadata_file, format_contents, parse_contents};
use crate::{MergeConfig, MergeError};

pub(crate) fn prune_unused_preserved(
    config: &MergeConfig,
    reg: &mut PreservedLibRegistry,
) -> Result<bool, MergeError> {
    let linkage = LinkageMap::from_vdb(&config.vdb_dir)?;
    let unused = linkage.find_unused_preserved_libs(reg, &config.root, &[]);
    if unused.is_empty() {
        return Ok(false);
    }
    let mut all_unused = Vec::new();
    for (owner_cpv, paths) in unused {
        for rel in &paths {
            let live = config.root.join(rel.trim_start_matches('/'));
            if fs::symlink_metadata(&live).is_ok_and(|m| !m.file_type().is_dir()) {
                let _ = fs::remove_file(&live);
            }
        }
        remove_paths_from_vdb_contents(config, &owner_cpv, &paths)?;
        all_unused.extend(paths);
    }
    reg.unregister_paths(&all_unused);
    Ok(true)
}

pub(crate) fn append_preserved_contents(
    dest: &mut Vec<ContentsEntry>,
    old_contents: &[ContentsEntry],
    preserved_paths: &[String],
) {
    let preserve_set: HashSet<&str> = preserved_paths.iter().map(String::as_str).collect();
    let mut seen: HashSet<String> = dest.iter().map(|e| e.path().to_owned()).collect();
    for entry in old_contents
        .iter()
        .filter(|e| preserve_set.contains(e.path()))
    {
        let ancestors: Vec<String> = Path::new(entry.path())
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
        if seen.insert(entry.path().to_owned()) {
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
        .map(|e| e.path().to_owned())
        .collect();
    for item in handoffs {
        let rel = format!(
            "/{}",
            item.path
                .strip_prefix(&config.root)
                .unwrap_or(&item.path)
                .to_string_lossy()
                .trim_start_matches('/')
        );
        if let Some(owner) = &item.preserved_lib_owner {
            handoffs_by_owner
                .entry(owner.clone())
                .or_default()
                .push(rel.clone());
        }
        unregister.push(rel);
    }
    let before = preserved_reg.entries.clone();
    preserved_reg.unregister_paths(&unregister);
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
    let Ok(parsed) = owner_cpv.parse::<Cpv>() else {
        return Ok(());
    };
    let vdb_dir = config.vdb_dir.join(&parsed.category).join(parsed.pf());
    if !vdb_dir.is_dir() {
        return Ok(());
    }
    let orig = read_vdb_contents(&vdb_dir)?;
    let rm_set: HashSet<String> = remove_paths
        .iter()
        .map(|p| format!("/{}", p.trim_start_matches('/')))
        .collect();
    let filtered: Vec<ContentsEntry> = orig
        .iter()
        .filter(|e| matches!(e, ContentsEntry::Dir { .. }) || !rm_set.contains(e.path()))
        .cloned()
        .collect();
    if filtered.len() != orig.len() {
        let p = vdb_dir.join("CONTENTS");
        fs::write(&p, format_contents(&filtered)).map_err(|e| io_err(&p, e))?;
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
    if fs::symlink_metadata(dir).is_err() {
        return Ok(());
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
