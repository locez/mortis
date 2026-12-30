//! Image ELF walker delegating single-file ELF32/ELF64 parsing to
//! [`mortis_store::elf::scan_elf_file`].

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use mortis_store::StoreError;
use mortis_store::sys::root_path::{normalize_rel_path, resolve_in_root_rel};

use super::{NeededEntry, format_needed_elf_2, parse_needed_elf_2};
use crate::MergeError;

/// Refreshes `build-info/NEEDED.ELF.2` against files actually present in
/// `image_dir` after `INSTALL_MASK`, `instprep`, and `pkg_preinst` (`M-04`).
///
/// - When `must_rescan` is true (`pkg_preinst` or `instprep` ran), scans
///   `image_dir` and reconciles against any pre-existing `NEEDED.ELF.2`:
///   unchanged ELF entries keep their original line order and `arch` label
///   verbatim, while removed, added, or mutated ELFs update the file (keeping
///   empty `""` if `NEEDED.ELF.2` already existed on disk).
/// - Otherwise, if `NEEDED.ELF.2` already exists, filters out any entries whose
///   files are absent from `image_dir` and rewrites it (possibly empty `""`)
///   when changed.
/// - Otherwise, reuses `pre_scanned` when valid or scans `image_dir`, writing
///   `NEEDED.ELF.2` only when non-empty.
pub(crate) fn refresh_needed_elf_2(
    build_info_dir: &Path,
    image_dir: &Path,
    must_rescan: bool,
    pre_scanned: Option<Vec<NeededEntry>>,
) -> Result<Vec<NeededEntry>, MergeError> {
    let needed_file = build_info_dir.join("NEEDED.ELF.2");
    let existed = needed_file.is_file();
    let write_needed = |elfs: &[NeededEntry]| -> Result<(), MergeError> {
        if elfs.is_empty() && !existed {
            return Ok(());
        }
        fs::write(&needed_file, format_needed_elf_2(elfs)).map_err(|source| MergeError::Io {
            path: needed_file.clone(),
            source,
        })
    };

    if must_rescan {
        let scanned = scan_image_elfs(image_dir)?;
        if existed {
            let text = fs::read_to_string(&needed_file).map_err(|source| MergeError::Io {
                path: needed_file.clone(),
                source,
            })?;
            let existing = parse_needed_elf_2(&text)?;
            let mut by_path: BTreeMap<String, NeededEntry> = scanned
                .into_iter()
                .map(|e| (normalize_rel_path(&e.filename), e))
                .collect();
            let mut merged = Vec::with_capacity(existing.len());
            let mut changed = false;
            for old in existing {
                let key = normalize_rel_path(&old.filename);
                match by_path.remove(&key) {
                    Some(fresh) => {
                        if old.soname == fresh.soname
                            && old.runpaths == fresh.runpaths
                            && old.needed == fresh.needed
                            && old.effective_category() == fresh.effective_category()
                        {
                            merged.push(old);
                        } else {
                            changed = true;
                            merged.push(fresh);
                        }
                    }
                    None => changed = true,
                }
            }
            if !by_path.is_empty() {
                changed = true;
                merged.extend(by_path.into_values());
            }
            if changed {
                write_needed(&merged)?;
            }
            return Ok(merged);
        }
        write_needed(&scanned)?;
        return Ok(scanned);
    }

    if existed {
        let text = fs::read_to_string(&needed_file).map_err(|source| MergeError::Io {
            path: needed_file.clone(),
            source,
        })?;
        let parsed = parse_needed_elf_2(&text)?;
        let filtered: Vec<NeededEntry> = parsed
            .iter()
            .filter(|e| {
                let norm = normalize_rel_path(&e.filename);
                resolve_in_root_rel(image_dir, &norm, false)
                    .is_ok_and(|p| fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()))
            })
            .cloned()
            .collect();
        if filtered.len() != parsed.len() {
            write_needed(&filtered)?;
        }
        return Ok(filtered);
    }

    let elfs = match pre_scanned {
        Some(elfs) => elfs,
        None => scan_image_elfs(image_dir)?,
    };
    if !elfs.is_empty() {
        write_needed(&elfs)?;
    }
    Ok(elfs)
}

/// Parses one ELF32/ELF64 binary at `path`, returning `Ok(None)` for non-ELF
/// or non-dynamic (`ET_REL` / static) files.
pub fn scan_elf_file(path: &Path, image_rel_path: &str) -> Result<Option<NeededEntry>, MergeError> {
    mortis_store::elf::scan_elf_file(path, image_rel_path).map_err(|err| match err {
        StoreError::Io { path, source } => MergeError::Io { path, source },
        other => MergeError::Vdb(other.to_string()),
    })
}

/// Walks `image_dir` and scans all regular ELF files in deterministic path order.
pub fn scan_image_elfs(image_dir: &Path) -> Result<Vec<NeededEntry>, MergeError> {
    let mut out = Vec::new();
    walk_image_elfs(image_dir, image_dir, &mut out)?;
    out.sort_by(|a, b| a.filename.cmp(&b.filename));
    Ok(out)
}

fn walk_image_elfs(root: &Path, dir: &Path, out: &mut Vec<NeededEntry>) -> Result<(), MergeError> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(MergeError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            walk_image_elfs(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
            let img_rel = normalize_rel_path(&rel);
            if let Some(entry) = scan_elf_file(&path, &img_rel)? {
                out.push(entry);
            }
        }
    }
    Ok(())
}
