//! Image ELF walker delegating single-file ELF32/ELF64 parsing to
//! [`mortis_store::elf::scan_elf_file`].

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use mortis_store::StoreError;

use super::{NeededEntry, format_needed_elf_2, parse_needed_elf_2};
use crate::MergeError;
use crate::root_path::{normalize_rel_path, resolve_in_root_rel};

/// Refreshes `build-info/NEEDED.ELF.2` against files actually present in
/// `image_dir` after `INSTALL_MASK`, `instprep`, and `pkg_preinst` (`M-04`).
///
/// - When `must_rescan` is true (`pkg_preinst` or `instprep` ran), always
///   re-scans `image_dir` and overwrites (or removes if empty) `NEEDED.ELF.2`.
/// - Otherwise, if `NEEDED.ELF.2` already exists, filters out any entries whose
///   files are absent from `image_dir` and rewrites (or removes) it when changed.
/// - Otherwise, reuses `pre_scanned` when valid or scans `image_dir`.
pub(crate) fn refresh_needed_elf_2(
    build_info_dir: &Path,
    image_dir: &Path,
    must_rescan: bool,
    pre_scanned: Option<Vec<NeededEntry>>,
) -> Result<Vec<NeededEntry>, MergeError> {
    let needed_file = build_info_dir.join("NEEDED.ELF.2");
    let write_or_remove = |elfs: &[NeededEntry]| -> Result<(), MergeError> {
        if elfs.is_empty() {
            match fs::remove_file(&needed_file) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                Err(source) => Err(MergeError::Io {
                    path: needed_file.clone(),
                    source,
                }),
            }
        } else {
            fs::write(&needed_file, format_needed_elf_2(elfs)).map_err(|source| MergeError::Io {
                path: needed_file.clone(),
                source,
            })
        }
    };

    if must_rescan {
        let elfs = scan_image_elfs(image_dir)?;
        write_or_remove(&elfs)?;
        return Ok(elfs);
    }

    if needed_file.is_file() {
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
            write_or_remove(&filtered)?;
        }
        return Ok(filtered);
    }

    let elfs = match pre_scanned {
        Some(elfs) => elfs,
        None => scan_image_elfs(image_dir)?,
    };
    if !elfs.is_empty() {
        write_or_remove(&elfs)?;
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
