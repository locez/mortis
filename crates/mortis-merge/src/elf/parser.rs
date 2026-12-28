//! Image ELF walker delegating single-file ELF32/ELF64 parsing to
//! [`mortis_store::elf::scan_elf_file`].

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use mortis_store::StoreError;

use super::NeededEntry;
use crate::MergeError;
use crate::root_path::normalize_rel_path;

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
