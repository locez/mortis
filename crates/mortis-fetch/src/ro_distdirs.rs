//! `PORTAGE_RO_DISTDIRS` search, digest verification, and symlinking (`PAR-11`),
//! matching Portage `portage/package/ebuild/fetch.py:1055-1059, 1373-1474`.

use std::fs;
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use mortis_plan::Digests;
use mortis_store::digest::{ChecksumFilter, DigestPolicy};
use mortis_store::layout::{Layout, parse_layout_conf};

use crate::download::MAX_UNBOUNDED_DOWNLOAD_BYTES;
use crate::land::{
    ensure_contained_parent_dirs, open_regular_readonly, set_aside, verify_containment,
    verify_open_file,
};

/// Upper bound on an RO distdir's `layout.conf` file (64 KiB).
const RO_LAYOUT_CONF_MAX: u64 = 64 * 1024;

/// Returns `true` when `target` is an absolute path strictly contained inside
/// one of the configured `ro_distdirs`.
pub(crate) fn is_contained_in_ro_distdirs(target: &Path, ro_distdirs: &[PathBuf]) -> bool {
    if !target.is_absolute() {
        return false;
    }
    ro_distdirs.iter().any(|ro_dir| {
        fs::metadata(ro_dir).is_ok_and(|m| m.is_dir()) && verify_containment(ro_dir, target).is_ok()
    })
}

fn load_ro_layouts(ro_dir: &Path) -> Vec<Layout> {
    let conf_path = ro_dir.join("layout.conf");
    if verify_containment(ro_dir, &conf_path).is_err() {
        return Vec::new();
    }
    let Ok((file, _)) = open_regular_readonly(&conf_path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if meta.len() > RO_LAYOUT_CONF_MAX {
        return Vec::new();
    }
    let mut text = String::new();
    if file
        .take(RO_LAYOUT_CONF_MAX)
        .read_to_string(&mut text)
        .is_err()
    {
        return Vec::new();
    }
    parse_layout_conf(&text).unwrap_or_default()
}

/// Searches `ro_distdirs` in preference order for a regular file matching
/// `filename` (supporting optional `<ro_dir>/layout.conf` mirror layouts) whose
/// size and Manifest digests verify cleanly via `O_NOFOLLOW | O_NONBLOCK`.
///
/// Corrupted, non-regular, symlinked, or out-of-bounds candidates are skipped
/// (never symlinked into `DISTDIR`).
pub(crate) fn find_verified_ro_distfile(
    ro_distdirs: &[PathBuf],
    filename: &str,
    size: Option<u64>,
    digests: &Digests,
    policy: DigestPolicy,
    checksum_filter: &ChecksumFilter,
) -> io::Result<Option<PathBuf>> {
    for ro_dir in ro_distdirs {
        if ro_dir.as_os_str().is_empty() || !fs::metadata(ro_dir).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let layouts = load_ro_layouts(ro_dir);
        let layouts_slice: &[Layout] = if layouts.is_empty() {
            &[Layout::Flat]
        } else {
            &layouts
        };
        for layout in layouts_slice {
            let Some(rel) = layout.path_for(filename, digests) else {
                continue;
            };
            let cand = ro_dir.join(&rel);
            if verify_containment(ro_dir, &cand).is_err() {
                continue;
            }
            let Ok((mut file, _)) = open_regular_readonly(&cand) else {
                continue;
            };
            let Ok(meta) = file.metadata() else {
                continue;
            };
            if let Some(want) = size {
                if meta.len() != want {
                    continue;
                }
            } else if meta.len() > MAX_UNBOUNDED_DOWNLOAD_BYTES {
                continue;
            }
            if verify_open_file(&mut file, &cand, size, digests, policy, checksum_filter).is_ok() {
                return Ok(Some(cand));
            }
        }
    }
    Ok(None)
}

/// Creates a symlink at `dest -> ro_source` inside `root` (`DISTDIR`), setting
/// aside any existing corrupt regular file at `dest` first and failing cleanly
/// if an unexpected entry already occupies `dest`.
pub(crate) fn symlink_ro_distfile(
    root: &Path,
    dest: &Path,
    ro_source: &Path,
    corrupt: bool,
) -> io::Result<()> {
    ensure_contained_parent_dirs(root, dest)?;
    if corrupt {
        let meta = fs::symlink_metadata(dest)?;
        if meta.file_type().is_file() {
            let _ = set_aside(dest)?;
        }
    }
    match fs::symlink_metadata(dest) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "cannot symlink RO distfile into {}: destination already exists",
                    dest.display()
                ),
            ));
        }
        Err(e) => return Err(e),
    }
    symlink(ro_source, dest)?;
    if let Some(dir) = dest.parent()
        && let Ok(dir_fd) = fs::File::open(dir)
    {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}
