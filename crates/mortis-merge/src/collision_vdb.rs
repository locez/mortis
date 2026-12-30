//! VDB file/directory ownership index and verified `-MERGING-<pf>/CONTENTS`
//! crash-remnant loader used by [`crate::collision`].

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use mortis_pms::Cpv;
use mortis_store::sys::root_path::{normalize_rel_path, resolve_in_root_rel};

use crate::MergeError;
use crate::fs_ops::compute_md5;
use crate::vdb_write::{ContentsEntry, parse_contents};

use super::{ImageKind, ParentFileKey, canonical_parent_key};

#[derive(Default)]
pub(super) struct MergingRemnant {
    by_key: HashMap<ParentFileKey, ContentsEntry>,
    by_rel: HashMap<String, ContentsEntry>,
}

/// Loads complete `obj`/`sym` entries from `<vdb_dir>/<cat>/-MERGING-<pf>/CONTENTS`
/// for the exact CPV being merged so `--resume` after a mid-Step-5 crash can
/// self-heal under `collision-protect` ONLY when live type + MD5/target + mtime
/// match verbatim and no foreign VDB package owns the path (`M-12`).
pub(super) fn load_merging_remnant(
    vdb_dir: &Path,
    root_norm: &Path,
    merging_cpv: Option<&str>,
) -> MergingRemnant {
    let mut out = MergingRemnant::default();
    let Some(parsed) = merging_cpv.and_then(|c| c.parse::<Cpv>().ok()) else {
        return out;
    };
    let contents_path = vdb_dir
        .join(&parsed.category)
        .join(format!("-MERGING-{}", parsed.pf()))
        .join("CONTENTS");
    let Ok(text) = fs::read_to_string(&contents_path) else {
        return out;
    };
    for line in text.lines() {
        let Ok(entries) = parse_contents(line) else {
            continue;
        };
        for entry in entries {
            if !matches!(entry, ContentsEntry::Obj { .. } | ContentsEntry::Sym { .. }) {
                continue;
            }
            let norm = normalize_rel_path(entry.path());
            if let Ok(abs) = resolve_in_root_rel(root_norm, &norm, false)
                && let Ok(Some(key)) = canonical_parent_key(&abs)
            {
                out.by_key.insert(key, entry.clone());
            }
            out.by_rel.insert(norm, entry);
        }
    }
    out
}

pub(super) fn merging_remnant_matches_live(
    remnant: &MergingRemnant,
    kind: ImageKind,
    pkey: Option<&ParentFileKey>,
    eff_rel: &str,
    dest_path: &Path,
    dest_meta: &fs::Metadata,
) -> Result<bool, MergeError> {
    let Some(entry) = pkey
        .and_then(|k| remnant.by_key.get(k))
        .or_else(|| remnant.by_rel.get(eff_rel))
    else {
        return Ok(false);
    };
    match (kind, entry) {
        (ImageKind::RegularFile, ContentsEntry::Obj { md5, mtime_sec, .. }) => {
            Ok(dest_meta.file_type().is_file()
                && dest_meta.mtime() == *mtime_sec
                && compute_md5(dest_path)? == *md5)
        }
        (
            ImageKind::Symlink,
            ContentsEntry::Sym {
                target, mtime_sec, ..
            },
        ) => {
            if !dest_meta.file_type().is_symlink() || dest_meta.mtime() != *mtime_sec {
                return Ok(false);
            }
            let cur = fs::read_link(dest_path).map_err(|source| MergeError::Io {
                path: dest_path.to_path_buf(),
                source,
            })?;
            Ok(cur.as_os_str().as_bytes() == target.as_bytes())
        }
        _ => Ok(false),
    }
}

#[derive(Default)]
pub(super) struct VdbOwnership {
    by_key: HashMap<ParentFileKey, Vec<String>>,
    by_rel: HashMap<String, Vec<String>>,
    dir_by_key: HashMap<ParentFileKey, Vec<String>>,
    dir_by_rel: HashMap<String, Vec<String>>,
}

pub(super) fn load_vdb_ownership(
    vdb_dir: &Path,
    root_norm: &Path,
) -> Result<VdbOwnership, MergeError> {
    let mut out = VdbOwnership::default();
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
            let contents_path = pkg_ent.path().join("CONTENTS");
            let Ok(text) = fs::read_to_string(&contents_path) else {
                continue;
            };
            let cpv = format!("{cat}/{pf}");
            for (rel, is_dir) in parse_contents_paths(&text) {
                let Ok(abs) = resolve_in_root_rel(root_norm, &rel, false) else {
                    continue;
                };
                if is_dir {
                    if let Ok(Some(key)) = canonical_parent_key(&abs) {
                        out.dir_by_key.entry(key).or_default().push(cpv.clone());
                    }
                    out.dir_by_rel.entry(rel).or_default().push(cpv.clone());
                } else {
                    if let Ok(Some(key)) = canonical_parent_key(&abs) {
                        out.by_key.entry(key).or_default().push(cpv.clone());
                    }
                    out.by_rel.entry(rel).or_default().push(cpv.clone());
                }
            }
        }
    }
    for map in [&mut out.by_key, &mut out.dir_by_key] {
        for owners in map.values_mut() {
            owners.sort();
            owners.dedup();
        }
    }
    for map in [&mut out.by_rel, &mut out.dir_by_rel] {
        for owners in map.values_mut() {
            owners.sort();
            owners.dedup();
        }
    }
    Ok(out)
}

/// Parses all paths (`dir`, `obj`, `sym`, `fif`, `dev`) from a Portage
/// `CONTENTS` file, preserving spaces in filenames and symlink targets.
fn parse_contents_paths(text: &str) -> Vec<(String, bool)> {
    let mut paths = Vec::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("dir ") {
            if !rest.is_empty() {
                paths.push((normalize_rel_path(rest), true));
            }
        } else if let Some(rest) = line.strip_prefix("obj ") {
            // `obj <path> <md5> <mtime>` parsed from the right to allow spaces in `<path>`.
            if let Some((before_mtime, _)) = rest.rsplit_once(' ')
                && let Some((path, _md5)) = before_mtime.rsplit_once(' ')
                && !path.is_empty()
            {
                paths.push((normalize_rel_path(path), false));
            }
        } else if let Some(rest) = line.strip_prefix("sym ") {
            if let Some((before_mtime, _)) = rest.rsplit_once(' ')
                && let Some((path, _)) = before_mtime.rsplit_once(" -> ")
                && !path.is_empty()
            {
                paths.push((normalize_rel_path(path), false));
            } else if let Some((path, _)) = rest.split_once(" -> ")
                && !path.is_empty()
            {
                paths.push((normalize_rel_path(path), false));
            }
        } else if let Some(rest) = line
            .strip_prefix("fif ")
            .or_else(|| line.strip_prefix("dev "))
            && !rest.is_empty()
        {
            paths.push((normalize_rel_path(rest), false));
        }
    }
    paths
}

pub(super) fn is_owned_by_replacing(
    ownership: &VdbOwnership,
    pkey: Option<&ParentFileKey>,
    rel: &str,
    replacing: &HashSet<&str>,
) -> bool {
    if let Some(k) = pkey
        && ownership
            .by_key
            .get(k)
            .is_some_and(|v| v.iter().any(|c| replacing.contains(c.as_str())))
    {
        return true;
    }
    ownership
        .by_rel
        .get(rel)
        .is_some_and(|v| v.iter().any(|c| replacing.contains(c.as_str())))
}

pub(super) fn is_dir_owned_by_replacing(
    ownership: &VdbOwnership,
    pkey: Option<&ParentFileKey>,
    rel: &str,
    replacing: &HashSet<&str>,
) -> bool {
    if let Some(k) = pkey
        && ownership
            .dir_by_key
            .get(k)
            .is_some_and(|v| v.iter().any(|c| replacing.contains(c.as_str())))
    {
        return true;
    }
    ownership
        .dir_by_rel
        .get(rel)
        .is_some_and(|v| v.iter().any(|c| replacing.contains(c.as_str())))
        || is_owned_by_replacing(ownership, pkey, rel, replacing)
}

pub(super) fn find_foreign_file_owner(
    ownership: &VdbOwnership,
    pkey: Option<&ParentFileKey>,
    rel: &str,
    replacing: &HashSet<&str>,
) -> Option<String> {
    if let Some(k) = pkey
        && let Some(owner) = ownership
            .by_key
            .get(k)
            .and_then(|v| v.iter().find(|c| !replacing.contains(c.as_str())))
    {
        return Some(owner.clone());
    }
    ownership
        .by_rel
        .get(rel)
        .and_then(|v| v.iter().find(|c| !replacing.contains(c.as_str())))
        .cloned()
}

pub(super) fn find_foreign_dir_owner(
    ownership: &VdbOwnership,
    pkey: Option<&ParentFileKey>,
    rel: &str,
    replacing: &HashSet<&str>,
) -> Option<String> {
    if let Some(k) = pkey
        && let Some(owner) = ownership
            .dir_by_key
            .get(k)
            .and_then(|v| v.iter().find(|c| !replacing.contains(c.as_str())))
    {
        return Some(owner.clone());
    }
    ownership
        .dir_by_rel
        .get(rel)
        .and_then(|v| v.iter().find(|c| !replacing.contains(c.as_str())))
        .cloned()
        .or_else(|| find_foreign_file_owner(ownership, pkey, rel, replacing))
}
