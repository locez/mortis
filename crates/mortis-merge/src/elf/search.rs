//! Dynamic-linker library search path resolution (`<root>/etc/ld.so.conf` +
//! `include` globs + default libdirs + `DT_RUNPATH`/`$ORIGIN`) with merged-usr
//! directory-inode canonicalization (`LinkageMapELF.py:204-206, 909-954`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::NeededEntry;
use crate::collision::glob_matches;
use crate::root_path::{
    normalize_lexical, normalize_rel_path, resolve_in_root_path, resolve_in_root_rel,
};

/// Canonical directory key matching Portage `LinkageMapELF._ObjectKey` so
/// merged-usr `/lib64` and `/usr/lib64` compare equal when `/lib64 -> usr/lib64`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum DirKey {
    Inode(u64, u64),
    Path(String),
}

pub(super) fn dir_key(root: &Path, rel_dir: &str) -> DirKey {
    let norm = normalize_rel_path(rel_dir);
    let abs = resolve_in_root_rel(root, &norm, true);
    if let Ok(meta) = fs::symlink_metadata(&abs)
        && meta.file_type().is_dir()
    {
        DirKey::Inode(meta.dev(), meta.ino())
    } else {
        DirKey::Path(norm)
    }
}

pub(super) fn parent_dir_key(root: &Path, rel_file: &str) -> DirKey {
    let norm = normalize_rel_path(rel_file);
    let parent = Path::new(&norm)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_owned());
    dir_key(root, &parent)
}

/// Loads default dynamic-linker search directories from `<eroot>/etc/ld.so.conf`
/// (recursively expanding `include <glob>` directives) plus `<eprefix>/usr/lib`
/// and `<eprefix>/lib` (exact Portage `getlibpaths(settings["EROOT"])`). When
/// `<eroot>/etc/ld.so.conf` is absent (e.g. minimal synthetic test roots), falls
/// back to `<eprefix>/usr/lib`, `<eprefix>/lib`, `<eprefix>/usr/lib64`, and
/// `<eprefix>/lib64`.
pub(super) fn default_lib_dir_keys(root: &Path, eroot: &Path) -> HashSet<DirKey> {
    let root_norm = normalize_lexical(root);
    let eroot_norm = normalize_lexical(eroot);
    let eprefix = eroot_norm
        .strip_prefix(&root_norm)
        .ok()
        .map(|p| p.to_string_lossy().trim_matches('/').to_owned())
        .unwrap_or_default();
    let with_ep = |rel: &str| -> String {
        if eprefix.is_empty() {
            rel.to_owned()
        } else {
            format!("/{eprefix}/{}", rel.trim_start_matches('/'))
        }
    };

    let ld_conf = resolve_in_root_rel(&root_norm, &with_ep("/etc/ld.so.conf"), true);
    let mut dirs: Vec<String> = Vec::new();
    if ld_conf.is_file() {
        let mut visited = HashSet::new();
        read_ld_so_conf(&root_norm, &eroot_norm, &ld_conf, &mut visited, &mut dirs);
        dirs.push(with_ep("/usr/lib"));
        dirs.push(with_ep("/lib"));
    } else {
        for d in ["/usr/lib", "/lib", "/usr/lib64", "/lib64"] {
            dirs.push(with_ep(d));
        }
    }
    dirs.into_iter().map(|d| dir_key(&root_norm, &d)).collect()
}

/// Computes the effective search-directory key set for one ELF consumer:
/// `defpaths ∪ expanded_runpaths($ORIGIN) ∪ implicit_same_pkg_dirs`.
pub(super) fn consumer_search_keys(
    root: &Path,
    entry: &NeededEntry,
    defpaths: &HashSet<DirKey>,
    same_pkg_providers: &HashMap<(String, String), Vec<DirKey>>,
) -> HashSet<DirKey> {
    let mut keys = defpaths.clone();
    let origin = Path::new(&normalize_rel_path(&entry.filename))
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_owned());

    for rp in &entry.runpaths {
        let expanded = expand_origin(rp, &origin);
        if !expanded.is_empty() {
            keys.insert(dir_key(root, &expanded));
        }
    }

    let cat = entry.effective_category();
    for req in &entry.needed {
        if let Some(pdirs) = same_pkg_providers.get(&(cat.to_owned(), req.clone())) {
            keys.extend(pdirs.iter().cloned());
        }
    }
    keys
}

/// Builds per-package `(category, soname) -> provider DirKeys` for Portage's
/// implicit same-package bundled-library runpath rule (`LinkageMapELF.py:386-412`).
pub(super) fn same_pkg_provider_dirs(
    root: &Path,
    entries: &[NeededEntry],
) -> HashMap<(String, String), Vec<DirKey>> {
    let mut map: HashMap<(String, String), Vec<DirKey>> = HashMap::new();
    for e in entries {
        if !e.soname.is_empty() {
            map.entry((e.effective_category().to_owned(), e.soname.clone()))
                .or_default()
                .push(parent_dir_key(root, &e.filename));
        }
    }
    map
}

fn expand_origin(raw: &str, origin: &str) -> String {
    let s = raw.replace("${ORIGIN}", origin).replace("$ORIGIN", origin);
    if s.starts_with('/') {
        normalize_rel_path(&s)
    } else {
        normalize_rel_path(&format!("{origin}/{s}"))
    }
}

fn read_ld_so_conf(
    root: &Path,
    eroot: &Path,
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<String>,
) {
    let canon = resolve_in_root_path(root, path, true);
    if !visited.insert(canon.clone()) {
        return;
    }
    let Ok(text) = fs::read_to_string(&canon) else {
        return;
    };
    let base_dir = canon.parent().unwrap_or(eroot);
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = strip_include_prefix(line) {
            for pat in rest.split_whitespace() {
                for matched in expand_include_glob(root, eroot, base_dir, pat) {
                    read_ld_so_conf(root, eroot, &matched, visited, out);
                }
            }
        } else {
            out.push(normalize_rel_path(line));
        }
    }
}

fn strip_include_prefix(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("include")?;
    if rest.starts_with(char::is_whitespace) {
        Some(rest.trim())
    } else {
        None
    }
}

fn expand_include_glob(root: &Path, eroot: &Path, base_dir: &Path, pattern: &str) -> Vec<PathBuf> {
    let root_norm = normalize_lexical(root);
    let eroot_norm = normalize_lexical(eroot);
    let mut roots_to_try: Vec<(PathBuf, &str)> = Vec::new();
    if let Some(stripped) = pattern.strip_prefix('/') {
        roots_to_try.push((root_norm.clone(), stripped));
        if eroot_norm != root_norm {
            roots_to_try.push((eroot_norm, stripped));
        }
    } else {
        roots_to_try.push((base_dir.to_path_buf(), pattern));
    }

    let mut all_found = Vec::new();
    for (start_dir, rel_pat) in roots_to_try {
        let parts: Vec<&str> = rel_pat.split('/').filter(|s| !s.is_empty()).collect();
        let mut current = vec![start_dir];
        for part in parts {
            let mut next = Vec::new();
            let has_glob = part.contains('*') || part.contains('?') || part.contains('[');
            for dir in current {
                if !has_glob {
                    let cand = resolve_in_root_path(&root_norm, &dir.join(part), true);
                    if cand.exists() {
                        next.push(cand);
                    }
                    continue;
                }
                let Ok(rd) = fs::read_dir(&dir) else {
                    continue;
                };
                let mut entries: Vec<PathBuf> = rd
                    .flatten()
                    .filter(|e| glob_matches(part, &e.file_name().to_string_lossy()))
                    .map(|e| resolve_in_root_path(&root_norm, &e.path(), true))
                    .collect();
                entries.sort();
                next.extend(entries);
            }
            current = next;
        }
        current.retain(|p| p.is_file());
        if !current.is_empty() {
            all_found.extend(current);
            break;
        }
    }
    all_found.sort();
    all_found.dedup();
    all_found
}
