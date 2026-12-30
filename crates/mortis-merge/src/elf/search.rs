//! Dynamic-linker library search path resolution (`<root>/etc/ld.so.conf` +
//! `include` globs + default libdirs + `DT_RUNPATH`/`$ORIGIN`) with merged-usr
//! directory-inode canonicalization (`LinkageMapELF.py:204-206, 909-954`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mortis_store::sys::root_path::{
    normalize_lexical, normalize_rel_path, resolve_in_root_path, resolve_in_root_rel,
};

use super::NeededEntry;
use super::registry::resolve_symlink_chain_hops;
use crate::collision::glob_matches;

/// Canonical directory key matching Portage `LinkageMapELF._ObjectKey` so
/// merged-usr `/lib64` and `/usr/lib64` compare equal when `/lib64 -> usr/lib64`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum DirKey {
    Inode(u64, u64),
    Path(String),
}

pub(super) fn dir_key(root: &Path, rel_dir: &str) -> DirKey {
    let norm = normalize_rel_path(rel_dir);
    if let Ok(abs) = resolve_in_root_rel(root, &norm, true)
        && let Ok(meta) = fs::symlink_metadata(&abs)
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

    let mut dirs: Vec<String> = Vec::new();
    if let Ok(ld_conf) = resolve_in_root_rel(&root_norm, &with_ep("/etc/ld.so.conf"), true)
        && ld_conf.is_file()
    {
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

/// Extracts `sym <path> -> <target> <mtime>` entries from VDB `CONTENTS`.
pub(super) fn parse_vdb_contents_symlinks(text: &str) -> HashMap<String, String> {
    let mut syms = HashMap::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        let Some(rest) = line.strip_prefix("sym ") else {
            continue;
        };
        let Some((before_mtime, _)) = rest.rsplit_once(' ') else {
            continue;
        };
        let Some((path, target)) = before_mtime.rsplit_once(" -> ") else {
            continue;
        };
        if !path.is_empty() && !target.is_empty() {
            syms.insert(normalize_rel_path(path), target.to_owned());
        }
    }
    syms
}

/// Computes provider [`DirKey`]s for every library object in `objs` (each
/// `(path, soname)`): union of `parent_dir_key(obj)` and `parent_dir_key(sym)`
/// for every SONAME symlink in `syms` whose chain resolves to `obj` (`M-03`).
///
/// When `require_live_sym` is true, ignores symlinks that no longer exist under
/// `root` on disk.
pub(super) fn collect_obj_provider_dirs(
    root: &Path,
    objs: &[(String, String)],
    syms: Option<&HashMap<String, String>>,
    require_live_sym: bool,
) -> Vec<HashSet<DirKey>> {
    let mut dirs: Vec<HashSet<DirKey>> = objs
        .iter()
        .map(|(path, _)| HashSet::from([parent_dir_key(root, path)]))
        .collect();
    let Some(syms) = syms.filter(|m| !m.is_empty()) else {
        return dirs;
    };
    let mut by_rel: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_canon: HashMap<PathBuf, Vec<usize>> = HashMap::new();
    let mut by_inode: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    for (idx, (path, _)) in objs.iter().enumerate() {
        by_rel.entry(path.as_str()).or_default().push(idx);
        if let Ok(canon) = resolve_in_root_rel(root, path, true) {
            if let Ok(st) = fs::symlink_metadata(&canon) {
                by_inode.entry((st.dev(), st.ino())).or_default().push(idx);
            }
            by_canon.entry(canon).or_default().push(idx);
        }
    }
    for sym_path in syms.keys() {
        let Some(base) = Path::new(sym_path).file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if require_live_sym {
            let live_ok = resolve_in_root_rel(root, sym_path, false)
                .is_ok_and(|p| fs::symlink_metadata(&p).is_ok());
            if !live_ok {
                continue;
            }
        }
        let Some((resolved_rel, _)) = resolve_symlink_chain_hops(root, sym_path, syms) else {
            continue;
        };
        let resolved_canon = resolve_in_root_rel(root, &resolved_rel, true).ok();
        let resolved_ino = resolved_canon
            .as_deref()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .map(|st| (st.dev(), st.ino()));
        let matched = by_rel
            .get(resolved_rel.as_str())
            .or_else(|| resolved_canon.as_ref().and_then(|c| by_canon.get(c)))
            .or_else(|| resolved_ino.and_then(|ino| by_inode.get(&ino)));
        if let Some(idxs) = matched {
            let sym_dir = parent_dir_key(root, sym_path);
            for &idx in idxs {
                if objs[idx].1 == base {
                    dirs[idx].insert(sym_dir.clone());
                }
            }
        }
    }
    dirs
}

/// Builds per-package `(category, soname) -> provider DirKeys` for Portage's
/// implicit same-package bundled-library runpath rule (`LinkageMapELF.py:386-412`),
/// including parent directories of cross-directory SONAME symlinks (`M-03`).
pub(super) fn same_pkg_provider_dirs(
    root: &Path,
    entries: &[NeededEntry],
    syms: Option<&HashMap<String, String>>,
) -> HashMap<(String, String), Vec<DirKey>> {
    let objs: Vec<(String, String)> = entries
        .iter()
        .filter(|e| !e.soname.is_empty())
        .map(|e| (normalize_rel_path(&e.filename), e.soname.clone()))
        .collect();
    let cats: Vec<String> = entries
        .iter()
        .filter(|e| !e.soname.is_empty())
        .map(|e| e.effective_category().to_owned())
        .collect();
    let prov_dirs = collect_obj_provider_dirs(root, &objs, syms, false);
    let mut map: HashMap<(String, String), Vec<DirKey>> = HashMap::new();
    for ((cat, (_, soname)), dirs) in cats.into_iter().zip(objs).zip(prov_dirs) {
        map.entry((cat, soname)).or_default().extend(dirs);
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
    let Ok(canon) = resolve_in_root_path(root, path, true) else {
        return;
    };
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
                    if let Ok(cand) = resolve_in_root_path(&root_norm, &dir.join(part), true)
                        && cand.exists()
                    {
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
                    .filter_map(|e| resolve_in_root_path(&root_norm, &e.path(), true).ok())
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
