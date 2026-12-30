//! Portage-merge-specific `ROOT`/`EPREFIX` path classification and state-path
//! helpers delegating low-level confinement to [`mortis_store::sys::root_path`].

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use mortis_store::sys::root_path::{
    normalize_lexical, normalize_rel_path, resolve_in_root_non_symlink,
};

use crate::MergeError;

/// Resolves `rel_under_eroot` under `eroot` strictly confined inside `root`,
/// failing closed if `eroot` escapes `root`, if symlink traversal exceeds
/// `MAX_SYMLINK_HOPS`, OR if the resolved final leaf itself is a symlink (`SEC-5`).
pub(crate) fn resolve_state_path_in_root(
    root: &Path,
    eroot: &Path,
    rel_under_eroot: &str,
) -> Result<PathBuf, MergeError> {
    let root_norm = normalize_lexical(root);
    let eroot_norm = normalize_lexical(eroot);
    if eroot_norm.strip_prefix(&root_norm).is_err() {
        return Err(MergeError::InvalidInput(format!(
            "eroot '{}' is not under root '{}'",
            eroot_norm.display(),
            root_norm.display()
        )));
    }
    let candidate = eroot_norm.join(rel_under_eroot.trim_start_matches('/'));
    resolve_in_root_non_symlink(&root_norm, &candidate).map_err(|source| MergeError::Io {
        path: candidate,
        source,
    })
}

/// Resolves `vdb_dir` strictly inside `root` whenever `vdb_dir` lies under
/// `root`, rejecting symlink leaves (`SEC-5`).
pub(crate) fn resolve_vdb_dir_in_root(root: &Path, vdb_dir: &Path) -> Result<PathBuf, MergeError> {
    let root_norm = normalize_lexical(root);
    let vdb_norm = normalize_lexical(vdb_dir);
    if vdb_norm.starts_with(&root_norm) {
        resolve_in_root_non_symlink(&root_norm, &vdb_norm).map_err(|source| MergeError::Io {
            path: vdb_norm,
            source,
        })
    } else if fs::symlink_metadata(&vdb_norm).is_ok_and(|m| m.file_type().is_symlink()) {
        Err(MergeError::Io {
            path: vdb_norm,
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing symlink VDB directory",
            ),
        })
    } else {
        Ok(vdb_norm)
    }
}

pub(crate) fn eprefix_for(config: &crate::MergeConfig) -> String {
    config
        .eroot
        .strip_prefix(&config.root)
        .ok()
        .map(|p| p.to_string_lossy().trim_matches('/').to_owned())
        .unwrap_or_default()
}

fn is_under_eroot_dir(path: &str, eprefix: &str, dir_comps: &[&str]) -> bool {
    fn has_dir_prefix<'a>(mut it: impl Iterator<Item = &'a str>, dir_comps: &[&str]) -> bool {
        for &want in dir_comps {
            if it.next() != Some(want) {
                return false;
            }
        }
        it.next().is_some()
    }

    let comps = || path.split('/').filter(|s| !s.is_empty());
    if has_dir_prefix(comps(), dir_comps) {
        return true;
    }
    let mut ep_it = eprefix.split('/').filter(|s| !s.is_empty()).peekable();
    if ep_it.peek().is_none() {
        return false;
    }
    let mut it = comps();
    for ep_comp in ep_it {
        if it.next() != Some(ep_comp) {
            return false;
        }
    }
    has_dir_prefix(it, dir_comps)
}

fn is_exact_eroot_file(path: &str, eprefix: &str, file_comps: &[&str]) -> bool {
    fn eq_comps<'a>(mut it: impl Iterator<Item = &'a str>, want: &[&str]) -> bool {
        for &w in want {
            if it.next() != Some(w) {
                return false;
            }
        }
        it.next().is_none()
    }

    let comps = || path.split('/').filter(|s| !s.is_empty());
    if eq_comps(comps(), file_comps) {
        return true;
    }
    let mut ep_it = eprefix.split('/').filter(|s| !s.is_empty()).peekable();
    if ep_it.peek().is_none() {
        return false;
    }
    let mut it = comps();
    for ep_comp in ep_it {
        if it.next() != Some(ep_comp) {
            return false;
        }
    }
    eq_comps(it, file_comps)
}

pub(crate) fn is_env_d_path(path: &str, eprefix: &str) -> bool {
    is_under_eroot_dir(path, eprefix, &["etc", "env.d"])
}

pub(crate) fn is_ld_so_conf_path(path: &str, eprefix: &str) -> bool {
    is_exact_eroot_file(path, eprefix, &["etc", "ld.so.conf"])
        || is_under_eroot_dir(path, eprefix, &["etc", "ld.so.conf.d"])
}

pub(crate) fn is_info_dir_path(path: &str, eprefix: &str) -> bool {
    is_info_dir_path_with(path, eprefix, &[])
}

pub(crate) fn is_info_dir_path_with(path: &str, eprefix: &str, extra_info_dirs: &[String]) -> bool {
    if is_under_eroot_dir(path, eprefix, &["usr", "share", "info"]) {
        return true;
    }
    for raw_dir in extra_info_dirs {
        let comps: Vec<&str> = raw_dir
            .trim()
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if !comps.is_empty() && is_under_eroot_dir(path, eprefix, &comps) {
            return true;
        }
    }
    false
}

pub(crate) fn is_shared_lib_path(path: &str) -> bool {
    let Some(name) = Path::new(path).file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.ends_with(".so") || name.contains(".so.")
}

/// Returns true when `eprefix` is non-empty and `path` equals `eprefix` or is
/// an ancestor directory above `eprefix` (Portage never records or unmerges the
/// prefix offset directories themselves in VDB `CONTENTS`, `vartree.py:2969`).
pub(crate) fn is_eprefix_or_ancestor(path: &str, eprefix: &str) -> bool {
    let ep = eprefix.trim_matches('/');
    if ep.is_empty() {
        return false;
    }
    let norm = normalize_rel_path(path);
    let rel = norm.trim_start_matches('/');
    rel.is_empty()
        || rel == ep
        || ep
            .strip_prefix(rel)
            .is_some_and(|rest| rest.starts_with('/'))
}
