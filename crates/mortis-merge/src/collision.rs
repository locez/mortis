//! Portage `collision-protect` / `protect-owned` / `COLLISION_IGNORE` checker
//! with merged-usr parent-inode reconciliation, `ROOT`-confined path resolution,
//! directory-vs-file/symlink conflict detection, and preserved-lib handoff.

#[path = "collision_vdb.rs"]
mod vdb;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use mortis_store::sys::root_path::{
    join_logical_in_root, normalize_lexical, normalize_rel_path, resolve_in_root_path,
    resolve_in_root_rel, strip_root_rel,
};

use crate::elf::PreservedLibRegistry;
use crate::fs_ops::compute_md5;
use crate::protect::{ConfigProtect, is_protected};
use crate::sys_unix::effective_xattrs;
use crate::{MergeConfig, MergeError};
use vdb::{
    MergingRemnant, find_foreign_dir_owner, find_foreign_file_owner, is_dir_owned_by_replacing,
    is_owned_by_replacing, load_merging_remnant, load_vdb_ownership, merging_remnant_matches_live,
};

/// Active file collision policy derived from `FEATURES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CollisionPolicy {
    /// Do not block on existing files.
    None,
    /// Block only on files owned by another installed package (`FEATURES=protect-owned`).
    ProtectOwned,
    /// Block on any existing file not owned by a replaced instance (`FEATURES=collision-protect`).
    CollisionProtect,
}

/// One detected file collision or preserved-library ownership handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollisionItem {
    /// Colliding live filesystem path.
    pub path: PathBuf,
    /// Installed package currently owning `path`, if any.
    pub owner_cpv: Option<String>,
    /// Preserved-library owner CPV when `path` is a tracked preserved library.
    pub preserved_lib_owner: Option<String>,
}

/// Result of checking an install image against `ROOT` and installed VDB.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollisionReport {
    /// Blocking collisions that must abort the merge.
    pub collisions: Vec<CollisionItem>,
    /// Preserved libraries being re-adopted by the incoming package.
    pub preserved_lib_handoffs: Vec<CollisionItem>,
}

/// Merged-usr canonical file key: `(stat(parent_dir).st_dev, st_ino, basename)`.
/// Reconciles `/lib64/foo` and `/usr/lib64/foo` when `/lib64 -> usr/lib64`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParentFileKey {
    /// Device ID of the resolved parent directory.
    pub dev: u64,
    /// Inode number of the resolved parent directory.
    pub ino: u64,
    /// File basename.
    pub basename: OsString,
}

/// Computes the merged-usr [`ParentFileKey`] for `path`, returning `Ok(None)`
/// if the parent directory does not yet exist.
pub fn canonical_parent_key(path: &Path) -> Result<Option<ParentFileKey>, MergeError> {
    let Some(basename) = path.file_name() else {
        return Ok(None);
    };
    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    match fs::metadata(parent) {
        Ok(meta) => Ok(Some(ParentFileKey {
            dev: meta.dev(),
            ino: meta.ino(),
            basename: basename.to_os_string(),
        })),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(source) => Err(MergeError::Io {
            path: parent.to_path_buf(),
            source,
        }),
    }
}

/// Checks every directory, regular file, symlink, and special node under
/// `image_dir` for collisions against `ROOT` and installed VDB packages.
pub fn check_collisions(
    config: &MergeConfig,
    image_dir: &Path,
    policy: CollisionPolicy,
    replacing_cpvs: &[String],
    preserved: &PreservedLibRegistry,
) -> Result<CollisionReport, MergeError> {
    if policy == CollisionPolicy::None {
        return Ok(CollisionReport::default());
    }
    check_collisions_inner(
        config,
        image_dir,
        policy,
        replacing_cpvs,
        preserved,
        false,
        None,
        None,
    )
}

/// Like [`check_collisions`], additionally exempting installed PMS soft-blocker
/// (`!`) packages whose overlapping files will be safely taken over during
/// merge (`vartree.py:4706-4722`).
pub fn check_collisions_with_blockers(
    config: &MergeConfig,
    image_dir: &Path,
    policy: CollisionPolicy,
    replacing_cpvs: &[String],
    soft_blockers: &[String],
    preserved: &PreservedLibRegistry,
) -> Result<CollisionReport, MergeError> {
    if policy == CollisionPolicy::None {
        return Ok(CollisionReport::default());
    }
    let mut exempt = replacing_cpvs.to_vec();
    exempt.extend(soft_blockers.iter().cloned());
    check_collisions_inner(
        config, image_dir, policy, &exempt, preserved, false, None, None,
    )
}

/// Merge-transaction collision check: honors `policy` while ALWAYS rejecting
/// impossible structural non-directory-over-directory conflicts and merged-usr
/// internal collisions even under `CollisionPolicy::None`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_collisions_for_merge(
    config: &MergeConfig,
    image_dir: &Path,
    policy: CollisionPolicy,
    replacing_cpvs: &[String],
    preserved: &PreservedLibRegistry,
    image_xattrs: Option<&BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
    merging_cpv: Option<&str>,
) -> Result<CollisionReport, MergeError> {
    check_collisions_inner(
        config,
        image_dir,
        policy,
        replacing_cpvs,
        preserved,
        true,
        image_xattrs,
        merging_cpv,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImageKind {
    Dir,
    RegularFile,
    Symlink,
    OtherNonDir,
}

#[allow(clippy::too_many_arguments)]
fn check_collisions_inner(
    config: &MergeConfig,
    image_dir: &Path,
    policy: CollisionPolicy,
    replacing_cpvs: &[String],
    preserved: &PreservedLibRegistry,
    structural_when_none: bool,
    image_xattrs: Option<&BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
    merging_cpv: Option<&str>,
) -> Result<CollisionReport, MergeError> {
    let root_norm = normalize_lexical(&config.root);
    let eroot_norm = normalize_lexical(&config.eroot);
    let cfg_protect = ConfigProtect::new_in_eroot(
        &root_norm,
        &eroot_norm,
        &config.config_protect,
        &config.config_protect_mask,
    );
    let ignore_patterns = build_ignore_patterns(config);
    let replacing: HashSet<&str> = replacing_cpvs.iter().map(String::as_str).collect();

    // Index preserved libraries by both (lstat st_dev, st_ino) and merged-usr ParentFileKey.
    let mut plib_by_inode: HashMap<(u64, u64), String> = HashMap::new();
    let mut plib_by_key: HashMap<ParentFileKey, String> = HashMap::new();
    for entry in preserved.entries.values() {
        for raw in &entry.paths {
            let Ok(abs) = resolve_in_root_rel(&root_norm, raw, false) else {
                continue;
            };
            if let Ok(st) = fs::symlink_metadata(&abs) {
                plib_by_inode
                    .entry((st.dev(), st.ino()))
                    .or_insert_with(|| entry.cpv.clone());
            }
            if let Ok(Some(key)) = canonical_parent_key(&abs) {
                plib_by_key.entry(key).or_insert_with(|| entry.cpv.clone());
            }
        }
    }

    // Index installed VDB ownership (files AND dirs) using merged-usr ParentFileKey + rel fallback.
    let ownership = load_vdb_ownership(&config.vdb_dir, &root_norm)?;
    let merging_remnant = if policy == CollisionPolicy::CollisionProtect {
        load_merging_remnant(&config.vdb_dir, &root_norm, merging_cpv)
    } else {
        MergingRemnant::default()
    };

    let mut image_items: Vec<(PathBuf, String, ImageKind)> = Vec::new();
    collect_image_items(image_dir, image_dir, &mut image_items)?;
    image_items.sort_by(|a, b| a.1.cmp(&b.1));

    let mut report = CollisionReport::default();
    let mut seen_collisions: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_handoffs: BTreeSet<PathBuf> = BTreeSet::new();

    // Detect merged-usr internal collisions where two distinct `${D}` entries
    // resolve to the same live path with conflicting types, modes, contents,
    // symlink targets, or xattrs (`vartree.py:4101-4115, 4753-4784`).
    if structural_when_none || policy != CollisionPolicy::None {
        check_internal_merged_usr_collisions(
            config,
            &root_norm,
            &image_items,
            image_xattrs,
            &mut seen_collisions,
            &mut report,
        )?;
    }

    for (src_path, rel, kind) in image_items {
        let mut dest_path =
            resolve_in_root_rel(&root_norm, &rel, false).map_err(|source| MergeError::Io {
                path: root_norm.join(rel.trim_start_matches('/')),
                source,
            })?;
        let mut eff_rel = rel.clone();
        let mut logical_rel = rel.clone();

        let dest_meta = match fs::symlink_metadata(&dest_path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) if e.kind() == ErrorKind::NotADirectory => {
                // Non-directory (or non-dir-symlink) ancestor blocks creating a
                // subdirectory (`vartree.py:4030`): stop at the FIRST non-dir /
                // non-dir-symlink component so owned symlink-to-foreign-file ->
                // dir upgrades check ownership on the symlink, not its target!
                let Some((anc_path, anc_logical_rel, anc_meta)) =
                    find_first_non_dir_ancestor(&root_norm, &rel)?
                else {
                    continue;
                };
                eff_rel = strip_root_rel(&root_norm, &anc_path);
                logical_rel = anc_logical_rel;
                dest_path = anc_path;
                anc_meta
            }
            Err(source) => {
                return Err(MergeError::Io {
                    path: dest_path,
                    source,
                });
            }
        };
        let logical_dest = join_logical_in_root(&root_norm, &logical_rel);

        let dest_is_dir = dest_meta.file_type().is_dir();
        if kind == ImageKind::Dir {
            // Directory over existing directory or ROOT-confined directory symlink
            // (e.g. merged-usr `/lib64 -> usr/lib64`, `/bin -> /usr/bin`) is fine.
            if dest_is_dir {
                continue;
            }
            if dest_meta.file_type().is_symlink()
                && let Ok(resolved) = resolve_in_root_path(&root_norm, &dest_path, true)
                && fs::symlink_metadata(&resolved).is_ok_and(|rm| rm.file_type().is_dir())
            {
                continue;
            }
            // Directory replacing a live non-directory (file, FIFO, or non-dir/broken symlink):
            // permit owned-by-replacing upgrades (handled by `ensure_dest_dir`),
            // and block foreign/unowned collisions cleanly up front!
            if policy == CollisionPolicy::None {
                continue;
            }
            let pkey = canonical_parent_key(&dest_path)?;
            if is_owned_by_replacing(&ownership, pkey.as_ref(), &eff_rel, &replacing) {
                continue;
            }
            let eroot_rel = strip_root_rel(&eroot_norm, &dest_path);
            if ignore_patterns
                .iter()
                .any(|pat| glob_matches(pat, &eroot_rel) || glob_matches(pat, &eff_rel))
            {
                continue;
            }
            let foreign = find_foreign_file_owner(&ownership, pkey.as_ref(), &eff_rel, &replacing);
            let blocked = match policy {
                CollisionPolicy::None => false,
                CollisionPolicy::ProtectOwned => foreign.is_some(),
                CollisionPolicy::CollisionProtect => true,
            };
            if blocked && seen_collisions.insert(dest_path.clone()) {
                report.collisions.push(CollisionItem {
                    path: dest_path,
                    owner_cpv: foreign,
                    preserved_lib_owner: None,
                });
            }
            continue;
        }

        // Incoming non-directory (regular file, symlink, FIFO/device) over a live directory:
        // - PMS explicitly bans symlinks over directories (`vartree.py:4056-4062`) and
        //   special nodes (`OtherNonDir`) cannot be safely backed up over a directory.
        // - Regular files replacing a directory follow normal ownership / `CONFIG_PROTECT`
        //   / `COLLISION_IGNORE` rules (`vartree.py:4056-4094, 5845-5860`):
        //   * Under `CONFIG_PROTECT` (excluding zero-byte `.keep*`), routed to `._cfg0000_`.
        //   * Owned by replacing package, unowned under `ProtectOwned`/`None`, or
        //     `COLLISION_IGNORE`: routed to `<path>.backup.0000` in `fs_ops`.
        //   * Foreign-owned (or unowned under `CollisionProtect`): collision abort.
        if dest_is_dir {
            if kind != ImageKind::RegularFile {
                if policy != CollisionPolicy::None || structural_when_none {
                    let pkey = canonical_parent_key(&dest_path)?;
                    let foreign =
                        find_foreign_dir_owner(&ownership, pkey.as_ref(), &eff_rel, &replacing);
                    if seen_collisions.insert(dest_path.clone()) {
                        report.collisions.push(CollisionItem {
                            path: dest_path,
                            owner_cpv: foreign,
                            preserved_lib_owner: None,
                        });
                    }
                }
                continue;
            }
            if policy == CollisionPolicy::None {
                continue;
            }
            let pkey = canonical_parent_key(&dest_path)?;
            if is_dir_owned_by_replacing(&ownership, pkey.as_ref(), &eff_rel, &replacing) {
                continue;
            }
            let is_keep = dest_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".keep"))
                && fs::symlink_metadata(&src_path).is_ok_and(|m| m.len() == 0);
            if !is_keep && is_protected(&cfg_protect, &logical_dest) {
                continue;
            }
            let eroot_rel = strip_root_rel(&eroot_norm, &dest_path);
            let logical_eroot_rel = strip_root_rel(&eroot_norm, &logical_dest);
            if ignore_patterns.iter().any(|pat| {
                glob_matches(pat, &eroot_rel)
                    || glob_matches(pat, &eff_rel)
                    || glob_matches(pat, &logical_eroot_rel)
            }) {
                continue;
            }
            let foreign = find_foreign_dir_owner(&ownership, pkey.as_ref(), &eff_rel, &replacing);
            let blocked = match policy {
                CollisionPolicy::None => false,
                CollisionPolicy::ProtectOwned => foreign.is_some(),
                CollisionPolicy::CollisionProtect => true,
            };
            if blocked && seen_collisions.insert(dest_path.clone()) {
                report.collisions.push(CollisionItem {
                    path: dest_path,
                    owner_cpv: foreign,
                    preserved_lib_owner: None,
                });
            }
            continue;
        }

        // Preserved-library handoff: re-adopt ownership instead of failing (`vartree.py:4067`).
        let pkey = canonical_parent_key(&dest_path)?;
        let plib_owner = plib_by_inode
            .get(&(dest_meta.dev(), dest_meta.ino()))
            .or_else(|| pkey.as_ref().and_then(|k| plib_by_key.get(k)))
            .cloned();
        if let Some(owner) = plib_owner {
            if seen_handoffs.insert(dest_path.clone()) {
                report.preserved_lib_handoffs.push(CollisionItem {
                    path: dest_path,
                    owner_cpv: Some(owner.clone()),
                    preserved_lib_owner: Some(owner),
                });
            }
            continue;
        }

        if policy == CollisionPolicy::None {
            continue;
        }

        // Skip if owned by a replacing instance of the same slot (`vartree.py:4082`).
        if is_owned_by_replacing(&ownership, pkey.as_ref(), &eff_rel, &replacing) {
            continue;
        }

        // Skip CONFIG_PROTECT targets (evaluated lexically on logical path, `vartree.py:4087`).
        if is_protected(&cfg_protect, &logical_dest) {
            continue;
        }

        // Skip COLLISION_IGNORE matches (`vartree.py:4091`).
        let eroot_rel = strip_root_rel(&eroot_norm, &dest_path);
        if ignore_patterns
            .iter()
            .any(|pat| glob_matches(pat, &eroot_rel) || glob_matches(pat, &eff_rel))
        {
            continue;
        }

        let foreign = find_foreign_file_owner(&ownership, pkey.as_ref(), &eff_rel, &replacing);
        if foreign.is_none()
            && policy == CollisionPolicy::CollisionProtect
            && merging_remnant_matches_live(
                &merging_remnant,
                kind,
                pkey.as_ref(),
                &eff_rel,
                &dest_path,
                &dest_meta,
            )?
        {
            continue;
        }
        let blocked = match policy {
            CollisionPolicy::None => false,
            CollisionPolicy::ProtectOwned => foreign.is_some(),
            CollisionPolicy::CollisionProtect => true,
        };
        if blocked && seen_collisions.insert(dest_path.clone()) {
            report.collisions.push(CollisionItem {
                path: dest_path,
                owner_cpv: foreign,
                preserved_lib_owner: None,
            });
        }
    }

    Ok(report)
}

fn collect_image_items(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(PathBuf, String, ImageKind)>,
) -> Result<(), MergeError> {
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
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let raw_rel = path.strip_prefix(root).unwrap_or(&path);
        let rel = raw_rel.to_str().ok_or_else(|| {
            MergeError::InvalidInput(format!(
                "image path contains non-UTF-8 bytes: {:?}",
                raw_rel
            ))
        })?;
        let norm = normalize_rel_path(rel);
        let ft = meta.file_type();
        if ft.is_dir() {
            out.push((path.clone(), norm, ImageKind::Dir));
            collect_image_items(root, &path, out)?;
        } else if ft.is_file() {
            out.push((path, norm, ImageKind::RegularFile));
        } else if ft.is_symlink() {
            out.push((path, norm, ImageKind::Symlink));
        } else {
            out.push((path, norm, ImageKind::OtherNonDir));
        }
    }
    Ok(())
}

fn check_internal_merged_usr_collisions(
    config: &MergeConfig,
    root_norm: &Path,
    image_items: &[(PathBuf, String, ImageKind)],
    image_xattrs: Option<&BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
    seen_collisions: &mut BTreeSet<PathBuf>,
    report: &mut CollisionReport,
) -> Result<(), MergeError> {
    let mut non_dirs_by_dest: BTreeMap<PathBuf, Vec<(&Path, &str, ImageKind)>> = BTreeMap::new();
    let mut dir_dests: HashSet<PathBuf> = HashSet::new();
    for (src, rel, kind) in image_items {
        let dest = resolve_in_root_rel(root_norm, rel, false).map_err(|source| MergeError::Io {
            path: root_norm.join(rel.trim_start_matches('/')),
            source,
        })?;
        if *kind == ImageKind::Dir {
            dir_dests.insert(dest);
        } else {
            non_dirs_by_dest
                .entry(dest)
                .or_default()
                .push((src.as_path(), rel.as_str(), *kind));
        }
    }
    for (dest, group) in non_dirs_by_dest {
        let conflicts_with_dir = dir_dests.contains(&dest);
        let mut has_conflict = conflicts_with_dir;
        if !has_conflict && group.len() >= 2 {
            for win in group.windows(2) {
                if !image_entries_equivalent(
                    win[0].0,
                    win[0].1,
                    win[0].2,
                    win[1].0,
                    win[1].1,
                    win[1].2,
                    config,
                    image_xattrs,
                )? {
                    has_conflict = true;
                    break;
                }
            }
        }
        if has_conflict && seen_collisions.insert(dest.clone()) {
            report.collisions.push(CollisionItem {
                path: dest,
                owner_cpv: None,
                preserved_lib_owner: None,
            });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn image_entries_equivalent(
    a: &Path,
    rel_a: &str,
    kind_a: ImageKind,
    b: &Path,
    rel_b: &str,
    kind_b: ImageKind,
    config: &MergeConfig,
    image_xattrs: Option<&BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
) -> Result<bool, MergeError> {
    if kind_a != kind_b {
        return Ok(false);
    }
    let ma = fs::symlink_metadata(a).map_err(|source| MergeError::Io {
        path: a.to_path_buf(),
        source,
    })?;
    let mb = fs::symlink_metadata(b).map_err(|source| MergeError::Io {
        path: b.to_path_buf(),
        source,
    })?;
    if ma.uid() != mb.uid() || ma.gid() != mb.gid() {
        return Ok(false);
    }
    match kind_a {
        ImageKind::Symlink => {
            let ta = fs::read_link(a).map_err(|source| MergeError::Io {
                path: a.to_path_buf(),
                source,
            })?;
            let tb = fs::read_link(b).map_err(|source| MergeError::Io {
                path: b.to_path_buf(),
                source,
            })?;
            if ta != tb {
                return Ok(false);
            }
        }
        ImageKind::RegularFile => {
            if (ma.mode() & 0o7777) != (mb.mode() & 0o7777) || ma.len() != mb.len() {
                return Ok(false);
            }
            if !(ma.dev() == mb.dev() && ma.ino() == mb.ino()) && compute_md5(a)? != compute_md5(b)?
            {
                return Ok(false);
            }
        }
        ImageKind::OtherNonDir => {
            let fta = ma.file_type();
            let ftb = mb.file_type();
            if fta.is_fifo() != ftb.is_fifo()
                || fta.is_char_device() != ftb.is_char_device()
                || fta.is_block_device() != ftb.is_block_device()
                || (ma.mode() & 0o7777) != (mb.mode() & 0o7777)
                || ma.rdev() != mb.rdev()
            {
                return Ok(false);
            }
        }
        ImageKind::Dir => return Ok(true),
    }
    if config.features.xattr {
        let xa = image_xattrs.and_then(|m| m.get(Path::new(rel_a.trim_start_matches('/'))));
        let xb = image_xattrs.and_then(|m| m.get(Path::new(rel_b.trim_start_matches('/'))));
        if effective_xattrs(a, xa, &config.xattr_exclude)
            != effective_xattrs(b, xb, &config.xattr_exclude)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Walks `rel` top-down inside `root_norm`, following symlinks ONLY when their
/// confined target is a directory, and returns the FIRST ancestor component
/// that blocks directory traversal `(confined_path, logical_rel, metadata)`.
fn find_first_non_dir_ancestor(
    root_norm: &Path,
    rel: &str,
) -> Result<Option<(PathBuf, String, fs::Metadata)>, MergeError> {
    let mut cur = root_norm.to_path_buf();
    let comps: Vec<OsString> = Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    if comps.len() <= 1 {
        return Ok(None);
    }
    let mut logical = String::new();
    for seg in &comps[..comps.len() - 1] {
        cur.push(seg);
        logical.push('/');
        logical.push_str(&seg.to_string_lossy());
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(m) if m.file_type().is_symlink() => {
                if let Ok(resolved) = resolve_in_root_path(root_norm, &cur, true)
                    && fs::symlink_metadata(&resolved).is_ok_and(|rm| rm.file_type().is_dir())
                {
                    cur = resolved;
                } else {
                    return Ok(Some((cur, logical, m)));
                }
            }
            Ok(m) => return Ok(Some((cur, logical, m))),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(MergeError::Io { path: cur, source }),
        }
    }
    Ok(None)
}

fn build_ignore_patterns(config: &MergeConfig) -> Vec<String> {
    let mut patterns = Vec::new();
    for raw in &config.collision_ignore {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_rel_path(trimmed);
        patterns.push(norm.clone());
        let on_disk_is_dir =
            resolve_in_root_rel(&config.eroot, &norm, true).is_ok_and(|p| p.is_dir());
        if on_disk_is_dir || (!norm.contains('*') && !norm.contains('?') && !norm.contains('[')) {
            let dir_glob = if norm == "/" {
                "/*".to_owned()
            } else {
                format!("{norm}/*")
            };
            patterns.push(dir_glob);
        }
    }
    patterns
}

/// Fnmatch-compatible glob matcher supporting `*`, `?`, and `[...]` / `[!...]`
/// character classes (matches Python `fnmatch.fnmatch` used by `COLLISION_IGNORE`).
pub(crate) fn glob_matches(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    glob_match_slice(&pat, &txt)
}

fn glob_match_slice(pat: &[char], txt: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < txt.len() {
        if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < pat.len() && pat[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&pat[pi + 1..], txt[ti])
                && matched
            {
                pi += 1 + next_pi;
                ti += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < pat.len() && pat[pi] == txt[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

fn match_char_class(rest: &[char], ch: char) -> Option<(bool, usize)> {
    let (negated, start) = match rest.first() {
        Some('!') | Some('^') => (true, 1),
        _ => (false, 0),
    };
    let mut i = start;
    let mut matched = false;
    while i < rest.len() {
        if rest[i] == ']' && i > start {
            return Some((matched != negated, i + 1));
        }
        if i + 2 < rest.len() && rest[i + 1] == '-' && rest[i + 2] != ']' {
            if ch >= rest[i] && ch <= rest[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == rest[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}
