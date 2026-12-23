//! Portage `collision-protect` / `protect-owned` / `COLLISION_IGNORE` checker
//! with merged-usr parent-inode reconciliation and preserved-lib handoff.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::elf::PreservedLibRegistry;
use crate::protect::{ConfigProtect, is_protected};
use crate::{MergeConfig, MergeError};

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

/// Checks every regular file, symlink, and special node under `image_dir` for
/// collisions against `ROOT` and installed VDB packages.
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

    let cfg_protect = ConfigProtect::new(
        &config.root,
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
            let abs = join_rooted(&config.root, raw);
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

    // Index installed VDB file ownership using merged-usr ParentFileKey + verbatim rel fallback.
    let ownership = load_vdb_ownership(&config.vdb_dir, &config.root)?;

    let mut image_files: Vec<(String, bool)> = Vec::new();
    collect_image_files(image_dir, image_dir, &mut image_files)?;
    image_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut report = CollisionReport::default();
    let mut seen_collisions: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_handoffs: BTreeSet<PathBuf> = BTreeSet::new();

    for (rel, is_symlink) in image_files {
        let mut dest_path = join_rooted(&config.root, &rel);
        let mut eff_rel = rel;

        let dest_meta = match fs::symlink_metadata(&dest_path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) if e.kind() == ErrorKind::NotADirectory => {
                // Non-directory ancestor blocks creating a subdirectory (`vartree.py:4030`).
                let Some((anc_path, anc_meta)) = find_blocking_ancestor(&config.root, &dest_path)?
                else {
                    continue;
                };
                eff_rel = strip_root_rel(&config.root, &anc_path);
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

        // PMS explicitly bans replacing a directory with a symlink (`vartree.py:4059`).
        if dest_meta.is_dir() && is_symlink {
            let foreign = find_foreign_owner(&ownership, &dest_path, &eff_rel, &replacing)?;
            if seen_collisions.insert(dest_path.clone()) {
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

        // Skip if owned by a replacing instance of the same slot (`vartree.py:4082`).
        if is_owned_by_replacing(&ownership, pkey.as_ref(), &eff_rel, &replacing) {
            continue;
        }

        // Skip CONFIG_PROTECT targets (handled safely via `._cfgNNNN_`, `vartree.py:4087`).
        if is_protected(&cfg_protect, &dest_path) {
            continue;
        }

        // Skip COLLISION_IGNORE matches (`vartree.py:4091`).
        let eroot_rel = strip_root_rel(&config.eroot, &dest_path);
        if ignore_patterns
            .iter()
            .any(|pat| glob_matches(pat, &eroot_rel) || glob_matches(pat, &eff_rel))
        {
            continue;
        }

        let foreign = find_foreign_owner_with_key(&ownership, pkey.as_ref(), &eff_rel, &replacing);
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

#[derive(Default)]
struct VdbOwnership {
    by_key: HashMap<ParentFileKey, Vec<String>>,
    by_rel: HashMap<String, Vec<String>>,
}

fn load_vdb_ownership(vdb_dir: &Path, root: &Path) -> Result<VdbOwnership, MergeError> {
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
            for rel in parse_contents_non_dir_paths(&text) {
                let abs = join_rooted(root, &rel);
                if let Ok(Some(key)) = canonical_parent_key(&abs) {
                    out.by_key.entry(key).or_default().push(cpv.clone());
                }
                out.by_rel.entry(rel).or_default().push(cpv.clone());
            }
        }
    }
    for owners in out.by_key.values_mut() {
        owners.sort();
        owners.dedup();
    }
    for owners in out.by_rel.values_mut() {
        owners.sort();
        owners.dedup();
    }
    Ok(out)
}

/// Parses non-directory paths (`obj`, `sym`, `fif`, `dev`) from a Portage `CONTENTS` file,
/// preserving spaces in filenames and symlink targets.
fn parse_contents_non_dir_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("obj ") {
            // `obj <path> <md5> <mtime>` parsed from the right to allow spaces in `<path>`.
            if let Some((before_mtime, _)) = rest.rsplit_once(' ')
                && let Some((path, _md5)) = before_mtime.rsplit_once(' ')
                && !path.is_empty()
            {
                paths.push(normalize_rel_path(path));
            }
        } else if let Some(rest) = line.strip_prefix("sym ") {
            if let Some((path, _)) = rest.split_once(" -> ")
                && !path.is_empty()
            {
                paths.push(normalize_rel_path(path));
            }
        } else if let Some(rest) = line
            .strip_prefix("fif ")
            .or_else(|| line.strip_prefix("dev "))
            && !rest.is_empty()
        {
            paths.push(normalize_rel_path(rest));
        }
    }
    paths
}

fn is_owned_by_replacing(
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

fn find_foreign_owner(
    ownership: &VdbOwnership,
    dest_path: &Path,
    rel: &str,
    replacing: &HashSet<&str>,
) -> Result<Option<String>, MergeError> {
    let pkey = canonical_parent_key(dest_path)?;
    Ok(find_foreign_owner_with_key(
        ownership,
        pkey.as_ref(),
        rel,
        replacing,
    ))
}

fn find_foreign_owner_with_key(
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

fn collect_image_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, bool)>,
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
        if meta.is_dir() {
            collect_image_files(root, &path, out)?;
        } else {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
            out.push((normalize_rel_path(&rel), meta.file_type().is_symlink()));
        }
    }
    Ok(())
}

fn find_blocking_ancestor(
    root: &Path,
    dest_path: &Path,
) -> Result<Option<(PathBuf, fs::Metadata)>, MergeError> {
    let mut cur = dest_path.to_path_buf();
    while cur != root && cur.pop() {
        match fs::symlink_metadata(&cur) {
            Ok(m) => return Ok(Some((cur, m))),
            Err(e) if e.kind() == ErrorKind::NotADirectory => continue,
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
        let on_disk = join_rooted(&config.eroot, &norm);
        if on_disk.is_dir() || (!norm.contains('*') && !norm.contains('?') && !norm.contains('[')) {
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

fn normalize_rel_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(s) => {
                if let Some(t) = s.to_str() {
                    parts.push(t);
                }
            }
            Component::ParentDir => {
                parts.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn join_rooted(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}

fn strip_root_rel(root: &Path, abs: &Path) -> String {
    let rel = abs.strip_prefix(root).unwrap_or(abs).to_string_lossy();
    normalize_rel_path(&rel)
}
