//! Pre-merge validation, mount writability / `merge-sync` helpers, VDB slot
//! discovery, and `RESTRICT` / `INSTALL_MASK` evaluation shared by
//! [`crate::prepare`] and [`crate::transaction`].

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use mortis_pms::Cpv;
use mortis_store::sys::root_path::{
    normalize_lexical, normalize_rel_path, resolve_in_root_path, resolve_in_root_rel,
};
use mortis_store::vdb::read_vdb_field;

use crate::collision::CollisionItem;
use crate::preserved::read_vdb_contents;
use crate::transaction::io_err;
use crate::vdb_write::ContentsEntry;
use crate::{MergeConfig, MergeError};

/// Scans `${D}` filenames and symlink targets for forbidden `\n`/`\r`/`\0`
/// (`vartree.py:4626-4641`, `FS-12`) AND non-UTF-8 bytes (`M-11`) before
/// mutating `/`, failing closed rather than collapsing distinct filenames via
/// lossy UTF-8 decoding.
pub(crate) fn validate_image_paths(image_dir: &Path) -> Result<(), MergeError> {
    fn walk(root: &Path, dir: &Path) -> Result<(), MergeError> {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io_err(dir, e)),
        };
        for ent in rd.flatten() {
            let path = ent.path();
            let name = ent.file_name();
            if name
                .as_encoded_bytes()
                .iter()
                .any(|&b| matches!(b, b'\n' | b'\r' | 0))
            {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                return Err(MergeError::Vdb(format!(
                    "image path contains forbidden line ending or NUL: {:?}",
                    rel.display()
                )));
            }
            if name.to_str().is_none() {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                return Err(MergeError::InvalidInput(format!(
                    "image path contains non-UTF-8 bytes: {:?}",
                    rel
                )));
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                let target = fs::read_link(&path).map_err(|e| io_err(&path, e))?;
                if target
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .any(|&b| matches!(b, b'\n' | b'\r' | 0))
                {
                    let rel = path.strip_prefix(root).unwrap_or(&path);
                    return Err(MergeError::Vdb(format!(
                        "symlink target for {:?} contains forbidden line ending or NUL",
                        rel.display()
                    )));
                }
                if target.as_os_str().to_str().is_none() {
                    let rel = path.strip_prefix(root).unwrap_or(&path);
                    return Err(MergeError::InvalidInput(format!(
                        "symlink target for {:?} contains non-UTF-8 bytes",
                        rel
                    )));
                }
            } else if ft.is_dir() {
                walk(root, &path)?;
            } else if !ft.is_file()
                && !ft.is_fifo()
                && !ft.is_char_device()
                && !ft.is_block_device()
            {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                return Err(MergeError::InvalidInput(format!(
                    "unsupported special file type in install image: /{}",
                    rel.display()
                )));
            }
        }
        Ok(())
    }
    walk(image_dir, image_dir)
}

pub(crate) fn image_has_any_non_dir(dir: &Path) -> Result<bool, MergeError> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_err(dir, e)),
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !m.file_type().is_dir() || image_has_any_non_dir(&p)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Checks target directories for read-only mounts BEFORE mutating `/`
/// (`FS-19`) using `statvfs(2)` (`ST_RDONLY`).
///
/// Querying `statvfs(dir)` directly checks each directory's exact kernel
/// `vfsmount` + superblock read-only flags, accurately catching both RO
/// superblocks and RO directory bind mounts while avoiding false `EROFS`
/// triggered by container/bwrap single-file RO bind mounts sharing `/` `st_dev`
/// or RW submounts nested beneath an RO parent.
pub(crate) fn check_target_mounts_writable(
    config: &MergeConfig,
    image_dir: &Path,
) -> Result<(), MergeError> {
    let root_norm = normalize_lexical(&config.root);
    let mut dirs = vec![
        deepest_existing_dir_in_root(&root_norm, &config.vdb_dir),
        deepest_existing_dir_in_root(&root_norm, &root_norm),
    ];
    collect_target_existing_dirs(&root_norm, image_dir, image_dir, &mut dirs);
    check_dirs_writable(dirs)
}

/// Checks every mount touched by `contents` (plus `vdb_dir` and `root`) for
/// read-only filesystems BEFORE unmerging or mutating `/` (`M-05`).
pub(crate) fn check_contents_mounts_writable<'a>(
    config: &MergeConfig,
    contents: impl IntoIterator<Item = &'a ContentsEntry>,
) -> Result<(), MergeError> {
    check_dirs_writable(collect_sync_target_dirs(config, contents))
}

fn check_dirs_writable(dirs: Vec<PathBuf>) -> Result<(), MergeError> {
    let mut seen = HashSet::new();
    for dir in dirs {
        if seen.insert(dir.clone()) && is_dir_readonly_mount(&dir) {
            return Err(MergeError::Io {
                path: dir,
                source: io::Error::from_raw_os_error(libc::EROFS),
            });
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
fn is_dir_readonly_mount(dir: &Path) -> bool {
    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `libc::statvfs` is a plain C struct; `c_path` is a valid
    // NUL-terminated path passed to `statvfs(3)`.
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) } != 0 {
        return false;
    }
    (vfs.f_flag & libc::ST_RDONLY) != 0
}

struct MountInfoEntry {
    path: PathBuf,
    raw_mp: String,
    mount_ro: bool,
    super_ro: bool,
}

fn unescape_mountinfo_path(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn best_mount_for_dir<'a>(mounts: &'a [MountInfoEntry], dir: &Path) -> Option<&'a MountInfoEntry> {
    let mut best: Option<(usize, &'a MountInfoEntry)> = None;
    for entry in mounts {
        if dir == entry.path || dir.starts_with(&entry.path) {
            let depth = entry.path.components().count();
            // On ties (stacked mounts on the same mount point), later mountinfo
            // entries shadow earlier ones, so use `>=`.
            if best.is_none_or(|(best_depth, _)| depth >= best_depth) {
                best = Some((depth, entry));
            }
        }
    }
    best.map(|(_, entry)| entry)
}

/// Parses Linux `/proc/self/mountinfo` text and returns sorted read-only mount
/// points affecting any directory in `dirs`.
///
/// Uses longest-prefix path matching (honoring stacked mounts and RW submounts
/// beneath RO parents) so per-mount RO bind mounts (`attr1 == "ro"`,
/// `attr2 == "rw"`) only match paths under that bind mount and never poison
/// unrelated directories sharing the same `st_dev` (e.g. container/bwrap
/// single-file RO bind mounts like `/etc/resolv.conf`). Falls back to `st_dev`
/// matching strictly for superblock-level RO mounts (`attr2 == "ro"`).
pub fn find_ro_mounts_from_mountinfo(mountinfo: &str, dirs: &[PathBuf]) -> Vec<String> {
    let mut mounts: Vec<MountInfoEntry> = Vec::new();
    let mut super_ro_devs: HashMap<u64, String> = HashMap::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut lfields = left.split(' ');
        let (Some(mount_point_raw), Some(attr1)) = (lfields.nth(4), lfields.next()) else {
            continue;
        };
        let rfields: Vec<&str> = right.split(' ').collect();
        let mount_ro = attr1.split(',').any(|o| o == "ro");
        let super_ro = rfields
            .get(2)
            .is_some_and(|a| a.split(',').any(|o| o == "ro"));
        let mp_unescaped = unescape_mountinfo_path(mount_point_raw);
        let mp_norm = normalize_lexical(Path::new(&mp_unescaped));
        if super_ro && let Ok(st) = fs::metadata(&mp_norm) {
            super_ro_devs.insert(st.dev(), mp_unescaped.clone());
        }
        mounts.push(MountInfoEntry {
            path: mp_norm,
            raw_mp: mp_unescaped,
            mount_ro,
            super_ro,
        });
    }
    if mounts.is_empty() {
        return Vec::new();
    }
    let mut hit: Vec<String> = Vec::new();
    for dir in dirs {
        let dir_lex = normalize_lexical(dir);
        let dir_canon = fs::canonicalize(dir).unwrap_or_else(|_| dir_lex.clone());
        let matched = best_mount_for_dir(&mounts, &dir_canon)
            .or_else(|| (dir_lex != dir_canon).then(|| best_mount_for_dir(&mounts, &dir_lex))?);
        if let Some(entry) = matched {
            if entry.mount_ro || entry.super_ro {
                hit.push(entry.raw_mp.clone());
            }
        } else if !super_ro_devs.is_empty()
            && let Ok(st) = fs::metadata(dir)
            && let Some(mp) = super_ro_devs.get(&st.dev())
        {
            hit.push(mp.clone());
        }
    }
    hit.sort();
    hit.dedup();
    hit
}

fn deepest_existing_dir(path: &Path) -> PathBuf {
    for anc in path.ancestors() {
        if !anc.as_os_str().is_empty() && anc.is_dir() {
            return anc.to_path_buf();
        }
    }
    PathBuf::from("/")
}

/// Walks ancestors strictly inside `root_norm` using `symlink_metadata` +
/// `resolve_in_root_path(root_norm, anc, true)` so absolute symlinks inside
/// `ROOT != /` (e.g. `/mnt/target/lib64 -> /usr/lib64`) never escape onto host
/// `/` during read-only mount preflight or `merge-sync` (`M-05`).
fn deepest_existing_dir_in_root(root_norm: &Path, path: &Path) -> PathBuf {
    let path_norm = normalize_lexical(path);
    if !path_norm.starts_with(root_norm) {
        return deepest_existing_dir(&path_norm);
    }
    let resolved = resolve_in_root_path(root_norm, &path_norm, true).unwrap_or(path_norm);
    for anc in resolved.ancestors() {
        if !anc.starts_with(root_norm) {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(m) if m.file_type().is_dir() => return anc.to_path_buf(),
            Ok(m) if m.file_type().is_symlink() => {
                if let Ok(target) = resolve_in_root_path(root_norm, anc, true)
                    && fs::symlink_metadata(&target).is_ok_and(|tm| tm.file_type().is_dir())
                {
                    return target;
                }
            }
            _ => {}
        }
    }
    deepest_existing_dir(root_norm)
}

fn collect_target_existing_dirs(
    root_norm: &Path,
    image_root: &Path,
    cur: &Path,
    out: &mut Vec<PathBuf>,
) {
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_dir() {
            let rel = p.strip_prefix(image_root).unwrap_or(&p).to_string_lossy();
            if let Ok(dest) = resolve_in_root_rel(root_norm, &normalize_rel_path(&rel), true) {
                out.push(deepest_existing_dir_in_root(root_norm, &dest));
            }
            collect_target_existing_dirs(root_norm, image_root, &p, out);
        }
    }
}

pub(crate) fn collect_sync_target_dirs<'a>(
    config: &MergeConfig,
    contents: impl IntoIterator<Item = &'a ContentsEntry>,
) -> Vec<PathBuf> {
    let root_norm = normalize_lexical(&config.root);
    let mut dirs = vec![
        deepest_existing_dir_in_root(&root_norm, &config.vdb_dir),
        deepest_existing_dir_in_root(&root_norm, &root_norm),
    ];
    for entry in contents {
        let follow_final = matches!(entry, ContentsEntry::Dir { .. });
        if let Ok(live) = resolve_in_root_rel(&root_norm, entry.path(), follow_final) {
            let target = if follow_final {
                live.as_path()
            } else {
                live.parent().unwrap_or(&root_norm)
            };
            dirs.push(deepest_existing_dir_in_root(&root_norm, target));
        }
    }
    dirs
}

/// Calls Linux `syncfs(2)` once per unique filesystem device (`st_dev`) touched
/// by the merge/unmerge transaction (`FEATURES=merge-sync`, `vartree.py:6051`).
#[allow(unsafe_code)]
pub(crate) fn sync_touched_mounts<'a>(
    config: &MergeConfig,
    contents: impl IntoIterator<Item = &'a ContentsEntry>,
) {
    let mut by_dev: HashMap<u64, PathBuf> = HashMap::new();
    for cand in collect_sync_target_dirs(config, contents) {
        if let Ok(st) = fs::metadata(&cand) {
            by_dev.entry(st.dev()).or_insert(cand);
        }
    }
    for dir in by_dev.into_values() {
        if let Ok(f) = File::open(&dir) {
            // SAFETY: `f.as_raw_fd()` is a valid open directory fd for `syncfs(2)`.
            let _ = unsafe { libc::syncfs(f.as_raw_fd()) };
        }
    }
}

pub(crate) struct InstalledInstance {
    pub(crate) cpv: String,
    pub(crate) parsed: Cpv,
    pub(crate) vdb_dir: PathBuf,
    pub(crate) counter: u64,
    pub(crate) defined_phases: Vec<String>,
    pub(crate) contents: Vec<ContentsEntry>,
}

pub(crate) fn read_counter(dir: &Path) -> u64 {
    read_vdb_field(dir, "COUNTER")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

pub(crate) fn find_slot_instances(
    vdb_dir: &Path,
    new_cpv: &Cpv,
    new_slot: &str,
    exclude_cpv: Option<&str>,
    extra_replacing: &[String],
) -> Result<Vec<InstalledInstance>, MergeError> {
    let cat_dir = vdb_dir.join(&new_cpv.category);
    let target_slot = base_slot(new_slot);
    let new_cpv_str = new_cpv.to_string();
    let extra_set: HashSet<&str> = extra_replacing.iter().map(String::as_str).collect();
    let mut seen_cpvs: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    match fs::read_dir(&cat_dir) {
        Ok(rd) => {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.')
                    || name.starts_with("-MERGING-")
                    || !entry.file_type().is_ok_and(|t| t.is_dir())
                {
                    continue;
                }
                let cpv_str = format!("{}/{name}", new_cpv.category);
                if exclude_cpv == Some(cpv_str.as_str()) {
                    continue;
                }
                let Ok(parsed) = cpv_str.parse::<Cpv>() else {
                    continue;
                };
                if parsed.package != new_cpv.package {
                    continue;
                }
                let dir = entry.path();
                let slot = read_vdb_field(&dir, "SLOT").unwrap_or_else(|| "0".to_owned());
                // Match Portage `vartree.py:4463-4467`: always include matching same-CPV
                // regardless of stale on-disk SLOT (multislot / unapplied `slotmove`),
                // plus any explicitly supplied post-`slotmove` replacing CPVs (`FS-11`).
                let slot_matches = base_slot(&slot) == target_slot
                    || cpv_str == new_cpv_str
                    || extra_set.contains(cpv_str.as_str());
                if !slot_matches {
                    continue;
                }
                seen_cpvs.insert(cpv_str.clone());
                out.push(InstalledInstance {
                    cpv: cpv_str,
                    parsed,
                    counter: read_counter(&dir),
                    defined_phases: resolve_defined_phases(&dir, &[]),
                    contents: read_vdb_contents(&dir)?,
                    vdb_dir: dir,
                });
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&cat_dir, e)),
    }
    // Also honor explicitly supplied replacing CPVs across `move` renames
    // whose on-disk VDB `(category, package)` differs from `new_cpv` (`FS-11`).
    for extra_cpv in extra_replacing {
        if exclude_cpv == Some(extra_cpv.as_str()) || !seen_cpvs.insert(extra_cpv.clone()) {
            continue;
        }
        let Ok(parsed) = extra_cpv.parse::<Cpv>() else {
            continue;
        };
        let dir = vdb_dir.join(&parsed.category).join(parsed.pf());
        if !dir.is_dir() {
            continue;
        }
        out.push(InstalledInstance {
            cpv: extra_cpv.clone(),
            parsed,
            counter: read_counter(&dir),
            defined_phases: resolve_defined_phases(&dir, &[]),
            contents: read_vdb_contents(&dir)?,
            vdb_dir: dir,
        });
    }
    out.sort_by_key(|inst| inst.counter);
    Ok(out)
}

pub(crate) fn collect_replacing_versions(replacing: &[InstalledInstance]) -> Vec<String> {
    let mut vers: Vec<String> = replacing
        .iter()
        .map(|r| r.parsed.version.to_string())
        .collect();
    vers.sort();
    vers.dedup();
    vers
}

/// Enforces `PORTAGE_PACKAGE_EMPTY_ABORT=1` (`vartree.py:4645-4692`, `FS-19`).
pub(crate) fn check_empty_package_abort(
    config: &MergeConfig,
    new_cpv: &str,
    image_dir: &Path,
    replacing: &[InstalledInstance],
) -> Result<(), MergeError> {
    if !config.features.package_empty_abort || replacing.is_empty() {
        return Ok(());
    }
    if image_has_any_non_dir(image_dir)? {
        return Ok(());
    }
    if let Some(old) = replacing.iter().find(|r| !r.contents.is_empty()) {
        return Err(MergeError::InvalidInput(format!(
            "PORTAGE_PACKAGE_EMPTY_ABORT: '{new_cpv}' installs no files, but currently installed '{}' has {} entries",
            old.cpv,
            old.contents.len()
        )));
    }
    Ok(())
}

pub(crate) fn abort_on_collisions(collisions: &[CollisionItem]) -> Result<(), MergeError> {
    if collisions.is_empty() {
        return Ok(());
    }
    let paths: Vec<PathBuf> = collisions.iter().map(|c| c.path.clone()).collect();
    let message = collisions
        .iter()
        .take(5)
        .map(|c| match &c.owner_cpv {
            Some(owner) => format!("{} (owned by {owner})", c.path.display()),
            None => c.path.display().to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ");
    Err(MergeError::Collision { paths, message })
}

pub(crate) fn existing_soft_blockers(vdb_dir: &Path, blockers: &[String]) -> Vec<String> {
    let mut live = Vec::new();
    for cpv_str in blockers {
        if let Ok(parsed) = cpv_str.parse::<Cpv>()
            && vdb_dir.join(&parsed.category).join(parsed.pf()).is_dir()
        {
            live.push(cpv_str.clone());
        }
    }
    live.sort();
    live.dedup();
    live
}

pub(crate) fn effective_install_mask(config: &MergeConfig, eprefix: &str) -> Vec<String> {
    let mut patterns = config.install_mask.clone();
    for (enabled, sub) in [
        (config.features.noman, "man"),
        (config.features.noinfo, "info"),
        (config.features.nodoc, "doc"),
    ] {
        if !enabled {
            continue;
        }
        let plain = format!("/usr/share/{sub}");
        let prefixed = if eprefix.is_empty() {
            plain.clone()
        } else {
            format!("/{eprefix}{plain}")
        };
        if !patterns.iter().any(|p| p == &prefixed || p == &plain) {
            patterns.push(prefixed);
        }
    }
    patterns
}

pub(crate) fn ensure_required_meta(
    meta_dir: &Path,
    cpv: &Cpv,
    slot: &str,
) -> Result<(), MergeError> {
    let pf = cpv.pf();
    let defaults = [
        ("CATEGORY", cpv.category.as_str()),
        ("PF", pf.as_str()),
        ("SLOT", if slot.is_empty() { "0" } else { slot }),
        ("EAPI", "0"),
    ];
    for (file, val) in defaults {
        let p = meta_dir.join(file);
        if !p.is_file() {
            fs::write(&p, format!("{val}\n")).map_err(|e| io_err(&p, e))?;
        }
    }
    Ok(())
}

pub(crate) fn resolve_defined_phases(meta_dir: &Path, hint: &[String]) -> Vec<String> {
    if let Some(raw) = read_vdb_field(meta_dir, "DEFINED_PHASES") {
        let parsed: Vec<String> = raw
            .split_whitespace()
            .filter(|s| *s != "-")
            .map(str::to_owned)
            .collect();
        if !parsed.is_empty() || raw == "-" {
            return parsed;
        }
    }
    hint.iter().filter(|s| *s != "-").cloned().collect()
}

pub(crate) fn has_phase(phases: &[String], target: &str) -> bool {
    phases.iter().any(|p| p == target)
}

pub(crate) fn find_ebuild_in(dir: &Path, pf: &str) -> Option<PathBuf> {
    let p = dir.join(format!("{pf}.ebuild"));
    p.is_file().then_some(p)
}

pub(crate) fn base_slot(slot: &str) -> &str {
    slot.split('/').next().unwrap_or(slot).trim()
}

pub(crate) fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Returns `true` when `meta_dir/RESTRICT` contains an active `preserve-libs`
/// token (evaluating any USE conditionals against `meta_dir/USE`, matching
/// Portage `vartree.py:2575-2579, 4471-4495`).
pub(crate) fn has_restrict_preserve_libs(meta_dir: &Path) -> bool {
    let Some(raw) = read_vdb_field(meta_dir, "RESTRICT") else {
        return false;
    };
    let enabled: HashSet<String> = read_vdb_field(meta_dir, "USE")
        .map(|u| u.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    if let Ok(expr) = mortis_pms::parse_license(&raw) {
        return dep_expr_has_token(&expr, &enabled, "preserve-libs");
    }
    raw.split_whitespace().any(|t| t == "preserve-libs")
}

fn dep_expr_has_token(
    expr: &mortis_pms::DepExpr<String>,
    enabled: &HashSet<String>,
    needle: &str,
) -> bool {
    match expr {
        mortis_pms::DepExpr::Item(tok) => tok == needle,
        mortis_pms::DepExpr::AllOf(v) | mortis_pms::DepExpr::AnyOf(v) => {
            v.iter().any(|e| dep_expr_has_token(e, enabled, needle))
        }
        mortis_pms::DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            (enabled.contains(flag) != *negated)
                && body.iter().any(|e| dep_expr_has_token(e, enabled, needle))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_sync_target_dirs_unions_new_and_unmerged_replaced_paths() {
        let base = std::env::temp_dir().join(format!("mortis-syncdirs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let boot = root.join("boot");
        let usr_bin = root.join("usr/bin");
        fs::create_dir_all(&boot).unwrap();
        fs::create_dir_all(&usr_bin).unwrap();
        fs::create_dir_all(root.join("var/db/pkg")).unwrap();

        let cfg = MergeConfig {
            root: root.clone(),
            eroot: root.clone(),
            config_root: root.clone(),
            vdb_dir: root.join("var/db/pkg"),
            tmpdir: base.join("tmp"),
            config_protect: Vec::new(),
            config_protect_mask: Vec::new(),
            collision_ignore: Vec::new(),
            xattr_exclude: Vec::new(),
            install_mask: Vec::new(),
            has_user_bashrc: false,
            features: crate::MergeFeatures::default(),
        };
        let new_entries = [ContentsEntry::Obj {
            path: "/usr/bin/tool".into(),
            md5: "0".repeat(32),
            mtime_sec: 1,
        }];
        let old_entries = [ContentsEntry::Obj {
            path: "/boot/old-vmlinuz".into(),
            md5: "0".repeat(32),
            mtime_sec: 1,
        }];
        let dirs = collect_sync_target_dirs(&cfg, new_entries.iter().chain(old_entries.iter()));
        assert!(dirs.contains(&usr_bin), "missing new dir: {dirs:?}");
        assert!(
            dirs.contains(&boot),
            "missing replaced unmerged /boot mount dir: {dirs:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn m05_ro_preflight_stays_confined_to_root_and_m12_rejects_unix_socket() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let base =
            std::env::temp_dir().join(format!("mortis-preflight-m05-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let img = base.join("img");
        fs::create_dir_all(root.join("usr")).unwrap();
        fs::create_dir_all(root.join("var/db/pkg")).unwrap();
        // Absolute symlink inside ROOT != / pointing to `/usr/lib64` (does not exist inside root).
        symlink("/usr/lib64", root.join("lib64")).unwrap();
        fs::create_dir_all(img.join("lib64")).unwrap();
        fs::write(img.join("lib64/libdemo.so"), b"x").unwrap();

        let root_norm = normalize_lexical(&root);
        let mut target_dirs = vec![
            deepest_existing_dir_in_root(&root_norm, &root.join("var/db/pkg")),
            deepest_existing_dir_in_root(&root_norm, &root_norm),
        ];
        collect_target_existing_dirs(&root_norm, &img, &img, &mut target_dirs);
        assert!(
            target_dirs.iter().all(|d| d.starts_with(&root_norm)),
            "preflight dirs must never escape ROOT onto host /: {target_dirs:?}"
        );
        assert!(target_dirs.contains(&root_norm));
        assert!(target_dirs.contains(&root_norm.join("usr")));

        let cfg = MergeConfig {
            root: root.clone(),
            eroot: root.clone(),
            config_root: root.clone(),
            vdb_dir: root.join("var/db/pkg"),
            tmpdir: base.join("tmp"),
            config_protect: Vec::new(),
            config_protect_mask: Vec::new(),
            collision_ignore: Vec::new(),
            xattr_exclude: Vec::new(),
            install_mask: Vec::new(),
            has_user_bashrc: false,
            features: crate::MergeFeatures::default(),
        };
        let contents = [
            ContentsEntry::Dir {
                path: "/lib64".into(),
            },
            ContentsEntry::Obj {
                path: "/lib64/libdemo.so".into(),
                md5: "0".repeat(32),
                mtime_sec: 1,
            },
        ];
        let sync_dirs = collect_sync_target_dirs(&cfg, &contents);
        assert!(
            sync_dirs.iter().all(|d| d.starts_with(&root_norm)),
            "sync/unmerge mount dirs must never escape ROOT: {sync_dirs:?}"
        );
        assert!(sync_dirs.contains(&root_norm));
        assert!(sync_dirs.contains(&root_norm.join("usr")));

        // M-12: `validate_image_paths` rejects S_IFSOCK before any `/` mutation.
        let sock_dir = img.join("run");
        fs::create_dir_all(&sock_dir).unwrap();
        let _sock = UnixListener::bind(sock_dir.join("bad.sock")).unwrap();
        let err = validate_image_paths(&img).unwrap_err();
        assert!(
            matches!(err, MergeError::InvalidInput(ref m) if m.contains("unsupported special file type")),
            "expected unsupported special file error, got {err:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
