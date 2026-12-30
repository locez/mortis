//! Streaming ustar/GNU/PAX tar reader, owner (`uid`/`gid`/`uname`/`gname`)
//! resolution, and containment-checked filesystem extractor.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
#[cfg(test)]
use std::time::{Duration, UNIX_EPOCH};

use mortis_store::sys::root_path::{normalize_lexical, resolve_in_root_rel};

use crate::MergeError;

use super::pax::{
    ExtractLimits, ExtractPolicy, TAR_BLOCK, TarReadBudget, XATTR_ENTRY_OVERHEAD, discard_exact,
    next_tar_entry, owner_entry_cost, xattr_entry_cost,
};
#[cfg(test)]
use super::pax::{MAX_EXT_HEADERS_PER_ENTRY, PaxState};
use super::{IO_BUF_CAP, IoCtx, arch};

/// Snapshot of `<root>/etc/{passwd,group}` stat metadata for detecting account
/// changes between parallel Phase 1 staging and Phase 2 commit (`M-07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EtcAccountsFingerprint {
    passwd: Option<(u64, u64, i64, i64, u64)>,
    group: Option<(u64, u64, i64, i64, u64)>,
}

/// Archive ownership metadata captured for entries with symbolic `uname`/`gname`
/// so Phase 2 commit can re-resolve and re-apply ownership if `/etc/{passwd,group}`
/// changed after Phase 1 extraction (`M-07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtractedOwnerEntry {
    pub(crate) rel_path: PathBuf,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) uname: Arc<str>,
    pub(crate) gname: Arc<str>,
    pub(crate) resolved_uid: u32,
    pub(crate) resolved_gid: u32,
}

pub(crate) fn etc_accounts_fingerprint(root: &Path) -> EtcAccountsFingerprint {
    let stat_key = |rel: &str| {
        let p = resolve_in_root_rel(root, rel, true).ok()?;
        let m = fs::metadata(&p).ok()?;
        Some((m.dev(), m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
    };
    EtcAccountsFingerprint {
        passwd: stat_key("/etc/passwd"),
        group: stat_key("/etc/group"),
    }
}

/// Re-resolves `uname`/`gname` against `<root>/etc/{passwd,group}` and
/// re-applies `lchown` (preserving SUID/SGID permission bits) on any staged
/// `image_dir` entry whose resolved `(uid, gid)` changed since Phase 1 (`M-07`).
pub(crate) fn reapply_image_ownership(
    root: &Path,
    image_dir: &Path,
    owners: &[ExtractedOwnerEntry],
) -> Result<Vec<(PathBuf, u32, u32)>, MergeError> {
    if owners.is_empty() {
        return Ok(Vec::new());
    }
    let table = OwnerTable::load_etc(root);
    let mut updated = Vec::new();
    for entry in owners {
        let (new_uid, new_gid) = table.resolve(entry.uid, entry.gid, &entry.uname, &entry.gname);
        if (new_uid, new_gid) == (entry.resolved_uid, entry.resolved_gid) {
            continue;
        }
        let path = image_dir.join(&entry.rel_path);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let mode = meta.mode() & 0o7777;
        crate::sys_unix::lchown_best_effort(&path, new_uid, new_gid)?;
        // Linux `lchown(2)` strips SUID/SGID on regular files; restore mode!
        if !meta.file_type().is_symlink() && (mode & 0o6000) != 0 {
            fs::set_permissions(&path, Permissions::from_mode(mode)).at(&path)?;
        }
        updated.push((entry.rel_path.clone(), new_uid, new_gid));
    }
    Ok(updated)
}

/// Cached `/etc/passwd` + `/etc/group` lookup matching Python `tarfile.chown`.
struct OwnerTable {
    users: BTreeMap<String, u32>,
    groups: BTreeMap<String, u32>,
}

impl OwnerTable {
    fn load_etc(root: &Path) -> Self {
        let passwd = resolve_in_root_rel(root, "/etc/passwd", true)
            .ok()
            .and_then(|p| fs::read_to_string(p).ok())
            .unwrap_or_default();
        let group = resolve_in_root_rel(root, "/etc/group", true)
            .ok()
            .and_then(|p| fs::read_to_string(p).ok())
            .unwrap_or_default();
        Self::parse(&passwd, &group)
    }

    fn parse(passwd: &str, group: &str) -> Self {
        Self {
            users: parse_colon_id_map(passwd),
            groups: parse_colon_id_map(group),
        }
    }

    fn resolve(&self, uid: u32, gid: u32, uname: &str, gname: &str) -> (u32, u32) {
        let u = (!uname.is_empty())
            .then(|| self.users.get(uname).copied())
            .flatten()
            .unwrap_or(uid);
        let g = (!gname.is_empty())
            .then(|| self.groups.get(gname).copied())
            .flatten()
            .unwrap_or(gid);
        (u, g)
    }
}

fn parse_colon_id_map(text: &str) -> BTreeMap<String, u32> {
    let mut out = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(':');
        if let (Some(name), Some(_), Some(id_s)) = (parts.next(), parts.next(), parts.next())
            && !name.is_empty()
            && let Ok(id) = id_s.parse::<u32>()
        {
            out.entry(name.to_owned()).or_insert(id);
        }
    }
    out
}

pub(super) type TarExtractOutput = (
    BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>,
    Vec<ExtractedOwnerEntry>,
);

pub(super) fn extract_tar_impl(
    reader: &mut dyn Read,
    dest_dir: &Path,
    strip_prefix: Option<&str>,
    root: &Path,
    policy: ExtractPolicy,
    collect_owners: bool,
) -> Result<TarExtractOutput, MergeError> {
    extract_tar_with_limits(
        reader,
        dest_dir,
        strip_prefix,
        root,
        policy,
        policy.default_limits(),
        collect_owners,
    )
}

fn extract_tar_with_limits(
    reader: &mut dyn Read,
    dest_dir: &Path,
    strip_prefix: Option<&str>,
    root: &Path,
    policy: ExtractPolicy,
    limits: ExtractLimits,
    collect_owners: bool,
) -> Result<TarExtractOutput, MergeError> {
    fs::create_dir_all(dest_dir).at(dest_dir)?;
    let real_root = fs::canonicalize(dest_dir).at(dest_dir)?;
    let owners = OwnerTable::load_etc(root);
    let mut br = BufReader::with_capacity(IO_BUF_CAP, reader);
    let mut copy_buf = vec![0u8; IO_BUF_CAP];
    let (mut global_pax, mut extracted, mut xattr_map) = (
        super::pax::PaxState::default(),
        BTreeSet::new(),
        BTreeMap::new(),
    );
    let mut owner_entries: Vec<ExtractedOwnerEntry> = Vec::new();
    let mut hardlink_parent: HashMap<PathBuf, PathBuf> = HashMap::new();
    let mut hardlink_groups: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    let mut verified_dirs: HashSet<PathBuf> = HashSet::new();
    let mut deferred_dirs: BTreeMap<PathBuf, (u32, u32, u32, SystemTime)> = BTreeMap::new();
    let mut entry_count = 0usize;
    let mut budget = TarReadBudget::from_policy(policy, limits);

    while let Some(entry) = next_tar_entry(&mut br, &mut global_pax, &mut budget)? {
        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(arch(format!(
                "tar archive exceeds entry limit ({})",
                limits.max_entries
            )));
        }
        let padded = entry
            .size
            .checked_next_multiple_of(TAR_BLOCK as u64)
            .ok_or_else(|| arch("tar size"))?;
        budget.charge_bytes(padded)?;
        let Some(rel) = sanitize_tar_path(&entry.path, strip_prefix)? else {
            if !matches!(entry.typeflag, b'5') {
                let kind = if policy == ExtractPolicy::MetadataOnly {
                    "metadata archive"
                } else {
                    "archive"
                };
                return Err(arch(format!(
                    "disallowed root entry type 0x{:02x} in {kind}: '{}'",
                    entry.typeflag, entry.path
                )));
            }
            discard_exact(&mut br, padded)?;
            continue;
        };
        if policy == ExtractPolicy::MetadataOnly && !matches!(entry.typeflag, b'0' | 0 | b'5') {
            return Err(arch(format!(
                "disallowed entry type 0x{:02x} in metadata archive: '{}'",
                entry.typeflag, entry.path
            )));
        }
        // Reject duplicate normalized member paths (Portage `gpkg.py:722`),
        // blocking symlink-swap overwrite attacks during extraction.
        if extracted.contains(&rel) {
            return Err(arch(format!("duplicate tar entry: '{}'", rel.display())));
        }
        let dest = dest_dir.join(&rel);
        let parent_safe_real =
            ensure_ancestors_contained(&real_root, dest_dir, &rel, &mut verified_dirs)?;
        if !matches!(entry.typeflag, b'0' | 0) {
            discard_exact(&mut br, padded)?;
        }
        let (uid, gid) = owners.resolve(entry.uid, entry.gid, &entry.uname, &entry.gname);
        match entry.typeflag {
            b'5' => {
                match fs::symlink_metadata(&dest) {
                    Ok(m) if m.file_type().is_dir() => {}
                    Ok(_) => return Err(arch("cannot overwrite non-dir with dir")),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&dest).at(&dest)?;
                    }
                    Err(source) => {
                        return Err(MergeError::Io { path: dest, source });
                    }
                }
                let canon = fs::canonicalize(&dest).at(&dest)?;
                let canon_rel = canon
                    .strip_prefix(&real_root)
                    .map_err(|_| arch("directory symlink escape"))?
                    .to_path_buf();
                if parent_safe_real {
                    verified_dirs.insert(rel.clone());
                }
                deferred_dirs.insert(canon_rel, (entry.mode, uid, gid, entry.mtime));
            }
            b'0' | 0 => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&dest)
                    .at(&dest)?;
                copy_exact(&mut br, &mut file, entry.size, &mut copy_buf, &dest, &rel)?;
                discard_exact(&mut br, padded - entry.size)?;
                crate::sys_unix::fchown_best_effort(&file, &dest, uid, gid)?;
                file.set_permissions(Permissions::from_mode(entry.mode))
                    .at(&dest)?;
                let _ = file.set_modified(entry.mtime);
                drop(file);
            }
            b'2' => {
                if entry.linkpath.is_empty() || entry.linkpath.contains(['\0', '\n', '\r']) {
                    return Err(arch("invalid symlink target"));
                }
                symlink(&*entry.linkpath, &dest).at(&dest)?;
                crate::sys_unix::lchown_best_effort(&dest, uid, gid)?;
                crate::sys_unix::set_mtime_nofollow(&dest, entry.mtime)?;
            }
            b'1' => {
                let link_rel = sanitize_tar_path(&entry.linkpath, strip_prefix)?
                    .filter(|p| extracted.contains(p))
                    .ok_or_else(|| arch("invalid or unseen hardlink target"))?;
                let src = dest_dir.join(&link_rel);
                ensure_ancestors_contained(&real_root, dest_dir, &link_rel, &mut verified_dirs)?;
                if fs::symlink_metadata(&src)
                    .at(&src)?
                    .file_type()
                    .is_symlink()
                {
                    let canon = fs::canonicalize(&src).map_err(|_| arch("hardlink escape"))?;
                    if !canon.starts_with(&real_root) {
                        return Err(arch("hardlink symlink escape"));
                    }
                    check_relocated_symlink(&real_root, dest_dir, &src, &dest)?;
                }
                fs::hard_link(&src, &dest).at(&dest)?;
                let root_member = resolve_hardlink_root(&link_rel, &hardlink_parent);
                hardlink_parent.insert(rel.clone(), root_member.clone());
                let members = hardlink_groups
                    .entry(root_member.clone())
                    .or_insert_with(|| vec![root_member]);
                members.push(rel.clone());
            }
            b'6' => {
                crate::sys_unix::mkfifo_path(&dest, 0o600)?;
                crate::sys_unix::lchown_best_effort(&dest, uid, gid)?;
                fs::set_permissions(&dest, Permissions::from_mode(entry.mode)).at(&dest)?;
                crate::sys_unix::set_mtime_nofollow(&dest, entry.mtime)?;
            }
            other => return Err(arch(format!("unsupported tar typeflag 0x{other:02x}"))),
        }
        if collect_owners
            && policy == ExtractPolicy::Full
            && entry.typeflag != b'1'
            && (!entry.uname.is_empty() || !entry.gname.is_empty())
        {
            let cost =
                owner_entry_cost(rel.as_os_str().len(), entry.uname.len(), entry.gname.len())?;
            budget.charge_owner_cost(cost)?;
            owner_entries.push(ExtractedOwnerEntry {
                rel_path: rel.clone(),
                uid: entry.uid,
                gid: entry.gid,
                uname: entry.uname,
                gname: entry.gname,
                resolved_uid: uid,
                resolved_gid: gid,
            });
        }
        if !entry.xattrs.is_empty() {
            xattr_map
                .entry(rel.clone())
                .or_insert_with(BTreeMap::new)
                .extend(entry.xattrs);
        }
        extracted.insert(rel);
    }
    // Drain remaining trailing zero blocks to true stream EOF (bounded by
    // `TarReadBudget`) so streaming decompressors (gzip/bzip2/xz/zstd) always
    // verify end-of-stream checksums/footers and reject truncated trailers or
    // trailing garbage even when an archive exceeds `IO_BUF_CAP` (128 KiB).
    loop {
        match br.read(&mut copy_buf) {
            Ok(0) => break,
            Ok(n) => budget.charge_bytes(n as u64)?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(arch(format!("tar trailer: {e}"))),
        }
    }
    // Record `b'1'` hardlink siblings in `owner_entries` using the primary's
    // owner metadata so Phase 2 `reapply_image_ownership` still re-resolves
    // surviving aliases if `INSTALL_MASK` deleted the primary (`M-12`).
    if collect_owners && policy == ExtractPolicy::Full && !hardlink_groups.is_empty() {
        let primary_by_path: HashMap<PathBuf, usize> = owner_entries
            .iter()
            .enumerate()
            .map(|(idx, e)| (e.rel_path.clone(), idx))
            .collect();
        for (root_member, members) in &hardlink_groups {
            if let Some(&idx) = primary_by_path.get(root_member) {
                let primary = owner_entries[idx].clone();
                for member in members {
                    if member != root_member {
                        let cost = owner_entry_cost(
                            member.as_os_str().len(),
                            primary.uname.len(),
                            primary.gname.len(),
                        )?;
                        budget.charge_owner_cost(cost)?;
                        let mut sibling = primary.clone();
                        sibling.rel_path = member.clone();
                        owner_entries.push(sibling);
                    }
                }
            }
        }
    }
    // Propagate `SCHILY.xattr.*` across every member of each hardlink group so
    // aliases sorting alphabetically before the primary entry retain xattrs
    // (e.g. `security.capability`), strictly bounded by `max_xattr_bytes` (`M-03`).
    for members in hardlink_groups.values() {
        let mut combined_refs: BTreeMap<&str, &[u8]> = BTreeMap::new();
        for member in members {
            if let Some(attrs) = xattr_map.get(member) {
                for (k, v) in attrs {
                    combined_refs
                        .entry(k.as_str())
                        .or_insert_with(|| v.as_slice());
                }
            }
        }
        if combined_refs.is_empty() {
            continue;
        }
        let combined_cost = combined_refs.iter().try_fold(0usize, |acc, (k, v)| {
            let cost = xattr_entry_cost(k.len(), v.len())?;
            acc.checked_add(cost)
                .ok_or_else(|| arch("tar xattr size overflow"))
        })?;
        for member in members {
            let existing_cost: usize = xattr_map
                .get(member)
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| k.len() + v.len() + XATTR_ENTRY_OVERHEAD)
                        .sum()
                })
                .unwrap_or(0);
            let delta = combined_cost.saturating_sub(existing_cost);
            if delta > 0 {
                budget.charge_xattr_cost(delta)?;
            }
        }
        let combined: BTreeMap<String, Vec<u8>> = combined_refs
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_vec()))
            .collect();
        for member in members {
            xattr_map.insert(member.clone(), combined.clone());
        }
    }
    let mut deferred: Vec<_> = deferred_dirs.into_iter().collect();
    deferred.sort_by_key(|(canon_rel, _)| Reverse(canon_rel.components().count()));
    for (canon_rel, (mode, uid, gid, mtime)) in deferred {
        let dir_file = crate::sys_unix::open_dir_confined_nofollow(&real_root, &canon_rel)?;
        let display_path = real_root.join(&canon_rel);
        let _ = dir_file.set_modified(mtime);
        crate::sys_unix::fchown_best_effort(&dir_file, &display_path, uid, gid)?;
        dir_file
            .set_permissions(Permissions::from_mode(mode))
            .at(&display_path)?;
    }
    Ok((xattr_map, owner_entries))
}

/// Verifies a hardlinked symlink's target does not escape `real_root` when
/// relocated to `dest` (matching Portage `gpkg.py:692-700`).
fn check_relocated_symlink(
    real_root: &Path,
    dest_dir: &Path,
    src: &Path,
    dest: &Path,
) -> Result<(), MergeError> {
    let target = fs::read_link(src).at(src)?;
    let dest_parent = dest.parent().unwrap_or(dest_dir);
    let canon_parent = fs::canonicalize(dest_parent).map_err(|_| arch("hardlink escape"))?;
    if !canon_parent.starts_with(real_root) {
        return Err(arch("hardlink symlink escape"));
    }
    let relocated = if target.is_absolute() {
        target
    } else {
        canon_parent.join(&target)
    };
    let norm = normalize_lexical(&relocated);
    let rel_norm = norm
        .strip_prefix(real_root)
        .map_err(|_| arch("hardlink relocated symlink escape"))?;
    // Walk component-by-component from `real_root` so dangling or cyclic
    // symlinks inside `real_root` fail closed instead of being skipped.
    let mut cur = real_root.to_path_buf();
    for comp in rel_norm.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let canon = fs::canonicalize(&cur)
                    .map_err(|_| arch("hardlink relocated symlink escape"))?;
                if !canon.starts_with(real_root) {
                    return Err(arch("hardlink relocated symlink escape"));
                }
                cur = canon;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(_) => return Err(arch("hardlink relocated symlink escape")),
        }
    }
    if !cur.starts_with(real_root) {
        return Err(arch("hardlink relocated symlink escape"));
    }
    Ok(())
}

fn resolve_hardlink_root(rel: &Path, parents: &HashMap<PathBuf, PathBuf>) -> PathBuf {
    let mut cur = rel;
    for _ in 0..64 {
        match parents.get(cur) {
            Some(next) if next != cur => cur = next,
            _ => break,
        }
    }
    cur.to_path_buf()
}

fn copy_exact(
    reader: &mut dyn Read,
    file: &mut File,
    mut rem: u64,
    buf: &mut [u8],
    dest: &Path,
    rel: &Path,
) -> Result<(), MergeError> {
    while rem > 0 {
        let want = rem.min(buf.len() as u64) as usize;
        let n = match reader.read(&mut buf[..want]) {
            Ok(0) => return Err(arch(format!("truncated tar entry '{}'", rel.display()))),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(arch(format!("tar payload: {e}"))),
        };
        file.write_all(&buf[..n]).at(dest)?;
        rem -= n as u64;
    }
    Ok(())
}

fn sanitize_tar_path(raw: &str, strip_prefix: Option<&str>) -> Result<Option<PathBuf>, MergeError> {
    if raw.contains(['\0', '\n', '\r']) || raw.starts_with('/') {
        return Err(arch(format!("invalid tar path: '{raw}'")));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if seg == ".." {
            return Err(arch(format!("path traversal in tar entry: '{raw}'")));
        }
        parts.push(seg);
    }
    if strip_prefix.is_some_and(|p| parts.first() == Some(&p)) {
        parts.remove(0);
    }
    Ok((!parts.is_empty()).then(|| parts.into_iter().collect()))
}

/// Verifies every ancestor component of `rel` stays inside `real_root` and
/// ensures the parent directory exists on disk. Returns `true` iff every
/// ancestor was a real directory (not a symlink), allowing safe caching.
fn ensure_ancestors_contained(
    real_root: &Path,
    dest: &Path,
    rel: &Path,
    verified_dirs: &mut HashSet<PathBuf>,
) -> Result<bool, MergeError> {
    let Some(parent_rel) = rel.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(true);
    };
    if verified_dirs.contains(parent_rel) {
        return Ok(true);
    }
    let (mut cur_abs, mut cur_rel, mut all_real) = (dest.to_path_buf(), PathBuf::new(), true);
    for comp in parent_rel.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur_abs.push(seg);
        cur_rel.push(seg);
        if all_real && verified_dirs.contains(&cur_rel) {
            continue;
        }
        match fs::symlink_metadata(&cur_abs) {
            Ok(meta) if meta.file_type().is_dir() => {
                if all_real {
                    verified_dirs.insert(cur_rel.clone());
                }
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                all_real = false;
                let canon = fs::canonicalize(&cur_abs).map_err(|_| arch("dangling symlink"))?;
                if !canon.starts_with(real_root) {
                    return Err(arch("symlink escape in tar parent path"));
                }
            }
            Ok(_) => return Err(arch("non-directory ancestor in tar path")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur_abs).at(&cur_abs)?;
                if all_real {
                    verified_dirs.insert(cur_rel.clone());
                }
            }
            Err(e) => {
                return Err(MergeError::Io {
                    path: cur_abs,
                    source: e,
                });
            }
        }
    }
    Ok(all_real)
}

#[cfg(test)]
#[path = "tar_tests.rs"]
mod tests;
