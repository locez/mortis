//! Streaming ustar/GNU/PAX tar reader, owner (`uid`/`gid`/`uname`/`gname`)
//! resolution, and containment-checked filesystem extractor.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::MergeError;
use crate::root_path::{normalize_lexical, resolve_in_root_rel};

use super::{IO_BUF_CAP, IoCtx, arch};

const TAR_BLOCK: usize = 512;
const MAX_CONTROL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EXT_HEADERS_PER_ENTRY: usize = 64;

/// Upper bounds protecting extraction against tar/decompression bombs (`S-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ExtractLimits {
    pub(super) max_entries: usize,
    pub(super) max_total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExtractPolicy {
    Full,
    MetadataOnly,
}

impl ExtractPolicy {
    pub(super) fn default_limits(self) -> ExtractLimits {
        match self {
            // Generous ceiling over largest Gentoo packages (~300k entries / ~15 GiB).
            Self::Full => ExtractLimits {
                max_entries: 1_000_000,
                max_total_bytes: 32 * 1024 * 1024 * 1024,
            },
            // `metadata.tar` holds ~30-100 small VDB files.
            Self::MetadataOnly => ExtractLimits {
                max_entries: 4_096,
                max_total_bytes: 128 * 1024 * 1024,
            },
        }
    }
}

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
    pub(crate) uname: String,
    pub(crate) gname: String,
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

#[derive(Default)]
pub(super) struct PaxState {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
    mtime: Option<SystemTime>,
    uid: Option<u32>,
    gid: Option<u32>,
    uname: Option<String>,
    gname: Option<String>,
    xattrs: BTreeMap<String, Vec<u8>>,
}

impl PaxState {
    fn is_empty(&self) -> bool {
        self.path.is_none()
            && self.linkpath.is_none()
            && self.size.is_none()
            && self.mtime.is_none()
            && self.uid.is_none()
            && self.gid.is_none()
            && self.uname.is_none()
            && self.gname.is_none()
            && self.xattrs.is_empty()
    }
}

pub(super) struct TarEntryMeta {
    pub(super) typeflag: u8,
    pub(super) path: String,
    pub(super) linkpath: String,
    pub(super) size: u64,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) uname: String,
    pub(super) gname: String,
    pub(super) mtime: SystemTime,
    pub(super) xattrs: BTreeMap<String, Vec<u8>>,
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

pub(super) fn next_tar_entry(
    reader: &mut dyn Read,
    global_pax: &mut PaxState,
) -> Result<Option<TarEntryMeta>, MergeError> {
    let (mut next_pax, mut hdr) = (PaxState::default(), [0u8; TAR_BLOCK]);
    let mut ext_headers = 0usize;
    loop {
        let mut total = 0;
        while total < TAR_BLOCK {
            match reader.read(&mut hdr[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(arch(format!("tar read: {e}"))),
            }
        }
        if total == 0 || (total == TAR_BLOCK && hdr.iter().all(|&b| b == 0)) {
            if !next_pax.is_empty() {
                return Err(arch("dangling tar ext header"));
            }
            return Ok(None);
        }
        if total < TAR_BLOCK {
            return Err(arch("truncated tar header"));
        }
        let is_ustar = verify_tar_header(&hdr)?;
        let raw_size = parse_tar_num(&hdr[124..136])?;
        match hdr[156] {
            b'L' | b'K' | b'x' | b'g' => {
                ext_headers += 1;
                if ext_headers > MAX_EXT_HEADERS_PER_ENTRY {
                    return Err(arch("excessive consecutive tar extended headers"));
                }
                if raw_size > MAX_CONTROL_BYTES {
                    return Err(arch("tar ext header exceeds size limit"));
                }
                let mut bytes = vec![0u8; raw_size as usize];
                reader
                    .read_exact(&mut bytes)
                    .map_err(|e| arch(e.to_string()))?;
                discard_exact(reader, (512 - raw_size % 512) % 512)?;
                match hdr[156] {
                    b'L' => _ = next_pax.path.get_or_insert(cstr_utf8(&bytes)?.to_owned()),
                    b'K' => {
                        _ = next_pax
                            .linkpath
                            .get_or_insert(cstr_utf8(&bytes)?.to_owned())
                    }
                    b'x' => parse_pax_records(&bytes, &mut next_pax)?,
                    b'g' => parse_pax_records(&bytes, global_pax)?,
                    _ => unreachable!(),
                }
                continue;
            }
            b'3' | b'4' => return Err(arch("device file not allowed in package archive")),
            _ => {}
        }
        let (n, p) = (
            cstr_utf8(&hdr[0..100])?,
            if is_ustar {
                cstr_utf8(&hdr[345..500])?
            } else {
                ""
            },
        );
        let def_path = if p.is_empty() {
            n.to_owned()
        } else {
            format!("{p}/{n}")
        };
        let path = next_pax
            .path
            .or_else(|| global_pax.path.clone())
            .unwrap_or(def_path);
        let linkpath = next_pax
            .linkpath
            .or_else(|| global_pax.linkpath.clone())
            .unwrap_or(cstr_utf8(&hdr[157..257])?.to_owned());
        let size = next_pax.size.or(global_pax.size).unwrap_or(raw_size);
        let mode = (parse_octal(&hdr[100..108], true)? as u32) & 0o7777;
        let raw_uid =
            u32::try_from(parse_tar_num(&hdr[108..116])?).map_err(|_| arch("tar uid overflow"))?;
        let raw_gid =
            u32::try_from(parse_tar_num(&hdr[116..124])?).map_err(|_| arch("tar gid overflow"))?;
        let uid = next_pax.uid.or(global_pax.uid).unwrap_or(raw_uid);
        let gid = next_pax.gid.or(global_pax.gid).unwrap_or(raw_gid);
        let has_names = &hdr[257..265] != b"\0\0\0\0\0\0\0\0";
        let uname = next_pax
            .uname
            .or_else(|| global_pax.uname.clone())
            .unwrap_or(
                if has_names {
                    cstr_utf8(&hdr[265..297])?
                } else {
                    ""
                }
                .to_owned(),
            );
        let gname = next_pax
            .gname
            .or_else(|| global_pax.gname.clone())
            .unwrap_or(
                if has_names {
                    cstr_utf8(&hdr[297..329])?
                } else {
                    ""
                }
                .to_owned(),
            );
        let raw_mtime = if hdr[136] == 0xff {
            UNIX_EPOCH
        } else {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(parse_tar_num(&hdr[136..148])?))
                .ok_or_else(|| arch("tar mtime overflow"))?
        };
        let mtime = next_pax.mtime.or(global_pax.mtime).unwrap_or(raw_mtime);
        let mut xattrs = global_pax.xattrs.clone();
        xattrs.extend(next_pax.xattrs);
        let typeflag = if hdr[156] == 0 && path.ends_with('/') {
            b'5'
        } else {
            hdr[156]
        };
        return Ok(Some(TarEntryMeta {
            typeflag,
            path,
            linkpath,
            size,
            mode,
            uid,
            gid,
            uname,
            gname,
            mtime,
            xattrs,
        }));
    }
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
) -> Result<TarExtractOutput, MergeError> {
    extract_tar_with_limits(
        reader,
        dest_dir,
        strip_prefix,
        root,
        policy,
        policy.default_limits(),
    )
}

fn extract_tar_with_limits(
    reader: &mut dyn Read,
    dest_dir: &Path,
    strip_prefix: Option<&str>,
    root: &Path,
    policy: ExtractPolicy,
    limits: ExtractLimits,
) -> Result<TarExtractOutput, MergeError> {
    fs::create_dir_all(dest_dir).at(dest_dir)?;
    let real_root = fs::canonicalize(dest_dir).at(dest_dir)?;
    let owners = OwnerTable::load_etc(root);
    let mut br = BufReader::with_capacity(IO_BUF_CAP, reader);
    let mut copy_buf = vec![0u8; IO_BUF_CAP];
    let (mut global_pax, mut extracted, mut xattr_map) =
        (PaxState::default(), BTreeSet::new(), BTreeMap::new());
    let mut owner_entries: Vec<ExtractedOwnerEntry> = Vec::new();
    let mut hardlink_parent: HashMap<PathBuf, PathBuf> = HashMap::new();
    let mut hardlink_groups: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    let mut verified_dirs: HashSet<PathBuf> = HashSet::new();
    let mut deferred_dirs: Vec<(PathBuf, u32, u32, u32, SystemTime)> = Vec::new();
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;

    while let Some(entry) = next_tar_entry(&mut br, &mut global_pax)? {
        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(arch(format!(
                "tar archive exceeds entry limit ({})",
                limits.max_entries
            )));
        }
        total_bytes = total_bytes
            .checked_add(entry.size)
            .filter(|&sum| sum <= limits.max_total_bytes)
            .ok_or_else(|| {
                arch(format!(
                    "tar archive exceeds decompressed size limit ({} bytes)",
                    limits.max_total_bytes
                ))
            })?;
        let padded = entry
            .size
            .checked_next_multiple_of(512)
            .ok_or_else(|| arch("tar size"))?;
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
                deferred_dirs.push((canon_rel, entry.mode, uid, gid, entry.mtime));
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
                symlink(&entry.linkpath, &dest).at(&dest)?;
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
        if policy == ExtractPolicy::Full
            && entry.typeflag != b'1'
            && (!entry.uname.is_empty() || !entry.gname.is_empty())
        {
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
    // Propagate `SCHILY.xattr.*` across every member of each hardlink group so
    // aliases sorting alphabetically before the primary entry retain xattrs
    // (e.g. `security.capability`).
    for members in hardlink_groups.values() {
        let mut combined: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for member in members {
            if let Some(attrs) = xattr_map.get(member) {
                for (k, v) in attrs {
                    combined.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        if !combined.is_empty() {
            for member in members {
                xattr_map.insert(member.clone(), combined.clone());
            }
        }
    }
    deferred_dirs.sort_by_key(|a| Reverse(a.0.components().count()));
    for (canon_rel, mode, uid, gid, mtime) in deferred_dirs {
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
    if !norm.starts_with(real_root) {
        return Err(arch("hardlink relocated symlink escape"));
    }
    // Resolve the longest existing prefix to catch symlinks inside `real_root`
    // that bounce outside `real_root` (even if the final leaf does not exist).
    let mut existing = norm.as_path();
    let mut tail = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(existing) {
            let mut full = canon;
            for seg in tail.into_iter().rev() {
                full.push(seg);
            }
            if !normalize_lexical(&full).starts_with(real_root) {
                return Err(arch("hardlink relocated symlink escape"));
            }
            return Ok(());
        }
        let Some(name) = existing.file_name() else {
            return Err(arch("hardlink relocated symlink escape"));
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            return Err(arch("hardlink relocated symlink escape"));
        };
        existing = parent;
    }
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
        let want = (rem as usize).min(buf.len());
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

fn parse_pax_records(mut data: &[u8], state: &mut PaxState) -> Result<(), MergeError> {
    while !data.is_empty() {
        let sp = data
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| arch("malformed PAX"))?;
        let len: usize = std::str::from_utf8(&data[..sp])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| arch("invalid PAX length"))?;
        if len < sp + 2 || len > data.len() || data[len - 1] != b'\n' {
            return Err(arch("invalid PAX record length"));
        }
        let body = &data[sp + 1..len - 1];
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = std::str::from_utf8(&body[..eq]).map_err(|_| arch("non-UTF-8 PAX key"))?;
            let val = &body[eq + 1..];
            if key.starts_with("GNU.sparse.") {
                return Err(arch(format!(
                    "unsupported PAX sparse file attribute '{key}'"
                )));
            } else if let Some(xattr) = key.strip_prefix("SCHILY.xattr.") {
                state.xattrs.insert(xattr.to_owned(), val.to_vec());
            } else if matches!(
                key,
                "path" | "linkpath" | "size" | "mtime" | "uid" | "gid" | "uname" | "gname"
            ) {
                let s = std::str::from_utf8(val).map_err(|_| arch("non-UTF-8 PAX value"))?;
                let opt = (!s.is_empty()).then_some(s);
                match key {
                    "path" => state.path = opt.map(str::to_owned),
                    "linkpath" => state.linkpath = opt.map(str::to_owned),
                    "size" => {
                        state.size = opt
                            .map(|v| v.parse().map_err(|_| arch("PAX size")))
                            .transpose()?
                    }
                    "mtime" => state.mtime = opt.map(parse_pax_mtime).transpose()?,
                    "uid" => {
                        state.uid = opt
                            .map(|v| v.parse().map_err(|_| arch("PAX uid")))
                            .transpose()?
                    }
                    "gid" => {
                        state.gid = opt
                            .map(|v| v.parse().map_err(|_| arch("PAX gid")))
                            .transpose()?
                    }
                    "uname" => state.uname = opt.map(str::to_owned),
                    "gname" => state.gname = opt.map(str::to_owned),
                    _ => {}
                }
            }
        }
        data = &data[len..];
    }
    Ok(())
}

fn parse_pax_mtime(raw: &str) -> Result<SystemTime, MergeError> {
    if raw.starts_with('-') {
        return Ok(UNIX_EPOCH);
    }
    let (s, f) = raw.split_once('.').unwrap_or((raw, ""));
    let secs: u64 = s.parse().map_err(|_| arch("invalid PAX mtime"))?;
    if !f.bytes().all(|b| b.is_ascii_digit()) {
        return Err(arch("invalid PAX mtime"));
    }
    let mut nanos = 0u32;
    let mut scale = 100_000_000u32;
    for b in f.bytes().take(9) {
        nanos += u32::from(b - b'0') * scale;
        scale /= 10;
    }
    UNIX_EPOCH
        .checked_add(Duration::new(secs, nanos))
        .ok_or_else(|| arch("PAX mtime overflow"))
}

fn verify_tar_header(hdr: &[u8; TAR_BLOCK]) -> Result<bool, MergeError> {
    let expected = parse_octal(&hdr[148..156], false)?;
    let sum: u64 = hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| u64::from(if (148..156).contains(&i) { b' ' } else { b }))
        .sum();
    if sum != expected {
        return Err(arch("tar header checksum mismatch"));
    }
    match &hdr[257..265] {
        b"ustar\x0000" => Ok(true),
        b"ustar  \0" | b"\0\0\0\0\0\0\0\0" => Ok(false),
        _ => Err(arch("unsupported tar magic")),
    }
}

fn cstr_utf8(field: &[u8]) -> Result<&str, MergeError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).map_err(|_| arch("non-UTF-8 tar field"))
}

fn parse_tar_num(field: &[u8]) -> Result<u64, MergeError> {
    if field.first() == Some(&0x80) {
        let mut acc = 0u64;
        for &b in &field[1..] {
            if acc > (u64::MAX >> 8) {
                return Err(arch("tar base-256 overflow"));
            }
            acc = (acc << 8) | u64::from(b);
        }
        return Ok(acc);
    }
    parse_octal(field, true)
}

fn parse_octal(field: &[u8], allow_empty: bool) -> Result<u64, MergeError> {
    match cstr_utf8(field)?.trim_matches([' ', '\0']) {
        "" if allow_empty => Ok(0),
        "" => Err(arch("empty octal field")),
        s => u64::from_str_radix(s, 8).map_err(|_| arch("invalid octal field")),
    }
}

pub(super) fn discard_exact(reader: &mut dyn Read, n: u64) -> Result<(), MergeError> {
    if n > 0
        && io::copy(&mut reader.take(n), &mut io::sink()).map_err(|e| arch(e.to_string()))? != n
    {
        return Err(arch("truncated tar payload"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "tar_tests.rs"]
mod tests;
