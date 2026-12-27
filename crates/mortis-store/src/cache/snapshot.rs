//! Compact columnar binary, multi-chunk parallel-decodable `md5-cache`
//! repository snapshot cache with `<0.5 ms` self-invalidating disk
//! fingerprints and fast 64-bit per-section/per-chunk integrity checks.
//!
//! Snapshots live under
//! `<config_root>/var/cache/mortis/repo-index-<fnv1a64>.bin`, are written
//! atomically via dot-prefixed sibling temp files, and silently fall back to a
//! full parallel `md5-cache` scan on any mismatch, corruption, symlink, or
//! permission error.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_pms::Cpn;

use crate::StoreError;
use crate::config::RepoConfig;
use crate::hooks::{is_effective_root, normalize_abs_path, verify_root_safe_dir};

use super::RepoPkg;
use super::snapshot_bin::{ChunkDesc, HEADER_LEN, MAX_SNAPSHOT_BYTES, MetaPayload, SnapshotHeader};
use super::snapshot_codec::{
    decode_chunk_pair_indices, decode_cold_toc, decode_full_parallel, decode_header,
    decode_hot_toc_chunks, decode_hot_toc_directory, decode_meta, decode_summary_parallel,
    encode_snapshot,
};

const NO_REPO_CACHE_ENV: &str = "MORTIS_NO_REPO_CACHE";

const MAX_STAMP_TEXT_BYTES: u64 = 256;
const MAX_LAYOUT_HASH_BYTES: u64 = 8 * 1024;
const MAX_GITDIR_FILE_BYTES: u64 = 4 * 1024;
const MAX_PACKED_REFS_BYTES: u64 = 16 * 1024 * 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Decoded contents of a verified repository snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SnapshotPayload {
    pub(super) packages: Vec<RepoPkg>,
    pub(super) warnings: Vec<String>,
}

/// Decoded targeted query result from a verified repository snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SnapshotQueryPayload {
    pub(super) packages: Vec<RepoPkg>,
    pub(super) all_cpns: Vec<Cpn>,
    pub(super) warnings: Vec<String>,
}

/// File modification stamp `(mtime_sec, mtime_nsec, size)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStamp {
    pub(super) mtime_sec: i64,
    pub(super) mtime_nsec: i64,
    pub(super) size: u64,
}

/// Directory modification stamp `(mtime_sec, mtime_nsec)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DirStamp {
    pub(super) mtime_sec: i64,
    pub(super) mtime_nsec: i64,
}

/// File stamp paired with capped trimmed UTF-8 content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StampedText {
    pub(super) stamp: FileStamp,
    pub(super) text: String,
}

/// `metadata/layout.conf` stamp paired with an optional fast content digest so
/// even same-jiffy same-length edits invalidate reliably.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LayoutStamp {
    pub(super) stamp: FileStamp,
    pub(super) content_hash: Option<u64>,
}

/// Directory modification stamp paired with file count and an order-independent
/// aggregated hash of every file's `(name, mtime, size, ino)` so in-place
/// overwrites (`rsync --inplace`, `cp`, dirty edits) invalidate reliably.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CatStamp {
    pub(super) dir: DirStamp,
    pub(super) file_count: u64,
    pub(super) files_hash: u64,
}

/// Git repository head/ref/index state captured when `<location>/.git` exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GitFingerprint {
    pub(super) head: Option<StampedText>,
    pub(super) loose_ref: Option<StampedText>,
    pub(super) packed_refs_stamp: Option<FileStamp>,
    pub(super) packed_ref_line: Option<String>,
    pub(super) index_stamp: Option<FileStamp>,
}

/// Fast self-invalidating disk fingerprint detecting repository updates from
/// any sync, in-place overwrite, or cache-regeneration tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RepoFingerprint {
    pub(super) repo_name: String,
    pub(super) repo_location: String,
    pub(super) timestamp_chk: Option<StampedText>,
    pub(super) layout_conf: Option<LayoutStamp>,
    pub(super) git: Option<GitFingerprint>,
    pub(super) md5_cache_dir: DirStamp,
    pub(super) md5_cache_categories: Vec<(String, CatStamp)>,
    pub(super) eclass_stamp: Option<CatStamp>,
    pub(super) repo_root_dir: DirStamp,
}

/// Returns `true` when `MORTIS_NO_REPO_CACHE=1` disables snapshot read/write.
pub(super) fn repo_cache_disabled() -> bool {
    std::env::var_os(NO_REPO_CACHE_ENV).is_some_and(|v| v == "1")
}

/// Computes the 64-bit FNV-1a hash over the concatenated byte slices.
fn fnv1a64(parts: &[&[u8]]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for part in parts {
        for &b in *part {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    hash
}

fn cache_dir_for(config_root: &Path) -> Option<PathBuf> {
    if config_root.as_os_str().is_empty() {
        return None;
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let root = normalize_abs_path(config_root, &cwd);
    Some(root.join("var/cache/mortis"))
}

fn canonical_or_abs(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    normalize_abs_path(path, &cwd)
}

fn repo_cache_hash(repo_name: &str, repo_location: &Path) -> u64 {
    let loc = canonical_or_abs(repo_location);
    fnv1a64(&[repo_name.as_bytes(), b"\0", loc.as_os_str().as_bytes()])
}

fn snapshot_file_path(
    config_root: &Path,
    repo_name: &str,
    repo_location: &Path,
) -> Option<(PathBuf, u64)> {
    let dir = cache_dir_for(config_root)?;
    let hash = repo_cache_hash(repo_name, repo_location);
    Some((dir.join(format!("repo-index-{hash:016x}.bin")), hash))
}

fn file_stamp(meta: &fs::Metadata) -> FileStamp {
    FileStamp {
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        size: meta.size(),
    }
}

fn dir_stamp(meta: &fs::Metadata) -> DirStamp {
    DirStamp {
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
    }
}

fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    meta.is_file().then(|| file_stamp(&meta))
}

fn read_stamped_text(path: &Path, max_bytes: u64) -> Option<StampedText> {
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).trim().to_owned();
    Some(StampedText {
        stamp: file_stamp(&meta),
        text,
    })
}

fn read_layout_stamp(path: &Path) -> Option<LayoutStamp> {
    if let Ok(file) = File::open(path)
        && let Ok(meta) = file.metadata()
    {
        if !meta.is_file() {
            return None;
        }
        let mut buf = Vec::with_capacity(meta.len().min(MAX_LAYOUT_HASH_BYTES) as usize);
        let content_hash = file
            .take(MAX_LAYOUT_HASH_BYTES)
            .read_to_end(&mut buf)
            .ok()
            .map(|_| fnv1a64(&[&buf]));
        return Some(LayoutStamp {
            stamp: file_stamp(&meta),
            content_hash,
        });
    }
    let stamp = read_file_stamp(path)?;
    Some(LayoutStamp {
        stamp,
        content_hash: None,
    })
}

fn resolve_git_dir(repo_location: &Path) -> Option<PathBuf> {
    let dot_git = repo_location.join(".git");
    let meta = fs::metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(dot_git);
    }
    if !meta.is_file() {
        return None;
    }
    let file = File::open(&dot_git).ok()?;
    let mut buf = Vec::with_capacity(meta.len().min(MAX_GITDIR_FILE_BYTES) as usize);
    file.take(MAX_GITDIR_FILE_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    let text = String::from_utf8_lossy(&buf);
    let raw = text.trim().strip_prefix("gitdir:")?.trim();
    if raw.is_empty() {
        return None;
    }
    let candidate = Path::new(raw);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        repo_location.join(candidate)
    };
    resolved.is_dir().then_some(resolved)
}

fn resolve_git_common_dir(git_dir: &Path) -> PathBuf {
    let commondir = git_dir.join("commondir");
    let Ok(file) = File::open(&commondir) else {
        return git_dir.to_path_buf();
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_GITDIR_FILE_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return git_dir.to_path_buf();
    }
    let text = String::from_utf8_lossy(&buf);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return git_dir.to_path_buf();
    }
    let candidate = Path::new(trimmed);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        git_dir.join(candidate)
    };
    if resolved.is_dir() {
        resolved
    } else {
        git_dir.to_path_buf()
    }
}

fn is_safe_rel_ref(ref_name: &str) -> bool {
    !ref_name.is_empty()
        && !ref_name.contains('\0')
        && Path::new(ref_name)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

fn find_packed_ref_line(packed_refs_path: &Path, ref_name: &str) -> Option<String> {
    let file = File::open(packed_refs_path).ok()?;
    let reader = BufReader::new(file.take(MAX_PACKED_REFS_BYTES));
    for line in reader.lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some(_oid), Some(name), None) = (parts.next(), parts.next(), parts.next())
            && name == ref_name
        {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn compute_git_fingerprint(repo_location: &Path, is_volatile: bool) -> Option<GitFingerprint> {
    let git_dir = resolve_git_dir(repo_location)?;
    let common_dir = resolve_git_common_dir(&git_dir);
    let head = read_stamped_text(&git_dir.join("HEAD"), MAX_STAMP_TEXT_BYTES);

    let (loose_ref, packed_refs_stamp, packed_ref_line) = if let Some(ref h) = head
        && let Some(raw_ref) = h.text.strip_prefix("ref: ")
    {
        let ref_name = raw_ref.trim();
        if is_safe_rel_ref(ref_name) {
            let loose =
                read_stamped_text(&git_dir.join(ref_name), MAX_STAMP_TEXT_BYTES).or_else(|| {
                    (common_dir != git_dir)
                        .then(|| {
                            read_stamped_text(&common_dir.join(ref_name), MAX_STAMP_TEXT_BYTES)
                        })
                        .flatten()
                });
            let packed_path = common_dir.join("packed-refs");
            let packed_stamp = read_file_stamp(&packed_path);
            let packed_line = if loose.is_none() && packed_stamp.is_some() {
                find_packed_ref_line(&packed_path, ref_name)
            } else {
                None
            };
            (loose, packed_stamp, packed_line)
        } else {
            (None, None, None)
        }
    } else {
        (None, None, None)
    };

    let index_stamp = is_volatile
        .then(|| read_file_stamp(&git_dir.join("index")))
        .flatten();

    Some(GitFingerprint {
        head,
        loose_ref,
        packed_refs_stamp,
        packed_ref_line,
        index_stamp,
    })
}

fn scan_dir_files_stamp(dir_path: &Path, dir: DirStamp) -> CatStamp {
    let mut file_count = 0u64;
    let mut files_hash = 0u64;
    if let Ok(rd) = fs::read_dir(dir_path) {
        for entry in rd.flatten() {
            let fname = entry.file_name();
            let name_bytes = fname.as_bytes();
            if name_bytes.starts_with(b".") {
                continue;
            }
            let Ok(meta) = fs::metadata(entry.path()) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            file_count += 1;
            let h = fnv1a64(&[
                name_bytes,
                &meta.mtime().to_le_bytes(),
                &meta.mtime_nsec().to_le_bytes(),
                &meta.size().to_le_bytes(),
                &meta.ino().to_le_bytes(),
            ]);
            files_hash = files_hash.wrapping_add(h);
        }
    }
    CatStamp {
        dir,
        file_count,
        files_hash,
    }
}

/// Captures the full self-invalidating disk fingerprint for a repository with
/// an existing `metadata/md5-cache` directory.
///
/// Always called BEFORE scanning `md5-cache` so any concurrent sync leaves the
/// recorded pre-scan fingerprint stale on the next load (auto-invalidating).
pub(super) fn compute_fingerprint(
    repo: &RepoConfig,
    md5_cache: &Path,
) -> Result<RepoFingerprint, StoreError> {
    let repo_root_meta = fs::metadata(&repo.location).map_err(|source| StoreError::Io {
        path: repo.location.clone(),
        source,
    })?;
    let md5_cache_meta = fs::metadata(md5_cache).map_err(|source| StoreError::Io {
        path: md5_cache.to_path_buf(),
        source,
    })?;

    let mut cat_dirs: Vec<(String, PathBuf, DirStamp)> = Vec::new();
    match fs::read_dir(md5_cache) {
        Ok(rd) => {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if !ft.is_dir() && !ft.is_symlink() {
                    continue;
                }
                let path = entry.path();
                if let Ok(meta) = fs::metadata(&path)
                    && meta.is_dir()
                {
                    cat_dirs.push((name, path, dir_stamp(&meta)));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(StoreError::Io {
                path: md5_cache.to_path_buf(),
                source,
            });
        }
    }
    cat_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let md5_cache_categories: Vec<(String, CatStamp)> = if cat_dirs.len() >= 8 {
        let threads = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(cat_dirs.len());
        let chunk_size = cat_dirs.len().div_ceil(threads);
        let mut parts: Vec<Vec<(String, CatStamp)>> = vec![Vec::new(); threads];
        std::thread::scope(|s| {
            for (slot, slice) in parts.iter_mut().zip(cat_dirs.chunks(chunk_size)) {
                s.spawn(move || {
                    for (name, path, d_stamp) in slice {
                        slot.push((name.clone(), scan_dir_files_stamp(path, *d_stamp)));
                    }
                });
            }
        });
        parts.into_iter().flatten().collect()
    } else {
        cat_dirs
            .into_iter()
            .map(|(name, path, d_stamp)| (name, scan_dir_files_stamp(&path, d_stamp)))
            .collect()
    };

    let eclass_stamp = if repo.volatile == Some(true) {
        let eclass_dir = repo.location.join("eclass");
        fs::metadata(&eclass_dir)
            .ok()
            .filter(fs::Metadata::is_dir)
            .map(|m| scan_dir_files_stamp(&eclass_dir, dir_stamp(&m)))
    } else {
        None
    };

    let metadata_dir = repo.location.join("metadata");
    let timestamp_chk =
        read_stamped_text(&metadata_dir.join("timestamp.chk"), MAX_STAMP_TEXT_BYTES);
    let layout_conf = read_layout_stamp(&metadata_dir.join("layout.conf"));
    let git = compute_git_fingerprint(&repo.location, repo.volatile == Some(true));

    Ok(RepoFingerprint {
        repo_name: repo.name.clone(),
        repo_location: repo.location.to_string_lossy().into_owned(),
        timestamp_chk,
        layout_conf,
        git,
        md5_cache_dir: dir_stamp(&md5_cache_meta),
        md5_cache_categories,
        eclass_stamp,
        repo_root_dir: dir_stamp(&repo_root_meta),
    })
}

fn deepest_existing_ancestor(path: &Path) -> Option<&Path> {
    let mut cur = path;
    loop {
        if fs::symlink_metadata(cur).is_ok() {
            return Some(cur);
        }
        cur = cur.parent()?;
    }
}

/// Checks whether `<config_root>/var/cache/mortis` is eligible for writing
/// without creating directories yet (returns `false` when running as root on
/// an unsafe directory tree such as `/tmp`).
pub(super) fn can_write_snapshot_root(config_root: &Path) -> bool {
    let Some(cache_dir) = cache_dir_for(config_root) else {
        return false;
    };
    can_write_cache_dir(&cache_dir, is_effective_root())
}

fn can_write_cache_dir(cache_dir: &Path, enforce_root_safety: bool) -> bool {
    if enforce_root_safety {
        let Some(existing) = deepest_existing_ancestor(cache_dir) else {
            return false;
        };
        if verify_root_safe_dir(existing).is_err() {
            return false;
        }
    }
    true
}

fn ensure_writable_cache_dir(cache_dir: &Path) -> bool {
    ensure_writable_cache_dir_checked(cache_dir, is_effective_root())
}

fn ensure_writable_cache_dir_checked(cache_dir: &Path, enforce_root_safety: bool) -> bool {
    if !can_write_cache_dir(cache_dir, enforce_root_safety) {
        return false;
    }
    if !cache_dir.is_dir() {
        let mut to_chmod = Vec::new();
        let mut cur = cache_dir;
        while !cur.exists() {
            to_chmod.push(cur.to_path_buf());
            let Some(parent) = cur.parent() else {
                break;
            };
            cur = parent;
        }
        if DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(cache_dir)
            .is_err()
        {
            return false;
        }
        // Explicitly chmod newly created dirs so restrictive umasks (e.g. root
        // `umask 0077`) do not lock out unprivileged readers.
        for dir in to_chmod.into_iter().rev() {
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
        }
    }
    if enforce_root_safety && verify_root_safe_dir(cache_dir).is_err() {
        return false;
    }
    true
}

fn read_exact_vec(file: &mut File, len: u64) -> Option<Vec<u8>> {
    let len_usize = usize::try_from(len).ok()?;
    let mut buf = vec![0u8; len_usize];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn read_at_exact(file: &mut File, offset: u64, len: u64) -> Option<Vec<u8>> {
    file.seek(SeekFrom::Start(offset)).ok()?;
    read_exact_vec(file, len)
}

/// Opens the snapshot safely (`O_NOFOLLOW`, regular file only), validates the
/// fixed header and Meta section, and confirms the stored fingerprint matches
/// `expected_fp` BEFORE reading any TOC or chunk data.
fn open_and_validate_meta(
    config_root: &Path,
    expected_fp: &RepoFingerprint,
    repo_location: &Path,
) -> Option<(File, SnapshotHeader, MetaPayload)> {
    let (path, _) = snapshot_file_path(config_root, &expected_fp.repo_name, repo_location)?;
    let lmeta = fs::symlink_metadata(&path).ok()?;
    // Reject symlinks and non-regular files (directories, FIFOs, etc.) before open.
    if !lmeta.file_type().is_file() || lmeta.len() > MAX_SNAPSHOT_BYTES {
        return None;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.is_file() || fmeta.len() > MAX_SNAPSHOT_BYTES {
        return None;
    }

    let mut hdr_buf = [0u8; HEADER_LEN];
    file.read_exact(&mut hdr_buf).ok()?;
    let header = decode_header(&hdr_buf, fmeta.len())?;

    let meta_buf = read_exact_vec(&mut file, header.meta.len)?;
    let meta = decode_meta(&meta_buf, header.meta.hash)?;
    if &meta.fingerprint != expected_fp {
        return None;
    }
    Some((file, header, meta))
}

/// Attempts to read, fingerprint-match, integrity-verify, and parallel-decode
/// a full cached snapshot for `expected_fp`. Returns `None` on any miss,
/// symlink, version mismatch, or corruption (never panics, never errors).
pub(super) fn read_snapshot(
    config_root: &Path,
    expected_fp: &RepoFingerprint,
    repo_location: &Path,
) -> Option<SnapshotPayload> {
    let (mut file, header, meta) = open_and_validate_meta(config_root, expected_fp, repo_location)?;
    let rest_len = header.total_file_len.checked_sub(header.hot_toc.offset)?;
    let rest = read_exact_vec(&mut file, rest_len)?;
    decode_full_parallel(&rest, header.hot_toc.offset, &header, meta)
}

/// Reads ONLY the Header, Meta, Hot TOC, and Hot Chunks (skipping Cold TOC and
/// Cold Chunks completely) and parallel-decodes summary [`RepoPkg`] entries for
/// `mortis search`.
pub(super) fn read_snapshot_summary(
    config_root: &Path,
    expected_fp: &RepoFingerprint,
    repo_location: &Path,
) -> Option<SnapshotPayload> {
    let (mut file, header, meta) = open_and_validate_meta(config_root, expected_fp, repo_location)?;
    let hot_toc_buf = read_exact_vec(&mut file, header.hot_toc.len)?;
    let hot_toc = decode_hot_toc_chunks(&hot_toc_buf, &header)?;
    if hot_toc.chunks.is_empty() {
        return Some(SnapshotPayload {
            packages: Vec::new(),
            warnings: meta.warnings,
        });
    }

    let hot_start = hot_toc.chunks[0].offset;
    let hot_end = hot_toc.chunks.last()?.end()?;
    let hot_len = hot_end.checked_sub(hot_start)?;
    let hot_region = read_at_exact(&mut file, hot_start, hot_len)?;

    decode_summary_parallel(
        &hot_region,
        hot_start,
        &hot_toc.chunks,
        header.total_pkgs as usize,
        &meta.fingerprint.repo_name,
        meta.warnings,
    )
}

fn read_matched_chunks(
    file: &mut File,
    hot_chunks: &[ChunkDesc],
    cold_chunks: &[ChunkDesc],
    matched_by_chunk: BTreeMap<usize, Vec<usize>>,
    matched_total: usize,
    repo_name: &str,
) -> Option<Vec<RepoPkg>> {
    let mut packages = Vec::with_capacity(matched_total);
    for (chunk_idx, local_indices) in matched_by_chunk {
        let hd = *hot_chunks.get(chunk_idx)?;
        let cd = *cold_chunks.get(chunk_idx)?;
        let hot_bytes = read_at_exact(file, hd.offset, u64::from(hd.len))?;
        let cold_bytes = read_at_exact(file, cd.offset, u64::from(cd.len))?;
        let mut decoded = decode_chunk_pair_indices(
            &hot_bytes,
            &hd,
            &cold_bytes,
            &cd,
            &local_indices,
            repo_name,
        )?;
        packages.append(&mut decoded);
    }
    Some(packages)
}

/// Reads ONLY Header, Meta, TOCs, and the specific Hot+Cold chunk(s) matching
/// `exact_cpn` (if `Some`) or `bare_name` (if `exact_cpn` is `None`), decoding
/// ONLY matching full [`RepoPkg`] entries while returning all repository CPNs
/// from the sorted CPN directory for fuzzy suggestions.
pub(super) fn read_snapshot_for_query(
    config_root: &Path,
    expected_fp: &RepoFingerprint,
    repo_location: &Path,
    exact_cpn: Option<&Cpn>,
    bare_name: Option<&str>,
) -> Option<SnapshotQueryPayload> {
    let (mut file, header, meta) = open_and_validate_meta(config_root, expected_fp, repo_location)?;
    let hot_toc_buf = read_exact_vec(&mut file, header.hot_toc.len)?;
    let cold_toc_buf = read_exact_vec(&mut file, header.cold_toc.len)?;
    let hot_toc = decode_hot_toc_directory(&hot_toc_buf, &header)?;
    let cold_chunks = decode_cold_toc(&cold_toc_buf, &header, &hot_toc.chunks)?;

    let mut matched_by_chunk: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut matched_total = 0usize;
    if let Some(target) = exact_cpn {
        if let Ok(pos) = hot_toc.entries.binary_search_by(|e| e.cpn.cmp(target)) {
            let e = &hot_toc.entries[pos];
            matched_by_chunk
                .entry(e.chunk_idx)
                .or_default()
                .extend(e.start_in_chunk..e.start_in_chunk + e.count);
            matched_total += e.count;
        }
    } else if let Some(name) = bare_name {
        for e in &hot_toc.entries {
            if e.cpn.package == name {
                matched_by_chunk
                    .entry(e.chunk_idx)
                    .or_default()
                    .extend(e.start_in_chunk..e.start_in_chunk + e.count);
                matched_total += e.count;
            }
        }
    }

    let all_cpns: Vec<Cpn> = hot_toc.entries.into_iter().map(|e| e.cpn).collect();
    if matched_by_chunk.is_empty() {
        return Some(SnapshotQueryPayload {
            packages: Vec::new(),
            all_cpns,
            warnings: meta.warnings,
        });
    }

    let packages = read_matched_chunks(
        &mut file,
        &hot_toc.chunks,
        &cold_chunks,
        matched_by_chunk,
        matched_total,
        meta.fingerprint.repo_name.as_str(),
    )?;

    Some(SnapshotQueryPayload {
        packages,
        all_cpns,
        warnings: meta.warnings,
    })
}

/// Reads ONLY Header, Meta, TOCs, and the specific Hot+Cold chunk(s)
/// containing any `Cpn` in `cpns`, decoding ONLY matching full [`RepoPkg`]
/// entries in deterministic `(cpn, cpv)` order.
pub(super) fn read_snapshot_for_cpns(
    config_root: &Path,
    expected_fp: &RepoFingerprint,
    repo_location: &Path,
    cpns: &HashSet<Cpn>,
) -> Option<SnapshotPayload> {
    let (mut file, header, meta) = open_and_validate_meta(config_root, expected_fp, repo_location)?;
    let hot_toc_buf = read_exact_vec(&mut file, header.hot_toc.len)?;
    let cold_toc_buf = read_exact_vec(&mut file, header.cold_toc.len)?;
    let hot_toc = decode_hot_toc_directory(&hot_toc_buf, &header)?;
    let cold_chunks = decode_cold_toc(&cold_toc_buf, &header, &hot_toc.chunks)?;

    let mut sorted_cpns: Vec<&Cpn> = cpns.iter().collect();
    sorted_cpns.sort();

    let mut matched_by_chunk: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut matched_total = 0usize;
    for target in sorted_cpns {
        if let Ok(pos) = hot_toc.entries.binary_search_by(|e| e.cpn.cmp(target)) {
            let e = &hot_toc.entries[pos];
            matched_by_chunk
                .entry(e.chunk_idx)
                .or_default()
                .extend(e.start_in_chunk..e.start_in_chunk + e.count);
            matched_total += e.count;
        }
    }

    if matched_by_chunk.is_empty() {
        return Some(SnapshotPayload {
            packages: Vec::new(),
            warnings: meta.warnings,
        });
    }

    let packages = read_matched_chunks(
        &mut file,
        &hot_toc.chunks,
        &cold_chunks,
        matched_by_chunk,
        matched_total,
        meta.fingerprint.repo_name.as_str(),
    )?;

    Some(SnapshotPayload {
        packages,
        warnings: meta.warnings,
    })
}

/// Serializes and atomically writes a repository snapshot under
/// `<config_root>/var/cache/mortis/`. Returns `true` if written cleanly, or
/// `false` if skipped (root safety check failed, unwritable/read-only cache
/// dir, size limit exceeded, or any write error).
pub(super) fn write_snapshot(
    config_root: &Path,
    fp: &RepoFingerprint,
    repo_location: &Path,
    packages: &[RepoPkg],
    warnings: &[String],
) -> bool {
    let Some((final_path, hash)) = snapshot_file_path(config_root, &fp.repo_name, repo_location)
    else {
        return false;
    };
    let Some(cache_dir) = final_path.parent() else {
        return false;
    };
    if !ensure_writable_cache_dir(cache_dir) {
        return false;
    }

    let Some(encoded) = encode_snapshot(fp, packages, warnings) else {
        return false;
    };
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".repo-index-{hash:016x}.mortis.{}.{seq}.tmp",
        std::process::id()
    );
    let tmp_path = cache_dir.join(tmp_name);

    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o644)
        .open(&tmp_path)
    {
        Ok(f) => f,
        Err(_) => return false,
    };

    if file.write_all(&encoded).is_err() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return false;
    }
    // Explicitly fchmod the open fd to 0o644 before rename so restrictive
    // umasks (e.g. root `umask 0077`) do not lock out non-root readers.
    let _ = file.set_permissions(fs::Permissions::from_mode(0o644));
    drop(file);

    if fs::rename(&tmp_path, &final_path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a64_matches_standard_reference_vectors() {
        assert_eq!(fnv1a64(&[b""]), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(&[b"a"]), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(&[b"foobar"]), 0x8594_4171_f739_67e8);
        assert_eq!(fnv1a64(&[b"foo", b"bar"]), fnv1a64(&[b"foobar"]));
    }

    #[test]
    fn root_safety_check_refuses_tmp_without_creating_dirs() {
        let base =
            std::env::temp_dir().join(format!("mortis-snap-root-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let target = base.join("var/cache/mortis");

        assert!(!can_write_cache_dir(&target, true));
        assert!(!ensure_writable_cache_dir_checked(&target, true));
        assert!(
            !base.join("var").exists(),
            "unsafe root ancestor must abort before creating subdirectories"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn git_worktree_gitdir_and_commondir_fingerprint_tracks_refs() {
        let base =
            std::env::temp_dir().join(format!("mortis-snap-worktree-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let common = base.join("common.git");
        let worktree_git = common.join("worktrees/wt1");
        let repo_dir = base.join("wt1-repo");
        fs::create_dir_all(&worktree_git).unwrap();
        fs::create_dir_all(repo_dir.join("metadata/md5-cache")).unwrap();
        fs::write(worktree_git.join("commondir"), "../..\n").unwrap();
        fs::write(worktree_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            common.join("packed-refs"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/heads/main\n",
        )
        .unwrap();
        fs::write(
            repo_dir.join(".git"),
            format!("gitdir: {}\n", worktree_git.display()),
        )
        .unwrap();

        let repo = RepoConfig {
            name: "wt".into(),
            location: repo_dir.clone(),
            ..RepoConfig::default()
        };
        let md5 = repo_dir.join("metadata/md5-cache");
        let fp1 = compute_fingerprint(&repo, &md5).unwrap();
        assert_eq!(
            fp1.git.as_ref().and_then(|g| g.packed_ref_line.as_deref()),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/heads/main")
        );

        fs::write(
            common.join("packed-refs"),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb refs/heads/main\n",
        )
        .unwrap();
        let fp2 = compute_fingerprint(&repo, &md5).unwrap();
        assert_ne!(fp1, fp2);

        let _ = fs::remove_dir_all(&base);
    }
}
