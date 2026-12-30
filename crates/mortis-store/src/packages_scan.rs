//! Local `$PKGDIR` scanning, `MTIME`/`SIZE` staleness validation, and
//! XPAK/GPKG embedded-metadata fallback (Portage `portage/dbapi/bintree.py`
//! `_populate_local` when `-pkgdir-index-trusted` is active or `$PKGDIR/Packages`
//! is missing, corrupt, or unsupported).
//!
//! Never invoked on the default `FEATURES="pkgdir-index-trusted"` fast path when
//! `$PKGDIR/Packages` is present and supported.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use mortis_pms::Cpv;

use super::VerifierProvider;
use crate::StoreError;
use crate::gpkg::verify_gpkg;
use crate::sys::pgrp::ProcessGroupGuard;

/// Maximum XPAK trailer segment read into memory (16 MiB).
const MAX_XPAK_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum compressed `metadata.tar*` member read from a `.gpkg.tar` (16 MiB).
const MAX_GPKG_META_COMPRESSED_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum decompressed `metadata.tar` bytes buffered in memory (32 MiB).
const MAX_GPKG_META_UNCOMPRESSED_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum outer tar members scanned in a `.gpkg.tar`.
const MAX_TAR_MEMBERS: usize = 1024;
/// Maximum consecutive tar extended headers (`L`/`x`/`g`) before a member.
const MAX_EXT_HEADERS: usize = 64;
/// Maximum directory recursion depth under `$PKGDIR` (`cat/pn/file` = depth 3).
const MAX_SCAN_DEPTH: usize = 4;

const TAR_BLOCK: usize = 512;
const TAR_BLOCK_U64: u64 = 512;
const USTAR_MAGIC: &[u8; 8] = b"ustar\x0000";
const GNU_MAGIC: &[u8; 8] = b"ustar  \0";

/// Metadata keys extracted from XPAK / GPKG archives during local `$PKGDIR`
/// fallback scanning (skipping large payloads such as `environment.bz2`,
/// `CONTENTS`, and `*.ebuild`).
const SCAN_META_KEYS: &[&str] = &[
    "BDEPEND",
    "BUILD_ID",
    "BUILD_TIME",
    "CATEGORY",
    "CHOST",
    "DEFINED_PHASES",
    "DEPEND",
    "DESCRIPTION",
    "EAPI",
    "IDEPEND",
    "IUSE",
    "IUSE_EFFECTIVE",
    "KEYWORDS",
    "LICENSE",
    "PDEPEND",
    "PF",
    "PROPERTIES",
    "PROVIDES",
    "RDEPEND",
    "REQUIRES",
    "RESTRICT",
    "SLOT",
    "USE",
    "USER_PATCHES",
    "repository",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalArchiveFormat {
    Tbz2,
    XpakMulti,
    Gpkg,
}

impl LocalArchiveFormat {
    fn from_filename(name: &str) -> Option<Self> {
        if name.ends_with(".gpkg.tar") {
            Some(Self::Gpkg)
        } else if name.ends_with(".xpak") {
            Some(Self::XpakMulti)
        } else if name.ends_with(".tbz2") {
            Some(Self::Tbz2)
        } else {
            None
        }
    }

    fn is_xpak(self) -> bool {
        matches!(self, Self::Tbz2 | Self::XpakMulti)
    }
}

/// Walks `pkgdir`, validates existing `index_packages` stanzas against on-disk
/// `lstat` `MTIME` and `SIZE`, drops deleted/stale entries, and falls back to
/// embedded XPAK / GPKG metadata for added or modified archives.
pub(super) fn scan_local_pkgdir(
    pkgdir: &Path,
    index_packages: Vec<BTreeMap<String, String>>,
    gpkg_only: bool,
    ignore_sig: bool,
    verifier: &mut dyn VerifierProvider,
    warnings: &mut Vec<String>,
) -> Vec<BTreeMap<String, String>> {
    let mut files = Vec::new();
    collect_pkgdir_files(pkgdir, "", 0, &mut files);
    if files.is_empty() {
        return Vec::new();
    }
    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut by_loc: HashMap<(String, String), Vec<BTreeMap<String, String>>> = HashMap::new();
    for stanza in index_packages {
        let Some(cpv) = stanza.get("CPV").filter(|s| !s.is_empty()) else {
            continue;
        };
        let rel = stanza
            .get("PATH")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{cpv}.tbz2"));
        let (dir, base) = split_rel_dir_base(&rel);
        by_loc
            .entry((dir.to_owned(), base.to_owned()))
            .or_default()
            .push(stanza);
    }

    let mut out = Vec::with_capacity(files.len());
    let mut warned_xpak = false;
    for (rel_dir, file_name) in files {
        let Some(fmt) = LocalArchiveFormat::from_filename(&file_name) else {
            continue;
        };
        if gpkg_only && fmt.is_xpak() {
            if !warned_xpak {
                warnings.push(
                    "Local XPAK packages are ignored due to 'binpkg-request-signature'".to_owned(),
                );
                warned_xpak = true;
            }
            continue;
        }
        let rel_path = if rel_dir.is_empty() {
            file_name.clone()
        } else {
            format!("{rel_dir}/{file_name}")
        };
        let full_path = pkgdir.join(&rel_path);
        let Ok(st) = fs::symlink_metadata(&full_path) else {
            continue;
        };
        if !st.file_type().is_file() {
            continue;
        }
        let mtime = st.mtime();
        let size = st.len();

        // Reuse valid `Packages` stanza when `(dir, basename, MTIME, SIZE)` match
        // without opening the binary archive (`bintree.py:1087-1114`).
        if let Some(cands) = by_loc.get(&(rel_dir.clone(), file_name.clone()))
            && let Some(matched) = cands.iter().find(|d| {
                d.get("CPV").is_some_and(|s| !s.is_empty())
                    && d.get("MTIME").and_then(|s| s.trim().parse::<i64>().ok()) == Some(mtime)
                    && d.get("SIZE").and_then(|s| s.trim().parse::<u64>().ok()) == Some(size)
            })
        {
            let mut reused = matched.clone();
            reused.insert("PATH".to_owned(), rel_path);
            out.push(reused);
            continue;
        }

        if fmt == LocalArchiveFormat::Gpkg && gpkg_only && !ignore_sig {
            let sig_ok = match verifier.get_verifier() {
                Some(v) => verify_gpkg(&full_path, v),
                None => Err(StoreError::Signature(format!(
                    "{}: cannot verify local gpkg without a trusted keyring",
                    full_path.display()
                ))),
            };
            if let Err(e) = sig_ok {
                warnings.push(format!(
                    "skipping local binpkg {}: {e}",
                    full_path.display()
                ));
                continue;
            }
        }

        let meta_res = match fmt {
            LocalArchiveFormat::Tbz2 | LocalArchiveFormat::XpakMulti => {
                read_xpak_metadata(&full_path)
            }
            LocalArchiveFormat::Gpkg => read_gpkg_metadata(&full_path),
        };
        let meta = match meta_res {
            Ok(m) => m,
            Err(e) => {
                warnings.push(format!(
                    "skipping invalid local binpkg {}: {e}",
                    full_path.display()
                ));
                continue;
            }
        };
        match build_stanza_from_meta(meta, fmt, &rel_dir, &file_name, &rel_path, size, mtime) {
            Ok(stanza) => out.push(stanza),
            Err(reason) => warnings.push(format!(
                "skipping invalid local binpkg {}: {reason}",
                full_path.display()
            )),
        }
    }
    out
}

fn collect_pkgdir_files(
    pkgdir: &Path,
    rel_dir: &str,
    depth: usize,
    out: &mut Vec<(String, String)>,
) {
    if depth > MAX_SCAN_DEPTH {
        return;
    }
    let dir = if rel_dir.is_empty() {
        pkgdir.to_path_buf()
    } else {
        pkgdir.join(rel_dir)
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return;
    };
    for entry in rd.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_dir() {
            let child_rel = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };
            collect_pkgdir_files(pkgdir, &child_rel, depth + 1, out);
        } else if ft.is_file() && LocalArchiveFormat::from_filename(&name).is_some() {
            out.push((rel_dir.to_owned(), name));
        }
    }
}

fn split_rel_dir_base(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((d, b)) => (d, b),
        None => ("", rel),
    }
}

fn build_stanza_from_meta(
    mut meta: BTreeMap<String, String>,
    fmt: LocalArchiveFormat,
    rel_dir: &str,
    file_name: &str,
    rel_path: &str,
    size: u64,
    mtime: i64,
) -> Result<BTreeMap<String, String>, String> {
    let cat = meta
        .remove("CATEGORY")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing CATEGORY metadata".to_owned())?;
    let pf = meta
        .remove("PF")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing PF metadata".to_owned())?;
    let cpv_str = format!("{cat}/{pf}");
    let cpv: Cpv = cpv_str
        .parse()
        .map_err(|_| format!("invalid embedded CPV {cpv_str:?}"))?;

    // Validate filename and directory layout matching `bintree.py:1211-1262`.
    let multi_instance = match fmt {
        LocalArchiveFormat::XpakMulti => {
            let bid = parse_filename_build_id(&cat, file_name, ".xpak")
                .filter(|&b| b >= 1)
                .ok_or_else(|| format!("invalid multi-instance .xpak filename {file_name:?}"))?;
            if file_name != format!("{pf}-{bid}.xpak") {
                return Err(format!(
                    "filename {file_name:?} does not match PF {pf:?} and BUILD_ID {bid}"
                ));
            }
            true
        }
        LocalArchiveFormat::Gpkg => {
            if let Some(bid) =
                parse_filename_build_id(&cat, file_name, ".gpkg.tar").filter(|&b| b >= 1)
            {
                if file_name != format!("{pf}-{bid}.gpkg.tar") {
                    return Err(format!(
                        "filename {file_name:?} does not match PF {pf:?} and BUILD_ID {bid}"
                    ));
                }
                true
            } else {
                if file_name != format!("{pf}.gpkg.tar") {
                    return Err(format!("filename {file_name:?} does not match PF {pf:?}"));
                }
                false
            }
        }
        LocalArchiveFormat::Tbz2 => {
            if file_name != format!("{pf}.tbz2") {
                return Err(format!("filename {file_name:?} does not match PF {pf:?}"));
            }
            false
        }
    };

    if multi_instance {
        let expected_dir = format!("{}/{}", cpv.category, cpv.package);
        if rel_dir != expected_dir {
            return Err(format!(
                "multi-instance archive dir {rel_dir:?} != {expected_dir:?}"
            ));
        }
    } else if rel_dir != cat && rel_dir != "All" {
        return Err(format!(
            "single-instance archive dir {rel_dir:?} != {cat:?} or \"All\""
        ));
    }

    if let Some(raw_bid) = meta.get("BUILD_ID").map(String::as_str) {
        let trimmed = raw_bid.trim();
        if trimmed.is_empty() {
            meta.remove("BUILD_ID");
        } else {
            let parsed = trimmed
                .parse::<u64>()
                .map_err(|_| format!("invalid BUILD_ID {trimmed:?}"))?;
            meta.insert("BUILD_ID".to_owned(), parsed.to_string());
        }
    }

    if let Some(repo) = meta.remove("repository")
        && !repo.is_empty()
    {
        meta.insert("REPO".to_owned(), repo);
    }
    if let Some(desc) = meta.remove("DESCRIPTION")
        && !desc.is_empty()
    {
        meta.insert("DESC".to_owned(), desc);
    }
    meta.entry("EAPI".to_owned())
        .or_insert_with(|| "0".to_owned());
    meta.entry("SLOT".to_owned())
        .or_insert_with(|| "0".to_owned());
    meta.insert("CPV".to_owned(), cpv_str);
    meta.insert("PATH".to_owned(), rel_path.to_owned());
    meta.insert("SIZE".to_owned(), size.to_string());
    meta.insert("MTIME".to_owned(), mtime.to_string());
    Ok(meta)
}

/// Mirrors Portage `bintree._parse_build_id` (`bintree.py:2661-2685`).
fn parse_filename_build_id(cat: &str, file_name: &str, suffix: &str) -> Option<u64> {
    let stem = file_name.strip_suffix(suffix)?;
    let (pf_cand, bid_str) = stem.rsplit_once('-')?;
    let bid: u64 = bid_str.parse().ok()?;
    format!("{cat}/{pf_cand}").parse::<Cpv>().ok()?;
    Some(bid)
}

fn open_regular_nonblock(path: &Path) -> io::Result<(File, u64)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok((file, meta.len()))
}

fn normalize_meta_val(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Reads embedded Portage metadata from the trailing XPAK segment of a `.tbz2`
/// or `.xpak` archive (`portage/xpak.py:4-15,416-447`).
pub(super) fn read_xpak_metadata(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let (mut file, file_len) = open_regular_nonblock(path).map_err(|e| e.to_string())?;
    if file_len < 32 {
        return Err("file too small for XPAK trailer".to_owned());
    }
    let mut trailer = [0u8; 16];
    file.seek(SeekFrom::End(-16))
        .and_then(|_| file.read_exact(&mut trailer))
        .map_err(|e| e.to_string())?;
    if &trailer[0..8] != b"XPAKSTOP" || &trailer[12..16] != b"STOP" {
        return Err("missing XPAKSTOP/STOP trailer".to_owned());
    }
    let infosize = u64::from(u32::from_be_bytes([
        trailer[8],
        trailer[9],
        trailer[10],
        trailer[11],
    ]));
    if !(24..=MAX_XPAK_BYTES).contains(&infosize) {
        return Err(format!("XPAK segment size {infosize} out of bounds"));
    }
    let xpaksize = infosize + 8;
    if xpaksize > file_len {
        return Err("XPAK segment exceeds file size".to_owned());
    }
    file.seek(SeekFrom::Start(file_len - xpaksize))
        .map_err(|e| e.to_string())?;
    let mut seg = vec![0u8; infosize as usize];
    file.read_exact(&mut seg).map_err(|e| e.to_string())?;
    if &seg[0..8] != b"XPAKPACK" || &seg[seg.len() - 8..] != b"XPAKSTOP" {
        return Err("corrupt XPAKPACK/XPAKSTOP framing".to_owned());
    }
    let index_len = u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]) as usize;
    let data_len = u32::from_be_bytes([seg[12], seg[13], seg[14], seg[15]]) as usize;
    let expected = 16usize
        .checked_add(index_len)
        .and_then(|v| v.checked_add(data_len))
        .and_then(|v| v.checked_add(8))
        .ok_or_else(|| "XPAK size arithmetic overflow".to_owned())?;
    if expected != seg.len() {
        return Err("XPAK index/data lengths disagree with trailer".to_owned());
    }
    let index = &seg[16..16 + index_len];
    let data = &seg[16 + index_len..16 + index_len + data_len];

    let mut out = BTreeMap::new();
    let mut pos = 0usize;
    while pos < index.len() {
        if pos + 4 > index.len() {
            return Err("truncated XPAK index entry".to_owned());
        }
        let name_len =
            u32::from_be_bytes([index[pos], index[pos + 1], index[pos + 2], index[pos + 3]])
                as usize;
        pos += 4;
        let need = name_len
            .checked_add(8)
            .ok_or_else(|| "XPAK name length overflow".to_owned())?;
        if pos + need > index.len() {
            return Err("truncated XPAK index record".to_owned());
        }
        let name_bytes = &index[pos..pos + name_len];
        pos += name_len;
        let data_off =
            u32::from_be_bytes([index[pos], index[pos + 1], index[pos + 2], index[pos + 3]])
                as usize;
        let entry_len = u32::from_be_bytes([
            index[pos + 4],
            index[pos + 5],
            index[pos + 6],
            index[pos + 7],
        ]) as usize;
        pos += 8;
        let end = data_off
            .checked_add(entry_len)
            .ok_or_else(|| "XPAK data range overflow".to_owned())?;
        if end > data.len() {
            return Err("XPAK entry out of data bounds".to_owned());
        }
        if let Ok(key) = std::str::from_utf8(name_bytes)
            && SCAN_META_KEYS.contains(&key)
        {
            out.insert(key.to_owned(), normalize_meta_val(&data[data_off..end]));
        }
    }
    Ok(out)
}

/// Reads embedded Portage metadata from a `.gpkg.tar` container's
/// `metadata.tar[.gz|.bz2|.xz|.zst|.lz4|.lzo|.lz]` member.
pub(super) fn read_gpkg_metadata(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let (mut file, file_len) = open_regular_nonblock(path).map_err(|e| e.to_string())?;
    let mut has_gpkg_marker = false;
    let mut meta_member: Option<(String, u64, u64)> = None;

    scan_tar_entries(&mut file, file_len, |name, offset, size| {
        let base = name.rsplit('/').next().unwrap_or(name);
        if base == "gpkg-1" {
            has_gpkg_marker = true;
        } else if base == "metadata.tar"
            || (base.starts_with("metadata.tar.") && !base.ends_with(".sig"))
        {
            meta_member = Some((base.to_owned(), offset, size));
        }
        Ok(())
    })?;

    if !has_gpkg_marker {
        return Err("missing gpkg-1 version marker".to_owned());
    }
    let (meta_name, meta_off, meta_size) =
        meta_member.ok_or_else(|| "missing metadata.tar member".to_owned())?;
    if meta_size > MAX_GPKG_META_COMPRESSED_BYTES {
        return Err(format!("gpkg {meta_name} exceeds size limit"));
    }
    file.seek(SeekFrom::Start(meta_off))
        .map_err(|e| e.to_string())?;
    let mut raw_meta = vec![0u8; meta_size as usize];
    file.read_exact(&mut raw_meta).map_err(|e| e.to_string())?;

    let tar_bytes = match meta_name.strip_prefix("metadata.tar") {
        Some("") => raw_meta,
        Some(ext) => decompress_gpkg_metadata(ext, &raw_meta)?,
        None => return Err(format!("unexpected metadata member {meta_name:?}")),
    };

    let mut cursor = io::Cursor::new(tar_bytes);
    let inner_len = cursor.get_ref().len() as u64;
    let mut out = BTreeMap::new();
    let mut entries = Vec::new();
    scan_tar_entries(&mut cursor, inner_len, |name, offset, size| {
        let key = name
            .strip_prefix("./")
            .unwrap_or(name)
            .strip_prefix("metadata/")
            .unwrap_or(name);
        if SCAN_META_KEYS.contains(&key) {
            entries.push((key.to_owned(), offset as usize, size as usize));
        }
        Ok(())
    })?;
    let buf = cursor.into_inner();
    for (key, off, sz) in entries {
        if let Some(slice) = buf.get(off..off.saturating_add(sz)) {
            out.insert(key, normalize_meta_val(slice));
        }
    }
    Ok(out)
}

fn decompress_gpkg_metadata(ext: &str, compressed: &[u8]) -> Result<Vec<u8>, String> {
    let (bin, args): (&str, &[&str]) = match ext {
        ".gz" => ("gzip", &["-dc"]),
        ".bz2" => ("bzip2", &["-dc"]),
        ".xz" => ("xz", &["-dc", "--memlimit=128MiB"]),
        ".zst" => ("zstd", &["-dc", "--memory=128MB"]),
        ".lz4" => ("lz4", &["-dc"]),
        ".lzo" => ("lzop", &["-dc"]),
        ".lz" => ("lzip", &["-dc"]),
        other => return Err(format!("unsupported gpkg metadata compression {other:?}")),
    };
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("failed to spawn {bin} for gpkg metadata: {e}"))?;
    let mut pgrp_guard = ProcessGroupGuard::new(child.id());
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "missing stdin".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "missing stdout".to_owned())?;

    let read_res = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            let _ = stdin.write_all(compressed);
        });
        let mut out = Vec::new();
        let res = stdout
            .take(MAX_GPKG_META_UNCOMPRESSED_BYTES.saturating_add(1))
            .read_to_end(&mut out);
        let _ = writer.join();
        res.map(|_| out)
    });

    match read_res {
        Ok(out) if (out.len() as u64) <= MAX_GPKG_META_UNCOMPRESSED_BYTES => {
            let status = child.wait().map_err(|e| e.to_string())?;
            if let Some(guard) = pgrp_guard.as_mut() {
                guard.disarm();
            }
            if !status.success() {
                return Err(format!("{bin} exited with {status}"));
            }
            Ok(out)
        }
        Ok(_) => {
            if let Some(guard) = pgrp_guard.as_ref() {
                guard.kill_now();
            }
            let _ = child.wait();
            if let Some(guard) = pgrp_guard.as_mut() {
                guard.disarm();
            }
            Err("decompressed gpkg metadata exceeds size limit".to_owned())
        }
        Err(e) => {
            if let Some(guard) = pgrp_guard.as_ref() {
                guard.kill_now();
            }
            let _ = child.wait();
            if let Some(guard) = pgrp_guard.as_mut() {
                guard.disarm();
            }
            Err(format!("{bin} read failed: {e}"))
        }
    }
}

fn scan_tar_entries<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    mut on_regular: impl FnMut(&str, u64, u64) -> Result<(), String>,
) -> Result<(), String> {
    let mut pos = 0u64;
    let mut hdr = [0u8; TAR_BLOCK];
    let mut next_pax_path: Option<String> = None;
    let mut next_gnu_name: Option<String> = None;
    let mut next_size: Option<u64> = None;
    let mut global_path: Option<String> = None;
    let mut global_size: Option<u64> = None;
    let mut ext_headers = 0usize;
    let mut count = 0usize;

    while pos < file_len {
        reader
            .seek(SeekFrom::Start(pos))
            .map_err(|e| e.to_string())?;
        let n = read_full_or_eof(reader, &mut hdr).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if n < TAR_BLOCK {
            return Err("truncated tar header".to_owned());
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        verify_tar_checksum(&hdr)?;
        let magic = &hdr[257..265];
        let is_ustar = magic == USTAR_MAGIC;
        if !is_ustar && magic != GNU_MAGIC {
            return Err("unsupported tar magic".to_owned());
        }
        let raw_size = parse_tar_size(&hdr[124..136])?;
        let payload_off = pos + TAR_BLOCK_U64;
        match hdr[156] {
            b'L' if !is_ustar => {
                ext_headers += 1;
                if ext_headers > MAX_EXT_HEADERS || raw_size > 1024 * 1024 {
                    return Err("excessive GNU longname header".to_owned());
                }
                pos = advance_tar(payload_off, raw_size, file_len)?;
                let mut buf = vec![0u8; raw_size as usize];
                reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
                let end = buf.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                next_gnu_name = Some(
                    std::str::from_utf8(&buf[..end])
                        .map_err(|_| "non-UTF-8 GNU longname".to_owned())?
                        .to_owned(),
                );
            }
            b'x' | b'g' if is_ustar => {
                let is_global = hdr[156] == b'g';
                ext_headers += 1;
                if ext_headers > MAX_EXT_HEADERS || raw_size > 1024 * 1024 {
                    return Err("excessive PAX extended header".to_owned());
                }
                pos = advance_tar(payload_off, raw_size, file_len)?;
                let mut buf = vec![0u8; raw_size as usize];
                reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
                if is_global {
                    parse_pax(&buf, &mut global_path, &mut global_size)?;
                } else {
                    parse_pax(&buf, &mut next_pax_path, &mut next_size)?;
                }
            }
            b'0' | 0 => {
                ext_headers = 0;
                count += 1;
                if count > MAX_TAR_MEMBERS {
                    return Err("tar exceeds maximum member count".to_owned());
                }
                let name = match next_pax_path
                    .take()
                    .or_else(|| next_gnu_name.take())
                    .or_else(|| global_path.clone())
                {
                    Some(n) => n,
                    None => tar_header_name(&hdr, is_ustar)?,
                };
                let size = next_size.take().or(global_size).unwrap_or(raw_size);
                pos = advance_tar(payload_off, size, file_len)?;
                on_regular(&name, payload_off, size)?;
            }
            b'5' => {
                ext_headers = 0;
                next_pax_path = None;
                next_gnu_name = None;
                let size = next_size.take().or(global_size).unwrap_or(raw_size);
                pos = advance_tar(payload_off, size, file_len)?;
            }
            other => {
                ext_headers = 0;
                next_pax_path = None;
                next_gnu_name = None;
                let size = next_size.take().or(global_size).unwrap_or(raw_size);
                pos = advance_tar(payload_off, size, file_len)?;
                if other != b'1' && other != b'2' {
                    return Err(format!("unsupported tar typeflag 0x{other:02x}"));
                }
            }
        }
    }
    Ok(())
}

fn read_full_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match r.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn advance_tar(offset: u64, size: u64, file_len: u64) -> Result<u64, String> {
    let padded = size
        .checked_next_multiple_of(TAR_BLOCK_U64)
        .ok_or_else(|| "tar member size overflow".to_owned())?;
    let next = offset
        .checked_add(padded)
        .ok_or_else(|| "tar offset overflow".to_owned())?;
    if next > file_len {
        return Err("truncated tar payload".to_owned());
    }
    Ok(next)
}

fn verify_tar_checksum(hdr: &[u8; TAR_BLOCK]) -> Result<(), String> {
    let expected = parse_octal(&hdr[148..156])?;
    let sum: u64 = hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| u64::from(if (148..156).contains(&i) { b' ' } else { b }))
        .sum();
    if sum != expected {
        return Err("tar header checksum mismatch".to_owned());
    }
    Ok(())
}

fn tar_header_name(hdr: &[u8; TAR_BLOCK], is_ustar: bool) -> Result<String, String> {
    fn cstr(f: &[u8]) -> Result<&str, String> {
        let end = f.iter().position(|&b| b == 0).unwrap_or(f.len());
        std::str::from_utf8(&f[..end]).map_err(|_| "non-UTF-8 tar filename".to_owned())
    }
    let name = cstr(&hdr[0..100])?;
    if is_ustar {
        let prefix = cstr(&hdr[345..500])?;
        if !prefix.is_empty() {
            return Ok(format!("{prefix}/{name}"));
        }
    }
    Ok(name.to_owned())
}

fn parse_tar_size(field: &[u8]) -> Result<u64, String> {
    if field.first() == Some(&0x80) {
        let tail: [u8; 8] = field
            .get(4..12)
            .filter(|_| field[1..4] == [0, 0, 0])
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| "tar base-256 size overflow".to_owned())?;
        return Ok(u64::from_be_bytes(tail));
    }
    parse_octal(field)
}

fn parse_octal(field: &[u8]) -> Result<u64, String> {
    let Some(start) = field.iter().position(|&b| b != b' ' && b != 0) else {
        return Err("empty octal field".to_owned());
    };
    let rest = &field[start..];
    let end = rest
        .iter()
        .position(|&b| b == 0 || b == b' ')
        .unwrap_or(rest.len());
    let mut val = 0u64;
    for &b in &rest[..end] {
        if !(b'0'..=b'7').contains(&b) {
            return Err("invalid octal digit".to_owned());
        }
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or_else(|| "octal overflow".to_owned())?;
    }
    Ok(val)
}

fn parse_pax(
    mut data: &[u8],
    path: &mut Option<String>,
    size: &mut Option<u64>,
) -> Result<(), String> {
    while !data.is_empty() {
        let sp = data
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| "malformed PAX record".to_owned())?;
        let len_str =
            std::str::from_utf8(&data[..sp]).map_err(|_| "non-UTF-8 PAX length".to_owned())?;
        let len: usize = len_str
            .parse()
            .map_err(|_| "invalid PAX length".to_owned())?;
        if len < sp + 2 || len > data.len() || data[len - 1] != b'\n' {
            return Err("invalid PAX record length".to_owned());
        }
        let body = &data[sp + 1..len - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| "malformed PAX record".to_owned())?;
        let k = std::str::from_utf8(&body[..eq]).map_err(|_| "non-UTF-8 PAX key".to_owned())?;
        if matches!(k, "path" | "size") {
            let v =
                std::str::from_utf8(&body[eq + 1..]).map_err(|_| "non-UTF-8 PAX val".to_owned())?;
            if k == "path" {
                *path = (!v.is_empty()).then(|| v.to_owned());
            } else if !v.is_empty() {
                *size = Some(
                    v.parse::<u64>()
                        .map_err(|_| "invalid PAX size".to_owned())?,
                );
            }
        }
        data = &data[len..];
    }
    Ok(())
}
