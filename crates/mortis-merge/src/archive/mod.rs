//! Binary package archive extraction (`.gpkg.tar`) and compression
//! probing/decompression (gzip, bzip2, xz incl. BCJ filters, zstd, none).
//!
//! Owner: `store` worker.

mod pax;
mod tar;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use md5::{Digest as _, Md5};
use mortis_plan::Digests;
use mortis_pms::Cpv;
use mortis_store::digest::MultiHasher;

use crate::MergeError;
use pax::{ExtractPolicy, PaxState, TarReadBudget, discard_exact, next_tar_entry};
use tar::extract_tar_impl;
pub(crate) use tar::{
    EtcAccountsFingerprint, ExtractedOwnerEntry, etc_accounts_fingerprint, reapply_image_ownership,
};

const IO_BUF_CAP: usize = 128 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Default safe zstd decompression window cap (2^27 = 128 MiB), preventing
/// multi-GiB per-worker RAM exhaustion from crafted zstd frames (`S-12`).
const ZSTD_WINDOW_LOG_MAX: u32 = 27;
/// Default safe XZ/LZMA2 decoder memory cap (256 MiB), covering `xz -9e`
/// dictionaries while blocking crafted multi-GiB dictionary frames (`M-02`).
const XZ_MEM_LIMIT_KB: u32 = 256 * 1024;

/// Detected archive compression format (matching Portage `compression_probe.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Compression {
    /// Uncompressed tar stream.
    None,
    /// gzip (`\x1f\x8b`).
    Gzip,
    /// bzip2 (`BZh`).
    Bzip2,
    /// xz (`\xfd7zXZ\x00`).
    Xz,
    /// zstd (`\x28\xb5\x2f\xfd` / skippable frames).
    Zstd,
    /// lz4 (`\x04\x22\x4d\x18` or legacy `\x02\x21\x4c\x18`; delegated to Portage).
    Lz4,
    /// lzip (`LZIP`; delegated to Portage).
    Lzip,
    /// lzop (`\x89LZO\x00\r\n\x1a\n`; delegated to Portage).
    Lzop,
}

impl Compression {
    /// Returns the Portage compression identifier if this format is valid in
    /// Portage (`compression_probe.py`) but not natively decompressed by
    /// `mortis-merge`, enabling clean delegation to Portage.
    pub fn unsupported_name(self) -> Option<&'static str> {
        match self {
            Self::Lz4 => Some("lz4"),
            Self::Lzip => Some("lzip"),
            Self::Lzop => Some("lzop"),
            Self::None | Self::Gzip | Self::Bzip2 | Self::Xz | Self::Zstd => None,
        }
    }
}

/// Output of extracting a `.gpkg.tar` binary package into a staging work directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedBinpkg {
    /// Extracted VDB metadata directory (`build-info/` equivalent).
    pub metadata_dir: PathBuf,
    /// Extracted install image directory (`${D}` equivalent).
    pub image_dir: PathBuf,
    /// Lowercase hex MD5 digest of the source binary package archive (`BINPKGMD5`).
    pub binpkg_md5: String,
    /// Extracted `SCHILY.xattr.*` attributes from `image.tar.*` keyed by image-relative path.
    pub image_xattrs: BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>,
}

/// Probes compression format from leading magic bytes.
pub fn probe_compression(magic: &[u8]) -> Compression {
    match magic {
        [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, ..] => Compression::Xz,
        [0x22..=0x28, 0xb5, 0x2f, 0xfd, ..] | [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..] => {
            Compression::Zstd
        }
        [b'B', b'Z', b'h', ..] => Compression::Bzip2,
        [0x1f, 0x8b, ..] => Compression::Gzip,
        [0x04, 0x22, 0x4d, 0x18, ..] | [0x02, 0x21, 0x4c, 0x18, ..] => Compression::Lz4,
        [b'L', b'Z', b'I', b'P', ..] => Compression::Lzip,
        [0x89, b'L', b'Z', b'O', 0x00, 0x0d, 0x0a, 0x1a, 0x0a, ..] => Compression::Lzop,
        _ => Compression::None,
    }
}

/// Probes a `.gpkg.tar` binary package's inner `metadata.tar.*` and `image.tar.*`
/// headers for valid Portage compression formats not handled natively (`"lz4"`,
/// `"lzip"`, `"lzop"`). Returns `Ok(None)` for natively supported GPKGs and
/// non-GPKG files (such as legacy `.tbz2`/xpak archives).
pub fn detect_unsupported_gpkg_compression(
    path: &Path,
) -> Result<Option<&'static str>, MergeError> {
    let mut file = File::open(path).at(path)?;
    detect_unsupported_gpkg_compression_file(&mut file, path)
}

/// Like [`detect_unsupported_gpkg_compression`], probing an already-opened
/// [`File`] descriptor and restoring its cursor to offset `0` before returning.
pub fn detect_unsupported_gpkg_compression_file(
    file: &mut File,
    pkg_path: &Path,
) -> Result<Option<&'static str>, MergeError> {
    let res = probe_unsupported_gpkg_inner(file, pkg_path);
    let _ = file.seek(SeekFrom::Start(0));
    res
}

fn probe_unsupported_gpkg_inner(
    file: &mut File,
    pkg_path: &Path,
) -> Result<Option<&'static str>, MergeError> {
    let meta = file.metadata().at(pkg_path)?;
    if !meta.file_type().is_file() {
        return Ok(None);
    }
    let file_len = meta.len();
    if file_len >= 16 {
        let mut t = [0u8; 16];
        file.seek(SeekFrom::End(-16)).at(pkg_path)?;
        file.read_exact(&mut t).at(pkg_path)?;
        if &t[..8] == b"XPAKSTOP" && &t[12..] == b"STOP" {
            return Ok(None);
        }
    }
    file.seek(SeekFrom::Start(0)).at(pkg_path)?;
    let mut pax = PaxState::default();
    let mut budget = TarReadBudget::outer(file_len);
    let mut saw_gpkg = false;
    while let Some(entry) = match next_tar_entry(file, &mut pax, &mut budget) {
        Ok(e) => e,
        Err(_) => return Ok(None),
    } {
        if !matches!(entry.typeflag, b'0' | 0) {
            return Ok(None);
        }
        let offset = file.stream_position().at(pkg_path)?;
        let Some(padded) = entry.size.checked_next_multiple_of(512) else {
            return Ok(None);
        };
        let Some(next) = offset.checked_add(padded).filter(|&end| end <= file_len) else {
            return Ok(None);
        };
        let Ok((_, base)) = split_gpkg_path(&entry.path) else {
            return Ok(None);
        };
        if base == "gpkg-1" {
            saw_gpkg = true;
        }
        if is_tar_stem(base, "metadata.tar") || is_tar_stem(base, "image.tar") {
            let n = entry.size.min(16) as usize;
            let mut magic = [0u8; 16];
            file.read_exact(&mut magic[..n]).at(pkg_path)?;
            if let Some(name) = probe_compression(&magic[..n]).unsupported_name()
                && (saw_gpkg || base.starts_with("metadata.tar") || base.starts_with("image.tar"))
            {
                return Ok(Some(name));
            }
        }
        file.seek(SeekFrom::Start(next)).at(pkg_path)?;
    }
    Ok(None)
}

/// Wraps `reader` in the buffered decompressor for `compression`.
pub fn decompress_reader<'a>(
    compression: Compression,
    reader: Box<dyn Read + 'a>,
) -> Result<Box<dyn Read + 'a>, MergeError> {
    match compression {
        Compression::None => Ok(reader),
        Compression::Gzip => Ok(Box::new(flate2::bufread::MultiGzDecoder::new(
            BufReader::with_capacity(IO_BUF_CAP, reader),
        ))),
        Compression::Bzip2 => Ok(Box::new(bzip2::bufread::MultiBzDecoder::new(
            BufReader::with_capacity(IO_BUF_CAP, reader),
        ))),
        Compression::Zstd => {
            let mut decoder =
                zstd::stream::read::Decoder::new(BufReader::with_capacity(IO_BUF_CAP, reader))
                    .map_err(|e| arch(format!("zstd init: {e}")))?;
            decoder
                .window_log_max(ZSTD_WINDOW_LOG_MAX)
                .map_err(|e| arch(format!("zstd window_log_max: {e}")))?;
            Ok(Box::new(decoder))
        }
        Compression::Xz => Ok(Box::new(lzma_rust2::XzReader::new_mem_limit(
            BufReader::with_capacity(IO_BUF_CAP, reader),
            true,
            XZ_MEM_LIMIT_KB,
        ))),
        Compression::Lz4 | Compression::Lzip | Compression::Lzop => {
            Err(MergeError::UnsupportedCompression(
                compression
                    .unsupported_name()
                    .unwrap_or("unknown")
                    .to_owned(),
            ))
        }
    }
}

/// Extracts a tar stream (ustar/GNU/PAX incl. `SCHILY.xattr.*`, ownership,
/// hardlinks, symlinks, modes, mtimes) into `dest_dir`, rejecting path traversal.
pub fn extract_tar_to_dir(reader: &mut dyn Read, dest_dir: &Path) -> Result<(), MergeError> {
    extract_tar_impl(
        reader,
        dest_dir,
        None,
        Path::new("/"),
        ExtractPolicy::Full,
        false,
    )
    .map(|_| ())
}

/// Extracts a tar stream into `dest_dir` and returns any extracted
/// `SCHILY.xattr.*` attributes keyed by archive-relative path.
pub fn extract_tar_with_xattrs(
    reader: &mut dyn Read,
    dest_dir: &Path,
) -> Result<BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>, MergeError> {
    extract_tar_impl(
        reader,
        dest_dir,
        None,
        Path::new("/"),
        ExtractPolicy::Full,
        false,
    )
    .map(|(xattrs, _)| xattrs)
}

/// Like [`extract_tar_with_xattrs`], resolving `uname`/`gname` ownership
/// against `<root>/etc/{passwd,group}` instead of host `/etc`.
pub fn extract_tar_with_xattrs_for_root(
    reader: &mut dyn Read,
    dest_dir: &Path,
    root: &Path,
) -> Result<BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>, MergeError> {
    extract_tar_impl(reader, dest_dir, None, root, ExtractPolicy::Full, false)
        .map(|(xattrs, _)| xattrs)
}

/// Extracts a `.gpkg.tar` archive into `work_dir` in a single sequential pass
/// (computing `BINPKGMD5`, verifying `Manifest` sizes & digests, decompressing,
/// and extracting `metadata.tar.*` and `image.tar.*`). Returns an explicit error
/// for legacy `.tbz2`/xpak archives.
pub fn extract_binpkg(pkg_path: &Path, work_dir: &Path) -> Result<ExtractedBinpkg, MergeError> {
    extract_binpkg_for_root(pkg_path, work_dir, Path::new("/"))
}

/// Like [`extract_binpkg`], resolving archive `uname`/`gname` ownership against
/// `<root>/etc/{passwd,group}` instead of host `/etc`.
pub fn extract_binpkg_for_root(
    pkg_path: &Path,
    work_dir: &Path,
    root: &Path,
) -> Result<ExtractedBinpkg, MergeError> {
    let file = File::open(pkg_path).at(pkg_path)?;
    extract_binpkg_from_file(file, pkg_path, work_dir, root)
}

/// Like [`extract_binpkg_for_root`], extracting directly from a caller-opened
/// [`File`] descriptor without reopening `pkg_path` (`S-05` single-fd boundary).
///
/// `pkg_path` is used strictly for error diagnostics and fallback `CATEGORY`
/// inference when `build-info/CATEGORY` is absent from the archive.
pub fn extract_binpkg_from_file(
    file: File,
    pkg_path: &Path,
    work_dir: &Path,
    root: &Path,
) -> Result<ExtractedBinpkg, MergeError> {
    extract_binpkg_from_file_inner(file, pkg_path, work_dir, root, false).map(|(ext, _)| ext)
}

pub(crate) fn extract_binpkg_from_file_with_owners(
    file: File,
    pkg_path: &Path,
    work_dir: &Path,
    root: &Path,
) -> Result<(ExtractedBinpkg, Vec<ExtractedOwnerEntry>), MergeError> {
    extract_binpkg_from_file_inner(file, pkg_path, work_dir, root, true)
}

fn extract_binpkg_from_file_inner(
    mut file: File,
    pkg_path: &Path,
    work_dir: &Path,
    root: &Path,
    collect_owners: bool,
) -> Result<(ExtractedBinpkg, Vec<ExtractedOwnerEntry>), MergeError> {
    let (metadata_dir, image_dir) = (work_dir.join("build-info"), work_dir.join("image"));
    fs::create_dir_all(&metadata_dir).at(&metadata_dir)?;
    fs::create_dir_all(&image_dir).at(&image_dir)?;

    let meta = file.metadata().at(pkg_path)?;
    if !meta.file_type().is_file() {
        return Err(arch(format!(
            "binary package is not a regular file: '{}'",
            pkg_path.display()
        )));
    }
    let file_len = meta.len();
    if file_len >= 16 {
        let mut t = [0u8; 16];
        file.seek(SeekFrom::End(-16)).at(pkg_path)?;
        file.read_exact(&mut t).at(pkg_path)?;
        if &t[..8] == b"XPAKSTOP" && &t[12..] == b"STOP" {
            return Err(arch("unsupported legacy .tbz2/xpak format (use .gpkg.tar)"));
        }
    }
    let (prefix, binpkg_md5, image_xattrs, image_owners) = extract_gpkg_single_pass(
        file,
        pkg_path,
        file_len,
        &metadata_dir,
        &image_dir,
        root,
        collect_owners,
    )?;
    ensure_category_and_pf(&metadata_dir, pkg_path, &prefix)?;
    Ok((
        ExtractedBinpkg {
            metadata_dir,
            image_dir,
            binpkg_md5,
            image_xattrs,
        },
        image_owners,
    ))
}

type XattrMap = BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>;
type ManifestMap = BTreeMap<String, (u64, Digests)>;

/// Tee reader computing `BINPKGMD5` over every byte of the outer `.gpkg.tar`.
struct Md5Reader<R> {
    inner: R,
    hasher: Md5,
}

impl<R> Md5Reader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Md5::new(),
        }
    }

    fn finish_hex(self) -> String {
        self.hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

impl<R: Read> Read for Md5Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Replays probed magic bytes before reading the rest of a member stream.
struct PrefixReader<R> {
    prefix: [u8; 16],
    pos: usize,
    len: usize,
    inner: R,
}

impl<R: Read> Read for PrefixReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let n = (self.len - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

/// Streams a single GPKG member through [`MultiHasher`] while decompressing.
struct MemberHasher<R> {
    inner: R,
    hasher: MultiHasher,
}

impl<R: Read> Read for MemberHasher<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Lightweight outer-tar header index (~3 KiB read) validating GPKG container
/// invariants and parsing `Manifest` before streaming payloads once.
fn index_gpkg_manifest(
    file: &mut File,
    pkg_path: &Path,
    file_len: u64,
) -> Result<(String, ManifestMap), MergeError> {
    file.seek(SeekFrom::Start(0)).at(pkg_path)?;
    let (mut pax, mut prefix, mut members) = (PaxState::default(), None, BTreeMap::new());
    let mut budget = TarReadBudget::outer(file_len);
    while let Some(entry) = next_tar_entry(file, &mut pax, &mut budget)? {
        if !matches!(entry.typeflag, b'0' | 0) {
            return Err(arch(format!(
                "unsupported gpkg outer tar typeflag 0x{:02x}",
                entry.typeflag
            )));
        }
        let offset = file.stream_position().at(pkg_path)?;
        let padded = entry
            .size
            .checked_next_multiple_of(512)
            .ok_or_else(|| arch("gpkg member size overflow"))?;
        let next = offset
            .checked_add(padded)
            .filter(|&end| end <= file_len)
            .ok_or_else(|| arch("truncated gpkg member payload"))?;
        let (dir, base) = split_gpkg_path(&entry.path)?;
        match &prefix {
            None => prefix = Some(dir.to_owned()),
            Some(p) if p != dir => {
                return Err(arch(format!("inconsistent gpkg prefix: '{p}' vs '{dir}'")));
            }
            Some(_) => {}
        }
        if members
            .insert(base.to_owned(), (offset, entry.size))
            .is_some()
        {
            return Err(arch(format!("duplicate gpkg member: '{}'", entry.path)));
        }
        file.seek(SeekFrom::Start(next)).at(pkg_path)?;
    }
    let prefix = prefix.ok_or_else(|| arch("empty gpkg archive"))?;
    if !members.contains_key("gpkg-1") {
        return Err(arch("missing gpkg-1 version marker"));
    }
    let &(m_off, m_sz) = members
        .get("Manifest")
        .ok_or_else(|| arch("Manifest not found in gpkg"))?;
    if m_sz > MAX_MANIFEST_BYTES {
        return Err(arch("gpkg Manifest exceeds size limit"));
    }
    file.seek(SeekFrom::Start(m_off)).at(pkg_path)?;
    let mut raw = vec![0u8; m_sz as usize];
    file.read_exact(&mut raw).at(pkg_path)?;
    let text = std::str::from_utf8(&raw).map_err(|_| arch("gpkg Manifest is not UTF-8"))?;
    let expected = parse_gpkg_manifest(&strip_pgp_clearsign(text)?)?;

    // Validate exact member set and sizes before extracting anything to disk.
    let mut unmatched = expected.len();
    let (mut got_meta, mut got_img) = (false, false);
    for (name, &(_, size)) in &members {
        if name == "Manifest" {
            continue;
        }
        let &(exp_sz, _) = expected
            .get(name)
            .ok_or_else(|| arch(format!("extra gpkg member not in Manifest: {name}")))?;
        if size != exp_sz {
            return Err(arch(format!(
                "gpkg member '{name}' size mismatch: expected {exp_sz}, got {size}"
            )));
        }
        unmatched = unmatched
            .checked_sub(1)
            .ok_or_else(|| arch("duplicate gpkg member"))?;
        if is_tar_stem(name, "metadata.tar") {
            if std::mem::replace(&mut got_meta, true) {
                return Err(arch("duplicate metadata.tar in gpkg"));
            }
        } else if is_tar_stem(name, "image.tar") && std::mem::replace(&mut got_img, true) {
            return Err(arch("duplicate image.tar in gpkg"));
        }
    }
    if unmatched != 0 {
        return Err(arch("gpkg member listed in Manifest missing from archive"));
    }
    if !got_meta || !got_img {
        return Err(arch("gpkg missing metadata.tar* or image.tar*"));
    }
    Ok((prefix, expected))
}

fn extract_gpkg_single_pass(
    mut file: File,
    pkg_path: &Path,
    file_len: u64,
    metadata_dir: &Path,
    image_dir: &Path,
    root: &Path,
    collect_owners: bool,
) -> Result<(String, String, XattrMap, Vec<ExtractedOwnerEntry>), MergeError> {
    let (prefix, expected) = index_gpkg_manifest(&mut file, pkg_path, file_len)?;
    file.seek(SeekFrom::Start(0)).at(pkg_path)?;

    let mut br = BufReader::with_capacity(IO_BUF_CAP, Md5Reader::new(file));
    let (mut pax, mut image_xattrs, mut image_owners) =
        (PaxState::default(), BTreeMap::new(), Vec::new());
    let mut budget = TarReadBudget::outer(file_len);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let (mut got_meta, mut got_img) = (false, false);
    while let Some(entry) = next_tar_entry(&mut br, &mut pax, &mut budget)? {
        if !matches!(entry.typeflag, b'0' | 0) {
            return Err(arch(format!(
                "unsupported gpkg outer tar typeflag 0x{:02x}",
                entry.typeflag
            )));
        }
        let (dir, base) = split_gpkg_path(&entry.path)?;
        if dir != prefix {
            return Err(arch(format!(
                "inconsistent gpkg prefix between passes: '{prefix}' vs '{dir}'"
            )));
        }
        let padded = entry
            .size
            .checked_next_multiple_of(512)
            .ok_or_else(|| arch("size overflow"))?;
        if base == "Manifest" {
            discard_exact(&mut br, padded)?;
            continue;
        }
        if !seen.insert(base.to_owned()) {
            return Err(arch(format!("duplicate gpkg member in pass 2: '{base}'")));
        }
        let (exp_sz, digests) = expected.get(base).ok_or_else(|| MergeError::Io {
            path: pkg_path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("gpkg archive mutated between passes: unexpected member '{base}'"),
            ),
        })?;
        if entry.size != *exp_sz {
            return Err(MergeError::Io {
                path: pkg_path.to_path_buf(),
                source: io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "gpkg archive mutated between passes: member '{base}' size {} != expected {exp_sz}",
                        entry.size
                    ),
                ),
            });
        }
        let target = if is_tar_stem(base, "metadata.tar") {
            got_meta = true;
            Some((metadata_dir, "metadata", ExtractPolicy::MetadataOnly, false))
        } else if is_tar_stem(base, "image.tar") {
            got_img = true;
            Some((image_dir, "image", ExtractPolicy::Full, true))
        } else {
            None
        };
        if let Some((dest, strip, policy, keep_xattrs)) = target {
            let (mut magic, n) = ([0u8; 16], entry.size.min(16) as usize);
            br.read_exact(&mut magic[..n]).at(pkg_path)?;
            let comp = probe_compression(&magic[..n]);
            let prefixed = PrefixReader {
                prefix: magic,
                pos: 0,
                len: n,
                inner: (&mut br).take(entry.size - n as u64),
            };
            let mut hashed = MemberHasher {
                inner: prefixed,
                hasher: MultiHasher::for_digests(digests),
            };
            let extract_res = decompress_reader(comp, Box::new(&mut hashed)).and_then(|mut dec| {
                extract_tar_impl(
                    &mut dec,
                    dest,
                    Some(strip),
                    root,
                    policy,
                    collect_owners && keep_xattrs,
                )
            });
            // Always drain remaining member bytes and verify digest FIRST so a
            // tampered archive reports a clean digest mismatch.
            io::copy(&mut hashed, &mut io::sink()).at(pkg_path)?;
            hashed.hasher.verify(Some(*exp_sz), digests)?;
            let (xattrs, owners) = extract_res?;
            if keep_xattrs {
                image_xattrs = xattrs;
                image_owners = owners;
            }
        } else {
            let mut hashed = MemberHasher {
                inner: (&mut br).take(entry.size),
                hasher: MultiHasher::for_digests(digests),
            };
            io::copy(&mut hashed, &mut io::sink()).at(pkg_path)?;
            hashed.hasher.verify(Some(*exp_sz), digests)?;
        }
        discard_exact(&mut br, padded - entry.size)?;
    }

    if seen.len() != expected.len() || !got_meta || !got_img {
        return Err(MergeError::Io {
            path: pkg_path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                "gpkg archive mutated between passes: incomplete member set",
            ),
        });
    }

    // Drain trailing EOF zero blocks so BINPKGMD5 matches the entire file.
    io::copy(&mut br, &mut io::sink()).at(pkg_path)?;
    let binpkg_md5 = br.into_inner().finish_hex();
    Ok((prefix, binpkg_md5, image_xattrs, image_owners))
}

fn is_tar_stem(base: &str, stem: &str) -> bool {
    !base.ends_with(".sig")
        && (base == stem || base.strip_prefix(stem).is_some_and(|r| r.starts_with('.')))
}

fn split_gpkg_path(full_name: &str) -> Result<(&str, &str), MergeError> {
    if full_name.contains(['\0', '\n', '\r']) {
        return Err(arch(format!("invalid gpkg member path: '{full_name}'")));
    }
    let (dir, base) = full_name
        .split_once('/')
        .ok_or_else(|| arch(format!("invalid gpkg member path: '{full_name}'")))?;
    let bad = |s: &str| s.is_empty() || s == "." || s == "..";
    if base.contains('/') || bad(dir) || bad(base) {
        return Err(arch(format!("invalid gpkg member path: '{full_name}'")));
    }
    Ok((dir, base))
}

fn strip_pgp_clearsign(text: &str) -> Result<String, MergeError> {
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("-----BEGIN PGP SIGNED MESSAGE-----") {
        return Ok(text.to_owned());
    }
    let mut out = String::new();
    for l in lines.skip_while(|l| !l.trim().is_empty()).skip(1) {
        if l.trim() == "-----BEGIN PGP SIGNATURE-----" {
            return Ok(out);
        }
        out.push_str(l.strip_prefix("- ").unwrap_or(l));
        out.push('\n');
    }
    Err(arch("truncated PGP clearsigned gpkg Manifest"))
}

fn parse_gpkg_manifest(text: &str) -> Result<ManifestMap, MergeError> {
    let mut out = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut tok = line.split_ascii_whitespace();
        if tok.next() != Some("DATA") {
            return Err(arch(format!("invalid gpkg Manifest line: '{line}'")));
        }
        let name = tok
            .next()
            .ok_or_else(|| arch("gpkg Manifest missing filename"))?;
        let size: u64 = tok
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| arch("gpkg Manifest invalid size"))?;
        let mut digests = Digests::new();
        while let Some(algo) = tok.next() {
            let hex = tok
                .next()
                .ok_or_else(|| arch("gpkg Manifest dangling digest"))?;
            if digests.insert(algo.to_owned(), hex.to_owned()).is_some() {
                return Err(arch(format!("duplicate Manifest digest {algo}")));
            }
        }
        if out.insert(name.to_owned(), (size, digests)).is_some() {
            return Err(arch(format!("duplicate Manifest entry for {name}")));
        }
    }
    Ok(out)
}

fn ensure_category_and_pf(meta: &Path, pkg: &Path, prefix: &str) -> Result<(), MergeError> {
    let (cat_p, pf_p) = (meta.join("CATEGORY"), meta.join("PF"));
    let read = |p: &Path| {
        fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let Some(cat) = read(&cat_p).or_else(|| pkg.parent()?.file_name()?.to_str().map(str::to_owned))
    else {
        return Ok(());
    };
    let bid = read(&meta.join("BUILD_ID"));
    let pf = read(&pf_p).unwrap_or_else(|| {
        bid.as_deref()
            .and_then(|b| prefix.strip_suffix(&format!("-{b}")))
            .unwrap_or(prefix)
            .to_owned()
    });
    if format!("{cat}/{pf}").parse::<Cpv>().is_ok() {
        for (path, val) in [(&cat_p, cat), (&pf_p, pf)] {
            if !path.is_file() {
                fs::write(path, format!("{val}\n")).at(path)?;
            }
        }
    }
    Ok(())
}

pub(super) fn arch(msg: impl Into<String>) -> MergeError {
    MergeError::Archive(msg.into())
}

pub(super) trait IoCtx<T> {
    fn at(self, path: &Path) -> Result<T, MergeError>;
}

impl<T> IoCtx<T> for io::Result<T> {
    fn at(self, path: &Path) -> Result<T, MergeError> {
        self.map_err(|source| MergeError::Io {
            path: path.to_path_buf(),
            source,
        })
    }
}
