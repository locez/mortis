//! Binary package archive extraction (`.gpkg.tar`) and pure-Rust compression
//! probing/decompression (gzip, bzip2, xz, zstd, none).
//!
//! Owner: `store` worker.

mod tar;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use md5::{Digest as _, Md5};
use mortis_pms::Cpv;
use mortis_store::{StoreError, gpkg::verify_gpkg, signature::SignatureVerifier};
use ruzstd::decoding::{
    BlockDecodingStrategy, FrameDecoder,
    errors::{FrameDecoderError, ReadFrameHeaderError},
};

use crate::MergeError;
use tar::{PaxState, discard_exact, extract_tar_impl, next_tar_entry};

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
        _ => Compression::None,
    }
}

/// Wraps `reader` in the pure-Rust decompressor for `compression`.
pub fn decompress_reader<'a>(
    compression: Compression,
    reader: Box<dyn Read + 'a>,
) -> Result<Box<dyn Read + 'a>, MergeError> {
    match compression {
        Compression::None => Ok(reader),
        Compression::Gzip => Ok(Box::new(flate2::read::MultiGzDecoder::new(reader))),
        Compression::Bzip2 => Ok(Box::new(bzip2::read::MultiBzDecoder::new(reader))),
        Compression::Zstd => {
            let mut decoder = FrameDecoder::new();
            decoder.set_max_window_size(if usize::BITS >= 64 { 1 << 31 } else { 1 << 27 });
            Ok(Box::new(MultiZstdReader {
                source: BufReader::new(reader),
                decoder,
                init: false,
            }))
        }
        Compression::Xz => {
            let (mut br, mut out, mut decoded) = (BufReader::new(reader), Vec::new(), false);
            loop {
                let mut nuls = 0usize;
                loop {
                    let buf = br.fill_buf().map_err(|e| arch(format!("xz read: {e}")))?;
                    let z = buf.iter().take_while(|&&b| b == 0).count();
                    if z == 0 {
                        if nuls > 0 && (!decoded || !nuls.is_multiple_of(4)) {
                            return Err(arch("invalid xz stream padding"));
                        }
                        if buf.is_empty() {
                            return Ok(Box::new(Cursor::new(out)));
                        }
                        break;
                    }
                    br.consume(z);
                    nuls += z;
                }
                match lzma_rs::xz_decompress(&mut br, &mut out) {
                    Ok(()) => decoded = true,
                    Err(lzma_rs::error::Error::XzError(ref m))
                        if m == "Unexpected data after last XZ block" =>
                    {
                        decoded = true;
                    }
                    Err(e) => return Err(arch(format!("xz decompress: {e}"))),
                }
            }
        }
    }
}

struct MultiZstdReader<R: Read> {
    source: BufReader<R>,
    decoder: FrameDecoder,
    init: bool,
}

impl<R: Read> Read for MultiZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if !self.init || (self.decoder.is_finished() && self.decoder.can_collect() == 0) {
                if self.source.fill_buf()?.is_empty() {
                    return Ok(0);
                }
                match self.decoder.reset(&mut self.source) {
                    Ok(()) => self.init = true,
                    Err(FrameDecoderError::ReadFrameHeaderError(
                        ReadFrameHeaderError::SkipFrame { length, .. },
                    )) => {
                        let skip = u64::from(length);
                        if io::copy(&mut self.source.by_ref().take(skip), &mut io::sink())? < skip {
                            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "zstd skip"));
                        }
                        self.init = false;
                        continue;
                    }
                    Err(e) => return Err(io::Error::other(e)),
                }
            }
            while self.decoder.can_collect() == 0 && !self.decoder.is_finished() {
                self.decoder
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(io::Error::other)?;
            }
            if self.decoder.can_collect() > 0 || buf.is_empty() {
                return self.decoder.read(buf);
            }
        }
    }
}

/// Extracts a tar stream (ustar/GNU/PAX incl. `SCHILY.xattr.*`, ownership,
/// hardlinks, symlinks, modes, mtimes) into `dest_dir`, rejecting path traversal.
pub fn extract_tar_to_dir(reader: &mut dyn Read, dest_dir: &Path) -> Result<(), MergeError> {
    extract_tar_impl(reader, dest_dir, None).map(|_| ())
}

/// Extracts a tar stream into `dest_dir` and returns any extracted
/// `SCHILY.xattr.*` attributes keyed by archive-relative path.
pub fn extract_tar_with_xattrs(
    reader: &mut dyn Read,
    dest_dir: &Path,
) -> Result<BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>, MergeError> {
    extract_tar_impl(reader, dest_dir, None)
}

/// Extracts a `.gpkg.tar` archive into `work_dir`, populating `metadata_dir`,
/// `image_dir`, and `binpkg_md5`. Returns an explicit error for legacy `.tbz2`/xpak.
pub fn extract_binpkg(pkg_path: &Path, work_dir: &Path) -> Result<ExtractedBinpkg, MergeError> {
    let binpkg_md5 = compute_file_md5(pkg_path)?;
    let (metadata_dir, image_dir) = (work_dir.join("build-info"), work_dir.join("image"));
    fs::create_dir_all(&metadata_dir).at(&metadata_dir)?;
    fs::create_dir_all(&image_dir).at(&image_dir)?;

    let mut file = File::open(pkg_path).at(pkg_path)?;
    if file.metadata().at(pkg_path)?.len() >= 16 {
        let mut t = [0u8; 16];
        file.seek(SeekFrom::End(-16)).at(pkg_path)?;
        file.read_exact(&mut t).at(pkg_path)?;
        if &t[..8] == b"XPAKSTOP" && &t[12..] == b"STOP" {
            return Err(arch("unsupported legacy .tbz2/xpak format (use .gpkg.tar)"));
        }
    }
    let (prefix, image_xattrs) = extract_gpkg(&mut file, pkg_path, &metadata_dir, &image_dir)?;
    ensure_category_and_pf(&metadata_dir, pkg_path, &prefix)?;
    Ok(ExtractedBinpkg {
        metadata_dir,
        image_dir,
        binpkg_md5,
        image_xattrs,
    })
}

struct IntegrityOnlyVerifier;

impl SignatureVerifier for IntegrityOnlyVerifier {
    fn verify_detached(&self, _: &mut dyn Read, _: &[u8]) -> Result<(), StoreError> {
        Ok(())
    }

    fn verify_cleartext(&self, signed: &[u8]) -> Result<Vec<u8>, StoreError> {
        let pe = |r: &str| StoreError::Parse {
            what: "gpkg Manifest".into(),
            line: None,
            reason: r.into(),
        };
        let text = std::str::from_utf8(signed).map_err(|_| pe("non-UTF-8 Manifest"))?;
        let mut lines = text.lines();
        if lines.next().map(str::trim) != Some("-----BEGIN PGP SIGNED MESSAGE-----") {
            return Ok(signed.to_vec());
        }
        let mut out = String::new();
        for l in lines.skip_while(|l| !l.trim().is_empty()).skip(1) {
            if l.trim() == "-----BEGIN PGP SIGNATURE-----" {
                return Ok(out.into_bytes());
            }
            out.push_str(l.strip_prefix("- ").unwrap_or(l));
            out.push('\n');
        }
        Err(pe("truncated PGP clearsigned Manifest"))
    }
}

type XattrMap = BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>;

fn extract_gpkg(
    file: &mut File,
    pkg_path: &Path,
    metadata_dir: &Path,
    image_dir: &Path,
) -> Result<(String, XattrMap), MergeError> {
    match verify_gpkg(pkg_path, &IntegrityOnlyVerifier) {
        Ok(()) | Err(StoreError::Unsigned(_)) => {}
        Err(e) => return Err(MergeError::Store(e)),
    }
    file.seek(SeekFrom::Start(0)).at(pkg_path)?;
    let (mut pax, mut prefix, mut seen, mut image_xattrs) =
        (PaxState::default(), None, [false; 2], BTreeMap::new());
    while let Some(entry) = next_tar_entry(file, &mut pax)? {
        let (dir, base) = entry
            .path
            .split_once('/')
            .ok_or_else(|| arch("bad gpkg path"))?;
        prefix.get_or_insert_with(|| dir.to_owned());
        let padded = entry
            .size
            .checked_next_multiple_of(512)
            .ok_or_else(|| arch("size"))?;
        let is_stem =
            |s: &str| !base.ends_with(".sig") && (base == s || base.starts_with(&format!("{s}.")));
        let slot = if is_stem("metadata.tar") {
            Some((0, metadata_dir, "metadata"))
        } else if is_stem("image.tar") {
            Some((1, image_dir, "image"))
        } else {
            None
        };
        let Some((idx, dest, strip)) = slot else {
            discard_exact(file, padded)?;
            continue;
        };
        if std::mem::replace(&mut seen[idx], true) {
            return Err(arch(format!("duplicate {strip}.tar in gpkg")));
        }
        let start = file.stream_position().at(pkg_path)?;
        let (mut magic, n) = ([0u8; 16], entry.size.min(16) as usize);
        file.read_exact(&mut magic[..n]).at(pkg_path)?;
        file.seek(SeekFrom::Start(start)).at(pkg_path)?;
        let comp = probe_compression(&magic[..n]);
        let extracted = extract_tar_impl(
            &mut decompress_reader(comp, Box::new(file.take(entry.size)))?,
            dest,
            Some(strip),
        )?;
        if idx == 1 {
            image_xattrs = extracted;
        }
        file.seek(SeekFrom::Start(start + padded)).at(pkg_path)?;
    }
    if seen != [true, true] {
        return Err(arch("gpkg missing metadata.tar* or image.tar*"));
    }
    Ok((
        prefix.ok_or_else(|| arch("empty gpkg archive"))?,
        image_xattrs,
    ))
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

fn compute_file_md5(path: &Path) -> Result<String, MergeError> {
    let (mut file, mut hasher, mut buf) =
        (File::open(path).at(path)?, Md5::new(), [0u8; 64 * 1024]);
    while let n @ 1.. = file.read(&mut buf).at(path)? {
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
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
