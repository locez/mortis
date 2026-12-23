//! Binary package archive extraction (`.gpkg.tar`) and pure-Rust compression
//! probing/decompression (gzip, bzip2, xz, zstd, none).
//!
//! Owner: `store` worker.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::{self, BufRead, BufReader, Cursor, Read, Seek, SeekFrom};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use md5::{Digest as _, Md5};
use mortis_pms::Cpv;
use mortis_store::{StoreError, gpkg::verify_gpkg, signature::SignatureVerifier};
use ruzstd::decoding::{
    BlockDecodingStrategy, FrameDecoder,
    errors::{FrameDecoderError, ReadFrameHeaderError},
};

use crate::MergeError;

const TAR_BLOCK: usize = 512;
const MAX_CONTROL_BYTES: u64 = 4 * 1024 * 1024;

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

/// Extracts a tar stream (ustar/GNU/PAX incl. `SCHILY.xattr.*`, hardlinks,
/// symlinks, modes, mtimes) into `dest_dir`, rejecting path traversal.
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

#[derive(Default)]
struct PaxState {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
    mtime: Option<SystemTime>,
    xattrs: BTreeMap<String, Vec<u8>>,
}

struct TarEntryMeta {
    typeflag: u8,
    path: String,
    linkpath: String,
    size: u64,
    mode: u32,
    mtime: SystemTime,
    xattrs: BTreeMap<String, Vec<u8>>,
}

fn next_tar_entry(
    reader: &mut dyn Read,
    global_pax: &mut PaxState,
) -> Result<Option<TarEntryMeta>, MergeError> {
    let (mut next_pax, mut hdr) = (PaxState::default(), [0u8; TAR_BLOCK]);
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
            if next_pax.path.is_some() || next_pax.linkpath.is_some() || next_pax.size.is_some() {
                return Err(arch("dangling tar ext header"));
            }
            return Ok(None);
        }
        if total < TAR_BLOCK {
            return Err(arch("truncated tar header"));
        }
        let is_ustar = verify_tar_header(&hdr)?;
        let raw_size = parse_tar_size(&hdr[124..136])?;
        match hdr[156] {
            b'L' | b'K' | b'x' | b'g' => {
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
        let raw_mtime = UNIX_EPOCH + Duration::from_secs(parse_octal(&hdr[136..148], true)?);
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
            mtime,
            xattrs,
        }));
    }
}

fn extract_tar_impl(
    reader: &mut dyn Read,
    dest_dir: &Path,
    strip_prefix: Option<&str>,
) -> Result<BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>, MergeError> {
    fs::create_dir_all(dest_dir).at(dest_dir)?;
    let real_root = fs::canonicalize(dest_dir).at(dest_dir)?;
    let (mut global_pax, mut extracted, mut xattr_map) =
        (PaxState::default(), BTreeSet::new(), BTreeMap::new());
    let mut deferred_dirs: Vec<(PathBuf, u32, SystemTime)> = Vec::new();

    while let Some(entry) = next_tar_entry(reader, &mut global_pax)? {
        let padded = entry
            .size
            .checked_next_multiple_of(512)
            .ok_or_else(|| arch("tar size"))?;
        let Some(rel) = sanitize_tar_path(&entry.path, strip_prefix)? else {
            discard_exact(reader, padded)?;
            continue;
        };
        let dest = dest_dir.join(&rel);
        verify_ancestors_contained(&real_root, dest_dir, &rel)?;
        if !matches!(entry.typeflag, b'0' | 0) {
            discard_exact(reader, padded)?;
        }
        match entry.typeflag {
            b'5' => {
                fs::create_dir_all(&dest).at(&dest)?;
                deferred_dirs.push((dest, entry.mode, entry.mtime));
            }
            b'0' | 0 => {
                ensure_parent_and_clear(&dest)?;
                let mut file = File::create(&dest).at(&dest)?;
                let n = io::copy(&mut reader.take(entry.size), &mut file)
                    .map_err(|e| arch(format!("tar payload: {e}")))?;
                if n != entry.size {
                    return Err(arch(format!("truncated tar entry '{}'", rel.display())));
                }
                discard_exact(reader, padded - entry.size)?;
                let _ = file.set_modified(entry.mtime);
                fs::set_permissions(&dest, Permissions::from_mode(entry.mode)).at(&dest)?;
            }
            b'2' => {
                if entry.linkpath.is_empty() || entry.linkpath.contains('\0') {
                    return Err(arch("invalid symlink target"));
                }
                ensure_parent_and_clear(&dest)?;
                symlink(&entry.linkpath, &dest).at(&dest)?;
            }
            b'1' => {
                let link_rel = sanitize_tar_path(&entry.linkpath, strip_prefix)?
                    .filter(|p| extracted.contains(p))
                    .ok_or_else(|| arch("invalid or unseen hardlink target"))?;
                let src = dest_dir.join(&link_rel);
                verify_ancestors_contained(&real_root, dest_dir, &link_rel)?;
                if fs::symlink_metadata(&src)
                    .at(&src)?
                    .file_type()
                    .is_symlink()
                {
                    let canon = fs::canonicalize(&src).map_err(|_| arch("hardlink escape"))?;
                    if !canon.starts_with(&real_root) {
                        return Err(arch("hardlink symlink escape"));
                    }
                }
                ensure_parent_and_clear(&dest)?;
                fs::hard_link(&src, &dest).at(&dest)?;
            }
            b'6' => {
                ensure_parent_and_clear(&dest)?;
                crate::sys_unix::mkfifo_path(&dest, entry.mode)?;
            }
            other => return Err(arch(format!("unsupported tar typeflag 0x{other:02x}"))),
        }
        if !entry.xattrs.is_empty() {
            xattr_map.insert(rel.clone(), entry.xattrs);
        }
        extracted.insert(rel);
    }
    deferred_dirs.sort_by_key(|a| Reverse(a.0.components().count()));
    for (dir, mode, mtime) in deferred_dirs {
        let _ = File::open(&dir).and_then(|f| f.set_modified(mtime));
        fs::set_permissions(&dir, Permissions::from_mode(mode)).at(&dir)?;
    }
    Ok(xattr_map)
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

fn sanitize_tar_path(raw: &str, strip_prefix: Option<&str>) -> Result<Option<PathBuf>, MergeError> {
    if raw.contains('\0') || raw.starts_with('/') {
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

fn verify_ancestors_contained(real_root: &Path, dest: &Path, rel: &Path) -> Result<(), MergeError> {
    let mut cur = dest.to_path_buf();
    for comp in rel.parent().into_iter().flat_map(Path::components) {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
                let canon = fs::canonicalize(&cur).map_err(|_| arch("dangling symlink"))?;
                if !canon.starts_with(real_root) {
                    return Err(arch("symlink escape in tar parent path"));
                }
            }
        }
    }
    Ok(())
}

fn ensure_parent_and_clear(dest: &Path) -> Result<(), MergeError> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).at(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_dir() {
            return Err(arch("cannot overwrite dir"));
        }
        fs::remove_file(dest).at(dest)?;
    }
    Ok(())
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
            if let Some(xattr) = key.strip_prefix("SCHILY.xattr.") {
                state.xattrs.insert(xattr.to_owned(), val.to_vec());
            } else if matches!(key, "path" | "linkpath" | "size" | "mtime") {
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
    Ok(UNIX_EPOCH + Duration::new(secs, format!("{f:0<9}")[..9].parse().unwrap_or(0)))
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

fn parse_tar_size(field: &[u8]) -> Result<u64, MergeError> {
    if field.first() == Some(&0x80) {
        return (field.len() == 12 && field[1..4] == [0, 0, 0])
            .then(|| u64::from_be_bytes(field[4..12].try_into().unwrap()))
            .ok_or_else(|| arch("tar base-256 size overflow"));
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

fn discard_exact(reader: &mut dyn Read, n: u64) -> Result<(), MergeError> {
    if n > 0
        && io::copy(&mut reader.take(n), &mut io::sink()).map_err(|e| arch(e.to_string()))? != n
    {
        return Err(arch("truncated tar payload"));
    }
    Ok(())
}

fn arch(msg: impl Into<String>) -> MergeError {
    MergeError::Archive(msg.into())
}

trait IoCtx<T> {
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
