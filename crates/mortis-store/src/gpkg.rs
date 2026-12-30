//! GPKG (`.gpkg.tar`) outer-container verification: member paths, inline
//! clearsigned `Manifest`, per-member detached `.sig` signatures, and member
//! size + digest checks (Portage 3.0.83 `portage/gpkg.py` `_verify_binpkg`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use mortis_plan::Digests;

use crate::StoreError;
use crate::digest::MultiHasher;
use crate::signature::SignatureVerifier;

const GPKG_VERSION_FILE: &str = "gpkg-1";
const MANIFEST_FILE: &str = "Manifest";
const TAR_BLOCK: usize = 512;
const TAR_BLOCK_U64: u64 = 512;
const USTAR_MAGIC: &[u8; 8] = b"ustar\x0000";
const GNU_MAGIC: &[u8; 8] = b"ustar  \0";
/// Upper bound for `Manifest` and tar extension headers read into memory (4 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Upper bound for detached `*.sig` signature members read into memory (64 KiB).
pub const MAX_SIGNATURE_BYTES: u64 = 64 * 1024;
const MAX_CONTROL_BYTES: u64 = MAX_MANIFEST_BYTES;
/// Maximum consecutive tar extended headers (`L`/`x`/`g`) before a member
/// (matching `mortis-merge/src/archive/pax.rs`).
const MAX_EXT_HEADERS_PER_ENTRY: usize = 64;
/// Maximum outer tar regular members accepted in a single `.gpkg.tar` container.
const MAX_GPKG_MEMBERS: usize = 1024;

/// Inspects a `.gpkg.tar` outer tar container (including GNU longname and
/// PAX `x`/`g` extended headers) and returns `Ok(true)` if the archive
/// contains any `*.sig` member or a PGP-clearsigned `Manifest` (up to
/// [`MAX_MANIFEST_BYTES`]), `Ok(false)` if it is a structurally valid unsigned
/// GPKG, or `Err(io::Error)` on I/O errors or malformed/oversized containers
/// (failing closed).
pub fn gpkg_has_signature(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let members = read_gpkg_members(&mut file, path).map_err(store_err_to_io)?;
    if members.keys().any(|name| name.ends_with(".sig")) {
        return Ok(true);
    }
    if let Some(&manifest_entry) = members.get(MANIFEST_FILE) {
        let manifest_raw =
            read_bytes(&mut file, path, manifest_entry, MANIFEST_FILE).map_err(store_err_to_io)?;
        return Ok(is_manifest_clearsigned(&manifest_raw));
    }
    Ok(false)
}

fn is_manifest_clearsigned(bytes: &[u8]) -> bool {
    has_subslice(bytes, b"-----BEGIN PGP SIGNATURE-----")
        || has_subslice(bytes, b"-----BEGIN PGP SIGNED MESSAGE-----")
}

fn store_err_to_io(err: StoreError) -> io::Error {
    match err {
        StoreError::Io { source, .. } => source,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

/// Verifies a `.gpkg.tar` package's structure, `Manifest`, member digests,
/// and OpenPGP signatures against `verifier`.
///
/// Structure, `Manifest`, and all member sizes and digests are always checked
/// before reporting whether the package is unsigned; a completely unsigned
/// package that is otherwise valid returns [`StoreError::Unsigned`], while
/// partial or invalid signatures return [`StoreError::Signature`].
pub fn verify_gpkg(path: &Path, verifier: &dyn SignatureVerifier) -> Result<(), StoreError> {
    let mut file = File::open(path).map_err(|source| io_err(path, source))?;
    let members = read_gpkg_members(&mut file, path)?;

    let manifest_entry = *members
        .get(MANIFEST_FILE)
        .ok_or_else(|| parse_err("Manifest not found in gpkg"))?;
    let manifest_raw = read_bytes(&mut file, path, manifest_entry, MANIFEST_FILE)?;

    let has_sig_member = members.keys().any(|name| name.ends_with(".sig"));
    let is_signed = has_sig_member || is_manifest_clearsigned(&manifest_raw);

    let manifest_bytes = if is_signed {
        verifier.verify_cleartext(&manifest_raw)?
    } else {
        manifest_raw
    };
    let manifest_str = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| parse_err("Manifest is not valid UTF-8"))?;
    let mut remaining = parse_gpkg_manifest(manifest_str)?;

    for (name, &entry) in &members {
        if name == MANIFEST_FILE {
            continue;
        }
        let record = remaining
            .remove(name)
            .ok_or_else(|| parse_err(format!("extra member not listed in Manifest: {name}")))?;

        if entry.size != record.size {
            return Err(StoreError::Mismatch {
                field: "SIZE".to_owned(),
                expected: record.size.to_string(),
                actual: entry.size.to_string(),
            });
        }

        let detached_sig = if is_signed && !name.ends_with(".sig") {
            let sig_name = format!("{name}.sig");
            match members.get(&sig_name) {
                Some(&e) => Some(read_bytes_capped(
                    &mut file,
                    path,
                    e,
                    &sig_name,
                    MAX_SIGNATURE_BYTES,
                )?),
                None if name == GPKG_VERSION_FILE => None,
                None => {
                    return Err(StoreError::Signature(format!(
                        "missing detached signature for {name}"
                    )));
                }
            }
        } else {
            None
        };

        verify_member_stream(
            &mut file,
            path,
            entry,
            &record,
            detached_sig.as_deref(),
            verifier,
        )?;
    }

    if let Some(missing) = remaining.keys().next() {
        return Err(parse_err(format!(
            "member listed in Manifest missing from archive: {missing}"
        )));
    }
    if !is_signed {
        return Err(StoreError::Unsigned(path.to_path_buf()));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct TarMember {
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct ManifestRecord {
    size: u64,
    digests: Digests,
}

struct HashingReader<R> {
    inner: R,
    hasher: MultiHasher,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Streams a single tar member once through both `verifier` (if signed) and
/// [`MultiHasher`].
fn verify_member_stream(
    file: &mut File,
    path: &Path,
    entry: TarMember,
    record: &ManifestRecord,
    detached_sig: Option<&[u8]>,
    verifier: &dyn SignatureVerifier,
) -> Result<(), StoreError> {
    file.seek(SeekFrom::Start(entry.offset))
        .map_err(|source| io_err(path, source))?;
    let mut reader = HashingReader {
        inner: BufReader::with_capacity(128 * 1024, file.take(entry.size)),
        hasher: MultiHasher::for_digests(&record.digests),
    };
    if let Some(sig) = detached_sig {
        verifier.verify_detached(&mut reader, sig)?;
    }
    // Drain any unread bytes (no-op for PgpVerifier; needed for unsigned
    // members and mock verifiers).
    io::copy(&mut reader, &mut io::sink()).map_err(|source| io_err(path, source))?;
    reader.hasher.verify(Some(record.size), &record.digests)
}

/// Reads the outer ustar/GNU/PAX tar container and enforces Portage's gpkg
/// member rules (`<prefix>/<name>`, common prefix, unique, has `gpkg-1`).
fn read_gpkg_members(
    file: &mut File,
    path: &Path,
) -> Result<BTreeMap<String, TarMember>, StoreError> {
    let io = |source| io_err(path, source);
    let file_len = file.metadata().map_err(io)?.len();
    let mut pos = 0u64;
    let mut prefix: Option<String> = None;
    let mut members: BTreeMap<String, TarMember> = BTreeMap::new();
    let mut next_pax_path: Option<String> = None;
    let mut next_gnu_name: Option<String> = None;
    let mut next_size: Option<u64> = None;
    let mut global_path: Option<String> = None;
    let mut global_size: Option<u64> = None;
    let mut ext_headers = 0usize;
    let mut hdr = [0u8; TAR_BLOCK];

    while pos < file_len {
        file.seek(SeekFrom::Start(pos)).map_err(io)?;
        let n = read_full_or_eof(file, &mut hdr).map_err(io)?;
        if n == 0 {
            break;
        }
        if n < TAR_BLOCK {
            return Err(parse_err("truncated tar header"));
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }

        verify_header_checksum(&hdr)?;
        let magic = &hdr[257..265];
        let is_ustar = magic == USTAR_MAGIC;
        if !is_ustar && magic != GNU_MAGIC {
            return Err(parse_err("unsupported tar magic (expected ustar or GNU)"));
        }

        let raw_size = parse_tar_size(&hdr[124..136])?;
        let raw_entry = TarMember {
            offset: pos + TAR_BLOCK_U64,
            size: raw_size,
        };
        match hdr[156] {
            b'L' if !is_ustar => {
                ext_headers += 1;
                if ext_headers > MAX_EXT_HEADERS_PER_ENTRY {
                    return Err(parse_err("excessive consecutive tar extended headers"));
                }
                pos = advance_past_payload(raw_entry, file_len)?;
                let bytes = read_bytes(file, path, raw_entry, "GNU longname")?;
                let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                next_gnu_name = Some(
                    std::str::from_utf8(&bytes[..end])
                        .map_err(|_| parse_err("non-UTF-8 GNU longname"))?
                        .to_owned(),
                );
            }
            b'x' if is_ustar => {
                ext_headers += 1;
                if ext_headers > MAX_EXT_HEADERS_PER_ENTRY {
                    return Err(parse_err("excessive consecutive tar extended headers"));
                }
                pos = advance_past_payload(raw_entry, file_len)?;
                let bytes = read_bytes(file, path, raw_entry, "PAX header")?;
                parse_pax(&bytes, &mut next_pax_path, &mut next_size)?;
            }
            b'g' if is_ustar => {
                ext_headers += 1;
                if ext_headers > MAX_EXT_HEADERS_PER_ENTRY {
                    return Err(parse_err("excessive consecutive tar extended headers"));
                }
                pos = advance_past_payload(raw_entry, file_len)?;
                let bytes = read_bytes(file, path, raw_entry, "PAX global header")?;
                parse_pax(&bytes, &mut global_path, &mut global_size)?;
            }
            b'0' | 0 => {
                ext_headers = 0;
                if members.len() >= MAX_GPKG_MEMBERS {
                    return Err(parse_err("gpkg exceeds maximum member count"));
                }
                // Match `mortis-merge/src/archive/pax.rs`: PAX `b'x'` path always
                // takes precedence over GNU `b'L'` regardless of header order.
                let pax_path = next_pax_path.take();
                let gnu_name = next_gnu_name.take();
                let full_name = match pax_path.or(gnu_name).or_else(|| global_path.clone()) {
                    Some(name) => name,
                    None => header_name(&hdr, is_ustar)?,
                };
                let entry = TarMember {
                    offset: raw_entry.offset,
                    size: next_size.take().or(global_size).unwrap_or(raw_size),
                };
                pos = advance_past_payload(entry, file_len)?;

                let (dir, base) = split_gpkg_path(&full_name)?;
                match &prefix {
                    None => prefix = Some(dir.to_owned()),
                    Some(p) if p != dir => {
                        return Err(parse_err(format!(
                            "inconsistent gpkg prefix: '{p}' vs '{dir}'"
                        )));
                    }
                    Some(_) => {}
                }
                if members.insert(base.to_owned(), entry).is_some() {
                    return Err(parse_err(format!("duplicate gpkg member: {full_name}")));
                }
            }
            other => return Err(parse_err(format!("unsupported tar typeflag 0x{other:02x}"))),
        }
    }

    if next_pax_path.is_some() || next_gnu_name.is_some() || next_size.is_some() {
        return Err(parse_err("dangling tar extended header at EOF"));
    }
    if !members.contains_key(GPKG_VERSION_FILE) {
        return Err(parse_err("missing gpkg-1 version marker"));
    }
    Ok(members)
}

fn split_gpkg_path(full_name: &str) -> Result<(&str, &str), StoreError> {
    if full_name.contains(['\0', '\n', '\r']) {
        return Err(parse_err(format!(
            "invalid gpkg member path: '{full_name}'"
        )));
    }
    let Some((dir, base)) = full_name.split_once('/') else {
        return Err(parse_err(format!(
            "invalid gpkg member path: '{full_name}'"
        )));
    };
    let bad = |s: &str| s.is_empty() || s == "." || s == "..";
    if base.contains('/') || bad(dir) || bad(base) {
        return Err(parse_err(format!(
            "invalid gpkg member path: '{full_name}'"
        )));
    }
    Ok((dir, base))
}

fn parse_gpkg_manifest(text: &str) -> Result<BTreeMap<String, ManifestRecord>, StoreError> {
    let mut records = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut tokens = trimmed.split_ascii_whitespace();
        if tokens.next() != Some("DATA") {
            return Err(manifest_err(line_no, "expected DATA record"));
        }
        let name = tokens
            .next()
            .ok_or_else(|| manifest_err(line_no, "missing filename"))?;
        let size: u64 = tokens
            .next()
            .ok_or_else(|| manifest_err(line_no, "missing file size"))?
            .parse()
            .map_err(|_| manifest_err(line_no, "invalid file size"))?;

        let mut digests = Digests::new();
        while let Some(algo) = tokens.next() {
            let hex = tokens
                .next()
                .ok_or_else(|| manifest_err(line_no, "dangling digest algorithm without value"))?;
            if digests.insert(algo.to_owned(), hex.to_owned()).is_some() {
                return Err(manifest_err(line_no, format!("duplicate digest {algo}")));
            }
        }
        if records
            .insert(name.to_owned(), ManifestRecord { size, digests })
            .is_some()
        {
            return Err(manifest_err(
                line_no,
                format!("duplicate Manifest entry for {name}"),
            ));
        }
    }
    Ok(records)
}

fn read_bytes(
    file: &mut File,
    path: &Path,
    entry: TarMember,
    what: &str,
) -> Result<Vec<u8>, StoreError> {
    read_bytes_capped(file, path, entry, what, MAX_CONTROL_BYTES)
}

fn read_bytes_capped(
    file: &mut File,
    path: &Path,
    entry: TarMember,
    what: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, StoreError> {
    if entry.size > max_bytes {
        return Err(parse_err(format!("{what} exceeds size limit")));
    }
    file.seek(SeekFrom::Start(entry.offset))
        .map_err(|source| io_err(path, source))?;
    let mut buf = vec![0u8; entry.size as usize];
    file.read_exact(&mut buf)
        .map_err(|source| io_err(path, source))?;
    Ok(buf)
}

fn advance_past_payload(entry: TarMember, file_len: u64) -> Result<u64, StoreError> {
    let padded = entry
        .size
        .checked_next_multiple_of(TAR_BLOCK_U64)
        .ok_or_else(|| parse_err("tar member size overflow"))?;
    let next = entry
        .offset
        .checked_add(padded)
        .ok_or_else(|| parse_err("tar offset overflow"))?;
    if next > file_len {
        return Err(parse_err("truncated tar member payload"));
    }
    Ok(next)
}

fn read_full_or_eof(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn verify_header_checksum(hdr: &[u8; TAR_BLOCK]) -> Result<(), StoreError> {
    let expected = parse_octal(&hdr[148..156])?;
    let sum: u64 = hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| u64::from(if (148..156).contains(&i) { b' ' } else { b }))
        .sum();
    if sum != expected {
        return Err(parse_err("tar header checksum mismatch"));
    }
    Ok(())
}

fn header_name(hdr: &[u8; TAR_BLOCK], is_ustar: bool) -> Result<String, StoreError> {
    let name = cstr_utf8(&hdr[0..100])?;
    if is_ustar {
        let prefix = cstr_utf8(&hdr[345..500])?;
        if !prefix.is_empty() {
            return Ok(format!("{prefix}/{name}"));
        }
    }
    Ok(name.to_owned())
}

fn cstr_utf8(field: &[u8]) -> Result<&str, StoreError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).map_err(|_| parse_err("non-UTF-8 tar filename"))
}

fn parse_tar_size(field: &[u8]) -> Result<u64, StoreError> {
    if field.first() == Some(&0x80) {
        let tail: [u8; 8] = field
            .get(4..12)
            .filter(|_| field[1..4] == [0, 0, 0])
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| parse_err("tar base-256 size overflow"))?;
        return Ok(u64::from_be_bytes(tail));
    }
    parse_octal(field)
}

fn parse_octal(field: &[u8]) -> Result<u64, StoreError> {
    let Some(start) = field.iter().position(|&b| b != b' ' && b != 0) else {
        return Err(parse_err("empty octal field in tar header"));
    };
    let rest = &field[start..];
    let end = rest
        .iter()
        .position(|&b| b == 0 || b == b' ')
        .unwrap_or(rest.len());
    let mut val = 0u64;
    for &b in &rest[..end] {
        if !(b'0'..=b'7').contains(&b) {
            return Err(parse_err("invalid octal digit in tar header"));
        }
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or_else(|| parse_err("octal field overflow in tar header"))?;
    }
    Ok(val)
}

fn parse_pax_ascii_uint<T: std::str::FromStr>(s: &str, err: &'static str) -> Result<T, StoreError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(parse_err(err));
    }
    s.parse().map_err(|_| parse_err(err))
}

fn parse_pax(
    mut data: &[u8],
    path: &mut Option<String>,
    size: &mut Option<u64>,
) -> Result<(), StoreError> {
    while !data.is_empty() {
        let sp = data
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| parse_err("malformed PAX record"))?;
        let len_str =
            std::str::from_utf8(&data[..sp]).map_err(|_| parse_err("non-UTF-8 PAX length"))?;
        let len: usize = parse_pax_ascii_uint(len_str, "invalid PAX length")?;
        if len < sp + 2 || len > data.len() || data[len - 1] != b'\n' {
            return Err(parse_err("invalid PAX record length"));
        }
        let body = &data[sp + 1..len - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| parse_err("malformed PAX record"))?;
        let k = std::str::from_utf8(&body[..eq]).map_err(|_| parse_err("non-UTF-8 PAX key"))?;
        if k.is_empty() {
            return Err(parse_err("empty PAX key"));
        }
        if matches!(k, "path" | "size") {
            let v = std::str::from_utf8(&body[eq + 1..])
                .map_err(|_| parse_err("non-UTF-8 PAX value"))?;
            match k {
                "path" => *path = (!v.is_empty()).then(|| v.to_owned()),
                "size" => {
                    *size = (!v.is_empty())
                        .then(|| parse_pax_ascii_uint(v, "invalid PAX size"))
                        .transpose()?;
                }
                _ => {}
            }
        }
        data = &data[len..];
    }
    Ok(())
}

fn has_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn io_err(path: &Path, source: io::Error) -> StoreError {
    StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn parse_err(reason: impl Into<String>) -> StoreError {
    StoreError::Parse {
        what: "gpkg".to_owned(),
        line: None,
        reason: reason.into(),
    }
}

fn manifest_err(line: usize, reason: impl Into<String>) -> StoreError {
    StoreError::Parse {
        what: "gpkg Manifest".to_owned(),
        line: Some(line),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::digest::HashAlgo;
    use crate::signature::PgpVerifier;

    const SIGNED_GPKG: &[u8] = include_bytes!("../tests/fixtures/gpkg/signed.gpkg.tar");
    const SIGNER_KEY: &[u8] = include_bytes!("../tests/fixtures/pgp/signer.pub.gpg");
    const OTHER_KEY: &[u8] = include_bytes!("../tests/fixtures/pgp/other.pub.gpg");

    struct TempFile(PathBuf);

    impl TempFile {
        fn new(bytes: &[u8]) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let id = N.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "mortis-gpkg-test-{}-{id}.gpkg.tar",
                std::process::id()
            ));
            std::fs::write(&path, bytes).unwrap();
            Self(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    struct RejectAll;

    impl SignatureVerifier for RejectAll {
        fn verify_detached(&self, _: &mut dyn Read, _: &[u8]) -> Result<(), StoreError> {
            Err(StoreError::Signature("unexpected detached verify".into()))
        }

        fn verify_cleartext(&self, _: &[u8]) -> Result<Vec<u8>, StoreError> {
            Err(StoreError::Signature("unexpected cleartext verify".into()))
        }
    }

    fn pgp_verifier(key: &[u8]) -> PgpVerifier {
        PgpVerifier::from_keyblocks(vec![key.to_vec()]).unwrap()
    }

    fn tar_entry(name: &str, typeflag: u8, data: &[u8], magic: &[u8; 8]) -> Vec<u8> {
        let mut hdr = [0u8; TAR_BLOCK];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..265].copy_from_slice(magic);
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());

        let mut out = Vec::with_capacity(TAR_BLOCK + data.len().next_multiple_of(TAR_BLOCK));
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(TAR_BLOCK), 0);
        out
    }

    fn build_tar<S: AsRef<str>, B: AsRef<[u8]>>(entries: &[(S, B)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            out.extend_from_slice(&tar_entry(name.as_ref(), b'0', data.as_ref(), USTAR_MAGIC));
        }
        out.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        out
    }

    fn unpack_tar(tar: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut pos = 0;
        let mut out = Vec::new();
        while pos + TAR_BLOCK <= tar.len() {
            let hdr: &[u8; TAR_BLOCK] = tar[pos..pos + TAR_BLOCK].try_into().unwrap();
            if hdr.iter().all(|&b| b == 0) {
                break;
            }
            let name = header_name(hdr, &hdr[257..265] == USTAR_MAGIC).unwrap();
            let size = parse_tar_size(&hdr[124..136]).unwrap() as usize;
            let start = pos + TAR_BLOCK;
            out.push((name, tar[start..start + size].to_vec()));
            pos = start + size.next_multiple_of(TAR_BLOCK);
        }
        out
    }

    fn unsigned_gpkg(prefix: &str, members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut manifest = String::new();
        let mut items: Vec<(String, Vec<u8>)> = members
            .iter()
            .map(|&(name, data)| {
                let b2 = HashAlgo::Blake2b.hex_digest(data);
                let s512 = HashAlgo::Sha512.hex_digest(data);
                manifest.push_str(&format!(
                    "DATA {name} {} BLAKE2B {b2} SHA512 {s512}\n",
                    data.len()
                ));
                (format!("{prefix}/{name}"), data.to_vec())
            })
            .collect();
        items.push((format!("{prefix}/Manifest"), manifest.into_bytes()));
        build_tar(&items)
    }

    fn verify_bytes(bytes: &[u8], v: &dyn SignatureVerifier) -> Result<(), StoreError> {
        let f = TempFile::new(bytes);
        verify_gpkg(&f.0, v)
    }

    fn verify_mutated(
        v: &dyn SignatureVerifier,
        f: impl FnOnce(&mut Vec<(String, Vec<u8>)>),
    ) -> Result<(), StoreError> {
        let mut items = unpack_tar(SIGNED_GPKG);
        f(&mut items);
        verify_bytes(&build_tar(&items), v)
    }

    fn member_mut<'a>(items: &'a mut [(String, Vec<u8>)], suffix: &str) -> &'a mut Vec<u8> {
        &mut items
            .iter_mut()
            .find(|(n, _)| n.ends_with(suffix))
            .unwrap()
            .1
    }

    #[test]
    fn real_portage_signed_gpkg_verifies_regardless_of_member_order() {
        let v = pgp_verifier(SIGNER_KEY);
        verify_bytes(SIGNED_GPKG, &v).unwrap();
        verify_mutated(&v, |items| {
            let first = items.remove(0);
            assert!(first.0.ends_with("/gpkg-1"));
            items.push(first);
        })
        .unwrap();
        assert!(matches!(
            verify_bytes(SIGNED_GPKG, &pgp_verifier(OTHER_KEY)),
            Err(StoreError::Signature(_))
        ));
    }

    #[test]
    fn rejects_tampered_members_and_bad_manifest_sig() {
        let v = pgp_verifier(SIGNER_KEY);
        let r = verify_mutated(&v, |items| member_mut(items, "/image.tar.xz")[0] ^= 0xff);
        assert!(matches!(r, Err(StoreError::Signature(_))));

        let r = verify_mutated(&v, |items| member_mut(items, "/image.tar.xz.sig")[10] ^= 1);
        assert!(r.is_err());

        let r = verify_mutated(&v, |items| {
            let m = member_mut(items, "/Manifest");
            *m = String::from_utf8(m.clone())
                .unwrap()
                .replace("DATA gpkg-1 0", "DATA gpkg-1 1")
                .into_bytes();
        });
        assert!(matches!(r, Err(StoreError::Signature(_))));
    }

    #[test]
    fn rejects_missing_and_extra_members() {
        let v = pgp_verifier(SIGNER_KEY);
        let r = verify_mutated(&v, |items| items.retain(|(n, _)| !n.ends_with(".xz.sig")));
        assert!(matches!(r, Err(StoreError::Signature(_))));

        let r = verify_mutated(&v, |items| {
            items.retain(|(n, _)| !n.ends_with("/image.tar.xz"));
        });
        assert!(matches!(r, Err(StoreError::Parse { .. })));

        let r = verify_mutated(&v, |items| {
            items.push(("mortis-test-1.0-1/rogue".into(), b"evil".to_vec()));
        });
        assert!(matches!(r, Err(StoreError::Parse { .. })));
    }

    #[test]
    fn unsigned_gpkg_checks_integrity_before_returning_unsigned() {
        let good = TempFile::new(&unsigned_gpkg(
            "pkg-1.0-1",
            &[
                ("gpkg-1", b""),
                ("metadata.tar", b"meta"),
                ("image.tar", b"img"),
            ],
        ));
        assert!(matches!(
            verify_gpkg(&good.0, &RejectAll),
            Err(StoreError::Unsigned(ref p)) if p == &good.0
        ));

        let mut items = unpack_tar(&unsigned_gpkg(
            "pkg-1.0-1",
            &[("gpkg-1", b""), ("image.tar", b"payload")],
        ));
        items[1].1[0] ^= 0xff;
        assert!(matches!(
            verify_bytes(&build_tar(&items), &RejectAll),
            Err(StoreError::Mismatch { ref field, .. }) if field == "BLAKE2B"
        ));

        items[1].1.push(b'!');
        assert!(matches!(
            verify_bytes(&build_tar(&items), &RejectAll),
            Err(StoreError::Mismatch { ref field, .. }) if field == "SIZE"
        ));

        let partial = unsigned_gpkg(
            "pkg-1.0-1",
            &[
                ("gpkg-1", b""),
                ("image.tar", b"img"),
                ("image.tar.sig", b"x"),
            ],
        );
        assert!(matches!(
            verify_bytes(&partial, &RejectAll),
            Err(StoreError::Signature(_))
        ));
    }

    #[test]
    fn rejects_malformed_tar_path_violations_and_missing_file() {
        let bad_cases = [
            build_tar(&[("p/gpkg-1", b""), ("p/gpkg-1", b""), ("p/Manifest", b"")]),
            build_tar(&[("/p/gpkg-1", b""), ("/p/Manifest", b"")]),
            build_tar(&[("p/sub/gpkg-1", b""), ("p/Manifest", b"")]),
            build_tar(&[("a/gpkg-1", b""), ("b/Manifest", b"")]),
            build_tar(&[("p/Manifest", b"")]),
            [
                tar_entry("p/gpkg-1", b'2', b"", USTAR_MAGIC),
                vec![0; TAR_BLOCK * 2],
            ]
            .concat(),
            vec![b'x'; 100],
        ];
        for bytes in &bad_cases {
            assert!(matches!(
                verify_bytes(bytes, &RejectAll),
                Err(StoreError::Parse { .. })
            ));
        }
        assert!(matches!(
            verify_gpkg(
                Path::new("/nonexistent/mortis-gpkg-test.gpkg.tar"),
                &RejectAll
            ),
            Err(StoreError::Io { .. })
        ));
    }

    #[test]
    fn supports_gnu_longname_base256_and_pax_headers() {
        let manifest = format!(
            "DATA gpkg-1 0 BLAKE2B {}\n",
            HashAlgo::Blake2b.hex_digest(b"")
        );
        let long = "a".repeat(95);
        let gnu_tar = [
            tar_entry(
                "././@LongLink",
                b'L',
                format!("{long}/gpkg-1\0").as_bytes(),
                GNU_MAGIC,
            ),
            tar_entry("truncated", b'0', b"", GNU_MAGIC),
            tar_entry(
                "././@LongLink",
                b'L',
                format!("{long}/Manifest\0").as_bytes(),
                GNU_MAGIC,
            ),
            tar_entry("truncated", b'0', manifest.as_bytes(), GNU_MAGIC),
            vec![0; TAR_BLOCK * 2],
        ]
        .concat();
        assert!(matches!(
            verify_bytes(&gnu_tar, &RejectAll),
            Err(StoreError::Unsigned(_))
        ));

        let mut field = [0u8; 12];
        field[0] = 0x80;
        let big = 10_000_000_000u64;
        field[4..12].copy_from_slice(&big.to_be_bytes());
        assert_eq!(parse_tar_size(&field).unwrap(), big);

        let rec = format!("{} path=paxpkg/gpkg-1\n", "path=paxpkg/gpkg-1\n".len() + 3);
        let pax_tar = [
            tar_entry("PaxHeaders/0", b'x', rec.as_bytes(), USTAR_MAGIC),
            tar_entry("ignored", b'0', b"", USTAR_MAGIC),
            tar_entry("paxpkg/Manifest", b'0', manifest.as_bytes(), USTAR_MAGIC),
            vec![0; TAR_BLOCK * 2],
        ]
        .concat();
        assert!(matches!(
            verify_bytes(&pax_tar, &RejectAll),
            Err(StoreError::Unsigned(_))
        ));

        // PAX global `g` header applies path/size consistently with mortis-merge.
        let g_rec = format!("{} path=gpax/gpkg-1\n", "path=gpax/gpkg-1\n".len() + 3);
        let pax_g_tar = [
            tar_entry("PaxHeaders/global", b'g', g_rec.as_bytes(), USTAR_MAGIC),
            tar_entry("ignored", b'0', b"", USTAR_MAGIC),
            tar_entry(
                "PaxHeaders/1",
                b'x',
                format!("{} path=gpax/Manifest\n", "path=gpax/Manifest\n".len() + 3).as_bytes(),
                USTAR_MAGIC,
            ),
            tar_entry("ignored2", b'0', manifest.as_bytes(), USTAR_MAGIC),
            vec![0; TAR_BLOCK * 2],
        ]
        .concat();
        assert!(matches!(
            verify_bytes(&pax_g_tar, &RejectAll),
            Err(StoreError::Unsigned(_))
        ));
    }

    #[test]
    fn gpkg_has_signature_detects_large_manifests_pax_g_and_fails_closed() {
        let signed = TempFile::new(SIGNED_GPKG);
        assert!(gpkg_has_signature(&signed.0).unwrap());

        let unsigned = TempFile::new(&unsigned_gpkg(
            "pkg-1.0-1",
            &[("gpkg-1", b""), ("image.tar", b"img")],
        ));
        assert!(!gpkg_has_signature(&unsigned.0).unwrap());

        // Cleartext-signed Manifest > 64 KiB (within 4 MiB MAX_MANIFEST_BYTES) MUST be detected.
        let mut big_manifest = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n".to_vec();
        big_manifest.extend(std::iter::repeat_n(b'A', 128 * 1024));
        big_manifest.extend_from_slice(
            b"\n-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n",
        );
        let big = TempFile::new(&build_tar(&[
            ("big-1.0/gpkg-1", b"".as_slice()),
            ("big-1.0/Manifest", big_manifest.as_slice()),
        ]));
        assert!(gpkg_has_signature(&big.0).unwrap());

        // PAX global `g` header introducing a `.sig` member MUST be detected.
        let g_sig = format!(
            "{} path=pax/image.tar.sig\n",
            "path=pax/image.tar.sig\n".len() + 3
        );
        let pax_sig_tar = TempFile::new(
            &[
                tar_entry("pax/gpkg-1", b'0', b"", USTAR_MAGIC),
                tar_entry("PaxHeaders/global", b'g', g_sig.as_bytes(), USTAR_MAGIC),
                tar_entry("ignored", b'0', b"sigbytes", USTAR_MAGIC),
                vec![0; TAR_BLOCK * 2],
            ]
            .concat(),
        );
        assert!(gpkg_has_signature(&pax_sig_tar.0).unwrap());

        // Malformed/truncated tar fails closed with InvalidData.
        let corrupt = TempFile::new(&[b'X'; 100]);
        let err = gpkg_has_signature(&corrupt.0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
