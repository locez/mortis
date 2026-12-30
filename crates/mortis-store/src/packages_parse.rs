//! Raw `Packages` index text parsing, header inheritance, version checks,
//! profile implicit-IUSE header propagation (`M17`), `PATH` validation, and
//! `BinpkgVerifier` digest extraction (Portage `getbinpkg.py` + `bintree.py`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, PathBuf};

use mortis_plan::Digests;

use crate::StoreError;
use crate::digest::HashAlgo;

/// Maximum size of a `Packages` index file read from disk (64 MiB).
pub const MAX_PACKAGES_BYTES: u64 = 64 * 1024 * 1024;

const CLEARSIGN_BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIG_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const SIG_END: &str = "-----END PGP SIGNATURE-----";

/// Maximum `Packages` index `VERSION` supported (Portage `bintree.py:531`).
const MAX_SUPPORTED_PKGINDEX_VERSION: i64 = 0;

/// Profile IUSE header variables propagated from `Packages` headers under
/// `--usepkgonly` (Portage `profile_iuse.py:18-23`).
const PROPAGATED_IUSE_KEYS: [&str; 4] = [
    "IUSE_IMPLICIT",
    "USE_EXPAND_IMPLICIT",
    "USE_EXPAND_UNPREFIXED",
    "USE_EXPAND",
];

/// Parsed `Packages` index; keys kept verbatim (`CPV`, `BUILD_ID`, `PATH`,
/// `SIZE`, `MD5`, `SHA1`, `BLAKE2B`, `SHA512`, `MTIME`, `USE`, ...).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackagesIndex {
    /// Header block.
    pub header: BTreeMap<String, String>,
    /// Package blocks in file order.
    pub packages: Vec<BTreeMap<String, String>>,
}

/// Verified size and cryptographic digests extracted from a `Packages` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageDigests {
    /// Package size in bytes (`SIZE`).
    pub size: u64,
    /// Supported cryptographic digests (`BLAKE2B`, `SHA512`, `SHA256`, `SHA1`, `MD5`).
    pub digests: Digests,
}

/// Returns `true` when `header`'s `VERSION` field is absent or parses as an
/// integer `<= 0` (Portage `bintree.py:_pkgindex_version_supported`).
///
/// Rejects unsupported future schema versions (`VERSION > 0`) and malformed
/// non-integer `VERSION` values while tolerating legacy minimal headers that
/// omit `VERSION`.
pub fn is_packages_version_supported(header: &BTreeMap<String, String>) -> bool {
    let Some(raw) = header
        .get("VERSION")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return true;
    };
    raw.parse::<i64>()
        .is_ok_and(|v| v <= MAX_SUPPORTED_PKGINDEX_VERSION)
}

/// Merges implicit-IUSE, `USE_EXPAND*`, and `ARCH` settings from a `Packages`
/// header into `dest` (matching Portage `bintree.py:_merge_pkgindex_header` and
/// `profile_iuse.py:iter_iuse_vars`).
///
/// Multi-valued token lists are unioned and sorted; `ARCH` is copied only when
/// `dest` does not already define a non-empty `ARCH`.
pub fn merge_packages_header_iuse_vars(
    src: &BTreeMap<String, String>,
    dest: &mut BTreeMap<String, String>,
) {
    let mut keys: Vec<String> = PROPAGATED_IUSE_KEYS.iter().map(|&k| k.to_owned()).collect();
    let implicit: BTreeSet<&str> = src
        .get("USE_EXPAND_IMPLICIT")
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();
    if !implicit.is_empty() {
        for list_key in ["USE_EXPAND_UNPREFIXED", "USE_EXPAND"] {
            if let Some(raw) = src.get(list_key) {
                for var in raw.split_whitespace() {
                    if implicit.contains(var) {
                        keys.push(format!("USE_EXPAND_VALUES_{var}"));
                    }
                }
            }
        }
    }
    for k in keys {
        let Some(v) = src.get(&k) else {
            continue;
        };
        let merged = match dest.get(&k) {
            Some(prev) => {
                let mut set: BTreeSet<&str> = prev.split_whitespace().collect();
                set.extend(v.split_whitespace());
                set.into_iter().collect::<Vec<_>>().join(" ")
            }
            None => v.clone(),
        };
        dest.insert(k, merged);
    }
    if dest.get("ARCH").is_none_or(|s| s.trim().is_empty())
        && let Some(arch) = src.get("ARCH").map(|s| s.trim()).filter(|s| !s.is_empty())
    {
        dest.insert("ARCH".to_owned(), arch.to_owned());
    }
}

/// Validates that a `Packages` `PATH:` value is a strictly relative path
/// consisting solely of normal path segments (rejecting empty paths, leading or
/// trailing `/`, empty segments `//`, `.`, `..`, `\`, and NUL bytes).
pub fn validate_binpkg_rel_path(raw: &str) -> Result<PathBuf, StoreError> {
    let bad = |reason: &str| StoreError::Parse {
        what: "Packages PATH".to_owned(),
        line: None,
        reason: format!("invalid binpkg relative path {raw:?}: {reason}"),
    };
    if raw.is_empty() {
        return Err(bad("path is empty"));
    }
    if raw.contains('\0') {
        return Err(bad("path contains NUL byte"));
    }
    if raw.contains('\\') {
        return Err(bad("path contains backslash"));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(bad("path must be relative without leading/trailing slash"));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(bad("path contains disallowed segment"));
        }
    }
    let path = PathBuf::from(raw);
    let mut has_any = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_any = true,
            _ => return Err(bad("path contains non-normal component")),
        }
    }
    if !has_any {
        return Err(bad("path has no normal components"));
    }
    Ok(path)
}

/// Returns `true` when `bytes` begins with an OpenPGP cleartext signature armor header.
pub fn is_clearsigned_packages(bytes: &[u8]) -> bool {
    let first_line = match bytes.iter().position(|&b| b == b'\n') {
        Some(idx) => &bytes[..idx],
        None => bytes,
    };
    let trimmed = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    trimmed == CLEARSIGN_BEGIN.as_bytes()
}

/// Parses ONLY the header stanza of a plain or PGP-clearsigned `Packages` index
/// (without verifying the signature) for fast cache-freshness inspection (`TTL`,
/// `TIMESTAMP`, `DOWNLOAD_TIMESTAMP`).
pub fn parse_packages_header(bytes: &[u8]) -> Result<BTreeMap<String, String>, StoreError> {
    let text = String::from_utf8_lossy(bytes);
    if is_clearsigned_packages(bytes) {
        let body = unwrap_clearsigned(&text)?;
        let mut lines = body.lines();
        return Ok(read_stanza(&mut lines));
    }
    let mut lines = text.lines();
    Ok(read_stanza(&mut lines))
}

/// Parses a `Packages` index (plain text or PGP-clearsigned armor), applying
/// header inheritance defaults (`CHOST`, `REPO`) like Portage.
///
/// When given a PGP-clearsigned index, this strips the armor envelope and
/// undoes RFC 4880 §7.1 dash-escaping without verifying the signature; callers
/// requiring cryptographic verification should use
/// [`super::load_packages_file_verified`] or pass raw bytes through
/// [`crate::signature::SignatureVerifier::verify_cleartext`].
pub fn parse_packages(text: &str) -> Result<PackagesIndex, StoreError> {
    let body = unwrap_clearsigned(text)?;
    Ok(parse_packages_body(&body))
}

pub(super) fn parse_packages_body(body: &str) -> PackagesIndex {
    let mut lines = body.lines();
    let header = read_stanza(&mut lines);
    let mut packages = Vec::new();
    loop {
        let mut entry = read_stanza(&mut lines);
        if entry.is_empty() {
            // Skip consecutive blank lines; stop only once the iterator ends.
            let mut next = None;
            for line in lines.by_ref() {
                if !line.is_empty() {
                    next = Some(line);
                    break;
                }
            }
            let Some(first) = next else {
                break;
            };
            parse_kv(first, &mut entry);
            entry.extend(read_stanza(&mut lines));
        }
        if entry.get("CPV").is_none_or(String::is_empty) {
            continue;
        }
        if let Some(chost) = header.get("CHOST").filter(|v| !v.is_empty()) {
            entry
                .entry("CHOST".to_owned())
                .or_insert_with(|| chost.clone());
        }
        // Mirror Portage `getbinpkg.py:113,146-150`: `REPO` and `repository`
        // are aliases of the same field, so a header `REPO` must never clobber
        // an explicit stanza `repository` (or vice versa).
        let has_stanza_repo = entry.get("REPO").is_some_and(|v| !v.is_empty())
            || entry.get("repository").is_some_and(|v| !v.is_empty());
        if !has_stanza_repo {
            if let Some(repo) = header.get("REPO").filter(|v| !v.is_empty()) {
                entry.insert("REPO".to_owned(), repo.clone());
            } else if let Some(repo) = header.get("repository").filter(|v| !v.is_empty()) {
                entry.insert("repository".to_owned(), repo.clone());
            }
        }
        packages.push(entry);
    }
    PackagesIndex { header, packages }
}

/// Extracts `SIZE` and cryptographic digests from a `Packages` stanza,
/// enforcing Portage's `BinpkgVerifier` rule: remote binary packages must
/// declare both a valid `SIZE` and at least one supported cryptographic
/// digest (`BLAKE2B`, `SHA512`, `SHA256`, `SHA1`, or `MD5`).
pub fn package_digests(entry: &BTreeMap<String, String>) -> Result<PackageDigests, StoreError> {
    let cpv = entry.get("CPV").map(String::as_str).unwrap_or("<unknown>");
    let err = |reason: String| StoreError::Parse {
        what: format!("Packages ({cpv})"),
        line: None,
        reason,
    };
    let size_raw = entry
        .get("SIZE")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err("missing SIZE field".to_owned()))?;
    let size = size_raw
        .parse::<u64>()
        .map_err(|_| err(format!("malformed SIZE {size_raw:?}")))?;
    let digests: Digests = entry
        .iter()
        .filter(|(k, v)| !v.is_empty() && HashAlgo::from_portage_name(k).is_some())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if digests.is_empty() {
        return Err(err(
            "missing cryptographic digest (BinpkgVerifier rule)".to_owned()
        ));
    }
    Ok(PackageDigests { size, digests })
}

fn read_stanza<'a>(lines: &mut impl Iterator<Item = &'a str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        parse_kv(line, &mut map);
    }
    map
}

fn parse_kv(line: &str, out: &mut BTreeMap<String, String>) {
    let Some((key, rest)) = line.split_once(':') else {
        return;
    };
    if key.is_empty() {
        return;
    }
    // Portage writes `KEY: value` and slices `v[1:]` on read.
    let val = rest.strip_prefix(' ').unwrap_or(rest);
    out.insert(key.to_owned(), val.to_owned());
}

fn unwrap_clearsigned(text: &str) -> Result<String, StoreError> {
    let mut lines = text.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return Ok(String::new());
    };
    if first != CLEARSIGN_BEGIN {
        return Ok(text.to_owned());
    }
    let err = |line, reason: &str| StoreError::Parse {
        what: "Packages".to_owned(),
        line,
        reason: reason.to_owned(),
    };
    // Skip armor header lines up to the blank separator line.
    let mut saw_blank = false;
    for (_, line) in lines.by_ref() {
        if line.is_empty() {
            saw_blank = true;
            break;
        }
    }
    if !saw_blank {
        return Err(err(None, "unterminated PGP clearsign header"));
    }
    let mut body = String::new();
    let mut saw_sig_begin = false;
    for (_, line) in lines.by_ref() {
        if line == SIG_BEGIN {
            saw_sig_begin = true;
            break;
        }
        let unescaped = line.strip_prefix("- ").unwrap_or(line);
        body.push_str(unescaped);
        body.push('\n');
    }
    if !saw_sig_begin {
        return Err(err(None, "missing PGP signature block"));
    }
    if !lines.any(|(_, line)| line == SIG_END) {
        return Err(err(None, "missing PGP signature end marker"));
    }
    Ok(body)
}
