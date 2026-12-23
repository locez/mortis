//! Binhost `Packages` index parser (Portage `getbinpkg.py` `PackageIndex` and
//! `bintree.py` header inheritance), plus Portage's `BinpkgVerifier` digest
//! presence rule.

use std::collections::BTreeMap;

use mortis_plan::Digests;

use crate::StoreError;
use crate::digest::HashAlgo;

const CLEARSIGN_BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIG_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const SIG_END: &str = "-----END PGP SIGNATURE-----";

/// Header keys inherited by package stanzas when omitted (`bintree.py`
/// `_pkgindex_inherited_keys`: `CHOST` and `REPO` / `repository`).
const INHERITED_KEYS: [&str; 3] = ["CHOST", "REPO", "repository"];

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

/// Parses a `Packages` index (plain text or PGP-clearsigned armor), applying
/// header inheritance defaults (`CHOST`, `REPO`) like Portage.
///
/// When given a PGP-clearsigned index, this strips the armor envelope and
/// undoes RFC 4880 §7.1 dash-escaping without verifying the signature; callers
/// requiring cryptographic verification should first pass the raw bytes
/// through [`crate::signature::SignatureVerifier::verify_cleartext`].
pub fn parse_packages(text: &str) -> Result<PackagesIndex, StoreError> {
    let body = unwrap_clearsigned(text)?;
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
        for key in INHERITED_KEYS {
            if let Some(val) = header.get(key).filter(|v| !v.is_empty()) {
                entry.entry(key.to_owned()).or_insert_with(|| val.clone());
            }
        }
        packages.push(entry);
    }
    Ok(PackagesIndex { header, packages })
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

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &str = include_str!("../tests/fixtures/packages/Packages");
    const SIGNED: &str = include_str!("../tests/fixtures/packages/Packages.asc");

    #[test]
    fn parses_plain_and_clearsigned_identically() {
        let plain = parse_packages(PLAIN).unwrap();
        let signed = parse_packages(SIGNED).unwrap();
        assert_eq!(plain, signed);

        assert_eq!(plain.header["URI"], "https://binhost.example/amd64");
        assert_eq!(plain.header["VERSION"], "0");
        assert_eq!(plain.packages.len(), 3);

        let ssl = &plain.packages[0];
        assert_eq!(ssl["CPV"], "dev-libs/openssl-3.4.0-r1");
        assert_eq!(ssl["BUILD_ID"], "1");
        assert_eq!(ssl["PATH"], "dev-libs/openssl/openssl-3.4.0-r1-1.gpkg.tar");
        assert_eq!(ssl["MTIME"], "1700000100");
        assert_eq!(ssl["USE"], "asm ssl");
        // Inherited from header.
        assert_eq!(ssl["CHOST"], "x86_64-pc-linux-gnu");
        assert_eq!(ssl["REPO"], "gentoo");

        // Explicit package values override header defaults.
        let bb = &plain.packages[1];
        assert_eq!(bb["REPO"], "custom-overlay");
        assert_eq!(bb["CHOST"], "aarch64-unknown-linux-gnu");
        assert_eq!(bb["DESC"], "- dash-prefixed description test");
    }

    #[test]
    fn clearsign_unescapes_dash_lines_and_rejects_truncated() {
        let msg = concat!(
            "-----BEGIN PGP SIGNED MESSAGE-----\n",
            "Hash: SHA512\n\n",
            "VERSION: 0\n\n",
            "CPV: app-misc/foo-1\n",
            "- -NOTE: dash-escaped line\n",
            "SIZE: 10\n",
            "SHA1: abcd\n",
            "-----BEGIN PGP SIGNATURE-----\n",
            "iHUEARYIAB0WIQ==\n",
            "-----END PGP SIGNATURE-----\n",
        );
        let idx = parse_packages(msg).unwrap();
        assert_eq!(idx.packages[0]["-NOTE"], "dash-escaped line");

        for bad in [
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n",
            "-----BEGIN PGP SIGNED MESSAGE-----\n\nVERSION: 0\n",
            "-----BEGIN PGP SIGNED MESSAGE-----\n\nVERSION: 0\n-----BEGIN PGP SIGNATURE-----\n",
        ] {
            assert!(parse_packages(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn enforces_binpkg_verifier_size_and_digest_rule() {
        let idx = parse_packages(PLAIN).unwrap();

        let ssl = package_digests(&idx.packages[0]).unwrap();
        assert_eq!(ssl.size, 4_194_304);
        assert_eq!(ssl.digests.len(), 3);
        assert!(ssl.digests.contains_key("BLAKE2B"));
        assert!(ssl.digests.contains_key("SHA512"));
        assert!(ssl.digests.contains_key("SHA1"));

        let bb = package_digests(&idx.packages[1]).unwrap();
        assert_eq!(bb.size, 512_000);
        assert_eq!(bb.digests.len(), 1);
        assert!(bb.digests.contains_key("MD5"));

        // Entry 2 has SIZE but no cryptographic digest.
        assert!(matches!(
            package_digests(&idx.packages[2]),
            Err(StoreError::Parse { .. })
        ));

        // Missing SIZE or malformed SIZE must fail.
        let mut no_size = idx.packages[1].clone();
        no_size.remove("SIZE");
        assert!(package_digests(&no_size).is_err());

        let mut bad_size = idx.packages[1].clone();
        bad_size.insert("SIZE".into(), "not-a-number".into());
        assert!(package_digests(&bad_size).is_err());
    }

    #[test]
    fn keybox_verifies_clearsigned_packages_end_to_end() {
        let kbx = include_bytes!("../tests/fixtures/keyring/pubring.kbx");
        let keys = crate::keyring::parse_keybox(kbx).unwrap();
        let verifier = crate::signature::PgpVerifier::from_keyblocks(keys).unwrap();
        let verified =
            crate::signature::SignatureVerifier::verify_cleartext(&verifier, SIGNED.as_bytes())
                .unwrap();
        let verified_str = std::str::from_utf8(&verified).unwrap();
        assert_eq!(
            parse_packages(verified_str).unwrap(),
            parse_packages(PLAIN).unwrap()
        );
    }
}
