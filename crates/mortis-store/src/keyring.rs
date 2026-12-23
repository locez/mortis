//! Trusted public keys from a GnuPG home (`pubring.kbx` keybox or legacy
//! `pubring.gpg`), returned as raw binary OpenPGP keyblocks.
//!
//! Reference: GnuPG `kbx/keybox-blob.c` and `kbx/keybox-defs.h`.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::StoreError;

const BLOBTYPE_EMPTY: u8 = 0;
const BLOBTYPE_HEADER: u8 = 1;
const BLOBTYPE_PGP: u8 = 2;

const HEADER_MIN_LEN: usize = 32;
const PGP_BLOB_MIN_LEN: usize = 40;
const PGP_CHECKSUM_LEN: usize = 20;
const BLOB_FLAG_EPHEMERAL: u16 = 0x0002;
const KBX_MAGIC: &[u8; 4] = b"KBXf";

/// Reads all OpenPGP public keyblocks from `gnupg_home` (typically
/// `/etc/portage/gnupg`).
///
/// Prefers `pubring.kbx` like GnuPG 2.1+, falling back to legacy `pubring.gpg`
/// only when `pubring.kbx` does not exist. Returned blobs are raw OpenPGP
/// packet sequences; legacy `pubring.gpg` files are returned as a single blob
/// containing concatenated public keys.
pub fn load_keyblocks(gnupg_home: &Path) -> Result<Vec<Vec<u8>>, StoreError> {
    let kbx_path = gnupg_home.join("pubring.kbx");
    match fs::read(&kbx_path) {
        Ok(data) => parse_keyring_file(&kbx_path, data, true),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let gpg_path = gnupg_home.join("pubring.gpg");
            let data = fs::read(&gpg_path).map_err(|source| StoreError::Io {
                path: gpg_path.clone(),
                source,
            })?;
            parse_keyring_file(&gpg_path, data, false)
        }
        Err(source) => Err(StoreError::Io {
            path: kbx_path,
            source,
        }),
    }
}

fn parse_keyring_file(
    path: &Path,
    data: Vec<u8>,
    allow_kbx: bool,
) -> Result<Vec<Vec<u8>>, StoreError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if allow_kbx && is_keybox(&data) {
        return parse_keybox(&data);
    }
    // Legacy OpenPGP binary packet streams always have MSB set on the first byte.
    if data[0] & 0x80 != 0 {
        return Ok(vec![data]);
    }
    Err(StoreError::Parse {
        what: path.display().to_string(),
        line: None,
        reason: "neither a valid GnuPG keybox nor a binary OpenPGP keyring".to_owned(),
    })
}

fn is_keybox(data: &[u8]) -> bool {
    data.len() >= HEADER_MIN_LEN
        && data[4] == BLOBTYPE_HEADER
        && data[5] == 1
        && &data[8..12] == KBX_MAGIC
}

/// Extracts raw OpenPGP keyblock bytes from a GnuPG keybox (`pubring.kbx`).
///
/// Empty/deleted slots (`type == 0`), ephemeral blobs (`BLOB_FLAG_EPHEMERAL`),
/// and non-OpenPGP blobs (e.g. X.509 `type == 3`) are skipped.
pub fn parse_keybox(data: &[u8]) -> Result<Vec<Vec<u8>>, StoreError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let err = |reason: &str| StoreError::Parse {
        what: "pubring.kbx".to_owned(),
        line: None,
        reason: reason.to_owned(),
    };
    if !is_keybox(data) {
        return Err(err("missing KBXf version-1 header blob"));
    }
    let header_len = read_be_u32(data, 0) as usize;
    if header_len < HEADER_MIN_LEN || header_len > data.len() {
        return Err(err("invalid header blob length"));
    }

    let mut keyblocks = Vec::new();
    let mut offset = header_len;
    while offset < data.len() {
        if offset + 5 > data.len() {
            return Err(err("truncated keybox blob header"));
        }
        let blob_len = read_be_u32(data, offset) as usize;
        let end = offset
            .checked_add(blob_len)
            .filter(|&end| blob_len >= 5 && end <= data.len())
            .ok_or_else(|| err("invalid or truncated keybox blob length"))?;
        let blob = &data[offset..end];
        offset = end;

        match blob[4] {
            BLOBTYPE_EMPTY => continue,
            BLOBTYPE_HEADER => return Err(err("unexpected duplicate header blob")),
            BLOBTYPE_PGP => {
                if blob.len() < PGP_BLOB_MIN_LEN {
                    return Err(err("truncated OpenPGP keybox blob"));
                }
                if blob[5] != 1 {
                    return Err(err("unsupported OpenPGP keybox blob version"));
                }
                let flags = u16::from_be_bytes([blob[6], blob[7]]);
                if flags & BLOB_FLAG_EPHEMERAL != 0 {
                    continue;
                }
                let key_off = read_be_u32(blob, 8) as usize;
                let key_len = read_be_u32(blob, 12) as usize;
                let max_end = blob.len() - PGP_CHECKSUM_LEN;
                let key_end = key_off
                    .checked_add(key_len)
                    .filter(|&end| key_off >= 16 && key_len > 0 && end <= max_end)
                    .ok_or_else(|| err("OpenPGP keyblock range out of bounds"))?;
                keyblocks.push(blob[key_off..key_end].to_vec());
            }
            // Skip X.509 (type 3) and unknown future blob types.
            _ => continue,
        }
    }
    Ok(keyblocks)
}

fn read_be_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const KBX_TWO: &[u8] = include_bytes!("../tests/fixtures/keyring/pubring.kbx");
    const KBX_DELETED: &[u8] = include_bytes!("../tests/fixtures/keyring/pubring-deleted.kbx");
    const LEGACY_GPG: &[u8] = include_bytes!("../tests/fixtures/keyring/pubring.gpg");

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mortis-keyring-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_real_gnupg_keybox_and_skips_deleted_slots() {
        let keys = parse_keybox(KBX_TWO).unwrap();
        assert_eq!(keys.len(), 2);
        // Both keyblocks begin with an OpenPGP Public-Key packet (tag 6).
        for kb in &keys {
            assert!(kb[0] & 0x80 != 0, "expected OpenPGP packet header");
        }

        // First key deleted via `gpg --delete-secret-and-public-key` leaves a type-0 slot.
        let after = parse_keybox(KBX_DELETED).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0], keys[1]);
    }

    #[test]
    fn skips_ephemeral_and_x509_blobs() {
        let mut data = KBX_TWO.to_vec();
        // Mark first PGP blob (at offset 32) as ephemeral.
        data[32 + 6] = 0x00;
        data[32 + 7] = 0x02;
        // Append a synthetic X.509 blob (type 3, 24 bytes).
        let mut x509 = vec![0u8; 24];
        x509[0..4].copy_from_slice(&24u32.to_be_bytes());
        x509[4] = 3;
        x509[5] = 1;
        data.extend_from_slice(&x509);

        let keys = parse_keybox(&data).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0], parse_keybox(KBX_TWO).unwrap()[1]);
    }

    #[test]
    fn rejects_malformed_keybox() {
        assert!(parse_keybox(b"not a keybox").is_err());
        // Truncated PGP blob.
        assert!(parse_keybox(&KBX_TWO[..KBX_TWO.len() - 5]).is_err());
        // Duplicate header blob.
        let mut dup = KBX_TWO[..32].to_vec();
        dup.extend_from_slice(&KBX_TWO[..32]);
        assert!(parse_keybox(&dup).is_err());
        // Out-of-bounds keyblock length.
        let mut oob = KBX_TWO.to_vec();
        oob[32 + 12..32 + 16].copy_from_slice(&9999u32.to_be_bytes());
        assert!(parse_keybox(&oob).is_err());
    }

    #[test]
    fn load_keyblocks_prefers_kbx_and_falls_back_to_pubring_gpg() {
        let dir = tempdir("load");
        // Missing keyring -> Io error.
        assert!(matches!(load_keyblocks(&dir), Err(StoreError::Io { .. })));

        // Legacy pubring.gpg fallback.
        fs::write(dir.join("pubring.gpg"), LEGACY_GPG).unwrap();
        let legacy = load_keyblocks(&dir).unwrap();
        assert_eq!(legacy, vec![LEGACY_GPG.to_vec()]);

        // Adding pubring.kbx takes precedence over pubring.gpg.
        fs::write(dir.join("pubring.kbx"), KBX_TWO).unwrap();
        let kbx = load_keyblocks(&dir).unwrap();
        assert_eq!(kbx.len(), 2);

        // Garbage pubring.gpg fails with Parse error.
        fs::remove_file(dir.join("pubring.kbx")).unwrap();
        fs::write(dir.join("pubring.gpg"), b"plain text not openpgp").unwrap();
        assert!(matches!(
            load_keyblocks(&dir),
            Err(StoreError::Parse { .. })
        ));

        fs::remove_dir_all(&dir).unwrap();
    }
}
