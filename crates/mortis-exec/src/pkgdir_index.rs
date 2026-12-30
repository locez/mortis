//! Pure-Rust Portage-compatible `$PKGDIR/Packages` index registration
//! (equivalent to `portage.dbapi.bintree.binarytree.inject()`).
//!
//! When `--merge=native` lands and merges a `.gpkg.tar` archive under
//! `$PKGDIR`, registering its stanza in `$PKGDIR/Packages` under Portage's
//! `.Packages.portage_lockfile` OFD lock guarantees `emerge -k` (including
//! under `FEATURES=pkgdir-index-trusted`) recognizes it immediately without
//! re-downloading or invoking Python.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use md5::{Digest as _, Md5};
use mortis_store::lock::LockGuard;
use mortis_store::packages::{PackagesIndex, parse_packages};
use mortis_store::sys::safe_fs::{is_effective_root, open_regular_nofollow, random_u64};
use mortis_store::vdb::{VDB_CONSOLIDATED_FIELDS, read_vdb_field, read_vdb_fields};
use sha1::Sha1;

use crate::jobserver::lookup_portage_ids;

/// Chunk size for streaming binary package hashing (`S-12`: avoids multi-GiB RAM spikes).
const HASH_CHUNK_BYTES: usize = 64 * 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const CLEARSIGN_BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIG_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";

fn normalize_vdb_value(raw: &str) -> Option<String> {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    (!normalized.is_empty()).then_some(normalized)
}

fn is_pgp_clearsigned(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim_end_matches('\r');
        t == CLEARSIGN_BEGIN || t == SIG_BEGIN
    })
}

/// VDB metadata files copied verbatim into a `$PKGDIR/Packages` stanza.
const DIRECT_VDB_KEYS: &[&str] = &[
    "BDEPEND",
    "BUILD_ID",
    "BUILD_TIME",
    "CHOST",
    "DEFINED_PHASES",
    "DEPEND",
    "EAPI",
    "IDEPEND",
    "IUSE",
    "KEYWORDS",
    "LICENSE",
    "PDEPEND",
    "PROPERTIES",
    "PROVIDES",
    "RDEPEND",
    "REQUIRES",
    "RESTRICT",
    "SLOT",
    "USE",
    "USER_PATCHES",
];

/// VDB metadata files renamed when serialized into `$PKGDIR/Packages`
/// (`bintree.py` `_pkgindex_translated_keys` + `BINPKGMD5` -> `MD5`).
const TRANSLATED_VDB_KEYS: &[(&str, &str)] = &[
    ("DESCRIPTION", "DESC"),
    ("repository", "REPO"),
    ("BINPKGMD5", "MD5"),
];

/// Header keys inherited by package stanzas (omitted in stanzas when equal to
/// header, matching Portage `PackageIndex.write()`).
const INHERITED_KEYS: &[&str] = &["CHOST", "REPO"];

/// Registers a binary package archive located under `pkgdir` into
/// `<pkgdir>/Packages` under Portage's `.Packages.portage_lockfile` OFD lock.
///
/// No-ops cleanly if `pkg_path` lies outside `pkgdir`, if `pkg_path` does not
/// exist, or if `<pkgdir>/Packages` already indexes `pkg_path` with matching
/// `SIZE` and `MTIME` (zero unnecessary writes for pre-indexed local binpkgs).
/// Best-effort: filesystem permission errors on read-only `PKGDIR` never fail
/// an already-committed merge.
pub(crate) fn register_pkgdir_binpkg(
    pkgdir: &Path,
    eroot: &Path,
    cpv: &str,
    slot: &str,
    pkg_path: &Path,
    build_id: Option<u64>,
    chost: Option<&str>,
) {
    let Ok(pkgdir_real) = fs::canonicalize(pkgdir) else {
        return;
    };
    let Ok(pkg_real) = fs::canonicalize(pkg_path) else {
        return;
    };
    let Ok(rel) = pkg_real.strip_prefix(&pkgdir_real) else {
        return;
    };
    let rel_path = rel.to_string_lossy().replace('\\', "/");
    if rel_path.is_empty() {
        return;
    }

    let Ok(meta) = fs::symlink_metadata(&pkg_real) else {
        return;
    };
    let size_str = meta.len().to_string();
    let mtime_str = meta.mtime().to_string();

    let packages_path = pkgdir_real.join("Packages");
    let Ok(_lock) = LockGuard::acquire(&packages_path) else {
        return;
    };

    let mut index = match fs::read_to_string(&packages_path) {
        Ok(text) => {
            // Never strip an OpenPGP clearsigned index or wipe corrupt content!
            if is_pgp_clearsigned(&text) {
                return;
            }
            let Ok(parsed) = parse_packages(&text) else {
                return;
            };
            if !text.trim().is_empty() && parsed.header.is_empty() && parsed.packages.is_empty() {
                return;
            }
            parsed
        }
        Err(err) if err.kind() == ErrorKind::NotFound => PackagesIndex::default(),
        Err(_) => return,
    };

    // Fast path: already indexed with identical PATH, SIZE, and MTIME.
    if index.packages.iter().any(|entry| {
        let entry_path = entry.get("PATH").map(String::as_str).unwrap_or("");
        entry_path == rel_path
            && entry.get("SIZE").map(String::as_str) == Some(size_str.as_str())
            && entry.get("MTIME").map(String::as_str) == Some(mtime_str.as_str())
    }) {
        return;
    }

    let vdb_dir = eroot.join("var/db/pkg").join(cpv);
    let vdb_fields = read_vdb_fields(&vdb_dir);
    let get_vdb_field = |key: &str| -> Option<String> {
        let raw = if VDB_CONSOLIDATED_FIELDS.contains(&key) {
            vdb_fields.get(key)?.as_str()
        } else {
            return read_vdb_field(&vdb_dir, key).and_then(|s| normalize_vdb_value(&s));
        };
        normalize_vdb_value(raw)
    };
    let mut stanza = BTreeMap::new();
    stanza.insert("CPV".to_owned(), cpv.to_owned());
    stanza.insert("PATH".to_owned(), rel_path.clone());
    stanza.insert("SIZE".to_owned(), size_str);
    stanza.insert("MTIME".to_owned(), mtime_str);

    for &key in DIRECT_VDB_KEYS {
        if let Some(val) = get_vdb_field(key) {
            stanza.insert(key.to_owned(), val);
        }
    }
    for &(vdb_key, idx_key) in TRANSLATED_VDB_KEYS {
        if let Some(val) = get_vdb_field(vdb_key) {
            stanza.insert(idx_key.to_owned(), val);
        }
    }
    let need_md5 = !stanza.contains_key("MD5");
    if let Ok((sha1_hex, md5_hex)) = hash_pkg_streaming(&pkg_real, need_md5) {
        stanza.insert("SHA1".to_owned(), sha1_hex);
        if let Some(md5) = md5_hex {
            stanza.entry("MD5".to_owned()).or_insert(md5);
        }
    }
    if !stanza.contains_key("SLOT") && !slot.trim().is_empty() {
        stanza.insert("SLOT".to_owned(), slot.trim().to_owned());
    }
    if !stanza.contains_key("BUILD_ID")
        && let Some(id) = build_id
    {
        stanza.insert("BUILD_ID".to_owned(), id.to_string());
    }

    // Replace any stale stanza for the same PATH (or same CPV + PATH).
    index.packages.retain(|entry| {
        let entry_path = entry.get("PATH").map(String::as_str).unwrap_or("");
        if entry_path == rel_path {
            return false;
        }
        !(entry.get("CPV").map(String::as_str) == Some(cpv) && entry_path == rel_path)
    });
    index.packages.push(stanza);
    index.packages.sort_by(|a, b| {
        a.get("CPV")
            .cmp(&b.get("CPV"))
            .then_with(|| {
                let a_id = a.get("BUILD_ID").and_then(|s| s.parse::<u64>().ok());
                let b_id = b.get("BUILD_ID").and_then(|s| s.parse::<u64>().ok());
                a_id.cmp(&b_id)
            })
            .then_with(|| a.get("PATH").cmp(&b.get("PATH")))
    });

    index
        .header
        .entry("VERSION".to_owned())
        .or_insert_with(|| "0".to_owned());
    if let Some(chost) = chost.map(str::trim).filter(|s| !s.is_empty()) {
        index
            .header
            .entry("CHOST".to_owned())
            .or_insert_with(|| chost.to_owned());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    index.header.insert("TIMESTAMP".to_owned(), now.to_string());
    index
        .header
        .insert("PACKAGES".to_owned(), index.packages.len().to_string());

    let serialized = serialize_packages(&index);
    if write_packages_atomic(&pkgdir_real, &packages_path, serialized.as_bytes()).is_ok() {
        // Remove stale compressed index matching Portage `bintree._pkgindex_write`.
        let _ = fs::remove_file(pkgdir_real.join("Packages.gz"));
    }
}

fn serialize_packages(index: &PackagesIndex) -> String {
    let mut out = String::new();
    for (k, v) in &index.header {
        if !v.is_empty() {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push('\n');
        }
    }
    out.push('\n');
    for pkg in &index.packages {
        for (k, v) in pkg {
            if v.is_empty() {
                continue;
            }
            if INHERITED_KEYS.contains(&k.as_str()) && index.header.get(k).is_some_and(|hv| hv == v)
            {
                continue;
            }
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

fn hash_pkg_streaming(path: &Path, compute_md5: bool) -> io::Result<(String, Option<String>)> {
    let mut file = open_regular_nofollow(path)?;
    let mut sha1 = Sha1::new();
    let mut md5 = compute_md5.then(Md5::new);
    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &buf[..n];
                sha1.update(slice);
                if let Some(m) = md5.as_mut() {
                    m.update(slice);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let to_hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let sha1_hex = to_hex(&sha1.finalize());
    let md5_hex = md5.map(|m| to_hex(&m.finalize()));
    Ok((sha1_hex, md5_hex))
}

fn packages_tmp_name(pid: u32, seq: u64, nonce: u64) -> String {
    format!(".Packages.mortis.{pid}.{seq}.{nonce:016x}")
}

fn write_packages_atomic(pkgdir: &Path, target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let pid = std::process::id();
    let (tmp, mut file) = 'create: {
        for _ in 0..16 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = pkgdir.join(packages_tmp_name(pid, seq, random_u64()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&tmp)
            {
                Ok(file) => break 'create (tmp, file),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "exhausted unique temporary Packages index filename attempts",
        ));
    };
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    let _ = file.set_permissions(Permissions::from_mode(0o644));
    if is_effective_root()
        && let Some((uid, gid)) = lookup_portage_ids()
    {
        let _ = fchown(&file, uid, Some(gid));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tmp(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mortis-pkgidx-{tag}-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn register_pkgdir_binpkg_writes_valid_packages_index_and_is_idempotent() {
        let dir = mk_tmp("roundtrip");
        let pkgdir = dir.join("packages");
        let eroot = dir.join("root");
        let pkg_path = pkgdir.join("app-misc/demo/demo-1.0-1.gpkg.tar");
        fs::create_dir_all(pkg_path.parent().unwrap()).unwrap();
        fs::write(&pkg_path, b"fake-gpkg-archive-bytes").unwrap();

        let vdb = eroot.join("var/db/pkg/app-misc/demo-1.0");
        fs::create_dir_all(&vdb).unwrap();
        fs::write(vdb.join("SLOT"), "0\n").unwrap();
        fs::write(vdb.join("EAPI"), "8\n").unwrap();
        fs::write(vdb.join("BUILD_ID"), "1\n").unwrap();
        fs::write(vdb.join("BUILD_TIME"), "1735000000\n").unwrap();
        fs::write(vdb.join("USE"), "amd64\n").unwrap();
        fs::write(vdb.join("DESCRIPTION"), "Demo package\n").unwrap();
        fs::write(vdb.join("repository"), "gentoo\n").unwrap();
        fs::write(vdb.join("BINPKGMD5"), "0123456789abcdef0123456789abcdef\n").unwrap();

        register_pkgdir_binpkg(
            &pkgdir,
            &eroot,
            "app-misc/demo-1.0",
            "0",
            &pkg_path,
            Some(1),
            Some("x86_64-pc-linux-gnu"),
        );

        let index_path = pkgdir.join("Packages");
        assert!(index_path.is_file());
        let first_text = fs::read_to_string(&index_path).unwrap();
        let parsed = parse_packages(&first_text).unwrap();
        assert_eq!(parsed.header.get("VERSION").map(String::as_str), Some("0"));
        assert_eq!(parsed.header.get("PACKAGES").map(String::as_str), Some("1"));
        assert_eq!(
            parsed.header.get("CHOST").map(String::as_str),
            Some("x86_64-pc-linux-gnu")
        );
        assert_eq!(parsed.packages.len(), 1);
        let p = &parsed.packages[0];
        assert_eq!(p.get("CPV").map(String::as_str), Some("app-misc/demo-1.0"));
        assert_eq!(
            p.get("PATH").map(String::as_str),
            Some("app-misc/demo/demo-1.0-1.gpkg.tar")
        );
        assert_eq!(p.get("SIZE").map(String::as_str), Some("23"));
        assert_eq!(p.get("BUILD_ID").map(String::as_str), Some("1"));
        assert_eq!(p.get("DESC").map(String::as_str), Some("Demo package"));
        assert_eq!(p.get("REPO").map(String::as_str), Some("gentoo"));
        assert_eq!(
            p.get("MD5").map(String::as_str),
            Some("0123456789abcdef0123456789abcdef")
        );

        // Second call with unchanged SIZE + MTIME is a pure no-op (does not rewrite).
        let ino1 = fs::metadata(&index_path).unwrap().ino();
        register_pkgdir_binpkg(
            &pkgdir,
            &eroot,
            "app-misc/demo-1.0",
            "0",
            &pkg_path,
            Some(1),
            Some("x86_64-pc-linux-gnu"),
        );
        assert_eq!(fs::metadata(&index_path).unwrap().ino(), ino1);

        // Archive outside PKGDIR is cleanly ignored.
        let outside = dir.join("other/foo-1.0.gpkg.tar");
        fs::create_dir_all(outside.parent().unwrap()).unwrap();
        fs::write(&outside, b"outside").unwrap();
        register_pkgdir_binpkg(
            &pkgdir,
            &eroot,
            "app-misc/foo-1.0",
            "0",
            &outside,
            None,
            None,
        );
        assert_eq!(
            parse_packages(&fs::read_to_string(&index_path).unwrap())
                .unwrap()
                .packages
                .len(),
            1
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s12_streaming_pkgdir_hashing_matches_full_digests_across_multi_chunk_archive() {
        use mortis_store::digest::HashAlgo;
        use std::os::unix::fs::symlink;

        let dir = mk_tmp("stream-hash");
        let pkgdir = dir.join("packages");
        let eroot = dir.join("root");
        // > 256 KiB payload spans 5 x 64 KiB streaming chunks.
        let payload: Vec<u8> = (0..(300 * 1024usize))
            .map(|i| ((i * 31 + 17) & 0xff) as u8)
            .collect();
        let pkg_path = pkgdir.join("app-misc/big/big-1.0-1.gpkg.tar");
        fs::create_dir_all(pkg_path.parent().unwrap()).unwrap();
        fs::write(&pkg_path, &payload).unwrap();

        let vdb = eroot.join("var/db/pkg/app-misc/big-1.0");
        fs::create_dir_all(&vdb).unwrap();
        fs::write(vdb.join("SLOT"), "0\n").unwrap();

        register_pkgdir_binpkg(
            &pkgdir,
            &eroot,
            "app-misc/big-1.0",
            "0",
            &pkg_path,
            Some(1),
            None,
        );
        let parsed = parse_packages(&fs::read_to_string(pkgdir.join("Packages")).unwrap()).unwrap();
        assert_eq!(parsed.packages.len(), 1);
        assert_eq!(
            parsed.packages[0].get("SHA1").map(String::as_str),
            Some(HashAlgo::Sha1.hex_digest(&payload).as_str())
        );
        assert_eq!(
            parsed.packages[0].get("MD5").map(String::as_str),
            Some(HashAlgo::Md5.hex_digest(&payload).as_str())
        );

        // `hash_pkg_streaming` refuses symlinks (`O_NOFOLLOW`).
        let sym = dir.join("link.gpkg.tar");
        symlink(&pkg_path, &sym).unwrap();
        assert!(hash_pkg_streaming(&sym, true).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec12_packages_tmp_name_uses_random_nonce_and_survives_predictable_precreation() {
        let dir = mk_tmp("sec12-nonce");
        let target = dir.join("Packages");

        let n1 = packages_tmp_name(1234, 0, random_u64());
        let n2 = packages_tmp_name(1234, 0, random_u64());
        assert!(n1.starts_with(".Packages.mortis.1234.0."));
        assert_eq!(n1.rsplit('.').next().unwrap().len(), 16);
        assert_ne!(n1, n2, "consecutive nonces must carry random entropy");

        // Pre-create old predictable `.Packages.mortis.<pid>.<seq>` path; atomic write must succeed.
        let next_seq = TMP_SEQ.load(Ordering::Relaxed);
        let predictable = dir.join(format!(
            ".Packages.mortis.{}.{next_seq}",
            std::process::id()
        ));
        fs::write(&predictable, b"squatted").unwrap();

        write_packages_atomic(&dir, &target, b"VERSION: 0\n\n").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"VERSION: 0\n\n");
        assert_eq!(fs::read(&predictable).unwrap(), b"squatted");

        let _ = fs::remove_dir_all(&dir);
    }
}
