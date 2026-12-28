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
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use mortis_store::digest::HashAlgo;
use mortis_store::lock::LockGuard;
use mortis_store::packages::{PackagesIndex, parse_packages};

use crate::jobserver::{is_root_euid, lookup_portage_ids};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const CLEARSIGN_BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIG_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";

/// Exact field set covered by Portage 3.0.83's `#format=1` consolidated VDB
/// `metadata` snapshot (`portage.dbapi.vartree._METADATA_FILE_FIELDS`).
const CONSOLIDATED_VDB_FIELDS: &[&str] = &[
    "BDEPEND",
    "BUILD_ID",
    "BUILD_TIME",
    "CHOST",
    "COUNTER",
    "DEFINED_PHASES",
    "DEPEND",
    "DESCRIPTION",
    "EAPI",
    "HOMEPAGE",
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
    "repository",
];

/// Validated snapshot of Portage 3.0.83's `#format=1` consolidated VDB
/// `metadata` file (`KEY=value\n` terminated by `#dir_mtime=<st_mtime_ns>`).
pub(crate) struct ConsolidatedVdbMeta {
    fields: BTreeMap<String, String>,
}

impl ConsolidatedVdbMeta {
    /// Loads `<vdb_dir>/metadata` iff its `#format=1` header and trailing
    /// `#dir_mtime=<st_mtime_ns>` match the directory's current `st_mtime_ns`
    /// (matching `portage.dbapi.vartree._read_metadata_file`).
    pub(crate) fn load(vdb_dir: &Path) -> Option<Self> {
        let dir_meta = fs::metadata(vdb_dir).ok()?;
        let dir_mtime_ns =
            i128::from(dir_meta.mtime()) * 1_000_000_000 + i128::from(dir_meta.mtime_nsec());
        let text = fs::read_to_string(vdb_dir.join("metadata")).ok()?;
        let mut version: Option<u32> = None;
        let mut recorded_mtime: Option<i128> = None;
        let mut fields = BTreeMap::new();
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.starts_with('#') {
                if let Some(v) = line.strip_prefix("#format=") {
                    let parsed = v.trim().parse::<u32>().ok()?;
                    if parsed != 1 {
                        return None;
                    }
                    version = Some(parsed);
                } else if let Some(m) = line.strip_prefix("#dir_mtime=") {
                    recorded_mtime = Some(m.trim().parse::<i128>().ok()?);
                }
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                fields.insert(k.to_owned(), v.to_owned());
            }
        }
        (version == Some(1) && recorded_mtime == Some(dir_mtime_ns)).then_some(Self { fields })
    }
}

/// Reads a whitespace-normalized VDB metadata value from `vdb_dir`, honoring
/// Portage 3.0.83's `#format=1` consolidated `metadata` snapshot when valid
/// and falling back to individual files for non-consolidated keys or stale/
/// absent snapshots.
pub(crate) fn read_vdb_field(
    vdb_dir: &Path,
    consolidated: Option<&ConsolidatedVdbMeta>,
    key: &str,
) -> Option<String> {
    if let Some(snap) = consolidated
        && CONSOLIDATED_VDB_FIELDS.contains(&key)
    {
        let raw = snap.fields.get(key)?;
        return normalize_vdb_value(raw);
    }
    let raw = fs::read_to_string(vdb_dir.join(key)).ok()?;
    normalize_vdb_value(&raw)
}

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
    let consolidated = ConsolidatedVdbMeta::load(&vdb_dir);
    let mut stanza = BTreeMap::new();
    stanza.insert("CPV".to_owned(), cpv.to_owned());
    stanza.insert("PATH".to_owned(), rel_path.clone());
    stanza.insert("SIZE".to_owned(), size_str);
    stanza.insert("MTIME".to_owned(), mtime_str);

    for &key in DIRECT_VDB_KEYS {
        if let Some(val) = read_vdb_field(&vdb_dir, consolidated.as_ref(), key) {
            stanza.insert(key.to_owned(), val);
        }
    }
    for &(vdb_key, idx_key) in TRANSLATED_VDB_KEYS {
        if let Some(val) = read_vdb_field(&vdb_dir, consolidated.as_ref(), vdb_key) {
            stanza.insert(idx_key.to_owned(), val);
        }
    }
    if let Ok(bytes) = fs::read(&pkg_real) {
        stanza.insert("SHA1".to_owned(), HashAlgo::Sha1.hex_digest(&bytes));
        stanza
            .entry("MD5".to_owned())
            .or_insert_with(|| HashAlgo::Md5.hex_digest(&bytes));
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

fn write_packages_atomic(pkgdir: &Path, target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = pkgdir.join(format!(".Packages.mortis.{}.{seq}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    let _ = file.set_permissions(Permissions::from_mode(0o644));
    if is_root_euid()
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
}
