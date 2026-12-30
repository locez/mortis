//! Wave 1 security & integrity regression tests for `mortis-store`
//! covering S-01, S-02, S-09, S-10, S-11, S-12, and P-15.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;

use common::TempRoot;
use mortis_pms::{parse_iuse, parse_keywords};
use mortis_store::StoreError;
use mortis_store::config::{BinrepoConfig, PortageConfig};
use mortis_store::digest::{
    DigestPolicy, HashAlgo, MultiHasher, has_strong_digest, verify_file, verify_file_with_policy,
};
use mortis_store::gpkg::{MAX_SIGNATURE_BYTES, verify_gpkg};
use mortis_store::hooks::{HookLoadError, MAX_HOOK_MANIFEST_BYTES, discover_hooks};
use mortis_store::keyring::parse_keybox;
use mortis_store::lock::LockGuard;
use mortis_store::manifest::{MAX_MANIFEST_FILE_BYTES, load_manifest, parse_manifest};
use mortis_store::packages::{
    MAX_PACKAGES_BYTES, edb_binhost_packages_path, load_binpkgs, load_binpkgs_with_verifier,
    load_packages_file_verified, validate_binpkg_rel_path,
};
use mortis_store::signature::PgpVerifier;

const SIGNED_PACKAGES: &[u8] = include_bytes!("fixtures/packages/Packages.asc");
const PUBRING_KBX: &[u8] = include_bytes!("fixtures/keyring/pubring.kbx");

fn pgp_kbx_verifier() -> PgpVerifier {
    let keys = parse_keybox(PUBRING_KBX).unwrap();
    PgpVerifier::from_keyblocks(keys).unwrap()
}

fn build_ustar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(512), 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

// ============================================================================
// S-01: Strict binpkg PATH validation
// ============================================================================

#[test]
fn s01_packages_rejects_traversal_and_unsafe_paths() {
    for bad in [
        "",
        "/etc/cron.d/pwn",
        "../escape.gpkg.tar",
        "dev-libs/../../etc/shadow",
        "./foo.gpkg.tar",
        "dev-libs/./foo.gpkg.tar",
        "dev-libs//foo.gpkg.tar",
        "dev-libs/foo/",
        "dev-libs\\foo.gpkg.tar",
        "dev-libs/foo\0bar.gpkg.tar",
    ] {
        assert!(
            validate_binpkg_rel_path(bad).is_err(),
            "unsafe PATH {bad:?} must be rejected"
        );
    }
    assert_eq!(
        validate_binpkg_rel_path("dev-libs/openssl/openssl-3.4.0-r1-1.gpkg.tar").unwrap(),
        PathBuf::from("dev-libs/openssl/openssl-3.4.0-r1-1.gpkg.tar")
    );

    let tmp = TempRoot::new("s01-packages");
    tmp.write(
        "pkgdir/Packages",
        concat!(
            "VERSION: 0\n\n",
            "CPV: app-misc/abs-1.0\nPATH: /etc/cron.d/pwn\nSIZE: 10\nSHA512: aa\n\n",
            "CPV: app-misc/trav-1.0\nPATH: ../../../../etc/cron.d/pwn\nSIZE: 10\nSHA512: aa\n\n",
            "CPV: app-misc/dot-1.0\nPATH: app-misc/./dot-1.0.gpkg.tar\nSIZE: 10\nSHA512: aa\n\n",
            "CPV: app-misc/good-1.0\nPATH: app-misc/good/good-1.0-1.gpkg.tar\nSIZE: 10\nSHA512: aa\n",
        ),
    );
    let cfg = PortageConfig {
        root: tmp.0.clone(),
        pkgdir: tmp.0.join("pkgdir"),
        ..Default::default()
    };
    let idx = load_binpkgs(&cfg).unwrap();
    assert_eq!(idx.len(), 1);
    assert_eq!(idx.packages[0].cpv.to_string(), "app-misc/good-1.0");
    assert_eq!(idx.warnings.len(), 3, "{:?}", idx.warnings);
}

// ============================================================================
// S-02: LockGuard symlink/FIFO hardening & atomic O_CREAT|O_EXCL permissions
// ============================================================================

#[test]
fn s02_lock_rejects_dangling_symlink_live_symlink_and_fifo() {
    let tmp = TempRoot::new("s02-lock");

    // 1. Dangling symlink at .<name>.portage_lockfile must fail without creating target.
    let victim = tmp.0.join("victim-not-created");
    let target_dangling = tmp.0.join("pkg-a.tar");
    symlink(&victim, LockGuard::lock_path(&target_dangling)).unwrap();
    assert!(LockGuard::try_acquire(&target_dangling).is_err());
    assert!(
        fs::symlink_metadata(&victim).is_err(),
        "dangling symlink target must never be created"
    );

    // 2. Live symlink to existing 0600 file must fail without chmod/fchown.
    let existing = tmp.write("existing-secret", "keep");
    fs::set_permissions(&existing, Permissions::from_mode(0o600)).unwrap();
    let target_live = tmp.0.join("pkg-b.tar");
    symlink(&existing, LockGuard::lock_path(&target_live)).unwrap();
    assert!(LockGuard::try_acquire(&target_live).is_err());
    assert_eq!(
        fs::metadata(&existing).unwrap().mode() & 0o777,
        0o600,
        "symlink target permissions must remain untouched"
    );

    // 3. Pre-existing FIFO must fail immediately (O_NONBLOCK + S_ISREG check) without hanging.
    let target_fifo = tmp.0.join("pkg-fifo.tar");
    let fifo_lock = LockGuard::lock_path(&target_fifo);
    let c_fifo = CString::new(fifo_lock.as_os_str().as_bytes()).unwrap();
    #[allow(unsafe_code)]
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
    assert!(LockGuard::try_acquire(&target_fifo).is_err());

    // 4. Direct lock on existing 0600 regular file succeeds without altering its mode.
    let direct_target = tmp.write("direct-file", "data");
    fs::set_permissions(&direct_target, Permissions::from_mode(0o600)).unwrap();
    let guard = LockGuard::acquire_direct(&direct_target).unwrap();
    assert_eq!(
        fs::metadata(&direct_target).unwrap().mode() & 0o777,
        0o600,
        "pre-existing file must not be chmodded"
    );
    drop(guard);
}

// ============================================================================
// S-09 + P-15: Packages clearsign verify, BINPKG_FORMAT, gpkg_only, lenient tokens
// ============================================================================

#[test]
fn s09_p15_packages_clearsign_binpkg_format_gpkg_only_and_lenient_tokens() {
    let tmp = TempRoot::new("s09-p15");
    let verifier = pgp_kbx_verifier();

    // 1. Valid clearsigned Packages.asc verifies via verify_cleartext; with
    //    verify_signature = Some(true), non-GPKG entries (.tbz2) are excluded.
    let signed_uri = "https://signed.example/amd64";
    let signed_path = edb_binhost_packages_path(&tmp.0, signed_uri);
    fs::create_dir_all(signed_path.parent().unwrap()).unwrap();
    fs::write(&signed_path, SIGNED_PACKAGES).unwrap();

    // 2. Tampered clearsigned Packages.asc fails closed.
    let tampered_uri = "https://tampered.example/amd64";
    let tampered_path = edb_binhost_packages_path(&tmp.0, tampered_uri);
    fs::create_dir_all(tampered_path.parent().unwrap()).unwrap();
    let tampered = String::from_utf8(SIGNED_PACKAGES.to_vec())
        .unwrap()
        .replace("openssl-3.4.0-r1", "openssl-3.4.0-r9");
    fs::write(&tampered_path, tampered.as_bytes()).unwrap();
    assert!(matches!(
        load_packages_file_verified(&tampered_path, Some(&verifier), false, false),
        Err(StoreError::Signature(_))
    ));
    // Clearsigned without a verifier also fails closed.
    assert!(matches!(
        load_packages_file_verified(&signed_path, None, false, false),
        Err(StoreError::Signature(_))
    ));

    // 3. Explicit `require_signature = true` on `load_packages_file_verified`
    //    still fails closed on unsigned files, while `load_binpkgs` with
    //    `verify_signature = Some(true)` matches Portage: it accepts unsigned
    //    `Packages` indexes and enforces `gpkg_only` + `.gpkg.tar` verification.
    let unsigned_uri = "https://unsigned.example/amd64";
    let unsigned_path = edb_binhost_packages_path(&tmp.0, unsigned_uri);
    fs::create_dir_all(unsigned_path.parent().unwrap()).unwrap();
    fs::write(
        &unsigned_path,
        concat!(
            "VERSION: 0\n\n",
            "CPV: app-misc/unsigned-1.0\nPATH: app-misc/unsigned-1.0.gpkg.tar\nSIZE: 10\nSHA512: aa\n\n",
            "CPV: app-misc/unsigned-legacy-1.0\nSIZE: 10\nSHA512: bb\n",
        ),
    )
    .unwrap();
    assert!(matches!(
        load_packages_file_verified(&unsigned_path, Some(&verifier), true, false),
        Err(StoreError::Unsigned(_))
    ));

    // 4. Local $PKGDIR/Packages tests explicit `.gpkg.tar` PATH + per-token
    //    KEYWORDS/IUSE parsing + legacy PATH-less stanza defaulting to `.tbz2`
    //    even when `BINPKG_FORMAT=gpkg` is set (M19).
    tmp.write(
        "pkgdir/Packages",
        concat!(
            "VERSION: 0\n\n",
            "CPV: app-misc/gpkgdef-1.0\nPATH: app-misc/gpkgdef-1.0.gpkg.tar\nSIZE: 10\nSHA512: aa\nKEYWORDS: amd64 ~~bad ~arm64\nIUSE: +ssl bad/flag wayland\n\n",
            "CPV: app-misc/xpakovr-1.0\nSIZE: 10\nSHA512: aa\n",
        ),
    );

    let mut cfg = PortageConfig {
        root: tmp.0.clone(),
        pkgdir: tmp.0.join("pkgdir"),
        vars: BTreeMap::from([("BINPKG_FORMAT".into(), "gpkg".into())]),
        binrepos: vec![
            BinrepoConfig {
                name: "signed".into(),
                sync_uri: signed_uri.into(),
                location: None,
                priority: 10,
                verify_signature: Some(true),
                frozen: false,
                ..Default::default()
            },
            BinrepoConfig {
                name: "tampered".into(),
                sync_uri: tampered_uri.into(),
                location: None,
                priority: 5,
                verify_signature: None,
                frozen: false,
                ..Default::default()
            },
            BinrepoConfig {
                name: "unsigned-req".into(),
                sync_uri: unsigned_uri.into(),
                location: None,
                priority: 5,
                verify_signature: Some(true),
                frozen: false,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let idx = load_binpkgs_with_verifier(&cfg, Some(&verifier)).unwrap();
    // Tampered clearsigned index still fails closed; valid clearsigned AND
    // unsigned `verify_signature = Some(true)` indexes load their `.gpkg.tar`
    // entries while dropping legacy PATH-less `.tbz2` entries (H1 + M19).
    let remote_hosts: BTreeSet<&str> = idx
        .packages
        .iter()
        .filter(|p| p.is_remote)
        .filter_map(|p| p.binhost.as_deref())
        .collect();
    assert_eq!(remote_hosts, BTreeSet::from(["signed", "unsigned-req"]));
    assert_eq!(
        idx.packages.iter().filter(|p| p.is_remote).count(),
        4,
        "3 .gpkg.tar entries in signed Packages.asc + 1 .gpkg.tar in unsigned-req should load"
    );
    assert!(
        idx.get(&"app-misc/unsigned-legacy".parse().unwrap())
            .next()
            .is_none(),
        "PATH-less stanza under verify_signature=true must default to .tbz2 and be skipped"
    );

    // Explicit .gpkg.tar local entry kept valid KEYWORDS/IUSE tokens.
    let gpkgdef = idx
        .get(&"app-misc/gpkgdef".parse().unwrap())
        .next()
        .unwrap();
    assert_eq!(gpkgdef.path, PathBuf::from("app-misc/gpkgdef-1.0.gpkg.tar"));
    assert_eq!(gpkgdef.keywords, parse_keywords("amd64 ~arm64").unwrap());
    assert_eq!(gpkgdef.iuse, parse_iuse("+ssl wayland").unwrap());

    // PATH-less local stanza defaults to `.tbz2` regardless of BINPKG_FORMAT=gpkg (M19).
    let xpakovr = idx
        .get(&"app-misc/xpakovr".parse().unwrap())
        .next()
        .unwrap();
    assert_eq!(xpakovr.path, PathBuf::from("app-misc/xpakovr-1.0.tbz2"));

    // Enabling FEATURES=binpkg-request-signature excludes local .tbz2 while keeping .gpkg.tar.
    cfg.features.insert("binpkg-request-signature".into());
    let strict_idx = load_binpkgs_with_verifier(&cfg, Some(&verifier)).unwrap();
    assert!(
        strict_idx
            .get(&"app-misc/xpakovr".parse().unwrap())
            .next()
            .is_none()
    );
    assert!(
        strict_idx
            .get(&"app-misc/gpkgdef".parse().unwrap())
            .next()
            .is_some()
    );

    // 5. Remote binrepo with verify_signature = Some(true) excludes `.tbz2` and `.xpak`
    //    entries from a verified clearsigned index while keeping `.gpkg.tar` entries.
    struct MockClearsign;
    impl mortis_store::signature::SignatureVerifier for MockClearsign {
        fn verify_detached(&self, _: &mut dyn std::io::Read, _: &[u8]) -> Result<(), StoreError> {
            Ok(())
        }
        fn verify_cleartext(&self, _: &[u8]) -> Result<Vec<u8>, StoreError> {
            Ok(concat!(
                "VERSION: 0\n\n",
                "CPV: app-misc/keep-1.0\nPATH: app-misc/keep-1.0.gpkg.tar\nSIZE: 10\nSHA512: aa\n\n",
                "CPV: app-misc/drop-tbz2-1.0\nPATH: app-misc/drop-tbz2-1.0.tbz2\nSIZE: 10\nSHA512: aa\n\n",
                "CPV: app-misc/drop-xpak-1.0\nPATH: app-misc/drop-xpak-1.0.xpak\nSIZE: 10\nSHA512: aa\n",
            )
            .as_bytes()
            .to_vec())
        }
    }
    let mixed_uri = "https://mixed.example/amd64";
    let mixed_path = edb_binhost_packages_path(&tmp.0, mixed_uri);
    fs::create_dir_all(mixed_path.parent().unwrap()).unwrap();
    fs::write(
        &mixed_path,
        "-----BEGIN PGP SIGNED MESSAGE-----\n\nVERSION: 0\n-----BEGIN PGP SIGNATURE-----\n-----END PGP SIGNATURE-----\n",
    )
    .unwrap();
    let mixed_cfg = PortageConfig {
        root: tmp.0.clone(),
        pkgdir: tmp.0.join("empty-pkgdir"),
        binrepos: vec![BinrepoConfig {
            name: "mixed".into(),
            sync_uri: mixed_uri.into(),
            location: None,
            priority: 10,
            verify_signature: Some(true),
            frozen: false,
            ..Default::default()
        }],
        ..Default::default()
    };
    let mixed_idx = load_binpkgs_with_verifier(&mixed_cfg, Some(&MockClearsign)).unwrap();
    let mixed_cpvs: Vec<String> = mixed_idx
        .packages
        .iter()
        .map(|p| p.cpv.to_string())
        .collect();
    assert_eq!(mixed_cpvs, vec!["app-misc/keep-1.0"]);
    assert_eq!(mixed_idx.warnings.len(), 2, "{:?}", mixed_idx.warnings);
}

// ============================================================================
// S-10 & S-11: Strong digest enforcement & GPKG .sig size cap
// ============================================================================

#[test]
fn s10_s11_strong_digest_enforcement_and_gpkg_sig_size_cap() {
    let tmp = TempRoot::new("s10-s11");
    let data = b"payload-bytes";
    let sha1_only = BTreeMap::from([("SHA1".to_owned(), HashAlgo::Sha1.hex_digest(data))]);
    let md5_only = BTreeMap::from([("MD5".to_owned(), HashAlgo::Md5.hex_digest(data))]);
    let strong_plus_bad_md5 = BTreeMap::from([
        ("SHA256".to_owned(), HashAlgo::Sha256.hex_digest(data)),
        ("MD5".to_owned(), "00".repeat(16)),
    ]);

    assert!(!has_strong_digest(&sha1_only));
    assert!(has_strong_digest(&strong_plus_bad_md5));

    // Default MultiHasher::verify rejects SHA1-only and MD5-only.
    let mut h1 = MultiHasher::for_digests(&sha1_only);
    h1.update(data);
    assert!(matches!(
        h1.verify(Some(data.len() as u64), &sha1_only),
        Err(StoreError::Parse { .. })
    ));
    let mut h2 = MultiHasher::for_digests(&md5_only);
    h2.update(data);
    assert!(matches!(
        h2.verify(Some(data.len() as u64), &md5_only),
        Err(StoreError::Parse { .. })
    ));

    // Explicit AllowLegacyWeak accepts valid SHA1-only (for legacy binhost Packages).
    let mut h3 = MultiHasher::for_digests(&sha1_only);
    h3.update(data);
    h3.verify_with_policy(
        Some(data.len() as u64),
        &sha1_only,
        DigestPolicy::AllowLegacyWeak,
    )
    .unwrap();

    // Strong digest present + mismatched MD5 still catches the MD5 mismatch.
    let mut h4 = MultiHasher::for_digests(&strong_plus_bad_md5);
    h4.update(data);
    assert!(matches!(
        h4.verify(Some(data.len() as u64), &strong_plus_bad_md5),
        Err(StoreError::Mismatch { ref field, .. }) if field == "MD5"
    ));

    // verify_file enforces StrongRequired; verify_file_with_policy allows legacy opt-in.
    let p = tmp.write("dist.bin", "payload-bytes");
    assert!(matches!(
        verify_file(&p, Some(data.len() as u64), &sha1_only),
        Err(StoreError::Parse { .. })
    ));
    verify_file_with_policy(
        &p,
        Some(data.len() as u64),
        &sha1_only,
        DigestPolicy::AllowLegacyWeak,
    )
    .unwrap();

    // GPKG Manifest containing ONLY SHA1/MD5 is rejected by verify_gpkg.
    let verifier = pgp_kbx_verifier();
    let weak_manifest = format!(
        "DATA gpkg-1 0 SHA1 {}\nDATA image.tar {} MD5 {}\n",
        HashAlgo::Sha1.hex_digest(b""),
        data.len(),
        HashAlgo::Md5.hex_digest(data),
    );
    let weak_gpkg = tmp.0.join("weak.gpkg.tar");
    fs::write(
        &weak_gpkg,
        build_ustar(&[
            ("p/gpkg-1", b""),
            ("p/image.tar", data),
            ("p/Manifest", weak_manifest.as_bytes()),
        ]),
    )
    .unwrap();
    assert!(matches!(
        verify_gpkg(&weak_gpkg, &verifier),
        Err(StoreError::Parse { .. })
    ));

    // S-11: GPKG with a >64 KiB detached `.sig` member fails closed before signature parse.
    let big_sig = vec![b'A'; (MAX_SIGNATURE_BYTES as usize) + 1];
    let manifest_body = format!(
        "DATA gpkg-1 0 SHA256 {}\nDATA image.tar 3 SHA256 {}\nDATA image.tar.sig {} SHA256 {}\n",
        HashAlgo::Sha256.hex_digest(b""),
        HashAlgo::Sha256.hex_digest(b"img"),
        big_sig.len(),
        HashAlgo::Sha256.hex_digest(&big_sig),
    );
    struct AcceptManifestOnly;
    impl mortis_store::signature::SignatureVerifier for AcceptManifestOnly {
        fn verify_detached(&self, _: &mut dyn std::io::Read, _: &[u8]) -> Result<(), StoreError> {
            panic!("oversized .sig must be rejected before verify_detached");
        }
        fn verify_cleartext(&self, msg: &[u8]) -> Result<Vec<u8>, StoreError> {
            Ok(msg.to_vec())
        }
    }
    let big_sig_gpkg = tmp.0.join("bigsig.gpkg.tar");
    fs::write(
        &big_sig_gpkg,
        build_ustar(&[
            ("p/gpkg-1", b""),
            ("p/image.tar", b"img"),
            ("p/image.tar.sig", &big_sig),
            ("p/Manifest", manifest_body.as_bytes()),
        ]),
    )
    .unwrap();
    let err = verify_gpkg(&big_sig_gpkg, &AcceptManifestOnly).unwrap_err();
    assert!(
        matches!(err, StoreError::Parse { ref reason, .. } if reason.contains("size limit")),
        "expected size limit error, got {err:?}"
    );
}

// ============================================================================
// S-12: Linear Manifest parsing + size caps on Manifest, Packages, hooks
// ============================================================================

#[test]
fn s12_manifest_hashmap_merge_and_file_size_caps() {
    let tmp = TempRoot::new("s12-caps");

    // 1. Many unique + repeated Manifest entries merge in first-seen order.
    let mut text = String::new();
    for i in 0..5000u32 {
        text.push_str(&format!("DIST file-{i}.tar.xz {i} SHA256 {:064x}\n", i));
    }
    text.push_str("DIST file-0.tar.xz 999 BLAKE2B deadbeef\n");
    let entries = parse_manifest(&text);
    assert_eq!(entries.len(), 5000);
    assert_eq!(entries[0].filename, "file-0.tar.xz");
    assert_eq!(entries[0].size, 999);
    assert_eq!(entries[0].digests["BLAKE2B"], "deadbeef");
    assert!(entries[0].digests.contains_key("SHA256"));

    // 2. Sparse oversized Manifest, Packages, and hook manifest files hit hard caps.
    let big_manifest = tmp.0.join("Manifest");
    let f = fs::File::create(&big_manifest).unwrap();
    f.set_len(MAX_MANIFEST_FILE_BYTES + 1).unwrap();
    assert!(matches!(
        load_manifest(&big_manifest),
        Err(StoreError::Parse { ref reason, .. }) if reason.contains("size limit")
    ));

    let big_packages = tmp.0.join("Packages");
    let f = fs::File::create(&big_packages).unwrap();
    f.set_len(MAX_PACKAGES_BYTES + 1).unwrap();
    assert!(matches!(
        load_packages_file_verified(&big_packages, None, false, false),
        Err(StoreError::Parse { ref reason, .. }) if reason.contains("size limit")
    ));

    let hook_dir = tmp.0.join("etc/mortis/hooks.d");
    fs::create_dir_all(&hook_dir).unwrap();
    let big_hook = hook_dir.join("00-huge.conf");
    let f = fs::File::create(&big_hook).unwrap();
    f.set_len(MAX_HOOK_MANIFEST_BYTES + 1).unwrap();
    let err = discover_hooks(&tmp.0, true).unwrap_err();
    assert!(
        matches!(err, HookLoadError::ManifestSchema { ref reason, .. } if reason.contains("size limit")),
        "expected hook size limit error, got {err:?}"
    );
}
