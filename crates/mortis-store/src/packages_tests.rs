use std::path::Component;

use super::*;
use crate::config::BinrepoConfig;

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

#[test]
fn load_binpkgs_reads_local_pkgdir_edb_binhost_and_location_fallback() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("mortis-binpkgs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let pkgdir = dir.join("pkgdir");
    let binhost_dir = dir.join("binhost/fallback");
    let edb_cache = edb_binhost_packages_path(&dir, "https://User@Bin.Example:8443/amd64/v3");
    assert_eq!(
        edb_cache,
        dir.join("var/cache/edb/binhost/bin.example/amd64/v3/Packages")
    );
    fs::create_dir_all(&pkgdir).unwrap();
    fs::create_dir_all(&binhost_dir).unwrap();
    fs::create_dir_all(edb_cache.parent().unwrap()).unwrap();

    fs::write(
        pkgdir.join("Packages"),
        "VERSION: 0\nCHOST: x86_64-pc-linux-gnu\n\nCPV: app-misc/local-1.0\nSLOT: 0\nEAPI: 8\nBUILD_ID: 2\nSIZE: 100\nSHA1: aa\nUSE: ssl\nIDEPEND: app-misc/tool\n",
    )
    .unwrap();
    // Cached in Portage's var/cache/edb/binhost (even when location is None, i.e. PORTAGE_BINHOST).
    fs::write(&edb_cache, PLAIN).unwrap();
    // Fallback to <location>/Packages when edb/binhost entry is absent.
    fs::write(
        binhost_dir.join("Packages"),
        "VERSION: 0\n\nCPV: app-misc/fallback-1.0\nSLOT: 0\nCHOST: x86_64-pc-linux-musl\nSIZE: 50\nSHA1: bb\n",
    )
    .unwrap();

    let cfg = PortageConfig {
        root: dir.clone(),
        pkgdir,
        binrepos: vec![
            BinrepoConfig {
                name: "legacy-binhost".into(),
                sync_uri: "https://User@Bin.Example:8443/amd64/v3".into(),
                location: None,
                priority: 10,
                verify_signature: None,
                frozen: false,
                ..Default::default()
            },
            BinrepoConfig {
                name: "fallback".into(),
                sync_uri: "https://fallback.example/x".into(),
                location: Some(binhost_dir),
                priority: 5,
                verify_signature: Some(false),
                frozen: false,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let idx = load_binpkgs(&cfg).unwrap();
    assert_eq!(idx.len(), 5);
    let local: Vec<_> = idx.get(&"app-misc/local".parse().unwrap()).collect();
    assert_eq!(local.len(), 1);
    assert!(!local[0].is_remote);
    assert!(!local[0].cross_origin_uri);
    assert_eq!(local[0].verify_signature, None);
    assert_eq!(local[0].chost.as_deref(), Some("x86_64-pc-linux-gnu"));
    assert_eq!(local[0].build_id, Some(2));
    assert_eq!(local[0].idepend, "app-misc/tool");
    assert!(local[0].use_enabled.contains("ssl"));

    let remote: Vec<_> = idx.get(&"dev-libs/openssl".parse().unwrap()).collect();
    assert_eq!(remote.len(), 1);
    assert!(remote[0].is_remote);
    assert!(
        remote[0].cross_origin_uri,
        "URI https://binhost.example/amd64 differs in host/port from sync-uri"
    );
    assert_eq!(remote[0].verify_signature, None);
    assert_eq!(remote[0].chost.as_deref(), Some("x86_64-pc-linux-gnu"));
    assert_eq!(remote[0].binhost.as_deref(), Some("legacy-binhost"));
    assert_eq!(
        remote[0].base_uri.as_deref(),
        Some("https://binhost.example/amd64")
    );
    assert_eq!(remote[0].mtime, Some(1700000100));

    let fb: Vec<_> = idx.get(&"app-misc/fallback".parse().unwrap()).collect();
    assert_eq!(fb.len(), 1);
    assert!(!fb[0].cross_origin_uri);
    assert_eq!(fb[0].verify_signature, Some(false));
    assert_eq!(fb[0].chost.as_deref(), Some("x86_64-pc-linux-musl"));
    assert_eq!(
        fb[0].base_uri.as_deref(),
        Some("https://fallback.example/x")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sec14_edb_binhost_packages_path_sanitizes_traversal_and_control_chars() {
    let root = Path::new("/tmp/mortis-eroot");
    let base = root.join("var/cache/edb/binhost");

    for malicious in [
        "https://binhost.example/../../etc/passwd",
        "https://binhost.example/a/../../../etc/shadow",
        "https://../etc/passwd",
        "../../etc/passwd",
        "https://binhost.example/./a//b/..\\..\\etc/cron.d",
        "https://binhost.example/good/bad\0seg/ctrl\nseg/ok",
    ] {
        let p = edb_binhost_packages_path(root, malicious);
        assert!(
            p.starts_with(&base),
            "{malicious:?} -> {} must stay under {}",
            p.display(),
            base.display()
        );
        let rel = p.strip_prefix(&base).unwrap();
        assert_eq!(p.file_name().and_then(|s| s.to_str()), Some("Packages"));
        for comp in rel.components() {
            match comp {
                Component::Normal(os) => {
                    let s = os.to_string_lossy();
                    assert!(
                        !s.bytes().any(|b| b < 0x20 || b == 0x7f),
                        "control byte leaked in {s:?}"
                    );
                }
                other => panic!("disallowed path component {other:?} in {}", p.display()),
            }
        }
    }
}

#[test]
fn sec7_validate_remote_packages_uri_blocks_downgrade_non_http_and_flags_cross_origin() {
    // Reject HTTPS -> HTTP downgrade.
    let err = validate_remote_packages_uri(
        "http://binhost.example/amd64",
        Some("https://binhost.example/amd64"),
    )
    .unwrap_err();
    assert!(err.to_string().contains("downgrade"), "{err}");

    // Reject non-http(s) schemes and malformed URIs.
    for bad in [
        "file:///etc/passwd",
        "ftp://mirror.example/amd64",
        "javascript:alert(1)",
        "ssh://binhost.example/amd64",
        "https:///no-host",
        "https://binhost.example/a\nb",
        "not-a-uri",
    ] {
        assert!(
            validate_remote_packages_uri(bad, Some("https://binhost.example/amd64")).is_err(),
            "{bad:?} must be rejected"
        );
    }

    // Same-origin (including normalized default port & case) -> cross_origin = false.
    let (u1, co1) = validate_remote_packages_uri(
        "https://BINHOST.EXAMPLE:443/sub/dir/",
        Some("https://binhost.example/amd64"),
    )
    .unwrap();
    assert_eq!(u1, "https://BINHOST.EXAMPLE:443/sub/dir");
    assert!(!co1);

    // Different host -> allowed (HTTPS -> HTTPS) with cross_origin = true.
    let (u2, co2) = validate_remote_packages_uri(
        "https://cdn.other.example/amd64/",
        Some("https://binhost.example/amd64"),
    )
    .unwrap();
    assert_eq!(u2, "https://cdn.other.example/amd64");
    assert!(co2);

    // Different port -> cross_origin = true.
    let (_, co3) = validate_remote_packages_uri(
        "https://binhost.example:8443/amd64",
        Some("https://binhost.example/amd64"),
    )
    .unwrap();
    assert!(co3);

    // HTTP -> HTTPS upgrade -> allowed with cross_origin = true.
    let (_, co4) = validate_remote_packages_uri(
        "https://binhost.example/amd64",
        Some("http://binhost.example/amd64"),
    )
    .unwrap();
    assert!(co4);

    // End-to-end load_binpkgs rejects an HTTPS binhost whose cached Packages downgrades URI to http://.
    let dir = std::env::temp_dir().join(format!("mortis-sec7-uri-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cache = edb_binhost_packages_path(&dir, "https://trusted.example/amd64");
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    std::fs::write(
        &cache,
        "VERSION: 0\nURI: http://evil.example/amd64\n\nCPV: app-misc/foo-1.0\nSLOT: 0\nSIZE: 10\nSHA512: aa\n",
    )
    .unwrap();
    let cfg = PortageConfig {
        root: dir.clone(),
        pkgdir: dir.join("pkgdir"),
        binrepos: vec![BinrepoConfig {
            name: "trusted".into(),
            sync_uri: "https://trusted.example/amd64".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let idx = load_binpkgs(&cfg).unwrap();
    assert!(
        idx.is_empty(),
        "HTTPS->HTTP URI downgrade index must be rejected"
    );
    assert!(
        idx.warnings.iter().any(|w| w.contains("downgrade")),
        "expected downgrade warning, got {:?}",
        idx.warnings
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn par2_load_binpkgs_filters_per_binrepo_exclude_and_include() {
    let dir = std::env::temp_dir().join(format!("mortis-par2-filter-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cache = edb_binhost_packages_path(&dir, "https://bin.example/amd64");
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    std::fs::write(
        &cache,
        concat!(
            "VERSION: 0\n\n",
            "CPV: sys-kernel/gentoo-kernel-6.12.0\nSLOT: 6.12\nSIZE: 10\nSHA512: aa\n\n",
            "CPV: dev-libs/foo-1.0\nSLOT: 0\nSIZE: 10\nSHA512: bb\n\n",
            "CPV: app-misc/bar-1.0\nSLOT: 0\nSIZE: 10\nSHA512: cc\n",
        ),
    )
    .unwrap();

    // Exclude sys-kernel/* and include dev-libs/* + app-misc/bar (with overlap on app-misc/bar cancelling).
    let cfg = PortageConfig {
        root: dir.clone(),
        pkgdir: dir.join("pkgdir"),
        binrepos: vec![BinrepoConfig {
            name: "main".into(),
            sync_uri: "https://bin.example/amd64".into(),
            getbinpkg_exclude: vec!["sys-kernel/*".into(), "app-misc/bar".into()],
            getbinpkg_include: vec!["dev-libs/*".into(), "app-misc/bar".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let idx = load_binpkgs(&cfg).unwrap();
    let cpvs: Vec<String> = idx.packages.iter().map(|p| p.cpv.to_string()).collect();
    assert_eq!(
        cpvs,
        vec!["dev-libs/foo-1.0"],
        "overlap cancels app-misc/bar from both lists, leaving include=[dev-libs/*]"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mortis-pkg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build_xpak_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut index = Vec::new();
    let mut data = Vec::new();
    for &(name, val) in entries {
        let off = data.len() as u32;
        data.extend_from_slice(val);
        index.extend_from_slice(&(name.len() as u32).to_be_bytes());
        index.extend_from_slice(name.as_bytes());
        index.extend_from_slice(&off.to_be_bytes());
        index.extend_from_slice(&(val.len() as u32).to_be_bytes());
    }
    let mut seg = Vec::new();
    seg.extend_from_slice(b"XPAKPACK");
    seg.extend_from_slice(&(index.len() as u32).to_be_bytes());
    seg.extend_from_slice(&(data.len() as u32).to_be_bytes());
    seg.extend_from_slice(&index);
    seg.extend_from_slice(&data);
    seg.extend_from_slice(b"XPAKSTOP");
    let mut out = b"fake-tarball-payload".to_vec();
    let infosize = seg.len() as u32;
    out.extend_from_slice(&seg);
    out.extend_from_slice(&infosize.to_be_bytes());
    out.extend_from_slice(b"STOP");
    out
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

fn build_unsigned_gpkg(prefix: &str, meta_entries: &[(&str, &[u8])]) -> Vec<u8> {
    let inner_entries: Vec<(String, &[u8])> = meta_entries
        .iter()
        .map(|&(k, v)| (format!("metadata/{k}"), v))
        .collect();
    let refs: Vec<(&str, &[u8])> = inner_entries
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let meta_tar = build_ustar(&refs);
    let gpkg1_name = format!("{prefix}/gpkg-1");
    let meta_name = format!("{prefix}/metadata.tar");
    let img_name = format!("{prefix}/image.tar");
    build_ustar(&[
        (gpkg1_name.as_str(), b""),
        (meta_name.as_str(), meta_tar.as_slice()),
        (img_name.as_str(), b"img"),
    ])
}

#[test]
fn h1_unsigned_remote_packages_allowed_under_verify_signature_and_gpkg_only_enforced() {
    let tmp = TestDir::new("h1-unsigned");
    let uri = "https://gentoobinhost.example/amd64";
    let cache = edb_binhost_packages_path(&tmp.0, uri);
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    std::fs::write(
        &cache,
        concat!(
            "VERSION: 0\nTIMESTAMP: 1700000000\n\n",
            "CPV: app-misc/good-1.0\nPATH: app-misc/good/good-1.0-1.gpkg.tar\nSIZE: 10\nSHA512: aa\n\n",
            "CPV: app-misc/old-tbz2-1.0\nPATH: app-misc/old-tbz2-1.0.tbz2\nSIZE: 10\nSHA512: bb\n\n",
            "CPV: app-misc/legacy-nopath-1.0\nBINPKG_FORMAT: gpkg\nSIZE: 10\nSHA512: cc\n",
        ),
    )
    .unwrap();

    // Default Portage config: verify-signature = true + no GPG keyring loaded.
    let mut cfg = PortageConfig {
        root: tmp.0.clone(),
        pkgdir: tmp.0.join("empty-pkgdir"),
        vars: BTreeMap::from([("BINPKG_FORMAT".into(), "gpkg".into())]),
        binrepos: vec![BinrepoConfig {
            name: "gentoobinhost".into(),
            sync_uri: uri.into(),
            verify_signature: Some(true),
            ..Default::default()
        }],
        ..Default::default()
    };

    let idx = load_binpkgs_with_verifier(&cfg, None).unwrap();
    let cpvs: Vec<String> = idx.packages.iter().map(|p| p.cpv.to_string()).collect();
    assert_eq!(cpvs, vec!["app-misc/good-1.0"]);
    assert_eq!(
        idx.warnings.len(),
        2,
        "both .tbz2 and PATH-less legacy skipped"
    );

    // FEATURES="binpkg-ignore-signature" does NOT disable gpkg_only when
    // binrepo.verify_signature == Some(true) (`bintree.py:1396`).
    cfg.features.insert("binpkg-ignore-signature".into());
    let idx_ign = load_binpkgs_with_verifier(&cfg, None).unwrap();
    assert_eq!(
        idx_ign
            .packages
            .iter()
            .map(|p| p.cpv.to_string())
            .collect::<Vec<_>>(),
        vec!["app-misc/good-1.0"]
    );
}

#[test]
fn h7_user_patches_parsing_and_lazy_digest_matches_portage() {
    let tmp = TestDir::new("h7-patches");
    // 1. Absent patches dir -> zero-cost empty cache.
    let mut empty_cache = UserPatchCache::new(&tmp.0);
    assert!(empty_cache.is_empty());
    let foo1: Cpv = "dev-libs/foo-1.0".parse().unwrap();
    assert_eq!(empty_cache.digest(&foo1, "0"), "");

    // 2. Populate patches exercising cat/pn, cat/pf, cat/pn:slot, NullPatch override,
    //    non-patch files, and subdirectory named *.patch.
    tmp.write("etc/portage/patches/dev-libs/foo/a.patch", b"patchA");
    tmp.write("etc/portage/patches/dev-libs/foo/b.diff", b"patchB");
    tmp.write("etc/portage/patches/dev-libs/foo/ignored.txt", b"nope");
    std::fs::create_dir_all(tmp.0.join("etc/portage/patches/dev-libs/foo/dir.patch")).unwrap();
    tmp.write("etc/portage/patches/dev-libs/foo-1.0/b.diff", b"");
    tmp.write("etc/portage/patches/dev-libs/foo:2/c.patch", b"patchC");
    tmp.write(
        "etc/portage/patches/dev-libs/foo-1.0-r1/r1.patch",
        b"patchB",
    );

    let mut cache = UserPatchCache::new(&tmp.0);
    assert!(!cache.is_empty());
    // Unpatched category returns "" without touching filesystem.
    let bar: Cpv = "app-misc/bar-1.0".parse().unwrap();
    assert_eq!(cache.digest(&bar, "0"), "");

    // foo-1.0: b.diff overridden with empty file -> only a.patch ("patchA") hashed!
    // Matches exact host Portage 3.0.83 UserPatches digest for b"patchA".
    assert_eq!(
        cache.digest(&foo1, "0"),
        "10a5ad374b6ce9fa4f1fd8fc26a379e2e3e5519d8d85c857eba0a8b699405805"
    );
    // foo-2.0 with slot "2/20" uses main slot "2" -> a.patch, b.diff, c.patch sorted by basename.
    let foo2: Cpv = "dev-libs/foo-2.0".parse().unwrap();
    let expected_combined = format!(
        "{}{}{}",
        HashAlgo::Sha256.hex_digest(b"patchA"),
        HashAlgo::Sha256.hex_digest(b"patchB"),
        HashAlgo::Sha256.hex_digest(b"patchC"),
    );
    assert_eq!(
        cache.digest(&foo2, "2/20"),
        HashAlgo::Sha256.hex_digest(expected_combined.as_bytes())
    );
    assert_eq!(
        user_patch_digest(&tmp.0, &foo1, "0"),
        "10a5ad374b6ce9fa4f1fd8fc26a379e2e3e5519d8d85c857eba0a8b699405805"
    );
    assert!(!cache.patch_files(&foo2, "2/20").is_empty());

    // 3. USER_PATCHES parsed into sparse BinpkgIndex::user_patches.
    tmp.write(
        "pkgdir/Packages",
        concat!(
            "VERSION: 0\n\n",
            "CPV: dev-libs/foo-1.0\nPATH: dev-libs/foo-1.0.gpkg.tar\nUSER_PATCHES: deadbeef\n\n",
            "CPV: dev-libs/bar-1.0\nPATH: dev-libs/bar-1.0.gpkg.tar\n",
        ),
    );
    let cfg = PortageConfig {
        root: tmp.0.clone(),
        pkgdir: tmp.0.join("pkgdir"),
        ..Default::default()
    };
    let idx = load_binpkgs(&cfg).unwrap();
    assert_eq!(idx.user_patches.len(), 1);
    assert_eq!(idx.user_patches(0), "deadbeef");
    assert_eq!(idx.user_patches(1), "");
}

#[test]
fn h10_local_pkgdir_scan_staleness_and_xpak_gpkg_fallback() {
    use std::os::unix::fs::MetadataExt;

    let tmp = TestDir::new("h10-scan");
    let tbz2 = tmp.write(
        "pkgdir/app-misc/xpakpkg-1.0.tbz2",
        build_xpak_archive(&[
            ("CATEGORY", b"app-misc\n"),
            ("PF", b"xpakpkg-1.0\n"),
            ("SLOT", b"0\n"),
            ("EAPI", b"8\n"),
            ("USE", b"ssl\n"),
            ("KEYWORDS", b"amd64\n"),
            ("repository", b"gentoo\n"),
            ("USER_PATCHES", b"abc123\n"),
        ]),
    );
    let xpak_multi = tmp.write(
        "pkgdir/app-misc/multi/multi-2.0-3.xpak",
        build_xpak_archive(&[
            ("CATEGORY", b"app-misc"),
            ("PF", b"multi-2.0"),
            ("BUILD_ID", b"3"),
            ("SLOT", b"2/2"),
            ("EAPI", b"8"),
            ("KEYWORDS", b"amd64"),
        ]),
    );
    let gpkg = tmp.write(
        "pkgdir/dev-libs/gpkgpkg/gpkgpkg-1.5-2.gpkg.tar",
        build_unsigned_gpkg(
            "gpkgpkg-1.5-2",
            &[
                ("CATEGORY", b"dev-libs"),
                ("PF", b"gpkgpkg-1.5"),
                ("BUILD_ID", b"2"),
                ("SLOT", b"0/1"),
                ("EAPI", b"8"),
                ("USE", b"zstd"),
                ("RDEPEND", b"sys-libs/zlib"),
                ("KEYWORDS", b"amd64"),
            ],
        ),
    );
    // Corrupt archive that must be skipped with a warning.
    tmp.write("pkgdir/app-misc/corrupt-1.0.tbz2", b"not-an-xpak");

    // 1. Missing Packages index triggers fallback scan -> discovers all 3 valid archives!
    let mut cfg = PortageConfig {
        root: tmp.0.clone(),
        pkgdir: tmp.0.join("pkgdir"),
        ..Default::default()
    };
    let idx = load_binpkgs(&cfg).unwrap();
    let cpvs: BTreeSet<String> = idx.packages.iter().map(|p| p.cpv.to_string()).collect();
    assert_eq!(
        cpvs,
        BTreeSet::from([
            "app-misc/xpakpkg-1.0".into(),
            "app-misc/multi-2.0".into(),
            "dev-libs/gpkgpkg-1.5".into(),
        ])
    );
    let xp_idx = idx
        .packages
        .iter()
        .position(|p| p.cpv.to_string() == "app-misc/xpakpkg-1.0")
        .unwrap();
    assert_eq!(idx.user_patches(xp_idx), "abc123");
    assert_eq!(idx.packages[xp_idx].repo, "gentoo");
    let gp = idx
        .get(&"dev-libs/gpkgpkg".parse().unwrap())
        .next()
        .unwrap();
    assert_eq!(gp.build_id, Some(2));
    assert_eq!(gp.rdepend, "sys-libs/zlib");
    assert!(gp.use_enabled.contains("zstd"));

    // 2. Write a Packages index listing ONLY xpakpkg (matching MTIME+SIZE, custom USE)
    //    plus a deleted ghost package.
    let tbz2_meta = std::fs::symlink_metadata(&tbz2).unwrap();
    let _ = (&xpak_multi, &gpkg);
    tmp.write(
        "pkgdir/Packages",
        format!(
            "VERSION: 0\n\n\
             CPV: app-misc/xpakpkg-1.0\nPATH: app-misc/xpakpkg-1.0.tbz2\nSIZE: {}\nMTIME: {}\nUSE: cached_from_index\n\n\
             CPV: app-misc/ghost-9.9\nPATH: app-misc/ghost-9.9.tbz2\nSIZE: 99\nMTIME: 1\n",
            tbz2_meta.len(),
            tbz2_meta.mtime()
        ),
    );
    // Default trusted mode -> trusts Packages fast path (keeps ghost, skips unindexed gpkg/multi).
    cfg.features.insert("pkgdir-index-trusted".into());
    let fast = load_binpkgs(&cfg).unwrap();
    assert_eq!(fast.len(), 2);
    assert!(
        fast.get(&"app-misc/ghost".parse().unwrap())
            .next()
            .is_some()
    );
    assert!(
        fast.get(&"dev-libs/gpkgpkg".parse().unwrap())
            .next()
            .is_none()
    );

    // -pkgdir-index-trusted -> drops ghost, reuses matching xpakpkg stanza WITHOUT re-reading,
    // and scans unindexed multi & gpkg!
    cfg.features.clear();
    cfg.make_globals
        .insert("FEATURES".into(), "pkgdir-index-trusted".into());
    let rescanned = load_binpkgs(&cfg).unwrap();
    assert!(
        rescanned
            .get(&"app-misc/ghost".parse().unwrap())
            .next()
            .is_none()
    );
    let xp_reused = rescanned
        .get(&"app-misc/xpakpkg".parse().unwrap())
        .next()
        .unwrap();
    assert!(
        xp_reused.use_enabled.contains("cached_from_index"),
        "matching MTIME+SIZE must reuse Packages stanza without re-reading archive"
    );
    assert!(
        rescanned
            .get(&"dev-libs/gpkgpkg".parse().unwrap())
            .next()
            .is_some()
    );

    // Unsupported VERSION: 1 in Packages triggers scan fallback even with pkgdir-index-trusted!
    tmp.write(
        "pkgdir/Packages",
        "VERSION: 1\n\nCPV: app-misc/future-1.0\n",
    );
    cfg.features.insert("pkgdir-index-trusted".into());
    let fallback = load_binpkgs(&cfg).unwrap();
    assert!(
        fallback
            .get(&"app-misc/future".parse().unwrap())
            .next()
            .is_none()
    );
    assert_eq!(fallback.len(), 3);

    // binpkg-request-signature skips local XPAK/tbz2 AND unsigned local GPKG, while
    // accepting a valid PGP-signed compressed `.gpkg.tar` (`metadata.tar.xz`).
    const SIGNED_GPKG: &[u8] = include_bytes!("../tests/fixtures/gpkg/signed.gpkg.tar");
    const SIGNER_KEY: &[u8] = include_bytes!("../tests/fixtures/pgp/signer.pub.gpg");
    let signed_tmp = TestDir::new("h10-signed-gpkg");
    signed_tmp.write(
        "pkgdir/app-misc/mortis-test/mortis-test-1.0-1.gpkg.tar",
        SIGNED_GPKG,
    );
    signed_tmp.write(
        "pkgdir/dev-libs/gpkgpkg/gpkgpkg-1.5-2.gpkg.tar",
        build_unsigned_gpkg(
            "gpkgpkg-1.5-2",
            &[("CATEGORY", b"dev-libs"), ("PF", b"gpkgpkg-1.5")],
        ),
    );
    let verifier = PgpVerifier::from_keyblocks(vec![SIGNER_KEY.to_vec()]).unwrap();
    let mut sig_cfg = PortageConfig {
        root: signed_tmp.0.clone(),
        pkgdir: signed_tmp.0.join("pkgdir"),
        ..Default::default()
    };
    sig_cfg.features.insert("binpkg-request-signature".into());
    let sig_idx = load_binpkgs_with_verifier(&sig_cfg, Some(&verifier)).unwrap();
    assert_eq!(
        sig_idx
            .packages
            .iter()
            .map(|p| p.cpv.to_string())
            .collect::<Vec<_>>(),
        vec!["app-misc/mortis-test-1.0"]
    );
}

#[test]
fn m17_m18_m20_and_low_header_propagation_file_uri_dedup_version_and_repo_alias() {
    let tmp = TestDir::new("m17-m20");
    // Local file:// binhost (high prio = 20) and bare-path binhost (low prio = 10).
    let bh_high_dir = tmp.0.join("bh-high");
    let bh_low_dir = tmp.0.join("bh-low");
    tmp.write(
        "bh-high/Packages",
        concat!(
            "VERSION: 0\n",
            "ARCH: amd64\n",
            "IUSE_IMPLICIT: prefix selinux\n",
            "USE_EXPAND: CPU_FLAGS_X86 VIDEO_CARDS\n",
            "USE_EXPAND_IMPLICIT: ARCH ELIBC\n",
            "USE_EXPAND_UNPREFIXED: ARCH\n",
            "USE_EXPAND_VALUES_ARCH: amd64\n",
            "USE_EXPAND_VALUES_VIDEO_CARDS: intel\n",
            "REPO: gentoo\n\n",
            // Identical 5-tuple to bh-low, but USE=from_high -> high prio wins!
            "CPV: app-misc/dup-1.0\nBUILD_ID: 1\nSIZE: 100\nBUILD_TIME: 500\nMTIME: 600\n",
            "PATH: app-misc/dup/dup-1.0-1.gpkg.tar\nUSE: from_high\nrepository: custom-ovl\n\n",
            // Different BUILD_TIME -> NOT deduplicated!
            "CPV: app-misc/distinct-1.0\nBUILD_ID: 1\nSIZE: 100\nBUILD_TIME: 500\nMTIME: 600\n",
            "PATH: app-misc/distinct/distinct-1.0-1.gpkg.tar\nUSE: v1\n",
        ),
    );
    tmp.write(
        "bh-low/Packages",
        concat!(
            "VERSION: 0\n",
            "ARCH: arm64\n",
            "IUSE_IMPLICIT: abi_x86_64 selinux\n",
            "USE_EXPAND_IMPLICIT: ARCH\n",
            "USE_EXPAND_UNPREFIXED: ARCH\n",
            "USE_EXPAND_VALUES_ARCH: arm64\n\n",
            "CPV: app-misc/dup-1.0\nBUILD_ID: 1\nSIZE: 100\nBUILD_TIME: 500\nMTIME: 600\n",
            "PATH: app-misc/dup/dup-1.0-1.gpkg.tar\nUSE: from_low\n\n",
            "CPV: app-misc/distinct-1.0\nBUILD_ID: 1\nSIZE: 100\nBUILD_TIME: 999\nMTIME: 600\n",
            "PATH: app-misc/distinct/distinct-1.0-1.gpkg.tar\nUSE: v2\n",
        ),
    );
    // Unsupported VERSION: 1 remote binhost must be ignored with warning.
    let bad_ver_dir = tmp.0.join("bh-badver");
    tmp.write(
        "bh-badver/Packages",
        "VERSION: 1\n\nCPV: app-misc/future-1.0\nPATH: app-misc/future-1.0.gpkg.tar\n",
    );

    // Intentionally put low prio BEFORE high prio to verify descending priority ordering.
    let cfg = PortageConfig {
        root: tmp.0.clone(),
        pkgdir: tmp.0.join("empty-pkgdir"),
        binrepos: vec![
            BinrepoConfig {
                name: "low".into(),
                sync_uri: bh_low_dir.to_string_lossy().into_owned(),
                priority: 10,
                ..Default::default()
            },
            BinrepoConfig {
                name: "high".into(),
                sync_uri: format!("file://{}", bh_high_dir.display()),
                priority: 20,
                ..Default::default()
            },
            BinrepoConfig {
                name: "badver".into(),
                sync_uri: format!("file://{}", bad_ver_dir.display()),
                priority: 30,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let idx = load_binpkgs(&cfg).unwrap();
    // M20: identical 5-tuple deduplicated to high-priority entry only.
    let dups: Vec<_> = idx.get(&"app-misc/dup".parse().unwrap()).collect();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].binhost.as_deref(), Some("high"));
    assert!(dups[0].use_enabled.contains("from_high"));
    // Low: stanza `repository: custom-ovl` MUST NOT be clobbered by header `REPO: gentoo`.
    assert_eq!(dups[0].repo, "custom-ovl");

    // Different BUILD_TIME keeps both distinct entries.
    let distincts: Vec<_> = idx.get(&"app-misc/distinct".parse().unwrap()).collect();
    assert_eq!(distincts.len(), 2);

    // Low: VERSION: 1 binhost rejected with warning.
    assert!(
        idx.get(&"app-misc/future".parse().unwrap())
            .next()
            .is_none()
    );
    assert!(idx.warnings.iter().any(|w| w.contains("VERSION")));

    // M17: merged header values (first-wins ARCH = amd64, sorted union IUSE_IMPLICIT,
    // USE_EXPAND_VALUES_ARCH merged, non-implicit USE_EXPAND_VALUES_VIDEO_CARDS omitted).
    assert_eq!(
        idx.propagated_header.get("ARCH").map(String::as_str),
        Some("amd64")
    );
    assert_eq!(
        idx.propagated_header
            .get("IUSE_IMPLICIT")
            .map(String::as_str),
        Some("abi_x86_64 prefix selinux")
    );
    assert_eq!(
        idx.propagated_header
            .get("USE_EXPAND_VALUES_ARCH")
            .map(String::as_str),
        Some("amd64 arm64")
    );
    assert!(
        !idx.propagated_header
            .contains_key("USE_EXPAND_VALUES_VIDEO_CARDS")
    );

    // M18: parse_local_binhost_path & validate_remote_packages_uri boundaries.
    assert_eq!(
        parse_local_binhost_path("file:///srv/binhost/"),
        Some(PathBuf::from("/srv/binhost"))
    );
    assert_eq!(
        parse_local_binhost_path("file://localhost/srv/binhost"),
        Some(PathBuf::from("/srv/binhost"))
    );
    assert_eq!(
        parse_local_binhost_path("/srv/binhost/"),
        Some(PathBuf::from("/srv/binhost"))
    );
    assert_eq!(
        parse_local_binhost_path("file://otherhost/srv/binhost"),
        None
    );
    assert_eq!(parse_local_binhost_path("relative/path"), None);
    assert!(
        validate_remote_packages_uri("file:///srv/binhost", Some("file:///srv/binhost")).is_ok()
    );
    assert!(
        validate_remote_packages_uri("file:///srv/binhost", Some("https://bin.example/amd64"))
            .is_err()
    );

    // When `apply_binrepo_filters = false` (solver deferred filtering), a high-prio
    // binrepo that excludes `app-misc/dup` must NOT shadow `low`'s identical 5-tuple.
    let mut defer_cfg = cfg.clone();
    defer_cfg.binrepos[1]
        .getbinpkg_exclude
        .push("app-misc/dup".into());
    let defer_idx = load_binpkgs_with_overrides(&defer_cfg, &BTreeMap::new(), false).unwrap();
    let defer_dups: Vec<_> = defer_idx.get(&"app-misc/dup".parse().unwrap()).collect();
    assert_eq!(
        defer_dups.len(),
        2,
        "excluded high-prio binhost must not claim/drop low-prio identical 5-tuple"
    );
}
