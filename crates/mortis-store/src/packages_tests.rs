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
