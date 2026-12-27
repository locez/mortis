//! End-to-end engine tests: mirrors/layout cache, concurrency cap, redirects,
//! RESTRICT flags, throttling, dry-run, and binpkgs.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use common::{
    EventLog, HttpReply, MockServer, TempDir, dist, fast_opts, manifest, pattern, run_async,
};
use mortis_fetch::http::HttpTransport;
use mortis_fetch::{Engine, EngineOptions, EventSink};
use mortis_kernel::Capabilities;
use mortis_plan::{Binpkg, ItemKind, Outcome, Restrict, SignaturePolicy};
use mortis_store::StoreError;
use mortis_store::digest::HashAlgo;
use mortis_store::lock::LockGuard;
use mortis_store::signature::SignatureVerifier;

#[test]
fn mirror_layout_is_cached_once_and_present_files_are_skipped() {
    run_async(async {
        let a = b"alpha distfile payload".to_vec();
        let b = b"beta distfile payload".to_vec();
        let path_a = format!(
            "/distfiles/{}/a.tar.gz",
            &HashAlgo::Blake2b.hex_digest(b"a.tar.gz")[..2]
        );
        let path_b = format!(
            "/distfiles/{}/b.tar.gz",
            &HashAlgo::Blake2b.hex_digest(b"b.tar.gz")[..2]
        );
        let (pa, pb, da, db) = (path_a.clone(), path_b.clone(), a.clone(), b.clone());
        let srv = MockServer::start(move |req, _| match req.path.as_str() {
            "/distfiles/layout.conf" => {
                HttpReply::ok("[structure]\n0 = filename-hash BLAKE2B 8\n1 = flat\n")
            }
            p if p == pa => HttpReply::ok(da.clone()),
            p if p == pb => HttpReply::ok(db.clone()),
            _ => HttpReply::status(404),
        })
        .await;

        let dir = TempDir::new("mirror-cache");
        let m = manifest(
            &dir,
            vec![srv.base.clone()],
            vec![
                dist("a.tar.gz", &a, vec![], Restrict::default()),
                dist("b.tar.gz", &b, vec![], Restrict::default()),
            ],
            vec![],
        );
        let log = Arc::new(EventLog::default());
        let mut caps = Capabilities::default();
        caps.provide(Arc::clone(&log) as Arc<dyn EventSink>)
            .unwrap();

        let engine = Engine::new(HttpTransport::new(), fast_opts());
        let report = engine.run(&m, &caps).await.unwrap();
        assert!(report.is_success());
        assert_eq!(report.items.len(), 2);
        assert!(report.items.iter().all(|i| i.outcome == Outcome::Fetched));

        let layout_hits = srv
            .requests()
            .iter()
            .filter(|r| r.path == "/distfiles/layout.conf")
            .count();
        assert_eq!(
            layout_hits, 1,
            "layout.conf must be fetched once per mirror"
        );

        for (name, want) in [("a.tar.gz", &a), ("b.tar.gz", &b)] {
            let dest = dir.distdir().join(name);
            assert_eq!(fs::read(&dest).unwrap(), *want);
            assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o664);
            assert!(!dir.distdir().join(format!("{name}.__download__")).exists());
            assert!(!LockGuard::lock_path(&dest).exists());
        }
        let events = log.0.lock().unwrap().clone();
        assert!(events.iter().any(|e| e == "queued:a.tar.gz"));
        assert!(events.iter().any(|e| e == "finished:a.tar.gz:Fetched"));

        // Second run skips verified files with zero HTTP requests.
        let before = srv.requests().len();
        let report2 = engine.run(&m, &Capabilities::default()).await.unwrap();
        assert!(report2.items.iter().all(|i| i.outcome == Outcome::Present));
        assert_eq!(srv.requests().len(), before);
    });
}

#[test]
fn per_host_cap_and_redirect_with_chunked_body() {
    run_async(async {
        let payload = pattern(80_000, 7);
        let body = payload.clone();
        let srv = MockServer::start(move |req, _| match req.path.as_str() {
            "/old/file.tar" => HttpReply::status(302).header("Location", "/real/file.tar"),
            "/real/file.tar" => {
                let mut r = HttpReply::ok(body.clone());
                r.chunked = true;
                r
            }
            p if p.starts_with("/cap/") => {
                HttpReply::ok(body.clone()).delay(Duration::from_millis(40))
            }
            _ => HttpReply::status(404),
        })
        .await;
        let dir = TempDir::new("cap-redirect");
        let mut files = vec![dist(
            "file.tar",
            &payload,
            vec![srv.url("/old/file.tar")],
            Restrict::default(),
        )];
        for i in 0..5 {
            files.push(dist(
                &format!("cap-{i}.bin"),
                &payload,
                vec![srv.url(&format!("/cap/{i}"))],
                Restrict::default(),
            ));
        }
        let m = manifest(&dir, vec![], files, vec![]);
        let opts = EngineOptions {
            jobs: 6,
            per_host: 2,
            retries: 1,
            dry_run: false,
        };
        let report = Engine::new(HttpTransport::new(), opts)
            .run(&m, &Capabilities::default())
            .await
            .unwrap();
        assert!(report.is_success());
        assert_eq!(fs::read(dir.distdir().join("file.tar")).unwrap(), payload);
        assert!(
            srv.max_in_flight() <= 2,
            "per_host cap=2 violated: max {}",
            srv.max_in_flight()
        );
    });
}

#[test]
fn restrict_flags_throttling_and_dry_run_behave_like_portage() {
    run_async(async {
        let a = b"file-a".to_vec();
        let b = b"file-b".to_vec();
        let c = b"file-c".to_vec();
        let (da, db, dc) = (a.clone(), b.clone(), c.clone());
        let hits_429 = Arc::new(AtomicUsize::new(0));
        let h429 = Arc::clone(&hits_429);
        let srv = MockServer::start(move |req, _| match req.path.as_str() {
            "/up/a" => {
                if h429.fetch_add(1, Ordering::SeqCst) == 0 {
                    HttpReply::status(429).header("Retry-After", "0")
                } else {
                    HttpReply::ok(da.clone())
                }
            }
            "/up/b" => HttpReply::ok(db.clone()),
            "/m/distfiles/c" => HttpReply::ok(dc.clone()),
            _ => HttpReply::status(404),
        })
        .await;

        let dir = TempDir::new("restrict-dry");
        fs::write(dir.distdir().join("present.bin"), &c).unwrap();
        fs::write(
            dir.distdir().join("partial.bin.__download__"),
            vec![b'z'; 360 * 1024],
        )
        .unwrap();
        let big = pattern(400 * 1024, 3);
        let m_dry = manifest(
            &dir,
            vec![srv.url("/m")],
            vec![
                dist("present.bin", &c, vec![], Restrict::default()),
                dist(
                    "partial.bin",
                    &big,
                    vec![srv.url("/up/b")],
                    Restrict::default(),
                ),
                dist(
                    "manual.bin",
                    &a,
                    vec![],
                    Restrict {
                        fetch: true,
                        ..Restrict::default()
                    },
                ),
            ],
            vec![],
        );
        let mut dry = fast_opts();
        dry.dry_run = true;
        let rd = Engine::new(HttpTransport::new(), dry)
            .run(&m_dry, &Capabilities::default())
            .await
            .unwrap();
        let by_name = |n: &str| rd.items.iter().find(|i| i.name == n).unwrap();
        assert_eq!(by_name("present.bin").outcome, Outcome::Present);
        assert_eq!(by_name("manual.bin").outcome, Outcome::Restricted);
        assert_eq!(by_name("partial.bin").outcome, Outcome::Planned);
        assert!(
            by_name("partial.bin")
                .message
                .as_deref()
                .unwrap()
                .contains("368640")
        );

        let m = manifest(
            &dir,
            vec![srv.url("/m")],
            vec![
                dist(
                    "manual.bin",
                    &a,
                    vec![],
                    Restrict {
                        fetch: true,
                        ..Restrict::default()
                    },
                ),
                dist(
                    "nomirror.bin",
                    &a,
                    vec![srv.url("/up/a")],
                    Restrict {
                        mirror: true,
                        ..Restrict::default()
                    },
                ),
                dist(
                    "primary.bin",
                    &b,
                    vec![srv.url("/up/b")],
                    Restrict {
                        primaryuri: true,
                        ..Restrict::default()
                    },
                ),
            ],
            vec![],
        );
        let r = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m, &Capabilities::default())
            .await
            .unwrap();
        assert!(!r.is_success(), "missing RESTRICT=fetch is non-success");
        let item = |n: &str| r.items.iter().find(|i| i.name == n).unwrap();
        assert_eq!(item("manual.bin").outcome, Outcome::Restricted);
        assert_eq!(item("nomirror.bin").outcome, Outcome::Fetched);
        assert_eq!(item("primary.bin").outcome, Outcome::Fetched);
        assert!(
            !srv.requests()
                .iter()
                .any(|req| req.path.contains("nomirror.bin") && req.path.starts_with("/m/")),
            "RESTRICT=mirror must skip GENTOO_MIRRORS"
        );
        assert!(
            !srv.requests()
                .iter()
                .any(|req| req.path.contains("primary.bin") && req.path.starts_with("/m/")),
            "RESTRICT=primaryuri tries upstream before mirror"
        );
    });
}

#[test]
fn binpkg_mtime_sha1_and_signature_policy_without_verifier() {
    run_async(async {
        let unsigned = build_gpkg("a-1-1", None);
        let signed = build_gpkg("s-1-1", Some(true));
        let corrupt = b"not a valid gpkg tar archive".to_vec();
        let mut tampered_unsigned = build_gpkg("t-1-1", None);
        // Flip one byte inside `image.tar` payload while matching outer binpkg SHA1:
        // inner GPKG Manifest digest check must still reject it even without a verifier.
        let needle = b"img-data";
        let pos = tampered_unsigned
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        tampered_unsigned[pos] = b'X';

        let (du, ds, dc, dt) = (
            unsigned.clone(),
            signed.clone(),
            corrupt.clone(),
            tampered_unsigned.clone(),
        );
        let srv = MockServer::start(move |req, _| match req.path.as_str() {
            "/a-1-1.gpkg.tar" | "/b-1-1.gpkg.tar" => HttpReply::ok(du.clone()),
            "/s-1-1.gpkg.tar" => HttpReply::ok(ds.clone()),
            "/c-1-1.gpkg.tar" => HttpReply::ok(dc.clone()),
            "/t-1-1.gpkg.tar" => HttpReply::ok(dt.clone()),
            _ => HttpReply::status(404),
        })
        .await;

        let mk = |cpv: &str, url: &str, path: &str, bytes: &[u8], sig: SignaturePolicy| Binpkg {
            cpv: cpv.into(),
            build_id: Some(1),
            binhost: "main".into(),
            uris: vec![srv.url(url)],
            path: PathBuf::from(path),
            size: Some(bytes.len() as u64),
            digests: BTreeMap::from([("SHA1".into(), HashAlgo::Sha1.hex_digest(bytes))]),
            signature: sig,
            mtime: Some(1_700_000_123),
        };

        let dir = TempDir::new("binpkg");
        // Pre-seed a signed gpkg on disk to verify Present + IfPresent + no verifier fails closed.
        let pre_signed = dir.pkgdir().join("dev-libs/pre/pre-1-1.gpkg.tar");
        fs::create_dir_all(pre_signed.parent().unwrap()).unwrap();
        fs::write(&pre_signed, &signed).unwrap();

        let m = manifest(
            &dir,
            vec![],
            vec![],
            vec![
                mk(
                    "dev-libs/a-1",
                    "/a-1-1.gpkg.tar",
                    "dev-libs/a/a-1-1.gpkg.tar",
                    &unsigned,
                    SignaturePolicy::IfPresent,
                ),
                mk(
                    "dev-libs/b-1",
                    "/b-1-1.gpkg.tar",
                    "dev-libs/b/b-1-1.gpkg.tar",
                    &unsigned,
                    SignaturePolicy::Required,
                ),
                mk(
                    "dev-libs/signed-1",
                    "/s-1-1.gpkg.tar",
                    "dev-libs/s/s-1-1.gpkg.tar",
                    &signed,
                    SignaturePolicy::IfPresent,
                ),
                mk(
                    "dev-libs/corrupt-1",
                    "/c-1-1.gpkg.tar",
                    "dev-libs/c/c-1-1.gpkg.tar",
                    &corrupt,
                    SignaturePolicy::IfPresent,
                ),
                mk(
                    "dev-libs/tampered-1",
                    "/t-1-1.gpkg.tar",
                    "dev-libs/t/t-1-1.gpkg.tar",
                    &tampered_unsigned,
                    SignaturePolicy::IfPresent,
                ),
                mk(
                    "dev-libs/pre-signed-1",
                    "/s-1-1.gpkg.tar",
                    "dev-libs/pre/pre-1-1.gpkg.tar",
                    &signed,
                    SignaturePolicy::IfPresent,
                ),
            ],
        );
        let engine = Engine::new(HttpTransport::new(), fast_opts());
        let r = engine.run(&m, &Capabilities::default()).await.unwrap();
        let item = |name: &str| r.items.iter().find(|i| i.name == name).unwrap();
        let a = item("dev-libs/a-1");
        let b = item("dev-libs/b-1");
        let s = item("dev-libs/signed-1");
        let c = item("dev-libs/corrupt-1");
        let t = item("dev-libs/tampered-1");
        let pre = item("dev-libs/pre-signed-1");

        assert_eq!(a.kind, ItemKind::Binpkg);
        assert_eq!(a.outcome, Outcome::Fetched);
        assert_eq!(fs::metadata(&a.path).unwrap().mtime(), 1_700_000_123);
        assert!(!PathBuf::from(format!("{}.partial", a.path.display())).exists());
        assert_eq!(b.outcome, Outcome::Invalid);
        assert!(!b.path.exists());
        // P0 fail-closed: signed gpkg under IfPresent with verifier=None MUST be rejected.
        assert_eq!(s.outcome, Outcome::Invalid);
        assert!(!s.path.exists());
        assert!(
            s.message
                .as_deref()
                .unwrap_or("")
                .contains("no trusted OpenPGP keyring"),
            "{:?}",
            s.message
        );
        // Corrupt/non-tar gpkg fails closed; tampered unsigned gpkg fails inner Manifest check.
        assert_eq!(c.outcome, Outcome::Invalid);
        assert!(!c.path.exists());
        assert_eq!(t.outcome, Outcome::Invalid);
        assert!(!t.path.exists());
        assert_eq!(pre.outcome, Outcome::Invalid);

        // Dry-run on pre-existing signed gpkg without verifier also reports Invalid.
        let mut dry = fast_opts();
        dry.dry_run = true;
        let m_pre = manifest(&dir, vec![], vec![], vec![m.binpkgs[5].clone()]);
        let r_dry = Engine::new(HttpTransport::new(), dry)
            .run(&m_pre, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r_dry.items[0].outcome, Outcome::Invalid);

        // Present unsigned binpkg with wrong mtime gets repaired without re-downloading.
        let file = fs::OpenOptions::new().write(true).open(&a.path).unwrap();
        file.set_times(
            fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000)),
        )
        .unwrap();
        drop(file);
        let before = srv.requests().len();
        let m_only_a = manifest(&dir, vec![], vec![], vec![m.binpkgs[0].clone()]);
        let r2 = engine
            .run(&m_only_a, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r2.items[0].outcome, Outcome::Present);
        assert_eq!(srv.requests().len(), before);
        assert_eq!(fs::metadata(&a.path).unwrap().mtime(), 1_700_000_123);
    });
}

/// Deterministic mock verifier: accepts `GOODSIG:<len>` detached sigs and
/// cleartext messages tagged with `GOODSIG` in the signature footer.
struct MockVerifier;

impl SignatureVerifier for MockVerifier {
    fn verify_detached(&self, data: &mut dyn Read, signature: &[u8]) -> Result<(), StoreError> {
        let mut buf = Vec::new();
        data.read_to_end(&mut buf).unwrap();
        if signature == format!("GOODSIG:{}", buf.len()).as_bytes() {
            Ok(())
        } else {
            Err(StoreError::Signature("bad detached sig".into()))
        }
    }

    fn verify_cleartext(&self, message: &[u8]) -> Result<Vec<u8>, StoreError> {
        let text = std::str::from_utf8(message).unwrap();
        let (_, rest) = text
            .split_once("\n\n")
            .ok_or_else(|| StoreError::Signature("bad cleartext".into()))?;
        let (body, sig) = rest
            .split_once("-----BEGIN PGP SIGNATURE-----\n")
            .ok_or_else(|| StoreError::Signature("missing sig".into()))?;
        if sig.contains("GOODSIG") {
            Ok(body.as_bytes().to_vec())
        } else {
            Err(StoreError::Signature("bad manifest sig".into()))
        }
    }
}

/// Packs `members` into a minimal ustar archive under `prefix/` with a
/// `Manifest` (optionally signed with `GOODSIG` or `BADSIG`).
fn pack_gpkg_tar(
    prefix: &str,
    mut members: Vec<(String, Vec<u8>)>,
    signed: Option<bool>,
) -> Vec<u8> {
    let mut manifest = String::new();
    for (name, bytes) in &members {
        let b2 = HashAlgo::Blake2b.hex_digest(bytes);
        let s5 = HashAlgo::Sha512.hex_digest(bytes);
        manifest.push_str(&format!(
            "DATA {name} {} BLAKE2B {b2} SHA512 {s5}\n",
            bytes.len()
        ));
    }
    let manifest_bytes = match signed {
        Some(good) => {
            let tag = if good { "GOODSIG" } else { "BADSIG" };
            format!(
                "-----BEGIN PGP SIGNED MESSAGE-----\n\n{manifest}-----BEGIN PGP SIGNATURE-----\n{tag}\n-----END PGP SIGNATURE-----\n"
            )
            .into_bytes()
        }
        None => manifest.into_bytes(),
    };
    members.push(("Manifest".into(), manifest_bytes));

    let mut tar = Vec::new();
    for (name, data) in members {
        let mut hdr = [0u8; 512];
        let full = format!("{prefix}/{name}");
        hdr[..full.len()].copy_from_slice(full.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..265].copy_from_slice(b"ustar\x0000");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(&data);
        let pad = (512 - (data.len() % 512)) % 512;
        tar.resize(tar.len() + pad, 0);
    }
    tar.resize(tar.len() + 1024, 0);
    tar
}

/// Builds a minimal valid Portage gpkg-1 outer ustar archive.
fn build_gpkg(prefix: &str, signed: Option<bool>) -> Vec<u8> {
    let mut members: Vec<(String, Vec<u8>)> = vec![
        ("gpkg-1".into(), Vec::new()),
        ("metadata.tar".into(), b"meta".to_vec()),
        ("image.tar".into(), b"img-data".to_vec()),
    ];
    if let Some(good) = signed {
        let tag = if good { "GOODSIG" } else { "BADSIG" };
        for (name, len) in [("metadata.tar", 4usize), ("image.tar", 8)] {
            members.push((format!("{name}.sig"), format!("{tag}:{len}").into_bytes()));
        }
    }
    pack_gpkg_tar(prefix, members, signed)
}

#[test]
fn binpkg_gpkg_signature_policies_with_verifier() {
    run_async(async {
        let good = build_gpkg("a-1-1", Some(true));
        let bad = build_gpkg("b-1-1", Some(false));
        let unsigned = build_gpkg("c-1-1", None);
        let tbz2 = b"legacy-tbz2".to_vec();
        let (dg, db, du, dt) = (good.clone(), bad.clone(), unsigned.clone(), tbz2.clone());
        let srv = MockServer::start(move |req, _| match req.path.as_str() {
            "/good" => HttpReply::ok(dg.clone()),
            "/bad" => HttpReply::ok(db.clone()),
            "/unsigned" => HttpReply::ok(du.clone()),
            "/tbz2" => HttpReply::ok(dt.clone()),
            _ => HttpReply::status(404),
        })
        .await;

        let mk = |cpv: &str, url: &str, path: &str, bytes: &[u8], sig: SignaturePolicy| Binpkg {
            cpv: cpv.into(),
            build_id: Some(1),
            binhost: "main".into(),
            uris: vec![srv.url(url)],
            path: PathBuf::from(path),
            size: Some(bytes.len() as u64),
            digests: BTreeMap::from([("SHA1".into(), HashAlgo::Sha1.hex_digest(bytes))]),
            signature: sig,
            mtime: None,
        };
        let dir = TempDir::new("gpkg-sig");
        // Pre-seed an unsigned gpkg to verify `Present` + `Required` also fails as Invalid.
        let pre = dir.pkgdir().join("x/pre/pre-1-1.gpkg.tar");
        fs::create_dir_all(pre.parent().unwrap()).unwrap();
        fs::write(&pre, &unsigned).unwrap();

        let m = manifest(
            &dir,
            vec![],
            vec![],
            vec![
                mk(
                    "x/req-good-1",
                    "/good",
                    "x/a/a-1-1.gpkg.tar",
                    &good,
                    SignaturePolicy::Required,
                ),
                mk(
                    "x/req-bad-1",
                    "/bad",
                    "x/b/b-1-1.gpkg.tar",
                    &bad,
                    SignaturePolicy::Required,
                ),
                mk(
                    "x/req-uns-1",
                    "/unsigned",
                    "x/c/c-1-1.gpkg.tar",
                    &unsigned,
                    SignaturePolicy::Required,
                ),
                mk(
                    "x/req-tbz-1",
                    "/tbz2",
                    "x/d/d-1.tbz2",
                    &tbz2,
                    SignaturePolicy::Required,
                ),
                mk(
                    "x/ifp-good-1",
                    "/good",
                    "x/e/e-1-1.gpkg.tar",
                    &good,
                    SignaturePolicy::IfPresent,
                ),
                mk(
                    "x/ifp-uns-1",
                    "/unsigned",
                    "x/f/f-1-1.gpkg.tar",
                    &unsigned,
                    SignaturePolicy::IfPresent,
                ),
                mk(
                    "x/ifp-bad-1",
                    "/bad",
                    "x/g/g-1-1.gpkg.tar",
                    &bad,
                    SignaturePolicy::IfPresent,
                ),
                mk(
                    "x/pre-uns-1",
                    "/unsigned",
                    "x/pre/pre-1-1.gpkg.tar",
                    &unsigned,
                    SignaturePolicy::Required,
                ),
            ],
        );
        let mut caps = Capabilities::default();
        caps.provide(Arc::new(MockVerifier) as Arc<dyn SignatureVerifier>)
            .unwrap();
        let report = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m, &caps)
            .await
            .unwrap();
        let out = |name: &str| report.items.iter().find(|i| i.name == name).unwrap();
        assert_eq!(out("x/req-good-1").outcome, Outcome::Fetched);
        assert_eq!(out("x/req-bad-1").outcome, Outcome::Invalid);
        assert!(!out("x/req-bad-1").path.exists());
        assert_eq!(out("x/req-uns-1").outcome, Outcome::Invalid);
        assert!(!out("x/req-uns-1").path.exists());
        assert_eq!(out("x/req-tbz-1").outcome, Outcome::Invalid);
        assert!(!out("x/req-tbz-1").path.exists());
        assert_eq!(out("x/ifp-good-1").outcome, Outcome::Fetched);
        assert_eq!(out("x/ifp-uns-1").outcome, Outcome::Fetched);
        assert_eq!(out("x/ifp-bad-1").outcome, Outcome::Invalid);
        assert!(!out("x/ifp-bad-1").path.exists());
        assert_eq!(out("x/pre-uns-1").outcome, Outcome::Invalid);
    });
}

/// Builds a valid gpkg whose clearsigned `Manifest` exceeds 64 KiB (within
/// `MAX_MANIFEST_BYTES` = 4 MiB) to verify large signed manifests are never bypassed.
fn build_large_signed_gpkg(prefix: &str, good: bool) -> Vec<u8> {
    let tag = if good { "GOODSIG" } else { "BADSIG" };
    let mut members: Vec<(String, Vec<u8>)> = vec![("gpkg-1".into(), Vec::new())];
    for i in 0..400 {
        let name = format!("pad-{i:04}.bin");
        members.push((name.clone(), b"p".to_vec()));
        members.push((format!("{name}.sig"), format!("{tag}:1").into_bytes()));
    }
    pack_gpkg_tar(prefix, members, Some(good))
}

#[test]
fn large_signed_gpkg_manifest_over_64k_is_verified_and_fails_closed() {
    run_async(async {
        let big_good = build_large_signed_gpkg("bg-1-1", true);
        let big_bad = build_large_signed_gpkg("bb-1-1", false);
        let (dg, db) = (big_good.clone(), big_bad.clone());
        let srv = MockServer::start(move |req, _| match req.path.as_str() {
            "/big-good" => HttpReply::ok(dg.clone()),
            "/big-bad" => HttpReply::ok(db.clone()),
            _ => HttpReply::status(404),
        })
        .await;

        let mk = |cpv: &str, url: &str, path: &str, bytes: &[u8]| Binpkg {
            cpv: cpv.into(),
            build_id: Some(1),
            binhost: "main".into(),
            uris: vec![srv.url(url)],
            path: PathBuf::from(path),
            size: Some(bytes.len() as u64),
            digests: BTreeMap::from([("SHA1".into(), HashAlgo::Sha1.hex_digest(bytes))]),
            signature: SignaturePolicy::IfPresent,
            mtime: None,
        };

        // With verifier: valid >64 KiB signed Manifest succeeds; forged signature fails.
        let dir1 = TempDir::new("big-gpkg-ver");
        let m1 = manifest(
            &dir1,
            vec![],
            vec![],
            vec![
                mk(
                    "x/big-good-1",
                    "/big-good",
                    "x/bg/bg-1-1.gpkg.tar",
                    &big_good,
                ),
                mk("x/big-bad-1", "/big-bad", "x/bb/bb-1-1.gpkg.tar", &big_bad),
            ],
        );
        let mut caps = Capabilities::default();
        caps.provide(Arc::new(MockVerifier) as Arc<dyn SignatureVerifier>)
            .unwrap();
        let r1 = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m1, &caps)
            .await
            .unwrap();
        let out1 = |name: &str| r1.items.iter().find(|i| i.name == name).unwrap();
        assert_eq!(out1("x/big-good-1").outcome, Outcome::Fetched);
        assert_eq!(out1("x/big-bad-1").outcome, Outcome::Invalid);
        assert!(!out1("x/big-bad-1").path.exists());

        // Without verifier: >64 KiB signed Manifest still detected and fails closed.
        let dir2 = TempDir::new("big-gpkg-nover");
        let m2 = manifest(
            &dir2,
            vec![],
            vec![],
            vec![mk(
                "x/big-good-1",
                "/big-good",
                "x/bg/bg-1-1.gpkg.tar",
                &big_good,
            )],
        );
        let r2 = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m2, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r2.items[0].outcome, Outcome::Invalid);
        assert!(!r2.items[0].path.exists());
    });
}

#[test]
fn query_only_redirect_with_fragment_and_userinfo_auth_redact_credentials() {
    run_async(async {
        let payload = b"private authenticated distfile".to_vec();
        let body = payload.clone();
        let srv = MockServer::start(move |req, _| {
            if req.authorization.as_deref() != Some("Basic YWxpY2U6czNjcjN0") {
                return HttpReply::status(401);
            }
            match req.path.as_str() {
                "/dir/file.tar.gz" => HttpReply::status(302).header("Location", "?token=1#frag"),
                "/dir/file.tar.gz?token=1" => HttpReply::ok(body.clone()),
                _ => HttpReply::status(404),
            }
        })
        .await;

        let addr = srv.base.strip_prefix("http://").unwrap();
        let authed_ok = format!("http://alice:s3cr3t@{addr}/dir/file.tar.gz");
        let authed_404 = format!("http://alice:s3cr3t@{addr}/dir/missing.tar.gz");

        let dir = TempDir::new("auth-query-redir");
        let m = manifest(
            &dir,
            vec![],
            vec![
                dist(
                    "file.tar.gz",
                    &payload,
                    vec![authed_ok],
                    Restrict::default(),
                ),
                dist(
                    "missing.tar.gz",
                    &payload,
                    vec![authed_404],
                    Restrict::default(),
                ),
            ],
            vec![],
        );
        let log = Arc::new(EventLog::default());
        let mut caps = Capabilities::default();
        caps.provide(Arc::clone(&log) as Arc<dyn EventSink>)
            .unwrap();

        let report = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m, &caps)
            .await
            .unwrap();
        let ok = report
            .items
            .iter()
            .find(|i| i.name == "file.tar.gz")
            .unwrap();
        let missing = report
            .items
            .iter()
            .find(|i| i.name == "missing.tar.gz")
            .unwrap();

        assert_eq!(ok.outcome, Outcome::Fetched);
        assert_eq!(
            fs::read(dir.distdir().join("file.tar.gz")).unwrap(),
            payload
        );
        assert!(
            !ok.uri.as_deref().unwrap_or("").contains("s3cr3t"),
            "credential leaked in ItemReport.uri: {:?}",
            ok.uri
        );
        assert_eq!(missing.outcome, Outcome::Failed);
        assert!(
            !missing.message.as_deref().unwrap_or("").contains("s3cr3t"),
            "credential leaked in ItemReport.message: {:?}",
            missing.message
        );
        for ev in log.0.lock().unwrap().iter() {
            assert!(!ev.contains("s3cr3t"), "credential leaked in event: {ev}");
        }
    });
}
