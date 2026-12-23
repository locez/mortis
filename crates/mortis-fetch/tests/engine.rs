//! End-to-end engine tests: mirrors/layout cache, concurrency cap, redirects,
//! RESTRICT flags, throttling, dry-run, and binpkgs.

mod common;

use std::collections::BTreeMap;
use std::fs;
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
use mortis_store::digest::HashAlgo;
use mortis_store::lock::LockGuard;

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
        let pkg = b"fake gpkg payload bytes".to_vec();
        let sha1 = BTreeMap::from([("SHA1".into(), HashAlgo::Sha1.hex_digest(&pkg))]);
        let body = pkg.clone();
        let srv = MockServer::start(move |_, _| HttpReply::ok(body.clone())).await;

        let dir = TempDir::new("binpkg");
        let m = manifest(
            &dir,
            vec![],
            vec![],
            vec![
                Binpkg {
                    cpv: "dev-libs/a-1".into(),
                    build_id: Some(1),
                    binhost: "main".into(),
                    uris: vec![srv.url("/a-1-1.gpkg.tar")],
                    path: PathBuf::from("dev-libs/a/a-1-1.gpkg.tar"),
                    size: Some(pkg.len() as u64),
                    digests: sha1.clone(),
                    signature: SignaturePolicy::IfPresent,
                    mtime: Some(1_700_000_123),
                },
                Binpkg {
                    cpv: "dev-libs/b-1".into(),
                    build_id: Some(1),
                    binhost: "main".into(),
                    uris: vec![srv.url("/b-1-1.gpkg.tar")],
                    path: PathBuf::from("dev-libs/b/b-1-1.gpkg.tar"),
                    size: Some(pkg.len() as u64),
                    digests: sha1,
                    signature: SignaturePolicy::Required,
                    mtime: Some(1_700_000_123),
                },
            ],
        );
        let engine = Engine::new(HttpTransport::new(), fast_opts());
        let r = engine.run(&m, &Capabilities::default()).await.unwrap();
        let a = r.items.iter().find(|i| i.name == "dev-libs/a-1").unwrap();
        let b = r.items.iter().find(|i| i.name == "dev-libs/b-1").unwrap();
        assert_eq!(a.kind, ItemKind::Binpkg);
        assert_eq!(a.outcome, Outcome::Fetched);
        assert_eq!(fs::metadata(&a.path).unwrap().mtime(), 1_700_000_123);
        assert!(!PathBuf::from(format!("{}.partial", a.path.display())).exists());
        assert_eq!(b.outcome, Outcome::Invalid);
        assert!(!b.path.exists());

        // Present binpkg with wrong mtime gets repaired without re-downloading.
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
