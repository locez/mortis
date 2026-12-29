//! Security hardening regression tests for S-01 (path traversal & containment),
//! S-02 (dangling symlinks & FIFOs), and S-05 (verify-to-land TOCTOU &
//! `SignaturePolicy::Required` fail-closed enforcement).

mod common;

use std::fs;
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{
    HttpReply, MockServer, MockVerifier, TempDir, binpkg, build_gpkg, dist, fast_opts, manifest,
    run_async,
};
use mortis_fetch::http::HttpTransport;
use mortis_fetch::{Engine, FetchPlanError};
use mortis_kernel::Capabilities;
use mortis_plan::{FetchManifest, Outcome, Restrict, SCHEMA_VERSION, Settings, SignaturePolicy};
use mortis_store::StoreError;
use mortis_store::signature::SignatureVerifier;

fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("spawn mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

#[test]
fn s01_rejects_traversal_absolute_and_dot_paths_before_any_fs_write() {
    run_async(async {
        let payload = b"malicious cron payload".to_vec();
        let body = payload.clone();
        let srv = MockServer::start(move |_, _| HttpReply::ok(body.clone())).await;

        let dir = TempDir::new("s01-traversal");
        // Use uncreated subdirs so we can assert not even parent dirs or
        // lockfiles are created on rejection.
        let distdir = dir.path().join("fresh-dist");
        let pkgdir = dir.path().join("fresh-pkg");
        let writable_outside = dir.path().join("outside-pwn");
        let writable_outside_str = writable_outside.to_string_lossy().into_owned();

        let engine = Engine::new(HttpTransport::new(), fast_opts());

        for bad_dist in [
            "/etc/cron.d/pwn",
            writable_outside_str.as_str(),
            "../../../../etc/cron.d/pwn",
            "../outside-pwn",
            "..",
            ".",
            "sub/escape.tar.gz",
            "bad\\name.tar.gz",
            "bad\0name.tar.gz",
        ] {
            let m = FetchManifest {
                schema_version: SCHEMA_VERSION,
                settings: Settings {
                    distdir: distdir.clone(),
                    pkgdir: pkgdir.clone(),
                    mirrors: vec![],
                    local_mirrors: vec![],
                    gpg_dir: None,
                },
                distfiles: vec![dist(
                    bad_dist,
                    &payload,
                    vec![srv.url("/pwn")],
                    Restrict::default(),
                )],
                binpkgs: vec![],
            };
            let err = engine.run(&m, &Capabilities::default()).await.unwrap_err();
            assert!(
                matches!(err, FetchPlanError::InvalidPath { .. }),
                "expected InvalidPath for distfile {bad_dist:?}, got {err:?}"
            );
        }

        for bad_bin in [
            "/etc/cron.d/pwn",
            writable_outside_str.as_str(),
            "../../../../etc/cron.d/pwn",
            "../outside-pwn",
            "cat/../../outside-pwn",
            "..",
            ".",
            "cat/./pwn.gpkg.tar",
            "cat\\pwn.gpkg.tar",
            "cat/pwn\0.gpkg.tar",
        ] {
            let m = FetchManifest {
                schema_version: SCHEMA_VERSION,
                settings: Settings {
                    distdir: distdir.clone(),
                    pkgdir: pkgdir.clone(),
                    mirrors: vec![],
                    local_mirrors: vec![],
                    gpg_dir: None,
                },
                distfiles: vec![],
                binpkgs: vec![binpkg(
                    "app-misc/pwn-1",
                    srv.url("/pwn"),
                    bad_bin,
                    &payload,
                    SignaturePolicy::Ignore,
                )],
            };
            let err = engine.run(&m, &Capabilities::default()).await.unwrap_err();
            assert!(
                matches!(err, FetchPlanError::InvalidPath { .. }),
                "expected InvalidPath for binpkg path {bad_bin:?}, got {err:?}"
            );
        }

        assert!(
            srv.requests().is_empty(),
            "no HTTP requests may occur for rejected paths"
        );
        assert!(
            !distdir.exists(),
            "distdir must not be created on rejection"
        );
        assert!(!pkgdir.exists(), "pkgdir must not be created on rejection");
        assert!(
            !writable_outside.exists(),
            "outside target must never be written"
        );
    });
}

#[test]
fn s01_rejects_symlink_directory_escape_under_pkgdir() {
    run_async(async {
        let payload = build_gpkg("pwn-1-1", None);
        let body = payload.clone();
        let srv = MockServer::start(move |_, _| HttpReply::ok(body.clone())).await;

        let dir = TempDir::new("s01-symdir");
        let outside = dir.path().join("outside-dir");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, dir.pkgdir().join("dev-libs")).unwrap();

        let m = manifest(
            &dir,
            vec![],
            vec![],
            vec![binpkg(
                "dev-libs/pwn-1",
                srv.url("/pwn.gpkg.tar"),
                "dev-libs/pwn/pwn-1-1.gpkg.tar",
                &payload,
                SignaturePolicy::Ignore,
            )],
        );
        let report = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(report.items[0].outcome, Outcome::Failed);
        assert!(
            srv.requests().is_empty(),
            "symlink parent escape must fail before any HTTP request"
        );
        assert!(
            fs::read_dir(&outside).unwrap().next().is_none(),
            "no dirs, lockfiles, or temp files may be created outside pkgdir"
        );
    });
}

#[test]
fn s02_rejects_dangling_and_live_symlinks_in_distdir_and_pkgdir() {
    run_async(async {
        let dist_data = b"distfile-bytes".to_vec();
        let pkg_data = build_gpkg("pkg-1-1", None);
        let (dd, pd) = (dist_data.clone(), pkg_data.clone());
        let srv = MockServer::start(move |req, _| {
            if req.path.ends_with(".gpkg.tar") {
                HttpReply::ok(pd.clone())
            } else {
                HttpReply::ok(dd.clone())
            }
        })
        .await;

        let dir = TempDir::new("s02-symlinks");
        let outside = dir.path().join("targets");
        fs::create_dir_all(&outside).unwrap();

        let t_dist_temp = outside.join("dangling-dist-temp");
        let t_dist_dest = outside.join("dangling-dist-dest");
        let t_dist_lock = outside.join("dangling-dist-lock");
        let t_pkg_temp = outside.join("dangling-pkg-temp");
        let t_pkg_dest = outside.join("dangling-pkg-dest");
        let live_canary = outside.join("live-canary");
        fs::write(&live_canary, b"CANARY").unwrap();

        symlink(&t_dist_temp, dir.distdir().join("d-temp.tar.__download__")).unwrap();
        symlink(&t_dist_dest, dir.distdir().join("d-dest.tar")).unwrap();
        symlink(
            &t_dist_lock,
            dir.distdir().join(".d-lock.tar.portage_lockfile"),
        )
        .unwrap();
        symlink(&live_canary, dir.distdir().join("d-live.tar.__download__")).unwrap();

        let pkg_sub = dir.pkgdir().join("cat/pkg");
        fs::create_dir_all(&pkg_sub).unwrap();
        symlink(&t_pkg_temp, pkg_sub.join("p-temp-1.gpkg.tar.partial")).unwrap();
        symlink(&t_pkg_dest, pkg_sub.join("p-dest-1.gpkg.tar")).unwrap();

        let m = manifest(
            &dir,
            vec![],
            vec![
                dist(
                    "d-temp.tar",
                    &dist_data,
                    vec![srv.url("/d")],
                    Restrict::default(),
                ),
                dist(
                    "d-dest.tar",
                    &dist_data,
                    vec![srv.url("/d")],
                    Restrict::default(),
                ),
                dist(
                    "d-lock.tar",
                    &dist_data,
                    vec![srv.url("/d")],
                    Restrict::default(),
                ),
                dist(
                    "d-live.tar",
                    &dist_data,
                    vec![srv.url("/d")],
                    Restrict::default(),
                ),
            ],
            vec![
                binpkg(
                    "cat/p-temp-1",
                    srv.url("/p.gpkg.tar"),
                    "cat/pkg/p-temp-1.gpkg.tar",
                    &pkg_data,
                    SignaturePolicy::Ignore,
                ),
                binpkg(
                    "cat/p-dest-1",
                    srv.url("/p.gpkg.tar"),
                    "cat/pkg/p-dest-1.gpkg.tar",
                    &pkg_data,
                    SignaturePolicy::Ignore,
                ),
            ],
        );

        // Both dry-run and real run must fail closed on symlinks.
        let mut dry = fast_opts();
        dry.dry_run = true;
        let dry_report = Engine::new(HttpTransport::new(), dry)
            .run(&m, &Capabilities::default())
            .await
            .unwrap();
        for item in &dry_report.items {
            if item.name != "d-lock.tar" {
                assert_eq!(
                    item.outcome,
                    Outcome::Failed,
                    "dry-run must reject symlink for {}: {:?}",
                    item.name,
                    item.message
                );
            }
        }

        let report = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m, &Capabilities::default())
            .await
            .unwrap();
        for item in &report.items {
            assert_eq!(
                item.outcome,
                Outcome::Failed,
                "symlink item {} must fail closed: {:?}",
                item.name,
                item.message
            );
        }

        for target in [
            &t_dist_temp,
            &t_dist_dest,
            &t_dist_lock,
            &t_pkg_temp,
            &t_pkg_dest,
        ] {
            assert!(
                !target.exists(),
                "dangling symlink target must never be created: {}",
                target.display()
            );
        }
        assert_eq!(
            fs::read(&live_canary).unwrap(),
            b"CANARY",
            "live symlink target must never be modified"
        );
    });
}

#[test]
fn s02_rejects_fifos_in_distdir_and_pkgdir_without_blocking() {
    run_async(async {
        let dist_data = b"distfile-fifo-test".to_vec();
        let pkg_data = build_gpkg("fifo-1-1", None);
        let (dd, pd) = (dist_data.clone(), pkg_data.clone());
        let srv = MockServer::start(move |req, _| {
            if req.path.ends_with(".gpkg.tar") {
                HttpReply::ok(pd.clone())
            } else {
                HttpReply::ok(dd.clone())
            }
        })
        .await;

        let dir = TempDir::new("s02-fifos");
        mkfifo(&dir.distdir().join("f-temp.tar.__download__"));
        mkfifo(&dir.distdir().join("f-dest.tar"));
        mkfifo(&dir.distdir().join(".f-lock.tar.portage_lockfile"));

        let pkg_sub = dir.pkgdir().join("cat/fifo");
        fs::create_dir_all(&pkg_sub).unwrap();
        mkfifo(&pkg_sub.join("p-temp-1.gpkg.tar.partial"));
        mkfifo(&pkg_sub.join("p-dest-1.gpkg.tar"));

        let m = manifest(
            &dir,
            vec![],
            vec![
                dist(
                    "f-temp.tar",
                    &dist_data,
                    vec![srv.url("/d")],
                    Restrict::default(),
                ),
                dist(
                    "f-dest.tar",
                    &dist_data,
                    vec![srv.url("/d")],
                    Restrict::default(),
                ),
                dist(
                    "f-lock.tar",
                    &dist_data,
                    vec![srv.url("/d")],
                    Restrict::default(),
                ),
            ],
            vec![
                binpkg(
                    "cat/p-temp-1",
                    srv.url("/p.gpkg.tar"),
                    "cat/fifo/p-temp-1.gpkg.tar",
                    &pkg_data,
                    SignaturePolicy::Ignore,
                ),
                binpkg(
                    "cat/p-dest-1",
                    srv.url("/p.gpkg.tar"),
                    "cat/fifo/p-dest-1.gpkg.tar",
                    &pkg_data,
                    SignaturePolicy::Ignore,
                ),
            ],
        );

        let report = tokio::time::timeout(
            Duration::from_secs(5),
            Engine::new(HttpTransport::new(), fast_opts()).run(&m, &Capabilities::default()),
        )
        .await
        .expect("FIFO handling must never block")
        .unwrap();

        for item in &report.items {
            assert_eq!(
                item.outcome,
                Outcome::Failed,
                "FIFO item {} must fail closed: {:?}",
                item.name,
                item.message
            );
        }
    });
}

#[test]
fn s05_signature_required_fails_closed_for_non_gpkg_before_fs_or_network() {
    run_async(async {
        let payload = b"unsigned non-gpkg payload".to_vec();
        let body = payload.clone();
        let srv = MockServer::start(move |_, _| HttpReply::ok(body.clone())).await;

        let dir = TempDir::new("s05-sig-req");
        let pkgdir = dir.path().join("uncreated-pkgdir");
        let m = FetchManifest {
            schema_version: SCHEMA_VERSION,
            settings: Settings {
                distdir: dir.distdir(),
                pkgdir: pkgdir.clone(),
                mirrors: vec![],
                local_mirrors: vec![],
                gpg_dir: None,
            },
            distfiles: vec![],
            binpkgs: vec![
                binpkg(
                    "cat/raw-1",
                    srv.url("/pwn"),
                    "cat/raw/pwn",
                    &payload,
                    SignaturePolicy::Required,
                ),
                binpkg(
                    "cat/tbz2-1",
                    srv.url("/a.tbz2"),
                    "cat/tbz2/a-1.tbz2",
                    &payload,
                    SignaturePolicy::Required,
                ),
                binpkg(
                    "cat/dot-gpkg-1",
                    srv.url("/dot"),
                    "cat/dot/.gpkg.tar",
                    &payload,
                    SignaturePolicy::Required,
                ),
                binpkg(
                    "cat/sig-ext-1",
                    srv.url("/sig"),
                    "cat/sig/a-1.gpkg.tar.sig",
                    &payload,
                    SignaturePolicy::Required,
                ),
            ],
        };

        let mut caps = Capabilities::default();
        caps.provide(Arc::new(MockVerifier) as Arc<dyn SignatureVerifier>)
            .unwrap();

        for dry_run in [true, false] {
            let mut opts = fast_opts();
            opts.dry_run = dry_run;
            let report = Engine::new(HttpTransport::new(), opts)
                .run(&m, &caps)
                .await
                .unwrap();
            for item in &report.items {
                assert_eq!(
                    item.outcome,
                    Outcome::Invalid,
                    "dry_run={dry_run}: {} must fail closed as Invalid",
                    item.name
                );
            }
        }
        assert!(
            srv.requests().is_empty(),
            "non-gpkg Required binpkgs must fail closed before network fetch"
        );
        assert!(
            !pkgdir.exists(),
            "non-gpkg Required binpkgs must fail closed before creating pkgdir or lockfiles"
        );
    });
}

/// Verifier that simulates a concurrent local attacker swapping `<dest>.partial`
/// on disk mid-verification.
struct SwappingVerifier {
    partial_path: PathBuf,
    swapped: AtomicBool,
}

impl SignatureVerifier for SwappingVerifier {
    fn verify_detached(&self, data: &mut dyn Read, signature: &[u8]) -> Result<(), StoreError> {
        MockVerifier.verify_detached(data, signature)
    }

    fn verify_cleartext(&self, message: &[u8]) -> Result<Vec<u8>, StoreError> {
        if !self.swapped.swap(true, Ordering::SeqCst) {
            let evil = self.partial_path.with_extension("evil");
            fs::write(&evil, b"MALICIOUS_SWAPPED_BINPKG").unwrap();
            fs::rename(&evil, &self.partial_path).unwrap();
        }
        MockVerifier.verify_cleartext(message)
    }
}

#[test]
fn s05_detects_temp_file_swap_between_signature_verify_and_land() {
    run_async(async {
        let good = build_gpkg("swap-1-1", Some(true));
        let body = good.clone();
        let srv = MockServer::start(move |_, _| HttpReply::ok(body.clone())).await;

        let dir = TempDir::new("s05-toctou");
        let dest = dir.pkgdir().join("cat/swap/swap-1-1.gpkg.tar");
        let partial = PathBuf::from(format!("{}.partial", dest.display()));

        let verifier = Arc::new(SwappingVerifier {
            partial_path: partial,
            swapped: AtomicBool::new(false),
        });
        let mut caps = Capabilities::default();
        caps.provide(Arc::clone(&verifier) as Arc<dyn SignatureVerifier>)
            .unwrap();

        let m = manifest(
            &dir,
            vec![],
            vec![],
            vec![binpkg(
                "cat/swap-1",
                srv.url("/swap-1-1.gpkg.tar"),
                "cat/swap/swap-1-1.gpkg.tar",
                &good,
                SignaturePolicy::Required,
            )],
        );

        let report = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m, &caps)
            .await
            .unwrap();
        assert!(
            verifier.swapped.load(Ordering::SeqCst),
            "verifier hook must have run and swapped the temp file on disk"
        );
        assert_eq!(
            report.items[0].outcome,
            Outcome::Failed,
            "swapped temp file must be rejected at land time: {:?}",
            report.items[0].message
        );
        assert!(
            !dest.exists(),
            "swapped malicious file must NEVER be landed at dest"
        );
    });
}

#[test]
fn s01_binpkg_base_dir_requires_allowed_pkgdirs_and_enforces_containment() {
    run_async(async {
        let payload = build_gpkg("loc-1-1", None);
        let body = payload.clone();
        let srv = MockServer::start(move |_, _| HttpReply::ok(body.clone())).await;

        let dir = TempDir::new("s01-base-dir");
        let trusted_cache = dir.path().join("binhost-cache");
        let untrusted_cache = dir.path().join("untrusted-cache");

        let mut untrusted_bp = binpkg(
            "dev-libs/loc-1",
            srv.url("/loc.gpkg.tar"),
            "dev-libs/loc/loc-1-1.gpkg.tar",
            &payload,
            SignaturePolicy::Ignore,
        );
        untrusted_bp.base_dir = Some(untrusted_cache.clone());
        let m_untrusted = manifest(&dir, vec![], vec![], vec![untrusted_bp]);

        // Empty allowed_pkgdirs (e.g. untrusted `--plan` JSON) MUST fail closed before I/O.
        let err = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m_untrusted, &Capabilities::default())
            .await
            .unwrap_err();
        assert!(matches!(err, FetchPlanError::InvalidPath { .. }), "{err:?}");

        // Non-matching allowed_pkgdirs MUST also fail closed.
        let mut opts = fast_opts();
        opts.allowed_pkgdirs = vec![trusted_cache.clone()];
        let err2 = Engine::new(HttpTransport::new(), opts.clone())
            .run(&m_untrusted, &Capabilities::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err2, FetchPlanError::InvalidPath { .. }),
            "{err2:?}"
        );
        assert!(srv.requests().is_empty());
        assert!(!untrusted_cache.exists());

        // Authorized base_dir lands cleanly at <base_dir>/<path>.
        let mut trusted_bp = binpkg(
            "dev-libs/loc-1",
            srv.url("/loc.gpkg.tar"),
            "dev-libs/loc/loc-1-1.gpkg.tar",
            &payload,
            SignaturePolicy::Ignore,
        );
        trusted_bp.base_dir = Some(trusted_cache.clone());
        let m_trusted = manifest(&dir, vec![], vec![], vec![trusted_bp]);
        let report = Engine::new(HttpTransport::new(), opts.clone())
            .run(&m_trusted, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(report.items[0].outcome, Outcome::Fetched);
        assert_eq!(
            report.items[0].path,
            trusted_cache.join("dev-libs/loc/loc-1-1.gpkg.tar")
        );
        assert_eq!(fs::read(&report.items[0].path).unwrap(), payload);

        // Symlink dir inside authorized base_dir still fails closed before HTTP.
        let outside = dir.path().join("outside-loc");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, trusted_cache.join("esc-cat")).unwrap();
        let before = srv.requests().len();
        let mut esc_bp = binpkg(
            "esc-cat/pwn-1",
            srv.url("/loc.gpkg.tar"),
            "esc-cat/pwn/pwn-1-1.gpkg.tar",
            &payload,
            SignaturePolicy::Ignore,
        );
        esc_bp.base_dir = Some(trusted_cache);
        let m_esc = manifest(&dir, vec![], vec![], vec![esc_bp]);
        let rep_esc = Engine::new(HttpTransport::new(), opts)
            .run(&m_esc, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(rep_esc.items[0].outcome, Outcome::Failed);
        assert_eq!(srv.requests().len(), before);
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    });
}

#[test]
fn s10_distfiles_require_strong_digest_while_legacy_binpkgs_allow_sha1() {
    use mortis_plan::Distfile;
    use mortis_store::digest::HashAlgo;
    use std::collections::BTreeMap;

    run_async(async {
        let payload = b"weak-digest-test-payload".to_vec();
        let body = payload.clone();
        let srv = MockServer::start(move |_, _| HttpReply::ok(body.clone())).await;

        let dir = TempDir::new("s10-digest-policy");
        let weak_dist = |name: &str, algo: HashAlgo| Distfile {
            filename: name.into(),
            size: Some(payload.len() as u64),
            digests: BTreeMap::from([(algo.portage_name().into(), algo.hex_digest(&payload))]),
            uris: vec![srv.url("/dist")],
            restrict: Restrict::default(),
            owners: vec!["cat/pkg-1".into()],
        };
        let m_dist = manifest(
            &dir,
            vec![],
            vec![
                weak_dist("md5-only.tar.gz", HashAlgo::Md5),
                weak_dist("sha1-only.tar.gz", HashAlgo::Sha1),
            ],
            vec![],
        );
        let engine = Engine::new(HttpTransport::new(), fast_opts());
        let r_dist = engine.run(&m_dist, &Capabilities::default()).await.unwrap();
        for item in &r_dist.items {
            assert_eq!(item.outcome, Outcome::Failed, "{item:?}");
            assert!(
                item.message
                    .as_deref()
                    .unwrap_or("")
                    .contains("no strong cryptographic digest"),
                "{:?}",
                item.message
            );
        }
        assert!(
            srv.requests().is_empty(),
            "weak-only distfiles must fail closed before network fetch"
        );

        // Legacy SHA1-only binpkg succeeds under AllowLegacyWeak, while bad SHA1 fails Invalid.
        let mut bad_bp = binpkg(
            "cat/bad-1",
            srv.url("/bin"),
            "cat/bad/bad-1.tbz2",
            &payload,
            SignaturePolicy::Ignore,
        );
        bad_bp.digests.insert("SHA1".into(), "00".repeat(20));
        let m_bin = manifest(
            &dir,
            vec![],
            vec![],
            vec![
                binpkg(
                    "cat/ok-1",
                    srv.url("/bin"),
                    "cat/ok/ok-1.tbz2",
                    &payload,
                    SignaturePolicy::Ignore,
                ),
                bad_bp,
            ],
        );
        let r_bin = engine.run(&m_bin, &Capabilities::default()).await.unwrap();
        let ok = r_bin.items.iter().find(|i| i.name == "cat/ok-1").unwrap();
        let bad = r_bin.items.iter().find(|i| i.name == "cat/bad-1").unwrap();
        assert_eq!(ok.outcome, Outcome::Fetched);
        assert_eq!(bad.outcome, Outcome::Invalid);
    });
}
