//! Integration tests for `PORTAGE_RO_DISTDIRS` (`PAR-11`).

mod common;

use std::fs;
use std::os::unix::fs::symlink;

use common::{HttpReply, MockServer, TempDir, direct_engine, dist, fast_opts, manifest, run_async};
use mortis_kernel::Capabilities;
use mortis_plan::{Outcome, Restrict};
use mortis_store::digest::HashAlgo;

#[test]
fn par11_ro_distdirs_symlinks_valid_distfile_under_restrict_fetch_and_rejects_corrupt() {
    run_async(async {
        let dir = TempDir::new("par11-ro-distdirs");
        let ro_flat = dir.path().join("ro-flat");
        let ro_hashed = dir.path().join("ro-hashed");
        let ro_outside = dir.path().join("ro-outside");
        fs::create_dir_all(&ro_flat).unwrap();
        fs::create_dir_all(&ro_hashed).unwrap();
        fs::create_dir_all(&ro_outside).unwrap();

        // 1. Valid distfile in flat RO dir (under RESTRICT="fetch" with zero URIs!).
        let valid_bytes = b"restricted-vendor-blob-verified".to_vec();
        let ro_valid_path = ro_flat.join("vendor-1.0.tar.gz");
        fs::write(&ro_valid_path, &valid_bytes).unwrap();

        // 2. Valid distfile in filename-hash layout RO dir (`layout.conf`).
        let hashed_bytes = b"hashed-ro-distfile-content".to_vec();
        fs::write(
            ro_hashed.join("layout.conf"),
            "[structure]\n0 = filename-hash BLAKE2B 8\n",
        )
        .unwrap();
        let prefix = &HashAlgo::Blake2b.hex_digest(b"hashed-2.0.tar.xz")[..2];
        let hashed_sub = ro_hashed.join(prefix);
        fs::create_dir_all(&hashed_sub).unwrap();
        let ro_hashed_path = hashed_sub.join("hashed-2.0.tar.xz");
        fs::write(&ro_hashed_path, &hashed_bytes).unwrap();

        // 3. Corrupted distfile in RO dir (same length, wrong bytes) under RESTRICT="fetch".
        let good_corrupt_ref = b"expected-authentic-bytes".to_vec();
        fs::write(
            ro_flat.join("corrupt-1.0.tar.gz"),
            b"TAMPERED-corrupted-bytes",
        )
        .unwrap();

        // 4. Symlink inside RO dir pointing outside -> MUST NOT be followed (`O_NOFOLLOW`).
        let outside_file = ro_outside.join("secret.bin");
        let secret_bytes = b"symlinked-ro-file".to_vec();
        fs::write(&outside_file, &secret_bytes).unwrap();
        symlink(&outside_file, ro_flat.join("sym-1.0.tar.gz")).unwrap();

        // 5. Loopback HTTP server that MUST NOT be hit for the RO-satisfied distfiles.
        let srv = MockServer::start(|_, _| HttpReply::status(500)).await;

        let restrict_fetch = Restrict {
            fetch: true,
            mirror: true,
            primaryuri: false,
        };
        let mut m = manifest(
            &dir,
            vec![],
            vec![
                dist("vendor-1.0.tar.gz", &valid_bytes, vec![], restrict_fetch),
                dist("hashed-2.0.tar.xz", &hashed_bytes, vec![], restrict_fetch),
                dist(
                    "corrupt-1.0.tar.gz",
                    &good_corrupt_ref,
                    vec![],
                    restrict_fetch,
                ),
                dist("sym-1.0.tar.gz", &secret_bytes, vec![], restrict_fetch),
            ],
            vec![],
        );
        m.settings.ro_distdirs = vec![ro_flat.clone(), ro_hashed.clone()];

        let engine = direct_engine(fast_opts());
        let report = engine.run(&m, &Capabilities::default()).await.unwrap();
        let by_name = |name: &str| report.items.iter().find(|i| i.name == name).unwrap();

        // Valid RO distfiles: symlinked into DISTDIR without network even under RESTRICT=fetch!
        let r_vendor = by_name("vendor-1.0.tar.gz");
        assert_eq!(r_vendor.outcome, Outcome::Present, "{r_vendor:?}");
        let vendor_dest = dir.distdir().join("vendor-1.0.tar.gz");
        assert!(
            fs::symlink_metadata(&vendor_dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&vendor_dest).unwrap(), ro_valid_path);
        assert_eq!(fs::read(&vendor_dest).unwrap(), valid_bytes);

        let r_hashed = by_name("hashed-2.0.tar.xz");
        assert_eq!(r_hashed.outcome, Outcome::Present, "{r_hashed:?}");
        let hashed_dest = dir.distdir().join("hashed-2.0.tar.xz");
        assert!(
            fs::symlink_metadata(&hashed_dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&hashed_dest).unwrap(), ro_hashed_path);

        // Corrupted RO distfile: rejected (NOT symlinked into DISTDIR!).
        let r_corrupt = by_name("corrupt-1.0.tar.gz");
        assert_eq!(r_corrupt.outcome, Outcome::Restricted, "{r_corrupt:?}");
        assert!(
            fs::symlink_metadata(dir.distdir().join("corrupt-1.0.tar.gz")).is_err(),
            "corrupted RO distfile must never be symlinked into DISTDIR"
        );

        // Symlink inside RO distdir: rejected (`O_NOFOLLOW`), NOT symlinked into DISTDIR.
        let r_sym = by_name("sym-1.0.tar.gz");
        assert_eq!(r_sym.outcome, Outcome::Restricted, "{r_sym:?}");
        assert!(fs::symlink_metadata(dir.distdir().join("sym-1.0.tar.gz")).is_err());

        assert!(srv.requests().is_empty());

        // Re-running with existing verified RO symlinks in DISTDIR succeeds idempotently!
        let mut m_again = manifest(
            &dir,
            vec![],
            vec![
                dist("vendor-1.0.tar.gz", &valid_bytes, vec![], restrict_fetch),
                dist("hashed-2.0.tar.xz", &hashed_bytes, vec![], restrict_fetch),
            ],
            vec![],
        );
        m_again.settings.ro_distdirs = vec![ro_flat.clone(), ro_hashed.clone()];
        let r_again = engine
            .run(&m_again, &Capabilities::default())
            .await
            .unwrap();
        assert!(r_again.is_success(), "{r_again:?}");
        assert!(r_again.items.iter().all(|i| i.outcome == Outcome::Present));

        // Security guard: symlink in DISTDIR pointing OUTSIDE ro_distdirs is STILL refused!
        let evil_dest = dir.distdir().join("evil-link.tar.gz");
        symlink(&outside_file, &evil_dest).unwrap();
        let mut m_evil = manifest(
            &dir,
            vec![],
            vec![dist(
                "evil-link.tar.gz",
                &secret_bytes,
                vec![srv.url("/evil")],
                Restrict::default(),
            )],
            vec![],
        );
        m_evil.settings.ro_distdirs = vec![ro_flat];
        let r_evil = engine.run(&m_evil, &Capabilities::default()).await.unwrap();
        assert_eq!(r_evil.items[0].outcome, Outcome::Failed);
    });
}
