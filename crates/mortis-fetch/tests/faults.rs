//! Fault-injection tests: bad-hash failover + primaryuri promotion + Journal
//! rollback, killed mid-transfer + Range resume, 200-instead-of-206 / 416
//! fallback, and 16 MiB parallel chunking with If-Range fallback.

mod common;

use std::fs;
use std::sync::Arc;

use common::{HttpReply, MockServer, TempDir, dist, fast_opts, manifest, pattern, run_async};
use mortis_fetch::Engine;
use mortis_fetch::http::HttpTransport;
use mortis_kernel::Capabilities;
use mortis_plan::{Outcome, Restrict};

#[test]
fn bad_hash_failover_promotes_primaryuri_and_never_leaves_corrupt_final() {
    run_async(async {
        let good = b"authentic upstream tarball bytes".to_vec();
        let bad_same_len = b"corrupted mirror tarball bytes!!".to_vec();
        let bad_short = b"short".to_vec();
        let (g, b1, b2) = (good.clone(), bad_same_len.clone(), bad_short.clone());
        let srv = MockServer::start(move |req, _| match req.path.as_str() {
            "/m1/distfiles/p.tgz" => HttpReply::ok(b1.clone()),
            "/m2/distfiles/p.tgz" => HttpReply::ok(b2.clone()),
            "/m3/distfiles/p.tgz" => HttpReply::ok(b1.clone()),
            "/up/p.tgz" => HttpReply::ok(g.clone()),
            _ => HttpReply::status(404),
        })
        .await;

        let dir = TempDir::new("bad-hash");
        let m = manifest(
            &dir,
            vec![srv.url("/m1"), srv.url("/m2"), srv.url("/m3")],
            vec![dist(
                "p.tgz",
                &good,
                vec![srv.url("/up/p.tgz")],
                Restrict::default(),
            )],
            vec![],
        );
        let engine = Engine::new(HttpTransport::new(), fast_opts());
        let report = engine.run(&m, &Capabilities::default()).await.unwrap();
        assert_eq!(report.items[0].outcome, Outcome::Fetched);
        assert_eq!(
            report.items[0].uri.as_deref(),
            Some(srv.url("/up/p.tgz").as_str())
        );
        assert_eq!(fs::read(dir.distdir().join("p.tgz")).unwrap(), good);
        // After 2 checksum failures (m1 digest + m2 size), upstream runs BEFORE m3.
        let paths: Vec<_> = srv.requests().into_iter().map(|r| r.path).collect();
        assert!(
            !paths.iter().any(|p| p == "/m3/distfiles/p.tgz"),
            "{paths:?}"
        );

        // Every candidate corrupt: Outcome::Invalid, Journal restores pre-existing file.
        let dir2 = TempDir::new("all-corrupt");
        let dest = dir2.distdir().join("q.tgz");
        fs::write(&dest, b"preexisting").unwrap();
        let m_bad = manifest(
            &dir2,
            vec![],
            vec![dist(
                "q.tgz",
                &good,
                vec![
                    srv.url("/m1/distfiles/p.tgz"),
                    srv.url("/m2/distfiles/p.tgz"),
                ],
                Restrict::default(),
            )],
            vec![],
        );
        let r_bad = engine.run(&m_bad, &Capabilities::default()).await.unwrap();
        assert_eq!(r_bad.items[0].outcome, Outcome::Invalid);
        assert_eq!(fs::read(&dest).unwrap(), b"preexisting", "Journal rollback");
        assert!(!dir2.distdir().join("q.tgz.__download__").exists());

        // Starting empty with all corrupt candidates never creates a final file.
        fs::remove_file(&dest).unwrap();
        let r_bad2 = engine.run(&m_bad, &Capabilities::default()).await.unwrap();
        assert_eq!(r_bad2.items[0].outcome, Outcome::Invalid);
        assert!(!dest.exists());
    });
}

#[test]
fn mid_transfer_kill_leaves_no_corrupt_final_and_resumes_with_range() {
    run_async(async {
        let data = pattern(420 * 1024, 13);
        let cut_at = 380 * 1024;
        let body = data.clone();
        let srv = MockServer::start(move |req, seq| {
            if seq == 0 {
                HttpReply::ok(body.clone()).cut(cut_at)
            } else {
                HttpReply::ranged(&body, req.range.as_deref(), None, true)
            }
        })
        .await;

        let dir = TempDir::new("mid-cut");
        let m = manifest(
            &dir,
            vec![],
            vec![dist(
                "big.bin",
                &data,
                vec![srv.url("/big.bin")],
                Restrict::default(),
            )],
            vec![],
        );
        let mut no_retry = fast_opts();
        no_retry.retries = 0;
        let r1 = Engine::new(HttpTransport::new(), no_retry)
            .run(&m, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r1.items[0].outcome, Outcome::Failed);
        assert!(!dir.distdir().join("big.bin").exists());
        assert_eq!(
            fs::metadata(dir.distdir().join("big.bin.__download__"))
                .unwrap()
                .len(),
            cut_at as u64
        );

        // Next run resumes the partial .__download__ via Range and lands cleanly.
        let r2 = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r2.items[0].outcome, Outcome::Fetched);
        assert_eq!(fs::read(dir.distdir().join("big.bin")).unwrap(), data);
        let reqs = srv.requests();
        assert_eq!(
            reqs[1].range.as_deref(),
            Some(format!("bytes={cut_at}-").as_str())
        );
    });
}

#[test]
fn resume_handles_200_instead_of_206_and_416_fallback() {
    run_async(async {
        let data = pattern(400 * 1024, 29);
        let d1 = data.clone();
        let srv_200 = MockServer::start(move |_, _| HttpReply::ok(d1.clone())).await;
        let dir = TempDir::new("resume-200");
        fs::write(
            dir.distdir().join("r.bin.__download__"),
            vec![0xFF; 360 * 1024],
        )
        .unwrap();
        let m = manifest(
            &dir,
            vec![],
            vec![dist(
                "r.bin",
                &data,
                vec![srv_200.url("/r.bin")],
                Restrict::default(),
            )],
            vec![],
        );
        let r = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r.items[0].outcome, Outcome::Fetched);
        assert_eq!(fs::read(dir.distdir().join("r.bin")).unwrap(), data);
        assert!(srv_200.requests()[0].range.is_some());

        let d2 = data.clone();
        let srv_416 = MockServer::start(move |req, _| {
            if req.range.is_some() {
                HttpReply::status(416)
            } else {
                HttpReply::ok(d2.clone())
            }
        })
        .await;
        let dir2 = TempDir::new("resume-416");
        fs::write(
            dir2.distdir().join("r.bin.__download__"),
            vec![0xEE; 360 * 1024],
        )
        .unwrap();
        let m2 = manifest(
            &dir2,
            vec![],
            vec![dist(
                "r.bin",
                &data,
                vec![srv_416.url("/r.bin")],
                Restrict::default(),
            )],
            vec![],
        );
        let mut opts = fast_opts();
        opts.retries = 0;
        let r2 = Engine::new(HttpTransport::new(), opts)
            .run(&m2, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r2.items[0].outcome, Outcome::Fetched);
        assert_eq!(fs::read(dir2.distdir().join("r.bin")).unwrap(), data);
        assert_eq!(srv_416.requests().len(), 2);
        assert!(srv_416.requests()[1].range.is_none());
    });
}

#[test]
fn corrupt_partial_prefix_restarts_from_zero_and_truncated_206_falls_back() {
    run_async(async {
        let data = pattern(400 * 1024, 53);

        // Corrupt pre-existing .__download__ against a single healthy Range server:
        // must retry the same URL from byte 0 instead of burning it.
        let d1 = data.clone();
        let srv_ok = MockServer::start(move |req, _| {
            HttpReply::ranged(&d1, req.range.as_deref(), None, true)
        })
        .await;
        let dir1 = TempDir::new("corrupt-partial");
        fs::write(
            dir1.distdir().join("c.bin.__download__"),
            vec![0xAA; 360 * 1024],
        )
        .unwrap();
        let m1 = manifest(
            &dir1,
            vec![],
            vec![dist(
                "c.bin",
                &data,
                vec![srv_ok.url("/c.bin")],
                Restrict::default(),
            )],
            vec![],
        );
        let r1 = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m1, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r1.items[0].outcome, Outcome::Fetched);
        assert_eq!(fs::read(dir1.distdir().join("c.bin")).unwrap(), data);
        let reqs1 = srv_ok.requests();
        assert_eq!(reqs1.len(), 2);
        assert!(reqs1[0].range.is_some());
        assert!(reqs1[1].range.is_none());

        // Truncated 206 (Content-Range ends before total) must fall back to a plain GET.
        let d2 = data.clone();
        let srv_trunc = MockServer::start(move |req, _| {
            if req.range.is_some() {
                let start = 360 * 1024;
                let end = start + 99;
                HttpReply {
                    status: 206,
                    headers: vec![(
                        "Content-Range".into(),
                        format!("bytes {start}-{end}/{}", d2.len()),
                    )],
                    body: d2[start..=end].to_vec(),
                    cut_after: None,
                    chunked: false,
                    delay: None,
                }
            } else {
                HttpReply::ok(d2.clone())
            }
        })
        .await;
        let dir2 = TempDir::new("trunc-206");
        fs::write(
            dir2.distdir().join("t.bin.__download__"),
            &data[..360 * 1024],
        )
        .unwrap();
        let m2 = manifest(
            &dir2,
            vec![],
            vec![dist(
                "t.bin",
                &data,
                vec![srv_trunc.url("/t.bin")],
                Restrict::default(),
            )],
            vec![],
        );
        let mut no_retry = fast_opts();
        no_retry.retries = 0;
        let r2 = Engine::new(HttpTransport::new(), no_retry)
            .run(&m2, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r2.items[0].outcome, Outcome::Fetched);
        assert_eq!(fs::read(dir2.distdir().join("t.bin")).unwrap(), data);
        let reqs2 = srv_trunc.requests();
        assert_eq!(reqs2.len(), 2);
        assert!(reqs2[1].range.is_none());
    });
}

#[test]
fn large_file_chunks_with_strong_etag_and_falls_back_on_200_or_weak_etag() {
    run_async(async {
        let data = Arc::new(pattern(16 << 20, 41));

        // Strong ETag + Accept-Ranges + 206 -> parallel ranged requests with If-Range.
        let d_a = Arc::clone(&data);
        let srv_ok = MockServer::start(move |req, _| {
            HttpReply::ranged(&d_a, req.range.as_deref(), Some("\"v1\""), true)
        })
        .await;
        let dir_a = TempDir::new("chunk-ok");
        let m_a = manifest(
            &dir_a,
            vec![],
            vec![dist(
                "huge.tar",
                &data,
                vec![srv_ok.url("/huge.tar")],
                Restrict::default(),
            )],
            vec![],
        );
        let r_a = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m_a, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r_a.items[0].outcome, Outcome::Fetched);
        assert_eq!(
            fs::metadata(dir_a.distdir().join("huge.tar"))
                .unwrap()
                .len(),
            16 << 20
        );
        let reqs_a = srv_ok.requests();
        assert!(reqs_a.len() >= 2, "expected parallel ranges: {reqs_a:?}");
        assert!(
            reqs_a
                .iter()
                .skip(1)
                .any(|r| r.if_range.as_deref() == Some("\"v1\"")),
            "follow-up ranges must send If-Range: {reqs_a:?}"
        );

        // Probe gets 206 + strong ETag, follow-up gets 200 -> falls back to single stream.
        let d_b = Arc::clone(&data);
        let srv_fb = MockServer::start(move |req, _| {
            if req.if_range.is_some() {
                HttpReply::ok(d_b.as_ref().clone())
            } else {
                HttpReply::ranged(&d_b, req.range.as_deref(), Some("\"v1\""), true)
            }
        })
        .await;
        let dir_b = TempDir::new("chunk-fallback");
        let m_b = manifest(
            &dir_b,
            vec![],
            vec![dist(
                "huge.tar",
                &data,
                vec![srv_fb.url("/huge.tar")],
                Restrict::default(),
            )],
            vec![],
        );
        let r_b = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m_b, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r_b.items[0].outcome, Outcome::Fetched);
        assert!(
            srv_fb.requests().iter().any(|r| r.range.is_none()),
            "must fall back to a plain non-ranged GET"
        );

        // Weak ETag -> never chunks, finishes in 1 request.
        let d_c = Arc::clone(&data);
        let srv_weak = MockServer::start(move |req, _| {
            HttpReply::ranged(&d_c, req.range.as_deref(), Some("W/\"v1\""), true)
        })
        .await;
        let dir_c = TempDir::new("chunk-weak");
        let m_c = manifest(
            &dir_c,
            vec![],
            vec![dist(
                "huge.tar",
                &data,
                vec![srv_weak.url("/huge.tar")],
                Restrict::default(),
            )],
            vec![],
        );
        let r_c = Engine::new(HttpTransport::new(), fast_opts())
            .run(&m_c, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(r_c.items[0].outcome, Outcome::Fetched);
        assert_eq!(srv_weak.requests().len(), 1);
    });
}

#[test]
fn attempt_zero_mid_cut_resumed_into_changed_remote_retries_from_zero() {
    run_async(async {
        let stale = pattern(420 * 1024, 11);
        let fresh = pattern(420 * 1024, 97);
        let cut_at = 200 * 1024;
        let (s_body, f_body) = (stale.clone(), fresh.clone());

        // Attempt 1 (seq 0): starts at byte 0, delivers stale prefix and cuts mid-stream.
        // Attempt 2 (seq 1): client resumes with Range -> server serves 206 tail of `fresh`
        //   (simulating remote file change during retry) -> combined bytes fail digest check.
        // Attempt 3 (seq 2): engine must truncate and retry cleanly from byte 0 -> succeeds.
        let srv = MockServer::start(move |req, seq| match seq {
            0 => HttpReply::ok(s_body.clone()).cut(cut_at),
            _ => HttpReply::ranged(&f_body, req.range.as_deref(), None, true),
        })
        .await;

        let dir = TempDir::new("resume-changed-remote");
        let m = manifest(
            &dir,
            vec![],
            vec![dist(
                "mutated.bin",
                &fresh,
                vec![srv.url("/mutated.bin")],
                Restrict::default(),
            )],
            vec![],
        );
        let mut opts = fast_opts();
        opts.retries = 1;
        let report = Engine::new(HttpTransport::new(), opts)
            .run(&m, &Capabilities::default())
            .await
            .unwrap();
        assert_eq!(report.items[0].outcome, Outcome::Fetched);
        assert_eq!(fs::read(dir.distdir().join("mutated.bin")).unwrap(), fresh);

        let reqs = srv.requests();
        assert_eq!(
            reqs.len(),
            3,
            "expected cut -> 206 resume -> byte-0 retry: {reqs:?}"
        );
        assert!(reqs[0].range.is_none());
        assert_eq!(
            reqs[1].range.as_deref(),
            Some(format!("bytes={cut_at}-").as_str())
        );
        assert!(
            reqs[2].range.is_none(),
            "third request must refetch cleanly from byte 0"
        );
    });
}
