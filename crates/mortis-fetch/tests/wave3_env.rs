//! Wave 3 environment-variable hardening integration tests for `mortis-fetch`:
//! E2-02 (empty `SSL_CERT_FILE=""` platform roots & explicit diagnostic on
//! invalid `SSL_CERT_FILE`), E2-03 (`make.conf` proxy support), E2-08 (empty
//! proxy override suppressing uppercase/`make.conf`/`ALL_PROXY`), and E2-13
//! (`PORTAGE_FETCH_RESUME_MIN_SIZE` and `PORTAGE_CHECKSUM_FILTER` with
//! `DigestPolicy::StrongRequired` floor).

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{HttpReply, MockServer, TempDir, dist, fast_opts, manifest, run_async};
use mortis_fetch::http::HttpTransport;
use mortis_fetch::{Body, Engine, ProxyConfig, Request, Transport};
use mortis_kernel::Capabilities;
use mortis_plan::{Outcome, Restrict};
use mortis_store::digest::{ChecksumFilter, HashAlgo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn e2_02_ssl_cert_file_empty_keeps_roots_and_invalid_path_surfaces_diagnostic() {
    const CHILD_MODE: &str = "MORTIS_W3_TLS_CHILD";
    if let Ok(mode) = std::env::var(CHILD_MODE) {
        match mode.as_str() {
            "empty" => {
                let t = HttpTransport::new();
                assert_eq!(
                    t.tls_root_diagnostic(),
                    None,
                    "empty SSL_CERT_FILE=\"\" must not report empty-root diagnostic"
                );
            }
            "missing" => {
                let t = HttpTransport::new().with_proxy(ProxyConfig::default());
                let diag = t
                    .tls_root_diagnostic()
                    .expect("missing SSL_CERT_FILE must capture explicit diagnostic");
                assert!(diag.contains("SSL_CERT_FILE="), "{diag}");
                assert!(diag.contains("does-not-exist.pem"), "{diag}");

                // Attempting an HTTPS request must surface the explicit diagnostic
                // rather than an opaque `UnknownIssuer` handshake error.
                run_async(async {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    let _accept = tokio::spawn(async move {
                        let _ = listener.accept().await;
                    });
                    let err = t
                        .get(&Request::get(format!("https://{addr}/test.tar.gz")))
                        .await
                        .unwrap_err();
                    let msg = err.to_string();
                    assert!(msg.contains("SSL_CERT_FILE="), "got opaque error: {msg}");
                    assert!(msg.contains("does-not-exist.pem"), "{msg}");
                });
            }
            other => panic!("unexpected mode {other}"),
        }
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let st_empty = Command::new(&exe)
        .args([
            "--exact",
            "e2_02_ssl_cert_file_empty_keeps_roots_and_invalid_path_surfaces_diagnostic",
            "--nocapture",
        ])
        .env(CHILD_MODE, "empty")
        .env("SSL_CERT_FILE", "")
        .env("SSL_CERT_DIR", "")
        .status()
        .unwrap();
    assert!(st_empty.success(), "empty SSL_CERT_FILE child failed");

    let st_missing = Command::new(&exe)
        .args([
            "--exact",
            "e2_02_ssl_cert_file_empty_keeps_roots_and_invalid_path_surfaces_diagnostic",
            "--nocapture",
        ])
        .env(CHILD_MODE, "missing")
        .env("SSL_CERT_FILE", "/nonexistent/mortis-does-not-exist.pem")
        .env_remove("SSL_CERT_DIR")
        .status()
        .unwrap();
    assert!(st_missing.success(), "missing SSL_CERT_FILE child failed");
}

#[test]
fn e2_03_e2_08_http_transport_from_make_conf_and_empty_env_disable() {
    const CHILD_MODE: &str = "MORTIS_W3_PROXY_CHILD";
    if let Ok(mode) = std::env::var(CHILD_MODE) {
        run_async(async {
            let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = proxy_listener.local_addr().unwrap();
            let proxy_hit = Arc::new(AtomicBool::new(false));
            let proxy_hit_bg = Arc::clone(&proxy_hit);
            let proxy_task = tokio::spawn(async move {
                if let Ok((mut sock, _)) = proxy_listener.accept().await {
                    proxy_hit_bg.store(true, Ordering::SeqCst);
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied",
                        )
                        .await;
                }
            });

            let direct_srv = MockServer::start(|_, _| HttpReply::ok(b"direct!".to_vec())).await;

            let make_conf =
                BTreeMap::from([("http_proxy".to_owned(), format!("http://{proxy_addr}"))]);
            let transport = HttpTransport::from_make_conf(&make_conf);
            let url = format!("{}/pkg.tar", direct_srv.base);
            let mut resp = transport.get(&Request::get(&url)).await.unwrap();
            assert_eq!(resp.status, 200);
            let mut body = Vec::new();
            while let Some(chunk) = resp.body.next_chunk().await.unwrap() {
                body.extend_from_slice(&chunk);
            }
            proxy_task.abort();

            match mode.as_str() {
                "make_conf" => {
                    assert!(
                        proxy_hit.load(Ordering::SeqCst),
                        "make.conf http_proxy must be used"
                    );
                    assert_eq!(body, b"proxied");
                }
                "env_disabled" => {
                    assert!(
                        !proxy_hit.load(Ordering::SeqCst),
                        "explicit empty http_proxy=\"\" must disable make.conf/HTTP_PROXY/ALL_PROXY"
                    );
                    assert_eq!(body, b"direct!");
                }
                other => panic!("unexpected mode {other}"),
            }
        });
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let st_mc = Command::new(&exe)
        .args([
            "--exact",
            "e2_03_e2_08_http_transport_from_make_conf_and_empty_env_disable",
            "--nocapture",
        ])
        .env(CHILD_MODE, "make_conf")
        .env_remove("http_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("no_proxy")
        .env_remove("NO_PROXY")
        .status()
        .unwrap();
    assert!(st_mc.success(), "make_conf proxy child failed");

    let st_dis = Command::new(&exe)
        .args([
            "--exact",
            "e2_03_e2_08_http_transport_from_make_conf_and_empty_env_disable",
            "--nocapture",
        ])
        .env(CHILD_MODE, "env_disabled")
        .env("http_proxy", "")
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env_remove("no_proxy")
        .env_remove("NO_PROXY")
        .status()
        .unwrap();
    assert!(st_dis.success(), "env_disabled proxy child failed");
}

#[test]
fn e2_13_engine_honors_resume_min_size_and_checksum_filter_with_strong_floor() {
    run_async(async {
        let dir = TempDir::new("w3-e2-13");
        let payload: Vec<u8> = (0u8..=255).cycle().take(2048).collect();
        let saw_range = Arc::new(AtomicBool::new(false));
        let saw_range_bg = Arc::clone(&saw_range);
        let payload_bg = payload.clone();
        let srv = MockServer::start(move |req, _| {
            if req.range.as_deref() == Some("bytes=1000-") {
                saw_range_bg.store(true, Ordering::SeqCst);
            }
            HttpReply::ranged(&payload_bg, req.range.as_deref(), None, true)
        })
        .await;

        // 1. Partial file of 1000 bytes is resumed when resume_min_size = 512.
        let d = dist(
            "small.tar",
            &payload,
            vec![format!("{}/small.tar", srv.base)],
            Restrict::default(),
        );
        let temp_path = dir.distdir().join("small.tar.__download__");
        common::write_partial(&temp_path, &payload[..1000]);
        let m = manifest(&dir, vec![], vec![d], vec![]);
        let report = Engine::new(
            HttpTransport::new().with_proxy(ProxyConfig::default()),
            fast_opts(),
        )
        .with_resume_min_size(512)
        .with_checksum_filter(ChecksumFilter::default())
        .run(&m, &Capabilities::default())
        .await
        .unwrap();
        assert!(report.is_success(), "{report:?}");
        assert!(
            saw_range.load(Ordering::SeqCst),
            "expected Range: bytes=1000- resume under custom resume_min_size=512"
        );
        assert_eq!(fs::read(dir.distdir().join("small.tar")).unwrap(), payload);

        // 2. ChecksumFilter `-* sha512` skips corrupt BLAKE2B and verifies SHA512.
        let mut d_filt = dist(
            "filtered.tar",
            &payload,
            vec![format!("{}/filtered.tar", srv.base)],
            Restrict::default(),
        );
        d_filt.digests.insert("BLAKE2B".into(), "00".repeat(64));
        d_filt
            .digests
            .insert("MD5".into(), HashAlgo::Md5.hex_digest(&payload));
        let m_filt = manifest(&dir, vec![], vec![d_filt.clone()], vec![]);

        let rep_ok = Engine::new(
            HttpTransport::new().with_proxy(ProxyConfig::default()),
            fast_opts(),
        )
        .with_checksum_filter(ChecksumFilter::parse("-* sha512"))
        .run(&m_filt, &Capabilities::default())
        .await
        .unwrap();
        assert_eq!(rep_ok.items[0].outcome, Outcome::Fetched, "{rep_ok:?}");

        // 3. ChecksumFilter `-* md5` MUST retain DigestPolicy::StrongRequired floor
        //    (keeps strongest strong digest BLAKE2B, rejecting corrupt distfile!).
        let _ = fs::remove_file(dir.distdir().join("filtered.tar"));
        let rep_floor = Engine::new(
            HttpTransport::new().with_proxy(ProxyConfig::default()),
            fast_opts(),
        )
        .with_checksum_filter(ChecksumFilter::parse("-* md5"))
        .run(&m_filt, &Capabilities::default())
        .await
        .unwrap();
        assert_eq!(
            rep_floor.items[0].outcome,
            Outcome::Invalid,
            "StrongRequired floor must reject corrupt BLAKE2B even under PORTAGE_CHECKSUM_FILTER=\"-* md5\": {rep_floor:?}"
        );
    });
}
