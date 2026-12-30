use std::fs;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mortis_store::config::{BinrepoConfig, PortageConfig};
use mortis_store::packages::{edb_binhost_packages_path, load_binpkgs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::http::HttpTransport;
use crate::proxy::ProxyConfig;

fn run_rt<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn http_date_matches_rfc7231_vectors() {
    assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(
        format_http_date(1_700_000_000),
        "Tue, 14 Nov 2023 22:13:20 GMT"
    );
    assert_eq!(
        format_http_date(1_709_251_200),
        "Fri, 01 Mar 2024 00:00:00 GMT"
    );
}

#[test]
fn par3_loopback_http_initial_ttl_304_200_refresh_and_frozen() {
    run_rt(async {
        let dir = std::env::temp_dir().join(format!("mortis-par3-binhost-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        #[derive(Clone)]
        struct ServerState {
            mode: Arc<Mutex<&'static str>>,
            reqs: Arc<Mutex<Vec<String>>>,
            hits: Arc<AtomicUsize>,
        }
        let state = ServerState {
            mode: Arc::new(Mutex::new("v1")),
            reqs: Arc::new(Mutex::new(Vec::new())),
            hits: Arc::new(AtomicUsize::new(0)),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_bg = state.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let st = st_bg.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 512];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    st.hits.fetch_add(1, Ordering::SeqCst);
                    st.reqs.lock().unwrap().push(head);
                    let mode = *st.mode.lock().unwrap();
                    let reply = match mode {
                        "v1" => {
                            let body = concat!(
                                "VERSION: 0\n",
                                "TIMESTAMP: 1700000000\n",
                                "TTL: 3600\n",
                                "\n",
                                "CPV: app-misc/hello-1.0\n",
                                "SLOT: 0\n",
                                "SIZE: 128\n",
                                "SHA512: aaaa\n",
                            );
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        "304" => {
                            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_owned()
                        }
                        "v2" => {
                            let body = concat!(
                                "VERSION: 0\n",
                                "TIMESTAMP: 1700009000\n",
                                "TTL: 3600\n",
                                "\n",
                                "CPV: app-misc/hello-2.0\n",
                                "SLOT: 0\n",
                                "SIZE: 256\n",
                                "SHA512: bbbb\n",
                            );
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        _ => unreachable!(),
                    };
                    let _ = sock.write_all(reply.as_bytes()).await;
                });
            }
        });

        let sync_uri = format!("http://{addr}/amd64");
        let mut cfg = PortageConfig {
            root: dir.clone(),
            pkgdir: dir.join("pkgdir"),
            binrepos: vec![BinrepoConfig {
                name: "testbin".into(),
                sync_uri: sync_uri.clone(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let transport = HttpTransport::new().with_proxy(ProxyConfig::default());
        let cache_path = edb_binhost_packages_path(&dir, &sync_uri);

        // 1. Initial fetch -> 200 OK, lands cached index with DOWNLOAD_TIMESTAMP.
        let r1 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_000_100),
            },
        )
        .await;
        assert_eq!(r1.outcomes["testbin"], BinhostRefreshOutcome::Refreshed);
        assert_eq!(state.hits.load(Ordering::SeqCst), 1);
        assert!(cache_path.is_file());
        assert_eq!(fs::metadata(&cache_path).unwrap().mode() & 0o777, 0o644);
        let idx1 = load_binpkgs(&cfg).unwrap();
        assert_eq!(idx1.packages.len(), 1);
        assert_eq!(idx1.packages[0].cpv.to_string(), "app-misc/hello-1.0");

        // 2. Within TTL (100s later, TTL=3600) -> ZERO HTTP requests!
        let r2 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_000_200),
            },
        )
        .await;
        assert_eq!(r2.outcomes["testbin"], BinhostRefreshOutcome::FreshTtl);
        assert_eq!(
            state.hits.load(Ordering::SeqCst),
            1,
            "TTL cache hit must NOT contact HTTP server"
        );

        // 3. After TTL expires -> sends If-Modified-Since -> 304 Not Modified preserves cache & updates TTL!
        *state.mode.lock().unwrap() = "304";
        let r3 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_004_000),
            },
        )
        .await;
        assert_eq!(r3.outcomes["testbin"], BinhostRefreshOutcome::NotModified);
        assert_eq!(state.hits.load(Ordering::SeqCst), 2);
        let ims_req = state.reqs.lock().unwrap()[1].to_ascii_lowercase();
        assert!(
            ims_req.contains("if-modified-since: tue, 14 nov 2023 22:13:25 gmt"),
            "expected If-Modified-Since (TIMESTAMP+5), got:\n{ims_req}"
        );
        // Cached v1 still intact, and renewed TTL prevents another request 60s later.
        let idx3 = load_binpkgs(&cfg).unwrap();
        assert_eq!(idx3.packages[0].cpv.to_string(), "app-misc/hello-1.0");
        let r3_fresh = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_004_060),
            },
        )
        .await;
        assert_eq!(
            r3_fresh.outcomes["testbin"],
            BinhostRefreshOutcome::FreshTtl
        );
        assert_eq!(state.hits.load(Ordering::SeqCst), 2);

        // 4. After renewed TTL expires -> 200 OK refreshes cache to v2.
        *state.mode.lock().unwrap() = "v2";
        let r4 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_010_000),
            },
        )
        .await;
        assert_eq!(r4.outcomes["testbin"], BinhostRefreshOutcome::Refreshed);
        assert_eq!(state.hits.load(Ordering::SeqCst), 3);
        let idx4 = load_binpkgs(&cfg).unwrap();
        assert_eq!(idx4.packages.len(), 1);
        assert_eq!(idx4.packages[0].cpv.to_string(), "app-misc/hello-2.0");

        // 5. frozen = true skips HTTP completely even when TTL expired or cache deleted.
        cfg.binrepos[0].frozen = true;
        let r5 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_800_000_000),
            },
        )
        .await;
        assert_eq!(r5.outcomes["testbin"], BinhostRefreshOutcome::Frozen);
        assert_eq!(
            state.hits.load(Ordering::SeqCst),
            3,
            "frozen binrepo must NEVER hit HTTP"
        );

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    });
}

#[test]
fn par3_confines_cache_path_inside_root_and_rejects_symlink_leaf() {
    let dir = std::env::temp_dir().join(format!("mortis-par3-confine-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let guest_root = dir.join("guest");
    let host_outside = dir.join("outside");
    fs::create_dir_all(&guest_root).unwrap();
    fs::create_dir_all(&host_outside).unwrap();

    // Guest symlink `<ROOT>/var -> /etc` must resolve INSIDE `<ROOT>/etc`, NEVER host `/etc`.
    symlink("/etc", guest_root.join("var")).unwrap();
    let raw = edb_binhost_packages_path(&guest_root, "https://bin.example/amd64");
    let confined = resolve_in_root_non_symlink(&guest_root, &raw).unwrap();
    assert!(
        confined.starts_with(&guest_root),
        "escaped guest root: {}",
        confined.display()
    );
    assert_eq!(
        confined,
        guest_root.join("etc/cache/edb/binhost/bin.example/amd64/Packages")
    );

    // Symlink leaf at `Packages` MUST be rejected.
    fs::create_dir_all(confined.parent().unwrap()).unwrap();
    symlink(host_outside.join("pwn"), &confined).unwrap();
    let err = resolve_in_root_non_symlink(&guest_root, &raw).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn par3_rejects_oversized_packages_and_preserves_clearsigned_bytes() {
    run_rt(async {
        let dir =
            std::env::temp_dir().join(format!("mortis-par3-signed-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let signed_body = concat!(
            "-----BEGIN PGP SIGNED MESSAGE-----\n",
            "Hash: SHA512\n\n",
            "VERSION: 0\n",
            "TIMESTAMP: 1700000000\n",
            "TTL: 3600\n\n",
            "CPV: app-misc/signed-1.0\n",
            "SLOT: 0\n",
            "SIZE: 64\n",
            "SHA512: aaaa\n",
            "-----BEGIN PGP SIGNATURE-----\n",
            "FAKE-SIG-BYTES\n",
            "-----END PGP SIGNATURE-----\n",
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 512];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let reply = if head.starts_with("GET /oversized/Packages ") {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            MAX_PACKAGES_BYTES + 1
                        )
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{signed_body}",
                            signed_body.len()
                        )
                    };
                    let _ = sock.write_all(reply.as_bytes()).await;
                });
            }
        });

        let signed_uri = format!("http://{addr}/signed");
        let over_uri = format!("http://{addr}/oversized");
        let cfg = PortageConfig {
            root: dir.clone(),
            pkgdir: dir.join("pkgdir"),
            binrepos: vec![
                BinrepoConfig {
                    name: "signed".into(),
                    sync_uri: signed_uri.clone(),
                    ..Default::default()
                },
                BinrepoConfig {
                    name: "oversized".into(),
                    sync_uri: over_uri.clone(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let transport = HttpTransport::new().with_proxy(ProxyConfig::default());
        let report = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_000_500),
            },
        )
        .await;
        assert_eq!(report.outcomes["signed"], BinhostRefreshOutcome::Refreshed);
        assert!(matches!(
            report.outcomes["oversized"],
            BinhostRefreshOutcome::Failed(ref msg) if msg.contains("limit")
        ));

        // Clearsigned bytes MUST NOT be mutated with DOWNLOAD_TIMESTAMP (preserving signature).
        let landed = fs::read_to_string(edb_binhost_packages_path(&dir, &signed_uri)).unwrap();
        assert_eq!(landed, signed_body);
        assert!(!edb_binhost_packages_path(&dir, &over_uri).exists());

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    });
}

#[test]
fn m18_local_file_and_bare_path_binhosts_refresh_while_ssh_ftp_skip() {
    run_rt(async {
        let dir = std::env::temp_dir().join(format!("mortis-m18-file-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let src_file = dir.join("srv/binhost-a");
        let src_bare = dir.join("srv/binhost-b");
        fs::create_dir_all(&src_file).unwrap();
        fs::create_dir_all(&src_bare).unwrap();

        let make_idx = |ts: i64, ver: &str| {
            format!(
                "VERSION: 0\nTIMESTAMP: {ts}\nTTL: 300\n\n\
                 CPV: app-misc/localbh-{ver}\nPATH: app-misc/localbh-{ver}.gpkg.tar\nSIZE: 64\nSHA512: aa\n"
            )
        };
        fs::write(src_file.join("Packages"), make_idx(1_700_000_000, "1.0")).unwrap();
        fs::write(src_bare.join("Packages"), make_idx(1_700_000_000, "1.0")).unwrap();

        let file_uri = format!("file://{}", src_file.display());
        let bare_uri = src_bare.to_string_lossy().into_owned();
        let cfg = PortageConfig {
            root: dir.clone(),
            pkgdir: dir.join("pkgdir"),
            binrepos: vec![
                BinrepoConfig {
                    name: "local-file".into(),
                    sync_uri: file_uri.clone(),
                    ..Default::default()
                },
                BinrepoConfig {
                    name: "local-bare".into(),
                    sync_uri: bare_uri.clone(),
                    ..Default::default()
                },
                BinrepoConfig {
                    name: "ssh-skip".into(),
                    sync_uri: "ssh://bin.example/amd64".into(),
                    ..Default::default()
                },
                BinrepoConfig {
                    name: "ftp-skip".into(),
                    sync_uri: "ftp://bin.example/amd64".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let transport = HttpTransport::new().with_proxy(ProxyConfig::default());

        let r1 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_000_100),
            },
        )
        .await;
        assert_eq!(r1.outcomes["local-file"], BinhostRefreshOutcome::Refreshed);
        assert_eq!(r1.outcomes["local-bare"], BinhostRefreshOutcome::Refreshed);
        assert_eq!(
            r1.outcomes["ssh-skip"],
            BinhostRefreshOutcome::SkippedNonHttp
        );
        assert_eq!(
            r1.outcomes["ftp-skip"],
            BinhostRefreshOutcome::SkippedNonHttp
        );
        assert!(edb_binhost_packages_path(&dir, &file_uri).is_file());
        assert!(edb_binhost_packages_path(&dir, &bare_uri).is_file());

        // Within TTL -> FreshTtl.
        let r2 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_000_200),
            },
        )
        .await;
        assert_eq!(r2.outcomes["local-file"], BinhostRefreshOutcome::FreshTtl);

        // After TTL with identical TIMESTAMP -> NotModified.
        let r3 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_001_000),
            },
        )
        .await;
        assert_eq!(
            r3.outcomes["local-file"],
            BinhostRefreshOutcome::NotModified
        );

        // Downgrade TIMESTAMP -> refused with warning, keeps v1.0 cache.
        fs::write(src_file.join("Packages"), make_idx(1_600_000_000, "0.9")).unwrap();
        let r4 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_002_000),
            },
        )
        .await;
        assert_eq!(
            r4.outcomes["local-file"],
            BinhostRefreshOutcome::NotModified
        );
        assert!(
            r4.warnings
                .iter()
                .any(|w| w.contains("refusing older remote Packages TIMESTAMP")),
            "expected downgrade warning, got {:?}",
            r4.warnings
        );
        let cached = fs::read_to_string(edb_binhost_packages_path(&dir, &file_uri)).unwrap();
        assert!(cached.contains("localbh-1.0") && !cached.contains("localbh-0.9"));

        // Unsupported VERSION: 1 -> Failed, preserves prior cache.
        fs::write(
            src_file.join("Packages"),
            "VERSION: 1\nTIMESTAMP: 1700009000\n\nCPV: app-misc/future-1.0\n",
        )
        .unwrap();
        let r5 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_003_000),
            },
        )
        .await;
        assert!(matches!(
            r5.outcomes["local-file"],
            BinhostRefreshOutcome::Failed(ref msg) if msg.contains("VERSION")
        ));

        // Missing TIMESTAMP -> Failed, preserves prior cache.
        fs::write(
            src_file.join("Packages"),
            "VERSION: 0\n\nCPV: app-misc/nots-1.0\n",
        )
        .unwrap();
        let r6 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_004_000),
            },
        )
        .await;
        assert!(matches!(
            r6.outcomes["local-file"],
            BinhostRefreshOutcome::Failed(ref msg) if msg.contains("missing TIMESTAMP")
        ));

        // Newer TIMESTAMP -> Refreshed to v2.0.
        fs::write(src_file.join("Packages"), make_idx(1_700_005_000, "2.0")).unwrap();
        let r7 = refresh_binhost_indexes(
            &transport,
            &cfg,
            &BinhostRefreshOptions {
                refresh: true,
                now_unix: Some(1_700_005_100),
            },
        )
        .await;
        assert_eq!(r7.outcomes["local-file"], BinhostRefreshOutcome::Refreshed);
        let updated = fs::read_to_string(edb_binhost_packages_path(&dir, &file_uri)).unwrap();
        assert!(updated.contains("localbh-2.0"));

        let _ = fs::remove_dir_all(&dir);
    });
}
