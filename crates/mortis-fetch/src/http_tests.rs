use super::*;
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn redirect_locations_query_fragment_and_host_headers_follow_rfc() {
    let base: Uri = "https://u:p@h.example:8443/a/b/file.tar?x=1"
        .parse()
        .unwrap();
    assert_eq!(host_header(base.authority().unwrap()), "h.example:8443");
    let v6: Uri = "http://[::1]:8080/x".parse().unwrap();
    assert_eq!(host_header(v6.authority().unwrap()), "[::1]:8080");
    let cases = [
        ("http://o/x", "http://o/x"),
        ("http://o/x#sec", "http://o/x"),
        ("//cdn/x#frag", "https://cdn/x"),
        ("/root/x", "https://h.example:8443/root/x"),
        ("/root/x#top", "https://h.example:8443/root/x"),
        (
            "/dl?next=https://x#end",
            "https://h.example:8443/dl?next=https://x",
        ),
        (
            "sib.tar?u=http://y#z",
            "https://h.example:8443/a/b/sib.tar?u=http://y",
        ),
        ("?token=1", "https://h.example:8443/a/b/file.tar?token=1"),
        (
            "?token=1#frag",
            "https://h.example:8443/a/b/file.tar?token=1",
        ),
        ("#onlyfrag", "https://h.example:8443/a/b/file.tar?x=1"),
        ("../c.tar?v=2#f", "https://h.example:8443/a/c.tar?v=2"),
    ];
    for (loc, want) in cases {
        assert_eq!(resolve_location(&base, loc), want, "{loc}");
    }
}

#[test]
fn https_to_http_redirect_downgrade_is_rejected_without_leaking_creds() {
    let https_base: Uri = "https://binhost.example/dir/file.tar.gz".parse().unwrap();

    for loc in [
        "http://evil.example/file.tar.gz",
        "HTTP://u:secret@evil.example/file.tar.gz#frag",
    ] {
        let err = validate_redirect(&https_base, loc).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("downgrade"), "expected downgrade error: {msg}");
        assert!(!msg.contains("secret"), "credential leaked: {msg}");
    }

    // HTTPS -> HTTPS (including query-only + fragment) is allowed.
    assert_eq!(
        validate_redirect(&https_base, "?token=1#frag").unwrap(),
        "https://binhost.example/dir/file.tar.gz?token=1"
    );
    assert_eq!(
        validate_redirect(&https_base, "https://cdn.example/f").unwrap(),
        "https://cdn.example/f"
    );

    // HTTP -> HTTPS upgrade is allowed.
    let http_base: Uri = "http://mirror.example/dir/file.tar.gz".parse().unwrap();
    assert_eq!(
        validate_redirect(&http_base, "https://mirror.example/dir/file.tar.gz").unwrap(),
        "https://mirror.example/dir/file.tar.gz"
    );
}

fn run_rt<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

async fn read_head(sock: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading HTTP request head");
        buf.extend_from_slice(&tmp[..n]);
    }
    String::from_utf8(buf).unwrap()
}

async fn spawn_one_shot(
    response: impl Into<Vec<u8>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bytes = response.into();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let head = read_head(&mut sock).await;
        sock.write_all(&bytes).await.unwrap();
        head
    });
    (addr, handle)
}

#[test]
fn http_proxy_sends_absolute_uri_proxy_auth_and_honors_no_proxy() {
    run_rt(async {
        let (proxy_addr, proxy_task) = spawn_one_shot(
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied",
        )
        .await;
        let (direct_addr, direct_task) = spawn_one_shot(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect",
        )
        .await;

        let cfg = ProxyConfig::from_lookup(|k| match k {
            "http_proxy" => Some(format!("http://puser:ppass@{proxy_addr}")),
            "no_proxy" => Some(format!("127.0.0.1:{}", direct_addr.port())),
            _ => None,
        });
        let transport = HttpTransport::with_test_config(Some(cfg), None);

        // 1. Proxied HTTP request: absolute-form target (without userinfo@),
        //    Proxy-Authorization, and target Authorization.
        let mut resp = transport
            .get(&Request::get(
                "http://tuser:tpass@binhost.invalid:8080/dir/pkg.gpkg.tar?v=1",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.body.next_chunk().await.unwrap().as_deref(),
            Some(&b"proxied"[..])
        );
        let proxy_head = proxy_task.await.unwrap();
        assert!(
            proxy_head
                .starts_with("GET http://binhost.invalid:8080/dir/pkg.gpkg.tar?v=1 HTTP/1.1\r\n"),
            "expected absolute-URI request without userinfo@:\n{proxy_head}"
        );
        assert!(
            proxy_head.contains("proxy-authorization: Basic cHVzZXI6cHBhc3M=\r\n"),
            "missing Proxy-Authorization:\n{proxy_head}"
        );
        assert!(
            proxy_head.contains("authorization: Basic dHVzZXI6dHBhc3M=\r\n"),
            "missing target Authorization:\n{proxy_head}"
        );

        // 2. NO_PROXY matching host:port bypasses proxy and hits direct server.
        let mut resp2 = transport
            .get(&Request::get(format!("http://{direct_addr}/bypass")))
            .await
            .unwrap();
        assert_eq!(resp2.status, 200);
        assert_eq!(
            resp2.body.next_chunk().await.unwrap().as_deref(),
            Some(&b"direct"[..])
        );
        let direct_head = direct_task.await.unwrap();
        assert!(
            direct_head.starts_with("GET /bypass HTTP/1.1\r\n"),
            "{direct_head}"
        );
        assert!(
            !direct_head
                .to_ascii_lowercase()
                .contains("proxy-authorization")
        );
    });
}

#[test]
fn https_proxy_sends_connect_tunnel_then_tls_client_hello() {
    run_rt(async {
        // Case A: Proxy accepts CONNECT 200 -> client immediately initiates TLS ClientHello.
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut sock, _) = proxy.accept().await.unwrap();
            let head = read_head(&mut sock).await;
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut tls_hdr = [0u8; 3];
            sock.read_exact(&mut tls_hdr).await.unwrap();
            (head, tls_hdr)
        });

        let cfg = ProxyConfig::from_lookup(|k| {
            (k == "https_proxy").then(|| format!("http://puser:psecret@{proxy_addr}"))
        });
        let transport = HttpTransport::with_test_config(Some(cfg), None);
        let err = transport
            .get(&Request::get("https://origin.invalid:8443/a.gpkg.tar"))
            .await
            .unwrap_err();
        // After reading 3 bytes of ClientHello, mock proxy drops the socket -> TLS error.
        assert!(matches!(err, TransportError::Network(_)), "{err:?}");
        assert!(!err.to_string().contains("psecret"));

        let (head, tls_hdr) = proxy_task.await.unwrap();
        assert!(
            head.starts_with("CONNECT origin.invalid:8443 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains("Host: origin.invalid:8443\r\n"), "{head}");
        assert!(
            head.contains("Proxy-Authorization: Basic cHVzZXI6cHNlY3JldA==\r\n"),
            "{head}"
        );
        // TLS Handshake record (0x16) with TLS record version 0x03 0x01..=0x03.
        assert_eq!(tls_hdr[0], 0x16, "expected TLS ClientHello after CONNECT");
        assert_eq!(tls_hdr[1], 0x03);

        // Case B: Proxy rejects CONNECT with 407 -> error never leaks proxy secret.
        let (addr407, task407) = spawn_one_shot(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n").await;
        let cfg407 = ProxyConfig::from_lookup(|k| {
            (k == "https_proxy").then(|| format!("http://puser:psecret@{addr407}"))
        });
        let t407 = HttpTransport::with_test_config(Some(cfg407), None);
        let err407 = t407
            .get(&Request::get("https://origin.invalid/a.gpkg.tar"))
            .await
            .unwrap_err();
        task407.await.unwrap();
        let msg = err407.to_string();
        assert!(msg.contains("407"), "{msg}");
        assert!(!msg.contains("psecret"), "{msg}");
        assert!(!msg.contains("puser"), "{msg}");
    });
}

#[test]
fn netrc_auth_fallback_and_cross_origin_redirect_strips_url_credentials() {
    run_rt(async {
        let dir = std::env::temp_dir().join(format!("mortis-http-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let netrc = dir.join(".netrc");
        std::fs::write(&netrc, "machine 127.0.0.1 login nuser password npass\n").unwrap();
        std::fs::set_permissions(&netrc, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Server 1 redirects to Server 2 (different port = different origin).
        let (addr2, s2) =
            spawn_one_shot(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        let (addr1, s1) = spawn_one_shot(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr2}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ))
        .await;

        // Request with userinfo@ to srv1; srv1 redirects to srv2 (no netrc -> auth stripped).
        let no_netrc = dir.join("missing-netrc");
        let t1 = HttpTransport::with_test_config(Some(ProxyConfig::default()), Some(no_netrc));
        let resp = t1
            .get(&Request::get(format!(
                "http://urluser:urlpass@{addr1}/start"
            )))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        let h1 = s1.await.unwrap();
        let h2 = s2.await.unwrap();
        assert!(
            h1.contains("authorization: Basic dXJsdXNlcjp1cmxwYXNz\r\n"),
            "initial host must receive userinfo@ Basic auth:\n{h1}"
        );
        assert!(
            !h2.to_ascii_lowercase().contains("authorization:"),
            "cross-origin redirect must NOT forward userinfo@ credentials:\n{h2}"
        );

        // Plaintext `http://` MUST NOT send `.netrc` credentials (neither
        // explicit `machine` nor `default` stanzas).
        std::fs::write(
            &netrc,
            "machine 127.0.0.1 login nuser password npass\n\
             machine a.example login auser password apass\n\
             machine b.example login buser password bpass\n\
             default login duser password dpass\n",
        )
        .unwrap();
        std::fs::set_permissions(&netrc, std::fs::Permissions::from_mode(0o600)).unwrap();

        let (addr3, s3) =
            spawn_one_shot(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        let t2 = HttpTransport::with_test_config(Some(ProxyConfig::default()), Some(netrc));
        let resp3 = t2
            .get(&Request::get(format!("http://{addr3}/private")))
            .await
            .unwrap();
        assert_eq!(resp3.status, 200);
        let h3 = s3.await.unwrap();
        assert!(
            !h3.to_ascii_lowercase().contains("authorization:"),
            "plaintext http:// must NOT send .netrc credentials:\n{h3}"
        );

        // (a) HTTPS `.netrc` ignores `default` stanza for unlisted hosts.
        let mut st_def = AuthState::default();
        let u_def: Uri = "https://other.example/file".parse().unwrap();
        assert_eq!(t2.resolve_auth(&u_def, &mut st_def).await, None);

        // (b) Plaintext `http://` never reads `.netrc` even for a matching machine.
        let mut st_http = AuthState::default();
        let u_http: Uri = "http://a.example/file".parse().unwrap();
        assert_eq!(t2.resolve_auth(&u_http, &mut st_http).await, None);

        // (c) HTTPS same-origin sends `a.example` creds, cross-origin redirect
        //     `https://a.example -> https://b.example` does NOT attach `b.example`'s
        //     `.netrc` creds, and bounce-back to `https://a.example` stays stripped.
        let mut st_redir = AuthState::default();
        let u_a1: Uri = "https://a.example/start".parse().unwrap();
        assert_eq!(
            t2.resolve_auth(&u_a1, &mut st_redir).await.as_deref(),
            Some("Basic YXVzZXI6YXBhc3M=")
        );
        let u_a2: Uri = validate_redirect(&u_a1, "/same-origin")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            t2.resolve_auth(&u_a2, &mut st_redir).await.as_deref(),
            Some("Basic YXVzZXI6YXBhc3M=")
        );
        let u_b: Uri = validate_redirect(&u_a2, "https://b.example/target")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            t2.resolve_auth(&u_b, &mut st_redir).await,
            None,
            "cross-origin redirect https://a -> https://b must NOT attach b's .netrc creds"
        );
        let u_bounce: Uri = validate_redirect(&u_b, "https://a.example/bounce")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            t2.resolve_auth(&u_bounce, &mut st_redir).await,
            None,
            "bounce-back after cross-origin redirect must NOT re-attach .netrc creds"
        );

        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn redirect_status_allowlist_blocks_300_304_and_305_use_proxy() {
    for allowed in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::SEE_OTHER,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        assert!(is_followed_redirect(allowed), "{allowed} should follow");
    }
    for blocked in [
        StatusCode::MULTIPLE_CHOICES,
        StatusCode::NOT_MODIFIED,
        StatusCode::USE_PROXY,
    ] {
        assert!(!is_followed_redirect(blocked), "{blocked} must NOT follow");
    }

    run_rt(async {
        let (target_addr, target_task) = spawn_one_shot(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nevil",
        )
        .await;
        let (redir_addr, redir_task) = spawn_one_shot(format!(
            "HTTP/1.1 305 Use Proxy\r\nLocation: http://{target_addr}/hijack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ))
        .await;

        let transport = HttpTransport::with_test_config(Some(ProxyConfig::default()), None);
        let resp = transport
            .get(&Request::get(format!("http://{redir_addr}/start")))
            .await
            .unwrap();
        assert_eq!(resp.status, 305, "305 Use Proxy must not be followed");
        redir_task.await.unwrap();
        assert!(
            !target_task.is_finished(),
            "305 Location target must never be contacted"
        );
        target_task.abort();
    });
}

#[test]
fn aggregate_redirect_chain_deadline_aborts_slow_redirect_hops() {
    run_rt(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for hop in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let _ = read_head(&mut sock).await;
                tokio::time::sleep(Duration::from_millis(60)).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{addr}/hop-{hop}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut transport = HttpTransport::with_test_config(Some(ProxyConfig::default()), None);
        transport.redirect_timeout_override = Some(Duration::from_millis(120));
        let err = transport
            .get(&Request::get(format!("http://{addr}/start")))
            .await
            .unwrap_err();
        assert_eq!(err, TransportError::Timeout);
        srv.abort();
    });
}

#[test]
fn low_speed_detector_aborts_trickle_and_burst_then_trickle_without_false_ttfb_abort() {
    run_rt(async {
        let t0 = tokio::time::Instant::now();
        let win = Duration::from_secs(60);

        // 1. Slow TTFB (50s) followed by healthy chunk -> accepted.
        let mut d_ttfb = LowSpeedDetector::new(t0, win, 512);
        assert_eq!(d_ttfb.record(t0 + Duration::from_secs(50), 65_536), Ok(()));
        assert_eq!(d_ttfb.record(t0 + Duration::from_secs(65), 65_536), Ok(()));

        // 2. Pure slow-loris trickle (10 B every 5s) -> allowed before 60s, aborts at 60s.
        let mut d_trickle = LowSpeedDetector::new(t0, win, 512);
        for s in (5..60).step_by(5) {
            assert_eq!(d_trickle.record(t0 + Duration::from_secs(s), 10), Ok(()));
        }
        assert_eq!(
            d_trickle.record(t0 + Duration::from_secs(60), 10),
            Err(TransportError::Timeout)
        );

        // 3. Burst (1 MiB at t=0) then trickle (1 B every 10s) -> aborts once burst
        //    rolls out of the 60s window!
        let mut d_burst = LowSpeedDetector::new(t0, win, 512);
        assert_eq!(d_burst.record(t0, 1 << 20), Ok(()));
        for s in (10..=60).step_by(10) {
            assert_eq!(d_burst.record(t0 + Duration::from_secs(s), 1), Ok(()));
        }
        assert_eq!(
            d_burst.record(t0 + Duration::from_secs(61), 1),
            Err(TransportError::Timeout)
        );

        // 4. End-to-end HttpBody slow-loris trickle over TCP aborts in ~100ms.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_head(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n")
                .await;
            for _ in 0..50 {
                if sock.write_all(b"x").await.is_err() {
                    break;
                }
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        });

        let mut transport = HttpTransport::with_test_config(Some(ProxyConfig::default()), None);
        transport.idle_timeout_override = Some(Duration::from_secs(2));
        transport.low_speed_override = Some((Duration::from_millis(100), 512));
        let mut resp = transport
            .get(&Request::get(format!("http://{addr}/trickle")))
            .await
            .unwrap();
        let mut got = None;
        loop {
            match resp.body.next_chunk().await {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) => {
                    got = Some(e);
                    break;
                }
            }
        }
        assert_eq!(got, Some(TransportError::Timeout));
        srv.abort();
    });
}

#[test]
fn sec7_loopback_https_cross_origin_suppresses_netrc_while_same_origin_sends_it() {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::process::Command;
    use std::sync::Arc;

    run_rt(async {
        let dir = std::env::temp_dir().join(format!("mortis-sec7-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ca_cert_pem = dir.join("ca.pem");
        let ca_key_pem = dir.join("ca.key");
        let leaf_csr = dir.join("leaf.csr");
        let leaf_ext = dir.join("leaf.ext");
        let cert_pem = dir.join("cert.pem");
        let key_pem = dir.join("key.pem");
        let run_ssl = |args: &[&str]| {
            let st = Command::new("openssl")
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("spawn openssl");
            assert!(st.success(), "openssl failed for args: {args:?}");
        };
        run_ssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            ca_key_pem.to_str().unwrap(),
            "-out",
            ca_cert_pem.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=mortis-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        run_ssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            key_pem.to_str().unwrap(),
            "-out",
            leaf_csr.to_str().unwrap(),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ]);
        std::fs::write(
            &leaf_ext,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
        )
        .unwrap();
        run_ssl(&[
            "x509",
            "-req",
            "-in",
            leaf_csr.to_str().unwrap(),
            "-CA",
            ca_cert_pem.to_str().unwrap(),
            "-CAkey",
            ca_key_pem.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            cert_pem.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            leaf_ext.to_str().unwrap(),
        ]);

        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert_pem)
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&ca_cert_pem)
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_file(&key_pem).unwrap();

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(ca_certs);

        let netrc = dir.join(".netrc");
        std::fs::write(
            &netrc,
            "machine 127.0.0.1 login binuser password binsecret\n",
        )
        .unwrap();
        std::fs::set_permissions(&netrc, std::fs::Permissions::from_mode(0o600)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let heads = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let heads_bg = Arc::clone(&heads);
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tls.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                heads_bg
                    .lock()
                    .unwrap()
                    .push(String::from_utf8(buf).unwrap());
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            }
        });

        let transport = HttpTransport::with_test_roots_and_netrc(roots, Some(netrc));

        // 1. Same-origin HTTPS binhost URI (cross_origin = false): MUST attach .netrc Authorization.
        let r_same = transport
            .get(&Request::get(format!("https://{addr}/same.gpkg.tar")))
            .await
            .unwrap();
        assert_eq!(r_same.status, 200);

        // 2. Cross-origin HTTPS URI (cross_origin = true): MUST NOT attach .netrc Authorization.
        let r_cross = transport
            .get(&Request::get(format!("https://{addr}/cross.gpkg.tar")).with_cross_origin(true))
            .await
            .unwrap();
        assert_eq!(r_cross.status, 200);

        // 3. Cross-origin HTTPS URI even with embedded userinfo@: MUST NOT attach Authorization.
        let r_cross_ui = transport
            .get(
                &Request::get(format!("https://evil:pass@{addr}/cross-ui.gpkg.tar"))
                    .with_cross_origin(true),
            )
            .await
            .unwrap();
        assert_eq!(r_cross_ui.status, 200);

        srv.await.unwrap();
        let captured = heads.lock().unwrap();
        assert_eq!(captured.len(), 3);
        assert!(
            captured[0]
                .to_ascii_lowercase()
                .contains("authorization: basic ymludxnlcjpiaw5zzwnyzxq="),
            "same-origin HTTPS must send .netrc Authorization:\n{}",
            captured[0]
        );
        assert!(
            !captured[1].to_ascii_lowercase().contains("authorization:"),
            "cross-origin URI must NOT send .netrc Authorization:\n{}",
            captured[1]
        );
        assert!(
            !captured[2].to_ascii_lowercase().contains("authorization:"),
            "cross-origin URI must NOT send embedded userinfo@ Authorization:\n{}",
            captured[2]
        );

        let _ = std::fs::remove_dir_all(&dir);
    });
}
