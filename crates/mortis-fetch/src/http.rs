//! HTTP(S) provider of the [`Transport`] seam: hyper 1 (http1) over tokio,
//! rustls with the `ring` provider and system roots (`rustls-native-certs`).
//! Supports `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` (including
//! `CONNECT` tunnels for HTTPS), `userinfo@` and `~/.netrc` Basic auth, and
//! redirect handling up to [`MAX_REDIRECTS`] while blocking HTTPS -> HTTP
//! downgrades.

use std::collections::BTreeMap;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper::header::{self, HeaderMap};
use hyper::{StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::auth::{credentials_from_uri, default_netrc_path, lookup_netrc, redact_url};
use crate::proxy::{ProxyConfig, ProxyScheme, establish_connect_tunnel};
use crate::tls::load_root_certs_from_env;
use crate::transport::{Body, ContentRange, Request, Response, Transport, TransportError};

/// Redirect hops followed before giving up.
pub const MAX_REDIRECTS: usize = 10;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const USER_AGENT: &str = concat!("mortis/", env!("CARGO_PKG_VERSION"));

/// Production transport.
#[derive(Clone)]
pub struct HttpTransport {
    tls: TlsConnector,
    tls_root_error: Option<String>,
    proxy: Option<ProxyConfig>,
    #[cfg(test)]
    netrc_override: Option<PathBuf>,
}

impl std::fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTransport").finish_non_exhaustive()
    }
}

impl Default for HttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

/// Normalized `(scheme, host, port)` used to bound credential forwarding on
/// redirects to the same origin.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    https: bool,
    host: String,
    port: u16,
}

impl Origin {
    fn from_uri(uri: &Uri) -> Option<Self> {
        let https = match uri.scheme_str()? {
            s if s.eq_ignore_ascii_case("https") => true,
            s if s.eq_ignore_ascii_case("http") => false,
            _ => return None,
        };
        let authority = uri.authority()?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let port = authority.port_u16().unwrap_or(if https { 443 } else { 80 });
        Some(Self { https, host, port })
    }
}

/// Per-request credential state across redirect hops.
#[derive(Debug, Default)]
struct AuthState {
    initial_origin: Option<Origin>,
    origin_auth: Option<(Origin, String)>,
    cross_origin: bool,
}

impl HttpTransport {
    /// Builds a transport trusting the system certificate store (or valid
    /// non-empty `SSL_CERT_FILE` / `SSL_CERT_DIR`). Empty `SSL_CERT_FILE=""` /
    /// `SSL_CERT_DIR=""` fall back to platform roots; if an explicit non-empty
    /// `SSL_CERT_*` yields zero usable certificates, HTTPS connections surface
    /// an explicit diagnostic error rather than an opaque `UnknownIssuer`.
    pub fn new() -> Self {
        let (roots, tls_root_error) = load_root_certs_from_env();
        Self::from_roots(roots, tls_root_error)
    }

    /// Builds a transport with proxy settings resolved from process
    /// environment over Portage `make.conf` (`E2-03`).
    pub fn from_make_conf(make_conf: &BTreeMap<String, String>) -> Self {
        Self::new().with_proxy(ProxyConfig::from_env_and_make_conf(make_conf))
    }

    /// Configures an explicit [`ProxyConfig`] for this transport instead of
    /// reading only the process environment per request.
    pub fn with_proxy(mut self, proxy: ProxyConfig) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Returns any TLS root-certificate loading diagnostic captured when an
    /// explicit non-empty `SSL_CERT_FILE` / `SSL_CERT_DIR` yielded zero roots.
    pub fn tls_root_diagnostic(&self) -> Option<&str> {
        self.tls_root_error.as_deref()
    }

    fn from_roots(roots: rustls::RootCertStore, tls_root_error: Option<String>) -> Self {
        // Hard rule #3 mandates rustls with `ring` (no aws-lc-rs/cmake);
        // rustls 0.23.48 deprecated `ring::default_provider` for lacking PQ.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring provider supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            tls: TlsConnector::from(Arc::new(config)),
            tls_root_error,
            proxy: None,
            #[cfg(test)]
            netrc_override: None,
        }
    }

    #[cfg(test)]
    fn with_test_config(proxy: Option<ProxyConfig>, netrc: Option<PathBuf>) -> Self {
        let mut t = Self::new();
        t.proxy = proxy;
        t.netrc_override = netrc;
        t
    }

    fn proxy_config(&self) -> ProxyConfig {
        if let Some(cfg) = &self.proxy {
            return cfg.clone();
        }
        ProxyConfig::from_env()
    }

    fn netrc_path(&self) -> Option<std::path::PathBuf> {
        #[cfg(test)]
        if let Some(path) = &self.netrc_override {
            return Some(path.clone());
        }
        default_netrc_path()
    }

    async fn resolve_auth(&self, uri: &Uri, state: &mut AuthState) -> Option<String> {
        let origin = Origin::from_uri(uri);
        match &state.initial_origin {
            None => state.initial_origin = origin.clone(),
            Some(initial) if origin.as_ref() != Some(initial) => {
                // Cross-origin redirect: drop prior credentials and permanently
                // disable `.netrc` lookups for the remainder of this request.
                state.cross_origin = true;
                state.origin_auth = None;
            }
            Some(_) => {}
        }
        if let Some(creds) = credentials_from_uri(uri) {
            let header = creds.basic_header_value();
            if !state.cross_origin
                && let Some(orig) = origin
            {
                state.origin_auth = Some((orig, header.clone()));
            }
            return Some(header);
        }
        if !state.cross_origin
            && let (Some(cur), Some((orig, header))) = (&origin, state.origin_auth.as_ref())
            && cur == orig
        {
            return Some(header.clone());
        }
        // `.netrc` Basic auth is strictly restricted to HTTPS requests that
        // have never crossed an origin boundary.
        if state.cross_origin {
            return None;
        }
        let orig = origin.filter(|o| o.https)?;
        let host = orig.host.clone();
        let netrc_path = self.netrc_path()?;
        let header = tokio::task::spawn_blocking(move || lookup_netrc(&host, Some(&netrc_path)))
            .await
            .ok()
            .flatten()
            .map(|c| c.basic_header_value())?;
        state.origin_auth = Some((orig, header.clone()));
        Some(header)
    }

    async fn connect_tls<S>(
        &self,
        host: &str,
        stream: S,
        redacted_url: &str,
    ) -> Result<tokio_rustls::client::TlsStream<S>, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if let Some(diag) = &self.tls_root_error {
            return Err(TransportError::Network(diag.clone()));
        }
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| TransportError::Unsupported(redacted_url.to_owned()))?;
        timeout(CONNECT_TIMEOUT, self.tls.connect(name, stream))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(net)
    }

    async fn send(
        &self,
        uri: &Uri,
        request: &Request,
        authorization: Option<&str>,
    ) -> Result<(SendRequest<Empty<Bytes>>, hyper::Response<Incoming>), TransportError> {
        let redacted = redact_url(&uri.to_string());
        let unsupported = || TransportError::Unsupported(redacted.clone());
        let https = match uri.scheme_str() {
            Some(s) if s.eq_ignore_ascii_case("https") => true,
            Some(s) if s.eq_ignore_ascii_case("http") => false,
            _ => return Err(unsupported()),
        };
        let authority = uri.authority().ok_or_else(unsupported)?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port = authority.port_u16().unwrap_or(if https { 443 } else { 80 });
        let host_hdr = host_header(authority);

        let proxy = self.proxy_config().resolve(https, host, port)?;
        match proxy {
            None => {
                let tcp = connect_tcp(host, port).await?;
                if https {
                    let tls = self.connect_tls(host, tcp, &redacted).await?;
                    exchange(tls, uri, &host_hdr, None, authorization, None, request).await
                } else {
                    exchange(tcp, uri, &host_hdr, None, authorization, None, request).await
                }
            }
            Some(proxy) => {
                let tcp = connect_tcp(&proxy.host, proxy.port).await?;
                match (proxy.scheme, https) {
                    (ProxyScheme::Http, false) => {
                        let abs = absolute_request_target(uri, &host_hdr);
                        exchange(
                            tcp,
                            uri,
                            &host_hdr,
                            Some(&abs),
                            authorization,
                            proxy.auth_header.as_deref(),
                            request,
                        )
                        .await
                    }
                    (ProxyScheme::Https, false) => {
                        let proxy_tls = self.connect_tls(&proxy.host, tcp, &redacted).await?;
                        let abs = absolute_request_target(uri, &host_hdr);
                        exchange(
                            proxy_tls,
                            uri,
                            &host_hdr,
                            Some(&abs),
                            authorization,
                            proxy.auth_header.as_deref(),
                            request,
                        )
                        .await
                    }
                    (ProxyScheme::Http, true) => {
                        let mut stream = tcp;
                        establish_connect_tunnel(
                            &mut stream,
                            host,
                            port,
                            USER_AGENT,
                            proxy.auth_header.as_deref(),
                            CONNECT_TIMEOUT,
                        )
                        .await?;
                        let tls = self.connect_tls(host, stream, &redacted).await?;
                        exchange(tls, uri, &host_hdr, None, authorization, None, request).await
                    }
                    (ProxyScheme::Https, true) => {
                        let mut proxy_tls = self.connect_tls(&proxy.host, tcp, &redacted).await?;
                        establish_connect_tunnel(
                            &mut proxy_tls,
                            host,
                            port,
                            USER_AGENT,
                            proxy.auth_header.as_deref(),
                            CONNECT_TIMEOUT,
                        )
                        .await?;
                        let tls = self.connect_tls(host, proxy_tls, &redacted).await?;
                        exchange(tls, uri, &host_hdr, None, authorization, None, request).await
                    }
                }
            }
        }
    }
}

async fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, TransportError> {
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(net)?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

fn net(e: impl std::fmt::Display) -> TransportError {
    TransportError::Network(e.to_string())
}

/// Formats an HTTP absolute-form request target (`http://host[:port]/path?q`)
/// without `userinfo@` for forwarding through an HTTP proxy.
fn absolute_request_target(uri: &Uri, host_hdr: &str) -> String {
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    format!("http://{host_hdr}{path}")
}

async fn exchange<S>(
    io: S,
    uri: &Uri,
    authority: &str,
    request_target: Option<&str>,
    authorization: Option<&str>,
    proxy_authorization: Option<&str>,
    request: &Request,
) -> Result<(SendRequest<Empty<Bytes>>, hyper::Response<Incoming>), TransportError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, conn) = http1::handshake(TokioIo::new(io)).await.map_err(net)?;
    tokio::spawn(conn);
    let target = request_target.unwrap_or_else(|| uri.path_and_query().map_or("/", |p| p.as_str()));
    let mut builder = hyper::Request::get(target)
        .header(header::HOST, authority)
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT_ENCODING, "identity");
    if let Some(auth) = authorization {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    if let Some(pauth) = proxy_authorization {
        builder = builder.header(header::PROXY_AUTHORIZATION, pauth);
    }
    if let Some(range) = request.range {
        builder = builder.header(header::RANGE, range.to_string());
        if let Some(tag) = &request.if_range {
            builder = builder.header(header::IF_RANGE, tag);
        }
    }
    let req = builder.body(Empty::new()).map_err(net)?;
    let resp = timeout(IDLE_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(net)?;
    Ok((sender, resp))
}

/// Formats `Host` without `userinfo@` (RFC 9110 §7.2).
fn host_header(authority: &hyper::http::uri::Authority) -> String {
    match authority.port_u16() {
        Some(port) => format!("{}:{port}", authority.host()),
        None => authority.host().to_owned(),
    }
}

/// True when `s` begins with a valid RFC 3986 scheme followed by `"://"`.
fn has_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once("://") else {
        return false;
    };
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn strip_fragment(s: &str) -> &str {
    s.split_once('#').map_or(s, |(before, _)| before)
}

/// Removes `.` and `..` path segments (RFC 3986 §5.2.4) from an absolute path.
fn normalize_dot_segments(path: &str) -> String {
    let trailing_slash = path.ends_with('/')
        || path.ends_with("/.")
        || path.ends_with("/..")
        || path == "."
        || path == "..";
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segs.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

/// Resolves a `Location` header against the request URI (RFC 3986 §5.2),
/// stripping `#fragment` and preserving the base path for `?query` redirects.
fn resolve_location(base: &Uri, location: &str) -> String {
    let location = strip_fragment(location.trim());
    if has_scheme(location) {
        return location.to_owned();
    }
    let scheme = base.scheme_str().unwrap_or("http");
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    let host = base.authority().map(host_header).unwrap_or_default();
    if location.is_empty() {
        let pq = base.path_and_query().map_or("/", |p| p.as_str());
        return format!("{scheme}://{host}{pq}");
    }
    if location.starts_with('?') {
        let base_path = if base.path().is_empty() {
            "/"
        } else {
            base.path()
        };
        return format!("{scheme}://{host}{base_path}{location}");
    }
    if location.starts_with('/') {
        return format!("{scheme}://{host}{location}");
    }
    let dir = base.path().rsplit_once('/').map_or("", |(d, _)| d);
    let (rel_path, query) = location
        .split_once('?')
        .map_or((location, None), |(p, q)| (p, Some(q)));
    let joined = normalize_dot_segments(&format!("{dir}/{rel_path}"));
    match query {
        Some(q) => format!("{scheme}://{host}{joined}?{q}"),
        None => format!("{scheme}://{host}{joined}"),
    }
}

/// Resolves and validates a `3xx` redirect target, blocking HTTPS -> HTTP
/// downgrades.
fn validate_redirect(current: &Uri, location: &str) -> Result<String, TransportError> {
    let next = resolve_location(current, location);
    let next_uri: Uri = next
        .parse()
        .map_err(|_| TransportError::Unsupported(redact_url(&next)))?;
    let from_https = current
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    let to_http = next_uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("http"));
    if from_https && to_http {
        return Err(TransportError::Network(format!(
            "refusing insecure HTTPS-to-HTTP redirect downgrade to {}",
            redact_url(&next)
        )));
    }
    Ok(next)
}

fn header_str(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Streaming hyper body with an idle timeout per chunk.
pub struct HttpBody {
    inner: Incoming,
    _sender: SendRequest<Empty<Bytes>>,
}

impl std::fmt::Debug for HttpBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpBody").finish_non_exhaustive()
    }
}

impl Body for HttpBody {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        loop {
            let frame = timeout(IDLE_TIMEOUT, self.inner.frame())
                .await
                .map_err(|_| TransportError::Timeout)?;
            match frame {
                None => return Ok(None),
                Some(Err(e)) => return Err(net(e)),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }
}

impl Transport for HttpTransport {
    type Body = HttpBody;

    async fn get(&self, request: &Request) -> Result<Response<HttpBody>, TransportError> {
        let mut url = strip_fragment(&request.url).to_owned();
        let mut auth_state = AuthState::default();
        for _ in 0..=MAX_REDIRECTS {
            let uri: Uri = url
                .parse()
                .map_err(|_| TransportError::Unsupported(redact_url(&url)))?;
            let auth = self.resolve_auth(&uri, &mut auth_state).await;
            let (sender, resp) = self.send(&uri, request, auth.as_deref()).await?;
            let headers = resp.headers();
            let status = resp.status();
            if status.is_redirection()
                && status != StatusCode::NOT_MODIFIED
                && let Some(location) = header_str(headers, header::LOCATION)
            {
                url = validate_redirect(&uri, location)?;
                continue;
            }
            let content_range =
                header_str(headers, header::CONTENT_RANGE).and_then(ContentRange::parse);
            let response = Response {
                status: status.as_u16(),
                content_length: header_str(headers, header::CONTENT_LENGTH)
                    .and_then(|v| v.trim().parse().ok()),
                content_range,
                accept_ranges: header_str(headers, header::ACCEPT_RANGES)
                    .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("bytes"))),
                etag: header_str(headers, header::ETAG).map(str::to_owned),
                retry_after: header_str(headers, header::RETRY_AFTER)
                    .and_then(|v| v.trim().parse().ok())
                    .map(Duration::from_secs),
                body: HttpBody {
                    inner: resp.into_body(),
                    _sender: sender,
                },
            };
            return Ok(response);
        }
        Err(TransportError::Network(format!(
            "more than {MAX_REDIRECTS} redirects"
        )))
    }
}

#[cfg(test)]
mod tests {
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
                proxy_head.starts_with(
                    "GET http://binhost.invalid:8080/dir/pkg.gpkg.tar?v=1 HTTP/1.1\r\n"
                ),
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
            let (addr407, task407) =
                spawn_one_shot(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n").await;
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
            let (addr2, s2) = spawn_one_shot(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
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

            let (addr3, s3) = spawn_one_shot(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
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
}
