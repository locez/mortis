//! HTTP(S) provider of the [`Transport`] seam: hyper 1 (http1) over tokio,
//! rustls with the `ring` provider and system roots (`rustls-native-certs`).
//! Supports `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` (including
//! `CONNECT` tunnels for HTTPS), `userinfo@` and `~/.netrc` Basic auth, and
//! redirect handling up to [`MAX_REDIRECTS`] while blocking HTTPS -> HTTP
//! downgrades.

use std::collections::{BTreeMap, VecDeque};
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
/// Aggregate deadline covering the redirect and response-header chain.
const REDIRECT_CHAIN_TIMEOUT: Duration = Duration::from_secs(120);
/// Rolling window for low-speed stall detection on response bodies.
const LOW_SPEED_WINDOW: Duration = Duration::from_secs(60);
/// Minimum rolling average throughput (bytes/sec) required after [`LOW_SPEED_WINDOW`].
const LOW_SPEED_MIN_BYTES_PER_SEC: u64 = 512;
const USER_AGENT: &str = concat!("mortis/", env!("CARGO_PKG_VERSION"));

/// Production transport.
#[derive(Clone)]
pub struct HttpTransport {
    tls: TlsConnector,
    tls_root_error: Option<String>,
    proxy: Option<ProxyConfig>,
    #[cfg(test)]
    netrc_override: Option<PathBuf>,
    #[cfg(test)]
    redirect_timeout_override: Option<Duration>,
    #[cfg(test)]
    idle_timeout_override: Option<Duration>,
    #[cfg(test)]
    low_speed_override: Option<(Duration, u64)>,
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
            #[cfg(test)]
            redirect_timeout_override: None,
            #[cfg(test)]
            idle_timeout_override: None,
            #[cfg(test)]
            low_speed_override: None,
        }
    }

    #[cfg(test)]
    fn with_test_config(proxy: Option<ProxyConfig>, netrc: Option<PathBuf>) -> Self {
        let mut t = Self::new();
        t.proxy = proxy;
        t.netrc_override = netrc;
        t
    }

    #[cfg(test)]
    fn with_test_roots_and_netrc(roots: rustls::RootCertStore, netrc: Option<PathBuf>) -> Self {
        let mut t = Self::from_roots(roots, None);
        t.proxy = Some(ProxyConfig::default());
        t.netrc_override = netrc;
        t
    }

    fn redirect_chain_timeout(&self) -> Duration {
        #[cfg(test)]
        if let Some(d) = self.redirect_timeout_override {
            return d;
        }
        REDIRECT_CHAIN_TIMEOUT
    }

    fn idle_timeout(&self) -> Duration {
        #[cfg(test)]
        if let Some(d) = self.idle_timeout_override {
            return d;
        }
        IDLE_TIMEOUT
    }

    fn low_speed_policy(&self) -> (Duration, u64) {
        #[cfg(test)]
        if let Some(p) = self.low_speed_override {
            return p;
        }
        (LOW_SPEED_WINDOW, LOW_SPEED_MIN_BYTES_PER_SEC)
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
        // Once a request has crossed an origin boundary (either via redirect or
        // via a cross-origin binhost `Packages` `URI:` header, `SEC-7`), never
        // attach `Authorization` or consult `.netrc`.
        if state.cross_origin {
            return None;
        }
        if let Some(creds) = credentials_from_uri(uri) {
            let header = creds.basic_header_value();
            if let Some(orig) = origin {
                state.origin_auth = Some((orig, header.clone()));
            }
            return Some(header);
        }
        if let (Some(cur), Some((orig, header))) = (&origin, state.origin_auth.as_ref())
            && cur == orig
        {
            return Some(header.clone());
        }
        // `.netrc` Basic auth is strictly restricted to HTTPS requests that
        // have never crossed an origin boundary.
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
    if let Some(ims) = &request.if_modified_since {
        builder = builder.header(header::IF_MODIFIED_SINCE, ims);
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

fn is_followed_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

/// Rolling-window low-speed stall detector guarding against slow-loris trickle
/// responses (including burst-then-trickle streams) without false-aborting slow
/// TTFB before `window` elapses.
#[derive(Debug, Clone)]
pub(crate) struct LowSpeedDetector {
    started_at: tokio::time::Instant,
    window: Duration,
    min_bytes_per_sec: u64,
    bucket_span: Duration,
    samples: VecDeque<(tokio::time::Instant, tokio::time::Instant, u64)>,
    window_bytes: u64,
}

impl LowSpeedDetector {
    pub(crate) fn new(
        started_at: tokio::time::Instant,
        window: Duration,
        min_bytes_per_sec: u64,
    ) -> Self {
        let bucket_span = (window / 16).max(Duration::from_millis(1));
        Self {
            started_at,
            window,
            min_bytes_per_sec,
            bucket_span,
            samples: VecDeque::with_capacity(20),
            window_bytes: 0,
        }
    }

    pub(crate) fn record(
        &mut self,
        now: tokio::time::Instant,
        bytes: u64,
    ) -> Result<(), TransportError> {
        while let Some(&(_, end, n)) = self.samples.front() {
            if now.saturating_duration_since(end) > self.window {
                self.samples.pop_front();
                self.window_bytes = self.window_bytes.saturating_sub(n);
            } else {
                break;
            }
        }
        if bytes > 0 {
            if let Some(back) = self.samples.back_mut()
                && now.saturating_duration_since(back.0) < self.bucket_span
            {
                back.1 = now;
                back.2 = back.2.saturating_add(bytes);
            } else {
                self.samples.push_back((now, now, bytes));
            }
            self.window_bytes = self.window_bytes.saturating_add(bytes);
        }
        if now.saturating_duration_since(self.started_at) >= self.window {
            let received_scaled = u128::from(self.window_bytes).saturating_mul(1_000_000_000);
            let required_scaled =
                u128::from(self.min_bytes_per_sec).saturating_mul(self.window.as_nanos());
            if received_scaled < required_scaled {
                return Err(TransportError::Timeout);
            }
        }
        Ok(())
    }
}

/// Streaming hyper body with per-chunk idle timeout and rolling low-speed stall
/// protection.
pub struct HttpBody {
    inner: Incoming,
    _sender: SendRequest<Empty<Bytes>>,
    idle_timeout: Duration,
    low_speed: LowSpeedDetector,
}

impl std::fmt::Debug for HttpBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpBody").finish_non_exhaustive()
    }
}

impl Body for HttpBody {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        loop {
            let frame = timeout(self.idle_timeout, self.inner.frame())
                .await
                .map_err(|_| TransportError::Timeout)?;
            match frame {
                None => return Ok(None),
                Some(Err(e)) => return Err(net(e)),
                Some(Ok(frame)) => {
                    let now = tokio::time::Instant::now();
                    if let Ok(data) = frame.into_data() {
                        self.low_speed.record(now, data.len() as u64)?;
                        return Ok(Some(data));
                    }
                    self.low_speed.record(now, 0)?;
                }
            }
        }
    }
}

impl HttpTransport {
    async fn get_inner(&self, request: &Request) -> Result<Response<HttpBody>, TransportError> {
        let mut url = strip_fragment(&request.url).to_owned();
        let mut auth_state = AuthState {
            cross_origin: request.cross_origin,
            ..AuthState::default()
        };
        for _ in 0..=MAX_REDIRECTS {
            let uri: Uri = url
                .parse()
                .map_err(|_| TransportError::Unsupported(redact_url(&url)))?;
            let auth = self.resolve_auth(&uri, &mut auth_state).await;
            let (sender, resp) = self.send(&uri, request, auth.as_deref()).await?;
            let headers = resp.headers();
            let status = resp.status();
            if is_followed_redirect(status)
                && let Some(location) = header_str(headers, header::LOCATION)
            {
                url = validate_redirect(&uri, location)?;
                continue;
            }
            let content_range =
                header_str(headers, header::CONTENT_RANGE).and_then(ContentRange::parse);
            let (window, min_bps) = self.low_speed_policy();
            let response = Response {
                status: status.as_u16(),
                content_length: header_str(headers, header::CONTENT_LENGTH)
                    .and_then(|v| v.trim().parse().ok()),
                content_range,
                accept_ranges: header_str(headers, header::ACCEPT_RANGES)
                    .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("bytes"))),
                etag: header_str(headers, header::ETAG).map(str::to_owned),
                last_modified: header_str(headers, header::LAST_MODIFIED).map(str::to_owned),
                retry_after: header_str(headers, header::RETRY_AFTER)
                    .and_then(|v| v.trim().parse().ok())
                    .map(Duration::from_secs),
                body: HttpBody {
                    inner: resp.into_body(),
                    _sender: sender,
                    idle_timeout: self.idle_timeout(),
                    low_speed: LowSpeedDetector::new(tokio::time::Instant::now(), window, min_bps),
                },
            };
            return Ok(response);
        }
        Err(TransportError::Network(format!(
            "more than {MAX_REDIRECTS} redirects"
        )))
    }
}

impl Transport for HttpTransport {
    type Body = HttpBody;

    async fn get(&self, request: &Request) -> Result<Response<HttpBody>, TransportError> {
        timeout(self.redirect_chain_timeout(), self.get_inner(request))
            .await
            .map_err(|_| TransportError::Timeout)?
    }
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
