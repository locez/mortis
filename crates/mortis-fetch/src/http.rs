//! HTTP(S) provider of the [`Transport`] seam: hyper 1 (http1) over tokio,
//! rustls with the `ring` provider and system roots (`rustls-native-certs`).
//! One connection per request; redirects followed up to [`MAX_REDIRECTS`].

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

impl HttpTransport {
    /// Builds a transport trusting the system certificate store. Unreadable
    /// certificates are skipped; with no roots, HTTPS handshakes fail cleanly.
    pub fn new() -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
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
        }
    }

    async fn send(
        &self,
        uri: &Uri,
        request: &Request,
    ) -> Result<(SendRequest<Empty<Bytes>>, hyper::Response<Incoming>), TransportError> {
        let unsupported = || TransportError::Unsupported(uri.to_string());
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(unsupported()),
        };
        let authority = uri.authority().ok_or_else(unsupported)?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port = authority.port_u16().unwrap_or(if https { 443 } else { 80 });
        let host_hdr = host_header(authority);
        let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(net)?;
        let _ = tcp.set_nodelay(true);
        if https {
            let name = ServerName::try_from(host.to_owned()).map_err(|_| unsupported())?;
            let tls = timeout(CONNECT_TIMEOUT, self.tls.connect(name, tcp))
                .await
                .map_err(|_| TransportError::Timeout)?
                .map_err(net)?;
            exchange(tls, uri, &host_hdr, request).await
        } else {
            exchange(tcp, uri, &host_hdr, request).await
        }
    }
}

fn net(e: impl std::fmt::Display) -> TransportError {
    TransportError::Network(e.to_string())
}

async fn exchange<S>(
    io: S,
    uri: &Uri,
    authority: &str,
    request: &Request,
) -> Result<(SendRequest<Empty<Bytes>>, hyper::Response<Incoming>), TransportError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, conn) = http1::handshake(TokioIo::new(io)).await.map_err(net)?;
    tokio::spawn(conn);
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let mut builder = hyper::Request::get(path)
        .header(header::HOST, authority)
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT_ENCODING, "identity");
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

/// Resolves a `Location` header against the request URI.
fn resolve_location(base: &Uri, location: &str) -> String {
    if has_scheme(location) {
        return location.to_owned();
    }
    let scheme = base.scheme_str().unwrap_or("http");
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    let host = base.authority().map(host_header).unwrap_or_default();
    if location.starts_with('/') {
        return format!("{scheme}://{host}{location}");
    }
    let dir = base.path().rsplit_once('/').map_or("", |(d, _)| d);
    format!("{scheme}://{host}{dir}/{location}")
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
        let mut url = request.url.clone();
        for _ in 0..=MAX_REDIRECTS {
            let uri: Uri = url
                .parse()
                .map_err(|_| TransportError::Unsupported(url.clone()))?;
            let (sender, resp) = self.send(&uri, request).await?;
            let headers = resp.headers();
            let status = resp.status();
            if status.is_redirection()
                && status != StatusCode::NOT_MODIFIED
                && let Some(location) = header_str(headers, header::LOCATION)
            {
                url = resolve_location(&uri, location);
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

    #[test]
    fn redirect_locations_and_host_headers_follow_rfc() {
        let base: Uri = "https://u:p@h.example:8443/a/b/file.tar?x=1"
            .parse()
            .unwrap();
        assert_eq!(host_header(base.authority().unwrap()), "h.example:8443");
        let v6: Uri = "http://[::1]:8080/x".parse().unwrap();
        assert_eq!(host_header(v6.authority().unwrap()), "[::1]:8080");
        let cases = [
            ("http://o/x", "http://o/x"),
            ("//cdn/x", "https://cdn/x"),
            ("/root/x", "https://h.example:8443/root/x"),
            (
                "/dl?next=https://x",
                "https://h.example:8443/dl?next=https://x",
            ),
            (
                "sib.tar?u=http://y",
                "https://h.example:8443/a/b/sib.tar?u=http://y",
            ),
        ];
        for (loc, want) in cases {
            assert_eq!(resolve_location(&base, loc), want, "{loc}");
        }
    }
}
