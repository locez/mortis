//! Seam: byte transport. The engine consumes [`Transport`]; providers are
//! [`crate::http::HttpTransport`] in production and in-process mocks in tests.
//!
//! A transport returns every final response (after redirects) regardless of
//! status; interpreting status codes is the engine's policy.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use bytes::Bytes;

/// `Range: bytes=<start>-[<end>]` (`end` inclusive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// First byte.
    pub start: u64,
    /// Last byte (inclusive); open-ended when `None`.
    pub end: Option<u64>,
}

impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.end {
            Some(end) => write!(f, "bytes={}-{end}", self.start),
            None => write!(f, "bytes={}-", self.start),
        }
    }
}

/// A GET request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Absolute URL.
    pub url: String,
    /// Optional byte range.
    pub range: Option<ByteRange>,
    /// `If-Range` validator (a strong ETag) guarding `range`.
    pub if_range: Option<String>,
    /// Optional `If-Modified-Since` HTTP-date header (e.g. remote `Packages` refresh).
    pub if_modified_since: Option<String>,
    /// Suppresses `.netrc` and `Authorization` attachment when the target origin
    /// came from an untrusted cross-origin redirect or binhost `URI:` header (`SEC-7`).
    pub cross_origin: bool,
}

impl Request {
    /// Plain full-body GET.
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            range: None,
            if_range: None,
            if_modified_since: None,
            cross_origin: false,
        }
    }

    /// Attaches an `If-Modified-Since` header value.
    pub fn with_if_modified_since(mut self, value: impl Into<String>) -> Self {
        self.if_modified_since = Some(value.into());
        self
    }

    /// Marks this request as cross-origin, suppressing `.netrc` / `Authorization`.
    pub fn with_cross_origin(mut self, cross_origin: bool) -> Self {
        self.cross_origin = cross_origin;
        self
    }
}

/// Parsed `Content-Range: bytes <start>-<end>/<total|*>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRange {
    /// First byte.
    pub start: u64,
    /// Last byte (inclusive).
    pub end: u64,
    /// Complete length, if the server knows it.
    pub total: Option<u64>,
}

impl ContentRange {
    /// Parses a `Content-Range` header value; `None` when malformed.
    pub fn parse(value: &str) -> Option<Self> {
        let (span, total) = value.trim().strip_prefix("bytes ")?.split_once('/')?;
        let (start, end) = span.split_once('-')?;
        let (start, end) = (start.parse().ok()?, end.parse().ok()?);
        let total = match total {
            "*" => None,
            t => Some(t.parse().ok()?),
        };
        (start <= end && total.is_none_or(|t| end < t)).then_some(Self { start, end, total })
    }
}

/// Response head plus streaming body.
#[derive(Debug)]
pub struct Response<B> {
    /// Final status code after redirects.
    pub status: u16,
    /// `Content-Length`, if known.
    pub content_length: Option<u64>,
    /// `Content-Range` of a 206 response.
    pub content_range: Option<ContentRange>,
    /// `Accept-Ranges: bytes` was announced.
    pub accept_ranges: bool,
    /// `ETag`, verbatim (weak validators keep their `W/` prefix).
    pub etag: Option<String>,
    /// `Last-Modified` header, verbatim.
    pub last_modified: Option<String>,
    /// `Retry-After` (delta-seconds form only).
    pub retry_after: Option<Duration>,
    /// Body stream.
    pub body: B,
}

impl<B> Response<B> {
    /// Whether `etag` is a strong validator usable with `If-Range`.
    pub fn strong_etag(&self) -> Option<&str> {
        self.etag
            .as_deref()
            .filter(|e| e.starts_with('"') && e.len() >= 2)
    }
}

/// Streaming response body.
pub trait Body: Send {
    /// Next chunk, or `None` at end of stream.
    fn next_chunk(&mut self) -> impl Future<Output = Result<Option<Bytes>, TransportError>> + Send;
}

/// Byte transport provider.
pub trait Transport: Send + Sync {
    /// Body type produced by this transport.
    type Body: Body + 'static;

    /// Performs a GET (following redirects).
    fn get(
        &self,
        request: &Request,
    ) -> impl Future<Output = Result<Response<Self::Body>, TransportError>> + Send;
}

/// Transport failure (no usable response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Connect / TLS / protocol failure, or a stream cut mid-body.
    Network(String),
    /// Deadline exceeded.
    Timeout,
    /// URL scheme or syntax not supported.
    Unsupported(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(msg) => write!(f, "network error: {msg}"),
            Self::Timeout => f.write_str("timed out"),
            Self::Unsupported(url) => write!(f, "unsupported URL: {url}"),
        }
    }
}

impl std::error::Error for TransportError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_range_parsing() {
        assert_eq!(
            ContentRange::parse("bytes 0-99/1000"),
            Some(ContentRange {
                start: 0,
                end: 99,
                total: Some(1000)
            })
        );
        assert_eq!(ContentRange::parse("bytes 5-9/*").unwrap().total, None);
        for bad in [
            "bytes 9-5/10",
            "bytes 0-10/10",
            "items 0-1/2",
            "bytes */10",
            "",
        ] {
            assert_eq!(ContentRange::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn range_header_and_strong_etag() {
        let r = ByteRange {
            start: 7,
            end: None,
        };
        assert_eq!(r.to_string(), "bytes=7-");
        let mut resp = Response {
            status: 206,
            content_length: None,
            content_range: None,
            accept_ranges: true,
            etag: Some("W/\"x\"".into()),
            last_modified: None,
            retry_after: None,
            body: (),
        };
        assert_eq!(resp.strong_etag(), None);
        resp.etag = Some("\"x\"".into());
        assert_eq!(resp.strong_etag(), Some("\"x\""));
    }
}
