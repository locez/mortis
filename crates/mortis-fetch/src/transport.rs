//! Seam: byte transport. The engine consumes [`Transport`]; providers are
//! [`crate::http::HttpTransport`] in production and in-process mocks in tests.

use std::fmt;
use std::future::Future;

use bytes::Bytes;

/// A GET request, optionally resuming at `offset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Absolute URL.
    pub url: String,
    /// Resume offset (`Range: bytes=<offset>-`); 0 for a full download.
    pub offset: u64,
}

/// Response head plus streaming body.
#[derive(Debug)]
pub struct Response<B> {
    /// Final status code after redirects.
    pub status: u16,
    /// `Content-Length`, if known.
    pub content_length: Option<u64>,
    /// Whether the server honored `offset` (206).
    pub resumed: bool,
    /// Body stream.
    pub body: B,
}

/// Streaming response body.
pub trait Body: Send {
    /// Next chunk, or `None` at end of stream.
    fn next_chunk(&mut self) -> impl Future<Output = Result<Option<Bytes>, TransportError>> + Send;
}

/// Byte transport provider.
pub trait Transport: Send + Sync {
    /// Body type produced by this transport.
    type Body: Body;

    /// Performs a GET (following redirects).
    fn get(
        &self,
        request: &Request,
    ) -> impl Future<Output = Result<Response<Self::Body>, TransportError>> + Send;
}

/// Transport failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Connect / TLS / protocol failure.
    Network(String),
    /// Non-success HTTP status.
    Status(u16),
    /// Deadline exceeded.
    Timeout,
    /// URL scheme or syntax not supported.
    Unsupported(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(msg) => write!(f, "network error: {msg}"),
            Self::Status(code) => write!(f, "HTTP status {code}"),
            Self::Timeout => f.write_str("timed out"),
            Self::Unsupported(url) => write!(f, "unsupported URL: {url}"),
        }
    }
}

impl std::error::Error for TransportError {}
