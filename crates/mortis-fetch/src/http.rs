//! HTTP(S) provider of the [`Transport`] seam: hyper 1 (http1) over tokio,
//! rustls with the `ring` provider and system roots (`rustls-native-certs`).

use bytes::Bytes;

use crate::transport::{Body, Request, Response, Transport, TransportError};

/// Production transport.
#[derive(Debug, Default)]
pub struct HttpTransport {}

/// Streaming hyper body.
#[derive(Debug)]
pub struct HttpBody {}

impl Body for HttpBody {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        todo!("fetch")
    }
}

impl Transport for HttpTransport {
    type Body = HttpBody;

    async fn get(&self, _request: &Request) -> Result<Response<HttpBody>, TransportError> {
        todo!("fetch: hyper client, redirects, Range, timeouts")
    }
}
