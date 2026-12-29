//! `GENTOO_MIRRORS` URL resolution: each mirror's own
//! `<mirror>/distfiles/layout.conf` is fetched at most once per run, parsed
//! by `mortis-store`, and mapped to a file URL exactly like Portage's
//! `async_mirror_url` (fetch or parse failure ⇒ flat layout).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use mortis_plan::Digests;
use mortis_store::layout::{Layout, mirror_url, parse_layout_conf};
use tokio::sync::OnceCell;

use crate::transport::{Body, Request, Transport};

/// Upper bound on a `layout.conf` body.
const LAYOUT_CONF_MAX: usize = 64 * 1024;
/// Overall timeout for fetching a mirror's `layout.conf` before falling back to
/// flat layout.
const LAYOUT_CONF_TIMEOUT: Duration = Duration::from_secs(15);

type Cell = Arc<OnceCell<Arc<[Layout]>>>;

/// Per-run cache of mirror layouts.
#[derive(Debug, Default)]
pub(crate) struct MirrorLayouts {
    cells: Mutex<HashMap<String, Cell>>,
}

impl MirrorLayouts {
    /// URL of `filename` on `mirror`, fetching the mirror's layout on first use.
    pub(crate) async fn url<T: Transport>(
        &self,
        transport: &T,
        mirror: &str,
        filename: &str,
        digests: &Digests,
    ) -> String {
        let base = mirror.trim_end_matches('/');
        let cell = {
            let mut cells = self.cells.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(cells.entry(base.to_owned()).or_default())
        };
        let layouts = cell
            .get_or_init(|| async {
                let text =
                    tokio::time::timeout(LAYOUT_CONF_TIMEOUT, fetch_layout_conf(transport, base))
                        .await
                        .ok()
                        .flatten();
                Arc::from(
                    text.and_then(|t| parse_layout_conf(&t).ok())
                        .unwrap_or_default(),
                )
            })
            .await;
        mirror_url(base, layouts, filename, digests)
    }
}

async fn fetch_layout_conf<T: Transport>(transport: &T, base: &str) -> Option<String> {
    let url = format!("{base}/distfiles/layout.conf");
    let mut resp = transport.get(&Request::get(url)).await.ok()?;
    if resp.status != 200 {
        return None;
    }
    let mut text = Vec::new();
    while let Some(chunk) = resp.body.next_chunk().await.ok()? {
        text.extend_from_slice(&chunk);
        if text.len() > LAYOUT_CONF_MAX {
            return None;
        }
    }
    String::from_utf8(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;

    use crate::transport::{Response, TransportError};

    struct HangingBody;

    impl Body for HangingBody {
        async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
            std::future::pending::<()>().await;
            Ok(None)
        }
    }

    struct HangingTransport(AtomicUsize);

    impl Transport for HangingTransport {
        type Body = HangingBody;

        async fn get(&self, _request: &Request) -> Result<Response<HangingBody>, TransportError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
            unreachable!()
        }
    }

    #[test]
    fn layout_conf_timeout_falls_back_to_flat_and_caches() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            let transport = HangingTransport(AtomicUsize::new(0));
            let layouts = MirrorLayouts::default();
            let digests = Digests::new();

            let u1 = layouts
                .url(
                    &transport,
                    "https://slow.mirror.invalid/",
                    "foo.tgz",
                    &digests,
                )
                .await;
            assert_eq!(u1, "https://slow.mirror.invalid/distfiles/foo.tgz");
            assert_eq!(transport.0.load(Ordering::SeqCst), 1);

            // Second lookup hits cached flat fallback without re-fetching layout.conf.
            let u2 = layouts
                .url(
                    &transport,
                    "https://slow.mirror.invalid",
                    "bar.tgz",
                    &digests,
                )
                .await;
            assert_eq!(u2, "https://slow.mirror.invalid/distfiles/bar.tgz");
            assert_eq!(transport.0.load(Ordering::SeqCst), 1);
        });
    }
}
