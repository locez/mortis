//! `GENTOO_MIRRORS` URL resolution: each mirror's own
//! `<mirror>/distfiles/layout.conf` is fetched at most once per run, parsed
//! by `mortis-store`, and mapped to a file URL exactly like Portage's
//! `async_mirror_url` (fetch or parse failure ⇒ flat layout).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use mortis_plan::Digests;
use mortis_store::layout::{Layout, mirror_url, parse_layout_conf};
use tokio::sync::OnceCell;

use crate::transport::{Body, Request, Transport};

/// Upper bound on a `layout.conf` body.
const LAYOUT_CONF_MAX: usize = 64 * 1024;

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
                let text = fetch_layout_conf(transport, base).await;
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
