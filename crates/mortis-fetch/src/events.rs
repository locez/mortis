//! Seam: progress events. The engine emits; the CLI renders a status line or
//! NDJSON. Provided through the capability context as `Arc<dyn EventSink>`;
//! when absent the engine runs silently.

use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::{ItemKind, ItemReport};

/// One progress event; borrowed fields avoid per-event allocation.
#[derive(Debug, Clone, Copy)]
pub enum Event<'a> {
    /// The item entered the queue.
    Queued {
        /// Manifest section.
        kind: ItemKind,
        /// Distfile name or binpkg CPV.
        name: &'a str,
        /// Expected size.
        size: Option<u64>,
    },
    /// A download attempt began.
    Started {
        /// Item name.
        name: &'a str,
        /// Candidate URL.
        uri: &'a str,
        /// Expected size.
        total: Option<u64>,
    },
    /// Bytes of the destination file obtained so far in this attempt
    /// (including a resumed prefix).
    Progress {
        /// Item name.
        name: &'a str,
        /// Cumulative byte position.
        bytes: u64,
    },
    /// An attempt failed; the engine retries or moves to the next candidate.
    Retry {
        /// Item name.
        name: &'a str,
        /// Failed URL.
        uri: &'a str,
        /// Why.
        reason: &'a str,
    },
    /// Final per-item result.
    Finished(&'a ItemReport),
}

/// Consumer of [`Event`]s; must be cheap and non-blocking.
pub trait EventSink: Send + Sync {
    /// Receives one event.
    fn event(&self, event: &Event<'_>);
}

/// Emit `Progress` at most once per this many bytes.
const PROGRESS_STEP: u64 = 256 * 1024;

/// Per-item byte accounting shared by concurrent chunk writers.
#[derive(Debug, Default)]
pub(crate) struct Meter {
    position: AtomicU64,
    transferred: AtomicU64,
    reported: AtomicU64,
}

impl Meter {
    /// Resets the position (restart or resume offset).
    pub(crate) fn set_position(&self, position: u64) {
        self.position.store(position, Ordering::Relaxed);
        self.reported.store(position, Ordering::Relaxed);
    }

    /// Records `n` new bytes, emitting a throttled `Progress` event.
    pub(crate) fn add(&self, n: u64, name: &str, sink: Option<&dyn EventSink>) {
        self.transferred.fetch_add(n, Ordering::Relaxed);
        let pos = self.position.fetch_add(n, Ordering::Relaxed) + n;
        let last = self.reported.load(Ordering::Relaxed);
        if let Some(sink) = sink
            && pos.saturating_sub(last) >= PROGRESS_STEP
            && self
                .reported
                .compare_exchange(last, pos, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            sink.event(&Event::Progress { name, bytes: pos });
        }
    }

    /// Total bytes received over the network for this item.
    pub(crate) fn transferred(&self) -> u64 {
        self.transferred.load(Ordering::Relaxed)
    }
}
