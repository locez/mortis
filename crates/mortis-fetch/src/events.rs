//! Seam: progress events. The engine emits; the CLI renders a status line or
//! NDJSON. Provided through the capability context as `Arc<dyn EventSink>`;
//! when absent the engine runs silently.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use mortis_plan::{ItemKind, ItemReport};
use tokio::time::Instant;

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

/// Emit `Progress` once at least this many bytes arrived since the last tick.
const PROGRESS_STEP: u64 = 256 * 1024;
/// Emit `Progress` once at least this much time elapsed since the last tick.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug)]
struct ProgressGate {
    reported: u64,
    last_emit: Instant,
}

/// Per-item byte accounting shared by concurrent chunk writers.
#[derive(Debug)]
pub(crate) struct Meter {
    position: AtomicU64,
    transferred: AtomicU64,
    gate: Mutex<ProgressGate>,
}

impl Default for Meter {
    fn default() -> Self {
        Self {
            position: AtomicU64::new(0),
            transferred: AtomicU64::new(0),
            gate: Mutex::new(ProgressGate {
                reported: 0,
                last_emit: Instant::now(),
            }),
        }
    }
}

impl Meter {
    /// Resets the position (restart or resume offset) and throttle window,
    /// immediately emitting a `Progress` event when resuming at a non-zero
    /// offset so UI progress bars reflect the resumed prefix right away.
    pub(crate) fn set_position(&self, position: u64, name: &str, sink: Option<&dyn EventSink>) {
        self.position.store(position, Ordering::Relaxed);
        {
            let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            gate.reported = position;
            gate.last_emit = Instant::now();
        }
        if position > 0
            && let Some(sink) = sink
        {
            sink.event(&Event::Progress {
                name,
                bytes: position,
            });
        }
    }

    /// Records `n` new bytes, emitting a `Progress` event whenever at least
    /// `PROGRESS_STEP` bytes or `PROGRESS_INTERVAL` time elapsed since the
    /// last report.
    pub(crate) fn add(&self, n: u64, name: &str, sink: Option<&dyn EventSink>) {
        if n == 0 {
            return;
        }
        self.transferred.fetch_add(n, Ordering::Relaxed);
        let pos = self.position.fetch_add(n, Ordering::Relaxed) + n;
        let Some(sink) = sink else {
            return;
        };
        let emit_bytes = {
            let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            let latest = self.position.load(Ordering::Relaxed).max(pos);
            let now = Instant::now();
            if latest > gate.reported
                && (latest - gate.reported >= PROGRESS_STEP
                    || now.saturating_duration_since(gate.last_emit) >= PROGRESS_INTERVAL)
            {
                gate.reported = latest;
                gate.last_emit = now;
                Some(latest)
            } else {
                None
            }
        };
        if let Some(bytes) = emit_bytes {
            sink.event(&Event::Progress { name, bytes });
        }
    }

    /// Emits a final `Progress` event on completion if any bytes arrived since
    /// the last reported position.
    pub(crate) fn finish(&self, name: &str, sink: Option<&dyn EventSink>) {
        let Some(sink) = sink else {
            return;
        };
        let emit_bytes = {
            let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            let latest = self.position.load(Ordering::Relaxed);
            if latest > gate.reported {
                gate.reported = latest;
                gate.last_emit = Instant::now();
                Some(latest)
            } else {
                None
            }
        };
        if let Some(bytes) = emit_bytes {
            sink.event(&Event::Progress { name, bytes });
        }
    }

    /// Total bytes received over the network for this item.
    pub(crate) fn transferred(&self) -> u64 {
        self.transferred.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct ProgressRecorder(Mutex<Vec<u64>>);

    impl ProgressRecorder {
        fn take(&self) -> Vec<u64> {
            self.0.lock().unwrap().clone()
        }
    }

    impl EventSink for ProgressRecorder {
        fn event(&self, event: &Event<'_>) {
            if let Event::Progress { bytes, .. } = *event {
                self.0.lock().unwrap().push(bytes);
            }
        }
    }

    fn paused_rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    }

    #[test]
    fn time_throttled_progress_emits_on_interval_and_completion() {
        paused_rt().block_on(async {
            let meter = Meter::default();
            let rec = ProgressRecorder::default();
            let sink: Option<&dyn EventSink> = Some(&rec);

            meter.set_position(0, "slow.tar.xz", sink);
            tokio::time::advance(Duration::from_millis(50)).await;
            meter.add(16 * 1024, "slow.tar.xz", sink);
            assert!(rec.take().is_empty(), "below both byte and time thresholds");

            tokio::time::advance(Duration::from_millis(50)).await;
            meter.add(16 * 1024, "slow.tar.xz", sink);
            assert_eq!(rec.take(), vec![32 * 1024]);

            tokio::time::advance(Duration::from_millis(60)).await;
            meter.add(16 * 1024, "slow.tar.xz", sink);
            assert_eq!(rec.take(), vec![32 * 1024]);

            tokio::time::advance(Duration::from_millis(40)).await;
            meter.add(16 * 1024, "slow.tar.xz", sink);
            assert_eq!(rec.take(), vec![32 * 1024, 64 * 1024]);

            tokio::time::advance(Duration::from_millis(20)).await;
            meter.add(8 * 1024, "slow.tar.xz", sink);
            meter.finish("slow.tar.xz", sink);
            meter.finish("slow.tar.xz", sink);
            assert_eq!(rec.take(), vec![32 * 1024, 64 * 1024, 72 * 1024]);
            assert_eq!(meter.transferred(), 72 * 1024);
        });
    }

    #[test]
    fn fast_transfer_throttles_to_byte_step_without_flooding() {
        paused_rt().block_on(async {
            let meter = Meter::default();
            let rec = ProgressRecorder::default();
            let sink: Option<&dyn EventSink> = Some(&rec);

            meter.set_position(0, "fast.tar.xz", sink);
            for _ in 0..9 {
                meter.add(64 * 1024, "fast.tar.xz", sink);
            }
            meter.finish("fast.tar.xz", sink);
            assert_eq!(rec.take(), vec![256 * 1024, 512 * 1024, 576 * 1024]);

            // Exact multiple of PROGRESS_STEP does not duplicate on finish().
            let exact = Meter::default();
            let rec2 = ProgressRecorder::default();
            exact.set_position(0, "exact.bin", Some(&rec2));
            exact.add(PROGRESS_STEP, "exact.bin", Some(&rec2));
            exact.finish("exact.bin", Some(&rec2));
            assert_eq!(rec2.take(), vec![PROGRESS_STEP]);
        });
    }

    #[test]
    fn resume_emits_offset_and_byte_step_resets_time_window() {
        paused_rt().block_on(async {
            let meter = Meter::default();
            let rec = ProgressRecorder::default();
            let sink: Option<&dyn EventSink> = Some(&rec);

            let offset = 380 * 1024;
            meter.set_position(offset, "resume.tar.gz", sink);
            assert_eq!(rec.take(), vec![offset]);

            tokio::time::advance(Duration::from_millis(60)).await;
            meter.add(PROGRESS_STEP, "resume.tar.gz", sink);
            assert_eq!(rec.take(), vec![offset, offset + PROGRESS_STEP]);

            // 60ms after byte-step tick: total elapsed is 120ms, but only 60ms
            // since last progress event, so no premature tick.
            tokio::time::advance(Duration::from_millis(60)).await;
            meter.add(4 * 1024, "resume.tar.gz", sink);
            assert_eq!(rec.take(), vec![offset, offset + PROGRESS_STEP]);

            // 40ms later (100ms since last progress event): emits.
            tokio::time::advance(Duration::from_millis(40)).await;
            meter.add(4 * 1024, "resume.tar.gz", sink);
            assert_eq!(
                rec.take(),
                vec![
                    offset,
                    offset + PROGRESS_STEP,
                    offset + PROGRESS_STEP + 8 * 1024
                ]
            );
            assert_eq!(meter.transferred(), PROGRESS_STEP + 8 * 1024);
        });
    }
}
