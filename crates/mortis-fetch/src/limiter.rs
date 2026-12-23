//! Per-host connection limits with AIMD adaptation.
//!
//! Each host starts at the configured cap. A throttling answer (429/503)
//! halves the host's window (multiplicative decrease, floor 1) and pauses new
//! requests until `Retry-After` (or an exponential default) elapses; every
//! success grows the window by `1/window` (additive increase) up to the cap.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until};

const BACKOFF_BASE: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(120);

/// Registry of per-host limiters keyed by URL authority.
#[derive(Debug)]
pub(crate) struct HostLimits {
    cap: usize,
    hosts: Mutex<HashMap<String, Arc<Host>>>,
}

impl HostLimits {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            hosts: Mutex::new(HashMap::new()),
        }
    }

    /// The limiter for `url`'s authority (scheme-less `host[:port]`).
    pub(crate) fn for_url(&self, url: &str) -> Arc<Host> {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            hosts
                .entry(authority(url).to_owned())
                .or_insert_with(|| Arc::new(Host::new(self.cap))),
        )
    }
}

fn authority(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    auth.rsplit_once('@').map_or(auth, |(_, h)| h)
}

#[derive(Debug)]
struct State {
    active: usize,
    window: f64,
    paused_until: Option<Instant>,
    strikes: u32,
}

/// One host's adaptive limiter.
#[derive(Debug)]
pub(crate) struct Host {
    cap: f64,
    state: Mutex<State>,
    wake: Notify,
}

/// Held connection slot; released on drop.
#[derive(Debug)]
pub(crate) struct Permit {
    host: Arc<Host>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.host.lock().active -= 1;
        self.host.wake.notify_waiters();
    }
}

impl Host {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap as f64,
            state: Mutex::new(State {
                active: 0,
                window: cap as f64,
                paused_until: None,
                strikes: 0,
            }),
            wake: Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for a slot within the current window and outside any pause.
    pub(crate) async fn acquire(self: &Arc<Self>) -> Permit {
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let pause = {
                let mut s = self.lock();
                match s.paused_until {
                    Some(until) if until > Instant::now() => Some(until),
                    _ if (s.active as f64) < s.window.floor() => {
                        s.active += 1;
                        return Permit {
                            host: Arc::clone(self),
                        };
                    }
                    _ => None,
                }
            };
            match pause {
                Some(until) => sleep_until(until).await,
                None => notified.await,
            }
        }
    }

    /// Additive increase after a successful response.
    pub(crate) fn success(&self) {
        let mut s = self.lock();
        s.window = (s.window + 1.0 / s.window).min(self.cap);
        s.strikes = 0;
        drop(s);
        self.wake.notify_waiters();
    }

    /// Multiplicative decrease plus a pause after 429/503.
    pub(crate) fn throttled(&self, retry_after: Option<Duration>) {
        let mut s = self.lock();
        s.window = (s.window / 2.0).max(1.0);
        let pause = retry_after.unwrap_or_else(|| BACKOFF_BASE * 2u32.saturating_pow(s.strikes));
        s.strikes = s.strikes.saturating_add(1);
        let until = Instant::now() + pause.min(BACKOFF_MAX);
        s.paused_until = Some(s.paused_until.map_or(until, |p| p.max(until)));
    }

    #[cfg(test)]
    fn window(&self) -> f64 {
        self.lock().window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    }

    #[test]
    fn authority_extraction() {
        assert_eq!(authority("https://u:p@h.example:81/x?y"), "h.example:81");
        assert_eq!(authority("http://h"), "h");
    }

    #[test]
    fn cap_limits_concurrency_and_aimd_adapts() {
        rt().block_on(async {
            let limits = HostLimits::new(2);
            let host = limits.for_url("http://a/x");
            assert!(Arc::ptr_eq(&host, &limits.for_url("http://a/y")));
            let p1 = host.acquire().await;
            let _p2 = host.acquire().await;
            let third = tokio::time::timeout(Duration::from_secs(1), host.acquire()).await;
            assert!(third.is_err(), "third slot must wait");
            drop(p1);
            let _p3 = host.acquire().await;

            host.throttled(Some(Duration::from_secs(5)));
            assert_eq!(host.window(), 1.0);
            host.success();
            assert_eq!(host.window(), 2.0);
            host.success();
            assert_eq!(host.window(), 2.0, "capped");
        });
    }

    #[test]
    fn throttle_pauses_until_retry_after() {
        rt().block_on(async {
            let host = HostLimits::new(3).for_url("http://b/");
            host.throttled(Some(Duration::from_secs(7)));
            let start = Instant::now();
            drop(host.acquire().await);
            assert!(start.elapsed() >= Duration::from_secs(7));
        });
    }
}
