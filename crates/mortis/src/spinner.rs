//! Ephemeral non-raw stderr spinner for slow startup / repository-load /
//! dependency-resolve phases (pure Rust, zero external crates, zero `unsafe`).
//!
//! - Delays 120 ms before drawing the first frame so fast (`< 50 ms`) commands
//!   never flicker or write any bytes to stderr.
//! - Automatically disabled on non-TTY stderr, `TERM=dumb`, `--quiet`,
//!   `--json`, and `--ndjson`.
//! - RAII [`Drop`] guard guarantees `\r\x1b[K` (+ `OSC 9;4` / `xterm-title`
//!   clear) is flushed to stderr before any subsequent output, prompt, or error.

use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use crate::output::{ColorChoice, Style};
use crate::term::{OscProgress, is_dumb_term, osc_progress, osc_reset_all, osc_title};

const INITIAL_DELAY: Duration = Duration::from_millis(120);
const FRAME_INTERVAL: Duration = Duration::from_millis(80);
const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Ephemeral stderr progress spinner with RAII cleanup on drop.
#[derive(Debug)]
pub(crate) struct Spinner {
    inner: Option<Running>,
}

#[derive(Debug)]
struct Running {
    stop_tx: Option<mpsc::Sender<()>>,
    message: Arc<Mutex<String>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Spinner {
    /// Starts an ephemeral spinner if `enabled` is true and stderr is an
    /// interactive non-`dumb` TTY; otherwise returns a zero-cost no-op guard.
    pub(crate) fn start(message: impl Into<String>, enabled: bool, color: ColorChoice) -> Self {
        if !enabled || !io::stderr().is_terminal() || is_dumb_term() {
            return Self { inner: None };
        }
        let style = Style::for_stderr(color);
        Self::spawn(message.into(), style, INITIAL_DELAY)
    }

    fn spawn(initial: String, style: Style, delay: Duration) -> Self {
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let message = Arc::new(Mutex::new(initial));
        let msg_ref = Arc::clone(&message);
        let shown = Arc::new(AtomicBool::new(false));
        let shown_ref = Arc::clone(&shown);

        let handle = thread::spawn(move || {
            // Do not draw at all if work finishes faster than `delay`.
            if stop_rx.recv_timeout(delay) != Err(mpsc::RecvTimeoutError::Timeout) {
                return;
            }
            shown_ref.store(true, Ordering::Release);
            let mut idx = 0usize;
            let mut last_title = String::new();
            let mut sent_progress = false;

            loop {
                let text = msg_ref.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let line = format_frame(FRAMES[idx % FRAMES.len()], &text, style);
                let title = format!("mortis: {text}");
                let mut err = io::stderr().lock();
                if !sent_progress {
                    let _ = write!(err, "{}", osc_progress(OscProgress::Indeterminate));
                    sent_progress = true;
                }
                if title != last_title {
                    let _ = write!(err, "{}", osc_title(&title));
                    last_title = title;
                }
                let _ = write!(err, "\r\x1b[K{line}");
                let _ = err.flush();
                drop(err);

                idx = idx.wrapping_add(1);
                if stop_rx.recv_timeout(FRAME_INTERVAL) != Err(mpsc::RecvTimeoutError::Timeout) {
                    break;
                }
            }

            if shown_ref.load(Ordering::Acquire) {
                let mut err = io::stderr().lock();
                let _ = write!(err, "\r\x1b[K{}", osc_reset_all());
                let _ = err.flush();
            }
        });

        Self {
            inner: Some(Running {
                stop_tx: Some(stop_tx),
                message,
                handle: Some(handle),
            }),
        }
    }

    /// Updates the displayed phase message (e.g. `"Loading repositories..."`
    /// -> `"Resolving dependencies..."`) without restarting the delay timer.
    pub(crate) fn set_message(&self, message: impl Into<String>) {
        if let Some(running) = &self.inner {
            *running.message.lock().unwrap_or_else(|e| e.into_inner()) = message.into();
        }
    }

    /// Stops and clears the spinner immediately (equivalent to `drop(self)`).
    pub(crate) fn stop(&mut self) {
        if let Some(mut running) = self.inner.take() {
            running.stop_tx.take();
            if let Some(handle) = running.handle.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop();
    }
}

fn format_frame(glyph: &str, message: &str, style: Style) -> String {
    format!(
        "{} {}",
        style.paint("36;1", glyph),
        style.paint("2", message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_spinner_is_zero_cost_noop() {
        let mut s = Spinner::start("Resolving...", false, ColorChoice::Never);
        assert!(s.inner.is_none());
        s.set_message("Still resolving...");
        s.stop();
    }

    #[test]
    fn fast_finish_before_initial_delay_exits_immediately() {
        let s = Spinner::spawn(
            "Loading...".into(),
            Style::new(false),
            Duration::from_secs(5),
        );
        s.set_message("Updated");
        let t0 = std::time::Instant::now();
        drop(s);
        // Drop wakes channel immediately (never blocks for delay).
        assert!(t0.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn formats_plain_and_colored_frames() {
        assert_eq!(
            format_frame("⠋", "Resolving @world...", Style::new(false)),
            "⠋ Resolving @world..."
        );
        assert_eq!(
            format_frame("⠋", "Resolving @world...", Style::new(true)),
            "\x1b[36;1m⠋\x1b[0m \x1b[2mResolving @world...\x1b[0m"
        );
    }
}
