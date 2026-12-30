//! Telemetry tests: time-throttled progress ticks, completion ticks, retry
//! URI/reason reporting across transient/mirror/range failures, and `Started`
//! total/resume-offset accuracy.

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::{TempDir, manifest};
use mortis_fetch::{
    Body, ByteRange, ContentRange, Engine, EngineOptions, Event, EventSink, Request, Response,
    Transport, TransportError,
};
use mortis_kernel::Capabilities;
use mortis_plan::{Distfile, FetchReport, Outcome, Restrict};
use mortis_store::config::DEFAULT_FETCH_RESUME_MIN_SIZE;
use mortis_store::digest::{ChecksumFilter, HashAlgo};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Recorded {
    Started {
        name: String,
        uri: String,
        total: Option<u64>,
    },
    Progress {
        name: String,
        bytes: u64,
    },
    Retry {
        name: String,
        uri: String,
        reason: String,
    },
}

#[derive(Default)]
struct Recorder(Mutex<Vec<Recorded>>);

impl EventSink for Recorder {
    fn event(&self, event: &Event<'_>) {
        let entry = match *event {
            Event::Started { name, uri, total } => Recorded::Started {
                name: name.to_owned(),
                uri: uri.to_owned(),
                total,
            },
            Event::Progress { name, bytes } => Recorded::Progress {
                name: name.to_owned(),
                bytes,
            },
            Event::Retry { name, uri, reason } => Recorded::Retry {
                name: name.to_owned(),
                uri: uri.to_owned(),
                reason: reason.to_owned(),
            },
            Event::Queued { .. } | Event::Finished(_) => return,
        };
        self.0.lock().unwrap().push(entry);
    }
}

struct StepBody(VecDeque<(Duration, Result<Bytes, TransportError>)>);

impl StepBody {
    fn immediate(data: Vec<u8>) -> Self {
        let mut q = VecDeque::new();
        if !data.is_empty() {
            q.push_back((Duration::ZERO, Ok(Bytes::from(data))));
        }
        Self(q)
    }
}

impl Body for StepBody {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        let Some((delay, item)) = self.0.pop_front() else {
            return Ok(None);
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        item.map(Some)
    }
}

type Handler = dyn Fn(&Request, usize) -> Result<Response<StepBody>, TransportError> + Send + Sync;

struct MockTransport {
    seq: AtomicUsize,
    handler: Arc<Handler>,
}

impl Transport for MockTransport {
    type Body = StepBody;

    async fn get(&self, request: &Request) -> Result<Response<StepBody>, TransportError> {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        (self.handler)(request, n)
    }
}

fn ok_resp(body: StepBody, content_length: Option<u64>) -> Response<StepBody> {
    Response {
        status: 200,
        content_length,
        content_range: None,
        accept_ranges: false,
        etag: None,
        last_modified: None,
        retry_after: None,
        body,
    }
}

fn status_resp(status: u16, retry_after: Option<Duration>) -> Response<StepBody> {
    Response {
        status,
        content_length: Some(0),
        content_range: None,
        accept_ranges: false,
        etag: None,
        last_modified: None,
        retry_after,
        body: StepBody::immediate(Vec::new()),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_mock(
    tag: &str,
    name: &str,
    size: Option<u64>,
    data: &[u8],
    uris: Vec<String>,
    partial: Option<&[u8]>,
    opts: EngineOptions,
    handler: impl Fn(&Request, usize) -> Result<Response<StepBody>, TransportError>
    + Send
    + Sync
    + 'static,
) -> (FetchReport, Vec<Recorded>) {
    let dir = TempDir::new(tag);
    if let Some(prefix) = partial {
        common::write_partial(&dir.distdir().join(format!("{name}.__download__")), prefix);
    }
    let m = manifest(
        &dir,
        Vec::new(),
        vec![Distfile {
            filename: name.to_owned(),
            size,
            digests: BTreeMap::from([("SHA512".into(), HashAlgo::Sha512.hex_digest(data))]),
            uris,
            restrict: Restrict::default(),
            owners: vec!["app-misc/test-1".into()],
        }],
        Vec::new(),
    );
    let recorder = Arc::new(Recorder::default());
    let mut caps = Capabilities::default();
    caps.provide(Arc::clone(&recorder) as Arc<dyn EventSink>)
        .unwrap();
    let transport = MockTransport {
        seq: AtomicUsize::new(0),
        handler: Arc::new(handler),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let report = rt
        .block_on(
            Engine::new(transport, opts)
                .with_resume_min_size(DEFAULT_FETCH_RESUME_MIN_SIZE)
                .with_checksum_filter(ChecksumFilter::default())
                .run(&m, &caps),
        )
        .unwrap();
    let events = recorder.0.lock().unwrap().clone();
    (report, events)
}

#[test]
fn slow_stream_emits_time_throttled_progress_and_final_tick() {
    let data = vec![b's'; 50 * 1024];
    let body_data = data.clone();
    let (report, events) = run_mock(
        "slow-stream",
        "slow.tar.xz",
        Some(data.len() as u64),
        &data,
        vec!["https://slow.example/slow.tar.xz".into()],
        None,
        EngineOptions::default(),
        move |_, _| {
            let chunks = body_data
                .chunks(10 * 1024)
                .map(|c| (Duration::from_millis(60), Ok(Bytes::copy_from_slice(c))))
                .collect();
            Ok(ok_resp(StepBody(chunks), Some(body_data.len() as u64)))
        },
    );
    assert_eq!(report.items[0].outcome, Outcome::Fetched);
    let ticks: Vec<u64> = events
        .iter()
        .filter_map(|e| match e {
            Recorded::Progress { bytes, .. } => Some(*bytes),
            _ => None,
        })
        .collect();
    // 5 chunks * 60ms: tick at chunk 2 (120ms = 20 KiB), chunk 4 (240ms = 40 KiB),
    // and final completion tick (50 KiB).
    assert_eq!(ticks, vec![20 * 1024, 40 * 1024, 50 * 1024]);
}

#[test]
fn retry_events_carry_uri_and_reason_across_transient_and_mirror_failover() {
    let good = b"verified-distfile-payload".to_vec();
    let bad = b"corrupted-distfile-bytes!".to_vec();
    let (g, b) = (good.clone(), bad.clone());
    let m1 = "https://m1.example/pkg.tar.gz".to_owned();
    let m2 = "https://m2.example/pkg.tar.gz".to_owned();
    let up = "https://up.example/pkg.tar.gz".to_owned();
    let m1_hits = Arc::new(AtomicUsize::new(0));
    let m1_hits_bg = Arc::clone(&m1_hits);
    let (m1c, m2c) = (m1.clone(), m2.clone());
    let (report, events) = run_mock(
        "retry-telemetry",
        "pkg.tar.gz",
        Some(good.len() as u64),
        &good,
        vec![m1.clone(), m2.clone(), up.clone()],
        None,
        EngineOptions {
            retries: 1,
            ..EngineOptions::default()
        },
        move |req, _| {
            if req.url == m1c {
                if m1_hits_bg.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(status_resp(503, Some(Duration::from_millis(10))))
                } else {
                    Ok(status_resp(404, None))
                }
            } else if req.url == m2c {
                Ok(ok_resp(
                    StepBody::immediate(b.clone()),
                    Some(b.len() as u64),
                ))
            } else {
                Ok(ok_resp(
                    StepBody::immediate(g.clone()),
                    Some(g.len() as u64),
                ))
            }
        },
    );
    assert_eq!(report.items[0].outcome, Outcome::Fetched);
    assert_eq!(report.items[0].uri.as_deref(), Some(up.as_str()));
    let retries: Vec<(&str, &str)> = events
        .iter()
        .filter_map(|e| match e {
            Recorded::Retry { name, uri, reason } => {
                assert_eq!(name, "pkg.tar.gz");
                Some((uri.as_str(), reason.as_str()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(retries.len(), 3, "{retries:?}");
    assert_eq!(retries[0], (m1.as_str(), "HTTP 503 (throttled)"));
    assert_eq!(retries[1], (m1.as_str(), "HTTP 404"));
    assert_eq!(retries[2].0, m2.as_str());
    assert!(
        retries[2].1.contains("SHA512"),
        "checksum failover reason must identify mismatch: {}",
        retries[2].1
    );

    // Single candidate returning 404 must not emit a misleading Retry event.
    let (fail_report, fail_events) = run_mock(
        "single-404",
        "missing.tar.gz",
        Some(good.len() as u64),
        &good,
        vec!["https://only.example/missing.tar.gz".into()],
        None,
        EngineOptions {
            retries: 0,
            ..EngineOptions::default()
        },
        |_, _| Ok(status_resp(404, None)),
    );
    assert_eq!(fail_report.items[0].outcome, Outcome::Failed);
    assert!(
        !fail_events
            .iter()
            .any(|e| matches!(e, Recorded::Retry { .. })),
        "no retry event when no retry or fallback candidate remains: {fail_events:?}"
    );
}

#[test]
fn started_total_and_progress_reflect_resumed_offset_and_inferred_lengths() {
    // 1. Known manifest size with resumed 206 prefix: Started has full total,
    //    Progress immediately emits resumed offset and ends at full size.
    let data = vec![0x5a; 420 * 1024];
    let offset = 380 * 1024usize;
    let tail = data[offset..].to_vec();
    let total = data.len() as u64;
    let (report, events) = run_mock(
        "resume-known",
        "resumed.bin",
        Some(total),
        &data,
        vec!["https://m.example/resumed.bin".into()],
        Some(&data[..offset]),
        EngineOptions::default(),
        move |req, _| {
            assert_eq!(
                req.range,
                Some(ByteRange {
                    start: offset as u64,
                    end: None
                })
            );
            Ok(Response {
                status: 206,
                content_length: Some(tail.len() as u64),
                content_range: Some(ContentRange {
                    start: offset as u64,
                    end: total - 1,
                    total: Some(total),
                }),
                accept_ranges: true,
                etag: None,
                last_modified: None,
                retry_after: None,
                body: StepBody::immediate(tail.clone()),
            })
        },
    );
    assert_eq!(report.items[0].outcome, Outcome::Fetched);
    assert_eq!(report.items[0].bytes, (data.len() - offset) as u64);
    assert!(events.contains(&Recorded::Started {
        name: "resumed.bin".into(),
        uri: "https://m.example/resumed.bin".into(),
        total: Some(total),
    }));
    let ticks: Vec<u64> = events
        .iter()
        .filter_map(|e| match e {
            Recorded::Progress { bytes, .. } => Some(*bytes),
            _ => None,
        })
        .collect();
    assert_eq!(ticks, vec![offset as u64, total]);

    // 2. Unknown manifest size (None): attempt 1 cuts mid-transfer without
    //    Content-Length; attempt 2 resumes with 206 `bytes start-end/*` +
    //    Content-Length -> Started learns `offset + remaining` total.
    let no_size = vec![0x33; 120 * 1024];
    let cut = 50 * 1024usize;
    let part1 = no_size[..cut].to_vec();
    let part2 = no_size[cut..].to_vec();
    let full_len = no_size.len() as u64;
    let (r2, ev2) = run_mock(
        "resume-no-size",
        "no-size.bin",
        None,
        &no_size,
        vec!["https://m.example/no-size.bin".into()],
        None,
        EngineOptions {
            retries: 1,
            ..EngineOptions::default()
        },
        move |_, seq| {
            if seq == 0 {
                let mut q = VecDeque::new();
                q.push_back((Duration::ZERO, Ok(Bytes::from(part1.clone()))));
                q.push_back((Duration::ZERO, Err(TransportError::Timeout)));
                Ok(ok_resp(StepBody(q), None))
            } else {
                Ok(Response {
                    status: 206,
                    content_length: Some(part2.len() as u64),
                    content_range: Some(ContentRange {
                        start: cut as u64,
                        end: full_len - 1,
                        total: None,
                    }),
                    accept_ranges: true,
                    etag: None,
                    last_modified: None,
                    retry_after: None,
                    body: StepBody::immediate(part2.clone()),
                })
            }
        },
    );
    assert_eq!(r2.items[0].outcome, Outcome::Fetched);
    assert!(
        ev2.contains(&Recorded::Started {
            name: "no-size.bin".into(),
            uri: "https://m.example/no-size.bin".into(),
            total: Some(full_len),
        }),
        "206 resume without manifest SIZE must compute total including resumed offset: {ev2:?}"
    );
    assert!(
        ev2.contains(&Recorded::Retry {
            name: "no-size.bin".into(),
            uri: "https://m.example/no-size.bin".into(),
            reason: "timed out".into(),
        }),
        "{ev2:?}"
    );
    let ticks2: Vec<u64> = ev2
        .iter()
        .filter_map(|e| match e {
            Recorded::Progress { bytes, .. } => Some(*bytes),
            _ => None,
        })
        .collect();
    assert_eq!(ticks2, vec![cut as u64, full_len]);

    // 3. Unknown manifest size (None) with plain 200 + Content-Length updates Started.total.
    let small = vec![0x44; 8192];
    let small_body = small.clone();
    let (r3, ev3) = run_mock(
        "ok-no-size",
        "plain.bin",
        None,
        &small,
        vec!["https://m.example/plain.bin".into()],
        None,
        EngineOptions::default(),
        move |_, _| {
            Ok(ok_resp(
                StepBody::immediate(small_body.clone()),
                Some(small_body.len() as u64),
            ))
        },
    );
    assert_eq!(r3.items[0].outcome, Outcome::Fetched);
    assert!(ev3.contains(&Recorded::Started {
        name: "plain.bin".into(),
        uri: "https://m.example/plain.bin".into(),
        total: Some(small.len() as u64),
    }));
}

#[test]
fn chunked_range_transient_retry_emits_retry_and_final_progress() {
    let size = (16usize << 20) + 128 * 1024;
    let data = Arc::new(vec![0x7c; size]);
    let body_data = Arc::clone(&data);
    let throttled_once = Arc::new(AtomicUsize::new(0));
    let throttled_bg = Arc::clone(&throttled_once);
    let url = "https://cdn.example/huge.tar.xz".to_owned();
    let (report, events) = run_mock(
        "chunk-retry",
        "huge.tar.xz",
        Some(size as u64),
        &data,
        vec![url.clone()],
        None,
        EngineOptions {
            per_host: 2,
            retries: 1,
            ..EngineOptions::default()
        },
        move |req, _| {
            if req.if_range.is_some() && throttled_bg.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(status_resp(503, Some(Duration::from_millis(10))));
            }
            let range = req.range.unwrap();
            let start = range.start as usize;
            let end = range.end.map_or(body_data.len() - 1, |e| e as usize);
            let slice = body_data[start..=end].to_vec();
            Ok(Response {
                status: 206,
                content_length: Some(slice.len() as u64),
                content_range: Some(ContentRange {
                    start: start as u64,
                    end: end as u64,
                    total: Some(body_data.len() as u64),
                }),
                accept_ranges: true,
                etag: Some("\"v1\"".into()),
                last_modified: None,
                retry_after: None,
                body: StepBody::immediate(slice),
            })
        },
    );
    assert_eq!(report.items[0].outcome, Outcome::Fetched);
    assert!(
        events.iter().any(|e| matches!(
            e,
            Recorded::Retry { name, uri, reason }
                if name == "huge.tar.xz"
                    && uri == &url
                    && reason.starts_with("range ")
                    && reason.contains("HTTP 503 (throttled)")
        )),
        "expected chunked range retry event: {events:?}"
    );
    let last_progress = events.iter().rev().find_map(|e| match e {
        Recorded::Progress { bytes, .. } => Some(*bytes),
        _ => None,
    });
    assert_eq!(last_progress, Some(size as u64));
}

#[test]
fn unbounded_download_rejects_oversized_content_length() {
    let (report, _) = run_mock(
        "oversized-cl",
        "dos.tar.gz",
        None,
        b"expected",
        vec!["https://dos.example/dos.tar.gz".into()],
        None,
        EngineOptions {
            retries: 0,
            ..EngineOptions::default()
        },
        |_, _| {
            Ok(ok_resp(
                StepBody::immediate(Vec::new()),
                Some(mortis_fetch::MAX_UNBOUNDED_DOWNLOAD_BYTES + 1),
            ))
        },
    );
    assert_eq!(report.items[0].outcome, Outcome::Invalid);
    assert!(
        report.items[0]
            .message
            .as_deref()
            .unwrap_or("")
            .contains("safety limit"),
        "{:?}",
        report.items[0].message
    );
}
