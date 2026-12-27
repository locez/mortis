//! Shared in-process HTTP/1.1 mock server and fixture helpers for integration tests.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mortis_fetch::{EngineOptions, Event, EventSink};
use mortis_plan::{Binpkg, Digests, Distfile, FetchManifest, Restrict, SCHEMA_VERSION, Settings};
use mortis_store::digest::HashAlgo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
pub(crate) struct HttpReq {
    pub(crate) path: String,
    pub(crate) range: Option<String>,
    pub(crate) if_range: Option<String>,
    pub(crate) authorization: Option<String>,
}

pub(crate) struct HttpReply {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
    pub(crate) cut_after: Option<usize>,
    pub(crate) chunked: bool,
    pub(crate) delay: Option<Duration>,
}

impl HttpReply {
    pub(crate) fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.into(),
            cut_after: None,
            chunked: false,
            delay: None,
        }
    }

    pub(crate) fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            cut_after: None,
            chunked: false,
            delay: None,
        }
    }

    pub(crate) fn header(mut self, k: &str, v: impl Into<String>) -> Self {
        self.headers.push((k.to_owned(), v.into()));
        self
    }

    pub(crate) fn cut(mut self, after: usize) -> Self {
        self.cut_after = Some(after);
        self
    }

    pub(crate) fn delay(mut self, d: Duration) -> Self {
        self.delay = Some(d);
        self
    }

    /// Answers a normal or ranged request over `data`, honoring `etag` if set.
    pub(crate) fn ranged(
        data: &[u8],
        range: Option<&str>,
        etag: Option<&str>,
        accept_ranges: bool,
    ) -> Self {
        let mut reply = match range.and_then(|r| parse_range(r, data.len())) {
            Some(Ok((start, end))) => Self {
                status: 206,
                headers: vec![(
                    "Content-Range".into(),
                    format!("bytes {start}-{end}/{}", data.len()),
                )],
                body: data[start..=end].to_vec(),
                cut_after: None,
                chunked: false,
                delay: None,
            },
            Some(Err(())) => Self::status(416),
            None => Self::ok(data.to_vec()),
        };
        if accept_ranges {
            reply = reply.header("Accept-Ranges", "bytes");
        }
        if let Some(tag) = etag {
            reply = reply.header("ETag", tag);
        }
        reply
    }
}

fn parse_range(hdr: &str, len: usize) -> Option<Result<(usize, usize), ()>> {
    let (s, e) = hdr.trim().strip_prefix("bytes=")?.split_once('-')?;
    let start: usize = s.parse().ok()?;
    let end = if e.is_empty() {
        len.checked_sub(1)?
    } else {
        e.parse::<usize>().ok()?.min(len.checked_sub(1)?)
    };
    Some(if start <= end && start < len {
        Ok((start, end))
    } else {
        Err(())
    })
}

pub(crate) struct MockServer {
    pub(crate) base: String,
    reqs: Arc<Mutex<Vec<HttpReq>>>,
    max_in_flight: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockServer {
    pub(crate) async fn start(
        handler: impl Fn(HttpReq, usize) -> HttpReply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reqs = Arc::new(Mutex::new(Vec::new()));
        let reqs_bg = Arc::clone(&reqs);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let max_bg = Arc::clone(&max_in_flight);
        let handler = Arc::new(handler);
        let seq = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (reqs, handler, seq) =
                    (Arc::clone(&reqs_bg), Arc::clone(&handler), Arc::clone(&seq));
                let (in_flight, max_bg) = (Arc::clone(&in_flight), Arc::clone(&max_bg));
                tokio::spawn(async move {
                    let Some(req) = read_http_req(&mut sock).await else {
                        return;
                    };
                    let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    max_bg.fetch_max(cur, Ordering::SeqCst);
                    reqs.lock().unwrap().push(req.clone());
                    let n = seq.fetch_add(1, Ordering::SeqCst);
                    let reply = handler(req, n);
                    if let Some(d) = reply.delay {
                        tokio::time::sleep(d).await;
                    }
                    let _ = write_http_reply(&mut sock, reply).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            base: format!("http://{addr}"),
            reqs,
            max_in_flight,
            task,
        }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub(crate) fn requests(&self) -> Vec<HttpReq> {
        self.reqs.lock().unwrap().clone()
    }

    pub(crate) fn max_in_flight(&self) -> usize {
        self.max_in_flight.load(Ordering::SeqCst)
    }
}

async fn read_http_req(sock: &mut tokio::net::TcpStream) -> Option<HttpReq> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 16 * 1024 {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let mut lines = head.split("\r\n");
    let path = lines.next()?.split_whitespace().nth(1)?.to_owned();
    let (mut range, mut if_range, mut authorization) = (None, None, None);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("range") {
                range = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("if-range") {
                if_range = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("authorization") {
                authorization = Some(v.trim().to_owned());
            }
        }
    }
    Some(HttpReq {
        path,
        range,
        if_range,
        authorization,
    })
}

async fn write_http_reply(
    sock: &mut tokio::net::TcpStream,
    reply: HttpReply,
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {} OK\r\nConnection: close\r\n", reply.status);
    for (k, v) in &reply.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if reply.chunked {
        head.push_str("Transfer-Encoding: chunked\r\n\r\n");
        sock.write_all(head.as_bytes()).await?;
        for chunk in reply.body.chunks(64 * 1024) {
            sock.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await?;
            sock.write_all(chunk).await?;
            sock.write_all(b"\r\n").await?;
        }
        sock.write_all(b"0\r\n\r\n").await?;
    } else {
        head.push_str(&format!("Content-Length: {}\r\n\r\n", reply.body.len()));
        sock.write_all(head.as_bytes()).await?;
        let end = reply.cut_after.unwrap_or(reply.body.len());
        sock.write_all(&reply.body[..end]).await?;
    }
    sock.flush().await
}

pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mortis-fetch-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("distfiles")).unwrap();
        fs::create_dir_all(dir.join("binpkgs")).unwrap();
        Self(dir)
    }

    pub(crate) fn distdir(&self) -> PathBuf {
        self.0.join("distfiles")
    }

    pub(crate) fn pkgdir(&self) -> PathBuf {
        self.0.join("binpkgs")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
pub(crate) struct EventLog(pub(crate) Mutex<Vec<String>>);

impl EventSink for EventLog {
    fn event(&self, event: &Event<'_>) {
        let tag = match event {
            Event::Queued { name, .. } => format!("queued:{name}"),
            Event::Started { name, .. } => format!("started:{name}"),
            Event::Progress { name, bytes } => format!("progress:{name}:{bytes}"),
            Event::Retry { name, reason, .. } => format!("retry:{name}:{reason}"),
            Event::Finished(r) => format!("finished:{}:{:?}", r.name, r.outcome),
        };
        self.0.lock().unwrap().push(tag);
    }
}

pub(crate) fn digests(data: &[u8]) -> Digests {
    BTreeMap::from([
        ("BLAKE2B".into(), HashAlgo::Blake2b.hex_digest(data)),
        ("SHA512".into(), HashAlgo::Sha512.hex_digest(data)),
    ])
}

pub(crate) fn dist(name: &str, data: &[u8], uris: Vec<String>, restrict: Restrict) -> Distfile {
    Distfile {
        filename: name.into(),
        size: Some(data.len() as u64),
        digests: digests(data),
        uris,
        restrict,
        owners: vec!["cat/pkg-1".into()],
    }
}

pub(crate) fn manifest(
    dir: &TempDir,
    mirrors: Vec<String>,
    distfiles: Vec<Distfile>,
    binpkgs: Vec<Binpkg>,
) -> FetchManifest {
    FetchManifest {
        schema_version: SCHEMA_VERSION,
        settings: Settings {
            distdir: dir.distdir(),
            pkgdir: dir.pkgdir(),
            local_mirrors: Vec::new(),
            mirrors,
            gpg_dir: None,
        },
        distfiles,
        binpkgs,
    }
}

pub(crate) fn run_async<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

pub(crate) fn fast_opts() -> EngineOptions {
    EngineOptions {
        jobs: 4,
        per_host: 3,
        retries: 2,
        dry_run: false,
    }
}

pub(crate) fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 8)) as u8))
        .collect()
}
