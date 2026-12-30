//! Per-item download: candidate failover with Portage's checksum-failure
//! rules, per-URL retries with Range resume, throttling feedback to the
//! host limiter, and streaming single-pass SIZE+digest verification into the
//! Portage temp file.

use std::collections::{HashSet, VecDeque};
use std::io::{self, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mortis_plan::{Digests, ItemKind};
use mortis_store::digest::{ChecksumFilter, DigestPolicy, MultiHasher};
use mortis_store::packages::parse_local_binhost_path;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter};

use crate::auth::redact_url;
use crate::chunking::{self, Chunked};
use crate::effect::{Candidate, FetchEffect};
use crate::engine::Shared;
use crate::events::{Event, Meter};
use crate::land::{O_NONBLOCK, ensure_contained_parent_dirs, open_temp_file, remove_if_exists};
use crate::transport::{Body, ByteRange, Request, Response, Transport, TransportError};

/// Checksum failures after which upstream URIs are tried next (`fetch.py`
/// `checksum_failure_primaryuri`).
const CHECKSUM_FAILURE_PRIMARYURI: u32 = 2;
/// Default `PORTAGE_FETCH_CHECKSUM_TRY_MIRRORS`.
const CHECKSUM_FAILURE_MAX_TRIES: u32 = 5;
const WRITE_BUFFER: usize = 256 * 1024;
/// Upper bound enforced on a single download when the manifest omits `SIZE`
/// (16 GiB), guarding against unbounded streaming DoS while permitting large
/// distfiles and binpkgs.
pub const MAX_UNBOUNDED_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Why one candidate URL failed.
#[derive(Debug)]
pub(crate) enum AttemptError {
    /// Size or digest mismatch (counts toward checksum-failure limits).
    Checksum(String),
    /// HTTP/network failure after retries.
    Transfer(String),
    /// Local filesystem failure: abort the item.
    Local(io::Error),
}

impl From<io::Error> for AttemptError {
    fn from(e: io::Error) -> Self {
        Self::Local(e)
    }
}

/// Why an item could not be downloaded.
#[derive(Debug)]
pub(crate) enum Failure {
    /// Every candidate failed; `invalid` when some delivered bad bytes.
    Exhausted {
        /// At least one checksum failure.
        invalid: bool,
        /// `<url>: <reason>` per failed candidate.
        reasons: Vec<String>,
    },
    /// Local filesystem failure.
    Local(io::Error),
}

/// Tries candidates in order until one yields a verified temp file; returns
/// the winning URL and the open verified `File` handle.
pub(crate) async fn fetch_candidates<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
    mut resume: u64,
    meter: &Arc<Meter>,
) -> Result<(String, std::fs::File), Failure> {
    let temp = effect.temp_path();
    let mut queue: VecDeque<Candidate> = effect.candidates.iter().cloned().collect();
    let mut tried = HashSet::new();
    let mut checksum_failures = 0;
    let mut reasons = Vec::new();
    while let Some(candidate) = queue.pop_front() {
        let url = match candidate {
            Candidate::Direct(url) => url,
            Candidate::Mirror(base) => {
                let digests = &effect.digests;
                shared
                    .layouts
                    .url(&*shared.transport, &base, &effect.name, digests)
                    .await
            }
        };
        if !tried.insert(url.clone()) {
            continue;
        }
        let safe_url = redact_url(&url);
        let reason = match fetch_url(shared, effect, &url, resume, meter).await {
            Ok(file) => return Ok((safe_url, file)),
            Err(AttemptError::Local(e)) => return Err(Failure::Local(e)),
            Err(AttemptError::Checksum(reason)) => {
                checksum_failures += 1;
                remove_if_exists(&temp).map_err(Failure::Local)?;
                reason
            }
            Err(AttemptError::Transfer(reason)) => reason,
        };
        reasons.push(format!("{safe_url}: {reason}"));
        let len = tokio::fs::symlink_metadata(&temp)
            .await
            .ok()
            .filter(|m| m.file_type().is_file())
            .map_or(0, |m| m.len());
        resume = if resumable(effect, len, shared.resume_min_size) {
            len
        } else {
            0
        };
        if checksum_failures >= CHECKSUM_FAILURE_MAX_TRIES {
            break;
        }
        if !queue.is_empty() {
            shared.emit(&Event::Retry {
                name: &effect.name,
                uri: &safe_url,
                reason: &reason,
            });
        }
        if checksum_failures == CHECKSUM_FAILURE_PRIMARYURI {
            // Portage switches to "primaryuri" mode: upstream URIs next.
            let (direct, mirrors): (Vec<_>, Vec<_>) = queue
                .drain(..)
                .partition(|c| matches!(c, Candidate::Direct(_)));
            queue.extend(direct.into_iter().chain(mirrors));
        }
    }
    Err(Failure::Exhausted {
        invalid: checksum_failures > 0,
        reasons,
    })
}

/// Portage resumes a distfile temp only when `resume_min_size ≤ len < size`.
pub(crate) fn resumable(effect: &FetchEffect, len: u64, resume_min_size: u64) -> bool {
    effect.kind == ItemKind::Distfile
        && len >= resume_min_size
        && effect.size.is_some_and(|size| len < size)
}

/// Downloads one URL into the temp file, retrying transient failures.
async fn fetch_url<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
    url: &str,
    resume: u64,
    meter: &Arc<Meter>,
) -> Result<std::fs::File, AttemptError> {
    let safe_url = redact_url(url);
    if effect.kind == ItemKind::Binpkg
        && let Some(local_src) = parse_local_binhost_path(url)
    {
        return fetch_local_binpkg(shared, effect, &local_src, &safe_url, meter).await;
    }
    let temp = effect.temp_path();
    let host = shared.hosts.for_url(url);
    let mut sink = Sink::open(
        &effect.root,
        &temp,
        resume,
        &effect.digests,
        &shared.checksum_filter,
        effect.digest_policy(),
    )
    .await?;
    let mut resumed_prefix = sink.len > 0;
    let mut use_range = true;
    let mut failures = 0;
    let mut known_total = effect.size;
    let mut strong_etag: Option<String> = None;
    loop {
        if !use_range && sink.len > 0 {
            sink.restart().await?;
            resumed_prefix = false;
            strong_etag = None;
        }
        let offset = sink.len;
        let probe = offset == 0
            && use_range
            && shared.options.per_host > 1
            && effect.size.is_some_and(|s| s >= chunking::MIN_SIZE);
        let range = (use_range && (offset > 0 || probe)).then_some(ByteRange {
            start: offset,
            end: None,
        });
        let if_range = if offset > 0 && range.is_some() {
            strong_etag.clone()
        } else {
            None
        };
        let permit = host.acquire().await;
        shared.emit(&Event::Started {
            name: &effect.name,
            uri: &safe_url,
            total: known_total,
        });
        let request = Request {
            url: url.to_owned(),
            range,
            if_range,
            if_modified_since: None,
            cross_origin: effect.cross_origin,
        };
        let reason = match shared.transport.get(&request).await {
            Err(TransportError::Unsupported(u)) => {
                let _ = sink.flush().await;
                return Err(AttemptError::Transfer(
                    TransportError::Unsupported(u).to_string(),
                ));
            }
            Err(e) => e.to_string(),
            Ok(r) if r.status == 206 && !range_matches(&r, offset, effect.size) => {
                if use_range {
                    drop(permit);
                    sink.restart().await?;
                    resumed_prefix = false;
                    strong_etag = None;
                    use_range = false;
                    shared.emit(&Event::Retry {
                        name: &effect.name,
                        uri: &safe_url,
                        reason: "206 with unexpected Content-Range",
                    });
                    continue;
                }
                "206 with unexpected Content-Range".to_owned()
            }
            Ok(r) if r.status == 206 && probe && chunking::eligible(&r, effect.size) => {
                drop(sink);
                match chunking::download(shared, effect, url, r, permit, meter).await? {
                    Chunked::Done(file) => return Ok(file),
                    Chunked::Fallback(reason) => {
                        sink = Sink::open(
                            &effect.root,
                            &temp,
                            0,
                            &effect.digests,
                            &shared.checksum_filter,
                            effect.digest_policy(),
                        )
                        .await?;
                        resumed_prefix = false;
                        strong_etag = None;
                        use_range = false;
                        // A refused range is a protocol answer, not a failure.
                        shared.emit(&Event::Retry {
                            name: &effect.name,
                            uri: &safe_url,
                            reason: &reason,
                        });
                        continue;
                    }
                }
            }
            Ok(r)
                if r.status == 200
                    && r.content_length
                        .zip(effect.size)
                        .is_some_and(|(got, want)| got != want) =>
            {
                let got = r.content_length.unwrap_or_default();
                let want = effect.size.unwrap_or_default();
                return Err(AttemptError::Checksum(format!(
                    "SIZE mismatch: expected {want}, got {got}"
                )));
            }
            Ok(r) if matches!(r.status, 200 | 206) => {
                if r.status == 200 && offset > 0 {
                    sink.restart().await?;
                    resumed_prefix = false;
                } else if r.status == 206 && offset > 0 {
                    // Stitching bytes onto an existing prefix (either pre-existing
                    // on disk or written by an earlier cut attempt) requires a
                    // clean byte-0 retry if verification fails.
                    resumed_prefix = true;
                }
                if r.status == 200 || offset == 0 {
                    strong_etag = r.strong_etag().map(str::to_owned);
                }
                if effect.size.is_none()
                    && let Some(total) = response_total(&r, sink.len)
                {
                    if total > MAX_UNBOUNDED_DOWNLOAD_BYTES {
                        return Err(AttemptError::Checksum(format!(
                            "download exceeds safety limit of {MAX_UNBOUNDED_DOWNLOAD_BYTES} bytes (server reported {total})"
                        )));
                    }
                    if known_total != Some(total) {
                        known_total = Some(total);
                        shared.emit(&Event::Started {
                            name: &effect.name,
                            uri: &safe_url,
                            total: Some(total),
                        });
                    }
                }
                meter.set_position(sink.len, &effect.name, shared.sink());
                let cl = r.content_length;
                match stream(
                    &mut sink,
                    r.body,
                    cl,
                    effect,
                    meter,
                    shared,
                    MAX_UNBOUNDED_DOWNLOAD_BYTES,
                )
                .await
                {
                    Ok(()) => {
                        host.success();
                        drop(permit);
                        match sink
                            .verify(effect.size, &effect.digests, effect.digest_policy())
                            .await
                        {
                            Ok(()) => return Ok(sink.into_std_file().await?),
                            Err(AttemptError::Checksum(_)) if resumed_prefix => {
                                // Resumed prefix (from disk or an earlier cut attempt)
                                // may no longer match the remote file; retry from 0.
                                sink.restart().await?;
                                resumed_prefix = false;
                                strong_etag = None;
                                use_range = false;
                                shared.emit(&Event::Retry {
                                    name: &effect.name,
                                    uri: &safe_url,
                                    reason: "checksum mismatch after resume; refetching from byte 0",
                                });
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Err(StreamError::Local(e)) => return Err(e.into()),
                    Err(StreamError::WrongSize(_)) if resumed_prefix => {
                        drop(permit);
                        sink.restart().await?;
                        resumed_prefix = false;
                        strong_etag = None;
                        use_range = false;
                        shared.emit(&Event::Retry {
                            name: &effect.name,
                            uri: &safe_url,
                            reason: "size mismatch after resume; refetching from byte 0",
                        });
                        continue;
                    }
                    Err(StreamError::WrongSize(msg)) => return Err(AttemptError::Checksum(msg)),
                    Err(StreamError::Net(e)) => e,
                }
            }
            Ok(r) if r.status == 416 && use_range => {
                drop(permit);
                sink.restart().await?;
                resumed_prefix = false;
                strong_etag = None;
                use_range = false;
                shared.emit(&Event::Retry {
                    name: &effect.name,
                    uri: &safe_url,
                    reason: "416 Range Not Satisfiable",
                });
                continue;
            }
            Ok(r) if matches!(r.status, 429 | 503) => {
                host.throttled(r.retry_after);
                format!("HTTP {} (throttled)", r.status)
            }
            Ok(r) => {
                let _ = sink.flush().await;
                return Err(AttemptError::Transfer(format!("HTTP {}", r.status)));
            }
        };
        drop(permit);
        failures += 1;
        if failures > shared.options.retries {
            let _ = sink.flush().await;
            return Err(AttemptError::Transfer(reason));
        }
        shared.emit(&Event::Retry {
            name: &effect.name,
            uri: &safe_url,
            reason: &reason,
        });
        tokio::time::sleep(Duration::from_millis(250) * failures).await;
    }
}

/// Copies a local `file://` or bare-path binhost archive into the private
/// binpkg temp file while streaming single-pass SIZE + digest verification.
async fn fetch_local_binpkg<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
    local_src: &Path,
    safe_url: &str,
    meter: &Arc<Meter>,
) -> Result<std::fs::File, AttemptError> {
    if local_src
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(AttemptError::Transfer(format!(
            "refusing local binhost path with '..': {}",
            local_src.display()
        )));
    }
    let src_owned = local_src.to_owned();
    let (std_src, src_len) =
        tokio::task::spawn_blocking(move || -> io::Result<(std::fs::File, u64)> {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(O_NONBLOCK)
                .open(&src_owned)?;
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "local binhost archive is not a regular file",
                ));
            }
            Ok((file, meta.len()))
        })
        .await
        .map_err(|e| AttemptError::Transfer(e.to_string()))?
        .map_err(|e| {
            AttemptError::Transfer(format!("local binhost {}: {e}", local_src.display()))
        })?;

    if let Some(want) = effect.size {
        if src_len != want {
            return Err(AttemptError::Checksum(format!(
                "SIZE mismatch: expected {want}, got {src_len}"
            )));
        }
    } else if src_len > MAX_UNBOUNDED_DOWNLOAD_BYTES {
        return Err(AttemptError::Checksum(format!(
            "local binhost file exceeds safety limit of {MAX_UNBOUNDED_DOWNLOAD_BYTES} bytes (got {src_len})"
        )));
    }

    let temp = effect.temp_path();
    let mut sink = Sink::open(
        &effect.root,
        &temp,
        0,
        &effect.digests,
        &shared.checksum_filter,
        effect.digest_policy(),
    )
    .await?;
    shared.emit(&Event::Started {
        name: &effect.name,
        uri: safe_url,
        total: Some(src_len),
    });
    meter.set_position(0, &effect.name, shared.sink());

    let mut reader = File::from_std(std_src);
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = reader.read(&mut buf).await.map_err(|e| {
            AttemptError::Transfer(format!("local binhost {}: {e}", local_src.display()))
        })?;
        if n == 0 {
            break;
        }
        let next_len = sink.len.checked_add(n as u64);
        if let Some(size) = effect.size {
            if next_len.is_none_or(|len| len > size) {
                return Err(AttemptError::Checksum("more data than SIZE".into()));
            }
        } else if next_len.is_none_or(|len| len > MAX_UNBOUNDED_DOWNLOAD_BYTES) {
            return Err(AttemptError::Checksum(format!(
                "download exceeds safety limit of {MAX_UNBOUNDED_DOWNLOAD_BYTES} bytes"
            )));
        }
        sink.write(&buf[..n]).await?;
        meter.add(n as u64, &effect.name, shared.sink());
    }
    if let Some(size) = effect.size
        && sink.len != size
    {
        return Err(AttemptError::Checksum(format!(
            "SIZE mismatch: expected {size}, got {}",
            sink.len
        )));
    }
    meter.finish(&effect.name, shared.sink());
    sink.verify(effect.size, &effect.digests, effect.digest_policy())
        .await?;
    Ok(sink.into_std_file().await?)
}

/// Full file length derived from HTTP `200`/`206` headers (including any
/// resumed prefix at `offset`).
fn response_total<B>(resp: &Response<B>, offset: u64) -> Option<u64> {
    if resp.status == 206 {
        resp.content_range
            .and_then(|cr| cr.total)
            .or_else(|| resp.content_length.and_then(|cl| offset.checked_add(cl)))
    } else {
        resp.content_length
    }
}

/// A 206 must resume at `offset` and run to the end of the file.
fn range_matches<B>(resp: &Response<B>, offset: u64, size: Option<u64>) -> bool {
    resp.content_range.is_some_and(|cr| {
        let after_end = cr.end.checked_add(1);
        cr.start == offset
            && cr.total.is_none_or(|t| after_end == Some(t))
            && size.is_none_or(|s| after_end == Some(s) && cr.total.is_none_or(|t| t == s))
    })
}

/// Failure while copying a response body.
#[derive(Debug)]
pub(crate) enum StreamError {
    /// Connection cut, timeout or short body.
    Net(String),
    /// Server delivered a different length than `SIZE`.
    WrongSize(String),
    /// Local write failure.
    Local(io::Error),
}

async fn stream<T: Transport, B: Body>(
    sink: &mut Sink,
    mut body: B,
    content_length: Option<u64>,
    effect: &FetchEffect,
    meter: &Meter,
    shared: &Shared<T>,
    max_unbounded: u64,
) -> Result<(), StreamError> {
    loop {
        let chunk = match body.next_chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(e) => return Err(StreamError::Net(e.to_string())),
        };
        let next_len = sink.len.checked_add(chunk.len() as u64);
        if let Some(size) = effect.size {
            if next_len.is_none_or(|n| n > size) {
                return Err(StreamError::WrongSize("more data than SIZE".into()));
            }
        } else if next_len.is_none_or(|n| n > max_unbounded) {
            return Err(StreamError::WrongSize(format!(
                "download exceeds safety limit of {max_unbounded} bytes"
            )));
        }
        sink.write(&chunk).await.map_err(StreamError::Local)?;
        meter.add(chunk.len() as u64, &effect.name, shared.sink());
    }
    match effect.size {
        Some(size) if sink.len < size && content_length.is_some() => Err(StreamError::WrongSize(
            format!("SIZE mismatch: expected {size}, got {}", sink.len),
        )),
        Some(size) if sink.len < size => Err(StreamError::Net(format!(
            "connection closed at {} of {size} bytes",
            sink.len
        ))),
        _ => {
            meter.finish(&effect.name, shared.sink());
            Ok(())
        }
    }
}

/// The temp file being written plus its running hash.
struct Sink {
    path: PathBuf,
    file: BufWriter<File>,
    hasher: MultiHasher,
    digests: Digests,
    checksum_filter: ChecksumFilter,
    policy: DigestPolicy,
    len: u64,
}

impl Sink {
    /// Opens `path` fresh (`0600`), or continues a `resume`-byte prefix (hashed
    /// first), using `O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)`.
    async fn open(
        root: &Path,
        path: &Path,
        resume: u64,
        digests: &Digests,
        checksum_filter: &ChecksumFilter,
        policy: DigestPolicy,
    ) -> io::Result<Self> {
        let (root_owned, path_owned) = (root.to_owned(), path.to_owned());
        let std_file = tokio::task::spawn_blocking(move || {
            ensure_contained_parent_dirs(&root_owned, &path_owned)?;
            open_temp_file(&path_owned, resume > 0).map(|(f, _)| f)
        })
        .await
        .map_err(io::Error::other)??;
        let mut file = File::from_std(std_file);
        let mut hasher = MultiHasher::for_digests_filtered(digests, checksum_filter, policy);
        let mut len = 0;
        if resume > 0 {
            let mut buf = vec![0u8; 1 << 16];
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                len += n as u64;
            }
        }
        Ok(Self {
            path: path.to_owned(),
            file: BufWriter::with_capacity(WRITE_BUFFER, file),
            hasher,
            digests: digests.clone(),
            checksum_filter: checksum_filter.clone(),
            policy,
            len,
        })
    }

    async fn into_std_file(mut self) -> io::Result<std::fs::File> {
        self.file.flush().await?;
        Ok(self.file.into_inner().into_std().await)
    }

    async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.hasher.update(data);
        self.file.write_all(data).await?;
        self.len += data.len() as u64;
        Ok(())
    }

    /// Discards everything written (server ignored or rejected the range).
    async fn restart(&mut self) -> io::Result<()> {
        self.file.flush().await?;
        let file = self.file.get_mut();
        file.set_len(0).await?;
        file.seek(SeekFrom::Start(0)).await?;
        self.hasher =
            MultiHasher::for_digests_filtered(&self.digests, &self.checksum_filter, self.policy);
        self.len = 0;
        Ok(())
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.file.flush().await
    }

    async fn verify(
        &mut self,
        size: Option<u64>,
        digests: &Digests,
        policy: DigestPolicy,
    ) -> Result<(), AttemptError> {
        self.file.flush().await?;
        let hasher = std::mem::replace(
            &mut self.hasher,
            MultiHasher::for_digests_filtered(&self.digests, &self.checksum_filter, self.policy),
        );
        hasher
            .verify_with_policy(size, digests, policy)
            .map_err(|e| AttemptError::Checksum(format!("{}: {e}", self.path.display())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    use bytes::Bytes;
    use mortis_plan::SignaturePolicy;
    use mortis_store::digest::HashAlgo;

    use crate::engine::EngineOptions;
    use crate::transport::TransportError;

    use std::sync::atomic::{AtomicUsize, Ordering};

    struct VecBody(VecDeque<Bytes>);

    impl Body for VecBody {
        async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
            Ok(self.0.pop_front())
        }
    }

    struct DummyTransport(AtomicUsize);

    impl Transport for DummyTransport {
        type Body = VecBody;

        async fn get(&self, request: &Request) -> Result<Response<VecBody>, TransportError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(TransportError::Unsupported(request.url.clone()))
        }
    }

    fn test_effect(dir: &Path, name: &str, size: Option<u64>) -> FetchEffect {
        let mut digests = Digests::new();
        digests.insert("SHA512".into(), HashAlgo::Sha512.hex_digest(b"x"));
        FetchEffect {
            kind: ItemKind::Distfile,
            name: name.into(),
            root: dir.to_path_buf(),
            dest: dir.join(name),
            candidates: Vec::new(),
            size,
            digests,
            fetch_restricted: false,
            signature: SignaturePolicy::Ignore,
            mtime: None,
            cross_origin: false,
            owners: Vec::new(),
        }
    }

    #[test]
    fn unbounded_stream_stops_at_safety_limit() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("mortis-dl-cap-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let temp = dir.join("unbounded.bin.__download__");

            let effect = test_effect(&dir, "unbounded.bin", None);
            let shared = Shared::for_test(
                Arc::new(DummyTransport(AtomicUsize::new(0))),
                EngineOptions::default(),
            );
            let meter = Meter::default();
            let mut sink = Sink::open(
                &dir,
                &temp,
                0,
                &effect.digests,
                &ChecksumFilter::default(),
                DigestPolicy::StrongRequired,
            )
            .await
            .unwrap();
            let body = VecBody(VecDeque::from([
                Bytes::from(vec![b'a'; 600]),
                Bytes::from(vec![b'b'; 600]),
            ]));

            let err = stream(&mut sink, body, None, &effect, &meter, &shared, 1024)
                .await
                .unwrap_err();
            match err {
                StreamError::WrongSize(msg) => {
                    assert!(msg.contains("1024"), "expected limit error: {msg}");
                }
                other => panic!("expected WrongSize, got {other:?}"),
            }
            assert_eq!(sink.len, 600, "chunk exceeding limit must not be written");
            drop(sink);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn unsupported_url_fails_immediately_without_retries_or_sleep() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("mortis-dl-unsup-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let effect = test_effect(&dir, "unsup.bin", Some(1));
            let transport = Arc::new(DummyTransport(AtomicUsize::new(0)));
            let opts = EngineOptions {
                retries: 3,
                ..EngineOptions::default()
            };
            let shared = Arc::new(Shared::for_test(Arc::clone(&transport), opts));
            let meter = Arc::new(Meter::default());

            let started = std::time::Instant::now();
            let err = fetch_url(&shared, &effect, "ftp://mirror.invalid/a.tar", 0, &meter)
                .await
                .unwrap_err();
            assert!(
                matches!(err, AttemptError::Transfer(ref msg) if msg.contains("unsupported")),
                "expected immediate Transfer(unsupported), got {err:?}"
            );
            assert_eq!(
                transport.0.load(Ordering::SeqCst),
                1,
                "TransportError::Unsupported must not retry"
            );
            assert!(
                started.elapsed() < Duration::from_millis(200),
                "TransportError::Unsupported must not sleep for retry backoff"
            );
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn local_binpkg_copies_verified_file_and_bare_paths_without_transport() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("mortis-dl-local-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let src_dir = dir.join("binhost/app-misc/demo");
            let pkgdir = dir.join("pkgdir");
            std::fs::create_dir_all(&src_dir).unwrap();
            std::fs::create_dir_all(&pkgdir).unwrap();

            let payload = b"synthetic-gpkg-archive-bytes";
            let src_file = src_dir.join("demo-1.0-1.gpkg.tar");
            std::fs::write(&src_file, payload).unwrap();

            let mut digests = Digests::new();
            digests.insert("SHA512".into(), HashAlgo::Sha512.hex_digest(payload));
            let binpkg_effect = FetchEffect {
                kind: ItemKind::Binpkg,
                name: "app-misc/demo-1.0".into(),
                root: pkgdir.clone(),
                dest: pkgdir.join("app-misc/demo/demo-1.0-1.gpkg.tar"),
                candidates: Vec::new(),
                size: Some(payload.len() as u64),
                digests: digests.clone(),
                fetch_restricted: false,
                signature: SignaturePolicy::Ignore,
                mtime: None,
                cross_origin: false,
                owners: Vec::new(),
            };

            let transport = Arc::new(DummyTransport(AtomicUsize::new(0)));
            let shared = Arc::new(Shared::for_test(
                Arc::clone(&transport),
                EngineOptions::default(),
            ));
            let meter = Arc::new(Meter::default());

            // Both `file:///...` and bare `/...` copy directly with 0 transport calls.
            for uri in [
                format!("file://{}", src_file.display()),
                src_file.to_string_lossy().into_owned(),
            ] {
                let file = fetch_url(&shared, &binpkg_effect, &uri, 0, &meter)
                    .await
                    .unwrap_or_else(|e| panic!("expected local copy ok for {uri}: {e:?}"));
                drop(file);
                assert_eq!(
                    std::fs::read(binpkg_effect.temp_path()).unwrap(),
                    payload,
                    "copied bytes mismatch for {uri}"
                );
                let _ = std::fs::remove_file(binpkg_effect.temp_path());
            }
            assert_eq!(
                transport.0.load(Ordering::SeqCst),
                0,
                "local binpkg copy must never call HTTP transport"
            );

            // Corrupt digest fails with AttemptError::Checksum.
            let mut bad_effect = binpkg_effect.clone();
            bad_effect
                .digests
                .insert("SHA512".into(), HashAlgo::Sha512.hex_digest(b"different"));
            let file_uri = format!("file://{}", src_file.display());
            let err = fetch_url(&shared, &bad_effect, &file_uri, 0, &meter)
                .await
                .unwrap_err();
            assert!(
                matches!(err, AttemptError::Checksum(_)),
                "expected Checksum error, got {err:?}"
            );

            // Size mismatch fails with AttemptError::Checksum.
            let mut wrong_size = binpkg_effect.clone();
            wrong_size.size = Some((payload.len() as u64) + 1);
            let err = fetch_url(&shared, &wrong_size, &file_uri, 0, &meter)
                .await
                .unwrap_err();
            assert!(
                matches!(err, AttemptError::Checksum(_)),
                "expected Checksum error on size mismatch, got {err:?}"
            );

            // Missing source file and `..` traversal fail with AttemptError::Transfer.
            let missing_uri = format!("file://{}/missing.gpkg.tar", src_dir.display());
            let err = fetch_url(&shared, &binpkg_effect, &missing_uri, 0, &meter)
                .await
                .unwrap_err();
            assert!(matches!(err, AttemptError::Transfer(_)));

            let trav_uri = format!("file://{}/../demo/demo-1.0-1.gpkg.tar", src_dir.display());
            let err = fetch_url(&shared, &binpkg_effect, &trav_uri, 0, &meter)
                .await
                .unwrap_err();
            assert!(matches!(err, AttemptError::Transfer(_)));
            assert_eq!(transport.0.load(Ordering::SeqCst), 0);

            // Security boundary: ItemKind::Distfile MUST NOT use local file:// copy.
            let mut dist_effect = test_effect(&pkgdir, "demo.tar", Some(payload.len() as u64));
            dist_effect.digests = digests;
            let err = fetch_url(&shared, &dist_effect, &file_uri, 0, &meter)
                .await
                .unwrap_err();
            assert!(matches!(err, AttemptError::Transfer(_)));
            assert_eq!(
                transport.0.load(Ordering::SeqCst),
                1,
                "distfile file:// must still go through transport and fail unsupported"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
