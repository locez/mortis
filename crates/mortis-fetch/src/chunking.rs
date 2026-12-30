//! Parallel ranged download of one large file. Used only when the file is at
//! least [`MIN_SIZE`] and the server answered the probing `Range: bytes=0-`
//! with 206 + `Accept-Ranges: bytes` + a strong `ETag` + a `Content-Range`
//! whose total equals the expected size. Follow-up ranges carry `If-Range`;
//! a 200 (validator changed / ranges ignored) or any other surprise makes
//! the caller fall back to a single full stream.
//!
//! The temp file is preallocated to the full size, so a crash mid-transfer
//! leaves a temp file that Portage and mortis both refuse to resume (len ≥
//! size); verification is a second pass over the finished file.

use std::io::{self, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mortis_store::StoreError;
use tokio::io::{AsyncSeekExt, AsyncWriteExt, BufWriter};
use tokio::task::JoinSet;

use crate::auth::redact_url;
use crate::download::{AttemptError, StreamError};
use crate::effect::FetchEffect;
use crate::engine::Shared;
use crate::events::{Event, Meter};
use crate::land::{
    FileId, ensure_contained_parent_dirs, open_regular_write_matching, open_temp_file,
    remove_if_exists, verify_open_file,
};
use crate::limiter::Permit;
use crate::transport::{Body, ByteRange, Request, Response, Transport};

/// Smallest file split into parallel ranges.
pub(crate) const MIN_SIZE: u64 = 16 << 20;
/// Preferred bytes per range.
const CHUNK_TARGET: u64 = 8 << 20;

/// Whether the probe response allows parallel ranges.
pub(crate) fn eligible<B>(resp: &Response<B>, size: Option<u64>) -> bool {
    resp.accept_ranges
        && resp.strong_etag().is_some()
        && size.is_some_and(|s| s >= MIN_SIZE)
        && resp
            .content_range
            .is_some_and(|cr| cr.start == 0 && cr.total == size)
}

/// Result of a chunked attempt that did not hit a hard error.
#[derive(Debug)]
pub(crate) enum Chunked {
    /// Temp file complete and verified; carries the open verified `File`.
    Done(std::fs::File),
    /// Ranges unusable; retry as a single stream.
    Fallback(String),
}

#[derive(Debug)]
enum RangeError {
    Fallback(String),
    Attempt(AttemptError),
}

#[derive(Debug)]
enum RangeRequestError {
    Retry(String),
    Fallback(String),
}

/// Splits `size` bytes into `n` contiguous inclusive ranges.
fn split(size: u64, n: u64) -> Vec<(u64, u64)> {
    (0..n)
        .map(|i| (size * i / n, size * (i + 1) / n - 1))
        .collect()
}

/// Downloads `effect` with parallel ranges, consuming the probe response as
/// the first range. Any outcome but `Done` removes the temp file so stale
/// writes from cancelled ranges cannot leak into a later attempt.
pub(crate) async fn download<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
    url: &str,
    probe: Response<T::Body>,
    permit: Permit,
    meter: &Arc<Meter>,
) -> Result<Chunked, AttemptError> {
    let size = effect.size.unwrap_or_default();
    let etag = probe.strong_etag().unwrap_or_default().to_owned();
    let temp = effect.temp_path();
    let result = async {
        let (root_owned, temp_owned) = (effect.root.clone(), temp.clone());
        let (mut master_file, expected_id) = tokio::task::spawn_blocking(move || {
            ensure_contained_parent_dirs(&root_owned, &temp_owned)?;
            let (file, id) = open_temp_file(&temp_owned, false)?;
            file.set_len(size)?;
            Ok::<_, io::Error>((file, id))
        })
        .await
        .map_err(io::Error::other)??;
        meter.set_position(0, &effect.name, shared.sink());
        let n = (size / CHUNK_TARGET).clamp(2, shared.options.per_host.max(2) as u64);
        let mut first = Some((probe.body, permit));
        let mut set = JoinSet::new();
        for (start, end) in split(size, n) {
            let job = RangeJob {
                shared: Arc::clone(shared),
                url: url.to_owned(),
                etag: etag.clone(),
                size,
                temp: temp.clone(),
                expected_id,
                name: effect.name.clone(),
                cross_origin: effect.cross_origin,
                meter: Arc::clone(meter),
            };
            set.spawn(job.run(start, end, first.take()));
        }
        while let Some(joined) = set.join_next().await {
            match joined.map_err(io::Error::other)? {
                Ok(()) => {}
                Err(err) => {
                    set.abort_all();
                    while set.join_next().await.is_some() {}
                    return match err {
                        RangeError::Fallback(reason) => Ok(Chunked::Fallback(reason)),
                        RangeError::Attempt(e) => Err(e),
                    };
                }
            }
        }
        meter.finish(&effect.name, shared.sink());
        let (path, digests, policy, filter) = (
            temp.clone(),
            effect.digests.clone(),
            effect.digest_policy(),
            shared.checksum_filter.clone(),
        );
        let verified = tokio::task::spawn_blocking(move || {
            verify_open_file(
                &mut master_file,
                &path,
                Some(size),
                &digests,
                policy,
                &filter,
            )
            .map(|()| master_file)
        })
        .await
        .map_err(io::Error::other)?;
        match verified {
            Ok(file) => Ok(Chunked::Done(file)),
            Err(StoreError::Io { source, .. }) => Err(AttemptError::Local(source)),
            Err(e) => Err(AttemptError::Checksum(e.to_string())),
        }
    }
    .await;
    if !matches!(result, Ok(Chunked::Done(_))) {
        remove_if_exists(&temp)?;
    }
    result
}

/// One range worker's inputs.
struct RangeJob<T> {
    shared: Arc<Shared<T>>,
    url: String,
    etag: String,
    size: u64,
    temp: PathBuf,
    expected_id: FileId,
    name: String,
    cross_origin: bool,
    meter: Arc<Meter>,
}

impl<T: Transport + 'static> RangeJob<T> {
    /// Fills `[start, end]`, starting from `first` when given (the probe).
    async fn run(
        self,
        start: u64,
        end: u64,
        mut first: Option<(T::Body, Permit)>,
    ) -> Result<(), RangeError> {
        let local = |e: io::Error| RangeError::Attempt(AttemptError::Local(e));
        let temp_owned = self.temp.clone();
        let expected_id = self.expected_id;
        let std_file = tokio::task::spawn_blocking(move || {
            open_regular_write_matching(&temp_owned, expected_id)
        })
        .await
        .map_err(io::Error::other)
        .map_err(local)?
        .map_err(local)?;
        let file = tokio::fs::File::from_std(std_file);
        let mut file = BufWriter::new(file);
        file.seek(SeekFrom::Start(start)).await.map_err(local)?;
        let host = self.shared.hosts.for_url(&self.url);
        let mut pos = start;
        let mut failures = 0;
        loop {
            let reason = match first.take() {
                Some(stream) => Ok(stream),
                None => self.request(pos, end).await,
            };
            let reason = match reason {
                Ok((body, _permit)) => match self.copy(&mut file, body, &mut pos, end).await {
                    Ok(()) => {
                        host.success();
                        return file.flush().await.map_err(local);
                    }
                    Err(StreamError::Local(e)) => return Err(local(e)),
                    Err(StreamError::Net(e)) => e,
                    Err(StreamError::WrongSize(_)) => unreachable!("copy stops at range end"),
                },
                Err(RangeRequestError::Retry(reason)) => reason,
                Err(RangeRequestError::Fallback(reason)) => {
                    return Err(RangeError::Fallback(reason));
                }
            };
            failures += 1;
            let detail = format!("range {pos}-{end}: {reason}");
            if failures > self.shared.options.retries {
                let e = AttemptError::Transfer(detail);
                return Err(RangeError::Attempt(e));
            }
            let safe_url = redact_url(&self.url);
            self.shared.emit(&Event::Retry {
                name: &self.name,
                uri: &safe_url,
                reason: &detail,
            });
            tokio::time::sleep(Duration::from_millis(250) * failures).await;
        }
    }

    /// Requests `[pos, end]` under `If-Range`.
    async fn request(&self, pos: u64, end: u64) -> Result<(T::Body, Permit), RangeRequestError> {
        let host = self.shared.hosts.for_url(&self.url);
        let permit = host.acquire().await;
        let request = Request {
            url: self.url.clone(),
            range: Some(ByteRange {
                start: pos,
                end: Some(end),
            }),
            if_range: Some(self.etag.clone()),
            if_modified_since: None,
            cross_origin: self.cross_origin,
        };
        match self.shared.transport.get(&request).await {
            Err(e) => Err(RangeRequestError::Retry(e.to_string())),
            Ok(r) if matches!(r.status, 429 | 503) => {
                host.throttled(r.retry_after);
                Err(RangeRequestError::Retry(format!(
                    "HTTP {} (throttled)",
                    r.status
                )))
            }
            Ok(r)
                if r.status == 206
                    && r.content_range.is_some_and(|cr| {
                        cr.start == pos && cr.end == end && cr.total == Some(self.size)
                    }) =>
            {
                Ok((r.body, permit))
            }
            Ok(r) => Err(RangeRequestError::Fallback(format!(
                "range {pos}-{end} refused (HTTP {})",
                r.status
            ))),
        }
    }

    /// Copies body bytes into `[*pos, end]`, stopping at `end`.
    async fn copy<W: AsyncWriteExt + Unpin>(
        &self,
        file: &mut W,
        mut body: T::Body,
        pos: &mut u64,
        end: u64,
    ) -> Result<(), StreamError> {
        while *pos <= end {
            let chunk = match body.next_chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => return Err(StreamError::Net(format!("range ended at {pos}"))),
                Err(e) => return Err(StreamError::Net(e.to_string())),
            };
            let take = chunk
                .len()
                .min(usize::try_from(end + 1 - *pos).unwrap_or(usize::MAX));
            file.write_all(&chunk[..take])
                .await
                .map_err(StreamError::Local)?;
            *pos += take as u64;
            self.meter.add(take as u64, &self.name, self.shared.sink());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_covers_every_byte_once() {
        let ranges = split(100, 3);
        assert_eq!(ranges, [(0, 32), (33, 65), (66, 99)]);
        let total: u64 = ranges.iter().map(|(s, e)| e - s + 1).sum();
        assert_eq!(total, 100);
    }
}
