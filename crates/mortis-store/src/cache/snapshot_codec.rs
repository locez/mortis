//! Columnar binary, multi-chunk parallel-decodable snapshot encoder and
//! decoders.
//!
//! File layout (all integers little-endian, zero gaps, zero overlaps):
//! 1. **Fixed Header** (104 bytes): `magic = b"MRTS"`, `version = 1u32`,
//!    `chunk_count`, `total_pkgs`, `total_file_len`, `meta`/`hot_toc`/`cold_toc`
//!    `(offset, len, hash)` spans, and `header_hash`.
//! 2. **Meta Section**: [`RepoFingerprint`] + `warnings: Vec<String>`.
//! 3. **Hot TOC**: `chunk_count` hot [`ChunkDesc`] entries, `cpn_count: u32`,
//!    and a category-grouped sorted CPN directory mapping
//!    `cpn -> (chunk_idx, start_in_chunk, count)`.
//! 4. **Cold TOC**: `chunk_count` cold [`ChunkDesc`] entries aligned 1:1 with
//!    the hot chunks.
//! 5. **Hot Chunks `[0..chunk_count]`** (contiguous): per-chunk `u32` record
//!    offset table + hot summary records (`cpv`/`cpn`, `slot`, `keywords`,
//!    `description`; `repo` inherited from fingerprint).
//! 6. **Cold Chunks `[0..chunk_count]`** (contiguous): per-chunk `u32` record
//!    offset table + cold detail records (`eapi`, `iuse`, dependency strings,
//!    `src_uri`, `license`, `homepage`, `required_use`, `restrict`,
//!    `properties`, `defined_phases`).

use mortis_pms::Cpn;

use super::RepoPkg;
use super::snapshot::{RepoFingerprint, SnapshotPayload};
use super::snapshot_bin::{
    BinReader, BinWriter, CHUNK_DESC_LEN, ChunkDesc, CpnDirEntry, HEADER_LEN, HotTocChunks,
    HotTocWithDir, MAGIC, MAX_CHUNKS, MAX_META_BYTES, MAX_SNAPSHOT_BYTES, MAX_TOC_BYTES,
    MetaPayload, NUM_CHUNKS, SNAPSHOT_VERSION, SectionSpan, SnapshotHeader, fast_hash64,
    run_parallel_chunks,
};

fn encode_chunk_records(
    indices: &[usize],
    packages: &[RepoPkg],
    est_per_pkg: usize,
    mut write_one: impl FnMut(&mut BinWriter, &RepoPkg),
) -> Option<(Vec<u8>, u64)> {
    let offset_table_bytes = indices.len().checked_mul(4)?;
    let mut w = BinWriter::with_capacity(offset_table_bytes + indices.len() * est_per_pkg);
    w.buf.resize(offset_table_bytes, 0);

    for (slot_idx, &pkg_idx) in indices.iter().enumerate() {
        let rel = u32::try_from(w.buf.len() - offset_table_bytes).ok()?;
        let pos = slot_idx * 4;
        w.buf[pos..pos + 4].copy_from_slice(&rel.to_le_bytes());
        write_one(&mut w, &packages[pkg_idx]);
    }

    let _ = u32::try_from(w.buf.len()).ok()?;
    let hash = fast_hash64(&w.buf);
    Some((w.buf, hash))
}

/// Partitions sorted CPN runs `(start_in_sorted, count)` into up to
/// [`NUM_CHUNKS`] balanced chunks without splitting any CPN across chunks.
fn partition_cpn_groups(groups: &[(usize, usize)], total_pkgs: usize) -> Vec<(usize, usize)> {
    if groups.is_empty() {
        return Vec::new();
    }
    let chunk_count = NUM_CHUNKS.min(groups.len());
    let mut ranges = Vec::with_capacity(chunk_count);
    let mut g_idx = 0usize;
    let mut rem_pkgs = total_pkgs;

    for c in 0..chunk_count {
        let rem_chunks = chunk_count - c;
        let start_g = g_idx;
        if rem_chunks == 1 {
            g_idx = groups.len();
        } else {
            let target = rem_pkgs.div_ceil(rem_chunks);
            let max_end_g = groups.len() - (rem_chunks - 1);
            let mut acc = 0usize;
            while g_idx < max_end_g {
                let next_count = groups[g_idx].1;
                if acc > 0 && acc + next_count > target {
                    let over = (acc + next_count) - target;
                    let under = target - acc;
                    if over > under {
                        break;
                    }
                }
                acc += next_count;
                g_idx += 1;
                if acc >= target {
                    break;
                }
            }
            rem_pkgs -= acc;
        }
        ranges.push((start_g, g_idx));
    }
    ranges
}

/// Serializes `fp`, `warnings`, and `packages` into the columnar binary
/// multi-chunk snapshot. Returns `None` if the encoded file would exceed
/// format size limits.
pub(super) fn encode_snapshot(
    fp: &RepoFingerprint,
    packages: &[RepoPkg],
    warnings: &[String],
) -> Option<Vec<u8>> {
    let total_pkgs_u32 = u32::try_from(packages.len()).ok()?;

    // Group packages deterministically by `(cpn, cpv, raw version)`.
    let mut order: Vec<usize> = (0..packages.len()).collect();
    order.sort_by(|&a, &b| {
        let pa = &packages[a];
        let pb = &packages[b];
        pa.cpn
            .cmp(&pb.cpn)
            .then_with(|| pa.cpv.cmp(&pb.cpv))
            .then_with(|| pa.cpv.version.as_str().cmp(pb.cpv.version.as_str()))
    });

    // Identify contiguous CPN runs inside `order`.
    let mut cpn_groups: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < order.len() {
        let cpn = &packages[order[i]].cpn;
        let start = i;
        i += 1;
        while i < order.len() && packages[order[i]].cpn == *cpn {
            i += 1;
        }
        cpn_groups.push((start, i - start));
    }
    let cpn_count_u32 = u32::try_from(cpn_groups.len()).ok()?;

    let group_ranges = partition_cpn_groups(&cpn_groups, order.len());
    let chunk_count = group_ranges.len();
    let chunk_count_u32 = u32::try_from(chunk_count).ok()?;

    let mut chunk_pkg_ranges: Vec<(usize, usize)> = Vec::with_capacity(chunk_count);
    let mut cpn_dir: Vec<(&Cpn, usize, usize, usize)> = Vec::with_capacity(cpn_groups.len());
    for (chunk_idx, &(g_start, g_end)) in group_ranges.iter().enumerate() {
        let pkg_start = cpn_groups[g_start].0;
        let (last_start, last_count) = cpn_groups[g_end - 1];
        let pkg_end = last_start + last_count;
        chunk_pkg_ranges.push((pkg_start, pkg_end));
        for &(g_pkg_start, g_pkg_count) in &cpn_groups[g_start..g_end] {
            let cpn = &packages[order[g_pkg_start]].cpn;
            cpn_dir.push((cpn, chunk_idx, g_pkg_start - pkg_start, g_pkg_count));
        }
    }

    // Encode Meta section.
    let mut meta_w = BinWriter::with_capacity(512 + warnings.len() * 64);
    meta_w.write_fingerprint(fp);
    meta_w.write_varuint(warnings.len());
    for warn in warnings {
        meta_w.write_str(warn);
    }
    let meta_bytes = meta_w.buf;
    let meta_hash = fast_hash64(&meta_bytes);

    // Encode all `(hot, cold)` chunk pairs in parallel.
    let encoded_chunks = run_parallel_chunks(chunk_count, |chunk_idx| {
        let (start, end) = chunk_pkg_ranges[chunk_idx];
        let slice = &order[start..end];
        let (hot_buf, hot_hash) =
            encode_chunk_records(slice, packages, 128, BinWriter::write_hot_pkg)?;
        let (cold_buf, cold_hash) =
            encode_chunk_records(slice, packages, 256, BinWriter::write_cold_pkg)?;
        Some((hot_buf, hot_hash, cold_buf, cold_hash, slice.len() as u32))
    })?;

    // Encode the category-grouped sorted CPN directory suffix for Hot TOC.
    let mut dir_w = BinWriter::with_capacity(4 + cpn_dir.len() * 18);
    dir_w.write_u32_le(cpn_count_u32);
    let mut cat_groups: Vec<(&str, usize, usize)> = Vec::new();
    let mut d = 0;
    while d < cpn_dir.len() {
        let cat = cpn_dir[d].0.category.as_str();
        let start = d;
        d += 1;
        while d < cpn_dir.len() && cpn_dir[d].0.category == cat {
            d += 1;
        }
        cat_groups.push((cat, start, d));
    }
    dir_w.write_varuint(cat_groups.len());
    for (cat, start, end) in cat_groups {
        dir_w.write_str(cat);
        dir_w.write_varuint(end - start);
        for &(cpn, chunk_idx, start_in_chunk, count) in &cpn_dir[start..end] {
            dir_w.write_str(&cpn.package);
            dir_w.write_varuint(chunk_idx);
            dir_w.write_varuint(start_in_chunk);
            dir_w.write_varuint(count);
        }
    }
    let dir_bytes = dir_w.buf;

    // Compute exact contiguous offsets for every section and chunk.
    let meta_offset = HEADER_LEN as u64;
    let meta_len = meta_bytes.len() as u64;
    let hot_toc_offset = meta_offset.checked_add(meta_len)?;
    let hot_toc_len = (chunk_count * CHUNK_DESC_LEN + dir_bytes.len()) as u64;
    let cold_toc_offset = hot_toc_offset.checked_add(hot_toc_len)?;
    let cold_toc_len = (chunk_count * CHUNK_DESC_LEN) as u64;

    let mut cursor = cold_toc_offset.checked_add(cold_toc_len)?;
    let mut hot_descs = Vec::with_capacity(chunk_count);
    for (hot_buf, hot_hash, _, _, pkg_count) in &encoded_chunks {
        let len = u32::try_from(hot_buf.len()).ok()?;
        hot_descs.push(ChunkDesc {
            offset: cursor,
            len,
            pkg_count: *pkg_count,
            checksum: *hot_hash,
        });
        cursor = cursor.checked_add(u64::from(len))?;
    }

    let mut cold_descs = Vec::with_capacity(chunk_count);
    for (_, _, cold_buf, cold_hash, pkg_count) in &encoded_chunks {
        let len = u32::try_from(cold_buf.len()).ok()?;
        cold_descs.push(ChunkDesc {
            offset: cursor,
            len,
            pkg_count: *pkg_count,
            checksum: *cold_hash,
        });
        cursor = cursor.checked_add(u64::from(len))?;
    }
    let total_file_len = cursor;
    if total_file_len > MAX_SNAPSHOT_BYTES {
        return None;
    }

    let mut hot_toc_w = BinWriter::with_capacity(hot_toc_len as usize);
    for &desc in &hot_descs {
        hot_toc_w.write_chunk_desc(desc);
    }
    hot_toc_w.buf.extend_from_slice(&dir_bytes);
    let hot_toc_bytes = hot_toc_w.buf;
    let hot_toc_hash = fast_hash64(&hot_toc_bytes);

    let mut cold_toc_w = BinWriter::with_capacity(cold_toc_len as usize);
    for &desc in &cold_descs {
        cold_toc_w.write_chunk_desc(desc);
    }
    let cold_toc_bytes = cold_toc_w.buf;
    let cold_toc_hash = fast_hash64(&cold_toc_bytes);

    // Assemble final contiguous snapshot buffer.
    let mut out = BinWriter::with_capacity(usize::try_from(total_file_len).ok()?);
    out.buf.extend_from_slice(MAGIC);
    out.write_u32_le(SNAPSHOT_VERSION);
    out.write_u32_le(chunk_count_u32);
    out.write_u32_le(total_pkgs_u32);
    out.write_u64_le(total_file_len);
    out.write_span(SectionSpan {
        offset: meta_offset,
        len: meta_len,
        hash: meta_hash,
    });
    out.write_span(SectionSpan {
        offset: hot_toc_offset,
        len: hot_toc_len,
        hash: hot_toc_hash,
    });
    out.write_span(SectionSpan {
        offset: cold_toc_offset,
        len: cold_toc_len,
        hash: cold_toc_hash,
    });
    debug_assert_eq!(out.buf.len(), HEADER_LEN - 8);
    let header_hash = fast_hash64(&out.buf);
    out.write_u64_le(header_hash);
    debug_assert_eq!(out.buf.len(), HEADER_LEN);

    out.buf.extend_from_slice(&meta_bytes);
    out.buf.extend_from_slice(&hot_toc_bytes);
    out.buf.extend_from_slice(&cold_toc_bytes);
    for (hot_buf, _, _, _, _) in &encoded_chunks {
        out.buf.extend_from_slice(hot_buf);
    }
    for (_, _, cold_buf, _, _) in &encoded_chunks {
        out.buf.extend_from_slice(cold_buf);
    }
    debug_assert_eq!(out.buf.len() as u64, total_file_len);
    Some(out.buf)
}

/// Validates and decodes the 104-byte snapshot header against `actual_file_len`.
pub(super) fn decode_header(
    bytes: &[u8; HEADER_LEN],
    actual_file_len: u64,
) -> Option<SnapshotHeader> {
    if &bytes[0..4] != MAGIC {
        return None;
    }
    let mut r = BinReader::new(bytes);
    let _ = r.read_exact(4)?;
    let version = r.read_u32_le()?;
    if version != SNAPSHOT_VERSION {
        return None;
    }
    let chunk_count = r.read_u32_le()?;
    let total_pkgs = r.read_u32_le()?;
    let total_file_len = r.read_u64_le()?;
    let meta = r.read_span()?;
    let hot_toc = r.read_span()?;
    let cold_toc = r.read_span()?;
    let header_hash = r.read_u64_le()?;

    if fast_hash64(&bytes[..HEADER_LEN - 8]) != header_hash {
        return None;
    }
    if total_file_len != actual_file_len
        || total_file_len < HEADER_LEN as u64
        || total_file_len > MAX_SNAPSHOT_BYTES
    {
        return None;
    }
    if chunk_count as usize > MAX_CHUNKS || (total_pkgs == 0) != (chunk_count == 0) {
        return None;
    }
    if meta.offset != HEADER_LEN as u64 || meta.len > MAX_META_BYTES {
        return None;
    }
    let meta_end = meta.end()?;
    if hot_toc.offset != meta_end || hot_toc.len > MAX_TOC_BYTES {
        return None;
    }
    let hot_toc_end = hot_toc.end()?;
    if cold_toc.offset != hot_toc_end || cold_toc.len > MAX_TOC_BYTES {
        return None;
    }
    let cold_toc_end = cold_toc.end()?;
    if cold_toc_end > total_file_len || (chunk_count == 0 && cold_toc_end != total_file_len) {
        return None;
    }

    Some(SnapshotHeader {
        chunk_count,
        total_pkgs,
        total_file_len,
        meta,
        hot_toc,
        cold_toc,
    })
}

/// Verifies checksum and decodes the Meta section (`RepoFingerprint` + warnings).
pub(super) fn decode_meta(bytes: &[u8], expected_hash: u64) -> Option<MetaPayload> {
    if fast_hash64(bytes) != expected_hash {
        return None;
    }
    let mut r = BinReader::new(bytes);
    let fingerprint = r.read_fingerprint()?;
    let warnings = r.read_vec(1, BinReader::read_string)?;
    if r.remaining() != 0 {
        return None;
    }
    Some(MetaPayload {
        fingerprint,
        warnings,
    })
}

fn validate_hot_descs(chunks: &[ChunkDesc], header: &SnapshotHeader) -> Option<()> {
    let mut expected_off = header.cold_toc.end()?;
    let mut pkg_sum = 0u64;
    for &d in chunks {
        if d.offset != expected_off || d.pkg_count == 0 {
            return None;
        }
        expected_off = d.end()?;
        if expected_off > header.total_file_len {
            return None;
        }
        pkg_sum = pkg_sum.checked_add(u64::from(d.pkg_count))?;
    }
    if pkg_sum != u64::from(header.total_pkgs) {
        return None;
    }
    Some(())
}

/// Verifies Hot TOC checksum and parses validated hot chunk descriptors without
/// allocating the CPN directory.
pub(super) fn decode_hot_toc_chunks(bytes: &[u8], header: &SnapshotHeader) -> Option<HotTocChunks> {
    if bytes.len() as u64 != header.hot_toc.len || fast_hash64(bytes) != header.hot_toc.hash {
        return None;
    }
    let count = header.chunk_count as usize;
    let mut r = BinReader::new(bytes);
    let mut chunks = Vec::with_capacity(count);
    for _ in 0..count {
        chunks.push(r.read_chunk_desc()?);
    }
    let cpn_count = r.read_u32_le()?;
    if cpn_count > header.total_pkgs {
        return None;
    }
    validate_hot_descs(&chunks, header)?;
    Some(HotTocChunks { chunks })
}

/// Verifies Hot TOC checksum and decodes both chunk descriptors and the full
/// sorted CPN directory.
pub(super) fn decode_hot_toc_directory(
    bytes: &[u8],
    header: &SnapshotHeader,
) -> Option<HotTocWithDir> {
    if bytes.len() as u64 != header.hot_toc.len || fast_hash64(bytes) != header.hot_toc.hash {
        return None;
    }
    let count = header.chunk_count as usize;
    let mut r = BinReader::new(bytes);
    let mut chunks = Vec::with_capacity(count);
    for _ in 0..count {
        chunks.push(r.read_chunk_desc()?);
    }
    validate_hot_descs(&chunks, header)?;

    let cpn_count = r.read_u32_le()? as usize;
    if cpn_count > header.total_pkgs as usize || cpn_count > r.remaining() {
        return None;
    }
    let cat_count = r.read_varuint()?;
    if cat_count > r.remaining() {
        return None;
    }

    let mut entries = Vec::with_capacity(cpn_count);
    let mut prev_cat: Option<String> = None;
    let mut pkg_sum = 0u64;

    for _ in 0..cat_count {
        let cat = r.read_string()?;
        if let Some(ref prev) = prev_cat
            && cat <= *prev
        {
            return None;
        }
        let pkg_name_count = r.read_varuint()?;
        if pkg_name_count == 0 || pkg_name_count > r.remaining() / 4 {
            return None;
        }
        let mut prev_pkg: Option<String> = None;
        for _ in 0..pkg_name_count {
            let pkg = r.read_string()?;
            if let Some(ref prev) = prev_pkg
                && pkg <= *prev
            {
                return None;
            }
            let chunk_idx = r.read_varuint()?;
            let start_in_chunk = r.read_varuint()?;
            let item_count = r.read_varuint()?;
            let chunk = chunks.get(chunk_idx)?;
            if item_count == 0 || start_in_chunk.checked_add(item_count)? > chunk.pkg_count as usize
            {
                return None;
            }
            pkg_sum = pkg_sum.checked_add(item_count as u64)?;
            prev_pkg = Some(pkg.clone());
            entries.push(CpnDirEntry {
                cpn: Cpn {
                    category: cat.clone(),
                    package: pkg,
                },
                chunk_idx,
                start_in_chunk,
                count: item_count,
            });
        }
        prev_cat = Some(cat);
    }

    if r.remaining() != 0 || entries.len() != cpn_count || pkg_sum != u64::from(header.total_pkgs) {
        return None;
    }
    Some(HotTocWithDir { chunks, entries })
}

/// Verifies Cold TOC checksum and validates 1:1 alignment with `hot_chunks`.
pub(super) fn decode_cold_toc(
    bytes: &[u8],
    header: &SnapshotHeader,
    hot_chunks: &[ChunkDesc],
) -> Option<Vec<ChunkDesc>> {
    let count = header.chunk_count as usize;
    if hot_chunks.len() != count
        || bytes.len() != count * CHUNK_DESC_LEN
        || bytes.len() as u64 != header.cold_toc.len
        || fast_hash64(bytes) != header.cold_toc.hash
    {
        return None;
    }
    let mut r = BinReader::new(bytes);
    let mut expected_off = if let Some(last_hot) = hot_chunks.last() {
        last_hot.end()?
    } else {
        header.cold_toc.end()?
    };
    let mut cold_chunks = Vec::with_capacity(count);
    for &hot in hot_chunks {
        let d = r.read_chunk_desc()?;
        if d.offset != expected_off || d.pkg_count != hot.pkg_count {
            return None;
        }
        expected_off = d.end()?;
        cold_chunks.push(d);
    }
    if expected_off != header.total_file_len || r.remaining() != 0 {
        return None;
    }
    Some(cold_chunks)
}

fn split_chunk_offsets(chunk_bytes: &[u8], pkg_count: usize) -> Option<(&[u8], &[u8])> {
    let table_len = pkg_count.checked_mul(4)?;
    if chunk_bytes.len() < table_len {
        return None;
    }
    Some(chunk_bytes.split_at(table_len))
}

#[inline]
fn offset_at(table: &[u8], idx: usize) -> Option<usize> {
    let pos = idx.checked_mul(4)?;
    let bytes: [u8; 4] = table.get(pos..pos + 4)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(bytes)).ok()
}

/// Verifies and decodes one hot chunk into summary [`RepoPkg`] entries (cold
/// fields left empty).
pub(super) fn decode_hot_chunk_summary(
    hot_bytes: &[u8],
    hot_desc: &ChunkDesc,
    repo_name: &str,
) -> Option<Vec<RepoPkg>> {
    if hot_bytes.len() != hot_desc.len as usize || fast_hash64(hot_bytes) != hot_desc.checksum {
        return None;
    }
    let count = hot_desc.pkg_count as usize;
    let (offsets, records) = split_chunk_offsets(hot_bytes, count)?;
    let mut r = BinReader::new(records);
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        if r.pos != offset_at(offsets, idx)? {
            return None;
        }
        out.push(r.read_hot_pkg(repo_name)?);
    }
    if r.remaining() != 0 {
        return None;
    }
    Some(out)
}

/// Verifies and zip-decodes one aligned `(hot_chunk, cold_chunk)` pair into
/// complete [`RepoPkg`] entries.
pub(super) fn decode_full_chunk_pair(
    hot_bytes: &[u8],
    hot_desc: &ChunkDesc,
    cold_bytes: &[u8],
    cold_desc: &ChunkDesc,
    repo_name: &str,
) -> Option<Vec<RepoPkg>> {
    if hot_bytes.len() != hot_desc.len as usize
        || cold_bytes.len() != cold_desc.len as usize
        || hot_desc.pkg_count != cold_desc.pkg_count
        || fast_hash64(hot_bytes) != hot_desc.checksum
        || fast_hash64(cold_bytes) != cold_desc.checksum
    {
        return None;
    }
    let count = hot_desc.pkg_count as usize;
    let (hot_offsets, hot_records) = split_chunk_offsets(hot_bytes, count)?;
    let (cold_offsets, cold_records) = split_chunk_offsets(cold_bytes, count)?;
    let mut hr = BinReader::new(hot_records);
    let mut cr = BinReader::new(cold_records);
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        if hr.pos != offset_at(hot_offsets, idx)? || cr.pos != offset_at(cold_offsets, idx)? {
            return None;
        }
        let mut pkg = hr.read_hot_pkg(repo_name)?;
        cr.read_cold_into(&mut pkg)?;
        out.push(pkg);
    }
    if hr.remaining() != 0 || cr.remaining() != 0 {
        return None;
    }
    Some(out)
}

/// Verifies one `(hot_chunk, cold_chunk)` pair and uses its per-package offset
/// tables to O(1)-decode ONLY the requested local package `indices`.
pub(super) fn decode_chunk_pair_indices(
    hot_bytes: &[u8],
    hot_desc: &ChunkDesc,
    cold_bytes: &[u8],
    cold_desc: &ChunkDesc,
    indices: &[usize],
    repo_name: &str,
) -> Option<Vec<RepoPkg>> {
    if hot_bytes.len() != hot_desc.len as usize
        || cold_bytes.len() != cold_desc.len as usize
        || hot_desc.pkg_count != cold_desc.pkg_count
        || fast_hash64(hot_bytes) != hot_desc.checksum
        || fast_hash64(cold_bytes) != cold_desc.checksum
    {
        return None;
    }
    let count = hot_desc.pkg_count as usize;
    let (hot_offsets, hot_records) = split_chunk_offsets(hot_bytes, count)?;
    let (cold_offsets, cold_records) = split_chunk_offsets(cold_bytes, count)?;
    let mut out = Vec::with_capacity(indices.len());

    for &idx in indices {
        if idx >= count {
            return None;
        }
        let h_start = offset_at(hot_offsets, idx)?;
        let h_end = if idx + 1 < count {
            offset_at(hot_offsets, idx + 1)?
        } else {
            hot_records.len()
        };
        let c_start = offset_at(cold_offsets, idx)?;
        let c_end = if idx + 1 < count {
            offset_at(cold_offsets, idx + 1)?
        } else {
            cold_records.len()
        };
        let mut hr = BinReader::new(hot_records.get(h_start..h_end)?);
        let mut cr = BinReader::new(cold_records.get(c_start..c_end)?);
        let mut pkg = hr.read_hot_pkg(repo_name)?;
        cr.read_cold_into(&mut pkg)?;
        if hr.remaining() != 0 || cr.remaining() != 0 {
            return None;
        }
        out.push(pkg);
    }
    Some(out)
}

fn slice_rel(buf: &[u8], base_offset: u64, abs_offset: u64, len: u64) -> Option<&[u8]> {
    let start = usize::try_from(abs_offset.checked_sub(base_offset)?).ok()?;
    let end = start.checked_add(usize::try_from(len).ok()?)?;
    buf.get(start..end)
}

/// Decodes TOCs and verifies + zip-decodes all `(hot, cold)` chunk pairs in
/// parallel across available CPU cores.
pub(super) fn decode_full_parallel(
    rest: &[u8],
    rest_base: u64,
    header: &SnapshotHeader,
    meta: MetaPayload,
) -> Option<SnapshotPayload> {
    let hot_toc_bytes = slice_rel(rest, rest_base, header.hot_toc.offset, header.hot_toc.len)?;
    let cold_toc_bytes = slice_rel(rest, rest_base, header.cold_toc.offset, header.cold_toc.len)?;
    let hot_toc = decode_hot_toc_chunks(hot_toc_bytes, header)?;
    let cold_chunks = decode_cold_toc(cold_toc_bytes, header, &hot_toc.chunks)?;
    if hot_toc.chunks.is_empty() {
        return Some(SnapshotPayload {
            packages: Vec::new(),
            warnings: meta.warnings,
        });
    }

    let repo_name = meta.fingerprint.repo_name.as_str();
    let per_chunk = run_parallel_chunks(hot_toc.chunks.len(), |idx| {
        let hd = hot_toc.chunks[idx];
        let cd = cold_chunks[idx];
        let h_bytes = slice_rel(rest, rest_base, hd.offset, u64::from(hd.len))?;
        let c_bytes = slice_rel(rest, rest_base, cd.offset, u64::from(cd.len))?;
        decode_full_chunk_pair(h_bytes, &hd, c_bytes, &cd, repo_name)
    })?;

    let mut packages = Vec::with_capacity(header.total_pkgs as usize);
    for mut chunk in per_chunk {
        packages.append(&mut chunk);
    }
    Some(SnapshotPayload {
        packages,
        warnings: meta.warnings,
    })
}

/// Verifies and decodes all hot summary chunks in parallel across available CPU
/// cores without reading cold chunks.
pub(super) fn decode_summary_parallel(
    hot_region: &[u8],
    hot_base: u64,
    hot_chunks: &[ChunkDesc],
    total_pkgs: usize,
    repo_name: &str,
    warnings: Vec<String>,
) -> Option<SnapshotPayload> {
    let per_chunk = run_parallel_chunks(hot_chunks.len(), |idx| {
        let hd = hot_chunks[idx];
        let h_bytes = slice_rel(hot_region, hot_base, hd.offset, u64::from(hd.len))?;
        decode_hot_chunk_summary(h_bytes, &hd, repo_name)
    })?;

    let mut packages = Vec::with_capacity(total_pkgs);
    for mut chunk in per_chunk {
        packages.append(&mut chunk);
    }
    Some(SnapshotPayload { packages, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::parse_md5_cache_entry;
    use crate::cache::snapshot::{
        CatStamp, DirStamp, FileStamp, GitFingerprint, LayoutStamp, StampedText,
    };

    fn sample_fingerprint() -> RepoFingerprint {
        RepoFingerprint {
            repo_name: "test-repo".into(),
            repo_location: "/var/db/repos/test-repo".into(),
            timestamp_chk: Some(StampedText {
                stamp: FileStamp {
                    mtime_sec: 1_735_000_000,
                    mtime_nsec: 123_456_789,
                    size: 32,
                },
                text: "Fri, 26 Dec 2026 12:00:00 +0000".into(),
            }),
            layout_conf: Some(LayoutStamp {
                stamp: FileStamp {
                    mtime_sec: 1_735_000_001,
                    mtime_nsec: 0,
                    size: 48,
                },
                content_hash: Some(0xdead_beef_cafe_babe),
            }),
            git: Some(GitFingerprint {
                head: Some(StampedText {
                    stamp: FileStamp {
                        mtime_sec: 1_735_000_002,
                        mtime_nsec: 42,
                        size: 21,
                    },
                    text: "ref: refs/heads/main".into(),
                }),
                loose_ref: None,
                packed_refs_stamp: Some(FileStamp {
                    mtime_sec: 1_735_000_003,
                    mtime_nsec: 99,
                    size: 128,
                }),
                packed_ref_line: Some(
                    "0123456789abcdef0123456789abcdef01234567 refs/heads/main".into(),
                ),
                index_stamp: Some(FileStamp {
                    mtime_sec: 1_735_000_003,
                    mtime_nsec: 123,
                    size: 512,
                }),
            }),
            md5_cache_dir: DirStamp {
                mtime_sec: 1_735_000_004,
                mtime_nsec: 10,
            },
            md5_cache_categories: vec![
                (
                    "app-misc".into(),
                    CatStamp {
                        dir: DirStamp {
                            mtime_sec: 1_735_000_005,
                            mtime_nsec: 20,
                        },
                        file_count: 1,
                        files_hash: 0x1111_2222_3333_4444,
                    },
                ),
                (
                    "dev-libs".into(),
                    CatStamp {
                        dir: DirStamp {
                            mtime_sec: 1_735_000_006,
                            mtime_nsec: 30,
                        },
                        file_count: 2,
                        files_hash: 0x5555_6666_7777_8888,
                    },
                ),
            ],
            eclass_stamp: None,
            repo_root_dir: DirStamp {
                mtime_sec: 1_735_000_007,
                mtime_nsec: 40,
            },
        }
    }

    fn decode_full_bytes(bytes: &[u8], expected_fp: &RepoFingerprint) -> Option<SnapshotPayload> {
        let hdr_arr: &[u8; HEADER_LEN] = bytes.get(..HEADER_LEN)?.try_into().ok()?;
        let header = decode_header(hdr_arr, bytes.len() as u64)?;
        let meta_start = header.meta.offset as usize;
        let meta_end = header.meta.end()? as usize;
        let meta = decode_meta(bytes.get(meta_start..meta_end)?, header.meta.hash)?;
        if &meta.fingerprint != expected_fp {
            return None;
        }
        decode_full_parallel(bytes.get(meta_end..)?, header.hot_toc.offset, &header, meta)
    }

    #[test]
    fn snapshot_codec_round_trips_sorted_multi_chunk_and_empty_repos() {
        let fp = sample_fingerprint();
        let pkg1 = parse_md5_cache_entry(
            &"dev-libs/openssl-3.4.0-r01".parse().unwrap(),
            "test-repo",
            "EAPI=8\nSLOT=0/3\nKEYWORDS=-* amd64 ~arm64 -sparc * ~* **\n\
             IUSE=+asm -debug static-libs\n\
             DEPEND=sys-libs/zlib\nRDEPEND=sys-libs/zlib:0=\nBDEPEND=dev-lang/perl\n\
             IDEPEND=app-misc/ca-certificates\nPDEPEND=app-misc/post\n\
             SRC_URI=https://example.invalid/openssl.tar.gz\n\
             LICENSE=Apache-2.0\nDESCRIPTION=Crypto library — naïve UTF-8 ✓\n\
             HOMEPAGE=https://example.invalid/\nREQUIRED_USE=asm? ( !debug )\n\
             RESTRICT=test\nPROPERTIES=live\nDEFINED_PHASES=compile configure install\n",
        )
        .unwrap();
        let pkg2 = parse_md5_cache_entry(
            &"app-misc/minimal-1.0".parse().unwrap(),
            "test-repo",
            "SLOT=0\n",
        )
        .unwrap();
        let warnings = vec!["non-fatal warning".to_owned()];

        let encoded = encode_snapshot(&fp, &[pkg1.clone(), pkg2.clone()], &warnings).unwrap();
        assert_eq!(&encoded[0..4], MAGIC);
        assert_eq!(
            u32::from_le_bytes(encoded[4..8].try_into().unwrap()),
            SNAPSHOT_VERSION
        );

        let decoded = decode_full_bytes(&encoded, &fp).expect("valid snapshot must decode");
        assert_eq!(decoded.packages, vec![pkg2, pkg1]);
        assert_eq!(decoded.warnings, warnings);
        assert_eq!(decoded.packages[1].cpv.version.as_str(), "3.4.0-r01");

        let empty = encode_snapshot(&fp, &[], &warnings).unwrap();
        let empty_decoded = decode_full_bytes(&empty, &fp).expect("empty repo must decode");
        assert!(empty_decoded.packages.is_empty());
        assert_eq!(empty_decoded.warnings, warnings);
    }

    #[test]
    fn decoder_rejects_truncation_bitflips_unsupported_version_trailing_bytes_and_huge_counts() {
        let fp = sample_fingerprint();
        let pkg = parse_md5_cache_entry(
            &"app-misc/hello-1.0".parse().unwrap(),
            "test-repo",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Hello\n",
        )
        .unwrap();
        let valid = encode_snapshot(&fp, &[pkg], &[]).unwrap();

        for cut in 0..valid.len() {
            assert_eq!(decode_full_bytes(&valid[..cut], &fp), None, "cut={cut}");
        }
        for pos in 0..valid.len() {
            let mut flipped = valid.clone();
            flipped[pos] ^= 0x01;
            assert_eq!(decode_full_bytes(&flipped, &fp), None, "pos={pos}");
        }

        let mut unsupported_ver = valid.clone();
        unsupported_ver[4..8].copy_from_slice(&(SNAPSHOT_VERSION + 1).to_le_bytes());
        let h = fast_hash64(&unsupported_ver[..HEADER_LEN - 8]);
        unsupported_ver[HEADER_LEN - 8..HEADER_LEN].copy_from_slice(&h.to_le_bytes());
        assert_eq!(decode_full_bytes(&unsupported_ver, &fp), None);

        let mut trailing = valid.clone();
        trailing.push(0x00);
        assert_eq!(decode_full_bytes(&trailing, &fp), None);

        let mut bad_meta = BinWriter::with_capacity(128);
        bad_meta.write_fingerprint(&fp);
        bad_meta.write_varuint(usize::MAX);
        let bad_hash = fast_hash64(&bad_meta.buf);
        assert_eq!(decode_meta(&bad_meta.buf, bad_hash), None);
    }
}
