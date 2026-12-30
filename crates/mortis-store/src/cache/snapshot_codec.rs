//! Columnar binary, multi-chunk parallel-decodable snapshot encoder and
//! decoders.
//!
//! File layout (all integers little-endian, zero gaps, zero overlaps):
//! 1. **Fixed Header** (104 bytes): `magic = b"MRTS"`, `version = 2u32`,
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
//!    `properties`, `defined_phases`, `ebuild_md5`).

use mortis_pms::Cpn;

use super::RepoPkg;
use super::snapshot::{RepoFingerprint, SnapshotPayload};
use super::snapshot_bin::{
    BinReader, BinWriter, CHUNK_DESC_LEN, ChunkDesc, CpnDirEntry, HEADER_LEN, HotTocChunks,
    HotTocWithDir, MAGIC, MAX_CHUNKS, MAX_FP_CATEGORIES, MAX_META_BYTES, MAX_META_WARNINGS,
    MAX_SNAPSHOT_BYTES, MAX_TOC_BYTES, MIN_COLD_PKG_BYTES, MIN_COLD_REC_BYTES,
    MIN_CPN_DIR_ENTRY_BYTES, MIN_HOT_PKG_BYTES, MIN_HOT_REC_BYTES, MIN_PKG_TOTAL_BYTES,
    MetaPayload, NUM_CHUNKS, SNAPSHOT_VERSION, SectionSpan, SnapshotHeader, capped_capacity,
    fast_hash64, is_valid_category, is_valid_package_name, run_parallel_chunks,
};

fn encode_chunk_records(
    indices: &[usize],
    packages: &[RepoPkg],
    est_per_pkg: usize,
    mut write_one: impl FnMut(&mut BinWriter, &RepoPkg),
) -> Option<(Vec<u8>, u64)> {
    let offset_table_bytes = indices.len().checked_mul(4)?;
    let cap = offset_table_bytes.saturating_add(indices.len().saturating_mul(est_per_pkg));
    let mut w = BinWriter::with_capacity(cap);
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
    if meta_len > MAX_META_BYTES
        || hot_toc_len > MAX_TOC_BYTES
        || cold_toc_len > MAX_TOC_BYTES
        || warnings.len() > MAX_META_WARNINGS
        || fp.md5_cache_categories.len() > MAX_FP_CATEGORIES
    {
        return None;
    }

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
    let min_hot_toc_len = u64::from(chunk_count) * CHUNK_DESC_LEN as u64 + 5;
    if hot_toc.offset != meta_end || hot_toc.len < min_hot_toc_len || hot_toc.len > MAX_TOC_BYTES {
        return None;
    }
    let hot_toc_end = hot_toc.end()?;
    let expected_cold_toc_len = u64::from(chunk_count) * CHUNK_DESC_LEN as u64;
    if cold_toc.offset != hot_toc_end
        || cold_toc.len != expected_cold_toc_len
        || cold_toc.len > MAX_TOC_BYTES
    {
        return None;
    }
    let cold_toc_end = cold_toc.end()?;
    let chunks_bytes = total_file_len.checked_sub(cold_toc_end)?;
    if chunk_count == 0 && chunks_bytes != 0 {
        return None;
    }
    if u64::from(total_pkgs).checked_mul(MIN_PKG_TOTAL_BYTES)? > chunks_bytes {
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
    let warnings = r.read_vec(1, MAX_META_WARNINGS, BinReader::read_string)?;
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
    let min_cold_bytes = u64::from(header.total_pkgs).checked_mul(MIN_COLD_PKG_BYTES)?;
    let max_hot_end = header.total_file_len.checked_sub(min_cold_bytes)?;
    let mut pkg_sum = 0u64;
    for &d in chunks {
        let min_len = u64::from(d.pkg_count).checked_mul(MIN_HOT_PKG_BYTES)?;
        if d.offset != expected_off || d.pkg_count == 0 || u64::from(d.len) < min_len {
            return None;
        }
        expected_off = d.end()?;
        if expected_off > max_hot_end {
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
    if cpn_count > header.total_pkgs || (cpn_count == 0) != (header.total_pkgs == 0) {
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
    if cpn_count > header.total_pkgs as usize || (cpn_count == 0) != (header.total_pkgs == 0) {
        return None;
    }
    let cat_count = r.read_varuint()?;
    if (cat_count == 0) != (cpn_count == 0)
        || cat_count > cpn_count
        || cpn_count > r.remaining() / MIN_CPN_DIR_ENTRY_BYTES
    {
        return None;
    }

    let mut entries = Vec::with_capacity(capped_capacity::<CpnDirEntry>(cpn_count));
    let mut prev_cat: Option<String> = None;
    let mut pkg_sum = 0u64;
    let mut expected_chunk = 0usize;
    let mut expected_in_chunk = 0usize;

    for _ in 0..cat_count {
        let cat_str = r.read_str()?;
        if !is_valid_category(cat_str) {
            return None;
        }
        if let Some(ref prev) = prev_cat
            && cat_str <= prev.as_str()
        {
            return None;
        }
        let cat = cat_str.to_owned();
        let pkg_name_count = r.read_varuint()?;
        if pkg_name_count == 0
            || pkg_name_count > r.remaining() / MIN_CPN_DIR_ENTRY_BYTES
            || entries.len().checked_add(pkg_name_count)? > cpn_count
        {
            return None;
        }
        let mut prev_pkg: Option<String> = None;
        for _ in 0..pkg_name_count {
            let pkg_str = r.read_str()?;
            if !is_valid_package_name(pkg_str) {
                return None;
            }
            if let Some(ref prev) = prev_pkg
                && pkg_str <= prev.as_str()
            {
                return None;
            }
            let pkg = pkg_str.to_owned();
            let chunk_idx = r.read_varuint()?;
            let start_in_chunk = r.read_varuint()?;
            let item_count = r.read_varuint()?;
            if item_count == 0 {
                return None;
            }
            // Enforce exact contiguous non-overlapping sequential chunk partitioning.
            if expected_chunk < chunks.len()
                && expected_in_chunk == chunks[expected_chunk].pkg_count as usize
            {
                expected_chunk += 1;
                expected_in_chunk = 0;
            }
            let chunk = chunks.get(chunk_idx)?;
            if chunk_idx != expected_chunk || start_in_chunk != expected_in_chunk {
                return None;
            }
            let next_in_chunk = start_in_chunk.checked_add(item_count)?;
            if next_in_chunk > chunk.pkg_count as usize {
                return None;
            }
            expected_in_chunk = next_in_chunk;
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

    let chunks_complete = if chunks.is_empty() {
        expected_chunk == 0 && expected_in_chunk == 0
    } else {
        expected_chunk + 1 == chunks.len()
            && expected_in_chunk == chunks[expected_chunk].pkg_count as usize
    };
    if !chunks_complete
        || r.remaining() != 0
        || entries.len() != cpn_count
        || pkg_sum != u64::from(header.total_pkgs)
    {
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
        let min_len = u64::from(d.pkg_count).checked_mul(MIN_COLD_PKG_BYTES)?;
        if d.offset != expected_off || d.pkg_count != hot.pkg_count || u64::from(d.len) < min_len {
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

fn split_chunk_offsets(
    chunk_bytes: &[u8],
    pkg_count: usize,
    min_rec_bytes: usize,
) -> Option<(&[u8], &[u8])> {
    let table_len = pkg_count.checked_mul(4)?;
    let min_records = pkg_count.checked_mul(min_rec_bytes)?;
    let min_total = table_len.checked_add(min_records)?;
    if chunk_bytes.len() < min_total {
        return None;
    }
    Some(chunk_bytes.split_at(table_len))
}

#[inline]
fn offset_at(table: &[u8], idx: usize) -> Option<usize> {
    let pos = idx.checked_mul(4)?;
    let end = pos.checked_add(4)?;
    let bytes: [u8; 4] = table.get(pos..end)?.try_into().ok()?;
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
    let (offsets, records) = split_chunk_offsets(hot_bytes, count, MIN_HOT_REC_BYTES as usize)?;
    let mut r = BinReader::new(records);
    let mut out = Vec::with_capacity(capped_capacity::<RepoPkg>(count));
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
    let (hot_offsets, hot_records) =
        split_chunk_offsets(hot_bytes, count, MIN_HOT_REC_BYTES as usize)?;
    let (cold_offsets, cold_records) =
        split_chunk_offsets(cold_bytes, count, MIN_COLD_REC_BYTES as usize)?;
    let mut hr = BinReader::new(hot_records);
    let mut cr = BinReader::new(cold_records);
    let mut out = Vec::with_capacity(capped_capacity::<RepoPkg>(count));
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
/// tables to O(1)-decode ONLY the requested strictly increasing local package
/// `indices` (rejecting overlapping or non-monotonic offset ranges).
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
    let (hot_offsets, hot_records) =
        split_chunk_offsets(hot_bytes, count, MIN_HOT_REC_BYTES as usize)?;
    let (cold_offsets, cold_records) =
        split_chunk_offsets(cold_bytes, count, MIN_COLD_REC_BYTES as usize)?;
    let mut out = Vec::with_capacity(capped_capacity::<RepoPkg>(indices.len()));
    let mut prev_idx: Option<usize> = None;
    let mut prev_h_end = 0usize;
    let mut prev_c_end = 0usize;

    for &idx in indices {
        if idx >= count || prev_idx.is_some_and(|p| idx <= p) {
            return None;
        }
        prev_idx = Some(idx);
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
        if h_start < prev_h_end || h_start >= h_end || c_start < prev_c_end || c_start >= c_end {
            return None;
        }
        prev_h_end = h_end;
        prev_c_end = c_end;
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

    let total_decoded: usize = per_chunk.iter().map(Vec::len).sum();
    if total_decoded != header.total_pkgs as usize {
        return None;
    }
    let mut packages = Vec::with_capacity(total_decoded);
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

    let total_decoded: usize = per_chunk.iter().map(Vec::len).sum();
    if total_decoded != total_pkgs {
        return None;
    }
    let mut packages = Vec::with_capacity(total_decoded);
    for mut chunk in per_chunk {
        packages.append(&mut chunk);
    }
    Some(SnapshotPayload { packages, warnings })
}

#[cfg(test)]
#[path = "snapshot_codec_tests.rs"]
mod tests;
