//! Low-level wire primitives for columnar binary `md5-cache` snapshots: fixed header
//! and chunk descriptors, deterministic pure-Rust 64-bit word-wise checksum
//! (XXH64), little-endian binary reader/writer, and parallel chunk executor.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use mortis_pms::{Cpn, Cpv, IuseEntry, Keyword, Slot, Version};

use super::RepoPkg;
use super::snapshot::{
    CatStamp, DirStamp, FileStamp, GitFingerprint, LayoutStamp, RepoFingerprint, StampedText,
};

pub(super) const MAGIC: &[u8; 4] = b"MRTS";
pub(super) const SNAPSHOT_VERSION: u32 = 2;
pub(super) const NUM_CHUNKS: usize = 16;
pub(super) const MAX_CHUNKS: usize = 64;
pub(super) const HEADER_LEN: usize = 104;
pub(super) const CHUNK_DESC_LEN: usize = 24;
pub(super) const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;
pub(super) const MAX_META_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_TOC_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum encoded hot record bytes: 4 non-empty 1B+ strings (cat, pkg, ver, slot)
/// + subslot tag + keywords count + empty description.
pub(super) const MIN_HOT_REC_BYTES: u64 = 11;
/// Minimum encoded cold record bytes: eapi + iuse count + 11 empty strings + phases count + ebuild_md5 tag.
pub(super) const MIN_COLD_REC_BYTES: u64 = 15;
/// Minimum bytes per package in a hot chunk (4B offset entry + hot record).
pub(super) const MIN_HOT_PKG_BYTES: u64 = 4 + MIN_HOT_REC_BYTES;
/// Minimum bytes per package in a cold chunk (4B offset entry + cold record).
pub(super) const MIN_COLD_PKG_BYTES: u64 = 4 + MIN_COLD_REC_BYTES;
/// Minimum total chunk bytes per package across hot + cold chunks.
pub(super) const MIN_PKG_TOTAL_BYTES: u64 = MIN_HOT_PKG_BYTES + MIN_COLD_PKG_BYTES;
/// Minimum bytes per CPN directory entry: 2B+ non-empty pkg + 3 varuints.
pub(super) const MIN_CPN_DIR_ENTRY_BYTES: usize = 5;
/// Hard ceiling on any single upfront `Vec::with_capacity` pre-allocation.
pub(super) const MAX_PREALLOC_BYTES: usize = 1024 * 1024;
/// Maximum byte length of PMS identifiers (category, package, version, slot, keyword, USE).
pub(super) const MAX_IDENT_BYTES: usize = 256;
pub(super) const MAX_FP_CATEGORIES: usize = 4_096;
pub(super) const MAX_META_WARNINGS: usize = 65_536;
const MAX_KEYWORDS_PER_PKG: usize = 1_024;
const MAX_IUSE_PER_PKG: usize = 8_192;
const MAX_DEFINED_PHASES_PER_PKG: usize = 64;

/// Bounds upfront `Vec::with_capacity` allocations to [`MAX_PREALLOC_BYTES`] so
/// malformed count headers cannot trigger multi-gigabyte OOM aborts before
/// decoding the first item.
#[inline]
pub(super) fn capped_capacity<T>(count: usize) -> usize {
    let elem = std::mem::size_of::<T>().max(1);
    count.min((MAX_PREALLOC_BYTES / elem).max(1))
}

fn valid_ident(s: &str, allow_leading_underscore: bool, extra: &[u8]) -> bool {
    if s.len() > MAX_IDENT_BYTES {
        return false;
    }
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || (allow_leading_underscore && b == b'_'))
        && bytes.all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

fn ends_in_version(pn: &str) -> bool {
    let Some((rest, last)) = pn.rsplit_once('-') else {
        return false;
    };
    let is_rev = last
        .strip_prefix('r')
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
    let ver = if is_rev && let Some((base, _)) = rest.rsplit_once('-') {
        &pn[base.len() + 1..]
    } else {
        last
    };
    ver.parse::<Version>().is_ok()
}

/// Validates a PMS §3.1.1 category name (`[A-Za-z0-9_][A-Za-z0-9+_.-]*`, capped).
pub(super) fn is_valid_category(s: &str) -> bool {
    valid_ident(s, true, b"+_.-")
}

/// Validates a PMS §3.1.2 package name (`[A-Za-z0-9_][A-Za-z0-9+_-]*`, not
/// ending in `-<version>`, capped).
pub(super) fn is_valid_package_name(s: &str) -> bool {
    valid_ident(s, true, b"+_-") && !ends_in_version(s)
}

fn is_valid_slot_name(s: &str) -> bool {
    valid_ident(s, true, b"+_.-")
}

fn is_valid_keyword_arch(s: &str) -> bool {
    valid_ident(s, true, b"_-")
}

fn is_valid_use_flag(s: &str) -> bool {
    valid_ident(s, false, b"+_@-")
}

// XXH64 primes for fast, deterministic pure-Rust 64-bit word-wise checksums.
const P1: u64 = 0x9e37_79b1_85eb_ca87;
const P2: u64 = 0xc2b2_ae3d_27d4_eb4f;
const P3: u64 = 0x1656_67b1_9e37_79f9;
const P4: u64 = 0x85eb_ca77_c2b2_ae63;
const P5: u64 = 0x27d4_eb2f_1656_67c5;

/// Byte range and 64-bit integrity checksum of a top-level snapshot section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SectionSpan {
    pub(super) offset: u64,
    pub(super) len: u64,
    pub(super) hash: u64,
}

impl SectionSpan {
    pub(super) fn end(self) -> Option<u64> {
        self.offset.checked_add(self.len)
    }
}

/// Validated fixed-size snapshot header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SnapshotHeader {
    pub(super) chunk_count: u32,
    pub(super) total_pkgs: u32,
    pub(super) total_file_len: u64,
    pub(super) meta: SectionSpan,
    pub(super) hot_toc: SectionSpan,
    pub(super) cold_toc: SectionSpan,
}

/// On-disk location, package count, and 64-bit checksum of one hot or cold chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ChunkDesc {
    pub(super) offset: u64,
    pub(super) len: u32,
    pub(super) pkg_count: u32,
    pub(super) checksum: u64,
}

impl ChunkDesc {
    pub(super) fn end(self) -> Option<u64> {
        self.offset.checked_add(u64::from(self.len))
    }
}

/// Decoded Meta section contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MetaPayload {
    pub(super) fingerprint: RepoFingerprint,
    pub(super) warnings: Vec<String>,
}

/// One sorted CPN directory entry locating all versions of `cpn` inside a chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CpnDirEntry {
    pub(super) cpn: Cpn,
    pub(super) chunk_idx: usize,
    pub(super) start_in_chunk: usize,
    pub(super) count: usize,
}

/// Fast Hot TOC view containing validated chunk descriptors (without allocating
/// the CPN directory strings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HotTocChunks {
    pub(super) chunks: Vec<ChunkDesc>,
}

/// Full Hot TOC view including the sorted CPN directory for targeted queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HotTocWithDir {
    pub(super) chunks: Vec<ChunkDesc>,
    pub(super) entries: Vec<CpnDirEntry>,
}

#[inline]
fn xxh_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

#[inline]
fn xxh_merge_round(acc: u64, val: u64) -> u64 {
    let val = xxh_round(0, val);
    (acc ^ val).wrapping_mul(P1).wrapping_add(P4)
}

#[inline]
fn xxh_avalanche(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^= h >> 32;
    h
}

/// Computes the deterministic pure-Rust 64-bit word-wise XXH64 checksum (seed 0)
/// over `data`, processing 32-byte 4-lane stripes, 8-byte words, and trailing
/// bytes with total length mixed in.
pub(super) fn fast_hash64(data: &[u8]) -> u64 {
    let (blocks32, rem32) = data.as_chunks::<32>();
    let mut h64 = if !blocks32.is_empty() {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0u64;
        let mut v4 = 0u64.wrapping_sub(P1);
        for block in blocks32 {
            let (words, _) = block.as_chunks::<8>();
            v1 = xxh_round(v1, u64::from_le_bytes(words[0]));
            v2 = xxh_round(v2, u64::from_le_bytes(words[1]));
            v3 = xxh_round(v3, u64::from_le_bytes(words[2]));
            v4 = xxh_round(v4, u64::from_le_bytes(words[3]));
        }
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = xxh_merge_round(h, v1);
        h = xxh_merge_round(h, v2);
        h = xxh_merge_round(h, v3);
        xxh_merge_round(h, v4)
    } else {
        P5
    };

    h64 = h64.wrapping_add(data.len() as u64);

    let (words8, mut rem) = rem32.as_chunks::<8>();
    for word in words8 {
        let k1 = u64::from_le_bytes(*word);
        h64 ^= xxh_round(0, k1);
        h64 = h64.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
    }

    if rem.len() >= 4 {
        let k1 = u64::from(u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]));
        h64 ^= k1.wrapping_mul(P1);
        h64 = h64.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        rem = &rem[4..];
    }

    for &b in rem {
        h64 ^= u64::from(b).wrapping_mul(P5);
        h64 = h64.rotate_left(11).wrapping_mul(P1);
    }

    xxh_avalanche(h64)
}

pub(super) struct BinWriter {
    pub(super) buf: Vec<u8>,
}

impl BinWriter {
    pub(super) fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub(super) fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(super) fn write_u32_le(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn write_u64_le(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn write_i64_le(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn write_varuint(&mut self, v: usize) {
        let mut val = v as u64;
        loop {
            let byte = (val & 0x7f) as u8;
            val >>= 7;
            if val == 0 {
                self.buf.push(byte);
                break;
            }
            self.buf.push(byte | 0x80);
        }
    }

    pub(super) fn write_str(&mut self, s: &str) {
        self.write_varuint(s.len());
        self.buf.extend_from_slice(s.as_bytes());
    }

    fn write_opt<T>(&mut self, opt: Option<&T>, f: impl FnOnce(&mut Self, &T)) {
        match opt {
            None => self.write_u8(0),
            Some(v) => {
                self.write_u8(1);
                f(self, v);
            }
        }
    }

    pub(super) fn write_span(&mut self, s: SectionSpan) {
        self.write_u64_le(s.offset);
        self.write_u64_le(s.len);
        self.write_u64_le(s.hash);
    }

    pub(super) fn write_chunk_desc(&mut self, d: ChunkDesc) {
        self.write_u64_le(d.offset);
        self.write_u32_le(d.len);
        self.write_u32_le(d.pkg_count);
        self.write_u64_le(d.checksum);
    }

    fn write_file_stamp(&mut self, s: &FileStamp) {
        self.write_i64_le(s.mtime_sec);
        self.write_i64_le(s.mtime_nsec);
        self.write_u64_le(s.size);
    }

    fn write_dir_stamp(&mut self, s: &DirStamp) {
        self.write_i64_le(s.mtime_sec);
        self.write_i64_le(s.mtime_nsec);
    }

    fn write_stamped_text(&mut self, s: &StampedText) {
        self.write_file_stamp(&s.stamp);
        self.write_str(&s.text);
    }

    fn write_layout_stamp(&mut self, s: &LayoutStamp) {
        self.write_file_stamp(&s.stamp);
        self.write_opt(s.content_hash.as_ref(), |w, &h| w.write_u64_le(h));
    }

    fn write_cat_stamp(&mut self, s: &CatStamp) {
        self.write_dir_stamp(&s.dir);
        self.write_u64_le(s.file_count);
        self.write_u64_le(s.files_hash);
    }

    fn write_git_fingerprint(&mut self, g: &GitFingerprint) {
        self.write_opt(g.head.as_ref(), Self::write_stamped_text);
        self.write_opt(g.loose_ref.as_ref(), Self::write_stamped_text);
        self.write_opt(g.packed_refs_stamp.as_ref(), Self::write_file_stamp);
        self.write_opt(g.packed_ref_line.as_ref(), |w, s| w.write_str(s));
        self.write_opt(g.index_stamp.as_ref(), Self::write_file_stamp);
    }

    pub(super) fn write_fingerprint(&mut self, fp: &RepoFingerprint) {
        self.write_str(&fp.repo_name);
        self.write_str(&fp.repo_location);
        self.write_opt(fp.timestamp_chk.as_ref(), Self::write_stamped_text);
        self.write_opt(fp.layout_conf.as_ref(), Self::write_layout_stamp);
        self.write_opt(fp.git.as_ref(), Self::write_git_fingerprint);
        self.write_dir_stamp(&fp.md5_cache_dir);
        self.write_varuint(fp.md5_cache_categories.len());
        for (cat, stamp) in &fp.md5_cache_categories {
            self.write_str(cat);
            self.write_cat_stamp(stamp);
        }
        self.write_opt(fp.eclass_stamp.as_ref(), Self::write_cat_stamp);
        self.write_dir_stamp(&fp.repo_root_dir);
    }

    pub(super) fn write_hot_pkg(&mut self, pkg: &RepoPkg) {
        self.write_str(&pkg.cpv.category);
        self.write_str(&pkg.cpv.package);
        self.write_str(pkg.cpv.version.as_str());
        self.write_str(&pkg.slot.slot);
        self.write_opt(pkg.slot.subslot.as_ref(), |w, s| w.write_str(s));

        self.write_varuint(pkg.keywords.len());
        for kw in &pkg.keywords {
            match kw {
                Keyword::Stable(arch) => {
                    self.write_u8(0);
                    self.write_str(arch);
                }
                Keyword::Testing(arch) => {
                    self.write_u8(1);
                    self.write_str(arch);
                }
                Keyword::Masked(arch) => {
                    self.write_u8(2);
                    self.write_str(arch);
                }
                Keyword::AllStable => self.write_u8(3),
                Keyword::AllTesting => self.write_u8(4),
                Keyword::All => self.write_u8(5),
                Keyword::Reset => self.write_u8(6),
            }
        }

        self.write_str(&pkg.description);
    }

    pub(super) fn write_cold_pkg(&mut self, pkg: &RepoPkg) {
        self.write_str(&pkg.eapi);

        self.write_varuint(pkg.iuse.len());
        for entry in &pkg.iuse {
            let tag = match entry.default {
                None => 0,
                Some(false) => 1,
                Some(true) => 2,
            };
            self.write_u8(tag);
            self.write_str(&entry.flag);
        }

        self.write_str(&pkg.depend);
        self.write_str(&pkg.rdepend);
        self.write_str(&pkg.bdepend);
        self.write_str(&pkg.idepend);
        self.write_str(&pkg.pdepend);
        self.write_str(&pkg.src_uri);
        self.write_str(&pkg.license);
        self.write_str(&pkg.homepage);
        self.write_str(&pkg.required_use);
        self.write_str(&pkg.restrict);
        self.write_str(&pkg.properties);

        self.write_varuint(pkg.defined_phases.len());
        for phase in &pkg.defined_phases {
            self.write_str(phase);
        }
        self.write_opt(pkg.ebuild_md5.as_ref(), |w, md5| {
            w.buf.extend_from_slice(md5);
        });
    }
}

pub(super) struct BinReader<'a> {
    data: &'a [u8],
    pub(super) pos: usize,
}

impl<'a> BinReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(super) fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub(super) fn read_exact(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    pub(super) fn read_u32_le(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.read_exact(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    pub(super) fn read_u64_le(&mut self) -> Option<u64> {
        let bytes: [u8; 8] = self.read_exact(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    fn read_i64_le(&mut self) -> Option<i64> {
        let bytes: [u8; 8] = self.read_exact(8)?.try_into().ok()?;
        Some(i64::from_le_bytes(bytes))
    }

    pub(super) fn read_varuint(&mut self) -> Option<usize> {
        let first = self.read_u8()?;
        if first < 0x80 {
            return Some(usize::from(first));
        }
        let mut val = u64::from(first & 0x7f);
        let mut shift = 7u32;
        loop {
            if shift >= 64 {
                return None;
            }
            let b = self.read_u8()?;
            if shift == 63 && b > 1 {
                return None;
            }
            val |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                // Reject non-canonical overlong varuint encodings (trailing 0x00 byte).
                if b == 0 {
                    return None;
                }
                return usize::try_from(val).ok();
            }
            shift += 7;
        }
    }

    pub(super) fn read_str(&mut self) -> Option<&'a str> {
        let len = self.read_varuint()?;
        let bytes = self.read_exact(len)?;
        std::str::from_utf8(bytes).ok()
    }

    pub(super) fn read_string(&mut self) -> Option<String> {
        self.read_str().map(str::to_owned)
    }

    fn read_opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(f(self)?)),
            _ => None,
        }
    }

    pub(super) fn read_vec<T>(
        &mut self,
        min_item_bytes: usize,
        max_count: usize,
        mut f: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let count = self.read_varuint()?;
        if count > max_count || count > self.remaining() / min_item_bytes.max(1) {
            return None;
        }
        let mut out = Vec::with_capacity(capped_capacity::<T>(count));
        for _ in 0..count {
            out.push(f(self)?);
        }
        Some(out)
    }

    pub(super) fn read_span(&mut self) -> Option<SectionSpan> {
        Some(SectionSpan {
            offset: self.read_u64_le()?,
            len: self.read_u64_le()?,
            hash: self.read_u64_le()?,
        })
    }

    pub(super) fn read_chunk_desc(&mut self) -> Option<ChunkDesc> {
        Some(ChunkDesc {
            offset: self.read_u64_le()?,
            len: self.read_u32_le()?,
            pkg_count: self.read_u32_le()?,
            checksum: self.read_u64_le()?,
        })
    }

    fn read_file_stamp(&mut self) -> Option<FileStamp> {
        Some(FileStamp {
            mtime_sec: self.read_i64_le()?,
            mtime_nsec: self.read_i64_le()?,
            size: self.read_u64_le()?,
        })
    }

    fn read_dir_stamp(&mut self) -> Option<DirStamp> {
        Some(DirStamp {
            mtime_sec: self.read_i64_le()?,
            mtime_nsec: self.read_i64_le()?,
        })
    }

    fn read_stamped_text(&mut self) -> Option<StampedText> {
        Some(StampedText {
            stamp: self.read_file_stamp()?,
            text: self.read_string()?,
        })
    }

    fn read_layout_stamp(&mut self) -> Option<LayoutStamp> {
        Some(LayoutStamp {
            stamp: self.read_file_stamp()?,
            content_hash: self.read_opt(Self::read_u64_le)?,
        })
    }

    fn read_cat_stamp(&mut self) -> Option<CatStamp> {
        Some(CatStamp {
            dir: self.read_dir_stamp()?,
            file_count: self.read_u64_le()?,
            files_hash: self.read_u64_le()?,
        })
    }

    fn read_git_fingerprint(&mut self) -> Option<GitFingerprint> {
        Some(GitFingerprint {
            head: self.read_opt(Self::read_stamped_text)?,
            loose_ref: self.read_opt(Self::read_stamped_text)?,
            packed_refs_stamp: self.read_opt(Self::read_file_stamp)?,
            packed_ref_line: self.read_opt(Self::read_string)?,
            index_stamp: self.read_opt(Self::read_file_stamp)?,
        })
    }

    pub(super) fn read_fingerprint(&mut self) -> Option<RepoFingerprint> {
        let repo_name = self.read_string()?;
        let repo_location = self.read_string()?;
        let timestamp_chk = self.read_opt(Self::read_stamped_text)?;
        let layout_conf = self.read_opt(Self::read_layout_stamp)?;
        let git = self.read_opt(Self::read_git_fingerprint)?;
        let md5_cache_dir = self.read_dir_stamp()?;
        let md5_cache_categories = self.read_vec(33, MAX_FP_CATEGORIES, |r| {
            let cat = r.read_string()?;
            let stamp = r.read_cat_stamp()?;
            Some((cat, stamp))
        })?;
        let eclass_stamp = self.read_opt(Self::read_cat_stamp)?;
        let repo_root_dir = self.read_dir_stamp()?;
        Some(RepoFingerprint {
            repo_name,
            repo_location,
            timestamp_chk,
            layout_conf,
            git,
            md5_cache_dir,
            md5_cache_categories,
            eclass_stamp,
            repo_root_dir,
        })
    }

    pub(super) fn read_hot_pkg(&mut self, repo_name: &str) -> Option<RepoPkg> {
        let cat_str = self.read_str()?;
        if !is_valid_category(cat_str) {
            return None;
        }
        let pkg_str = self.read_str()?;
        if !is_valid_package_name(pkg_str) {
            return None;
        }
        let ver_str = self.read_str()?;
        if ver_str.len() > MAX_IDENT_BYTES {
            return None;
        }
        let version: Version = ver_str.parse().ok()?;
        let category = cat_str.to_owned();
        let package = pkg_str.to_owned();
        let cpn = Cpn {
            category: category.clone(),
            package: package.clone(),
        };
        let cpv = Cpv {
            category,
            package,
            version,
        };
        let slot_str = self.read_str()?;
        if !is_valid_slot_name(slot_str) {
            return None;
        }
        let subslot = self.read_opt(|r| {
            let s = r.read_str()?;
            is_valid_slot_name(s).then(|| s.to_owned())
        })?;
        let slot = Slot {
            slot: slot_str.to_owned(),
            subslot,
        };
        let keywords = self.read_vec(1, MAX_KEYWORDS_PER_PKG, |r| match r.read_u8()? {
            0 => {
                let arch = r.read_str()?;
                is_valid_keyword_arch(arch).then(|| Keyword::Stable(arch.to_owned()))
            }
            1 => {
                let arch = r.read_str()?;
                is_valid_keyword_arch(arch).then(|| Keyword::Testing(arch.to_owned()))
            }
            2 => {
                let arch = r.read_str()?;
                is_valid_keyword_arch(arch).then(|| Keyword::Masked(arch.to_owned()))
            }
            3 => Some(Keyword::AllStable),
            4 => Some(Keyword::AllTesting),
            5 => Some(Keyword::All),
            6 => Some(Keyword::Reset),
            _ => None,
        })?;
        let description = self.read_string()?;

        Some(RepoPkg {
            cpv,
            cpn,
            repo: repo_name.to_owned(),
            eapi: String::new(),
            slot,
            keywords,
            iuse: Vec::new(),
            depend: String::new(),
            rdepend: String::new(),
            bdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            src_uri: String::new(),
            license: String::new(),
            description,
            homepage: String::new(),
            required_use: String::new(),
            restrict: String::new(),
            properties: String::new(),
            defined_phases: Vec::new(),
            ebuild_md5: None,
        })
    }

    pub(super) fn read_cold_into(&mut self, pkg: &mut RepoPkg) -> Option<()> {
        pkg.eapi = self.read_string()?;
        pkg.iuse = self.read_vec(2, MAX_IUSE_PER_PKG, |r| {
            let default = match r.read_u8()? {
                0 => None,
                1 => Some(false),
                2 => Some(true),
                _ => return None,
            };
            let flag = r.read_str()?;
            if !is_valid_use_flag(flag) {
                return None;
            }
            Some(IuseEntry {
                flag: flag.to_owned(),
                default,
            })
        })?;
        pkg.depend = self.read_string()?;
        pkg.rdepend = self.read_string()?;
        pkg.bdepend = self.read_string()?;
        pkg.idepend = self.read_string()?;
        pkg.pdepend = self.read_string()?;
        pkg.src_uri = self.read_string()?;
        pkg.license = self.read_string()?;
        pkg.homepage = self.read_string()?;
        pkg.required_use = self.read_string()?;
        pkg.restrict = self.read_string()?;
        pkg.properties = self.read_string()?;
        pkg.defined_phases = self.read_vec(1, MAX_DEFINED_PHASES_PER_PKG, Self::read_string)?;
        pkg.ebuild_md5 = self.read_opt(|r| {
            let bytes: [u8; 16] = r.read_exact(16)?.try_into().ok()?;
            Some(bytes)
        })?;
        Some(())
    }
}

/// Runs `f` over chunk indices `0..chunk_count` in parallel across available
/// CPU cores, preserving deterministic chunk order and short-circuiting on error.
pub(super) fn run_parallel_chunks<T: Send>(
    chunk_count: usize,
    f: impl Fn(usize) -> Option<T> + Sync,
) -> Option<Vec<T>> {
    if chunk_count == 0 {
        return Some(Vec::new());
    }
    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(chunk_count);
    if threads <= 1 {
        let mut out = Vec::with_capacity(chunk_count);
        for idx in 0..chunk_count {
            out.push(f(idx)?);
        }
        return Some(out);
    }

    let next_idx = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let mut worker_slots: Vec<Vec<(usize, T)>> = (0..threads).map(|_| Vec::new()).collect();

    std::thread::scope(|s| {
        for slot in &mut worker_slots {
            let next_idx = &next_idx;
            let failed = &failed;
            let f = &f;
            s.spawn(move || {
                loop {
                    if failed.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= chunk_count {
                        break;
                    }
                    match f(idx) {
                        Some(val) => slot.push((idx, val)),
                        None => {
                            failed.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            });
        }
    });

    if failed.load(Ordering::Relaxed) {
        return None;
    }
    let mut indexed: Vec<(usize, T)> = worker_slots.into_iter().flatten().collect();
    if indexed.len() != chunk_count {
        return None;
    }
    indexed.sort_unstable_by_key(|(idx, _)| *idx);
    Some(indexed.into_iter().map(|(_, v)| v).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_hash64_matches_standard_xxh64_vectors_and_avalanche() {
        // Official XXH64(seed = 0) vectors across empty, short, and 32B+ stripe paths.
        assert_eq!(fast_hash64(b""), 0xef46_db37_51d8_e999);
        assert_eq!(fast_hash64(b"a"), 0xd24e_c4f1_a98c_6e5b);
        assert_eq!(fast_hash64(b"abc"), 0x44bc_2cf5_ad77_0999);
        assert_eq!(
            fast_hash64(b"abcdefghijklmnopqrstuvwxyz0123456789"),
            0x64f2_3ecf_1609_b766
        );
        assert_ne!(fast_hash64(b"abc"), fast_hash64(b"abc\0"));

        let base = vec![0x5au8; 128];
        let base_h = fast_hash64(&base);
        for pos in 0..base.len() {
            let mut mutated = base.clone();
            mutated[pos] ^= 0x01;
            assert_ne!(fast_hash64(&mutated), base_h, "pos={pos}");
        }
    }
}
