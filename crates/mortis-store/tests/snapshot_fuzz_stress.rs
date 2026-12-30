//! Fuzz, stress, and adversarial regression suite for the binary `md5-cache`
//! repository snapshot decoder (`mortis_store::cache::snapshot*`).
//!
//! Uses a pure-Rust deterministic PRNG (SplitMix64) for raw byte-mutation and
//! checksum-preserving structural fuzzing across all public snapshot entrypoints
//! (`load_repos`, `load_repos_summary`, `load_repos_cached_summary`,
//! `load_repos_for_query`, `load_repos_for_cpns`), plus isolated `RLIMIT_AS`
//! subprocess regressions for OOM/pre-allocation amplification and integrity
//! attacks.

mod common;

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use common::TempRoot;
use mortis_pms::Cpn;
use mortis_store::cache::{
    load_repos, load_repos_cached_summary, load_repos_for_cpns, load_repos_for_query,
    load_repos_summary, warm_repo_snapshot,
};
use mortis_store::config::{PortageConfig, RepoConfig};
use mortis_store::sys::safe_fs::is_effective_root;

const HEADER_LEN: usize = 104;
const MAGIC: &[u8; 4] = b"MRTS";
const SNAPSHOT_VERSION: u32 = 2;
const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

const CHILD_CASE_ENV: &str = "MORTIS_SNAP_OOM_CHILD_CASE";
const CHILD_ROOT_ENV: &str = "MORTIS_SNAP_OOM_ROOT";
const CHILD_RLIMIT_BYTES: u64 = 512 * 1024 * 1024;

// --- Pure-Rust deterministic PRNG (SplitMix64) ---

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

// --- Wire-format mirror helpers (XXH64 + LE encoders) ---

const P1: u64 = 0x9e37_79b1_85eb_ca87;
const P2: u64 = 0xc2b2_ae3d_27d4_eb4f;
const P3: u64 = 0x1656_67b1_9e37_79f9;
const P4: u64 = 0x85eb_ca77_c2b2_ae63;
const P5: u64 = 0x27d4_eb2f_1656_67c5;

fn xxh_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

fn xxh_merge_round(acc: u64, val: u64) -> u64 {
    let val = xxh_round(0, val);
    (acc ^ val).wrapping_mul(P1).wrapping_add(P4)
}

fn fast_hash64(data: &[u8]) -> u64 {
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
    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(P2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(P3);
    h64 ^= h64 >> 32;
    h64
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_varuint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            buf.push(b);
            break;
        }
        buf.push(b | 0x80);
    }
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    push_varuint(buf, s.len() as u64);
    buf.extend_from_slice(s.as_bytes());
}

fn push_span(buf: &mut Vec<u8>, offset: u64, len: u64, hash: u64) {
    push_u64(buf, offset);
    push_u64(buf, len);
    push_u64(buf, hash);
}

fn push_chunk_desc(buf: &mut Vec<u8>, offset: u64, len: u32, pkg_count: u32, checksum: u64) {
    push_u64(buf, offset);
    push_u32(buf, len);
    push_u32(buf, pkg_count);
    push_u64(buf, checksum);
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

#[derive(Clone, Copy)]
struct RawHeader {
    magic: [u8; 4],
    version: u32,
    chunk_count: u32,
    total_pkgs: u32,
    total_file_len: u64,
    meta: (u64, u64, u64),
    hot_toc: (u64, u64, u64),
    cold_toc: (u64, u64, u64),
}

impl RawHeader {
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = Vec::with_capacity(HEADER_LEN);
        buf.extend_from_slice(&self.magic);
        push_u32(&mut buf, self.version);
        push_u32(&mut buf, self.chunk_count);
        push_u32(&mut buf, self.total_pkgs);
        push_u64(&mut buf, self.total_file_len);
        push_span(&mut buf, self.meta.0, self.meta.1, self.meta.2);
        push_span(&mut buf, self.hot_toc.0, self.hot_toc.1, self.hot_toc.2);
        push_span(&mut buf, self.cold_toc.0, self.cold_toc.1, self.cold_toc.2);
        let hash = fast_hash64(&buf);
        push_u64(&mut buf, hash);
        buf.try_into().expect("header is exactly 104 bytes")
    }
}

fn assemble_snapshot(
    chunk_count: u32,
    total_pkgs: u32,
    meta_bytes: &[u8],
    hot_toc_bytes: &[u8],
    cold_toc_bytes: &[u8],
    chunks_payload: &[u8],
) -> Vec<u8> {
    let meta_off = HEADER_LEN as u64;
    let meta_len = meta_bytes.len() as u64;
    let hot_toc_off = meta_off + meta_len;
    let hot_toc_len = hot_toc_bytes.len() as u64;
    let cold_toc_off = hot_toc_off + hot_toc_len;
    let cold_toc_len = cold_toc_bytes.len() as u64;
    let total_file_len = cold_toc_off + cold_toc_len + chunks_payload.len() as u64;
    let hdr = RawHeader {
        magic: *MAGIC,
        version: SNAPSHOT_VERSION,
        chunk_count,
        total_pkgs,
        total_file_len,
        meta: (meta_off, meta_len, fast_hash64(meta_bytes)),
        hot_toc: (hot_toc_off, hot_toc_len, fast_hash64(hot_toc_bytes)),
        cold_toc: (cold_toc_off, cold_toc_len, fast_hash64(cold_toc_bytes)),
    };
    let mut out = Vec::with_capacity(total_file_len as usize);
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(meta_bytes);
    out.extend_from_slice(hot_toc_bytes);
    out.extend_from_slice(cold_toc_bytes);
    out.extend_from_slice(chunks_payload);
    out
}

/// Shared builder for single-chunk crafted snapshots with valid section & chunk checksums.
fn assemble_single_chunk(
    meta: &[u8],
    dir_bytes: &[u8],
    hot_chunk: &[u8],
    cold_chunk: &[u8],
    pkg_count: u32,
) -> Vec<u8> {
    let hot_toc_len = 24 + dir_bytes.len();
    let cold_toc_len = 24usize;
    let hot_off = (HEADER_LEN + meta.len() + hot_toc_len + cold_toc_len) as u64;
    let cold_off = hot_off + hot_chunk.len() as u64;

    let mut hot_toc = Vec::with_capacity(hot_toc_len);
    push_chunk_desc(
        &mut hot_toc,
        hot_off,
        hot_chunk.len() as u32,
        pkg_count,
        fast_hash64(hot_chunk),
    );
    hot_toc.extend_from_slice(dir_bytes);

    let mut cold_toc = Vec::with_capacity(cold_toc_len);
    push_chunk_desc(
        &mut cold_toc,
        cold_off,
        cold_chunk.len() as u32,
        pkg_count,
        fast_hash64(cold_chunk),
    );

    let mut chunks = Vec::with_capacity(hot_chunk.len() + cold_chunk.len());
    chunks.extend_from_slice(hot_chunk);
    chunks.extend_from_slice(cold_chunk);
    assemble_snapshot(1, pkg_count, meta, &hot_toc, &cold_toc, &chunks)
}

struct ParsedSections {
    chunk_count: u32,
    total_pkgs: u32,
    meta: Vec<u8>,
    hot_toc: Vec<u8>,
    cold_toc: Vec<u8>,
    chunks: Vec<u8>,
}

fn parse_valid_sections(bytes: &[u8]) -> ParsedSections {
    assert_eq!(&bytes[0..4], MAGIC);
    let meta_off = read_u64_le(bytes, 24) as usize;
    let meta_len = read_u64_le(bytes, 32) as usize;
    let hot_off = read_u64_le(bytes, 48) as usize;
    let hot_len = read_u64_le(bytes, 56) as usize;
    let cold_off = read_u64_le(bytes, 72) as usize;
    let cold_len = read_u64_le(bytes, 80) as usize;
    ParsedSections {
        chunk_count: read_u32_le(bytes, 8),
        total_pkgs: read_u32_le(bytes, 12),
        meta: bytes[meta_off..meta_off + meta_len].to_vec(),
        hot_toc: bytes[hot_off..hot_off + hot_len].to_vec(),
        cold_toc: bytes[cold_off..cold_off + cold_len].to_vec(),
        chunks: bytes[cold_off + cold_len..].to_vec(),
    }
}

fn encode_hot_record(
    cat: &str,
    pkg: &str,
    ver: &str,
    slot: &str,
    subslot: Option<&str>,
    kw_arch: &str,
    desc: &str,
) -> Vec<u8> {
    let mut b = Vec::new();
    push_str(&mut b, cat);
    push_str(&mut b, pkg);
    push_str(&mut b, ver);
    push_str(&mut b, slot);
    match subslot {
        None => b.push(0),
        Some(sub) => {
            b.push(1);
            push_str(&mut b, sub);
        }
    }
    push_varuint(&mut b, 1);
    b.push(0);
    push_str(&mut b, kw_arch);
    push_str(&mut b, desc);
    b
}

fn encode_cold_record(eapi: &str, iuse_flags: &[&str]) -> Vec<u8> {
    let mut b = Vec::new();
    push_str(&mut b, eapi);
    push_varuint(&mut b, iuse_flags.len() as u64);
    for flag in iuse_flags {
        b.push(0);
        push_str(&mut b, flag);
    }
    for _ in 0..11 {
        push_str(&mut b, "");
    }
    push_varuint(&mut b, 0);
    b.push(0); // ebuild_md5: None
    b
}

fn encode_single_dir(cat: &str, pkg: &str, count: u64) -> Vec<u8> {
    encode_dir(&[(cat, &[(pkg, 0, 0, count)])])
}

type DirEntry<'a> = (&'a str, u64, u64, u64);

fn encode_dir(cats: &[(&str, &[DirEntry<'_>])]) -> Vec<u8> {
    let cpn_count: u32 = cats.iter().map(|(_, pkgs)| pkgs.len() as u32).sum();
    let mut dir = Vec::new();
    push_u32(&mut dir, cpn_count);
    push_varuint(&mut dir, cats.len() as u64);
    for &(cat, pkgs) in cats {
        push_str(&mut dir, cat);
        push_varuint(&mut dir, pkgs.len() as u64);
        for &(pkg, chunk_idx, start, count) in pkgs {
            push_str(&mut dir, pkg);
            push_varuint(&mut dir, chunk_idx);
            push_varuint(&mut dir, start);
            push_varuint(&mut dir, count);
        }
    }
    dir
}

fn make_chunk(offsets: &[u32], records: &[&[u8]]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(offsets.len() * 4 + records.iter().map(|r| r.len()).sum::<usize>());
    for &off in offsets {
        push_u32(&mut out, off);
    }
    for rec in records {
        out.extend_from_slice(rec);
    }
    out
}

// --- Shared test fixture ---

struct FuzzFixture {
    tmp: TempRoot,
    repo: RepoConfig,
    snap_path: PathBuf,
    valid_bytes: Vec<u8>,
}

impl FuzzFixture {
    fn new(tag: &str) -> Self {
        let tmp = TempRoot::new(tag);
        let repo_dir = tmp.0.join("repos/primary");
        tmp.write(
            "repos/primary/metadata/timestamp.chk",
            "Sat, 26 Dec 2026 12:00:00 +0000\n",
        );
        tmp.write(
            "repos/primary/metadata/layout.conf",
            "masters =\nthin-manifests = true\n",
        );
        tmp.write(
            "repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0-r1",
            "EAPI=8\nSLOT=0/3\nKEYWORDS=amd64 ~arm64\nIUSE=+asm debug\n\
             DEPEND=sys-libs/zlib\nDESCRIPTION=Original openssl\n\
             DEFINED_PHASES=compile install\n",
        );
        tmp.write(
            "repos/primary/metadata/md5-cache/app-misc/hello-1.0",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Hello world\n",
        );
        let repo = RepoConfig {
            name: "primary".into(),
            location: repo_dir,
            priority: -1000,
            ..RepoConfig::default()
        };
        assert!(warm_repo_snapshot(&tmp.0, &repo).unwrap());
        let cache_dir = tmp.0.join("var/cache/mortis");
        let snap_path = fs::read_dir(&cache_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("repo-index-") && n.ends_with(".bin"))
            })
            .expect("warmed snapshot exists");
        let valid_bytes = fs::read(&snap_path).unwrap();
        Self {
            tmp,
            repo,
            snap_path,
            valid_bytes,
        }
    }

    fn config(&self) -> PortageConfig {
        PortageConfig {
            config_root: self.tmp.0.clone(),
            root: self.tmp.0.clone(),
            repos: vec![self.repo.clone()],
            ..Default::default()
        }
    }

    fn cache_dir(&self) -> PathBuf {
        self.tmp.0.join("var/cache/mortis")
    }

    fn write_snap(&self, bytes: &[u8]) {
        fs::write(&self.snap_path, bytes).unwrap();
    }

    fn set_cache_dir_readonly(&self, ro: bool) {
        let mode = if ro { 0o555 } else { 0o755 };
        fs::set_permissions(self.cache_dir(), fs::Permissions::from_mode(mode)).unwrap();
    }

    fn sections(&self) -> ParsedSections {
        parse_valid_sections(&self.valid_bytes)
    }

    fn with_unreadable_openssl<T>(&self, f: impl FnOnce() -> T) -> T {
        let p = self
            .repo
            .location
            .join("metadata/md5-cache/dev-libs/openssl-3.4.0-r1");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o644));
        match res {
            Ok(v) => v,
            Err(e) => std::panic::resume_unwind(e),
        }
    }
}

impl Drop for FuzzFixture {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.cache_dir(), fs::Permissions::from_mode(0o755));
    }
}

fn mutate_bytes(rng: &mut SplitMix64, base: &[u8]) -> Vec<u8> {
    const INTERESTING_U8: [u8; 8] = [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, b'/', b'\n'];
    let mut buf = base.to_vec();
    match rng.next_usize(7) {
        0 if !buf.is_empty() => {
            let pos = rng.next_usize(buf.len());
            buf[pos] ^= 1u8 << rng.next_usize(8);
        }
        1 if !buf.is_empty() => {
            for _ in 0..(1 + rng.next_usize(8)) {
                let pos = rng.next_usize(buf.len());
                buf[pos] = if rng.next_usize(2) == 0 {
                    INTERESTING_U8[rng.next_usize(INTERESTING_U8.len())]
                } else {
                    rng.next_u8()
                };
            }
        }
        2 if !buf.is_empty() => buf.truncate(rng.next_usize(buf.len())),
        3 => {
            for _ in 0..(1 + rng.next_usize(32)) {
                buf.push(rng.next_u8());
            }
        }
        4 if buf.len() >= 8 => {
            let pos = rng.next_usize(buf.len() - 8);
            let vals: [u64; 6] = [0, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, u64::MAX];
            let v = vals[rng.next_usize(vals.len())];
            buf[pos..pos + 8].copy_from_slice(&v.to_le_bytes());
        }
        5 if buf.len() >= 4 => {
            let start = rng.next_usize(buf.len());
            let len = 1 + rng.next_usize((buf.len() - start).min(64));
            buf[start..start + len].fill(0);
        }
        _ => {
            if !buf.is_empty() && rng.next_usize(2) == 0 {
                let pos = rng.next_usize(buf.len());
                let len = 1 + rng.next_usize((buf.len() - pos).min(16));
                buf.drain(pos..pos + len);
            } else {
                let pos = rng.next_usize(buf.len() + 1);
                let val = rng.next_u8();
                buf.insert(pos, val);
            }
        }
    }
    buf
}

// --- Part 1: High-throughput deterministic PRNG mutation fuzzing ---

#[test]
fn fuzz_raw_byte_mutations_all_entrypoints() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("fuzz-raw");
    let cfg = fx.config();
    let mut rng = SplitMix64::new(0x51a9_5070_0000_0001);
    let target_cpn: Cpn = "dev-libs/openssl".parse().unwrap();
    let cpns: HashSet<Cpn> = [target_cpn.clone()].into_iter().collect();

    let t0 = Instant::now();
    let base = fx.sections();
    let cold_toc_off = HEADER_LEN + base.meta.len() + base.hot_toc.len();
    let first_cold_chunk_off = read_u64_le(&base.cold_toc, 0) as usize;

    let mut rejected_summary = 0usize;
    for iter in 0..3_000usize {
        let mutated = mutate_bytes(&mut rng, &fx.valid_bytes);
        if mutated == fx.valid_bytes {
            continue;
        }
        let only_cold_in_place = mutated.len() == fx.valid_bytes.len()
            && mutated[..cold_toc_off] == fx.valid_bytes[..cold_toc_off]
            && mutated[cold_toc_off + base.cold_toc.len()..first_cold_chunk_off]
                == fx.valid_bytes[cold_toc_off + base.cold_toc.len()..first_cold_chunk_off];
        fx.write_snap(&mutated);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            load_repos_cached_summary(&cfg)
        }));
        match res {
            Ok(None) => rejected_summary += 1,
            Ok(Some(_)) if only_cold_in_place => {}
            Ok(Some(_)) => panic!("raw mutation #{iter} outside cold region accepted"),
            Err(_) => panic!("PANIC on raw mutation #{iter}"),
        }
    }
    assert!(rejected_summary > 2_000);

    for iter in 0..1_000usize {
        let mutated = mutate_bytes(&mut rng, &fx.valid_bytes);
        if mutated == fx.valid_bytes {
            continue;
        }
        fx.set_cache_dir_readonly(false);
        fx.write_snap(&mutated);
        fx.set_cache_dir_readonly(true);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match iter % 4 {
            0 => {
                let loaded = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
                assert!(
                    !loaded.warnings.is_empty(),
                    "full load accepted raw mutation #{iter}"
                );
            }
            1 => {
                let _ = load_repos_summary(&cfg).unwrap();
            }
            2 => {
                let _ = load_repos_for_query(&cfg, Some(&target_cpn), None).unwrap();
            }
            _ => {
                let _ = load_repos_for_cpns(&cfg, &cpns).unwrap();
            }
        }));
        assert!(res.is_ok(), "PANIC on raw mutation #{iter}");
    }
    fx.set_cache_dir_readonly(false);
    eprintln!(
        "[fuzz] raw_byte_mutations: 4000 mutations (0 panics, {rejected_summary} summary rejects) in {:?}",
        t0.elapsed()
    );
}

#[test]
fn fuzz_checksum_preserving_section_mutations() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("fuzz-cksum");
    let cfg = fx.config();
    let base = fx.sections();
    let mut rng = SplitMix64::new(0x51a9_5070_0000_0002);
    let target_cpn: Cpn = "dev-libs/openssl".parse().unwrap();
    let cpns: HashSet<Cpn> = [target_cpn.clone()].into_iter().collect();

    let t0 = Instant::now();
    for iter in 0..2_000usize {
        let snap = match iter % 4 {
            0 => {
                let meta = mutate_bytes(&mut rng, &base.meta);
                assemble_snapshot(
                    base.chunk_count,
                    base.total_pkgs,
                    &meta,
                    &base.hot_toc,
                    &base.cold_toc,
                    &base.chunks,
                )
            }
            1 => {
                let desc_end = (base.chunk_count as usize) * 24;
                let mut hot_toc = base.hot_toc.clone();
                if hot_toc.len() > desc_end {
                    let tail = mutate_bytes(&mut rng, &hot_toc[desc_end..]);
                    hot_toc.truncate(desc_end);
                    hot_toc.extend_from_slice(&tail);
                }
                assemble_snapshot(
                    base.chunk_count,
                    base.total_pkgs,
                    &base.meta,
                    &hot_toc,
                    &base.cold_toc,
                    &base.chunks,
                )
            }
            2 => {
                let cold_toc = mutate_bytes(&mut rng, &base.cold_toc);
                assemble_snapshot(
                    base.chunk_count,
                    base.total_pkgs,
                    &base.meta,
                    &base.hot_toc,
                    &cold_toc,
                    &base.chunks,
                )
            }
            _ => {
                let mut hot_toc = base.hot_toc.clone();
                let mut cold_toc = base.cold_toc.clone();
                let mut chunks = base.chunks.clone();
                let chunk_count = base.chunk_count as usize;
                let base_chunk_off =
                    (HEADER_LEN + base.meta.len() + hot_toc.len() + cold_toc.len()) as u64;
                if !chunks.is_empty() {
                    let pos = rng.next_usize(chunks.len());
                    chunks[pos] ^= 1u8 << rng.next_usize(8);
                    for i in 0..chunk_count {
                        let d_off = i * 24;
                        for toc in [&mut hot_toc, &mut cold_toc] {
                            let abs = read_u64_le(toc, d_off);
                            let len = read_u32_le(toc, d_off + 8) as usize;
                            if let Some(rel) = abs.checked_sub(base_chunk_off)
                                && let Some(slice) = chunks.get(rel as usize..rel as usize + len)
                            {
                                let h = fast_hash64(slice);
                                toc[d_off + 16..d_off + 24].copy_from_slice(&h.to_le_bytes());
                            }
                        }
                    }
                }
                assemble_snapshot(
                    base.chunk_count,
                    base.total_pkgs,
                    &base.meta,
                    &hot_toc,
                    &cold_toc,
                    &chunks,
                )
            }
        };

        fx.set_cache_dir_readonly(false);
        fx.write_snap(&snap);
        fx.set_cache_dir_readonly(true);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = load_repos_cached_summary(&cfg);
            match iter % 4 {
                0 => {
                    let _ = load_repos(&cfg).unwrap();
                }
                1 => {
                    let _ = load_repos_summary(&cfg).unwrap();
                }
                2 => {
                    let _ = load_repos_for_query(&cfg, Some(&target_cpn), None).unwrap();
                }
                _ => {
                    let _ = load_repos_for_cpns(&cfg, &cpns).unwrap();
                }
            }
        }));
        assert!(
            res.is_ok(),
            "PANIC on checksum-preserving mutation #{iter} (bucket={})",
            iter % 4
        );
    }
    fx.set_cache_dir_readonly(false);
    eprintln!(
        "[fuzz] checksum_preserving_mutations: 2000 mutations (0 panics) in {:?}",
        t0.elapsed()
    );
}

// --- Part 2: Header overflow, wraparound, varuint & UTF-8 boundaries ---

#[test]
fn probe_header_integer_overflow_wraparound_and_bad_headers() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("hdr-overflow");
    let cfg = fx.config();
    let base = fx.sections();
    let meta_len = base.meta.len() as u64;
    let meta_end = 104 + meta_len;
    let file_len = fx.valid_bytes.len() as u64;
    let pad = vec![0u8; fx.valid_bytes.len() - HEADER_LEN];
    let empty_h = fast_hash64(b"");
    let tpl = RawHeader {
        magic: *MAGIC,
        version: SNAPSHOT_VERSION,
        chunk_count: 1,
        total_pkgs: 1,
        total_file_len: file_len,
        meta: (104, meta_len, fast_hash64(&base.meta)),
        hot_toc: (meta_end, 0, empty_h),
        cold_toc: (meta_end, 0, empty_h),
    };

    let bad_headers = [
        RawHeader {
            magic: *b"NOPE",
            ..tpl
        },
        RawHeader { version: 0, ..tpl },
        RawHeader {
            version: u32::MAX,
            ..tpl
        },
        RawHeader {
            meta: (104, u64::MAX - 50, 0),
            hot_toc: (54, 0, 0),
            cold_toc: (54, 0, 0),
            ..tpl
        },
        RawHeader {
            hot_toc: (meta_end, u64::MAX - 10, 0),
            cold_toc: (0, 0, 0),
            ..tpl
        },
        RawHeader {
            cold_toc: (meta_end, u64::MAX - 10, 0),
            ..tpl
        },
        RawHeader {
            chunk_count: 65,
            total_pkgs: 65,
            ..tpl
        },
        RawHeader {
            chunk_count: u32::MAX,
            total_pkgs: u32::MAX,
            ..tpl
        },
        RawHeader {
            chunk_count: 0,
            total_pkgs: 1,
            ..tpl
        },
        RawHeader {
            chunk_count: 1,
            total_pkgs: 0,
            ..tpl
        },
        RawHeader {
            total_file_len: MAX_SNAPSHOT_BYTES + 1,
            ..tpl
        },
    ];

    for (idx, hdr) in bad_headers.iter().enumerate() {
        let mut blob = Vec::with_capacity(fx.valid_bytes.len());
        blob.extend_from_slice(&hdr.encode());
        blob.extend_from_slice(&pad);
        fx.write_snap(&blob);
        assert_eq!(load_repos_cached_summary(&cfg), None, "bad header #{idx}");
    }

    // ChunkDesc offset + len u64 wraparound inside Hot TOC.
    let mut bad_hot_toc = Vec::new();
    push_chunk_desc(&mut bad_hot_toc, u64::MAX - 4, 16, 1, 0);
    push_u32(&mut bad_hot_toc, 1);
    push_varuint(&mut bad_hot_toc, 0);
    let blob = assemble_snapshot(1, 1, &base.meta, &bad_hot_toc, &[0u8; 24], &[0u8; 64]);
    fx.write_snap(&blob);
    assert_eq!(load_repos_cached_summary(&cfg), None);
}

#[test]
fn probe_varuint_extremes_and_utf8_boundaries() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("varuint-utf8");
    let cfg = fx.config();
    let base = fx.sections();
    let fp_prefix = &base.meta[..base.meta.len() - 1];

    let bad_varuints: &[&[u8]] = &[
        &[0x80],                                                       // truncated 2-byte
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],       // truncated 9-byte
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01], // u64::MAX
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02], // > u64::MAX
        &[0x80; 11],                                                   // 11-byte overflow
        &[0x01, 0x03, 0xed, 0xa0, 0x80],                               // invalid UTF-8 surrogate
        &[0x01, 0x02, 0xc0, 0xaf],                                     // overlong UTF-8
        &[0x01, 0x01, 0xff],                                           // invalid 0xff byte
        &[0x80, 0x00],                                                 // non-canonical overlong 0
        &[0x81, 0x00],                                                 // non-canonical overlong 1
    ];
    let mut empty_hot_toc = Vec::new();
    push_u32(&mut empty_hot_toc, 0);
    push_varuint(&mut empty_hot_toc, 0);

    for (idx, suffix) in bad_varuints.iter().enumerate() {
        let mut meta = fp_prefix.to_vec();
        meta.extend_from_slice(suffix);
        let blob = assemble_snapshot(0, 0, &meta, &empty_hot_toc, &[], &[]);
        fx.write_snap(&blob);
        assert_eq!(
            load_repos_cached_summary(&cfg),
            None,
            "bad varuint/UTF-8 meta #{idx} must be rejected"
        );
    }
}

// --- Part 3: Isolated RLIMIT_AS subprocess OOM & adversarial regressions ---

fn run_oom_child(case: &str, root: &Path) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "oom_child_runner", "--nocapture"])
        .env(CHILD_CASE_ENV, case)
        .env(CHILD_ROOT_ENV, root)
        .output()
        .expect("spawn oom child")
}

fn assert_child_ok(case: &str, out: &std::process::Output) {
    assert!(
        out.status.success(),
        "OOM/crash in case={case:?}: code={:?}, signal={:?}, stderr={}",
        out.status.code(),
        out.status.signal(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[allow(unsafe_code)]
fn apply_rlimit_as(limit_bytes: u64) {
    let rlim = libc::rlimit {
        rlim_cur: limit_bytes,
        rlim_max: limit_bytes,
    };
    // SAFETY: `rlim` is a valid initialized `libc::rlimit` struct for `RLIMIT_AS`.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_AS, &rlim) };
    assert_eq!(rc, 0, "setrlimit(RLIMIT_AS) failed");
}

#[test]
fn oom_child_runner() {
    let Some(case) = std::env::var_os(CHILD_CASE_ENV) else {
        return;
    };
    let case = case.to_string_lossy();
    let root = PathBuf::from(std::env::var_os(CHILD_ROOT_ENV).unwrap());
    let cfg = PortageConfig {
        config_root: root.clone(),
        root: root.clone(),
        repos: vec![RepoConfig {
            name: "primary".into(),
            location: root.join("repos/primary"),
            priority: -1000,
            ..RepoConfig::default()
        }],
        ..Default::default()
    };

    apply_rlimit_as(CHILD_RLIMIT_BYTES);

    match case.as_ref() {
        "control_valid" => {
            let idx = load_repos_cached_summary(&cfg).expect("valid snapshot hits under 512 MiB");
            assert_eq!(idx.len(), 2);
        }
        "cached_summary" => assert_eq!(load_repos_cached_summary(&cfg), None),
        "full_load" => assert_eq!(load_repos(&cfg).unwrap().len(), 2),
        "query_openssl" => {
            let cpn: Cpn = "dev-libs/openssl".parse().unwrap();
            assert_eq!(
                load_repos_for_query(&cfg, Some(&cpn), None)
                    .unwrap()
                    .index
                    .len(),
                1
            );
        }
        "cpns_openssl" => {
            let cpns: HashSet<Cpn> = ["dev-libs/openssl".parse().unwrap()].into_iter().collect();
            assert_eq!(load_repos_for_cpns(&cfg, &cpns).unwrap().len(), 1);
        }
        "query_bare_boom" => {
            assert!(
                load_repos_for_query(&cfg, None, Some("boom"))
                    .unwrap()
                    .index
                    .is_empty()
            );
        }
        other => panic!("unknown child case: {other}"),
    }
}

#[test]
fn probe_rlimit_control_valid_snapshot_passes() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("oom-control");
    assert_child_ok("control_valid", &run_oom_child("control_valid", &fx.tmp.0));
}

#[test]
fn regression_bug1_oom_tiny_file_huge_pkg_count_query_and_cpns() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("bug1-oom-tiny");
    let dir = encode_single_dir("dev-libs", "openssl", u64::from(u32::MAX));
    let blob = assemble_single_chunk(&fx.sections().meta, &dir, &[], &[], u32::MAX);
    assert!(blob.len() < 1024);
    fx.write_snap(&blob);
    fx.set_cache_dir_readonly(true);
    assert_child_ok("bug1_query", &run_oom_child("query_openssl", &fx.tmp.0));
    assert_child_ok("bug1_cpns", &run_oom_child("cpns_openssl", &fx.tmp.0));
}

#[test]
fn regression_bug2_oom_quadratic_cat_clone_hot_toc() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("bug2-cat-bomb");
    let n_pkgs: u32 = 4_000;
    let big_cat = "a".repeat(256 * 1024);
    let mut dir = Vec::new();
    push_u32(&mut dir, n_pkgs);
    push_varuint(&mut dir, 1);
    push_str(&mut dir, &big_cat);
    push_varuint(&mut dir, u64::from(n_pkgs));
    for i in 0..n_pkgs {
        push_str(&mut dir, &format!("p{i:04}"));
        push_varuint(&mut dir, 0);
        push_varuint(&mut dir, u64::from(i));
        push_varuint(&mut dir, 1);
    }
    let blob = assemble_single_chunk(&fx.sections().meta, &dir, &[], &[], n_pkgs);
    assert!(blob.len() < 512 * 1024);
    fx.write_snap(&blob);
    fx.set_cache_dir_readonly(true);
    assert_child_ok("bug2_cat_bomb", &run_oom_child("query_openssl", &fx.tmp.0));
}

#[test]
fn regression_bug3a_oom_chunk_vec_with_capacity_prealloc() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("bug3a-chunk-prealloc");
    let pkg_count: u32 = 1_000_000;
    let hot_chunk = vec![0u8; (pkg_count as usize) * 4];
    let mut dir = Vec::new();
    push_u32(&mut dir, 1);
    push_varuint(&mut dir, 0);
    let blob = assemble_single_chunk(&fx.sections().meta, &dir, &hot_chunk, &hot_chunk, pkg_count);
    fx.write_snap(&blob);
    fx.set_cache_dir_readonly(true);
    assert_child_ok("bug3a_summary", &run_oom_child("cached_summary", &fx.tmp.0));
    assert_child_ok("bug3a_full", &run_oom_child("full_load", &fx.tmp.0));
}

#[test]
fn regression_bug3b_oom_hot_toc_cpn_count_prealloc() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("bug3b-toc-prealloc");
    let cpn_count: u32 = 8_000_000;
    let mut dir = Vec::with_capacity(4 + cpn_count as usize + 1);
    push_u32(&mut dir, cpn_count);
    dir.resize(4 + cpn_count as usize + 1, 0);
    let blob = assemble_single_chunk(&fx.sections().meta, &dir, &[], &[], cpn_count);
    fx.write_snap(&blob);
    fx.set_cache_dir_readonly(true);
    assert_child_ok("bug3b_toc", &run_oom_child("query_openssl", &fx.tmp.0));
}

#[test]
fn regression_bug3c_oom_read_vec_keywords_prealloc_and_valid_tag_flood() {
    if is_effective_root() {
        return;
    }
    for (tag_name, fill_byte) in [("invalid_ff", 0xffu8), ("valid_all_stable", 0x03u8)] {
        let fx = FuzzFixture::new(&format!("bug3c-{tag_name}"));
        let kw_count: u64 = 20_000_000;
        let mut rec = Vec::with_capacity(kw_count as usize + 64);
        for s in ["app-misc", "hello", "1.0", "0"] {
            push_str(&mut rec, s);
        }
        rec.push(0);
        push_varuint(&mut rec, kw_count);
        rec.resize(rec.len() + kw_count as usize, fill_byte);
        push_str(&mut rec, "");
        let hot_chunk = make_chunk(&[0], &[&rec]);
        let cold_chunk = make_chunk(&[0], &[&encode_cold_record("8", &[])]);
        let dir = encode_single_dir("app-misc", "hello", 1);
        let blob = assemble_single_chunk(&fx.sections().meta, &dir, &hot_chunk, &cold_chunk, 1);
        fx.write_snap(&blob);
        fx.set_cache_dir_readonly(true);
        assert_child_ok(tag_name, &run_oom_child("cached_summary", &fx.tmp.0));
    }
}

#[test]
fn regression_bug4a_overlapping_mismatched_and_non_monotonic_rejected() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("bug4a-overlap-mismatch");
    let cfg = fx.config();
    let base = fx.sections();
    let openssl: Cpn = "dev-libs/openssl".parse().unwrap();
    let h_rec = encode_hot_record("app-misc", "hello", "1.0", "0", None, "amd64", "POISONED");
    let c_rec = encode_cold_record("8", &[]);

    // 1. Overlapping CPN dir entries both pointing to idx=0.
    let dir_overlap = encode_dir(&[
        ("app-misc", &[("hello", 0, 0, 1)]),
        ("dev-libs", &[("openssl", 0, 0, 1)]),
    ]);
    let blob1 = assemble_single_chunk(
        &base.meta,
        &dir_overlap,
        &make_chunk(&[0, h_rec.len() as u32], &[&h_rec]),
        &make_chunk(&[0, c_rec.len() as u32], &[&c_rec]),
        2,
    );
    fx.write_snap(&blob1);
    fx.set_cache_dir_readonly(true);
    let q = load_repos_for_query(&cfg, Some(&openssl), None).unwrap();
    assert_eq!(q.index.packages[0].cpn, openssl);
    assert_eq!(q.index.packages[0].description, "Original openssl");

    // 2. Non-overlapping dir claims `dev-libs/openssl` at idx=0, but record encodes `app-misc/hello`.
    let blob2 = assemble_single_chunk(
        &base.meta,
        &encode_single_dir("dev-libs", "openssl", 1),
        &make_chunk(&[0], &[&h_rec]),
        &make_chunk(&[0], &[&c_rec]),
        1,
    );
    fx.set_cache_dir_readonly(false);
    fx.write_snap(&blob2);
    fx.set_cache_dir_readonly(true);
    let q2 = load_repos_for_query(&cfg, Some(&openssl), None).unwrap();
    assert_eq!(q2.index.packages[0].description, "Original openssl");
    let cpns_set: HashSet<Cpn> = [openssl.clone()].into_iter().collect();
    assert_eq!(
        load_repos_for_cpns(&cfg, &cpns_set).unwrap().packages[0].description,
        "Original openssl"
    );

    // 3. Non-overlapping sequential dir + non-monotonic aliased chunk offsets `[0, len, 0]`.
    let h_boom = encode_hot_record("cat-00", "boom", "1.0", "0", None, "amd64", "AAAA");
    let h_pad = encode_hot_record("cat-01", "pad", "1.0", "0", None, "amd64", "BBBB");
    let dir3 = encode_dir(&[
        ("cat-00", &[("boom", 0, 0, 1)]),
        ("cat-01", &[("pad", 0, 1, 1)]),
        ("cat-02", &[("boom", 0, 2, 1)]),
    ]);
    let blob3 = assemble_single_chunk(
        &base.meta,
        &dir3,
        &make_chunk(&[0, h_boom.len() as u32, 0], &[&h_boom, &h_pad, &h_pad]),
        &make_chunk(&[0, c_rec.len() as u32, 0], &[&c_rec, &c_rec, &c_rec]),
        3,
    );
    fx.set_cache_dir_readonly(false);
    fx.write_snap(&blob3);
    fx.set_cache_dir_readonly(true);
    assert!(
        load_repos_for_query(&cfg, None, Some("boom"))
            .unwrap()
            .index
            .is_empty()
    );
}

#[test]
fn regression_bug4b_overlapping_cpn_dir_amplification_bomb() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("bug4b-overlap-bomb");
    let n: u32 = 1_500;
    let h_rec = encode_hot_record(
        "app-misc",
        "boom",
        "1.0",
        "0",
        None,
        "amd64",
        &"X".repeat(512 * 1024),
    );
    let c_rec = encode_cold_record("8", &[]);
    let mut h_offs = vec![h_rec.len() as u32; n as usize];
    h_offs[0] = 0;
    let mut c_offs = vec![c_rec.len() as u32; n as usize];
    c_offs[0] = 0;

    let mut dir = Vec::new();
    push_u32(&mut dir, n);
    push_varuint(&mut dir, u64::from(n));
    for i in 0..n {
        push_str(&mut dir, &format!("cat-{i:04}"));
        push_varuint(&mut dir, 1);
        push_str(&mut dir, "boom");
        push_varuint(&mut dir, 0);
        push_varuint(&mut dir, 0);
        push_varuint(&mut dir, 1);
    }
    let blob = assemble_single_chunk(
        &fx.sections().meta,
        &dir,
        &make_chunk(&h_offs, &[&h_rec]),
        &make_chunk(&c_offs, &[&c_rec]),
        n,
    );
    assert!(blob.len() < 700 * 1024);
    fx.write_snap(&blob);
    fx.set_cache_dir_readonly(true);
    assert_child_ok(
        "bug4b_overlap_bomb",
        &run_oom_child("query_bare_boom", &fx.tmp.0),
    );
}

#[test]
fn regression_bug5_unvalidated_pms_identifiers_rejected() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("bug5-pms-ident");
    let cfg = fx.config();
    let base = fx.sections();
    let long_ver = format!("{}1", "1.".repeat(200));
    let ok_cold = make_chunk(&[0], &[&encode_cold_record("8", &[])]);

    let bad_hot_cases = [
        ("/etc", "../../passwd", "1.0", "", Some("../bad"), "amd64"),
        ("app-misc", "pkg-1.0", "1.0", "0", None, "amd64"),
        ("app-misc", "hello", &long_ver, "0", None, "amd64"),
        ("app-misc", "hello", "1.0", "0", Some("../bad"), "amd64"),
        ("app-misc", "hello", "1.0", "0", None, "../amd64"),
    ];
    for (idx, &(cat, pkg, ver, slot, sub, kw)) in bad_hot_cases.iter().enumerate() {
        let hot = make_chunk(
            &[0],
            &[&encode_hot_record(cat, pkg, ver, slot, sub, kw, "x")],
        );
        let blob = assemble_single_chunk(
            &base.meta,
            &encode_single_dir(cat, pkg, 1),
            &hot,
            &ok_cold,
            1,
        );
        fx.write_snap(&blob);
        assert_eq!(load_repos_cached_summary(&cfg), None, "bad PMS case #{idx}");
    }

    let ok_hot = make_chunk(
        &[0],
        &[&encode_hot_record(
            "app-misc", "hello", "1.0", "0", None, "amd64", "ok",
        )],
    );
    let bad_cold = make_chunk(&[0], &[&encode_cold_record("8", &["../bad_flag"])]);
    let blob = assemble_single_chunk(
        &base.meta,
        &encode_single_dir("app-misc", "hello", 1),
        &ok_hot,
        &bad_cold,
        1,
    );
    fx.write_snap(&blob);
    fx.set_cache_dir_readonly(true);
    assert!(
        !fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap())
            .warnings
            .is_empty()
    );
}

#[test]
fn regression_bug6_corrupt_cold_toc_and_zero_len_query_miss_rejected() {
    if is_effective_root() {
        return;
    }
    let fx = FuzzFixture::new("bug6-header-gaps");
    let cfg = fx.config();
    let base = fx.sections();

    // 6a: 0-chunk snapshot with 4 KiB garbage cold_toc must be rejected.
    let mut hot_toc = Vec::new();
    push_u32(&mut hot_toc, 0);
    push_varuint(&mut hot_toc, 0);
    let blob_a = assemble_snapshot(0, 0, &base.meta, &hot_toc, &vec![0xaa; 4096], &[]);
    fx.write_snap(&blob_a);
    assert_eq!(load_repos_cached_summary(&cfg), None);

    // 6b: 0-byte-chunk snapshot claiming 1,000,000 pkgs must fall back on query miss.
    let dir = encode_single_dir("dev-libs", "openssl", 1_000_000);
    let blob_b = assemble_single_chunk(&base.meta, &dir, &[], &[], 1_000_000);
    fx.write_snap(&blob_b);
    fx.set_cache_dir_readonly(true);
    let missing: Cpn = "app-misc/does-not-exist".parse().unwrap();
    let miss_res =
        fx.with_unreadable_openssl(|| load_repos_for_query(&cfg, Some(&missing), None).unwrap());
    assert!(!miss_res.index.warnings.is_empty());
}
