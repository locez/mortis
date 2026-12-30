//! Deterministic PRNG byte-mutation, structural checksum-repaired fuzzing,
//! and crafted adversarial boundary stress probes for `mortis_merge::archive`
//! (`mod.rs`, `tar.rs`, `pax.rs`).

use std::fs::{self, Permissions};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use bzip2::Compression as BzLevel;
use bzip2::write::BzEncoder;
use flate2::Compression as GzLevel;
use flate2::write::GzEncoder;
use mortis_merge::MergeError;
use mortis_merge::archive::{
    Compression, decompress_reader, extract_binpkg, extract_tar_to_dir, extract_tar_with_xattrs,
    probe_compression,
};
use mortis_store::digest::HashAlgo;

const TAR_BLOCK: usize = 512;

// ---------------------------------------------------------------------------
// Shared deterministic PRNG, temp-dir guard, tar/gpkg/codec builders
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

const INTERESTING_BYTES: &[u8] = &[
    0x00, 0x01, 0x09, 0x0a, 0x0d, 0x1f, 0x20, 0x2b, 0x2d, 0x2e, 0x2f, 0x30, 0x37, 0x38, 0x39, 0x3d,
    0x4b, 0x4c, 0x53, 0x67, 0x78, 0x7f, 0x80, 0x81, 0xbf, 0xc0, 0xc2, 0xc3, 0xfe, 0xff,
];

fn mutate_bytes(rng: &mut Rng, src: &[u8], max_len: usize) -> Vec<u8> {
    let mut out = src.to_vec();
    let ops = 1 + rng.usize(6);
    for _ in 0..ops {
        if out.is_empty() {
            let n = 1 + rng.usize(64);
            for _ in 0..n {
                out.push(rng.byte());
            }
            continue;
        }
        match rng.usize(7) {
            0 => {
                // Single bit flip
                let idx = rng.usize(out.len());
                out[idx] ^= 1u8 << rng.usize(8);
            }
            1 => {
                // Interesting boundary byte overwrite
                let idx = rng.usize(out.len());
                out[idx] = INTERESTING_BYTES[rng.usize(INTERESTING_BYTES.len())];
            }
            2 => {
                // Random byte splice overwrite (1..16 bytes)
                let idx = rng.usize(out.len());
                let span = (1 + rng.usize(16)).min(out.len() - idx);
                for b in &mut out[idx..idx + span] {
                    *b = rng.byte();
                }
            }
            3 => {
                // Truncate
                let cut = rng.usize(out.len());
                out.truncate(cut);
            }
            4 => {
                // Delete slice
                let start = rng.usize(out.len());
                let del = (1 + rng.usize(64)).min(out.len() - start);
                out.drain(start..start + del);
            }
            5 => {
                // Duplicate / insert slice
                if out.len() < max_len {
                    let start = rng.usize(out.len());
                    let take = (1 + rng.usize(64)).min(out.len() - start);
                    let chunk = out[start..start + take].to_vec();
                    let pos = rng.usize(out.len() + 1);
                    let room = max_len.saturating_sub(out.len());
                    out.splice(pos..pos, chunk.into_iter().take(room));
                }
            }
            _ => {
                // Overwrite 4 or 8 bytes with extreme integer pattern
                let idx = rng.usize(out.len());
                let vals: &[&[u8]] = &[
                    &u64::MAX.to_be_bytes(),
                    &i64::MIN.to_be_bytes(),
                    &i64::MAX.to_be_bytes(),
                    b"77777777777\0",
                    b"00000000000\0",
                    b"\x80\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff",
                    b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
                    b"../",
                ];
                let pat = vals[rng.usize(vals.len())];
                let n = pat.len().min(out.len() - idx);
                out[idx..idx + n].copy_from_slice(&pat[..n]);
            }
        }
    }
    out
}

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-archfuzz-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn fresh_subdir(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        if p.exists() {
            make_tree_writable(&p);
            let _ = fs::remove_dir_all(&p);
        }
        p
    }
}

fn make_tree_writable(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        if let Ok(m) = fs::symlink_metadata(&p)
            && m.file_type().is_dir()
        {
            let _ = fs::set_permissions(&p, Permissions::from_mode(0o755));
            if let Ok(rd) = fs::read_dir(&p) {
                for e in rd.flatten() {
                    stack.push(e.path());
                }
            }
        }
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        make_tree_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn finalize_hdr(h: &mut [u8; TAR_BLOCK]) {
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

fn repair_tar_block_checksum(blk: &mut [u8; TAR_BLOCK]) {
    if !blk.iter().all(|&b| b == 0) {
        finalize_hdr(blk);
    }
}

#[derive(Default)]
struct TarBuilder(Vec<u8>);

impl TarBuilder {
    fn hdr(
        name: &[u8],
        typeflag: u8,
        linkname: &[u8],
        mode: u32,
        size: u64,
        mtime: u64,
    ) -> [u8; TAR_BLOCK] {
        let mut h = [0u8; TAR_BLOCK];
        let n = name.len().min(100);
        h[..n].copy_from_slice(&name[..n]);
        h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[136..148].copy_from_slice(format!("{mtime:011o}\0").as_bytes());
        h[156] = typeflag;
        let ln = linkname.len().min(100);
        h[157..157 + ln].copy_from_slice(&linkname[..ln]);
        h[257..265].copy_from_slice(b"ustar\x0000");
        finalize_hdr(&mut h);
        h
    }

    fn push_raw_hdr(&mut self, h: [u8; TAR_BLOCK], data: &[u8]) {
        self.0.extend_from_slice(&h);
        self.0.extend_from_slice(data);
        let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
        self.0.resize(self.0.len() + pad, 0);
    }

    fn entry(
        &mut self,
        name: &str,
        typeflag: u8,
        linkname: &str,
        mode: u32,
        mtime: u64,
        data: &[u8],
    ) {
        let h = Self::hdr(
            name.as_bytes(),
            typeflag,
            linkname.as_bytes(),
            mode,
            data.len() as u64,
            mtime,
        );
        self.push_raw_hdr(h, data);
    }

    fn pax_raw(&mut self, typeflag: u8, payload: &[u8]) {
        let h = Self::hdr(
            b"PaxHeaders/0",
            typeflag,
            b"",
            0o644,
            payload.len() as u64,
            0,
        );
        self.push_raw_hdr(h, payload);
    }

    fn pax(&mut self, typeflag: u8, records: &[(&str, &[u8])]) {
        let mut payload = Vec::new();
        for &(k, v) in records {
            let body_len = k.len() + 1 + v.len() + 1;
            let mut total = body_len + 2;
            while format!("{total} ").len() + body_len != total {
                total = format!("{total} ").len() + body_len;
            }
            payload.extend_from_slice(format!("{total} {k}=").as_bytes());
            payload.extend_from_slice(v);
            payload.push(b'\n');
        }
        self.pax_raw(typeflag, &payload);
    }

    fn gnu_long(&mut self, typeflag: u8, payload: &[u8]) {
        let mut h = Self::hdr(
            b"././@LongLink",
            typeflag,
            b"",
            0o644,
            payload.len() as u64,
            0,
        );
        h[257..265].copy_from_slice(b"ustar  \0");
        finalize_hdr(&mut h);
        self.push_raw_hdr(h, payload);
    }

    fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        self.0
    }
}

fn encode_gz(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), GzLevel::fast());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn encode_bz2(raw: &[u8]) -> Vec<u8> {
    let mut enc = BzEncoder::new(Vec::new(), BzLevel::fast());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn encode_xz(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc =
        lzma_rust2::XzWriter::new(&mut out, lzma_rust2::XzOptions::with_preset(1)).unwrap();
    enc.write_all(raw).unwrap();
    enc.finish().unwrap();
    out
}

fn encode_zst(raw: &[u8]) -> Vec<u8> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    enc.include_checksum(true).unwrap();
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn encode_codec(comp: Compression, raw: &[u8]) -> Vec<u8> {
    match comp {
        Compression::None => raw.to_vec(),
        Compression::Gzip => encode_gz(raw),
        Compression::Bzip2 => encode_bz2(raw),
        Compression::Xz => encode_xz(raw),
        Compression::Zstd => encode_zst(raw),
        Compression::Lz4 | Compression::Lzip | Compression::Lzop => {
            unreachable!("unsupported codec is never encoded in fuzz harness")
        }
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn build_gpkg_bytes(
    pf: &str,
    meta_name: &str,
    meta_bytes: &[u8],
    img_name: &str,
    img_bytes: &[u8],
    clearsign: bool,
) -> Vec<u8> {
    let mut manifest = String::new();
    let mut outer = TarBuilder::default();
    for (name, data) in [
        ("gpkg-1", &b""[..]),
        (meta_name, meta_bytes),
        (img_name, img_bytes),
    ] {
        let b2 = HashAlgo::Blake2b.hex_digest(data);
        let s512 = HashAlgo::Sha512.hex_digest(data);
        manifest.push_str(&format!(
            "DATA {name} {} BLAKE2B {b2} SHA512 {s512}\n",
            data.len()
        ));
        outer.entry(
            &format!("{pf}/{name}"),
            b'0',
            "",
            0o644,
            1_700_000_000,
            data,
        );
    }
    let manifest_payload = if clearsign {
        format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{manifest}-----BEGIN PGP SIGNATURE-----\nfake-sig\n-----END PGP SIGNATURE-----\n"
        )
    } else {
        manifest
    };
    outer.entry(
        &format!("{pf}/Manifest"),
        b'0',
        "",
        0o644,
        1_700_000_000,
        manifest_payload.as_bytes(),
    );
    outer.finish()
}

fn seed_tar_corpus() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();

    // 1. Minimal ustar file + dir + symlink + hardlink + fifo
    let mut t1 = TarBuilder::default();
    t1.entry("d/", b'5', "", 0o755, 1_700_000_000, b"");
    t1.entry("d/f", b'0', "", 0o644, 1_700_000_000, b"hello");
    t1.entry("d/l", b'2', "f", 0o777, 1_700_000_000, b"");
    t1.entry("d/h", b'1', "d/f", 0o644, 1_700_000_000, b"");
    t1.entry("d/p", b'6', "", 0o600, 1_700_000_000, b"");
    seeds.push(t1.finish());

    // 2. PAX global + per-file + xattrs + mtime
    let mut t2 = TarBuilder::default();
    t2.pax(
        b'g',
        &[
            ("uname", b"root"),
            ("gname", b"wheel"),
            ("SCHILY.xattr.user.g", b"gv"),
        ],
    );
    t2.pax(
        b'x',
        &[
            ("path", b"pax/file.txt"),
            ("mtime", b"1700000000.123456789"),
            ("uid", b"1000"),
            ("gid", b"1000"),
            ("size", b"4"),
            ("SCHILY.xattr.user.x", b"xv"),
        ],
    );
    t2.entry("placeholder", b'0', "", 0o644, 0, b"test");
    seeds.push(t2.finish());

    // 3. GNU longname + longlink + base-256 uid/gid/mtime
    let mut t3 = TarBuilder::default();
    t3.gnu_long(b'L', b"gnu/long/path/target.txt\0");
    t3.entry("short", b'0', "", 0o644, 1_700_000_000, b"abc");
    t3.gnu_long(b'K', b"target.txt\0");
    let mut h_b256 = TarBuilder::hdr(b"gnu/long/path/sym", b'2', b"s", 0o777, 0, 0);
    h_b256[108..116].copy_from_slice(&[0x80, 0, 0, 0, 0x01, 0x02, 0x03, 0x04]);
    h_b256[116..124].copy_from_slice(&[0x80, 0, 0, 0, 0x05, 0x06, 0x07, 0x08]);
    h_b256[136..148].fill(0xff);
    finalize_hdr(&mut h_b256);
    t3.push_raw_hdr(h_b256, b"");
    seeds.push(t3.finish());

    // 4. Old v7 tar with typeflag 0
    let mut t4 = TarBuilder::default();
    let mut hv7 = TarBuilder::hdr(b"v7dir/", 0, b"", 0o755, 0, 1_600_000_000);
    hv7[257..265].fill(0);
    finalize_hdr(&mut hv7);
    t4.push_raw_hdr(hv7, b"");
    let mut hv7f = TarBuilder::hdr(b"v7dir/a", 0, b"", 0o644, 2, 1_600_000_000);
    hv7f[257..265].fill(0);
    finalize_hdr(&mut hv7f);
    t4.push_raw_hdr(hv7f, b"ok");
    seeds.push(t4.finish());

    seeds
}

// ---------------------------------------------------------------------------
// Suite A: Deterministic PRNG Byte-Mutation & Checksum-Repaired Fuzzing
// ---------------------------------------------------------------------------

#[test]
fn fuzz_tar_raw_and_checksum_repaired_mutations() {
    let start = Instant::now();
    let tmp = Tmp::new("tar-fuzz");
    let corpus = seed_tar_corpus();
    let mut rng = Rng::new(0x5441_525f_4655_5a5a);
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    // 1. 2,000 raw byte mutations
    for i in 0..2_000usize {
        let base = &corpus[i % corpus.len()];
        let mutated = mutate_bytes(&mut rng, base, 16 * 1024);
        let dest = tmp.fresh_subdir("r");
        let res = catch_unwind(AssertUnwindSafe(|| {
            extract_tar_with_xattrs(&mut Cursor::new(&mutated), &dest)
        }));
        match res {
            Ok(Ok(_)) => ok_count += 1,
            Ok(Err(_)) => err_count += 1,
            Err(_) => panic!("PANIC on raw tar mutation iter={i} len={}", mutated.len()),
        }
    }

    // 2. 2,000 checksum-repaired tar mutations (deep penetration past verify_tar_header)
    for i in 0..2_000usize {
        let base = &corpus[i % corpus.len()];
        let mut mutated = mutate_bytes(&mut rng, base, 16 * 1024);
        // Repair checksums on block boundaries so mutations penetrate into field/PAX/extract logic.
        for chunk in mutated.as_chunks_mut::<TAR_BLOCK>().0 {
            if rng.usize(4) != 0 {
                // Sometimes keep magic valid to go even deeper
                if rng.usize(2) == 0 {
                    let magics: [&[u8; 8]; 3] = [b"ustar\x0000", b"ustar  \0", b"\0\0\0\0\0\0\0\0"];
                    chunk[257..265].copy_from_slice(magics[rng.usize(3)]);
                }
                // Keep size sane most of the time so we reach body/next header
                if rng.usize(3) != 0 {
                    let sz = rng.usize(1025);
                    chunk[124..136].copy_from_slice(format!("{sz:011o}\0").as_bytes());
                }
                repair_tar_block_checksum(chunk);
            }
        }
        let dest = tmp.fresh_subdir("c");
        let res = catch_unwind(AssertUnwindSafe(|| {
            extract_tar_with_xattrs(&mut Cursor::new(&mutated), &dest)
        }));
        match res {
            Ok(Ok(_)) => ok_count += 1,
            Ok(Err(_)) => err_count += 1,
            Err(_) => panic!(
                "PANIC on checksum-repaired tar mutation iter={i} len={}",
                mutated.len()
            ),
        }
    }

    eprintln!(
        "[fuzz_tar] 4000 mutations (2000 raw + 2000 checksum-repaired): ok={ok_count} err={err_count} in {:?}",
        start.elapsed()
    );
}

#[test]
fn fuzz_compressed_streams_all_codecs_and_tar_pipeline() {
    let start = Instant::now();
    let tmp = Tmp::new("codec-fuzz");
    let mut base_tar = TarBuilder::default();
    base_tar.entry(
        "a/file.txt",
        b'0',
        "",
        0o644,
        1_700_000_000,
        b"payload-1234",
    );
    let raw_tar = base_tar.finish();

    let codecs = [
        Compression::Gzip,
        Compression::Bzip2,
        Compression::Xz,
        Compression::Zstd,
    ];
    let encoded: Vec<(Compression, Vec<u8>)> = codecs
        .iter()
        .map(|&c| (c, encode_codec(c, &raw_tar)))
        .collect();

    let mut rng = Rng::new(0x434f_4445_435f_4655);
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for i in 0..2_000usize {
        let (comp, base) = &encoded[i % encoded.len()];
        let mutated = mutate_bytes(&mut rng, base, 16 * 1024);
        // Probe both direct codec and probed codec.
        let probed = probe_compression(&mutated);
        let chosen = if i % 2 == 0 { *comp } else { probed };
        let dest = tmp.fresh_subdir("d");
        let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), MergeError> {
            let mut dec = decompress_reader(chosen, Box::new(Cursor::new(&mutated)))?;
            // Bound reads to 256 KiB per fuzz case so a mutated decompression bomb cannot stall.
            let mut bounded = dec.by_ref().take(256 * 1024);
            extract_tar_to_dir(&mut bounded, &dest)
        }));
        match res {
            Ok(Ok(())) => ok_count += 1,
            Ok(Err(_)) => err_count += 1,
            Err(_) => panic!(
                "PANIC on compressed stream mutation iter={i} comp={chosen:?} len={}",
                mutated.len()
            ),
        }
    }

    eprintln!(
        "[fuzz_codecs] 2000 mutations across Gzip/Bzip2/Xz/Zstd: ok={ok_count} err={err_count} in {:?}",
        start.elapsed()
    );
}

#[test]
fn fuzz_gpkg_container_mutations() {
    let start = Instant::now();
    let tmp = Tmp::new("gpkg-fuzz");

    let mut meta = TarBuilder::default();
    meta.entry(
        "metadata/CATEGORY",
        b'0',
        "",
        0o644,
        1_700_000_000,
        b"app-misc\n",
    );
    meta.entry("metadata/PF", b'0', "", 0o644, 1_700_000_000, b"fuzz-1.0\n");
    meta.entry("metadata/SLOT", b'0', "", 0o644, 1_700_000_000, b"0\n");
    let meta_raw = meta.finish();

    let mut img = TarBuilder::default();
    img.entry("image/usr/bin/ok", b'0', "", 0o755, 1_700_000_000, b"bin");
    let img_raw = img.finish();

    let gpkg_seeds = [
        build_gpkg_bytes(
            "fuzz-1.0",
            "metadata.tar.gz",
            &encode_gz(&meta_raw),
            "image.tar.gz",
            &encode_gz(&img_raw),
            false,
        ),
        build_gpkg_bytes(
            "fuzz-1.0",
            "metadata.tar.zst",
            &encode_zst(&meta_raw),
            "image.tar.xz",
            &encode_xz(&img_raw),
            true,
        ),
    ];

    let mut rng = Rng::new(0x4750_4b47_5f46_555a);
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for i in 0..1_000usize {
        let base = &gpkg_seeds[i % gpkg_seeds.len()];
        let mut mutated = mutate_bytes(&mut rng, base, 32 * 1024);
        if i % 3 == 0 {
            for chunk in mutated.as_chunks_mut::<TAR_BLOCK>().0 {
                if rng.usize(3) == 0 {
                    repair_tar_block_checksum(chunk);
                }
            }
        }
        let pkg = tmp.0.join("mut.gpkg.tar");
        fs::write(&pkg, &mutated).unwrap();
        let work = tmp.fresh_subdir("w");
        let res = catch_unwind(AssertUnwindSafe(|| extract_binpkg(&pkg, &work)));
        match res {
            Ok(Ok(_)) => ok_count += 1,
            Ok(Err(_)) => err_count += 1,
            Err(_) => panic!("PANIC on gpkg mutation iter={i} len={}", mutated.len()),
        }
    }

    eprintln!(
        "[fuzz_gpkg] 1000 mutations: ok={ok_count} err={err_count} in {:?}",
        start.elapsed()
    );
}

// ---------------------------------------------------------------------------
// Suite B & C: Octal, GNU Base-256, Header & Mtime Boundaries
// ---------------------------------------------------------------------------

#[test]
fn probe_octal_base256_and_header_boundaries() {
    let tmp = Tmp::new("num-bounds");

    // 1. Base-256 extreme values for size: u64::MAX, u64::MAX-511, 2^64 (overflow), negative 0xff, 0x81
    let size_cases: [(&str, [u8; 12]); 7] = [
        (
            "u64_max",
            [
                0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
        ),
        (
            "u64_max_minus_511",
            [
                0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x00,
            ],
        ),
        ("2_pow_64_overflow", [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
        ("high_bit_0x81", [0x81, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ("neg_minus1_0xff", [0xff; 12]),
        (
            "neg_i64_min",
            [0xff, 0xff, 0xff, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0],
        ),
        ("neg_0xc0", [0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ];
    for (label, sz_field) in size_cases {
        let mut h = TarBuilder::hdr(b"a", b'0', b"", 0o644, 0, 0);
        h[124..136].copy_from_slice(&sz_field);
        finalize_hdr(&mut h);
        let mut tar = h.to_vec();
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        let res = extract_tar_to_dir(&mut Cursor::new(tar), &tmp.fresh_subdir(label));
        assert!(
            matches!(res, Err(MergeError::Archive(_))),
            "{label}: expected Archive error, got {res:?}"
        );
    }

    // 2. Base-256 uid/gid boundary: u32::MAX (ok) vs u32::MAX + 1 (err) vs negative 0xff (err)
    {
        let mut h = TarBuilder::hdr(b"uidmax", b'0', b"", 0o644, 0, 0);
        h[108..116].copy_from_slice(&[0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        h[116..124].copy_from_slice(&[0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        finalize_hdr(&mut h);
        let mut tar = h.to_vec();
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        extract_tar_to_dir(&mut Cursor::new(tar), &tmp.fresh_subdir("uid-max-ok")).unwrap();
    }
    for (label, field_off, val) in [
        ("uid_u32_overflow", 108, [0x80, 0, 0, 1, 0, 0, 0, 0]),
        ("gid_u32_overflow", 116, [0x80, 0, 0, 1, 0, 0, 0, 0]),
        ("uid_neg_ff", 108, [0xff; 8]),
        ("gid_neg_ff", 116, [0xff; 8]),
    ] {
        let mut h = TarBuilder::hdr(b"u", b'0', b"", 0o644, 0, 0);
        h[field_off..field_off + 8].copy_from_slice(&val);
        finalize_hdr(&mut h);
        let mut tar = h.to_vec();
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        let res = extract_tar_to_dir(&mut Cursor::new(tar), &tmp.fresh_subdir(label));
        assert!(
            matches!(res, Err(MergeError::Archive(_))),
            "{label}: expected Archive error, got {res:?}"
        );
    }

    // 3. mtime boundaries: i64::MAX (regular file, dir, symlink, fifo) and i64::MAX + 1 (overflow error)
    {
        let mut t = TarBuilder::default();
        for (name, tf, link) in [
            ("f", b'0', ""),
            ("d/", b'5', ""),
            ("s", b'2', "f"),
            ("p", b'6', ""),
        ] {
            let mut h = TarBuilder::hdr(name.as_bytes(), tf, link.as_bytes(), 0o644, 0, 0);
            let mut m = [0u8; 12];
            m[0] = 0x80;
            m[4..12].copy_from_slice(&(i64::MAX as u64).to_be_bytes());
            h[136..148].copy_from_slice(&m);
            finalize_hdr(&mut h);
            t.push_raw_hdr(h, b"");
        }
        let r = extract_tar_to_dir(
            &mut Cursor::new(t.finish()),
            &tmp.fresh_subdir("mtime-i64max"),
        );
        assert!(r.is_ok(), "mtime=i64::MAX should succeed, got {r:?}");
    }
    {
        let mut h = TarBuilder::hdr(b"ov", b'0', b"", 0o644, 0, 0);
        let mut m = [0u8; 12];
        m[0] = 0x80;
        m[4..12].copy_from_slice(&((i64::MAX as u64) + 1).to_be_bytes());
        h[136..148].copy_from_slice(&m);
        finalize_hdr(&mut h);
        let mut tar = h.to_vec();
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        let res = extract_tar_to_dir(&mut Cursor::new(tar), &tmp.fresh_subdir("mtime-ov"));
        assert!(matches!(res, Err(MergeError::Archive(_))), "got {res:?}");
    }

    // 4. Strict octal & PAX numeric/record validation regressions
    {
        let mut h = TarBuilder::hdr(b"plus-octal", b'0', b"", 0o644, 0, 0);
        h[100..108].copy_from_slice(b"+000644\0");
        finalize_hdr(&mut h);
        let mut tar = h.to_vec();
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        let r = extract_tar_to_dir(&mut Cursor::new(tar), &tmp.fresh_subdir("plus-octal"));
        assert!(
            matches!(r, Err(MergeError::Archive(_))),
            "octal leading '+' must be rejected, got {r:?}"
        );
    }
    {
        let mut h = TarBuilder::hdr(b"nul-octal", b'0', b"", 0o644, 0, 0);
        // Leading NUL followed by non-zero digits in size field must be rejected.
        h[124..136].copy_from_slice(b"\x000000000777\0");
        finalize_hdr(&mut h);
        let mut tar = h.to_vec();
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        let r = extract_tar_to_dir(&mut Cursor::new(tar), &tmp.fresh_subdir("nul-octal"));
        assert!(
            matches!(r, Err(MergeError::Archive(_))),
            "octal leading NUL before digits must be rejected, got {r:?}"
        );
    }
    for (label, raw_pax) in [
        ("plus_len", &b"+10 a=b\n"[..]),
        ("neg_garbage_mtime", &b"18 mtime=-garbage\n"[..]),
        ("empty_neg_mtime", &b"10 mtime=-\n"[..]),
        ("plus_mtime", &b"14 mtime=+123\n"[..]),
        ("missing_equals", &b"12 noequals\n"[..]),
        ("empty_key", &b"7 =val\n"[..]),
        ("plus_uid", &b"10 uid=+1\n"[..]),
        ("plus_gid", &b"10 gid=+2\n"[..]),
        ("plus_size", &b"11 size=+0\n"[..]),
    ] {
        let mut t = TarBuilder::default();
        t.pax_raw(b'x', raw_pax);
        t.entry("pax-strict", b'0', "", 0o644, 0, b"");
        let r = extract_tar_to_dir(
            &mut Cursor::new(t.finish()),
            &tmp.fresh_subdir(&format!("pax-strict-{label}")),
        );
        assert!(
            matches!(r, Err(MergeError::Archive(_))),
            "{label}: malformed PAX must be rejected, got {r:?}"
        );
    }
    // Valid negative numeric PAX mtime still clamps cleanly to UNIX_EPOCH.
    {
        let mut t = TarBuilder::default();
        t.pax(b'x', &[("mtime", b"-12345.99")]);
        t.entry("neg-mtime-ok", b'0', "", 0o644, 0, b"ok");
        extract_tar_to_dir(
            &mut Cursor::new(t.finish()),
            &tmp.fresh_subdir("neg-mtime-ok"),
        )
        .unwrap();
    }

    // 5. Truncated headers (1..511 bytes) must return Archive error, never panic.
    let valid_hdr = TarBuilder::hdr(b"trunc", b'0', b"", 0o644, 0, 0);
    for len in [1usize, 10, 148, 156, 257, 511] {
        let res = extract_tar_to_dir(
            &mut Cursor::new(&valid_hdr[..len]),
            &tmp.fresh_subdir(&format!("trunc-{len}")),
        );
        assert!(
            matches!(res, Err(MergeError::Archive(_))),
            "len={len}: expected Archive error, got {res:?}"
        );
    }

    // 6. Unsupported typeflags rejected cleanly.
    for tf in [b'3', b'4', b'S', b'V', b'D', b'M', b'N', 0x80, 0xff] {
        let mut t = TarBuilder::default();
        t.entry("badtf", tf, "", 0o644, 0, b"");
        let res = extract_tar_to_dir(
            &mut Cursor::new(t.finish()),
            &tmp.fresh_subdir(&format!("tf-{tf:02x}")),
        );
        assert!(
            matches!(res, Err(MergeError::Archive(_))),
            "typeflag 0x{tf:02x}: expected Archive error, got {res:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Suite D: PAX / GNU Longname / UTF-8 Boundary / Super-Long Path / Symlink Probes
// ---------------------------------------------------------------------------

#[test]
fn probe_pax_utf8_split_and_extreme_records_and_paths() {
    let tmp = Tmp::new("pax-edge");

    // 1. Regression: Valid tar with >100-byte UTF-8 filename where ustar hdr[0..100]
    //    is split mid-codepoint (byte 99 = 0xc3), while PAX `path` or GNU `L` supplies
    //    the complete valid UTF-8 filename.
    {
        let full_name = format!("{}é.txt", "a".repeat(99));
        assert!(full_name.len() > 100);
        assert!(std::str::from_utf8(&full_name.as_bytes()[..100]).is_err());

        let mut t_pax = TarBuilder::default();
        t_pax.pax(b'x', &[("path", full_name.as_bytes())]);
        let h = TarBuilder::hdr(&full_name.as_bytes()[..100], b'0', b"", 0o644, 2, 0);
        t_pax.push_raw_hdr(h, b"ok");
        let out_pax = tmp.fresh_subdir("utf8-pax-path");
        extract_tar_to_dir(&mut Cursor::new(t_pax.finish()), &out_pax).unwrap();
        assert_eq!(fs::read(out_pax.join(&full_name)).unwrap(), b"ok");

        let mut t_gnu = TarBuilder::default();
        let mut gnu_bytes = full_name.as_bytes().to_vec();
        gnu_bytes.push(0);
        t_gnu.gnu_long(b'L', &gnu_bytes);
        let h2 = TarBuilder::hdr(&full_name.as_bytes()[..100], b'0', b"", 0o644, 2, 0);
        t_gnu.push_raw_hdr(h2, b"ok");
        let out_gnu = tmp.fresh_subdir("utf8-gnu-L");
        extract_tar_to_dir(&mut Cursor::new(t_gnu.finish()), &out_gnu).unwrap();
        assert_eq!(fs::read(out_gnu.join(&full_name)).unwrap(), b"ok");
    }

    // 2. Regression: Valid tar with >100-byte UTF-8 symlink target split mid-UTF-8
    //    in hdr[157..257] while PAX `linkpath` supplies the full valid UTF-8 target.
    {
        let full_link = format!("{}é.bin", "b".repeat(99));
        let mut t = TarBuilder::default();
        t.pax(b'x', &[("linkpath", full_link.as_bytes())]);
        let h = TarBuilder::hdr(b"sym", b'2', &full_link.as_bytes()[..100], 0o777, 0, 0);
        t.push_raw_hdr(h, b"");
        let out = tmp.fresh_subdir("utf8-pax-linkpath");
        extract_tar_to_dir(&mut Cursor::new(t.finish()), &out).unwrap();
        assert_eq!(
            fs::read_link(out.join("sym")).unwrap(),
            PathBuf::from(&full_link)
        );
    }

    // 3. Regression: PAX overrides uid/gid/mtime/uname/gname/size lazily when ustar fields
    //    contain overflowed or split-UTF-8 fallback bytes.
    {
        let mut t = TarBuilder::default();
        t.pax(
            b'x',
            &[
                ("uid", b"1000"),
                ("gid", b"1000"),
                ("mtime", b"1700000000"),
                ("uname", b"portage"),
                ("gname", b"portage"),
                ("size", b"2"),
            ],
        );
        let mut h = TarBuilder::hdr(b"pax-override-num", b'0', b"", 0o644, 0, 0);
        h[108..116].copy_from_slice(&[0x80, 0, 0, 1, 0, 0, 0, 0]);
        h[116..124].copy_from_slice(&[0x80, 0, 0, 1, 0, 0, 0, 0]);
        h[124..136].copy_from_slice(&[0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        h[136..148].copy_from_slice(&[0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        h[265] = 0xc3; // invalid UTF-8 in ustar uname
        h[297] = 0xc3; // invalid UTF-8 in ustar gname
        finalize_hdr(&mut h);
        t.push_raw_hdr(h, b"hi");
        let out = tmp.fresh_subdir("pax-override-uid");
        extract_tar_to_dir(&mut Cursor::new(t.finish()), &out).unwrap();
        assert_eq!(fs::read(out.join("pax-override-num")).unwrap(), b"hi");
    }

    // 4. Malformed PAX length prefixes must all fail cleanly.
    let bad_pax_payloads: &[(&str, &[u8])] = &[
        ("zero_len", b"0 a=b\n"),
        ("len_1", b"1 a=b\n"),
        ("len_lt_sp2", b"2 a=b\n"),
        ("len_gt_buf", b"999 a=b\n"),
        ("usize_max", b"18446744073709551615 a=b\n"),
        ("usize_overflow", b"18446744073709551616 a=b\n"),
        ("missing_space", b"10a=b\n"),
        ("missing_nl", b"7 a=bXX"),
        ("empty_len", b" a=b\n"),
        ("neg_len", b"-5 a=b\n"),
        ("non_utf8_key", b"8 \xff=val\n"),
        ("non_utf8_path", b"11 path=\xff\xff\n"),
    ];
    for &(label, payload) in bad_pax_payloads {
        let mut t = TarBuilder::default();
        t.pax_raw(b'x', payload);
        t.entry("ok", b'0', "", 0o644, 0, b"");
        let r = extract_tar_to_dir(&mut Cursor::new(t.finish()), &tmp.fresh_subdir(label));
        assert!(
            matches!(r, Err(MergeError::Archive(_))),
            "{label}: expected Archive error, got {r:?}"
        );
    }

    // 5. Regression: Empty SCHILY.xattr. name & NUL in xattr name are rejected.
    for (label, key) in [
        ("empty_xattr", "SCHILY.xattr."),
        ("nul_xattr", "SCHILY.xattr.user.a\0b"),
    ] {
        let mut t = TarBuilder::default();
        t.pax(b'x', &[(key, b"val")]);
        t.entry("xattr-weird", b'0', "", 0o644, 0, b"x");
        let r = extract_tar_with_xattrs(&mut Cursor::new(t.finish()), &tmp.fresh_subdir(label));
        assert!(
            matches!(r, Err(MergeError::Archive(ref m)) if m.contains("xattr")),
            "{label}: invalid xattr key must be rejected, got {r:?}"
        );
    }

    // 6. Super-long path & linkname boundaries (component > 255B, path > 4096B, 4 MiB `././`).
    {
        let long_comp = "a".repeat(300);
        let mut t = TarBuilder::default();
        t.pax(b'x', &[("path", long_comp.as_bytes())]);
        t.entry("x", b'0', "", 0o644, 0, b"");
        assert!(
            extract_tar_to_dir(&mut Cursor::new(t.finish()), &tmp.fresh_subdir("long-comp"))
                .is_err()
        );
    }
    {
        let deep_path = (0..2200).map(|_| "a").collect::<Vec<_>>().join("/");
        let mut t = TarBuilder::default();
        t.pax(b'x', &[("path", deep_path.as_bytes())]);
        t.entry("x", b'0', "", 0o644, 0, b"");
        assert!(
            extract_tar_to_dir(&mut Cursor::new(t.finish()), &tmp.fresh_subdir("deep-path"))
                .is_err()
        );
    }
    {
        let dots_path = format!("{}ok.txt", "./".repeat(100_000));
        let mut t = TarBuilder::default();
        t.pax(b'x', &[("path", dots_path.as_bytes())]);
        t.entry("x", b'0', "", 0o644, 0, b"hi");
        let out = tmp.fresh_subdir("dots-path");
        extract_tar_to_dir(&mut Cursor::new(t.finish()), &out).unwrap();
        assert_eq!(fs::read(out.join("ok.txt")).unwrap(), b"hi");
    }
    {
        let huge_link = "x".repeat(8192);
        let mut t = TarBuilder::default();
        t.pax(b'x', &[("linkpath", huge_link.as_bytes())]);
        t.entry("sym", b'2', "x", 0o777, 0, b"");
        assert!(
            extract_tar_to_dir(&mut Cursor::new(t.finish()), &tmp.fresh_subdir("huge-link"))
                .is_err()
        );
    }

    // 7. Regression: check_relocated_symlink fails closed on dangling & cyclic symlinks.
    for (label, target) in [
        (
            "reloc-dangling-escape",
            "/nonexistent_outside_mortis_probe_escape",
        ),
        ("reloc-cyclic-escape", "b"),
    ] {
        let mut t = TarBuilder::default();
        t.entry("a/b/ok", b'0', "", 0o644, 1_700_000_000, b"inside");
        t.entry("a/sym", b'2', "b/ok", 0o777, 1_700_000_000, b"");
        t.entry("b", b'2', target, 0o777, 1_700_000_000, b"");
        t.entry("hard", b'1', "a/sym", 0o777, 1_700_000_000, b"");
        let r = extract_tar_to_dir(&mut Cursor::new(t.finish()), &tmp.fresh_subdir(label));
        assert!(
            matches!(r, Err(MergeError::Archive(ref m)) if m.contains("relocated")),
            "{label}: must reject relocated symlink through dangling/cyclic symlink, got {r:?}"
        );
    }

    // 8. Regression: duplicate canonical dir via symlink alias with mode 0o000 deduplicates cleanly.
    {
        let mut t = TarBuilder::default();
        t.entry("s", b'2', ".", 0o777, 1_700_000_000, b"");
        t.entry("sub/", b'5', "", 0o000, 1_700_000_000, b"");
        t.entry("s/sub/", b'5', "", 0o755, 1_700_000_000, b"");
        let out = tmp.fresh_subdir("dup-canon-dir");
        extract_tar_to_dir(&mut Cursor::new(t.finish()), &out).unwrap();
        assert_eq!(
            fs::symlink_metadata(out.join("sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }
}

// ---------------------------------------------------------------------------
// Suite E: Compressed Stream Anomalies (Truncation, Corrupted CRC, Trailing Garbage, Limits)
// ---------------------------------------------------------------------------

#[test]
fn probe_compressed_stream_anomalies_and_limits() {
    let tmp = Tmp::new("comp-anom");

    // Build a >128 KiB (crossing IO_BUF_CAP) tar so the first zero block and
    // the compressed stream checksum trailer fall in separate BufReader refills!
    let mut big_tar = TarBuilder::default();
    let payload = vec![b'Z'; 150 * 1024];
    big_tar.entry("big.bin", b'0', "", 0o644, 1_700_000_000, &payload);
    let big_tar_raw = big_tar.finish();

    for comp in [
        Compression::Gzip,
        Compression::Bzip2,
        Compression::Xz,
        Compression::Zstd,
    ] {
        let compressed = encode_codec(comp, &big_tar_raw);

        // A. Truncate last 4 bytes (destroys gzip CRC/ISIZE, bzip2 EOS CRC, xz footer, zstd checksum!)
        let truncated = &compressed[..compressed.len().saturating_sub(4)];
        let mut dec_t = decompress_reader(comp, Box::new(Cursor::new(truncated))).unwrap();
        let res_t = extract_tar_to_dir(
            &mut dec_t,
            &tmp.fresh_subdir(&format!("trunc-big-{comp:?}")),
        );
        assert!(
            matches!(res_t, Err(MergeError::Archive(_))),
            ">128KiB {comp:?} truncated trailer (-4B) must fail, got {res_t:?}"
        );

        // B. Flip last byte (corrupts trailer checksum/footer!)
        let mut bad_crc = compressed.clone();
        *bad_crc.last_mut().unwrap() ^= 0xff;
        let mut dec_c = decompress_reader(comp, Box::new(Cursor::new(&bad_crc))).unwrap();
        let res_c = extract_tar_to_dir(
            &mut dec_c,
            &tmp.fresh_subdir(&format!("badcrc-big-{comp:?}")),
        );
        assert!(
            matches!(res_c, Err(MergeError::Archive(_))),
            ">128KiB {comp:?} corrupted trailer byte must fail, got {res_c:?}"
        );

        // C. Valid stream + trailing garbage bytes (both direct read_to_end AND extract_tar_to_dir)
        let mut trailing = compressed.clone();
        trailing.extend_from_slice(b"TRAILING_GARBAGE_NOT_A_VALID_STREAM");
        let mut dec_g = decompress_reader(comp, Box::new(Cursor::new(&trailing))).unwrap();
        let mut sink = Vec::new();
        assert!(
            dec_g.read_to_end(&mut sink).is_err(),
            "{comp:?} + trailing garbage must fail read_to_end"
        );
        let mut dec_gt = decompress_reader(comp, Box::new(Cursor::new(&trailing))).unwrap();
        let res_gt = extract_tar_to_dir(
            &mut dec_gt,
            &tmp.fresh_subdir(&format!("trail-big-{comp:?}")),
        );
        assert!(
            matches!(res_gt, Err(MergeError::Archive(_))),
            ">128KiB {comp:?} + trailing garbage must fail extract_tar_to_dir, got {res_gt:?}"
        );

        // D. Multi-member concatenated valid streams (two compressed tar pieces)
        let mid = big_tar_raw.len() / 2;
        let mut concat = encode_codec(comp, &big_tar_raw[..mid]);
        concat.extend_from_slice(&encode_codec(comp, &big_tar_raw[mid..]));
        let mut dec_m = decompress_reader(comp, Box::new(Cursor::new(&concat))).unwrap();
        let out_m = tmp.fresh_subdir(&format!("multi-{comp:?}"));
        extract_tar_to_dir(&mut dec_m, &out_m).unwrap();
        assert_eq!(
            fs::read(out_m.join("big.bin")).unwrap().len(),
            payload.len()
        );
    }

    // E. Zstd skippable frame anomalies & legacy magic & window_log boundaries
    {
        // Truncated skippable frame claiming 4 GiB payload
        let mut skip_bomb = Vec::new();
        skip_bomb.extend_from_slice(&[0x50, 0x2a, 0x4d, 0x18]);
        skip_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        skip_bomb.extend_from_slice(b"short");
        assert_eq!(probe_compression(&skip_bomb), Compression::Zstd);
        let mut dec =
            decompress_reader(Compression::Zstd, Box::new(Cursor::new(&skip_bomb))).unwrap();
        let mut buf = Vec::new();
        assert!(
            dec.read_to_end(&mut buf).is_err(),
            "zstd truncated 4GiB skippable frame must fail"
        );
    }
    {
        // window_log = 27 (exact cap, should succeed) vs 28 (cap+1, must fail)
        let mut enc27 = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc27.window_log(27).unwrap();
        enc27.write_all(b"ok-w27").unwrap();
        let z27 = enc27.finish().unwrap();
        let mut dec27 = decompress_reader(Compression::Zstd, Box::new(Cursor::new(&z27))).unwrap();
        let mut out27 = Vec::new();
        dec27.read_to_end(&mut out27).unwrap();
        assert_eq!(out27, b"ok-w27");

        for wl in [28u32, 30, 31] {
            let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
            enc.window_log(wl).unwrap();
            enc.write_all(b"too-big").unwrap();
            let z = enc.finish().unwrap();
            let mut dec = decompress_reader(Compression::Zstd, Box::new(Cursor::new(&z))).unwrap();
            let mut out = Vec::new();
            assert!(
                dec.read_to_end(&mut out).is_err(),
                "zstd window_log={wl} must be rejected"
            );
        }
    }

    // F. XZ dict memory boundary: prop 32 (256 MiB) through prop 40 (4 GiB) all exceed 256 MiB total
    for (prop, label) in [
        (32u8, "256MiB"),
        (33, "384MiB"),
        (34, "512MiB"),
        (40, "4GiB"),
    ] {
        let mut xz = Vec::new();
        xz.extend_from_slice(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
        let sf = [0x00u8, 0x01];
        xz.extend_from_slice(&sf);
        xz.extend_from_slice(&crc32_ieee(&sf).to_le_bytes());
        let bh = [0x02u8, 0x00, 0x21, 0x01, prop, 0x00, 0x00, 0x00];
        xz.extend_from_slice(&bh);
        xz.extend_from_slice(&crc32_ieee(&bh).to_le_bytes());
        xz.push(0x00);
        let mut dec = decompress_reader(Compression::Xz, Box::new(Cursor::new(&xz))).unwrap();
        let mut out = Vec::new();
        assert!(
            dec.read_to_end(&mut out).is_err(),
            "XZ dict {label} (prop={prop}) must fail"
        );
    }
}

// ---------------------------------------------------------------------------
// Suite F: TarReadBudget, Pre-allocation & Memory/CPU Amplification Probes
// ---------------------------------------------------------------------------

#[test]
fn probe_budget_and_amplification_boundaries() {
    let tmp = Tmp::new("budget-amp");

    // 1. Regression: PAX `uname`/`gname` exact 1024B boundary (1024 ok, 1025 & 512 KiB rejected).
    {
        let ok_u = vec![b'u'; 1024];
        let mut t_ok = TarBuilder::default();
        t_ok.pax(b'g', &[("uname", &ok_u), ("gname", &ok_u)]);
        t_ok.entry("f0", b'0', "", 0o644, 0, b"");
        extract_tar_to_dir(
            &mut Cursor::new(t_ok.finish()),
            &tmp.fresh_subdir("uname-1024-ok"),
        )
        .unwrap();

        let over_u = vec![b'u'; 1025];
        let mut t_over = TarBuilder::default();
        t_over.pax(b'g', &[("uname", &over_u)]);
        t_over.entry("f0", b'0', "", 0o644, 0, b"");
        let r_over = extract_tar_to_dir(
            &mut Cursor::new(t_over.finish()),
            &tmp.fresh_subdir("uname-1025-err"),
        );
        assert!(
            matches!(r_over, Err(MergeError::Archive(ref m)) if m.contains("uname")),
            "1025B PAX uname must be rejected, got {r_over:?}"
        );

        let big_u = vec![b'u'; 512 * 1024];
        let mut t = TarBuilder::default();
        t.pax(b'g', &[("uname", &big_u)]);
        t.entry("f0", b'0', "", 0o644, 0, b"");
        let r = extract_tar_to_dir(&mut Cursor::new(t.finish()), &tmp.fresh_subdir("amp-uname"));
        assert!(
            matches!(r, Err(MergeError::Archive(ref m)) if m.contains("uname")),
            "oversized PAX uname must be rejected, got {r:?}"
        );

        let big_g = vec![b'g'; 1025];
        let mut t2 = TarBuilder::default();
        t2.pax(b'g', &[("gname", &big_g)]);
        t2.entry("f0", b'0', "", 0o644, 0, b"");
        let r2 = extract_tar_to_dir(
            &mut Cursor::new(t2.finish()),
            &tmp.fresh_subdir("amp-gname"),
        );
        assert!(
            matches!(r2, Err(MergeError::Archive(ref m)) if m.contains("gname")),
            "oversized PAX gname must be rejected, got {r2:?}"
        );
    }

    // 2. Regression: Global PAX `linkpath` (1 MiB) is ignored on `b'0'` regular files
    //    (O(1) Arc, zero 1 MiB clones per entry).
    {
        let big_link = vec![b'L'; 1024 * 1024];
        let mut t = TarBuilder::default();
        t.pax(b'g', &[("linkpath", &big_link)]);
        for i in 0..200 {
            t.entry(&format!("r{i}"), b'0', "", 0o644, 0, b"");
        }
        extract_tar_to_dir(
            &mut Cursor::new(t.finish()),
            &tmp.fresh_subdir("amp-linkpath"),
        )
        .unwrap();
    }

    // 3. Regression: Per-entry `b'x'` oversized `uname` + hardlink siblings rejected immediately.
    {
        let big_u = vec![b'u'; 512 * 1024];
        let mut t = TarBuilder::default();
        t.pax(b'x', &[("uname", &big_u)]);
        t.entry("prim", b'0', "", 0o644, 0, b"x");
        t.entry("hl0", b'1', "prim", 0o644, 0, b"");
        let r = extract_tar_to_dir(
            &mut Cursor::new(t.finish()),
            &tmp.fresh_subdir("amp-hl-uname"),
        );
        assert!(
            matches!(r, Err(MergeError::Archive(ref m)) if m.contains("uname")),
            "oversized b'x' uname must be rejected, got {r:?}"
        );
    }

    // 4. Control header MAX_CONTROL_BYTES (4 MiB) boundary: 4 MiB + 1 byte rejected cleanly.
    {
        let h = TarBuilder::hdr(b"Pax/0", b'x', b"", 0o644, 4 * 1024 * 1024 + 1, 0);
        let r = extract_tar_to_dir(&mut Cursor::new(h), &tmp.fresh_subdir("ctrl-over"));
        assert!(
            matches!(r, Err(MergeError::Archive(ref m)) if m.contains("size limit")),
            "expected ext header size limit error, got {r:?}"
        );
    }

    // 5. Truncated 512-byte stream claiming `b'x'` raw_size = 4 MiB fails incrementally on EOF.
    {
        let h = TarBuilder::hdr(b"Pax/0", b'x', b"", 0o644, 4 * 1024 * 1024, 0);
        let r = extract_tar_to_dir(&mut Cursor::new(h), &tmp.fresh_subdir("ctrl-prealloc"));
        assert!(
            matches!(r, Err(MergeError::Archive(ref m)) if m.contains("truncated")),
            "expected truncated ext header error, got {r:?}"
        );
    }

    // 6. Cumulative xattr cap (64 MiB): 35 files x ~2 MiB global xattr -> hits 64 MiB cap cleanly.
    {
        let xval = vec![b'X'; 2 * 1024 * 1024];
        let mut t = TarBuilder::default();
        t.pax(b'g', &[("SCHILY.xattr.user.big", &xval)]);
        for i in 0..35 {
            t.entry(&format!("x{i}"), b'0', "", 0o644, 0, b"");
        }
        let r =
            extract_tar_with_xattrs(&mut Cursor::new(t.finish()), &tmp.fresh_subdir("xattr-cap"));
        assert!(
            matches!(r, Err(MergeError::Archive(ref m)) if m.contains("xattr memory limit")),
            "expected 64 MiB xattr cap error, got {r:?}"
        );
    }

    // 7. GPKG Manifest & outer tar edge cases
    {
        let mut meta = TarBuilder::default();
        meta.entry("metadata/SLOT", b'0', "", 0o644, 0, b"0\n");
        let meta_gz = encode_gz(&meta.finish());
        let mut img = TarBuilder::default();
        img.entry("image/usr/bin/a", b'0', "", 0o755, 0, b"ok");
        let img_gz = encode_gz(&img.finish());

        // 7a. Weak-only MD5 Manifest must be rejected by StrongRequired
        let mut weak_manifest = String::new();
        let mut outer = TarBuilder::default();
        for (name, data) in [
            ("gpkg-1", &b""[..]),
            ("metadata.tar.gz", meta_gz.as_slice()),
            ("image.tar.gz", img_gz.as_slice()),
        ] {
            weak_manifest.push_str(&format!(
                "DATA {name} {} MD5 {}\n",
                data.len(),
                HashAlgo::Md5.hex_digest(data)
            ));
            outer.entry(&format!("p-1.0/{name}"), b'0', "", 0o644, 0, data);
        }
        outer.entry(
            "p-1.0/Manifest",
            b'0',
            "",
            0o644,
            0,
            weak_manifest.as_bytes(),
        );
        let pkg = tmp.0.join("weak.gpkg.tar");
        fs::write(&pkg, outer.finish()).unwrap();
        assert!(
            extract_binpkg(&pkg, &tmp.fresh_subdir("w-weak")).is_err(),
            "MD5-only Manifest must fail"
        );

        // 7b. Truncated PGP clearsigned Manifest must fail
        let mut outer2 = TarBuilder::default();
        for (name, data) in [
            ("gpkg-1", &b""[..]),
            ("metadata.tar.gz", meta_gz.as_slice()),
            ("image.tar.gz", img_gz.as_slice()),
        ] {
            outer2.entry(&format!("p-1.0/{name}"), b'0', "", 0o644, 0, data);
        }
        outer2.entry(
            "p-1.0/Manifest",
            b'0',
            "",
            0o644,
            0,
            b"-----BEGIN PGP SIGNED MESSAGE-----\n\nDATA gpkg-1 0\n",
        );
        let pkg2 = tmp.0.join("trunc-pgp.gpkg.tar");
        fs::write(&pkg2, outer2.finish()).unwrap();
        assert!(
            extract_binpkg(&pkg2, &tmp.fresh_subdir("w-pgp")).is_err(),
            "truncated PGP clearsign must fail"
        );

        // 7c. Outer tar with directory typeflag `b'5'` must fail
        let mut outer3 = TarBuilder::default();
        outer3.entry("p-1.0/", b'5', "", 0o755, 0, b"");
        let pkg3 = tmp.0.join("dir-outer.gpkg.tar");
        fs::write(&pkg3, outer3.finish()).unwrap();
        assert!(extract_binpkg(&pkg3, &tmp.fresh_subdir("w-dir")).is_err());

        // 7d. Zero-byte metadata.tar.gz & image.tar.gz with valid Manifest digest
        let empty_gpkg =
            build_gpkg_bytes("p-1.0", "metadata.tar.gz", b"", "image.tar.gz", b"", false);
        let pkg4 = tmp.0.join("empty-inner.gpkg.tar");
        fs::write(&pkg4, empty_gpkg).unwrap();
        extract_binpkg(&pkg4, &tmp.fresh_subdir("w-empty")).unwrap();
    }
}

// ---------------------------------------------------------------------------
// Suite G: Deep-Penetration Targeted PAX / Numeric / Manifest / Bomb Fuzzing
// ---------------------------------------------------------------------------

#[test]
fn fuzz_deep_pax_numeric_manifest_and_compression_bombs() {
    let start = Instant::now();
    let tmp = Tmp::new("deep-fuzz");
    let mut rng = Rng::new(0x4445_4550_5f46_555a);

    // 1. 3,000 targeted PAX-body mutations wrapped in valid checksummed `b'x'`/`b'g'` headers
    let pax_seeds: &[&[u8]] = &[
        b"18 path=a/b/c.txt\n22 mtime=1700000000.5\n12 uid=1000\n12 gid=1000\n11 size=0\n",
        b"28 SCHILY.xattr.user.k=val\n15 uname=portage\n15 gname=portage\n",
        b"22 linkpath=../target\n25 GNU.sparse.major=1\n19 mtime=-12345.99\n",
    ];
    let mut pax_ok = 0usize;
    let mut pax_err = 0usize;
    for i in 0..3_000usize {
        let base = pax_seeds[i % pax_seeds.len()];
        let mutated_body = mutate_bytes(&mut rng, base, 4096);
        let mut t = TarBuilder::default();
        let tf = if i % 3 == 0 { b'g' } else { b'x' };
        t.pax_raw(tf, &mutated_body);
        t.entry("f", b'0', "", 0o644, 0, b"");
        let raw = t.finish();
        let dest = tmp.fresh_subdir("px");
        match catch_unwind(AssertUnwindSafe(|| {
            extract_tar_with_xattrs(&mut Cursor::new(&raw), &dest)
        })) {
            Ok(Ok(_)) => pax_ok += 1,
            Ok(Err(_)) => pax_err += 1,
            Err(_) => panic!("PANIC on targeted PAX mutation iter={i} body={mutated_body:?}"),
        }
    }

    // 2. 2,000 targeted numeric-field mutations (`mode`/`uid`/`gid`/`size`/`mtime`, checksum repaired)
    let mut num_ok = 0usize;
    let mut num_err = 0usize;
    for i in 0..2_000usize {
        let mut h = TarBuilder::hdr(b"num", b'0', b"", 0o644, 0, 1_700_000_000);
        let field_ranges = [(100, 108), (108, 116), (116, 124), (124, 136), (136, 148)];
        let (lo, hi) = field_ranges[i % field_ranges.len()];
        let mutated_field = mutate_bytes(&mut rng, &h[lo..hi], hi - lo);
        let n = mutated_field.len().min(hi - lo);
        h[lo..lo + n].copy_from_slice(&mutated_field[..n]);
        finalize_hdr(&mut h);
        let mut raw = h.to_vec();
        raw.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        let dest = tmp.fresh_subdir("nm");
        match catch_unwind(AssertUnwindSafe(|| {
            extract_tar_to_dir(&mut Cursor::new(&raw), &dest)
        })) {
            Ok(Ok(())) => num_ok += 1,
            Ok(Err(_)) => num_err += 1,
            Err(_) => panic!(
                "PANIC on targeted numeric mutation iter={i} field={:?}",
                &h[lo..hi]
            ),
        }
    }

    // 3. 1,000 targeted GPKG Manifest + PGP clearsign mutations
    let mut meta = TarBuilder::default();
    meta.entry("metadata/SLOT", b'0', "", 0o644, 0, b"0\n");
    let meta_gz = encode_gz(&meta.finish());
    let mut img = TarBuilder::default();
    img.entry("image/ok", b'0', "", 0o644, 0, b"ok");
    let img_gz = encode_gz(&img.finish());
    let valid_manifest = format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nDATA gpkg-1 0 BLAKE2B {} SHA512 {}\nDATA metadata.tar.gz {} BLAKE2B {} SHA512 {}\nDATA image.tar.gz {} BLAKE2B {} SHA512 {}\n-----BEGIN PGP SIGNATURE-----\nsig\n-----END PGP SIGNATURE-----\n",
        HashAlgo::Blake2b.hex_digest(b""),
        HashAlgo::Sha512.hex_digest(b""),
        meta_gz.len(),
        HashAlgo::Blake2b.hex_digest(&meta_gz),
        HashAlgo::Sha512.hex_digest(&meta_gz),
        img_gz.len(),
        HashAlgo::Blake2b.hex_digest(&img_gz),
        HashAlgo::Sha512.hex_digest(&img_gz),
    );
    let mut mf_ok = 0usize;
    let mut mf_err = 0usize;
    for i in 0..1_000usize {
        let mut_mf = mutate_bytes(&mut rng, valid_manifest.as_bytes(), 8192);
        let mut outer = TarBuilder::default();
        outer.entry("p-1.0/gpkg-1", b'0', "", 0o644, 0, b"");
        outer.entry("p-1.0/metadata.tar.gz", b'0', "", 0o644, 0, &meta_gz);
        outer.entry("p-1.0/image.tar.gz", b'0', "", 0o644, 0, &img_gz);
        outer.entry("p-1.0/Manifest", b'0', "", 0o644, 0, &mut_mf);
        let pkg = tmp.0.join("mf.gpkg.tar");
        fs::write(&pkg, outer.finish()).unwrap();
        let work = tmp.fresh_subdir("wm");
        match catch_unwind(AssertUnwindSafe(|| extract_binpkg(&pkg, &work))) {
            Ok(Ok(_)) => mf_ok += 1,
            Ok(Err(_)) => mf_err += 1,
            Err(_) => panic!("PANIC on Manifest mutation iter={i}"),
        }
    }

    // 4. Compression bomb (>32 GiB declared tar payload) rejected cleanly before extraction
    {
        let mut h = TarBuilder::hdr(b"bomb.bin", b'0', b"", 0o644, 0, 0);
        // 40 GiB in base-256
        let size_40g: u64 = 40 * 1024 * 1024 * 1024;
        h[124..136].fill(0);
        h[124] = 0x80;
        h[128..136].copy_from_slice(&size_40g.to_be_bytes());
        finalize_hdr(&mut h);
        let mut raw = h.to_vec();
        raw.extend_from_slice(&[0u8; 4096]);
        let gz = encode_gz(&raw);
        let mut dec = decompress_reader(Compression::Gzip, Box::new(Cursor::new(&gz))).unwrap();
        let r = extract_tar_to_dir(&mut dec, &tmp.fresh_subdir("bomb40g"));
        assert!(
            matches!(r, Err(MergeError::Archive(ref m)) if m.contains("size limit")),
            "40 GiB tar bomb must hit TarReadBudget, got {r:?}"
        );
    }

    // 5. Regression: End-to-end GPKG `extract_binpkg` rejects oversized `b'g'` uname bomb.
    {
        let mut big_img = TarBuilder::default();
        let big_u = vec![b'u'; 512 * 1024];
        big_img.pax(b'g', &[("uname", &big_u)]);
        for i in 0..32 {
            big_img.entry(&format!("image/f{i}"), b'0', "", 0o644, 0, b"");
        }
        let img_zst = encode_zst(&big_img.finish());
        let gpkg = build_gpkg_bytes(
            "amp-1.0",
            "metadata.tar.gz",
            &meta_gz,
            "image.tar.zst",
            &img_zst,
            false,
        );
        let pkg = tmp.0.join("amp.gpkg.tar");
        fs::write(&pkg, &gpkg).unwrap();
        let r = extract_binpkg(&pkg, &tmp.fresh_subdir("w-amp"));
        assert!(
            matches!(r, Err(MergeError::Archive(ref m)) if m.contains("uname")),
            "GPKG oversized b'g' uname must fail, got {r:?}"
        );
    }

    // 6. XZ chained LZMA2 filters (2 x LZMA2 with 192 MiB each) rejected cleanly.
    {
        let mut xz = Vec::new();
        xz.extend_from_slice(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
        let sf = [0x00u8, 0x01];
        xz.extend_from_slice(&sf);
        xz.extend_from_slice(&crc32_ieee(&sf).to_le_bytes());
        let bh = [
            0x03u8, 0x01, 0x21, 0x01, 31, 0x21, 0x01, 31, 0x00, 0x00, 0x00, 0x00,
        ];
        xz.extend_from_slice(&bh);
        xz.extend_from_slice(&crc32_ieee(&bh).to_le_bytes());
        xz.push(0x00);
        let mut dec = decompress_reader(Compression::Xz, Box::new(Cursor::new(&xz))).unwrap();
        let mut out = Vec::new();
        assert!(dec.read_to_end(&mut out).is_err());
    }

    eprintln!(
        "[fuzz_deep] 6000 targeted mutations (3000 PAX ok={pax_ok}/err={pax_err}, 2000 num ok={num_ok}/err={num_err}, 1000 manifest ok={mf_ok}/err={mf_err}) in {:?}",
        start.elapsed()
    );
}
