//! Deterministic fuzz, stress, and adversarial regression suite for
//! `mortis_store::elf` (ELF32/ELF64 LE/BE parser and `NEEDED.ELF.2` parser).
//!
//! Pure-Rust deterministic PRNG (zero extra dependencies) covering 10,000 ELF
//! byte mutations, 5,000 `NEEDED.ELF.2`/helper mutations, a 597-case header/
//! truncation/overflow boundary matrix, and targeted regressions for OOM
//! amplification, token explosion, delimiter/whitespace round-trip corruption,
//! zero-length OOB bypass, unvalidated `sh_link`, `PT_LOAD` clamping,
//! `SHN_XINDEX`, and unterminated `.dynstr` strings.

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::elf::{
    NeededEntry, approx_multilib_category, normalize_elf_path, parse_needed_elf_2,
    parse_needed_elf_2_lenient, scan_elf_file,
};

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

    fn gen_range(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mortis-elf-stress-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        fs::write(&p, data).expect("write test elf");
        p
    }

    fn scan(&self, name: &str, data: &[u8]) -> Option<NeededEntry> {
        let p = self.write(name, data);
        scan_elf_file(&p, &format!("/usr/lib64/{name}")).unwrap()
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn format_needed_elf_2_line(e: &NeededEntry) -> String {
    format!(
        "{};{};{};{};{};{}\n",
        e.arch,
        e.filename,
        e.soname,
        e.runpaths.join(":"),
        e.needed.join(","),
        e.multilib_category.as_deref().unwrap_or("")
    )
}

#[derive(Copy, Clone)]
struct ElfSpec<'a> {
    is_64: bool,
    is_le: bool,
    e_type: u16,
    e_machine: u16,
    e_flags: u32,
    has_interp: bool,
    is_pie_flag: bool,
    use_sht_only: bool,
    soname: Option<&'a [u8]>,
    needed: &'a [&'a [u8]],
    runpath: Option<&'a [u8]>,
    rpath: Option<&'a [u8]>,
}

impl Default for ElfSpec<'_> {
    fn default() -> Self {
        Self {
            is_64: true,
            is_le: true,
            e_type: 3, // ET_DYN
            e_machine: 62,
            e_flags: 0,
            has_interp: false,
            is_pie_flag: false,
            use_sht_only: false,
            soname: Some(b"libdemo.so.1"),
            needed: &[b"libc.so.6"],
            runpath: Some(b"$ORIGIN:/usr/lib64"),
            rpath: None,
        }
    }
}

struct ElfBuf {
    buf: Vec<u8>,
    is_64: bool,
    is_le: bool,
}

impl ElfBuf {
    fn new(len: usize, is_64: bool, is_le: bool) -> Self {
        Self {
            buf: vec![0u8; len],
            is_64,
            is_le,
        }
    }

    fn from_vec(buf: Vec<u8>, is_64: bool, is_le: bool) -> Self {
        Self { buf, is_64, is_le }
    }

    fn w(&self) -> usize {
        if self.is_64 { 8 } else { 4 }
    }

    fn int(&mut self, off: usize, val: u64, width: usize) {
        let raw = if self.is_le {
            val.to_le_bytes()
        } else {
            val.to_be_bytes()
        };
        let src = if self.is_le {
            &raw[..width]
        } else {
            &raw[8 - width..]
        };
        self.buf[off..off + width].copy_from_slice(src);
    }

    fn ehdr(&mut self, spec: &ElfSpec<'_>, phoff: u64, phnum: u16, shoff: u64, shnum: u16) {
        let (eh_sz, ph_sz, sh_sz) = if self.is_64 {
            (64, 56, 64)
        } else {
            (52, 32, 40)
        };
        let w = self.w();
        self.buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        self.buf[4] = if self.is_64 { 2 } else { 1 };
        self.buf[5] = if self.is_le { 1 } else { 2 };
        self.buf[6] = 1;
        self.int(16, u64::from(spec.e_type), 2);
        self.int(18, u64::from(spec.e_machine), 2);
        self.int(20, 1, 4);
        let (po, so, fl, eh, pe, pn, se, sn) = if self.is_64 {
            (32, 40, 48, 52, 54, 56, 58, 60)
        } else {
            (28, 32, 36, 40, 42, 44, 46, 48)
        };
        self.int(po, phoff, w);
        self.int(so, shoff, w);
        self.int(fl, u64::from(spec.e_flags), 4);
        self.int(eh, eh_sz, 2);
        self.int(pe, ph_sz, 2);
        self.int(pn, u64::from(phnum), 2);
        self.int(se, sh_sz, 2);
        self.int(sn, u64::from(shnum), 2);
    }

    fn phdr(&mut self, base: usize, p_type: u32, p_offset: u64, p_vaddr: u64, p_filesz: u64) {
        let w = self.w();
        self.int(base, u64::from(p_type), 4);
        let (o_off, o_va, o_fsz, o_msz) = if self.is_64 {
            (8, 16, 32, 40)
        } else {
            (4, 8, 16, 20)
        };
        self.int(base + o_off, p_offset, w);
        self.int(base + o_va, p_vaddr, w);
        self.int(base + o_fsz, p_filesz, w);
        self.int(base + o_msz, p_filesz, w);
    }

    fn shdr(&mut self, base: usize, sh_type: u32, sh_offset: u64, sh_size: u64, sh_link: u32) {
        let w = self.w();
        self.int(base + 4, u64::from(sh_type), 4);
        let (o_off, o_sz, o_link) = if self.is_64 {
            (24, 32, 40)
        } else {
            (16, 20, 24)
        };
        self.int(base + o_off, sh_offset, w);
        self.int(base + o_sz, sh_size, w);
        self.int(base + o_link, u64::from(sh_link), 4);
    }

    fn dyn_entries(&mut self, off: usize, entries: &[(u64, u64)]) {
        let w = self.w();
        let step = 2 * w;
        for (i, &(tag, val)) in entries.iter().enumerate() {
            self.int(off + i * step, tag, w);
            self.int(off + i * step + w, val, w);
        }
    }
}

fn build_elf(spec: ElfSpec<'_>) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut intern = |bytes: &[u8]| -> u64 {
        let off = strtab.len() as u64;
        strtab.extend_from_slice(bytes);
        strtab.push(0);
        off
    };

    let mut dyn_entries: Vec<(u64, u64)> = spec.needed.iter().map(|n| (1, intern(n))).collect();
    if let Some(s) = spec.soname {
        dyn_entries.push((14, intern(s)));
    }
    if let Some(r) = spec.runpath {
        dyn_entries.push((29, intern(r)));
    }
    if let Some(r) = spec.rpath {
        dyn_entries.push((15, intern(r)));
    }
    if spec.is_pie_flag {
        dyn_entries.push((0x6fff_fffb, 0x0800_0000));
    }

    let (eh_sz, ph_sz, sh_sz, step) = if spec.is_64 {
        (64usize, 56usize, 64usize, 16usize)
    } else {
        (52, 32, 40, 8)
    };

    if spec.use_sht_only {
        dyn_entries.push((0, 0));
        let (dyn_off, dyn_sz) = (eh_sz, dyn_entries.len() * step);
        let str_off = dyn_off + dyn_sz;
        let sh_off = str_off + strtab.len();
        let mut e = ElfBuf::new(sh_off + 3 * sh_sz, spec.is_64, spec.is_le);
        e.ehdr(&spec, 0, 0, sh_off as u64, 3);
        e.dyn_entries(dyn_off, &dyn_entries);
        e.buf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
        e.shdr(sh_off + sh_sz, 6, dyn_off as u64, dyn_sz as u64, 2);
        e.shdr(
            sh_off + 2 * sh_sz,
            3,
            str_off as u64,
            strtab.len() as u64,
            0,
        );
        return e.buf;
    }

    let phnum = if spec.has_interp { 3 } else { 2 };
    let dyn_off = eh_sz + phnum * ph_sz;
    let dyn_sz = (dyn_entries.len() + 3) * step;
    let str_off = dyn_off + dyn_sz;
    let vaddr: u64 = 0x40_0000;
    let total = str_off + strtab.len();

    dyn_entries.push((5, vaddr + str_off as u64));
    dyn_entries.push((10, strtab.len() as u64));
    dyn_entries.push((0, 0));

    let mut e = ElfBuf::new(total, spec.is_64, spec.is_le);
    e.ehdr(&spec, eh_sz as u64, phnum as u16, 0, 0);
    e.phdr(eh_sz, 1, 0, vaddr, total as u64);
    e.phdr(
        eh_sz + ph_sz,
        2,
        dyn_off as u64,
        vaddr + dyn_off as u64,
        dyn_sz as u64,
    );
    if spec.has_interp {
        e.phdr(eh_sz + 2 * ph_sz, 3, 0, vaddr, 0);
    }
    e.dyn_entries(dyn_off, &dyn_entries);
    e.buf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
    e.buf
}

fn build_raw_dyn_elf(
    is_64: bool,
    is_le: bool,
    dyn_entries: &[(u64, u64)],
    strtab: &[u8],
    strsz_override: Option<Option<u64>>,
    trailing_non_load: &[u8],
) -> Vec<u8> {
    let (eh_sz, ph_sz, step) = if is_64 { (64, 56, 16) } else { (52, 32, 8) };
    let emit_strsz = strsz_override.unwrap_or(Some(strtab.len() as u64));
    let mut all_dyn = dyn_entries.to_vec();
    let dyn_off = eh_sz + 2 * ph_sz;
    let dyn_sz = (all_dyn.len() + 2 + usize::from(emit_strsz.is_some())) * step;
    let str_off = dyn_off + dyn_sz;
    let load_sz = str_off + strtab.len();
    let vaddr: u64 = 0x40_0000;

    all_dyn.push((5, vaddr + str_off as u64));
    if let Some(sz) = emit_strsz {
        all_dyn.push((10, sz));
    }
    all_dyn.push((0, 0));

    let mut e = ElfBuf::new(load_sz + trailing_non_load.len(), is_64, is_le);
    let spec = ElfSpec {
        is_64,
        is_le,
        e_machine: if is_64 { 62 } else { 3 },
        ..Default::default()
    };
    e.ehdr(&spec, eh_sz as u64, 2, 0, 0);
    e.phdr(eh_sz, 1, 0, vaddr, load_sz as u64);
    e.phdr(
        eh_sz + ph_sz,
        2,
        dyn_off as u64,
        vaddr + dyn_off as u64,
        dyn_sz as u64,
    );
    e.dyn_entries(dyn_off, &all_dyn);
    e.buf[str_off..str_off + strtab.len()].copy_from_slice(strtab);
    e.buf[load_sz..].copy_from_slice(trailing_non_load);
    e.buf
}

fn mutate_elf_bytes(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    const U16S: [u16; 9] = [0, 1, 31, 32, 55, 56, 0xfeff, 0xff00, 0xffff];
    const U64S: [u64; 11] = [
        0,
        1,
        51,
        52,
        64,
        0x7fff_ffff,
        0xffff_ffff,
        i64::MAX as u64,
        u64::MAX - 64,
        u64::MAX - 8,
        u64::MAX,
    ];
    let mut buf = base.to_vec();
    for _ in 0..=rng.gen_range(5) {
        if buf.is_empty() {
            buf.resize(1 + rng.gen_range(96), rng.next_u8());
            continue;
        }
        match rng.gen_range(8) {
            0 => {
                let i = rng.gen_range(buf.len());
                buf[i] ^= 1u8 << rng.gen_range(8);
            }
            1 => {
                let i = rng.gen_range(buf.len());
                buf[i] = rng.next_u8();
            }
            2 if buf.len() >= 2 => {
                let i = rng.gen_range(buf.len() - 1);
                let v = U16S[rng.gen_range(U16S.len())];
                let b = if rng.gen_range(2) == 0 {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                buf[i..i + 2].copy_from_slice(&b);
            }
            3 if buf.len() >= 8 => {
                let i = rng.gen_range(buf.len() - 7);
                let v = U64S[rng.gen_range(U64S.len())];
                let b = if rng.gen_range(2) == 0 {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                buf[i..i + 8].copy_from_slice(&b);
            }
            4 => {
                let n = rng.gen_range(buf.len());
                buf.truncate(n);
            }
            5 => {
                let extra = 1 + rng.gen_range(256);
                if buf.len() + extra <= 4096 {
                    let fill = match rng.gen_range(4) {
                        0 => 0x00,
                        1 => 0xff,
                        2 => b',',
                        _ => rng.next_u8(),
                    };
                    buf.resize(buf.len() + extra, fill);
                }
            }
            6 if buf.len() >= 64 => {
                const OFFS: [usize; 15] =
                    [4, 5, 16, 18, 28, 32, 40, 42, 44, 46, 48, 54, 56, 58, 60];
                let o = OFFS[rng.gen_range(OFFS.len())];
                let v = U16S[rng.gen_range(U16S.len())];
                buf[o..o + 2].copy_from_slice(&v.to_le_bytes());
            }
            _ => {
                let src = rng.gen_range(buf.len());
                let dst = rng.gen_range(buf.len());
                let len = (1 + rng.gen_range(32))
                    .min(buf.len() - src)
                    .min(buf.len() - dst);
                let chunk = buf[src..src + len].to_vec();
                buf[dst..dst + len].copy_from_slice(&chunk);
            }
        }
    }
    buf
}

fn seed_elf_corpus() -> Vec<Vec<u8>> {
    let d = ElfSpec::default();
    let mut out: Vec<Vec<u8>> = [
        (true, true, 62u16, 0u32, false),
        (true, true, 62, 0, true),
        (true, false, 21, 0, false),
        (true, false, 43, 0, true),
        (false, true, 3, 0, false),
        (false, true, 243, 0x0003, false),
        (false, true, 62, 0, true),
        (false, false, 8, 0x0000_1000, false),
        (false, false, 2, 0, true),
    ]
    .into_iter()
    .map(|(is_64, is_le, e_machine, e_flags, use_sht_only)| {
        build_elf(ElfSpec {
            is_64,
            is_le,
            e_machine,
            e_flags,
            use_sht_only,
            ..d
        })
    })
    .collect();
    for spec in [
        ElfSpec {
            e_type: 2,
            soname: None,
            runpath: None,
            rpath: Some(b"/opt/lib:/usr/local/lib"),
            ..d
        },
        ElfSpec {
            has_interp: true,
            soname: None,
            ..d
        },
        ElfSpec {
            is_pie_flag: true,
            soname: None,
            ..d
        },
        ElfSpec {
            soname: None,
            needed: &[],
            runpath: None,
            ..d
        },
    ] {
        out.push(build_elf(spec));
    }
    out
}

// ---------------------------------------------------------------------------
// Suite 1: Deterministic byte-mutation fuzzing of `scan_elf_file`
// ---------------------------------------------------------------------------

#[test]
fn fuzz_scan_elf_file_byte_mutations_no_panic_and_roundtrips() {
    const SEED: u64 = 0xE1F0_57A5_5EED_0001;
    const ITERATIONS: usize = 10_000;

    let tmp = TmpDir::new("fuzz-scan");
    let scratch = tmp.0.join("mut.elf");
    let corpus = seed_elf_corpus();
    let mut rng = Rng::new(SEED);
    let (mut some_n, mut none_n, mut err_n) = (0usize, 0usize, 0usize);

    for iter in 0..ITERATIONS {
        let base = &corpus[rng.gen_range(corpus.len())];
        let mutated = mutate_elf_bytes(&mut rng, base);
        fs::write(&scratch, &mutated).expect("write mutated elf");

        match scan_elf_file(&scratch, "/usr/lib64/fuzz.so") {
            Ok(Some(entry)) => {
                some_n += 1;
                let line = format_needed_elf_2_line(&entry);
                let parsed = parse_needed_elf_2(&line)
                    .unwrap_or_else(|e| panic!("iter {iter}: invalid NEEDED.ELF.2 {line:?}: {e}"));
                assert_eq!(
                    parsed.as_slice(),
                    std::slice::from_ref(&entry),
                    "iter {iter}: NEEDED.ELF.2 round-trip mismatch for {line:?}"
                );
            }
            Ok(None) => none_n += 1,
            Err(_) => err_n += 1,
        }
    }
    assert_eq!(some_n + none_n + err_n, ITERATIONS);
    assert!(some_n > 0 && none_n > 0);
}

// ---------------------------------------------------------------------------
// Suite 2: Deterministic fuzzing of `NEEDED.ELF.2` & path/category helpers
// ---------------------------------------------------------------------------

#[test]
fn fuzz_needed_elf_2_and_helpers_no_panic() {
    const SEED: u64 = 0xE1F0_57A5_5EED_0002;
    const ITERATIONS: usize = 5_000;

    let mut rng = Rng::new(SEED);
    let alphabet: &[&str] = &[
        "X86_64",
        "386",
        "AARCH64",
        "RISCV",
        "MIPS",
        "/usr/lib64/liba.so",
        "libfoo.so.1",
        "libc.so.6",
        "  -  ",
        ";",
        ":",
        ",",
        "\n",
        "\r",
        "\r\n",
        "\0",
        " ",
        "\t",
        "..",
        "/",
        "$ORIGIN",
        "x86_64",
        "中文",
        "🦀",
        "\u{00A0}",
        "\u{2028}",
        "",
    ];

    for _ in 0..ITERATIONS {
        let mut s = String::new();
        for _ in 0..=rng.gen_range(24) {
            s.push_str(alphabet[rng.gen_range(alphabet.len())]);
        }
        let lenient = parse_needed_elf_2_lenient(&s);
        if let Ok(strict) = parse_needed_elf_2(&s) {
            assert_eq!(strict, lenient);
            for entry in &strict {
                let _ = entry.effective_category();
            }
        }
        let norm = normalize_elf_path(&s);
        assert!(norm.starts_with('/'));
        assert!(
            !Path::new(&norm)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        );
        let _ = approx_multilib_category(&s);
    }
}

// ---------------------------------------------------------------------------
// Suite 3: Structured adversarial headers, truncations & integer boundaries
// ---------------------------------------------------------------------------

#[test]
fn adversarial_headers_truncations_and_overflow_matrix() {
    let tmp = TmpDir::new("adv-matrix");
    let scratch = tmp.0.join("case.elf");
    let u64_edges = [
        0u64,
        1,
        52,
        64,
        u32::MAX as u64,
        i64::MAX as u64,
        u64::MAX - 64,
        u64::MAX - 7,
        u64::MAX,
    ];
    let u16_edges = [
        0u16, 1, 31, 32, 39, 40, 55, 56, 63, 64, 0xfeff, 0xff00, 0xffff,
    ];

    for is_64 in [false, true] {
        for is_le in [false, true] {
            let base = build_elf(ElfSpec {
                is_64,
                is_le,
                e_machine: if is_64 { 62 } else { 3 },
                ..Default::default()
            });
            for len in 0..=64 {
                fs::write(&scratch, &base[..len.min(base.len())]).unwrap();
                assert_eq!(scan_elf_file(&scratch, "/usr/lib/trunc.so").unwrap(), None);
            }

            let w = if is_64 { 8 } else { 4 };
            let (po, so, pe, pn, se, sn, ss) = if is_64 {
                (32, 40, 54, 56, 58, 60, 62)
            } else {
                (28, 32, 42, 44, 46, 48, 50)
            };
            for &off in &u64_edges {
                let mut e = ElfBuf::from_vec(base.clone(), is_64, is_le);
                e.int(po, off, w);
                fs::write(&scratch, &e.buf).unwrap();
                let _ = scan_elf_file(&scratch, "/usr/lib/edge.so").unwrap();

                let mut e2 = ElfBuf::from_vec(base.clone(), is_64, is_le);
                e2.int(po, 0, w);
                e2.int(so, off, w);
                e2.int(se, if is_64 { 64 } else { 40 }, 2);
                e2.int(sn, 2, 2);
                fs::write(&scratch, &e2.buf).unwrap();
                let _ = scan_elf_file(&scratch, "/usr/lib/edge.so").unwrap();
            }
            for &cnt in &u16_edges {
                for field_off in [pe, pn, se, sn, ss] {
                    let mut e = ElfBuf::from_vec(base.clone(), is_64, is_le);
                    e.int(field_off, u64::from(cnt), 2);
                    fs::write(&scratch, &e.buf).unwrap();
                    let _ = scan_elf_file(&scratch, "/usr/lib/edge.so").unwrap();
                }
            }

            // PT_LOAD vaddr/offset wraparound, OOB DT_* offsets, and DT_RUNPATH=u64::MAX suppressing DT_RPATH.
            let raw = build_raw_dyn_elf(
                is_64,
                is_le,
                &[
                    (1, 0),
                    (1, u64::MAX),
                    (1, u32::MAX as u64),
                    (14, u64::MAX),
                    (29, u64::MAX),
                    (15, 1),
                ],
                b"\0/valid/rpath\0\x80\xc0\xaf\xff\0",
                Some(Some(u64::MAX)),
                &[],
            );
            let parsed = scan_elf_file(&tmp.write("rpath_sup.so", &raw), "/usr/lib/rpath_sup.so")
                .unwrap()
                .unwrap();
            assert!(
                parsed.runpaths.is_empty(),
                "OOB DT_RUNPATH must suppress DT_RPATH"
            );

            let mut e = ElfBuf::from_vec(raw, is_64, is_le);
            e.phdr(
                if is_64 { 64 } else { 52 },
                1,
                u64::MAX - 4,
                u64::MAX - 15,
                32,
            );
            fs::write(&scratch, &e.buf).unwrap();
            let _ = scan_elf_file(&scratch, "/usr/lib/wrap.so").unwrap();
        }
    }

    // 64 MiB sparse ELF with overflow offsets.
    let sparse = tmp.0.join("sparse-64m.elf");
    let mut e = ElfBuf::from_vec(build_elf(ElfSpec::default()), true, true);
    e.int(32, u64::MAX - 8, 8);
    e.int(40, u64::MAX - 8, 8);
    e.int(58, 64, 2);
    e.int(60, 0xffff, 2);
    {
        let mut f = File::create(&sparse).unwrap();
        f.write_all(&e.buf).unwrap();
        f.seek(SeekFrom::Start(64 * 1024 * 1024 - 1)).unwrap();
        f.write_all(&[0u8]).unwrap();
    }
    assert_eq!(
        scan_elf_file(&sparse, "/usr/lib64/sparse.so").unwrap(),
        None
    );
}

// ---------------------------------------------------------------------------
// Suite 4: Targeted security & correctness regressions (Bugs 1-8)
// ---------------------------------------------------------------------------

#[test]
fn reg_bug1_dt_needed_quadratic_oom_and_budget_caps() {
    let tmp = TmpDir::new("bug1-oom");
    const CAP: usize = 1024 * 1024;

    // (A) Duplicate offset 0 & (B) distinct offsets 0..2048 over 16 KiB strtab (> token cap).
    let mut big_ascii = vec![b'A'; 16 * 1024 - 1];
    big_ascii.push(0);
    let elf_dup = build_raw_dyn_elf(false, true, &vec![(1, 0); 2048], &big_ascii, None, &[]);
    assert!(tmp.scan("dup.so", &elf_dup).unwrap().needed.is_empty());

    let distinct: Vec<(u64, u64)> = (0..2048u64).map(|o| (1, o)).collect();
    let elf_dist = build_raw_dyn_elf(false, true, &distinct, &big_ascii, None, &[]);
    assert!(tmp.scan("dist.so", &elf_dist).unwrap().needed.is_empty());

    // (C) Unterminated invalid UTF-8 0xFF strtab (3x expansion bomb).
    let elf_ff = build_raw_dyn_elf(
        true,
        true,
        &vec![(1, 0); 1024],
        &vec![0xffu8; 16 * 1024],
        None,
        &[],
    );
    assert!(tmp.scan("ff.so", &elf_ff).unwrap().needed.is_empty());

    // (D) Valid 4,095-byte NUL-terminated tokens (<= token cap) x 512 -> hits 1 MiB cumulative cap.
    let mut tok_4k = vec![b'B'; 4095];
    tok_4k.push(0);
    let elf_cum = build_raw_dyn_elf(false, true, &vec![(1, 0); 512], &tok_4k, None, &[]);
    let e_cum = tmp.scan("cum.so", &elf_cum).unwrap();
    let total_bytes: usize = e_cum.needed.iter().map(String::len).sum();
    assert_eq!(e_cum.needed.len(), 256);
    assert!(total_bytes <= CAP);

    // (E) Entry count cap: 5,000 short valid DT_NEEDED entries capped at 4,096.
    let elf_cnt = build_raw_dyn_elf(false, true, &vec![(1, 0); 5000], b"a.so\0", None, &[]);
    assert_eq!(tmp.scan("cnt.so", &elf_cnt).unwrap().needed.len(), 4_096);
}

#[test]
fn reg_bug2_dt_runpath_token_and_raw_length_caps() {
    let tmp = TmpDir::new("bug2-rpath");

    // 65,535B of "a:a:a:..." (within 64 KiB raw cap) -> capped at 1,024 entries.
    let mut strtab = Vec::with_capacity(65_536);
    for i in 0..32_768 {
        if i > 0 {
            strtab.push(b':');
        }
        strtab.push(b'a');
    }
    strtab.push(0);
    let elf = build_raw_dyn_elf(true, true, &[(29, 0)], &strtab, None, &[]);
    assert_eq!(tmp.scan("rpath.so", &elf).unwrap().runpaths.len(), 1_024);

    // 80 KiB raw DT_RUNPATH (> 64 KiB raw cap) -> rejected cleanly.
    let mut huge = vec![b'x'; 80 * 1024];
    huge.push(0);
    let elf_huge = build_raw_dyn_elf(true, true, &[(29, 0)], &huge, None, &[]);
    assert!(
        tmp.scan("rpath_huge.so", &elf_huge)
            .unwrap()
            .runpaths
            .is_empty()
    );
}

#[test]
fn reg_bug3_needed_elf_2_roundtrip_delimiter_and_whitespace_filtering() {
    let tmp = TmpDir::new("bug3-delim");
    let elf = build_elf(ElfSpec {
        soname: Some(b"  libspaced.so  "),
        needed: &[
            b"liba.so,libsmuggled.so",
            b"   ",
            b" libc.so.6 ",
            b"libok.so.1",
        ],
        runpath: Some(b"  -  :/opt/a,b/lib:/bad : /usr/lib64"),
        ..Default::default()
    });
    let entry = tmp.scan("delim.so", &elf).unwrap();
    assert_eq!(entry.soname, "");
    assert_eq!(entry.needed, vec!["libok.so.1"]);
    assert_eq!(entry.runpaths, vec!["/opt/a,b/lib"]);
    assert_eq!(
        parse_needed_elf_2(&format_needed_elf_2_line(&entry)).unwrap(),
        vec![entry]
    );

    let elf_comma = build_elf(ElfSpec {
        soname: Some(b"liba.so,libb.so"),
        ..Default::default()
    });
    assert_eq!(tmp.scan("comma.so", &elf_comma).unwrap().soname, "");
}

#[test]
fn reg_bug4_zero_len_oob_offset_rejected() {
    let tmp = TmpDir::new("bug4-zero-oob");

    let mut pt = ElfBuf::from_vec(build_elf(ElfSpec::default()), true, true);
    pt.phdr(64 + 56, 2, u64::MAX, 0x40_0000, 0);
    assert_eq!(tmp.scan("pt.so", &pt.buf), None);

    let mut sh = ElfBuf::from_vec(
        build_elf(ElfSpec {
            use_sht_only: true,
            ..Default::default()
        }),
        true,
        true,
    );
    let sh_off = u64::from_le_bytes(sh.buf[40..48].try_into().unwrap()) as usize;
    sh.shdr(sh_off + 64, 6, u64::MAX, 0, 2);
    assert_eq!(tmp.scan("sh.so", &sh.buf), None);
}

#[test]
fn reg_bug5_sht_dynamic_validates_sh_link_target() {
    let tmp = TmpDir::new("bug5-shlink");
    let spec = ElfSpec {
        use_sht_only: true,
        soname: Some(b"from_bad_shdr.so"),
        needed: &[b"fake_dep.so"],
        runpath: None,
        ..Default::default()
    };

    // (A) sh_link == 0 (SHT_NULL) populated with fake offset/size.
    let mut e_null = ElfBuf::from_vec(build_elf(spec), true, true);
    let sh_off = u64::from_le_bytes(e_null.buf[40..48].try_into().unwrap()) as usize;
    let str_off = u64::from_le_bytes(e_null.buf[sh_off + 152..sh_off + 160].try_into().unwrap());
    let str_sz = u64::from_le_bytes(e_null.buf[sh_off + 160..sh_off + 168].try_into().unwrap());
    e_null.shdr(sh_off, 0, str_off, str_sz, 0);
    e_null.int(sh_off + 104, 0, 4);
    assert!(tmp.scan("null.so", &e_null.buf).unwrap().needed.is_empty());

    // (B) sh_link == 2 pointing to SHT_NOBITS (8).
    let mut e_nobits = ElfBuf::from_vec(build_elf(spec), true, true);
    let sh_off2 = u64::from_le_bytes(e_nobits.buf[40..48].try_into().unwrap()) as usize;
    e_nobits.int(sh_off2 + 132, 8, 4);
    assert!(
        tmp.scan("nobits.so", &e_nobits.buf)
            .unwrap()
            .needed
            .is_empty()
    );
}

#[test]
fn reg_bug6_missing_or_inflated_dt_strsz_clamped_to_pt_load() {
    let tmp = TmpDir::new("bug6-ptload");

    for strsz in [Some(None), Some(Some(u64::MAX))] {
        let elf = build_raw_dyn_elf(
            true,
            true,
            &[(1, 0)],
            b"inside_",
            strsz,
            b"OUTSIDE_PT_LOAD.so\0",
        );
        assert!(tmp.scan("bleed.so", &elf).unwrap().needed.is_empty());

        let ok = build_raw_dyn_elf(
            true,
            true,
            &[(1, 0)],
            b"inside.so\0",
            strsz,
            b"OUTSIDE_PT_LOAD.so\0",
        );
        assert_eq!(tmp.scan("ok.so", &ok).unwrap().needed, vec!["inside.so"]);
    }
}

#[test]
fn reg_bug7_shn_xindex_extended_section_numbering_and_bounds() {
    let tmp = TmpDir::new("bug7-xindex");

    for (sh0_type, bad_shnum) in [
        (0u32, 0u64),
        (0, 1),
        (0, u64::MAX / 64 + 1),
        (0, 262_145),
        (0, u64::MAX),
        (1, 0xff00),
    ] {
        let mut adv = ElfBuf::new(128, true, true);
        adv.ehdr(&ElfSpec::default(), 0, 0, 64, 0);
        adv.shdr(64, sh0_type, 0, bad_shnum, 0);
        assert_eq!(tmp.scan("adv.so", &adv.buf), None);
    }

    for is_64 in [true, false] {
        let shnum: usize = 0xff00;
        let (eh_sz, sh_sz, step) = if is_64 { (64, 64, 16) } else { (52, 40, 8) };
        let strtab = b"\0libxindex.so.1\0libc.so.6\0";
        let dyn_entries: [(u64, u64); 3] = [(14, 1), (1, 16), (0, 0)];
        let (dyn_off, dyn_sz) = (eh_sz, dyn_entries.len() * step);
        let str_off = dyn_off + dyn_sz;
        let sh_off = str_off + strtab.len();
        let mut e = ElfBuf::new(sh_off + shnum * sh_sz, is_64, true);
        let spec = ElfSpec {
            is_64,
            e_machine: if is_64 { 62 } else { 3 },
            ..Default::default()
        };
        e.ehdr(&spec, 0, 0, sh_off as u64, 0);
        e.dyn_entries(dyn_off, &dyn_entries);
        e.buf[str_off..str_off + strtab.len()].copy_from_slice(strtab);
        e.shdr(sh_off, 0, 0, shnum as u64, 0);
        e.shdr(
            sh_off + (shnum - 2) * sh_sz,
            6,
            dyn_off as u64,
            dyn_sz as u64,
            (shnum - 1) as u32,
        );
        e.shdr(
            sh_off + (shnum - 1) * sh_sz,
            3,
            str_off as u64,
            strtab.len() as u64,
            0,
        );

        let entry = tmp
            .scan("xindex.so", &e.buf)
            .expect("valid SHN_XINDEX ELF should parse");
        assert_eq!(entry.soname, "libxindex.so.1");
        assert_eq!(entry.needed, vec!["libc.so.6"]);
    }
}

#[test]
fn reg_bug8_unterminated_dynstr_cstr_rejected() {
    let tmp = TmpDir::new("bug8-nonul");
    let elf = build_raw_dyn_elf(true, true, &[(1, 0), (14, 0)], b"libtrunc.so", None, &[]);
    let entry = tmp.scan("nonul.so", &elf).unwrap();
    assert!(entry.needed.is_empty());
    assert!(entry.soname.is_empty());
}
