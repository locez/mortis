//! Regression tests for archive, ELF parser, xattr, and VDB hardening:
//! - PAX `mtime > i64::MAX` returns clean archive error instead of panicking
//! - ELF parser rejects integer-overflow offsets, maps RISC-V `lp64f`/`ilp32f`,
//!   and scans multi-hundred-MiB sparse ELF files with bounded seeks/reads
//! - Hardlinked `.gpkg.tar` entries propagate `SCHILY.xattr.*` even when the
//!   hardlink alias sorts alphabetically before the primary entry
//! - Unprivileged `security.capability` xattr failure emits a non-fatal warning
//! - Tar extraction preserves symlink mtime; VDB `CONTENTS` supports `dev ` lines

use std::fs::{self, File};
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression as GzLevel;
use flate2::write::GzEncoder;
use mortis_merge::archive::{extract_binpkg, extract_tar_to_dir};
use mortis_merge::elf::scan_elf_file;
use mortis_merge::vdb_write::{ContentsEntry, format_contents, parse_contents};
use mortis_merge::{
    BinpkgMergeInput, MergeConfig, MergeEngine, MergeError, MergeFeatures, NoopLifecycleHook,
};
use mortis_store::digest::HashAlgo;

const TAR_BLOCK: usize = 512;

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-archelf-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Tar(Vec<u8>);

impl Tar {
    fn raw(
        &mut self,
        name: &str,
        typeflag: u8,
        linkname: &str,
        mode: u32,
        mtime: u64,
        data: &[u8],
    ) {
        let mut h = [0u8; TAR_BLOCK];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[136..148].copy_from_slice(format!("{mtime:011o}\0").as_bytes());
        h[148..156].fill(b' ');
        h[156] = typeflag;
        h[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
        h[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        self.0.extend_from_slice(&h);
        self.0.extend_from_slice(data);
        let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
        self.0.resize(self.0.len() + pad, 0);
    }

    fn pax(&mut self, key: &str, val: &[u8]) {
        let body_len = key.len() + 1 + val.len() + 1;
        let mut total = body_len + 2;
        while format!("{total} ").len() + body_len != total {
            total = format!("{total} ").len() + body_len;
        }
        let mut payload = format!("{total} {key}=").into_bytes();
        payload.extend_from_slice(val);
        payload.push(b'\n');
        self.raw("PaxHeaders/0", b'x', "", 0o644, 0, &payload);
    }

    fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        self.0
    }
}

fn gzip(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), GzLevel::fast());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn wrap_gpkg(dest: &Path, pf: &str, meta_gz: &[u8], img_gz: &[u8]) {
    let mut manifest = String::new();
    let mut outer = Tar::default();
    for (name, data) in [
        ("gpkg-1", &b""[..]),
        ("metadata.tar.gz", meta_gz),
        ("image.tar.gz", img_gz),
    ] {
        let b2 = HashAlgo::Blake2b.hex_digest(data);
        let s512 = HashAlgo::Sha512.hex_digest(data);
        manifest.push_str(&format!(
            "DATA {name} {} BLAKE2B {b2} SHA512 {s512}\n",
            data.len()
        ));
        outer.raw(
            &format!("{pf}/{name}"),
            b'0',
            "",
            0o644,
            1_700_000_000,
            data,
        );
    }
    outer.raw(
        &format!("{pf}/Manifest"),
        b'0',
        "",
        0o644,
        1_700_000_000,
        manifest.as_bytes(),
    );
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(dest, outer.finish()).unwrap();
}

fn minimal_elf(is_64: bool, e_machine: u16, e_flags: u32, soname: &str, needed: &str) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let s_off = strtab.len() as u64;
    strtab.extend_from_slice(soname.as_bytes());
    strtab.push(0);
    let n_off = strtab.len() as u64;
    strtab.extend_from_slice(needed.as_bytes());
    strtab.push(0);

    let ehdr_sz = if is_64 { 64usize } else { 52usize };
    let phdr_sz = if is_64 { 56usize } else { 32usize };
    let dyn_step = if is_64 { 16usize } else { 8usize };
    let w_sz = if is_64 { 8usize } else { 4usize };
    let dyn_off = ehdr_sz + 2 * phdr_sz;
    let dyn_sz = 5 * dyn_step;
    let strtab_off = dyn_off + dyn_sz;
    let vaddr = 0x40_0000u64;
    let total = strtab_off + strtab.len();

    let w_le = |b: &mut [u8], o: usize, v: u64, n: usize| {
        b[o..o + n].copy_from_slice(&v.to_le_bytes()[..n]);
    };
    let mut b = vec![0u8; total];
    b[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if is_64 { 2 } else { 1 }, 1, 1]);
    w_le(&mut b, 16, 3, 2); // ET_DYN
    w_le(&mut b, 18, u64::from(e_machine), 2);
    w_le(&mut b, 20, 1, 4);
    let (phoff_o, flags_o, ehsz_o, phent_o, phnum_o) = if is_64 {
        (32, 48, 52, 54, 56)
    } else {
        (28, 36, 40, 42, 44)
    };
    w_le(&mut b, phoff_o, ehdr_sz as u64, w_sz);
    w_le(&mut b, flags_o, u64::from(e_flags), 4);
    w_le(&mut b, ehsz_o, ehdr_sz as u64, 2);
    w_le(&mut b, phent_o, phdr_sz as u64, 2);
    w_le(&mut b, phnum_o, 2, 2);

    let write_phdr = |buf: &mut [u8], base: usize, ptype: u32, off: u64, va: u64, sz: u64| {
        w_le(buf, base, u64::from(ptype), 4);
        let (o1, o2, o3, o4) = if is_64 {
            (8, 16, 32, 40)
        } else {
            (4, 8, 16, 20)
        };
        w_le(buf, base + o1, off, w_sz);
        w_le(buf, base + o2, va, w_sz);
        w_le(buf, base + o3, sz, w_sz);
        w_le(buf, base + o4, sz, w_sz);
    };
    write_phdr(&mut b, ehdr_sz, 1, 0, vaddr, total as u64);
    write_phdr(
        &mut b,
        ehdr_sz + phdr_sz,
        2,
        dyn_off as u64,
        vaddr + dyn_off as u64,
        dyn_sz as u64,
    );
    let half = dyn_step / 2;
    for (i, (tag, val)) in [
        (1u64, n_off),
        (14, s_off),
        (5, vaddr + strtab_off as u64),
        (10, strtab.len() as u64),
        (0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        w_le(&mut b, dyn_off + i * dyn_step, tag, w_sz);
        w_le(&mut b, dyn_off + i * dyn_step + half, val, w_sz);
    }
    b[strtab_off..].copy_from_slice(&strtab);
    b
}

#[test]
fn pax_mtime_overflow_returns_clean_error_without_panicking() {
    let tmp = Tmp::new("pax-overflow");
    let mut tar = Tar::default();
    tar.pax("mtime", b"18446744073709551615.999999999");
    tar.raw("overflow.txt", b'0', "", 0o644, 0, b"data");
    let raw = tar.finish();

    let err = extract_tar_to_dir(&mut Cursor::new(raw), &tmp.0).unwrap_err();
    assert!(matches!(err, MergeError::Archive(msg) if msg.contains("mtime")));
}

#[test]
fn elf_parser_handles_overflow_offsets_riscv_f_and_300mib_sparse_binary() {
    let tmp = Tmp::new("elf-hardening");

    // 1. Crafted overflow offsets MUST return Ok(None), never panic!
    for (name, mutate) in [
        (
            "phoff-max",
            Box::new(|b: &mut Vec<u8>| b[32..40].copy_from_slice(&u64::MAX.to_le_bytes()))
                as Box<dyn Fn(&mut Vec<u8>)>,
        ),
        (
            "shoff-max",
            Box::new(|b: &mut Vec<u8>| {
                b[32..40].copy_from_slice(&0u64.to_le_bytes()); // force SHT_DYNAMIC path
                b[40..48].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
                b[58..60].copy_from_slice(&64u16.to_le_bytes());
                b[60..62].copy_from_slice(&2u16.to_le_bytes());
            }),
        ),
        (
            "pt-dyn-off-max",
            Box::new(|b: &mut Vec<u8>| {
                let dyn_phdr = 64 + 56;
                b[dyn_phdr + 8..dyn_phdr + 16].copy_from_slice(&u64::MAX.to_le_bytes());
            }),
        ),
    ] {
        let mut bytes = minimal_elf(true, 62, 0, "libok.so.1", "libc.so.6");
        mutate(&mut bytes);
        let p = tmp.0.join(name);
        fs::write(&p, &bytes).unwrap();
        assert_eq!(scan_elf_file(&p, "/usr/lib64/bad.so").unwrap(), None);
    }

    // 2. RISC-V e_flags parity with Portage `multilib_category.py:149-174` (`MERGE-13`):
    //    require `EF_RISCV_RVC` (0x0001) and accept only `lp64`/`lp64d`/`ilp32`/`ilp32d`,
    //    rejecting `lp64f`/`ilp32f` and binaries lacking `EF_RISCV_RVC`.
    for (is_64, flags, want) in [
        (true, 0x0001, Some("riscv_lp64")),
        (true, 0x0005, Some("riscv_lp64d")),
        (false, 0x0001, Some("riscv_ilp32")),
        (false, 0x0005, Some("riscv_ilp32d")),
        (true, 0x0000, None),
        (true, 0x0002, None),
        (true, 0x0003, None),
        (true, 0x0004, None),
        (false, 0x0000, None),
        (false, 0x0002, None),
        (false, 0x0003, None),
        (false, 0x0004, None),
    ] {
        let p = tmp.0.join(format!("rv-{is_64}-{flags}"));
        fs::write(
            &p,
            minimal_elf(is_64, 243, flags, "librv.so.1", "libc.so.6"),
        )
        .unwrap();
        let entry = scan_elf_file(&p, "/usr/lib/librv.so.1").unwrap().unwrap();
        assert_eq!(
            entry.multilib_category.as_deref(),
            want,
            "is_64={is_64} flags={flags:#x}"
        );
    }

    // 3. 300 MiB sparse ELF binary scanned via bounded seeks without reading 300 MiB into RAM!
    let big = tmp.0.join("libbig-unstripped.so");
    let hdr_bytes = minimal_elf(true, 62, 0, "libbig.so.1", "libc.so.6");
    let mut f = File::create(&big).unwrap();
    f.write_all(&hdr_bytes).unwrap();
    f.seek(SeekFrom::Start(300 * 1024 * 1024 - 1)).unwrap();
    f.write_all(&[0u8]).unwrap();
    drop(f);

    let entry = scan_elf_file(&big, "/usr/lib64/libbig.so.1")
        .unwrap()
        .unwrap();
    assert_eq!(entry.soname, "libbig.so.1");
    assert_eq!(entry.needed, vec!["libc.so.6"]);
}

#[test]
fn hardlinked_gpkg_propagates_xattrs_when_alias_sorts_before_primary_and_warns_on_caps() {
    let tmp = Tmp::new("hardlink-xattr");
    let mut meta = Tar::default();
    for (k, v) in [
        ("CATEGORY", "app-misc"),
        ("PF", "hlcap-1.0"),
        ("SLOT", "0"),
        ("EAPI", "8"),
        ("DEFINED_PHASES", "-"),
    ] {
        meta.raw(
            &format!("metadata/{k}"),
            b'0',
            "",
            0o644,
            1_700_000_000,
            format!("{v}\n").as_bytes(),
        );
    }

    // Primary entry sorts AFTER hardlink alias (`zzz_primary` vs `aaa_alias`)!
    let mut img = Tar::default();
    img.pax("SCHILY.xattr.user.mortis_cap", b"cap-ok");
    img.pax(
        "SCHILY.xattr.security.capability",
        b"\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    );
    img.raw(
        "image/usr/bin/zzz_primary",
        b'0',
        "",
        0o755,
        1_700_000_000,
        b"#!/bin/sh\necho hi\n",
    );
    img.raw(
        "image/usr/bin/aaa_alias",
        b'1',
        "image/usr/bin/zzz_primary",
        0o755,
        1_700_000_000,
        b"",
    );

    let pkg = tmp.0.join("pkgs/app-misc/hlcap-1.0-1.gpkg.tar");
    wrap_gpkg(
        &pkg,
        "hlcap-1.0",
        &gzip(&meta.finish()),
        &gzip(&img.finish()),
    );

    // Verify extract_binpkg propagates xattrs to BOTH hardlink aliases.
    let extracted = extract_binpkg(&pkg, &tmp.0.join("extract-check")).unwrap();
    for rel in ["usr/bin/aaa_alias", "usr/bin/zzz_primary"] {
        let attrs = extracted
            .image_xattrs
            .get(Path::new(rel))
            .unwrap_or_else(|| panic!("missing propagated xattrs for {rel}"));
        assert_eq!(
            attrs.get("user.mortis_cap").map(Vec::as_slice),
            Some(&b"cap-ok"[..])
        );
        assert!(attrs.contains_key("security.capability"));
    }

    // End-to-end binpkg merge preserves shared hardlink inode AND emits a
    // non-fatal warning for `security.capability` when unprivileged.
    let root = tmp.0.join("root");
    let cfg = MergeConfig {
        root: root.clone(),
        eroot: root.clone(),
        config_root: root.clone(),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: tmp.0.join("tmp"),
        config_protect: Vec::new(),
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    };
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);
    let res = eng
        .merge_binpkg(&BinpkgMergeInput {
            cpv: "app-misc/hlcap-1.0".into(),
            slot: "0".into(),
            pkg_path: pkg,
            build_id: Some(1),
            repo: Some("gentoo".into()),
            defined_phases: Vec::new(),
        })
        .unwrap();

    let m_alias = fs::symlink_metadata(root.join("usr/bin/aaa_alias")).unwrap();
    let m_prim = fs::symlink_metadata(root.join("usr/bin/zzz_primary")).unwrap();
    assert_eq!(m_alias.ino(), m_prim.ino());

    #[allow(unsafe_code)]
    let is_root = unsafe { libc::geteuid() == 0 };
    if !is_root {
        assert!(
            res.notices
                .iter()
                .any(|n| n.contains("security.capability")),
            "expected non-fatal security.capability warning, got: {:?}",
            res.notices
        );
    }
}

#[test]
fn tar_sets_symlink_mtime_and_vdb_roundtrips_dev_contents_lines() {
    let tmp = Tmp::new("sym-mtime-dev");
    let mut tar = Tar::default();
    let target_mtime = 1_650_000_000u64;
    tar.raw("usr/bin/link", b'2', "target", 0o777, target_mtime, b"");
    extract_tar_to_dir(&mut Cursor::new(tar.finish()), &tmp.0).unwrap();
    let sym_meta = fs::symlink_metadata(tmp.0.join("usr/bin/link")).unwrap();
    assert_eq!(sym_meta.mtime(), target_mtime as i64);

    let contents_txt = "dir /dev\ndev /dev/null\nfif /run/pipe\n";
    let parsed = parse_contents(contents_txt).unwrap();
    assert_eq!(
        parsed,
        vec![
            ContentsEntry::Dir {
                path: "/dev".into()
            },
            ContentsEntry::Dev {
                path: "/dev/null".into()
            },
            ContentsEntry::Fif {
                path: "/run/pipe".into()
            },
        ]
    );
    assert_eq!(format_contents(&parsed), contents_txt);
}
