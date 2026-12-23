//! Integration tests for `mortis_merge::archive` and `mortis_merge::vdb_write`.

use std::fs::{self, Permissions};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_merge::MergeError;
use mortis_merge::archive::{
    Compression, decompress_reader, extract_binpkg, extract_tar_to_dir, extract_tar_with_xattrs,
    probe_compression,
};
use mortis_merge::vdb_write::{
    ContentsEntry, commit_vdb_dir, consolidate_metadata_file, format_contents, next_counter,
    parse_contents, stage_vdb_dir, write_binpkg_md5,
};
use mortis_store::digest::HashAlgo;
use mortis_store::vdb::load_vdb;

const TAR_BLOCK: usize = 512;
const USTAR_MAGIC: &[u8; 8] = b"ustar\x0000";
const GNU_MAGIC: &[u8; 8] = b"ustar  \0";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-merge-test-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Restore write bits on any 0555 test directories so cleanup succeeds.
        fn make_writable(dir: &Path) {
            let _ = fs::set_permissions(dir, Permissions::from_mode(0o755));
            if let Ok(rd) = fs::read_dir(dir) {
                for entry in rd.flatten() {
                    if entry.file_type().is_ok_and(|t| t.is_dir()) {
                        make_writable(&entry.path());
                    }
                }
            }
        }
        make_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct TarBuilder(Vec<u8>);

impl TarBuilder {
    fn raw_entry(
        &mut self,
        name: &str,
        typeflag: u8,
        mode_mtime: (u32, u64),
        linkname: &str,
        data: &[u8],
        magic: &[u8; 8],
    ) {
        let (mode, mtime) = mode_mtime;
        let mut hdr = [0u8; TAR_BLOCK];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(format!("{mtime:011o}\0").as_bytes());
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let lb = linkname.as_bytes();
        hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        hdr[257..265].copy_from_slice(magic);
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());

        self.0.extend_from_slice(&hdr);
        self.0.extend_from_slice(data);
        let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
        self.0.resize(self.0.len() + pad, 0);
    }

    fn file(&mut self, name: &str, mode: u32, mtime: u64, data: &[u8]) {
        self.raw_entry(name, b'0', (mode, mtime), "", data, USTAR_MAGIC);
    }

    fn dir(&mut self, name: &str, mode: u32, mtime: u64) {
        self.raw_entry(name, b'5', (mode, mtime), "", b"", USTAR_MAGIC);
    }

    fn symlink(&mut self, name: &str, target: &str) {
        self.raw_entry(name, b'2', (0o777, 1_700_000_000), target, b"", USTAR_MAGIC);
    }

    fn hardlink(&mut self, name: &str, target: &str) {
        self.raw_entry(name, b'1', (0o644, 1_700_000_000), target, b"", USTAR_MAGIC);
    }

    fn pax(&mut self, records: &[(&str, &[u8])]) {
        let mut payload = Vec::new();
        for &(k, v) in records {
            let body_len = k.len() + 1 + v.len() + 1;
            let mut total = body_len + 2;
            loop {
                let actual = format!("{total} ").len() + body_len;
                if actual == total {
                    break;
                }
                total = actual;
            }
            payload.extend_from_slice(format!("{total} {k}=").as_bytes());
            payload.extend_from_slice(v);
            payload.push(b'\n');
        }
        self.raw_entry("PaxHeaders/0", b'x', (0o644, 0), "", &payload, USTAR_MAGIC);
    }

    fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        self.0
    }
}

fn build_unsigned_gpkg(prefix: &str, members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut manifest = String::new();
    let mut tb = TarBuilder::default();
    for &(name, data) in members {
        let b2 = HashAlgo::Blake2b.hex_digest(data);
        let s512 = HashAlgo::Sha512.hex_digest(data);
        manifest.push_str(&format!(
            "DATA {name} {} BLAKE2B {b2} SHA512 {s512}\n",
            data.len()
        ));
        tb.file(&format!("{prefix}/{name}"), 0o644, 1_700_000_000, data);
    }
    tb.file(
        &format!("{prefix}/Manifest"),
        0o644,
        1_700_000_000,
        manifest.as_bytes(),
    );
    tb.finish()
}

fn decompress_all(comp: Compression, bytes: Vec<u8>) -> Vec<u8> {
    let mut dec = decompress_reader(comp, Box::new(Cursor::new(bytes))).unwrap();
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn probe_and_decompress_all_five_codecs_including_multiframe() {
    assert_eq!(probe_compression(b""), Compression::None);
    assert_eq!(probe_compression(b"plain tar"), Compression::None);
    assert_eq!(probe_compression(&[0x1f, 0x8b, 0x08]), Compression::Gzip);
    assert_eq!(probe_compression(b"BZh91AY"), Compression::Bzip2);
    assert_eq!(probe_compression(b"BZh"), Compression::Bzip2);
    assert_eq!(
        probe_compression(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x01]),
        Compression::Xz
    );
    assert_eq!(
        probe_compression(&[0x28, 0xb5, 0x2f, 0xfd, 0x00]),
        Compression::Zstd
    );
    assert_eq!(
        probe_compression(&[0x50, 0x2a, 0x4d, 0x18, 0x04, 0, 0, 0]),
        Compression::Zstd
    );

    let part_a = b"mortis pure-rust decompression stream part A\n".repeat(64);
    let part_b = b"mortis pure-rust decompression stream part B\n".repeat(48);
    let expected = [part_a.as_slice(), part_b.as_slice()].concat();

    // 1. Plain
    assert_eq!(
        decompress_all(Compression::None, expected.clone()),
        expected
    );

    // 2. Multi-member gzip
    let mut gz = Vec::new();
    for part in [&part_a, &part_b] {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(part).unwrap();
        gz.extend_from_slice(&enc.finish().unwrap());
    }
    assert_eq!(probe_compression(&gz), Compression::Gzip);
    assert_eq!(decompress_all(Compression::Gzip, gz), expected);

    // 3. Multi-stream bzip2
    let mut bz = Vec::new();
    for part in [&part_a, &part_b] {
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        enc.write_all(part).unwrap();
        bz.extend_from_slice(&enc.finish().unwrap());
    }
    assert_eq!(probe_compression(&bz), Compression::Bzip2);
    assert_eq!(decompress_all(Compression::Bzip2, bz), expected);

    // 4. Multi-stream xz with 4-byte NUL stream padding
    let mut xz = Vec::new();
    lzma_rs::xz_compress(&mut Cursor::new(&part_a), &mut xz).unwrap();
    xz.extend_from_slice(&[0u8; 4]);
    lzma_rs::xz_compress(&mut Cursor::new(&part_b), &mut xz).unwrap();
    assert_eq!(probe_compression(&xz), Compression::Xz);
    assert_eq!(decompress_all(Compression::Xz, xz), expected);

    // 5. Multi-frame zstd with an embedded RFC 8878 skippable frame
    let mut zst = Vec::new();
    zst.extend_from_slice(&ruzstd::encoding::compress_to_vec(
        Cursor::new(&part_a),
        ruzstd::encoding::CompressionLevel::Fastest,
    ));
    zst.extend_from_slice(&[0x50, 0x2a, 0x4d, 0x18]); // skippable frame magic
    zst.extend_from_slice(&4u32.to_le_bytes());
    zst.extend_from_slice(b"SKIP");
    zst.extend_from_slice(&ruzstd::encoding::compress_to_vec(
        Cursor::new(&part_b),
        ruzstd::encoding::CompressionLevel::Fastest,
    ));
    assert_eq!(probe_compression(&zst), Compression::Zstd);
    assert_eq!(decompress_all(Compression::Zstd, zst), expected);
}

#[test]
fn tar_extracts_pax_gnu_hardlink_symlink_fifo_readonly_dir_and_binary_xattrs() {
    let tmp = TempDir::new("tar-full");
    let mut tb = TarBuilder::default();

    // Read-only 0555 directory containing a child file (tests bottom-up dir chmod).
    tb.dir("rodir", 0o555, 1_700_000_100);
    tb.file("rodir/inner.txt", 0o444, 1_700_000_200, b"inside rodir\n");

    // PAX long path + fractional mtime + UTF-8 and binary SCHILY.xattr.*
    let long_rel = format!("deep/{}/bin/ping", "segment".repeat(16));
    let cap_bytes: &[u8] = &[0x01, 0x00, 0x00, 0x02, 0xff, 0xfe, 0x00, 0x20];
    tb.pax(&[
        ("path", long_rel.as_bytes()),
        ("mtime", b"1700000300.250000000"),
        ("SCHILY.xattr.user.mortis", b"hello"),
        ("SCHILY.xattr.security.capability", cap_bytes),
    ]);
    tb.file("truncated", 0o755, 0, b"#!/bin/sh\n");

    // Hardlink to the PAX-extracted file + symlink (including GNU longlink).
    tb.pax(&[("linkpath", long_rel.as_bytes())]);
    tb.hardlink("ping-hardlink", "truncated");

    let long_target = format!("/usr/share/{}/target", "dir".repeat(40));
    tb.raw_entry(
        "././@LongLink",
        b'K',
        (0o644, 0),
        "",
        format!("{long_target}\0").as_bytes(),
        GNU_MAGIC,
    );
    tb.raw_entry(
        "long-sym",
        b'2',
        (0o777, 1_700_000_000),
        "short",
        b"",
        GNU_MAGIC,
    );

    // FIFO entry (typeflag '6').
    tb.raw_entry(
        "run/pipe",
        b'6',
        (0o640, 1_700_000_000),
        "",
        b"",
        USTAR_MAGIC,
    );

    let archive = tb.finish();
    let xattrs = extract_tar_with_xattrs(&mut Cursor::new(&archive), &tmp.0).unwrap();

    // Verify bottom-up read-only dir and child file mode + mtime.
    let rodir_meta = fs::metadata(tmp.0.join("rodir")).unwrap();
    assert_eq!(rodir_meta.permissions().mode() & 0o777, 0o555);
    let inner = tmp.0.join("rodir/inner.txt");
    assert_eq!(fs::read_to_string(&inner).unwrap(), "inside rodir\n");
    let inner_meta = fs::metadata(&inner).unwrap();
    assert_eq!(inner_meta.permissions().mode() & 0o777, 0o444);
    assert_eq!(inner_meta.mtime(), 1_700_000_200);

    // Verify PAX long path, executable mode, fractional mtime, hardlink inode, and binary xattrs.
    let ping = tmp.0.join(&long_rel);
    let ping_meta = fs::metadata(&ping).unwrap();
    let hl_meta = fs::metadata(tmp.0.join("ping-hardlink")).unwrap();
    assert_eq!(ping_meta.permissions().mode() & 0o777, 0o755);
    assert_eq!(ping_meta.mtime(), 1_700_000_300);
    assert_eq!(ping_meta.ino(), hl_meta.ino());
    assert_eq!(ping_meta.nlink(), 2);

    let ping_xattrs = &xattrs[Path::new(&long_rel)];
    assert_eq!(ping_xattrs["user.mortis"], b"hello");
    assert_eq!(ping_xattrs["security.capability"], cap_bytes);

    // Verify GNU longlink symlink and FIFO.
    assert_eq!(
        fs::read_link(tmp.0.join("long-sym")).unwrap(),
        PathBuf::from(&long_target)
    );
    let fifo_meta = fs::symlink_metadata(tmp.0.join("run/pipe")).unwrap();
    assert!(fifo_meta.file_type().is_fifo());
    assert_eq!(fifo_meta.permissions().mode() & 0o777, 0o640);
}

#[test]
fn tar_rejects_traversal_absolute_symlink_escape_hardlink_escape_and_devices() {
    let cases: [Vec<u8>; 5] = [
        // 1. Path traversal `..`
        {
            let mut tb = TarBuilder::default();
            tb.file("../escape.txt", 0o644, 0, b"bad");
            tb.finish()
        },
        // 2. Absolute path
        {
            let mut tb = TarBuilder::default();
            tb.file("/etc/shadow", 0o644, 0, b"bad");
            tb.finish()
        },
        // 3. Symlink parent escape
        {
            let mut tb = TarBuilder::default();
            tb.symlink("out", "/tmp");
            tb.file("out/pwned", 0o644, 0, b"bad");
            tb.finish()
        },
        // 4. Hardlink to unseen target
        {
            let mut tb = TarBuilder::default();
            tb.hardlink("a", "nonexistent");
            tb.finish()
        },
        // 5. Block device node
        {
            let mut tb = TarBuilder::default();
            tb.raw_entry("dev/sda", b'4', (0o600, 0), "", b"", USTAR_MAGIC);
            tb.finish()
        },
    ];

    for (idx, tar_bytes) in cases.iter().enumerate() {
        let tmp = TempDir::new(&format!("tar-bad-{idx}"));
        let err = extract_tar_to_dir(&mut Cursor::new(tar_bytes), &tmp.0).unwrap_err();
        assert!(
            matches!(err, MergeError::Archive(_)),
            "case {idx} expected Archive error, got {err:?}"
        );
    }
}

#[test]
fn extract_binpkg_handles_signed_xz_gpkg_unsigned_zstd_gpkg_tampering_and_xpak() {
    // 1. Real Portage-signed .gpkg.tar fixture (clearsigned Manifest + .tar.xz).
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../mortis-store/tests/fixtures/gpkg/signed.gpkg.tar");
    let work1 = TempDir::new("gpkg-signed");
    let ext = extract_binpkg(&fixture, &work1.0).unwrap();
    assert_eq!(ext.binpkg_md5.len(), 32);
    assert_eq!(
        fs::read_to_string(ext.metadata_dir.join("CATEGORY"))
            .unwrap()
            .trim(),
        "app-misc"
    );
    assert_eq!(
        fs::read_to_string(ext.metadata_dir.join("PF"))
            .unwrap()
            .trim(),
        "mortis-test-1.0"
    );
    assert_eq!(
        fs::read_to_string(ext.image_dir.join("usr/share/mortis/hello")).unwrap(),
        "hello from mortis\n"
    );

    // 2. Synthetic unsigned zstd .gpkg.tar missing CATEGORY & PF (inferred from path + BUILD_ID).
    let mut meta_tar = TarBuilder::default();
    meta_tar.file("metadata/SLOT", 0o644, 1_700_000_000, b"0\n");
    meta_tar.file("metadata/BUILD_ID", 0o644, 1_700_000_000, b"2\n");
    let meta_zst = ruzstd::encoding::compress_to_vec(
        Cursor::new(meta_tar.finish()),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let mut img_tar = TarBuilder::default();
    img_tar.dir("image", 0o755, 1_700_000_000);
    img_tar.file("image/usr/bin/demo", 0o755, 1_700_000_000, b"ok");
    let img_zst = ruzstd::encoding::compress_to_vec(
        Cursor::new(img_tar.finish()),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let gpkg_bytes = build_unsigned_gpkg(
        "demo-1.2-r1-2",
        &[
            ("gpkg-1", b""),
            ("metadata.tar.zst", &meta_zst),
            ("image.tar.zst", &img_zst),
        ],
    );
    let pkg_dir = TempDir::new("gpkg-zstd");
    let pkg_path = pkg_dir.write("app-misc/demo-1.2-r1-2.gpkg.tar", &gpkg_bytes);
    let work2 = TempDir::new("gpkg-zstd-work");
    let ext2 = extract_binpkg(&pkg_path, &work2.0).unwrap();
    assert_eq!(
        fs::read_to_string(ext2.metadata_dir.join("CATEGORY"))
            .unwrap()
            .trim(),
        "app-misc"
    );
    assert_eq!(
        fs::read_to_string(ext2.metadata_dir.join("PF"))
            .unwrap()
            .trim(),
        "demo-1.2-r1"
    );
    assert_eq!(
        fs::read(ext2.image_dir.join("usr/bin/demo")).unwrap(),
        b"ok"
    );

    // 3. Corrupted .gpkg.tar fails digest verification.
    let mut corrupt = gpkg_bytes.clone();
    let img_pos = corrupt
        .windows(img_zst.len())
        .position(|w| w == img_zst.as_slice())
        .unwrap();
    corrupt[img_pos] ^= 0xff;
    let bad_path = pkg_dir.write("app-misc/corrupt.gpkg.tar", &corrupt);
    let work3 = TempDir::new("gpkg-bad");
    assert!(extract_binpkg(&bad_path, &work3.0).is_err());

    // 4. Legacy .tbz2/xpak returns explicit Archive error.
    let mut xpak = b"dummy".to_vec();
    xpak.extend_from_slice(b"XPAKSTOP");
    xpak.extend_from_slice(&16u32.to_be_bytes());
    xpak.extend_from_slice(b"STOP");
    let xpak_path = pkg_dir.write("app-misc/old-1.0.tbz2", &xpak);
    let err = extract_binpkg(&xpak_path, &work3.0).unwrap_err();
    assert!(matches!(err, MergeError::Archive(ref m) if m.contains("xpak")));
}

#[test]
fn contents_round_trips_with_spaces_and_rejects_malformed_lines() {
    let md5 = "0123456789abcdef0123456789abcdef";
    let entries = vec![
        ContentsEntry::Dir {
            path: "/usr/share/my app".into(),
        },
        ContentsEntry::Obj {
            path: "/usr/share/my app/hello world.txt".into(),
            md5: md5.into(),
            mtime_sec: 1_700_000_042,
        },
        ContentsEntry::Sym {
            path: "/usr/share/my app/my link".into(),
            target: "../other dir/target file".into(),
            mtime_sec: 1_700_000_099,
        },
        ContentsEntry::Fif {
            path: "/run/my pipe".into(),
        },
    ];
    let formatted = format_contents(&entries);
    assert_eq!(
        formatted,
        concat!(
            "dir /usr/share/my app\n",
            "obj /usr/share/my app/hello world.txt 0123456789abcdef0123456789abcdef 1700000042\n",
            "sym /usr/share/my app/my link -> ../other dir/target file 1700000099\n",
            "fif /run/my pipe\n",
        )
    );
    assert_eq!(parse_contents(&formatted).unwrap(), entries);

    // Reject NUL, bad MD5, bad mtime, missing arrow, unknown kind.
    for bad in [
        "dir /foo\0bar\n",
        "obj /foo nothex 123\n",
        "obj /foo 0123456789abcdef0123456789abcdef notanint\n",
        "sym /foo noarrow 123\n",
        "bogus /foo\n",
    ] {
        assert!(
            matches!(parse_contents(bad), Err(MergeError::Vdb(_))),
            "expected error for {bad:?}"
        );
    }
}

#[test]
fn next_counter_increments_and_recovers_from_vdb_scan() {
    let tmp = TempDir::new("counter");
    let vdb = tmp.0.join("var/db/pkg");

    // Empty root starts at 1 and increments monotonically.
    assert_eq!(next_counter(&tmp.0, &vdb).unwrap(), 1);
    assert_eq!(next_counter(&tmp.0, &vdb).unwrap(), 2);
    assert_eq!(
        fs::read_to_string(tmp.0.join("var/cache/edb/counter")).unwrap(),
        "2"
    );

    // Corrupt counter file + existing VDB packages: falls back to max(VDB) + 1
    // while ignoring -MERGING- staging dirs.
    tmp.write("var/cache/edb/counter", "corrupt\n");
    tmp.write("var/db/pkg/dev-libs/a-1.0/COUNTER", "41\n");
    tmp.write("var/db/pkg/sys-apps/b-2.0/COUNTER", "88\n");
    tmp.write("var/db/pkg/sys-apps/-MERGING-c-3.0/COUNTER", "999\n");

    assert_eq!(next_counter(&tmp.0, &vdb).unwrap(), 89);
    assert_eq!(next_counter(&tmp.0, &vdb).unwrap(), 90);
}

#[test]
fn vdb_stage_consolidate_commit_matches_portage_format_1_and_loads_via_vdb_index() {
    let tmp = TempDir::new("vdb-e2e");
    let vdb_dir = tmp.0.join("var/db/pkg");
    let build_info = tmp.0.join("work/build-info");

    // Populate synthetic build-info including multi-line RDEPEND, empty BDEPEND,
    // and non-consolidated files (SIZE, IUSE_EFFECTIVE, environment.bz2, ebuild).
    tmp.write("work/build-info/EAPI", "8\n");
    tmp.write("work/build-info/SLOT", "0/3\n");
    tmp.write("work/build-info/USE", "amd64 ssl\n");
    tmp.write("work/build-info/IUSE", "ssl +nls\n");
    tmp.write("work/build-info/IUSE_EFFECTIVE", "amd64 ssl nls\n");
    tmp.write("work/build-info/BDEPEND", "   \n");
    tmp.write(
        "work/build-info/RDEPEND",
        "dev-libs/openssl:0/3=\n\tsys-libs/zlib\n",
    );
    tmp.write("work/build-info/DESCRIPTION", "Demo package\n");
    tmp.write("work/build-info/KEYWORDS", "amd64 arm64\n");
    tmp.write("work/build-info/LICENSE", "MIT\n");
    tmp.write("work/build-info/BUILD_TIME", "1700000500\n");
    tmp.write("work/build-info/BUILD_ID", "7\n");
    tmp.write("work/build-info/DEFINED_PHASES", "install postinst\n");
    tmp.write("work/build-info/repository", "gentoo\n");
    tmp.write("work/build-info/SIZE", "4096\n");
    tmp.write("work/build-info/demo-1.2.ebuild", "EAPI=8\n");
    tmp.write("work/build-info/environment.bz2", b"BZh9dummy");

    // Leave a stale -MERGING- dir to confirm stage_vdb_dir replaces it cleanly.
    tmp.write("var/db/pkg/app-misc/-MERGING-demo-1.2/STALE", "old\n");

    let counter = next_counter(&tmp.0, &vdb_dir).unwrap();
    let staging = stage_vdb_dir(&vdb_dir, "app-misc", "demo-1.2", &build_info, counter).unwrap();
    assert!(!staging.join("STALE").exists());
    assert!(staging.join("environment.bz2").is_file());
    assert!(staging.join("demo-1.2.ebuild").is_file());

    let md5 = "ABCDEF0123456789abcdef0123456789";
    write_binpkg_md5(&staging, md5).unwrap();
    assert!(write_binpkg_md5(&staging, "too-short").is_err());

    fs::write(
        staging.join("CONTENTS"),
        format_contents(&[
            ContentsEntry::Dir {
                path: "/usr/bin".into(),
            },
            ContentsEntry::Obj {
                path: "/usr/bin/demo".into(),
                md5: md5.to_ascii_lowercase(),
                mtime_sec: 1_700_000_500,
            },
        ]),
    )
    .unwrap();

    // Consolidate metadata AFTER all other files (incl. CONTENTS) are written.
    consolidate_metadata_file(&staging).unwrap();
    let final_dir = vdb_dir.join("app-misc/demo-1.2");
    commit_vdb_dir(&staging, &final_dir).unwrap();
    assert!(!staging.exists());

    // Verify exact Portage 3.0.83 #format=1 layout, ASCII key order, preserved
    // individual files, and #dir_mtime matching final_dir's st_mtime_ns!
    let meta_text = fs::read_to_string(final_dir.join("metadata")).unwrap();
    let lines: Vec<&str> = meta_text.lines().collect();
    assert_eq!(lines[0], "#format=1");
    assert!(lines.contains(&"BDEPEND="));
    assert!(lines.contains(&"RDEPEND=dev-libs/openssl:0/3= sys-libs/zlib"));
    assert!(lines.contains(&"repository=gentoo"));
    assert!(!meta_text.contains("SIZE="));
    assert!(!meta_text.contains("IUSE_EFFECTIVE="));
    assert!(!meta_text.contains("BINPKGMD5="));
    let keys: Vec<&str> = lines[1..lines.len() - 1]
        .iter()
        .map(|l| l.split_once('=').unwrap().0)
        .collect();
    let mut sorted_keys = keys.clone();
    sorted_keys.sort();
    assert_eq!(keys, sorted_keys);

    let dir_st = fs::metadata(&final_dir).unwrap();
    let dir_mtime_ns = i128::from(dir_st.mtime()) * 1_000_000_000 + i128::from(dir_st.mtime_nsec());
    assert_eq!(
        lines.last().copied(),
        Some(format!("#dir_mtime={dir_mtime_ns}").as_str())
    );

    // Individual files remain intact for backward compatibility.
    assert_eq!(
        fs::read_to_string(final_dir.join("SLOT")).unwrap().trim(),
        "0/3"
    );
    assert_eq!(
        fs::read_to_string(final_dir.join("COUNTER"))
            .unwrap()
            .trim(),
        "1"
    );

    // Mutate individual SLOT file *in-place* (overwriting existing file doesn't
    // alter final_dir mtime!) to prove load_vdb uses the fresh #format=1 fast path!
    fs::write(final_dir.join("SLOT"), "99\n").unwrap();

    let idx = load_vdb(&tmp.0).unwrap();
    assert_eq!(idx.len(), 1);
    let pkg = idx.find(&"app-misc/demo-1.2".parse().unwrap()).unwrap();
    assert_eq!(pkg.slot.slot, "0");
    assert_eq!(pkg.slot.subslot.as_deref(), Some("3"));
    assert_eq!(pkg.eapi, "8");
    assert_eq!(pkg.repo, "gentoo");
    assert_eq!(pkg.rdepend, "dev-libs/openssl:0/3= sys-libs/zlib");
    assert_eq!(pkg.counter, 1);
    assert_eq!(pkg.build_time, 1_700_000_500);
    assert_eq!(pkg.build_id, Some(7));
    assert_eq!(pkg.size, 4096);
    assert_eq!(
        pkg.binpkg_md5.as_deref(),
        Some("abcdef0123456789abcdef0123456789")
    );
    assert!(pkg.use_enabled.contains("ssl"));
    assert!(pkg.iuse_effective.as_ref().unwrap().contains("nls"));
    assert_eq!(pkg.defined_phases, vec!["install", "postinst"]);

    // Verify commit_vdb_dir cleanly replaces an already-installed same-CPV dir.
    let counter2 = next_counter(&tmp.0, &vdb_dir).unwrap();
    let staging2 = stage_vdb_dir(&vdb_dir, "app-misc", "demo-1.2", &build_info, counter2).unwrap();
    consolidate_metadata_file(&staging2).unwrap();
    commit_vdb_dir(&staging2, &final_dir).unwrap();
    let idx2 = load_vdb(&tmp.0).unwrap();
    assert_eq!(
        idx2.find(&"app-misc/demo-1.2".parse().unwrap())
            .unwrap()
            .counter,
        2
    );
}

#[test]
fn tar_extract_handles_ustar_and_pax_ownership_preserving_sgid_bits() {
    let tmp = TempDir::new("tar-owner");
    let mut tb = TarBuilder::default();

    // Helper: stamp ustar uid/gid/uname/gname onto the last 512-byte header.
    let set_ustar_owner = |buf: &mut [u8], uid: u32, gid: u32, uname: &str, gname: &str| {
        let hdr = &mut buf[..TAR_BLOCK];
        hdr[108..116].copy_from_slice(format!("{uid:07o}\0").as_bytes());
        hdr[116..124].copy_from_slice(format!("{gid:07o}\0").as_bytes());
        hdr[265..297].fill(0);
        hdr[265..265 + uname.len()].copy_from_slice(uname.as_bytes());
        hdr[297..329].fill(0);
        hdr[297..297 + gname.len()].copy_from_slice(gname.as_bytes());
        hdr[148..156].fill(b' ');
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    };

    // 1. sys-apps/shadow chage-like SGID file (0:42 root:shadow, mode 02755)
    let start = tb.0.len();
    tb.file("usr/bin/chage", 0o2755, 1_700_000_000, b"elf");
    set_ustar_owner(&mut tb.0[start..], 0, 42, "root", "shadow");

    // 2. PAX uid/gid/uname/gname overrides on SGID dir, regular file, symlink, and FIFO
    tb.pax(&[
        ("uid", b"0"),
        ("gid", b"42"),
        ("uname", b"root"),
        ("gname", b"shadow"),
    ]);
    tb.dir("var/spool/mail", 0o2755, 1_700_000_000);

    tb.pax(&[
        ("uid", b"65534"),
        ("gid", b"65534"),
        ("uname", b"nonexistent_user"),
        ("gname", b"nonexistent_group"),
    ]);
    tb.file("var/spool/mail/helper", 0o2750, 1_700_000_000, b"ok");
    tb.pax(&[("uid", b"0"), ("gid", b"42")]);
    tb.symlink("usr/bin/chage-link", "chage");
    tb.pax(&[("uid", b"0"), ("gid", b"42")]);
    tb.raw_entry(
        "run/ctl",
        b'6',
        (0o640, 1_700_000_000),
        "",
        b"",
        USTAR_MAGIC,
    );

    let archive = tb.finish();
    extract_tar_to_dir(&mut Cursor::new(&archive), &tmp.0).unwrap();

    // lchown runs strictly BEFORE set_permissions, so SGID bits survive on both
    // regular files and directories (even when lchown returns EPERM as non-root).
    let chage_meta = fs::metadata(tmp.0.join("usr/bin/chage")).unwrap();
    assert_eq!(chage_meta.permissions().mode() & 0o7777, 0o2755);
    let dir_meta = fs::metadata(tmp.0.join("var/spool/mail")).unwrap();
    assert_eq!(dir_meta.permissions().mode() & 0o7777, 0o2755);
    let helper_meta = fs::metadata(tmp.0.join("var/spool/mail/helper")).unwrap();
    assert_eq!(helper_meta.permissions().mode() & 0o7777, 0o2750);
    assert!(
        fs::symlink_metadata(tmp.0.join("usr/bin/chage-link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let fifo_meta = fs::symlink_metadata(tmp.0.join("run/ctl")).unwrap();
    assert!(fifo_meta.file_type().is_fifo());
    assert_eq!(fifo_meta.permissions().mode() & 0o777, 0o640);
}
