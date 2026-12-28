//! Wave-1 regression tests for `mortis-merge` archive, FS merge, and mask hardening:
//! - `FS-1`: duplicate tar entry rejection + `deferred_dirs` symlink-swap host escape block
//! - `FS-2(tar)`: `O_NOFOLLOW` + `0600` regular file extraction (no pre-existing symlink follow)
//! - `FS-7`: `metadata.tar` regular-file/dir-only policy (blocks symlinks/hardlinks/FIFOs)
//! - `FS-8`: PAX `GNU.sparse.*` headers fail closed instead of silently writing raw sparse maps
//! - `FS-10`: `SkipConfMem` records source package `mtime` (not live admin `mtime`) in `CONTENTS`
//! - `FS-12(tar/fs)`: `\n`/`\r` filenames & symlink targets rejected; negative mtimes clamped
//! - `FS-16`: `0500` dir safe install + fixed-point multi-hop deferred symlink ordering
//! - `FS-17`: relocated hardlink-to-symlink escape check, staged socket rejection, multi-candidate hardlinks
//! - `FS-18`: `INSTALL_MASK` inside `0555` dirs & no `eprefix` stripping of user patterns

use std::fs::{self, Permissions};
use std::io::{Cursor, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression as GzLevel;
use flate2::write::GzEncoder;
use mortis_merge::archive::{extract_binpkg, extract_tar_to_dir};
use mortis_merge::fs_ops::install_image_tree;
use mortis_merge::mask::apply_install_mask;
use mortis_merge::protect::{ConfMem, ConfigProtect};
use mortis_merge::vdb_write::ContentsEntry;
use mortis_merge::{MergeConfig, MergeError, MergeFeatures};
use mortis_store::digest::HashAlgo;

const TAR_BLOCK: usize = 512;

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-hard-fs-{tag}-{}-{}",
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
        fn make_writable(p: &Path) {
            let _ = fs::set_permissions(p, Permissions::from_mode(0o755));
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    if e.file_type().is_ok_and(|t| t.is_dir()) {
                        make_writable(&e.path());
                    }
                }
            }
        }
        make_writable(&self.0);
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
        let nb = name.as_bytes();
        h[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[136..148].copy_from_slice(format!("{mtime:011o}\0").as_bytes());
        h[148..156].fill(b' ');
        h[156] = typeflag;
        let lb = linkname.as_bytes();
        h[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        h[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        self.0.extend_from_slice(&h);
        self.0.extend_from_slice(data);
        let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
        self.0.resize(self.0.len() + pad, 0);
    }

    fn pax_with_type(&mut self, typeflag: u8, records: &[(&str, &[u8])]) {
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
        self.raw("PaxHeaders/0", typeflag, "", 0o644, 0, &payload);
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

fn make_cfg(root: &Path, protect: Vec<String>) -> MergeConfig {
    MergeConfig {
        root: root.to_path_buf(),
        eroot: root.to_path_buf(),
        config_root: root.to_path_buf(),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: root.join("tmp"),
        config_protect: protect,
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    }
}

#[allow(unsafe_code)]
fn set_file_mtime(path: &Path, sec: i64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    let ts = [
        libc::timespec {
            tv_sec: sec as _,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: sec as _,
            tv_nsec: 0,
        },
    ];
    assert_eq!(
        unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c.as_ptr(),
                ts.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        },
        0
    );
}

#[test]
fn fs1_rejects_duplicate_entries_and_deferred_dirs_symlink_swap_escape() {
    let tmp = Tmp::new("fs1-swap");
    let outside = tmp.0.join("outside");
    let extract = tmp.0.join("extract");
    fs::create_dir_all(&outside).unwrap();
    let victim = outside.join("victim");
    fs::write(&victim, b"secret").unwrap();
    fs::set_permissions(&victim, Permissions::from_mode(0o600)).unwrap();

    // 1. Hostile deferred_dirs symlink swap: realdir/, alias->realdir, alias/victim/ (0666),
    //    duplicate alias -> <outside>. Must fail and leave outside/victim mode 0600 untouched!
    let mut hostile = Tar::default();
    hostile.raw("realdir/", b'5', "", 0o755, 1_700_000_000, b"");
    hostile.raw("alias", b'2', "realdir", 0o777, 1_700_000_000, b"");
    hostile.raw("alias/victim/", b'5', "", 0o666, 1_700_000_000, b"");
    hostile.raw(
        "alias",
        b'2',
        &outside.to_string_lossy(),
        0o777,
        1_700_000_000,
        b"",
    );
    let err = extract_tar_to_dir(&mut Cursor::new(hostile.finish()), &extract).unwrap_err();
    assert!(matches!(err, MergeError::Archive(ref m) if m.contains("duplicate")));
    assert_eq!(fs::symlink_metadata(&victim).unwrap().mode() & 0o777, 0o600);

    // 2. Normalized duplicate alias (`./a` + `a`) must also be rejected.
    let mut dup = Tar::default();
    dup.raw("a", b'0', "", 0o644, 1_700_000_000, b"one");
    dup.raw("./a", b'0', "", 0o644, 1_700_000_000, b"two");
    let err2 =
        extract_tar_to_dir(&mut Cursor::new(dup.finish()), &tmp.0.join("extract2")).unwrap_err();
    assert!(matches!(err2, MergeError::Archive(ref m) if m.contains("duplicate")));

    // 3. Symlink at the stripped gpkg `image` prefix root (`image -> <outside>`) is rejected.
    let mut ok_meta = Tar::default();
    ok_meta.raw("metadata/SLOT", b'0', "", 0o644, 1_700_000_000, b"0\n");
    let mut sym_root_img = Tar::default();
    sym_root_img.raw(
        "image",
        b'2',
        &outside.to_string_lossy(),
        0o777,
        1_700_000_000,
        b"",
    );
    sym_root_img.raw("image/pwn", b'0', "", 0o644, 1_700_000_000, b"pwn");
    let gpkg = tmp.0.join("app-misc/sym-root-1.0.gpkg.tar");
    wrap_gpkg(
        &gpkg,
        "sym-root-1.0",
        &gzip(&ok_meta.finish()),
        &gzip(&sym_root_img.finish()),
    );
    let err3 = extract_binpkg(&gpkg, &tmp.0.join("work-sym-root")).unwrap_err();
    assert!(matches!(err3, MergeError::Archive(ref m) if m.contains("root entry")));
    assert!(!outside.join("pwn").exists());
}

#[test]
fn fs2_tar_regular_file_extraction_uses_create_new_nofollow() {
    let tmp = Tmp::new("fs2-nofollow");
    let dest = tmp.0.join("extract");
    let victim = tmp.0.join("victim.txt");
    fs::create_dir_all(&dest).unwrap();
    fs::write(&victim, b"untouched").unwrap();
    // Pre-plant a symlink trap at the extraction destination.
    symlink(&victim, dest.join("trap")).unwrap();

    let mut tar = Tar::default();
    tar.raw("trap", b'0', "", 0o600, 1_700_000_000, b"overwritten");
    assert!(extract_tar_to_dir(&mut Cursor::new(tar.finish()), &dest).is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
}

#[test]
fn fs7_gpkg_metadata_tar_rejects_symlinks_hardlinks_and_fifos() {
    let tmp = Tmp::new("fs7-meta");
    let mut img = Tar::default();
    img.raw("image/usr/bin/ok", b'0', "", 0o755, 1_700_000_000, b"ok");
    let img_gz = gzip(&img.finish());

    let cases: [(&str, Vec<u8>); 3] = [
        ("symlink", {
            let mut m = Tar::default();
            m.raw("metadata/SLOT", b'0', "", 0o644, 1_700_000_000, b"0\n");
            m.raw(
                "metadata/demo-1.0.ebuild",
                b'2',
                "/etc/passwd",
                0o777,
                1_700_000_000,
                b"",
            );
            gzip(&m.finish())
        }),
        ("hardlink", {
            let mut m = Tar::default();
            m.raw("metadata/SLOT", b'0', "", 0o644, 1_700_000_000, b"0\n");
            m.raw(
                "metadata/PF",
                b'1',
                "metadata/SLOT",
                0o644,
                1_700_000_000,
                b"",
            );
            gzip(&m.finish())
        }),
        ("fifo", {
            let mut m = Tar::default();
            m.raw("metadata/pipe", b'6', "", 0o644, 1_700_000_000, b"");
            gzip(&m.finish())
        }),
    ];

    for (label, meta_gz) in cases {
        let pkg = tmp.0.join(format!("app-misc/bad-{label}-1.0.gpkg.tar"));
        wrap_gpkg(&pkg, "demo-1.0", &meta_gz, &img_gz);
        let err = extract_binpkg(&pkg, &tmp.0.join(format!("work-{label}"))).unwrap_err();
        assert!(
            matches!(err, MergeError::Archive(ref msg) if msg.contains("metadata")),
            "{label}: expected Archive metadata error, got {err:?}"
        );
    }

    // Valid metadata.tar with explicit directory + regular files still extracts cleanly.
    let mut ok_meta = Tar::default();
    ok_meta.raw("metadata/", b'5', "", 0o755, 1_700_000_000, b"");
    ok_meta.raw(
        "metadata/CATEGORY",
        b'0',
        "",
        0o644,
        1_700_000_000,
        b"app-misc\n",
    );
    ok_meta.raw("metadata/PF", b'0', "", 0o644, 1_700_000_000, b"demo-1.0\n");
    ok_meta.raw("metadata/SLOT", b'0', "", 0o644, 1_700_000_000, b"0\n");
    let ok_pkg = tmp.0.join("app-misc/demo-1.0.gpkg.tar");
    wrap_gpkg(&ok_pkg, "demo-1.0", &gzip(&ok_meta.finish()), &img_gz);
    let ext = extract_binpkg(&ok_pkg, &tmp.0.join("work-ok")).unwrap();
    assert_eq!(
        fs::read_to_string(ext.metadata_dir.join("SLOT")).unwrap(),
        "0\n"
    );
}

#[test]
fn fs8_pax_gnu_sparse_headers_fail_closed() {
    let tmp = Tmp::new("fs8-sparse");
    for (idx, (tf, recs)) in [
        (
            b'x',
            vec![
                ("GNU.sparse.major", &b"1"[..]),
                ("GNU.sparse.minor", &b"0"[..]),
                ("GNU.sparse.realsize", &b"1048576"[..]),
            ],
        ),
        (
            b'x',
            vec![
                ("GNU.sparse.size", &b"65536"[..]),
                ("GNU.sparse.map", &b"0,4096"[..]),
            ],
        ),
        (b'g', vec![("GNU.sparse.offset", &b"0"[..])]),
    ]
    .into_iter()
    .enumerate()
    {
        let mut tar = Tar::default();
        tar.pax_with_type(tf, &recs);
        tar.raw("usr/bin/sparse", b'0', "", 0o755, 1_700_000_000, b"rawmap");
        let out = tmp.0.join(format!("out-{idx}"));
        let err = extract_tar_to_dir(&mut Cursor::new(tar.finish()), &out).unwrap_err();
        assert!(
            matches!(err, MergeError::Archive(ref m) if m.contains("sparse")),
            "case {idx}: expected sparse Archive error, got {err:?}"
        );
        assert!(!out.join("usr/bin/sparse").exists());
    }
}

#[test]
fn fs10_skip_confmem_records_source_mtime_not_live_admin_mtime() {
    let tmp = Tmp::new("fs10-confmem");
    let root = tmp.0.join("root");
    let img = tmp.0.join("image");
    let cfg = make_cfg(&root, vec!["/etc".into()]);
    let protect = ConfigProtect::new(&root, &cfg.config_protect, &[]);
    let mut confmem = ConfMem::default();

    // Admin has edited `/etc/app.conf` with distinct mtime T_admin.
    let live_cfg = root.join("etc/app.conf");
    fs::create_dir_all(live_cfg.parent().unwrap()).unwrap();
    fs::write(&live_cfg, b"admin-custom-edit\n").unwrap();
    let t_admin = 1_611_111_111i64;
    set_file_mtime(&live_cfg, t_admin);

    // Incoming package has `/etc/app.conf` with content v2 and mtime T_pkg.
    let src_cfg = img.join("etc/app.conf");
    fs::create_dir_all(src_cfg.parent().unwrap()).unwrap();
    fs::write(&src_cfg, b"pkg-v2-default\n").unwrap();
    let t_pkg = 1_722_222_222i64;
    set_file_mtime(&src_cfg, t_pkg);

    // First merge allocates `._cfg0000_app.conf` and records confmem.
    let r1 = install_image_tree(&cfg, &img, &protect, &mut confmem, None, false).unwrap();
    assert_eq!(r1.protected_files.len(), 1);

    // Re-create staged file (same-FS rename moved it) and merge again -> SkipConfMem!
    fs::write(&src_cfg, b"pkg-v2-default\n").unwrap();
    set_file_mtime(&src_cfg, t_pkg);
    let r2 = install_image_tree(&cfg, &img, &protect, &mut confmem, None, false).unwrap();
    assert!(r2.protected_files.is_empty());

    let obj = r2
        .contents
        .iter()
        .find(|e| e.path() == "/etc/app.conf")
        .expect("missing /etc/app.conf in CONTENTS");
    match obj {
        ContentsEntry::Obj { mtime_sec, .. } => {
            assert_eq!(
                *mtime_sec, t_pkg,
                "SkipConfMem must record source pkg mtime ({t_pkg}), never live admin mtime ({t_admin})"
            );
        }
        other => panic!("expected Obj, got {other:?}"),
    }
}

#[test]
fn fs12_rejects_newlines_in_tar_and_image_paths_and_clamps_negative_mtime() {
    let tmp = Tmp::new("fs12-newlines");

    // 1. Tar filename with `\n` and symlink target with `\r` rejected.
    let mut bad_name = Tar::default();
    bad_name.pax_with_type(b'x', &[("path", b"usr/share/bad\nobj /etc/passwd 0 0")]);
    bad_name.raw("placeholder", b'0', "", 0o644, 1_700_000_000, b"x");
    assert!(matches!(
        extract_tar_to_dir(&mut Cursor::new(bad_name.finish()), &tmp.0.join("t1")),
        Err(MergeError::Archive(_))
    ));

    let mut bad_sym = Tar::default();
    bad_sym.pax_with_type(b'x', &[("linkpath", b"target\rinjected")]);
    bad_sym.raw("usr/bin/link", b'2', "x", 0o777, 1_700_000_000, b"");
    assert!(matches!(
        extract_tar_to_dir(&mut Cursor::new(bad_sym.finish()), &tmp.0.join("t2")),
        Err(MergeError::Archive(_))
    ));

    // 2. Staged image filename with `\n` rejected BEFORE modifying ROOT.
    let root = tmp.0.join("root");
    let img_bad_f = tmp.0.join("img-bad-file");
    fs::create_dir_all(img_bad_f.join("usr/share")).unwrap();
    fs::write(img_bad_f.join("usr/share/ok.txt"), b"ok").unwrap();
    fs::write(img_bad_f.join("usr/share/evil\nline"), b"bad").unwrap();
    let cfg = make_cfg(&root, Vec::new());
    let protect = ConfigProtect::new(&root, &[], &[]);
    let mut confmem = ConfMem::default();
    let err =
        install_image_tree(&cfg, &img_bad_f, &protect, &mut confmem, None, false).unwrap_err();
    assert!(matches!(err, MergeError::InvalidInput(_)));
    assert!(!root.join("usr/share/ok.txt").exists());

    // 3. Staged image symlink target with `\r` rejected BEFORE modifying ROOT.
    let img_bad_s = tmp.0.join("img-bad-sym");
    fs::create_dir_all(img_bad_s.join("usr/bin")).unwrap();
    symlink("good\rinjected", img_bad_s.join("usr/bin/slink")).unwrap();
    let err_s =
        install_image_tree(&cfg, &img_bad_s, &protect, &mut confmem, None, false).unwrap_err();
    assert!(matches!(err_s, MergeError::InvalidInput(_)));

    // 4. Negative pre-1970 mtime is clamped to 0 in CONTENTS.
    let img_neg = tmp.0.join("img-neg");
    fs::create_dir_all(img_neg.join("usr/share")).unwrap();
    let f_neg = img_neg.join("usr/share/old.txt");
    fs::write(&f_neg, b"pre-epoch").unwrap();
    set_file_mtime(&f_neg, -86_400);
    let rep = install_image_tree(&cfg, &img_neg, &protect, &mut confmem, None, false).unwrap();
    let entry = rep
        .contents
        .iter()
        .find(|e| e.path() == "/usr/share/old.txt")
        .unwrap();
    match entry {
        ContentsEntry::Obj { mtime_sec, .. } => assert_eq!(*mtime_sec, 0),
        other => panic!("expected Obj, got {other:?}"),
    }
}

#[test]
fn fs16_readonly_secret_dir_and_fixed_point_multihop_symlink_chain() {
    let tmp = Tmp::new("fs16-chain");
    let root = tmp.0.join("root");
    let img = tmp.0.join("image");

    // 0500 read-only secret dir with 0644 child.
    let sec = img.join("etc/secret");
    fs::create_dir_all(&sec).unwrap();
    fs::write(sec.join("token"), b"top-secret").unwrap();
    fs::set_permissions(&sec, Permissions::from_mode(0o500)).unwrap();

    // Multi-hop symlink chain where alphabetical order is a < b < c (a -> b -> c),
    // plus a genuinely dangling symlink and a 2-node symlink cycle.
    let lib = img.join("usr/lib64");
    fs::create_dir_all(&lib).unwrap();
    symlink("libdemo.so.1.2", lib.join("libdemo.so.1")).unwrap();
    symlink("libdemo.so.1.2.3", lib.join("libdemo.so.1.2")).unwrap();
    fs::write(lib.join("libdemo.so.1.2.3"), b"ELF").unwrap();
    symlink("nonexistent", lib.join("dangling")).unwrap();
    symlink("cyc_b", lib.join("cyc_a")).unwrap();
    symlink("cyc_a", lib.join("cyc_b")).unwrap();

    let cfg = make_cfg(&root, Vec::new());
    let protect = ConfigProtect::new(&root, &[], &[]);
    let mut confmem = ConfMem::default();
    let rep = install_image_tree(&cfg, &img, &protect, &mut confmem, None, false).unwrap();

    assert_eq!(
        fs::symlink_metadata(root.join("etc/secret"))
            .unwrap()
            .mode()
            & 0o777,
        0o500
    );
    let _ = fs::set_permissions(root.join("etc/secret"), Permissions::from_mode(0o700));
    assert_eq!(
        fs::read(root.join("etc/secret/token")).unwrap(),
        b"top-secret"
    );

    let pos = |p: &str| rep.contents.iter().position(|e| e.path() == p).unwrap();
    let pos_real = pos("/usr/lib64/libdemo.so.1.2.3");
    let pos_mid = pos("/usr/lib64/libdemo.so.1.2");
    let pos_soname = pos("/usr/lib64/libdemo.so.1");
    assert!(
        pos_real < pos_mid && pos_mid < pos_soname,
        "expected fixed-point symlink order real ({pos_real}) < mid ({pos_mid}) < soname ({pos_soname})"
    );
    assert_eq!(
        fs::read_link(root.join("usr/lib64/dangling")).unwrap(),
        PathBuf::from("nonexistent")
    );
    assert_eq!(
        fs::read_link(root.join("usr/lib64/cyc_a")).unwrap(),
        PathBuf::from("cyc_b")
    );
}

#[test]
fn fs17_relocated_hardlink_symlink_escape_and_staged_socket_rejection() {
    let tmp = Tmp::new("fs17-reloc");

    // 1. Relocated hardlink-to-symlink escape (`deep/sub/link -> ../../inside` hardlinked as `hard`).
    let mut bad = Tar::default();
    bad.raw("inside", b'0', "", 0o644, 1_700_000_000, b"inside");
    bad.raw(
        "deep/sub/link",
        b'2',
        "../../inside",
        0o777,
        1_700_000_000,
        b"",
    );
    bad.raw("hard", b'1', "deep/sub/link", 0o777, 1_700_000_000, b"");
    let err = extract_tar_to_dir(&mut Cursor::new(bad.finish()), &tmp.0.join("bad")).unwrap_err();
    assert!(matches!(err, MergeError::Archive(ref m) if m.contains("relocated")));

    // 2. Contained relocated hardlink-to-symlink (`a/link -> ../inside` hardlinked as `b/hard`) succeeds.
    let mut good = Tar::default();
    good.raw("inside", b'0', "", 0o644, 1_700_000_000, b"ok");
    good.raw("a/link", b'2', "../inside", 0o777, 1_700_000_000, b"");
    good.raw("b/hard", b'1', "a/link", 0o777, 1_700_000_000, b"");
    let good_out = tmp.0.join("good");
    extract_tar_to_dir(&mut Cursor::new(good.finish()), &good_out).unwrap();
    assert_eq!(fs::read(good_out.join("b/hard")).unwrap(), b"ok");

    // 3. Staged Unix domain socket is explicitly rejected instead of silently dropped.
    let root = tmp.0.join("root");
    let img = tmp.0.join("img-sock");
    fs::create_dir_all(img.join("run")).unwrap();
    let _sock = UnixListener::bind(img.join("run/daemon.sock")).unwrap();
    let cfg = make_cfg(&root, Vec::new());
    let protect = ConfigProtect::new(&root, &[], &[]);
    let mut confmem = ConfMem::default();
    let err_sock = install_image_tree(&cfg, &img, &protect, &mut confmem, None, false).unwrap_err();
    assert!(matches!(err_sock, MergeError::InvalidInput(ref m) if m.contains("unsupported")));

    // 4. Multi-link hardlink group from read-only staging dir (cross-FS/RO fallback path) preserves single inode.
    let img_hl = tmp.0.join("img-hl");
    let ro = img_hl.join("usr/bin");
    fs::create_dir_all(&ro).unwrap();
    let p1 = ro.join("hl1");
    fs::write(&p1, b"shared-payload").unwrap();
    fs::hard_link(&p1, ro.join("hl2")).unwrap();
    fs::hard_link(&p1, ro.join("hl3")).unwrap();
    fs::set_permissions(&ro, Permissions::from_mode(0o555)).unwrap();

    let rep = install_image_tree(&cfg, &img_hl, &protect, &mut confmem, None, false).unwrap();
    assert_eq!(rep.contents.len(), 5); // usr, usr/bin, hl1, hl2, hl3
    let i1 = fs::symlink_metadata(root.join("usr/bin/hl1")).unwrap();
    let i2 = fs::symlink_metadata(root.join("usr/bin/hl2")).unwrap();
    let i3 = fs::symlink_metadata(root.join("usr/bin/hl3")).unwrap();
    assert_eq!(i1.ino(), i2.ino());
    assert_eq!(i2.ino(), i3.ino());
    assert_eq!(i1.nlink(), 3);
}

#[test]
fn fs18_install_mask_handles_readonly_dirs_and_preserves_user_eprefix_matching_paths() {
    let tmp = Tmp::new("fs18-mask");

    // 1. Read-only 0555 directories: masked file removed, fully masked 0555 dir removed,
    //    partially kept 0555 dir restored back to 0555.
    let img = tmp.0.join("img-ro");
    let drop_dir = img.join("usr/share/doc/drop");
    let keep_dir = img.join("usr/share/doc/keep");
    fs::create_dir_all(&drop_dir).unwrap();
    fs::create_dir_all(&keep_dir).unwrap();
    fs::write(drop_dir.join("README"), b"bye").unwrap();
    fs::write(keep_dir.join("README"), b"bye").unwrap();
    fs::write(keep_dir.join("KEEP"), b"stay").unwrap();
    fs::set_permissions(&drop_dir, Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&keep_dir, Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(img.join("usr/share/doc"), Permissions::from_mode(0o555)).unwrap();

    apply_install_mask(
        &img,
        "",
        &["/usr/share/doc".into(), "-/usr/share/doc/keep/KEEP".into()],
    )
    .unwrap();
    assert!(!drop_dir.exists());
    assert!(!keep_dir.join("README").exists());
    assert_eq!(fs::read(keep_dir.join("KEEP")).unwrap(), b"stay");
    assert_eq!(
        fs::symlink_metadata(&keep_dir).unwrap().mode() & 0o777,
        0o555
    );

    // 2. Under EPREFIX="/opt", user INSTALL_MASK="/opt/app" must mask `<ED>/opt/app`
    //    and NOT `<ED>/app`, while synthetic `/{eprefix}/usr/share/doc` still masks `<ED>/usr/share/doc`.
    let img_pfx = tmp.0.join("img-pfx");
    let ed = img_pfx.join("opt");
    fs::create_dir_all(ed.join("opt/app")).unwrap();
    fs::create_dir_all(ed.join("app")).unwrap();
    fs::create_dir_all(ed.join("usr/share/doc/pkg")).unwrap();
    fs::write(ed.join("opt/app/drop.txt"), b"drop").unwrap();
    fs::write(ed.join("app/keep.txt"), b"keep").unwrap();
    fs::write(ed.join("usr/share/doc/pkg/README"), b"doc").unwrap();

    apply_install_mask(
        &img_pfx,
        "opt",
        &["/opt/app".into(), "/opt/usr/share/doc".into()],
    )
    .unwrap();
    assert!(!ed.join("opt/app").exists());
    assert_eq!(fs::read(ed.join("app/keep.txt")).unwrap(), b"keep");
    assert!(!ed.join("usr/share/doc").exists());
}
