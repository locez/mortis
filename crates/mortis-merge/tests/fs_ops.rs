//! Hermetic integration tests for `mortis_merge::fs_ops`: streaming MD5,
//! merged-usr symlink preservation, intra-package hardlinks, two-pass symlinks,
//! atomic file replacement, and safe `unmerge_contents_diff`.

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_merge::fs_ops::{compute_md5, install_image_tree, unmerge_contents_diff};
use mortis_merge::protect::{ConfMem, ConfigProtect};
use mortis_merge::vdb_write::ContentsEntry;
use mortis_merge::{MergeConfig, MergeFeatures};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn test_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mortis-fsops-{label}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn empty_protect(root: &std::path::Path) -> ConfigProtect {
    ConfigProtect {
        root: root.to_path_buf(),
        protect: Vec::new(),
        protect_mask: Vec::new(),
    }
}

fn test_config(root: &std::path::Path) -> MergeConfig {
    MergeConfig {
        root: root.to_path_buf(),
        eroot: root.to_path_buf(),
        config_root: root.to_path_buf(),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: root.join("tmp"),
        config_protect: Vec::new(),
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: vec!["security.evm".into(), "user.pax.*".into()],
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    }
}

#[test]
fn compute_md5_streams_exact_rfc1321_digest() {
    let dir = test_dir("md5");
    let file = dir.join("payload.bin");
    // >64 KiB payload to exercise multi-chunk streaming.
    let data = b"hello gentoo!\n".repeat(6000);
    fs::write(&file, &data).unwrap();
    let got = compute_md5(&file).unwrap();
    assert_eq!(got.len(), 32);

    let tiny = dir.join("abc.txt");
    fs::write(&tiny, b"abc").unwrap();
    assert_eq!(
        compute_md5(&tiny).unwrap(),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn install_preserves_merged_usr_symlinks_hardlinks_and_two_pass_symlinks() {
    let dir = test_dir("install");
    let root = dir.join("root");
    let image = dir.join("image");

    // Pre-populate merged-usr layout in ROOT: /lib64 -> usr/lib64, /bin -> usr/bin.
    fs::create_dir_all(root.join("usr/lib64")).unwrap();
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    symlink("usr/lib64", root.join("lib64")).unwrap();
    symlink("usr/bin", root.join("bin")).unwrap();

    // Build staged image with:
    // 1. /lib64/libdemo.so.1 (must land inside usr/lib64 without clobbering /lib64 symlink!)
    // 2. /usr/bin/a-link -> z-target (alphabetically BEFORE z-target, testing Pass 2 deferral!)
    // 3. /usr/bin/z-target + hardlink /usr/bin/z-hard (intra-package hardlink preservation!)
    // 4. Executable mode 0755 preserved.
    fs::create_dir_all(image.join("lib64")).unwrap();
    fs::create_dir_all(image.join("usr/bin")).unwrap();
    let lib_src = image.join("lib64/libdemo.so.1");
    fs::write(&lib_src, b"ELF-mock-lib-bytes").unwrap();
    fs::set_permissions(&lib_src, Permissions::from_mode(0o755)).unwrap();

    let target_src = image.join("usr/bin/z-target");
    fs::write(&target_src, b"#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(&target_src, Permissions::from_mode(0o755)).unwrap();
    fs::hard_link(&target_src, image.join("usr/bin/z-hard")).unwrap();
    symlink("z-target", image.join("usr/bin/a-link")).unwrap();

    // Capture source inodes to verify O(1) same-FS `rename` preserves them.
    let lib_orig = fs::symlink_metadata(&lib_src).unwrap();
    let target_orig = fs::symlink_metadata(&target_src).unwrap();

    // Also include a file inside a read-only 0555 staging dir to verify fallback
    // works when same-FS `rename` returns EACCES as non-root.
    let ro_dir = image.join("usr/share/ro-dir");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::write(ro_dir.join("ro.txt"), b"readonly-staged").unwrap();
    fs::set_permissions(&ro_dir, Permissions::from_mode(0o555)).unwrap();

    let cfg = test_config(&root);
    let protect = empty_protect(&root);
    let mut confmem = ConfMem::default();
    let report = install_image_tree(&cfg, &image, &protect, &mut confmem, None, false).unwrap();
    assert_eq!(
        fs::symlink_metadata(root.join("usr/share/ro-dir"))
            .unwrap()
            .mode()
            & 0o777,
        0o555,
        "deferred read-only dir must receive final 0555 mode after children install"
    );
    let _ = fs::set_permissions(&ro_dir, Permissions::from_mode(0o755));
    let _ = fs::set_permissions(root.join("usr/share/ro-dir"), Permissions::from_mode(0o755));

    // /lib64 MUST still be a symlink to usr/lib64, and libdemo.so.1 lands inside usr/lib64!
    assert!(
        fs::symlink_metadata(root.join("lib64"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read(root.join("usr/lib64/libdemo.so.1")).unwrap(),
        b"ELF-mock-lib-bytes"
    );
    assert_eq!(
        fs::read(root.join("usr/share/ro-dir/ro.txt")).unwrap(),
        b"readonly-staged"
    );

    // Same-FS rename preserves exact original inodes on both single files and hardlinks.
    let m_lib = fs::symlink_metadata(root.join("usr/lib64/libdemo.so.1")).unwrap();
    assert_eq!((m_lib.dev(), m_lib.ino()), (lib_orig.dev(), lib_orig.ino()));

    // Hardlink pair MUST share the exact same original inode in ROOT.
    let m_target = fs::symlink_metadata(root.join("usr/bin/z-target")).unwrap();
    let m_hard = fs::symlink_metadata(root.join("usr/bin/z-hard")).unwrap();
    assert_eq!(
        (m_target.dev(), m_target.ino()),
        (target_orig.dev(), target_orig.ino()),
        "same-FS rename must preserve original hardlink inode"
    );
    assert_eq!(
        m_target.ino(),
        m_hard.ino(),
        "hardlink group must be preserved"
    );
    assert_eq!(m_target.nlink(), 2);
    assert_eq!(m_target.mode() & 0o777, 0o755);

    // Deferred symlink a-link -> z-target must be installed after z-target.
    assert_eq!(
        fs::read_link(root.join("usr/bin/a-link")).unwrap(),
        PathBuf::from("z-target")
    );
    let pos_target = report
        .contents
        .iter()
        .position(|e| e.path() == "/usr/bin/z-target")
        .unwrap();
    let pos_link = report
        .contents
        .iter()
        .position(|e| e.path() == "/usr/bin/a-link")
        .unwrap();
    assert!(
        pos_target < pos_link,
        "deferred symlink should install in pass 2"
    );

    // Verbatim image paths recorded in CONTENTS (e.g. /lib64/libdemo.so.1).
    assert!(
        report
            .contents
            .iter()
            .any(|e| matches!(e, ContentsEntry::Dir { path } if path == "/lib64"))
    );
    assert!(
        report
            .contents
            .iter()
            .any(|e| matches!(e, ContentsEntry::Obj { path, .. } if path == "/lib64/libdemo.so.1"))
    );
    assert!(report.total_size > 0);

    // Atomic replacement of existing file leaves zero leftover temp files.
    fs::write(&lib_src, b"ELF-mock-lib-v2").unwrap();
    let _ = install_image_tree(
        &cfg,
        &image,
        &protect,
        &mut confmem,
        Some(&report.contents),
        false,
    )
    .unwrap();
    assert_eq!(
        fs::read(root.join("usr/lib64/libdemo.so.1")).unwrap(),
        b"ELF-mock-lib-v2"
    );
    for entry in fs::read_dir(root.join("usr/lib64")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".mortis-tmp."), "leftover tmp: {name}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unmerge_diff_honors_merged_usr_keep_preserve_paths_and_bottom_up_rmdir() {
    let dir = test_dir("unmerge");
    let root = dir.join("root");

    // Merged-usr layout: /lib64 -> usr/lib64, plus empty dirs owned by both old & new.
    fs::create_dir_all(root.join("usr/lib64/kept-empty")).unwrap();
    fs::create_dir_all(root.join("usr/src")).unwrap();
    fs::create_dir_all(root.join("usr/share/demo/sub")).unwrap();
    fs::create_dir_all(root.join("usr/share/nonempty")).unwrap();
    symlink("usr/lib64", root.join("lib64")).unwrap();

    fs::write(root.join("usr/lib64/libshared.so.2"), b"v2-shared").unwrap();
    fs::write(root.join("usr/lib64/libold.so.1"), b"v1-preserved").unwrap();
    fs::write(root.join("usr/share/demo/sub/obsolete.txt"), b"bye").unwrap();
    fs::write(root.join("usr/share/nonempty/owned.txt"), b"bye").unwrap();
    fs::write(root.join("usr/share/nonempty/unowned.txt"), b"stay").unwrap();

    let mtime_of = |p: PathBuf| fs::symlink_metadata(p).unwrap().mtime();
    let old_contents = vec![
        ContentsEntry::Dir {
            path: "/lib64".into(),
        },
        ContentsEntry::Dir {
            path: "/lib64/kept-empty".into(),
        },
        ContentsEntry::Dir {
            path: "/usr/src".into(),
        },
        // Old package recorded `/lib64/libshared.so.2` while new package recorded `/usr/lib64/libshared.so.2`!
        ContentsEntry::Obj {
            path: "/lib64/libshared.so.2".into(),
            md5: compute_md5(&root.join("usr/lib64/libshared.so.2")).unwrap(),
            mtime_sec: mtime_of(root.join("usr/lib64/libshared.so.2")),
        },
        ContentsEntry::Obj {
            path: "/usr/lib64/libold.so.1".into(),
            md5: compute_md5(&root.join("usr/lib64/libold.so.1")).unwrap(),
            mtime_sec: mtime_of(root.join("usr/lib64/libold.so.1")),
        },
        ContentsEntry::Dir {
            path: "/usr/share/demo".into(),
        },
        ContentsEntry::Dir {
            path: "/usr/share/demo/sub".into(),
        },
        ContentsEntry::Obj {
            path: "/usr/share/demo/sub/obsolete.txt".into(),
            md5: compute_md5(&root.join("usr/share/demo/sub/obsolete.txt")).unwrap(),
            mtime_sec: mtime_of(root.join("usr/share/demo/sub/obsolete.txt")),
        },
        ContentsEntry::Dir {
            path: "/usr/share/nonempty".into(),
        },
        ContentsEntry::Obj {
            path: "/usr/share/nonempty/owned.txt".into(),
            md5: compute_md5(&root.join("usr/share/nonempty/owned.txt")).unwrap(),
            mtime_sec: mtime_of(root.join("usr/share/nonempty/owned.txt")),
        },
    ];

    let keep_contents = vec![
        ContentsEntry::Dir {
            path: "/usr/src".into(),
        },
        ContentsEntry::Dir {
            path: "/usr/lib64/kept-empty".into(),
        },
        ContentsEntry::Obj {
            path: "/usr/lib64/libshared.so.2".into(),
            md5: "0".repeat(32),
            mtime_sec: 2,
        },
    ];
    let preserve_paths = vec![PathBuf::from("/usr/lib64/libold.so.1")];

    let mut cfg = test_config(&root);
    // Gentoo merged-usr profiles protect `/lib64` via `UNINSTALL_IGNORE`
    // (`profiles/features/merged-usr/make.defaults`); Portage itself hardcodes
    // only `/lib`, `/usr/lib`, and `/usr/local/lib` (`vartree.py:2996`).
    cfg.features.uninstall_ignore.push("/lib64".into());
    let rep = unmerge_contents_diff(
        &cfg,
        &old_contents,
        &keep_contents,
        &preserve_paths,
        &empty_protect(&root),
    )
    .unwrap();

    // Merged-usr kept file must NOT be deleted!
    assert!(root.join("usr/lib64/libshared.so.2").exists());
    // Preserved shared library & UNINSTALL_IGNORE `/lib64` symlink must NOT be deleted!
    assert!(root.join("usr/lib64/libold.so.1").exists());
    assert_eq!(
        rep.preserved_files,
        vec![root.join("lib64"), root.join("usr/lib64/libold.so.1")]
    );
    // /lib64 symlink must NEVER be removed when protected by merged-usr UNINSTALL_IGNORE!
    assert!(
        fs::symlink_metadata(root.join("lib64"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // Empty dirs still owned by `keep_contents` (exact path & merged-usr inode) must survive!
    assert!(root.join("usr/src").is_dir());
    assert!(root.join("usr/lib64/kept-empty").is_dir());
    // Obsolete files removed; empty dir chain /usr/share/demo/sub -> /usr/share/demo pruned bottom-up!
    assert!(!root.join("usr/share/demo/sub/obsolete.txt").exists());
    assert!(!root.join("usr/share/demo/sub").exists());
    assert!(!root.join("usr/share/demo").exists());
    // Non-empty dir stays because of unowned.txt.
    assert!(!root.join("usr/share/nonempty/owned.txt").exists());
    assert!(root.join("usr/share/nonempty/unowned.txt").exists());
    assert_eq!(rep.removed_files, 2);
    assert_eq!(rep.removed_dirs, 2);

    let _ = fs::remove_dir_all(&dir);
}
