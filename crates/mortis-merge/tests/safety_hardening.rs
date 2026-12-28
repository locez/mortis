//! Regression tests for P0/P1 live-system safety & merge parity hardening:
//! - Foreign VDB owner protection on standalone unmerge & upgrades
//! - Portage `!obj`/`!md5`/`!sym`/`!fif`/`!dev` checks outside `CONFIG_PROTECT`
//! - `ROOT != /` absolute-symlink jail & `..` sanitization across merge/unmerge/finalize/tar
//! - Cross-FS (`EXDEV`/RO-stage) `0600` `O_NOFOLLOW` temp copy & unpredictable naming
//! - Dir-vs-file/FIFO/symlink collisions, owned file/broken-symlink -> dir upgrades, atomic FIFOs
//! - Cross-process Portage advisory locks (VDB & `MtimeDb`) + `["installed", ..., "uninstall"]`
//! - `/etc/ld.so.conf*` `touched_shared_libs` & `needs_initial_env_update` (`csh.env`)

use std::fs::{self, Permissions};
use std::io::Cursor;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use mortis_merge::archive::extract_tar_with_xattrs_for_root;
use mortis_merge::collision::{CollisionPolicy, check_collisions};
use mortis_merge::elf::PreservedLibRegistry;
use mortis_merge::finalize::{find_cfg_updates, needs_initial_env_update};
use mortis_merge::fs_ops::{compute_md5, install_image_tree, unmerge_contents_diff};
use mortis_merge::mtimedb::{MtimeDb, ResumePkgType};
use mortis_merge::protect::{ConfMem, ConfigProtect};
use mortis_merge::vdb_write::ContentsEntry;
use mortis_merge::{
    MergeConfig, MergeEngine, MergeError, MergeFeatures, NoopLifecycleHook, StagedMergeInput,
};
use mortis_store::lock::LockGuard;
use serde_json::{Value, json};

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-safe-{tag}-{}-{}",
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
        fn chmod_r(p: &Path) {
            let _ = fs::set_permissions(p, Permissions::from_mode(0o755));
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    if e.file_type().is_ok_and(|t| t.is_dir()) {
                        chmod_r(&e.path());
                    }
                }
            }
        }
        chmod_r(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_cfg(base: &Path) -> MergeConfig {
    let root = base.join("root");
    MergeConfig {
        root: root.clone(),
        eroot: root.clone(),
        config_root: root.clone(),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: base.join("tmp"),
        config_protect: vec!["/etc".into()],
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    }
}

fn merge_staged_tree(
    engine: &MergeEngine<'_>,
    base: &Path,
    cpv: &str,
    slot: &str,
    populate: impl FnOnce(&Path),
) -> Result<mortis_merge::MergeResult, MergeError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let (cat, pf) = cpv.split_once('/').unwrap();
    let bdir = base
        .join("staged")
        .join(format!("{pf}-{}", SEQ.fetch_add(1, Ordering::Relaxed)));
    let (img, bi) = (bdir.join("image"), bdir.join("build-info"));
    fs::create_dir_all(&img).unwrap();
    fs::create_dir_all(&bi).unwrap();
    for (k, v) in [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", slot),
        ("EAPI", "8"),
        ("DEFINED_PHASES", "-"),
    ] {
        fs::write(bi.join(k), format!("{v}\n")).unwrap();
    }
    populate(&img);
    engine.merge_staged(&StagedMergeInput {
        cpv: cpv.into(),
        slot: slot.into(),
        ebuild_path: None,
        build_dir: bdir,
        image_dir: img,
        build_info_dir: bi,
        defined_phases: Vec::new(),
    })
}

fn put(base: &Path, rel: &str, mode: u32, data: &[u8]) {
    let p = base.join(rel.trim_start_matches('/'));
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
}

#[allow(unsafe_code)]
fn mkfifo(path: &Path, mode: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), mode as libc::mode_t) }, 0);
}

#[test]
fn unmerge_and_upgrade_protect_foreign_vdb_owners_across_splits_and_slots() {
    let tmp = Tmp::new("foreign-owners");
    let mut cfg = make_cfg(&tmp.0);
    cfg.collision_ignore = vec!["/usr/bin/shared".into(), "/usr/share/multi/*".into()];
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);

    // 1. Soft-blocker split: `old-1.0` and `new-1.0` both own `/usr/bin/shared`.
    merge_staged_tree(&eng, &tmp.0, "app-misc/old-1.0", "0", |img| {
        put(img, "/usr/bin/shared", 0o755, b"shared-from-old");
        put(img, "/usr/bin/old-only", 0o755, b"old-only");
    })
    .unwrap();
    merge_staged_tree(&eng, &tmp.0, "app-misc/new-1.0", "0", |img| {
        put(img, "/usr/bin/shared", 0o755, b"shared-from-new");
    })
    .unwrap();

    // Upgrading `old-1.0 -> old-2.0` (dropping `/usr/bin/shared`) MUST NOT delete it!
    merge_staged_tree(&eng, &tmp.0, "app-misc/old-2.0", "0", |img| {
        put(img, "/usr/bin/old-v2", 0o755, b"v2");
    })
    .unwrap();
    assert_eq!(
        fs::read(cfg.root.join("usr/bin/shared")).unwrap(),
        b"shared-from-new"
    );
    assert!(!cfg.root.join("usr/bin/old-only").exists());

    // 2. Multi-slot shared file: `multi:1` and `multi:2` both own `/usr/share/multi/common`.
    merge_staged_tree(&eng, &tmp.0, "dev-lang/multi-1.0", "1", |img| {
        put(img, "/usr/share/multi/common", 0o644, b"common");
        put(img, "/usr/share/multi/slot1", 0o644, b"s1");
    })
    .unwrap();
    merge_staged_tree(&eng, &tmp.0, "dev-lang/multi-2.0", "2", |img| {
        put(img, "/usr/share/multi/common", 0o644, b"common");
    })
    .unwrap();

    // Unmerging `multi-1.0` (slot 1) MUST keep `/usr/share/multi/common` owned by slot 2!
    eng.unmerge("dev-lang/multi-1.0", "test").unwrap();
    assert_eq!(
        fs::read(cfg.root.join("usr/share/multi/common")).unwrap(),
        b"common"
    );
    assert!(!cfg.root.join("usr/share/multi/slot1").exists());
}

#[test]
fn unmerge_enforces_md5_sym_and_type_checks_outside_config_protect() {
    let tmp = Tmp::new("unmerge-checks");
    let cfg = make_cfg(&tmp.0);
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);

    merge_staged_tree(&eng, &tmp.0, "app-misc/tools-1.0", "0", |img| {
        put(img, "/usr/bin/unmodified", 0o755, b"orig-clean");
        put(img, "/usr/bin/md5-changed", 0o755, b"orig-tool");
        put(img, "/usr/bin/type-changed", 0o755, b"orig-regular");
        fs::create_dir_all(img.join("usr/bin")).unwrap();
        symlink("target-v1", img.join("usr/bin/eselect-sym")).unwrap();
        mkfifo(&img.join("usr/lib/fifo-changed"), 0o644);
        mkfifo(&img.join("usr/lib/fifo-clean"), 0o644);
    })
    .unwrap();

    // Mutate paths OUTSIDE `CONFIG_PROTECT`:
    fs::write(cfg.root.join("usr/bin/md5-changed"), b"admin-patched").unwrap();
    fs::remove_file(cfg.root.join("usr/bin/type-changed")).unwrap();
    symlink("elsewhere", cfg.root.join("usr/bin/type-changed")).unwrap();
    fs::remove_file(cfg.root.join("usr/bin/eselect-sym")).unwrap();
    symlink("target-v2", cfg.root.join("usr/bin/eselect-sym")).unwrap();
    fs::remove_file(cfg.root.join("usr/lib/fifo-changed")).unwrap();
    fs::write(cfg.root.join("usr/lib/fifo-changed"), b"now-a-file").unwrap();

    let rep = eng.unmerge("app-misc/tools-1.0", "test").unwrap();

    // Clean regular file is removed; Portage (`vartree.py:3153-3159`) preserves
    // live FIFOs during normal unmerge unless `FEATURES=unmerge-orphans` is set.
    assert!(!cfg.root.join("usr/bin/unmodified").exists());
    assert!(
        fs::symlink_metadata(cfg.root.join("usr/lib/fifo-clean"))
            .unwrap()
            .file_type()
            .is_fifo()
    );
    assert_eq!(rep.removed_files, 1);

    // Every modified / type-changed entry outside CONFIG_PROTECT MUST survive!
    assert_eq!(
        fs::read(cfg.root.join("usr/bin/md5-changed")).unwrap(),
        b"admin-patched"
    );
    assert_eq!(
        fs::read_link(cfg.root.join("usr/bin/type-changed")).unwrap(),
        PathBuf::from("elsewhere")
    );
    assert_eq!(
        fs::read_link(cfg.root.join("usr/bin/eselect-sym")).unwrap(),
        PathBuf::from("target-v2")
    );
    assert_eq!(
        fs::read(cfg.root.join("usr/lib/fifo-changed")).unwrap(),
        b"now-a-file"
    );
    assert_eq!(rep.preserved_files.len(), 5);
}

#[test]
fn root_ne_slash_confines_absolute_symlinks_and_parent_traversal() {
    let tmp = Tmp::new("root-jail");
    let cfg = make_cfg(&tmp.0);
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);

    // Populate standard Gentoo absolute symlinks inside `ROOT != /`:
    fs::create_dir_all(cfg.root.join("var")).unwrap();
    fs::create_dir_all(cfg.root.join("run")).unwrap();
    fs::create_dir_all(cfg.root.join("usr/bin")).unwrap();
    fs::create_dir_all(cfg.root.join("etc")).unwrap();
    symlink("/run", cfg.root.join("var/run")).unwrap();
    symlink("/usr/bin", cfg.root.join("bin")).unwrap();
    symlink("/proc/self/mounts", cfg.root.join("etc/mtab")).unwrap();

    // Sentinel outside ROOT to ensure `..` traversal in CONTENTS can never escape.
    let outside = tmp.0.join("outside-sentinel.txt");
    fs::write(&outside, b"must-not-delete").unwrap();

    merge_staged_tree(&eng, &tmp.0, "sys-apps/jailtest-1.0", "0", |img| {
        put(img, "/var/run/service.pid", 0o644, b"1234\n");
        put(img, "/bin/jail-sh", 0o755, b"#!/bin/sh\n");
    })
    .unwrap();

    // Must land strictly inside ROOT/run and ROOT/usr/bin (NOT host /run or /usr/bin!).
    assert_eq!(
        fs::read(cfg.root.join("run/service.pid")).unwrap(),
        b"1234\n"
    );
    assert_eq!(
        fs::read(cfg.root.join("usr/bin/jail-sh")).unwrap(),
        b"#!/bin/sh\n"
    );
    assert!(
        fs::symlink_metadata(cfg.root.join("var/run"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Malicious `..` entry in VDB CONTENTS must stay clamped inside ROOT.
    let bad_old = vec![ContentsEntry::Obj {
        path: "/../../outside-sentinel.txt".into(),
        md5: compute_md5(&outside).unwrap(),
        mtime_sec: 1,
    }];
    let protect = ConfigProtect::new(&cfg.root, &[], &[]);
    unmerge_contents_diff(&cfg, &bad_old, &[], &[], &protect).unwrap();
    assert!(outside.is_file(), "outside sentinel must never be deleted");

    // `find_cfg_updates` with an absolute symlink inside eroot -> `/etc` must NOT
    // scan host `/etc` — it must stay inside eroot!
    let eroot = fs::canonicalize(&cfg.root).unwrap();
    fs::create_dir_all(eroot.join("real_etc")).unwrap();
    fs::write(eroot.join("real_etc/._cfg0000_inside.conf"), b"x").unwrap();
    symlink("/real_etc", eroot.join("etc/abs_link")).unwrap();
    let found = find_cfg_updates(&eroot, &["/etc/abs_link".into()], &[]);
    assert_eq!(
        found,
        vec![
            eroot
                .join("real_etc/._cfg0000_inside.conf")
                .to_string_lossy()
                .into_owned()
        ]
    );

    // `extract_tar_with_xattrs_for_root` reads `<ROOT>/etc/passwd` cleanly without panicking.
    fs::write(cfg.root.join("etc/passwd"), "demo:x:4242:4242::/:/bin/sh\n").unwrap();
    fs::write(cfg.root.join("etc/group"), "demo:x:4242:\n").unwrap();
    let mut hdr = [0u8; 512];
    hdr[..11].copy_from_slice(b"usr/bin/own");
    hdr[100..108].copy_from_slice(b"0000755\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(b"00000000000\0");
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..265].copy_from_slice(b"ustar\x0000");
    hdr[265..269].copy_from_slice(b"demo");
    hdr[297..301].copy_from_slice(b"demo");
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut tar_bytes = hdr.to_vec();
    tar_bytes.extend_from_slice(&[0u8; 1024]);
    let extract_dir = tmp.0.join("extract");
    extract_tar_with_xattrs_for_root(&mut Cursor::new(tar_bytes), &extract_dir, &cfg.root).unwrap();
    assert!(extract_dir.join("usr/bin/own").is_file());
}

#[test]
fn cross_fs_fallback_temp_copy_keeps_0600_and_never_clobbers_symlinks() {
    let tmp = Tmp::new("secure-tmp");
    let cfg = make_cfg(&tmp.0);
    let img = tmp.0.join("image");

    // Put a 0600 secret inside a 0555 staging dir so same-FS `rename` gets EACCES
    // (when non-root) and exercises the secure copy_to_secure_temp fallback path.
    let sec_dir = img.join("etc/secrets");
    fs::create_dir_all(&sec_dir).unwrap();
    let secret = sec_dir.join("tls.key");
    fs::write(&secret, b"PRIVATE-KEY-MATERIAL").unwrap();
    fs::set_permissions(&secret, Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&sec_dir, Permissions::from_mode(0o555)).unwrap();

    // Plant a trap symlink matching the old predictable temp filename.
    let dest_dir = cfg.root.join("etc/secrets");
    fs::create_dir_all(&dest_dir).unwrap();
    let victim = tmp.0.join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();
    let trap = dest_dir.join(format!(".mortis-tmp.{}.0", std::process::id()));
    symlink(&victim, &trap).unwrap();

    let protect = ConfigProtect::new(&cfg.root, &[], &[]);
    let mut confmem = ConfMem::default();
    install_image_tree(&cfg, &img, &protect, &mut confmem, None, false).unwrap();

    let _ = fs::set_permissions(&sec_dir, Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&dest_dir, Permissions::from_mode(0o755));

    let installed = dest_dir.join("tls.key");
    assert_eq!(fs::read(&installed).unwrap(), b"PRIVATE-KEY-MATERIAL");
    assert_eq!(
        fs::symlink_metadata(&installed).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read(&victim).unwrap(),
        b"untouched",
        "symlink trap must never be followed or overwritten"
    );
}

#[test]
fn dir_vs_file_fifo_symlink_collisions_and_owned_file_to_dir_upgrade() {
    let tmp = Tmp::new("dir-collisions");
    let cfg = make_cfg(&tmp.0);
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);

    // Install foreign package owning a directory and a file.
    merge_staged_tree(&eng, &tmp.0, "app-misc/owner-1.0", "0", |img| {
        fs::create_dir_all(img.join("usr/share/owned_dir")).unwrap();
        put(img, "/usr/share/owned_file", 0o644, b"foreign");
    })
    .unwrap();

    // (1) Regular file replacing live directory -> blocked up front with owner CPV!
    let err_file_over_dir = merge_staged_tree(&eng, &tmp.0, "app-misc/badfile-1.0", "0", |img| {
        put(img, "/usr/share/owned_dir", 0o644, b"clash");
    })
    .unwrap_err();
    match err_file_over_dir {
        MergeError::Collision { message, .. } => {
            assert!(
                message.contains("app-misc/owner-1.0"),
                "expected dir owner in message, got: {message}"
            );
        }
        other => panic!("expected Collision, got {other:?}"),
    }

    // (2) FIFO replacing live directory -> ALSO blocked cleanly up front even with policy None!
    let mut cfg_none = cfg.clone();
    cfg_none.features.protect_owned = false;
    cfg_none.features.collision_protect = false;
    let eng_none = MergeEngine::new(&cfg_none, &NoopLifecycleHook);
    let err_fifo_over_dir =
        merge_staged_tree(&eng_none, &tmp.0, "app-misc/badfifo-1.0", "0", |img| {
            mkfifo(&img.join("usr/share/owned_dir"), 0o644);
        })
        .unwrap_err();
    assert!(matches!(err_fifo_over_dir, MergeError::Collision { .. }));

    // (3) Empty directory replacing foreign file -> blocked up front!
    let img_dir_over_file = tmp.0.join("img-dir-over-file");
    fs::create_dir_all(img_dir_over_file.join("usr/share/owned_file")).unwrap();
    let rep = check_collisions(
        &cfg,
        &img_dir_over_file,
        CollisionPolicy::ProtectOwned,
        &[],
        &PreservedLibRegistry::default(),
    )
    .unwrap();
    assert_eq!(rep.collisions.len(), 1);
    assert_eq!(
        rep.collisions[0].owner_cpv.as_deref(),
        Some("app-misc/owner-1.0")
    );

    // (4) Owned regular file + owned broken symlink -> directory upgrade + atomic FIFO replace!
    merge_staged_tree(&eng, &tmp.0, "app-misc/morph-1.0", "0", |img| {
        put(img, "/usr/share/morph_file", 0o644, b"old-file");
        fs::create_dir_all(img.join("usr/share")).unwrap();
        symlink("dangling-target", img.join("usr/share/morph_sym")).unwrap();
        mkfifo(&img.join("usr/share/morph_fifo"), 0o640);
    })
    .unwrap();
    merge_staged_tree(&eng, &tmp.0, "app-misc/morph-2.0", "0", |img| {
        put(
            img,
            "/usr/share/morph_file/inside.txt",
            0o644,
            b"new-in-dir",
        );
        put(
            img,
            "/usr/share/morph_sym/child.txt",
            0o644,
            b"was-broken-sym",
        );
        mkfifo(&img.join("usr/share/morph_fifo"), 0o600);
    })
    .unwrap();

    assert!(cfg.root.join("usr/share/morph_file").is_dir());
    assert_eq!(
        fs::read(cfg.root.join("usr/share/morph_file/inside.txt")).unwrap(),
        b"new-in-dir"
    );
    assert_eq!(
        fs::read(cfg.root.join("usr/share/morph_file.backup.0000")).unwrap(),
        b"old-file"
    );
    assert!(cfg.root.join("usr/share/morph_sym").is_dir());
    assert_eq!(
        fs::read(cfg.root.join("usr/share/morph_sym/child.txt")).unwrap(),
        b"was-broken-sym"
    );
    assert!(
        fs::symlink_metadata(cfg.root.join("usr/share/morph_sym.backup.0000"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let fifo_meta = fs::symlink_metadata(cfg.root.join("usr/share/morph_fifo")).unwrap();
    assert!(fifo_meta.file_type().is_fifo());
    // Portage (`vartree.py:503`) keeps an existing live FIFO untouched across upgrades.
    assert_eq!(fifo_meta.mode() & 0o777, 0o640);
}

#[test]
fn unmerge_orphans_respects_config_protect_and_eprefix_omits_prefix_ancestors_in_contents() {
    let tmp = Tmp::new("uo-eprefix");
    let mut cfg = make_cfg(&tmp.0);
    cfg.eroot = cfg.root.join("opt/pfx");
    cfg.vdb_dir = cfg.eroot.join("var/db/pkg");
    cfg.config_protect = vec!["/etc".into()];
    cfg.features.unmerge_orphans = true;
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);

    merge_staged_tree(&eng, &tmp.0, "app-misc/pfx-uo-1.0", "0", |img| {
        put(img, "/opt/pfx/usr/share/data.txt", 0o644, b"v1");
        put(img, "/opt/pfx/etc/app.conf", 0o644, b"cfg-v1");
    })
    .unwrap();
    let contents = fs::read_to_string(cfg.vdb_dir.join("app-misc/pfx-uo-1.0/CONTENTS")).unwrap();
    assert!(
        !contents
            .lines()
            .any(|l| l == "dir /opt" || l == "dir /opt/pfx"),
        "CONTENTS must not record EPREFIX ancestors:\n{contents}"
    );
    assert!(contents.lines().any(|l| l == "dir /opt/pfx/usr"));

    // Mutate both unprotected and CONFIG_PROTECT files, then upgrade to v2 dropping both.
    fs::write(cfg.root.join("opt/pfx/usr/share/data.txt"), b"mutated").unwrap();
    fs::write(cfg.root.join("opt/pfx/etc/app.conf"), b"user-edited").unwrap();
    merge_staged_tree(&eng, &tmp.0, "app-misc/pfx-uo-2.0", "0", |img| {
        put(img, "/opt/pfx/usr/share/v2.txt", 0o644, b"v2");
    })
    .unwrap();
    assert!(!cfg.root.join("opt/pfx/usr/share/data.txt").exists());
    assert_eq!(
        fs::read(cfg.root.join("opt/pfx/etc/app.conf")).unwrap(),
        b"user-edited"
    );
    assert!(cfg.eroot.is_dir());

    // Unmerging the last package owning an `info` dir cleans up leftover `dir`/`dir.old`
    // index files so the empty `info` directory is pruned (matching `vartree.py::_unmerge_dirs`).
    let mut cfg_info = make_cfg(&tmp.0);
    cfg_info.root = tmp.0.join("info_root");
    cfg_info.eroot = cfg_info.root.clone();
    cfg_info.config_root = cfg_info.root.clone();
    cfg_info.vdb_dir = cfg_info.eroot.join("var/db/pkg");
    let eng_info = MergeEngine::new(&cfg_info, &NoopLifecycleHook);
    merge_staged_tree(&eng_info, &tmp.0, "app-misc/info-only-1.0", "0", |img| {
        put(img, "/usr/share/info/sample.info", 0o644, b"info-body");
    })
    .unwrap();
    fs::write(cfg_info.root.join("usr/share/info/dir"), b"index").unwrap();
    fs::write(cfg_info.root.join("usr/share/info/dir.old"), b"old").unwrap();
    eng_info.unmerge("app-misc/info-only-1.0", "test").unwrap();
    assert!(!cfg_info.root.join("usr/share/info").exists());
}

#[test]
fn portage_locks_interlock_vdb_and_mtimedb_preserves_installed_uninstall() {
    let tmp = Tmp::new("locks-mtimedb");
    let cfg = make_cfg(&tmp.0);
    fs::create_dir_all(cfg.vdb_dir.parent().unwrap()).unwrap();

    // 1. Holding the Portage VDB lock blocks a concurrent `merge_staged` until dropped.
    let vdb_guard = LockGuard::acquire(&cfg.vdb_dir).unwrap();
    let cfg_bg = cfg.clone();
    let base_bg = tmp.0.clone();
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let eng = MergeEngine::new(&cfg_bg, &NoopLifecycleHook);
        merge_staged_tree(&eng, &base_bg, "app-misc/locked-1.0", "0", |img| {
            put(img, "/usr/bin/locked", 0o755, b"ok");
        })
        .unwrap();
        tx.send(()).unwrap();
    });
    assert!(
        rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "merge_staged must wait on VDB LockGuard"
    );
    drop(vdb_guard);
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    handle.join().unwrap();

    // 2. Holding the MtimeDb lock blocks `MtimeDb::update_locked` until dropped.
    let eroot = cfg.eroot.clone();
    let mt_path = MtimeDb::path_for(&eroot);
    fs::create_dir_all(mt_path.parent().unwrap()).unwrap();
    let mt_guard = LockGuard::acquire(&mt_path).unwrap();
    let eroot_bg = eroot.clone();
    let (tx2, rx2) = mpsc::channel();
    let h2 = std::thread::spawn(move || {
        MtimeDb::update_locked(&eroot_bg, |db| {
            db.preserved
                .insert("version".into(), Value::String("3.0.83".into()));
        })
        .unwrap();
        tx2.send(()).unwrap();
    });
    assert!(
        rx2.recv_timeout(Duration::from_millis(120)).is_err(),
        "MtimeDb::update_locked must wait on mtimedb LockGuard"
    );
    drop(mt_guard);
    rx2.recv_timeout(Duration::from_secs(5)).unwrap();
    h2.join().unwrap();

    // 3. Portage `["installed", root, cpv, "uninstall"]` tuples survive load/mark_merged/save!
    let norm = MtimeDb::normalize_root_str(&eroot);
    let raw = json!({
        "info": {},
        "ldpath": {},
        "starttime": 1,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["@world"],
            "mergelist": [
                ["ebuild", norm, "dev-libs/new-1.0", "merge"],
                ["installed", norm, "dev-libs/old-1.0", "uninstall"],
                ["binary", norm, "app-misc/after-1.0", "merge"]
            ],
            "myopts": { "--update": true }
        }
    });
    fs::write(&mt_path, serde_json::to_string_pretty(&raw).unwrap()).unwrap();

    let mut db = MtimeDb::load(&eroot).unwrap();
    assert_eq!(db.resume.as_ref().unwrap().mergelist.len(), 2);
    assert_eq!(
        db.resume.as_ref().unwrap().mergelist[0].pkg_type,
        ResumePkgType::Ebuild
    );
    assert_eq!(
        db.resume_installed_entries(),
        vec![[
            "installed".to_owned(),
            norm.clone(),
            "dev-libs/old-1.0".to_owned(),
            "uninstall".to_owned()
        ]]
    );

    assert!(db.mark_merged("dev-libs/new-1.0"));
    db.save(&eroot).unwrap();

    let on_disk: Value = serde_json::from_str(&fs::read_to_string(&mt_path).unwrap()).unwrap();
    let ml = on_disk["resume"]["mergelist"].as_array().unwrap();
    assert_eq!(ml.len(), 2);
    assert_eq!(
        ml[0],
        json!(["installed", norm, "dev-libs/old-1.0", "uninstall"])
    );
    assert_eq!(
        ml[1],
        json!(["binary", norm, "app-misc/after-1.0", "merge"])
    );
}

#[test]
fn ld_so_conf_touches_shared_libs_and_needs_initial_env_update_checks_csh_env() {
    let tmp = Tmp::new("ldconf-env");
    let cfg = make_cfg(&tmp.0);
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);

    // Installing `/etc/ld.so.conf` and `/etc/ld.so.conf.d/99custom.conf` both mark `touched_shared_libs`.
    let r1 = merge_staged_tree(&eng, &tmp.0, "sys-libs/ldconf-1.0", "0", |img| {
        put(
            img,
            "/etc/ld.so.conf",
            0o644,
            b"include ld.so.conf.d/*.conf\n",
        );
    })
    .unwrap();
    assert!(r1.touched_shared_libs);
    let u1 = eng.unmerge("sys-libs/ldconf-1.0", "test").unwrap();
    assert!(u1.touched_shared_libs);

    let r2 = merge_staged_tree(&eng, &tmp.0, "sys-libs/ldconfd-1.0", "0", |img| {
        put(img, "/etc/ld.so.conf.d/99custom.conf", 0o644, b"/opt/lib\n");
    })
    .unwrap();
    assert!(r2.touched_shared_libs);
    let u2 = eng.unmerge("sys-libs/ldconfd-1.0", "test").unwrap();
    assert!(u2.touched_shared_libs);

    // `needs_initial_env_update` checks BOTH `/etc/profile.env` AND `/etc/csh.env`.
    assert!(!needs_initial_env_update(&cfg.eroot));
    fs::create_dir_all(cfg.eroot.join("etc/env.d")).unwrap();
    assert!(needs_initial_env_update(&cfg.eroot));
    fs::write(cfg.eroot.join("etc/profile.env"), b"export PATH=/usr/bin\n").unwrap();
    assert!(
        needs_initial_env_update(&cfg.eroot),
        "missing /etc/csh.env must still require initial env-update"
    );
    fs::write(cfg.eroot.join("etc/csh.env"), b"setenv PATH /usr/bin\n").unwrap();
    assert!(!needs_initial_env_update(&cfg.eroot));
}
