//! Wave-1 regression tests for `mortis-merge` VDB, locking, Prefix, ELF,
//! collision, unmerge, `mtimedb`, and transaction hardening fixes (`FS-2`..`FS-19`,
//! `VDB-2`..`VDB-15`).

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use mortis_merge::elf::{LinkageMap, PreservedLibRegistry};
use mortis_merge::finalize::{
    find_cfg_updates_in_root, read_preserved_libs_summary, read_preserved_libs_summary_in_root,
    update_world_locked,
};
use mortis_merge::mtimedb::{MtimeDb, ResumeEntry, ResumeList, ResumePkgType};
use mortis_merge::prepare::{find_ro_mounts_from_mountinfo, prepare_binpkg};
use mortis_merge::protect::ConfigProtect;
use mortis_merge::vdb_write::{
    ContentsEntry, commit_vdb_dir, format_contents, next_counter, try_format_contents,
};
use mortis_merge::{
    BinpkgMergeInput, LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeFeatures,
    MergeResult, NoopLifecycleHook, PhaseKind, PhaseRequest, StagedMergeInput,
};
use mortis_store::config::PortageConfig;
use mortis_store::digest::HashAlgo;
use mortis_store::lock::LockGuard;
use serde_json::json;

struct Fx {
    dir: PathBuf,
    cfg: MergeConfig,
}

impl Fx {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-tx-hardening-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("root");
        let tmpdir = dir.join("tmp");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&tmpdir).unwrap();
        let cfg = MergeConfig {
            vdb_dir: root.join("var/db/pkg"),
            eroot: root.clone(),
            config_root: root.clone(),
            root,
            tmpdir,
            config_protect: vec!["/etc".into()],
            config_protect_mask: vec!["/etc/env.d".into()],
            collision_ignore: Vec::new(),
            xattr_exclude: Vec::new(),
            install_mask: Vec::new(),
            has_user_bashrc: false,
            features: MergeFeatures::default(),
        };
        Self { dir, cfg }
    }

    fn stage(
        &self,
        cpv: &str,
        slot: &str,
        defined_phases: &str,
        populate: impl FnOnce(&Path, &Path),
    ) -> StagedMergeInput {
        static BUILD_SEQ: AtomicU64 = AtomicU64::new(0);
        let bdir = self.dir.join(format!(
            "build-{}-{}",
            cpv.replace('/', "_"),
            BUILD_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let image_dir = bdir.join("image");
        let build_info_dir = bdir.join("build-info");
        fs::create_dir_all(&image_dir).unwrap();
        fs::create_dir_all(&build_info_dir).unwrap();
        fs::write(build_info_dir.join("SLOT"), format!("{slot}\n")).unwrap();
        fs::write(
            build_info_dir.join("DEFINED_PHASES"),
            format!("{defined_phases}\n"),
        )
        .unwrap();
        fs::write(build_info_dir.join("EAPI"), "8\n").unwrap();
        populate(&image_dir, &build_info_dir);
        StagedMergeInput {
            cpv: cpv.to_owned(),
            slot: slot.to_owned(),
            ebuild_path: None,
            build_dir: bdir,
            image_dir,
            build_info_dir,
            defined_phases: Vec::new(),
        }
    }

    fn merge(
        &self,
        cpv: &str,
        slot: &str,
        populate: impl FnOnce(&Path, &Path),
    ) -> Result<MergeResult, MergeError> {
        let input = self.stage(cpv, slot, "-", populate);
        MergeEngine::new(&self.cfg, &NoopLifecycleHook).merge_staged(&input)
    }
}

impl Drop for Fx {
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
        make_writable(&self.dir);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn put(base: &Path, rel: &str, mode: u32, data: &[u8]) -> PathBuf {
    let p = base.join(rel.trim_start_matches('/'));
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
    p
}

fn mkfifo(path: &Path, mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    #[allow(unsafe_code)]
    let rc = unsafe { libc::mkfifo(c.as_ptr(), mode as libc::mode_t) };
    assert_eq!(rc, 0, "mkfifo failed for {}", path.display());
}

/// Minimal ELF64 x86_64 LE DSO/executable with `PT_LOAD`, `PT_DYNAMIC`, and `.dynstr`.
fn build_elf64(soname: Option<&str>, needed: &[&str], runpath: Option<&str>) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut add = |s: &str| -> u64 {
        let off = strtab.len() as u64;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };
    let soname_off = soname.map(&mut add);
    let needed_offs: Vec<u64> = needed.iter().map(|s| add(s)).collect();
    let runpath_off = runpath.map(&mut add);

    let mut dyn_ents: Vec<(u64, u64)> = needed_offs.into_iter().map(|o| (1, o)).collect();
    if let Some(o) = soname_off {
        dyn_ents.push((14, o));
    }
    if let Some(o) = runpath_off {
        dyn_ents.push((29, o));
    }
    let dyn_off = 64 + 2 * 56;
    let dyn_sz = (dyn_ents.len() + 3) * 16;
    let strtab_off = dyn_off + dyn_sz;
    let vaddr = 0x40_0000u64;
    dyn_ents.push((5, vaddr + strtab_off as u64));
    dyn_ents.push((10, strtab.len() as u64));
    dyn_ents.push((0, 0));

    let total = strtab_off + strtab.len();
    let mut buf = vec![0u8; total];
    let w = |b: &mut [u8], o: usize, v: u64, n: usize| {
        b[o..o + n].copy_from_slice(&v.to_le_bytes()[..n]);
    };
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELF64
    buf[5] = 1; // LE
    buf[6] = 1;
    w(&mut buf, 16, 3, 2); // ET_DYN
    w(&mut buf, 18, 62, 2); // EM_X86_64
    w(&mut buf, 20, 1, 4);
    w(&mut buf, 32, 64, 8); // e_phoff
    w(&mut buf, 52, 64, 2); // e_ehsize
    w(&mut buf, 54, 56, 2); // e_phentsize
    w(&mut buf, 56, 2, 2); // e_phnum

    // PT_LOAD
    w(&mut buf, 64, 1, 4);
    w(&mut buf, 68, 5, 4);
    w(&mut buf, 80, vaddr, 8);
    w(&mut buf, 88, vaddr, 8);
    w(&mut buf, 96, total as u64, 8);
    w(&mut buf, 104, total as u64, 8);
    w(&mut buf, 112, 0x1000, 8);

    // PT_DYNAMIC
    let p2 = 64 + 56;
    w(&mut buf, p2, 2, 4);
    w(&mut buf, p2 + 4, 6, 4);
    w(&mut buf, p2 + 8, dyn_off as u64, 8);
    w(&mut buf, p2 + 16, vaddr + dyn_off as u64, 8);
    w(&mut buf, p2 + 24, vaddr + dyn_off as u64, 8);
    w(&mut buf, p2 + 32, dyn_sz as u64, 8);
    w(&mut buf, p2 + 40, dyn_sz as u64, 8);
    w(&mut buf, p2 + 48, 8, 8);

    for (i, (tag, val)) in dyn_ents.into_iter().enumerate() {
        let o = dyn_off + i * 16;
        w(&mut buf, o, tag, 8);
        w(&mut buf, o + 8, val, 8);
    }
    buf[strtab_off..].copy_from_slice(&strtab);
    buf
}

fn build_tar_bytes(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, mode, data) in entries {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000u64).as_bytes());
        h[148..156].fill(b' ');
        h[156] = b'0';
        h[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn build_gpkg(path: &Path, pf: &str, meta: &[(&str, &[u8])], files: &[(&str, u32, &[u8])]) {
    let meta_tar = build_tar_bytes(
        &meta
            .iter()
            .map(|(k, v)| (format!("metadata/{k}"), 0o644, *v))
            .collect::<Vec<_>>()
            .iter()
            .map(|(k, m, v)| (k.as_str(), *m, *v))
            .collect::<Vec<_>>(),
    );
    let img_tar = build_tar_bytes(
        &files
            .iter()
            .map(|(k, m, v)| (format!("image/{}", k.trim_start_matches('/')), *m, *v))
            .collect::<Vec<_>>()
            .iter()
            .map(|(k, m, v)| (k.as_str(), *m, *v))
            .collect::<Vec<_>>(),
    );
    let mut manifest = String::new();
    for (name, data) in [
        ("gpkg-1", &b""[..]),
        ("metadata.tar", &meta_tar[..]),
        ("image.tar", &img_tar[..]),
    ] {
        let b2 = HashAlgo::Blake2b.hex_digest(data);
        manifest.push_str(&format!("DATA {name} {} BLAKE2B {b2}\n", data.len()));
    }
    let outer = build_tar_bytes(&[
        (&format!("{pf}/gpkg-1"), 0o644, b""),
        (&format!("{pf}/metadata.tar"), 0o644, &meta_tar),
        (&format!("{pf}/image.tar"), 0o644, &img_tar),
        (&format!("{pf}/Manifest"), 0o644, manifest.as_bytes()),
    ]);
    fs::write(path, outer).unwrap();
}

fn stamp_format1(pkg_dir: &Path, body: &str) {
    let meta = pkg_dir.join("metadata");
    fs::write(&meta, body).unwrap();
    let st = fs::metadata(pkg_dir).unwrap();
    let ns = i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec());
    let mut full = fs::read_to_string(&meta).unwrap();
    full.push_str(&format!("#dir_mtime={ns}\n"));
    fs::write(&meta, full).unwrap();
}

// ---------------------------------------------------------------------------
// FS-2: Secure 0700 staging directories (refuse pre-planted symlink / 0755)
// ---------------------------------------------------------------------------

#[test]
fn fs2_staging_dir_refuses_preplanted_symlink_and_enforces_0700() {
    let fx = Fx::new("fs2");
    let pkg = fx.dir.join("demo-1.0.gpkg.tar");
    build_gpkg(
        &pkg,
        "demo-1.0",
        &[("SLOT", b"0\n"), ("EAPI", b"8\n")],
        &[("/usr/bin/demo", 0o755, b"ok")],
    );
    let input = BinpkgMergeInput {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        pkg_path: pkg,
        build_id: None,
        repo: None,
        defined_phases: Vec::new(),
    };

    // Pre-planted attacker symlink at predictable `<tmpdir>/mortis-merge` is
    // completely ignored because staging allocates a unique per-operation top-level
    // `mortis-merge-<pid>-<seq>-<rand>/<cat>/<pf>` tree (`0700` at every level).
    let outside = fx.dir.join("attacker-outside");
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, fx.cfg.tmpdir.join("mortis-merge")).unwrap();
    let prep = prepare_binpkg(&fx.cfg, &input).unwrap();
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    let leaf = prep.staging_dir().to_path_buf();
    let cat_dir = leaf.parent().unwrap().to_path_buf();
    let top_dir = cat_dir.parent().unwrap().to_path_buf();
    assert_eq!(top_dir.parent(), Some(fx.cfg.tmpdir.as_path()));
    assert!(
        top_dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("mortis-merge-")
    );
    for d in [&top_dir, &cat_dir, &leaf] {
        assert_eq!(fs::symlink_metadata(d).unwrap().mode() & 0o777, 0o700);
    }

    // Regression (`#37`): Portage `EbuildBuildDir` chmod's `dirname(PORTAGE_BUILDDIR)`
    // and `dirname(catdir)` to `0770` during bash hooks (`profile.bashrc` / `preinst`).
    // Subsequent `prepare_binpkg` calls must keep succeeding cleanly without failing
    // on a reused shared parent!
    fs::set_permissions(&cat_dir, Permissions::from_mode(0o770)).unwrap();
    fs::set_permissions(&top_dir, Permissions::from_mode(0o770)).unwrap();
    let prep2 = prepare_binpkg(&fx.cfg, &input).unwrap();
    assert_ne!(prep2.staging_dir(), prep.staging_dir());
    let top_dir2 = prep2
        .staging_dir()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    drop(prep);
    drop(prep2);
    assert!(
        !top_dir.exists(),
        "top-level staging dir must clean up on drop"
    );
    assert!(
        !top_dir2.exists(),
        "second top-level staging dir must clean up on drop"
    );
    fs::remove_file(fx.cfg.tmpdir.join("mortis-merge")).unwrap();
}

// ---------------------------------------------------------------------------
// FS-3: Dir symlink protection, /lib protection, UNINSTALL_IGNORE
// ---------------------------------------------------------------------------

#[test]
fn fs3_unmerge_preserves_dir_symlinks_lib_symlink_and_uninstall_ignore() {
    let fx = Fx::new("fs3");
    fs::create_dir_all(fx.cfg.root.join("usr/lib")).unwrap();
    fs::create_dir_all(fx.cfg.root.join("opt/real_shared")).unwrap();

    fx.merge("app-misc/pkg-a-1.0", "0", |img, _| {
        fs::create_dir_all(img.join("opt")).unwrap();
        symlink("real_shared", img.join("opt/shared")).unwrap();
        symlink("usr/lib", img.join("lib")).unwrap();
        put(img, "/usr/bin/drop-me", 0o755, b"bye");
    })
    .unwrap();

    // Kernel module package installing under `/lib/modules/...` (default `UNINSTALL_IGNORE=/lib/modules/*`).
    fx.merge("sys-kernel/kmod-1.0", "0", |img, _| {
        put(img, "/lib/modules/6.12/keep.ko", 0o644, b"kmod");
    })
    .unwrap();

    // Foreign package B installs into /opt/shared -> /opt/real_shared.
    fx.merge("app-misc/pkg-b-1.0", "0", |img, _| {
        put(img, "/opt/shared/b.so", 0o644, b"from-b");
    })
    .unwrap();

    let eng = MergeEngine::new(&fx.cfg, &NoopLifecycleHook);
    eng.unmerge("app-misc/pkg-a-1.0", "test").unwrap();
    eng.unmerge("sys-kernel/kmod-1.0", "test").unwrap();

    assert!(
        fs::symlink_metadata(fx.cfg.root.join("lib"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "/lib symlink must never be unlinked"
    );
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("opt/shared"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "directory symlink used by pkg-b must survive unmerge"
    );
    assert!(
        fx.cfg.root.join("usr/lib/modules/6.12/keep.ko").is_file()
            || fx.cfg.root.join("lib/modules/6.12/keep.ko").is_file(),
        "default UNINSTALL_IGNORE=/lib/modules/* must protect kernel modules"
    );
    assert!(!fx.cfg.root.join("usr/bin/drop-me").exists());
}

// ---------------------------------------------------------------------------
// FS-4: Merged-usr internal collision aborts before mutating /
// ---------------------------------------------------------------------------

#[test]
fn fs4_merged_usr_internal_collision_aborts_before_mutating_root() {
    let mut fx = Fx::new("fs4");
    fs::create_dir_all(fx.cfg.root.join("usr/bin")).unwrap();
    symlink("usr/bin", fx.cfg.root.join("bin")).unwrap();
    // Even with CollisionPolicy::None, merged-usr internal conflict MUST abort!
    fx.cfg.features.protect_owned = false;
    fx.cfg.features.collision_protect = false;

    let err = fx
        .merge("app-misc/broken-1.0", "0", |img, _| {
            put(img, "/usr/bin/foo", 0o755, b"ELF-binary");
            fs::create_dir_all(img.join("bin")).unwrap();
            symlink("/usr/bin/foo", img.join("bin/foo")).unwrap();
        })
        .unwrap_err();
    assert!(matches!(err, MergeError::Collision { .. }), "got {err:?}");
    assert!(!fx.cfg.root.join("usr/bin/foo").exists());
}

// ---------------------------------------------------------------------------
// FS-5 + VDB-6: Direct locks + NO locks held across LifecycleHook::run_phase
// ---------------------------------------------------------------------------

#[test]
fn fs5_vdb6_locks_released_during_all_lifecycle_hooks_and_direct_locks_used() {
    let fx = Fx::new("fs5-vdb6");
    let vdb_dir = fx.cfg.vdb_dir.clone();
    let reg_path = fx.cfg.eroot.join("var/lib/portage/preserved_libs_registry");
    let cm_path = fx.cfg.eroot.join("var/lib/portage/config");

    struct LockProbeHook {
        vdb_dir: PathBuf,
        reg_path: PathBuf,
        cm_path: PathBuf,
        checked: Mutex<Vec<PhaseKind>>,
    }
    impl LifecycleHook for LockProbeHook {
        fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
            // Every Portage lock MUST be free while an external hook executes!
            if self.vdb_dir.parent().is_some_and(Path::is_dir) {
                assert!(
                    LockGuard::try_acquire(&self.vdb_dir).unwrap().is_some(),
                    "vdb_dir lock held during {:?}",
                    req.phase
                );
            }
            if self.reg_path.parent().is_some_and(Path::is_dir) {
                assert!(
                    LockGuard::try_acquire_direct(&self.reg_path)
                        .unwrap()
                        .is_some(),
                    "preserved_libs_registry lock held during {:?}",
                    req.phase
                );
            }
            if self.cm_path.parent().is_some_and(Path::is_dir) {
                assert!(
                    LockGuard::try_acquire_direct(&self.cm_path)
                        .unwrap()
                        .is_some(),
                    "confmem lock held during {:?}",
                    req.phase
                );
            }
            self.checked.lock().unwrap().push(req.phase);
            Ok(Vec::new())
        }
        fn finalize_env(&self, _root: &Path) -> Result<Vec<String>, MergeError> {
            Ok(Vec::new())
        }
    }

    let hook = LockProbeHook {
        vdb_dir: vdb_dir.clone(),
        reg_path: reg_path.clone(),
        cm_path: cm_path.clone(),
        checked: Mutex::new(Vec::new()),
    };
    let eng = MergeEngine::new(&fx.cfg, &hook);
    let v1 = fx.stage(
        "app-misc/h-1.0",
        "0",
        "preinst postinst prerm postrm",
        |img, _| {
            put(img, "/etc/h.conf", 0o644, b"v1");
        },
    );
    eng.merge_staged(&v1).unwrap();
    let v2 = fx.stage(
        "app-misc/h-2.0",
        "0",
        "preinst postinst prerm postrm",
        |img, _| {
            put(img, "/etc/h.conf", 0o644, b"v2");
        },
    );
    eng.merge_staged(&v2).unwrap();
    eng.unmerge("app-misc/h-2.0", "test").unwrap();

    let phases = hook.checked.lock().unwrap().clone();
    assert!(phases.contains(&PhaseKind::Preinst));
    assert!(phases.contains(&PhaseKind::Postinst));
    assert!(phases.contains(&PhaseKind::Prerm));
    assert!(phases.contains(&PhaseKind::Postrm));
    assert!(!LockGuard::lock_path(&reg_path).exists());
    assert!(!LockGuard::lock_path(&cm_path).exists());
}

// ---------------------------------------------------------------------------
// FS-6 + VDB-4 + VDB-13: Gentoo Prefix CONFIG_PROTECT, preserved-libs, EPREFIX
//                        validation, and BUILD_ID backfill
// ---------------------------------------------------------------------------

#[test]
fn fs6_vdb4_vdb13_prefix_protect_preserved_summary_eprefix_check_and_build_id() {
    let mut fx = Fx::new("fs6-vdb4");
    fx.cfg.eroot = fx.cfg.root.join("opt/pfx");
    fx.cfg.vdb_dir = fx.cfg.eroot.join("var/db/pkg");
    // Standard EROOT-relative CONFIG_PROTECT / CONFIG_PROTECT_MASK!
    fx.cfg.config_protect = vec!["/etc".into()];
    fx.cfg.config_protect_mask = vec!["/etc/env.d".into()];

    fx.merge("app-misc/p-1.0", "0", |img, _| {
        put(img, "/opt/pfx/etc/app.conf", 0o644, b"v1");
        put(img, "/opt/pfx/etc/env.d/99p", 0o644, b"A=1\n");
    })
    .unwrap();
    fs::write(fx.cfg.root.join("opt/pfx/etc/app.conf"), b"admin-custom").unwrap();
    fs::write(fx.cfg.root.join("opt/pfx/etc/env.d/99p"), b"ADMIN=1\n").unwrap();

    fx.merge("app-misc/p-2.0", "0", |img, _| {
        put(img, "/opt/pfx/etc/app.conf", 0o644, b"v2");
        put(img, "/opt/pfx/etc/env.d/99p", 0o644, b"A=2\n");
    })
    .unwrap();

    // Protected config got `._cfg0000_app.conf`; masked env.d overwrote directly!
    assert_eq!(
        fs::read(fx.cfg.root.join("opt/pfx/etc/app.conf")).unwrap(),
        b"admin-custom"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("opt/pfx/etc/._cfg0000_app.conf")).unwrap(),
        b"v2"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("opt/pfx/etc/env.d/99p")).unwrap(),
        b"A=2\n"
    );
    let updates = find_cfg_updates_in_root(
        &fx.cfg.root,
        &fx.cfg.eroot,
        &fx.cfg.config_protect,
        &fx.cfg.config_protect_mask,
    );
    assert_eq!(updates.len(), 1);
    assert!(updates[0].ends_with("/opt/pfx/etc/._cfg0000_app.conf"));

    // Preserved libs summary must NOT double EPREFIX!
    let lib_file = put(
        &fx.cfg.root,
        "/opt/pfx/usr/lib64/libpfx.so.1",
        0o755,
        b"elf",
    );
    assert!(lib_file.is_file());
    let reg_path = fx.cfg.eroot.join("var/lib/portage/preserved_libs_registry");
    let mut reg = PreservedLibRegistry::default();
    reg.register(
        "dev-libs/pfx:0".into(),
        mortis_merge::elf::PreservedLibEntry {
            cpv: "dev-libs/pfx-1.0".into(),
            counter: 1,
            paths: vec!["/opt/pfx/usr/lib64/libpfx.so.1".into()],
        },
    );
    PreservedLibRegistry::store_standalone(&reg, &reg_path).unwrap();
    let sum = read_preserved_libs_summary_in_root(&fx.cfg.root, &fx.cfg.eroot).unwrap();
    assert_eq!(
        sum,
        vec![(
            "dev-libs/pfx-1.0".to_owned(),
            vec!["/opt/pfx/usr/lib64/libpfx.so.1".to_owned()]
        )]
    );

    // Host-Prefix (`ROOT=/`, `EPREFIX=<tmp>/hostpfx`) single-arg `read_preserved_libs_summary`:
    let host_pfx = fx.dir.join("hostpfx");
    let hp_lib = host_pfx.join("usr/lib64/libhp.so.1");
    fs::create_dir_all(hp_lib.parent().unwrap()).unwrap();
    fs::write(&hp_lib, b"elf").unwrap();
    let hp_reg_path = host_pfx.join("var/lib/portage/preserved_libs_registry");
    let mut hp_reg = PreservedLibRegistry::default();
    hp_reg.register(
        "dev-libs/hp:0".into(),
        mortis_merge::elf::PreservedLibEntry {
            cpv: "dev-libs/hp-1.0".into(),
            counter: 1,
            paths: vec![hp_lib.to_string_lossy().into_owned()],
        },
    );
    PreservedLibRegistry::store_standalone(&hp_reg, &hp_reg_path).unwrap();
    let hp_sum = read_preserved_libs_summary(&host_pfx).unwrap();
    assert_eq!(hp_sum.len(), 1);
    assert_eq!(hp_sum[0].1, vec![hp_lib.to_string_lossy().into_owned()]);

    // Binpkg with mismatched EPREFIX is rejected (`VDB-4`), matching EPREFIX backfills BUILD_ID (`VDB-13`).
    let wrong_pkg = fx.dir.join("wrong-1.0.gpkg.tar");
    build_gpkg(
        &wrong_pkg,
        "wrong-1.0",
        &[("SLOT", b"0\n"), ("EPREFIX", b"/opt/other\n")],
        &[("/opt/other/usr/bin/x", 0o755, b"x")],
    );
    let err = prepare_binpkg(
        &fx.cfg,
        &BinpkgMergeInput {
            cpv: "app-misc/wrong-1.0".into(),
            slot: "0".into(),
            pkg_path: wrong_pkg,
            build_id: Some(7),
            repo: None,
            defined_phases: Vec::new(),
        },
    )
    .unwrap_err();
    assert!(matches!(err, MergeError::InvalidInput(m) if m.contains("EPREFIX")));

    let ok_pkg = fx.dir.join("ok-1.0.gpkg.tar");
    build_gpkg(
        &ok_pkg,
        "ok-1.0",
        &[("SLOT", b"0\n"), ("EPREFIX", b"/opt/pfx\n")],
        &[("/opt/pfx/usr/bin/ok", 0o755, b"ok")],
    );
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .merge_binpkg(&BinpkgMergeInput {
            cpv: "app-misc/ok-1.0".into(),
            slot: "0".into(),
            pkg_path: ok_pkg,
            build_id: Some(42),
            repo: None,
            defined_phases: Vec::new(),
        })
        .unwrap();
    assert_eq!(
        fs::read_to_string(fx.cfg.vdb_dir.join("app-misc/ok-1.0/BUILD_ID"))
            .unwrap()
            .trim(),
        "42"
    );
}

// ---------------------------------------------------------------------------
// FS-9: -MERGING-<pf>/CONTENTS is written before old VDB is removed
// ---------------------------------------------------------------------------

#[test]
fn fs9_merging_contents_written_before_prerm_and_old_vdb_retained_until_commit() {
    let fx = Fx::new("fs9");
    let v1 = fx.stage("app-misc/atom-1.0", "0", "prerm", |img, _| {
        put(img, "/usr/bin/atom", 0o755, b"v1");
    });
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .merge_staged(&v1)
        .unwrap();

    struct AssertDurableMerging {
        merging_vdb: PathBuf,
        old_vdb: PathBuf,
        verified: Mutex<bool>,
    }
    impl LifecycleHook for AssertDurableMerging {
        fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
            if req.phase == PhaseKind::Prerm {
                assert!(
                    self.merging_vdb.join("CONTENTS").is_file(),
                    "-MERGING-<pf>/CONTENTS must already be written before prerm/unmerge"
                );
                assert!(
                    self.merging_vdb.join("metadata").is_file(),
                    "-MERGING-<pf>/metadata must already be consolidated before prerm/unmerge"
                );
                assert!(
                    self.old_vdb.is_dir(),
                    "old VDB must still exist until final commit"
                );
                *self.verified.lock().unwrap() = true;
            }
            Ok(Vec::new())
        }
        fn finalize_env(&self, _root: &Path) -> Result<Vec<String>, MergeError> {
            Ok(Vec::new())
        }
    }

    let hook = AssertDurableMerging {
        merging_vdb: fx.cfg.vdb_dir.join("app-misc/-MERGING-atom-2.0"),
        old_vdb: fx.cfg.vdb_dir.join("app-misc/atom-1.0"),
        verified: Mutex::new(false),
    };
    let v2 = fx.stage("app-misc/atom-2.0", "0", "-", |img, _| {
        put(img, "/usr/bin/atom", 0o755, b"v2");
    });
    MergeEngine::new(&fx.cfg, &hook).merge_staged(&v2).unwrap();
    assert!(*hook.verified.lock().unwrap());
    assert!(fx.cfg.vdb_dir.join("app-misc/atom-2.0/CONTENTS").is_file());
    assert!(!fx.cfg.vdb_dir.join("app-misc/atom-1.0").exists());
}

// ---------------------------------------------------------------------------
// FS-11: Same-CPV cross-slot reinstall & PMS soft-blocker (!) takeover
// ---------------------------------------------------------------------------

#[test]
fn fs11_same_cpv_cross_slot_reinstall_and_soft_blocker_takeover() {
    let fx = Fx::new("fs11");
    fx.merge("app-misc/mv-1.0", "0", |img, _| {
        put(img, "/usr/bin/keep", 0o755, b"v1");
        put(img, "/usr/bin/drop", 0o755, b"old");
    })
    .unwrap();
    // Re-merge same CPV with new SLOT=1 (e.g. unapplied slotmove) dropping /usr/bin/drop.
    fx.merge("app-misc/mv-1.0", "1", |img, _| {
        put(img, "/usr/bin/keep", 0o755, b"v2");
    })
    .unwrap();
    assert_eq!(fs::read(fx.cfg.root.join("usr/bin/keep")).unwrap(), b"v2");
    assert!(!fx.cfg.root.join("usr/bin/drop").exists());
    assert_eq!(
        fs::read_to_string(fx.cfg.vdb_dir.join("app-misc/mv-1.0/SLOT"))
            .unwrap()
            .trim(),
        "1"
    );

    // Soft-blocker takeover: `cat/old-1.0` owns `/usr/bin/shared` + `/usr/bin/only-old`.
    fx.merge("app-misc/old-1.0", "0", |img, _| {
        put(img, "/usr/bin/shared", 0o755, b"old-shared");
        put(img, "/usr/bin/only-old", 0o755, b"keep-old");
    })
    .unwrap();
    let new_in = fx.stage("app-misc/new-1.0", "0", "-", |img, _| {
        put(img, "/usr/bin/shared", 0o755, b"new-shared");
    });
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .with_soft_blockers(vec!["app-misc/old-1.0".into()])
        .merge_staged(&new_in)
        .unwrap();
    assert_eq!(
        fs::read(fx.cfg.root.join("usr/bin/shared")).unwrap(),
        b"new-shared"
    );
    let old_contents =
        fs::read_to_string(fx.cfg.vdb_dir.join("app-misc/old-1.0/CONTENTS")).unwrap();
    assert!(!old_contents.contains("/usr/bin/shared"));
    assert!(old_contents.contains("/usr/bin/only-old"));
}

// ---------------------------------------------------------------------------
// FS-12: Reject \n/\r in CONTENTS & clamp negative mtimes
// ---------------------------------------------------------------------------

#[test]
fn fs12_rejects_newline_injection_and_clamps_negative_mtime() {
    let bad_path = ContentsEntry::Obj {
        path: "/usr/bin/x\nobj /etc/passwd 00000000000000000000000000000000 0".into(),
        md5: "0".repeat(32),
        mtime_sec: 100,
    };
    assert!(try_format_contents(&[bad_path]).is_err());

    let bad_sym = ContentsEntry::Sym {
        path: "/usr/bin/s".into(),
        target: "foo\rbar".into(),
        mtime_sec: 100,
    };
    assert!(try_format_contents(&[bad_sym]).is_err());

    let neg = ContentsEntry::Obj {
        path: "/usr/bin/pre-epoch".into(),
        md5: "a".repeat(32),
        mtime_sec: -42,
    };
    assert_eq!(
        format_contents(&[neg]),
        format!("obj /usr/bin/pre-epoch {} 0\n", "a".repeat(32))
    );

    // Pre-merge scan rejects staged filename containing '\n' before mutating `/`.
    let fx = Fx::new("fs12");
    let err = fx
        .merge("app-misc/nl-1.0", "0", |img, _| {
            put(img, "/usr/bin/clean", 0o755, b"ok");
            put(img, "/usr/bin/bad\nname", 0o644, b"x");
        })
        .unwrap_err();
    assert!(matches!(err, MergeError::Vdb(_)), "got {err:?}");
    assert!(!fx.cfg.root.join("usr/bin/clean").exists());
}

// ---------------------------------------------------------------------------
// VDB-2: Zero-hook fast path disabled for suidctl, selinux, profile/package bashrc
// ---------------------------------------------------------------------------

#[test]
fn vdb2_suidctl_selinux_profile_bashrc_and_portage_bashrc_force_preinst() {
    struct RecHook(Mutex<Vec<PhaseKind>>);
    impl LifecycleHook for RecHook {
        fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
            self.0.lock().unwrap().push(req.phase);
            Ok(Vec::new())
        }
        fn finalize_env(&self, _root: &Path) -> Result<Vec<String>, MergeError> {
            Ok(Vec::new())
        }
    }

    // 1. FEATURES=suidctl forces preinst even when DEFINED_PHASES="-"
    let mut fx = Fx::new("vdb2-suidctl");
    fx.cfg.features.suidctl = true;
    let hook = RecHook(Mutex::new(Vec::new()));
    let inp = fx.stage("app-misc/s-1.0", "0", "-", |img, _| {
        put(img, "/usr/bin/s", 0o755, b"x");
    });
    MergeEngine::new(&fx.cfg, &hook).merge_staged(&inp).unwrap();
    assert!(hook.0.lock().unwrap().contains(&PhaseKind::Preinst));

    // 2. make.profile/profile.bashrc forces preinst + postinst
    let fx2 = Fx::new("vdb2-prof-bashrc");
    let prof = fx2.cfg.config_root.join("etc/portage/make.profile");
    fs::create_dir_all(&prof).unwrap();
    fs::write(prof.join("profile.bashrc"), "post_pkg_postinst() { :; }\n").unwrap();
    assert!(fx2.cfg.has_bashrc_for("app-misc/any-1.0", "0", None));
    let hook2 = RecHook(Mutex::new(Vec::new()));
    let inp2 = fx2.stage("app-misc/any-1.0", "0", "-", |img, _| {
        put(img, "/usr/bin/a", 0o755, b"x");
    });
    MergeEngine::new(&fx2.cfg, &hook2)
        .merge_staged(&inp2)
        .unwrap();
    let seen2 = hook2.0.lock().unwrap().clone();
    assert!(seen2.contains(&PhaseKind::Preinst));
    assert!(seen2.contains(&PhaseKind::Postinst));

    // 3. make.profile/package.bashrc matches targeted package only
    let fx3 = Fx::new("vdb2-pkg-bashrc");
    let prof3 = fx3.cfg.config_root.join("etc/portage/make.profile");
    fs::create_dir_all(&prof3).unwrap();
    fs::write(prof3.join("package.bashrc"), "app-misc/target custom.sh\n").unwrap();
    assert!(fx3.cfg.has_bashrc_for("app-misc/target-1.0", "0", None));
    assert!(!fx3.cfg.has_bashrc_for("app-misc/other-1.0", "0", None));

    // 4. Custom PORTAGE_BASHRC
    let mut fx4 = Fx::new("vdb2-custom-bashrc");
    let custom = fx4.dir.join("my-portage-bashrc");
    fs::write(&custom, "pre_pkg_preinst() { :; }\n").unwrap();
    fx4.cfg = fx4.cfg.clone().with_portage_bashrc(Some(custom));
    assert!(fx4.cfg.has_bashrc_for("app-misc/any-1.0", "0", None));
}

// ---------------------------------------------------------------------------
// VDB-3 + VDB-12 + VDB-7: Transitive preserved libs, hardlinked SONAME,
//                         corrupt NEEDED.ELF.2 tolerance, env-update before prune
// ---------------------------------------------------------------------------

#[test]
fn vdb3_vdb7_vdb12_transitive_preserved_hardlink_soname_malformed_needed_and_env_flush() {
    let fx = Fx::new("vdb3-7-12");
    let libbar_v1 = build_elf64(Some("libbar.so.1"), &[], None);
    let libbar_v2 = build_elf64(Some("libbar.so.2"), &[], None);
    let libfoo_v1 = build_elf64(Some("libfoo.so.1"), &["libbar.so.1"], None);
    let libfoo_v2 = build_elf64(Some("libfoo.so.2"), &[], None);
    let app_bin = build_elf64(None, &["libfoo.so.1"], None);

    // Install bar-1.0, foo-1.0, app-1.0, plus an unrelated package with corrupt NEEDED.ELF.2 (`VDB-12`).
    fx.merge("dev-libs/bar-1.0", "0", |img, _| {
        let p = put(img, "/usr/lib64/libbar.so.1.0", 0o755, &libbar_v1);
        // Hardlinked SONAME alias (`VDB-3`)!
        fs::hard_link(&p, img.join("usr/lib64/libbar.so.1")).unwrap();
    })
    .unwrap();
    fx.merge("dev-libs/foo-1.0", "0", |img, _| {
        put(img, "/usr/lib64/libfoo.so.1", 0o755, &libfoo_v1);
    })
    .unwrap();
    fx.merge("app-misc/app-1.0", "0", |img, _| {
        put(img, "/usr/bin/app", 0o755, &app_bin);
    })
    .unwrap();
    let corrupt_vdb = fx.cfg.vdb_dir.join("app-misc/corrupt-1.0");
    fs::create_dir_all(&corrupt_vdb).unwrap();
    fs::write(corrupt_vdb.join("SLOT"), "0\n").unwrap();
    fs::write(
        corrupt_vdb.join("NEEDED.ELF.2"),
        b"broken-line-with-too-few-fields\n\xff\xfe;bad\n",
    )
    .unwrap();

    // `LinkageMap::from_vdb` must tolerate corrupt NEEDED.ELF.2 in unrelated package (`VDB-12`).
    let lm = LinkageMap::from_vdb(&fx.cfg.vdb_dir).unwrap();
    assert!(lm.by_cpv.contains_key("app-misc/app-1.0"));

    // Upgrade foo-1.0 -> 2.0: preserves libfoo.so.1 (needed by app-1.0).
    fx.merge("dev-libs/foo-2.0", "0", |img, _| {
        put(img, "/usr/lib64/libfoo.so.2", 0o755, &libfoo_v2);
    })
    .unwrap();
    assert!(fx.cfg.root.join("usr/lib64/libfoo.so.1").is_file());

    // Now upgrade bar-1.0 -> 2.0: transitive preserved consumer `libfoo.so.1`
    // MUST keep BOTH hardlinked paths (`libbar.so.1` AND `libbar.so.1.0`) alive (`VDB-3`)!
    // Also install `/etc/env.d/99bar` and verify `finalize_env` fires before prune (`VDB-7`).
    struct EnvHook(Mutex<usize>);
    impl LifecycleHook for EnvHook {
        fn run_phase(&self, _req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
            Ok(Vec::new())
        }
        fn finalize_env(&self, _root: &Path) -> Result<Vec<String>, MergeError> {
            *self.0.lock().unwrap() += 1;
            Ok(Vec::new())
        }
    }
    let env_hook = EnvHook(Mutex::new(0));
    let bar_v2_in = fx.stage("dev-libs/bar-2.0", "0", "-", |img, _| {
        put(img, "/usr/lib64/libbar.so.2", 0o755, &libbar_v2);
        put(img, "/etc/env.d/99bar", 0o644, b"LDPATH=\"/usr/lib64\"\n");
    });
    MergeEngine::new(&fx.cfg, &env_hook)
        .merge_staged(&bar_v2_in)
        .unwrap();

    assert!(
        fx.cfg.root.join("usr/lib64/libbar.so.1").is_file(),
        "transitive preserved dependency libbar.so.1 must be preserved"
    );
    assert!(
        fx.cfg.root.join("usr/lib64/libbar.so.1.0").is_file(),
        "hardlinked SONAME alias libbar.so.1.0 must also be preserved"
    );
    assert!(
        *env_hook.0.lock().unwrap() >= 1,
        "VDB-7: finalize_env must run before prune_unused_preserved when env.d changed"
    );
}

// ---------------------------------------------------------------------------
// VDB-5: Consolidated-only `#format=1` VDB upgrade + atomic NEEDED.ELF.2 prune
// ---------------------------------------------------------------------------

#[test]
fn vdb5_consolidated_only_vdb_upgrade_counter_and_atomic_needed_prune() {
    let fx = Fx::new("vdb5");
    let lib_v1 = build_elf64(Some("libcon.so.1"), &[], None);
    let lib_v2 = build_elf64(Some("libcon.so.2"), &[], None);
    let app_v1 = build_elf64(None, &["libcon.so.1"], None);
    let app_v2 = build_elf64(None, &[], None);

    fx.merge("dev-libs/con-1.0", "2", |img, _| {
        put(img, "/usr/lib64/custom/libcon.so.1", 0o755, &lib_v1);
    })
    .unwrap();
    fs::create_dir_all(fx.cfg.root.join("etc")).unwrap();
    fs::write(fx.cfg.root.join("etc/ld.so.conf"), "/usr/lib64/custom\n").unwrap();
    fx.merge("app-misc/con-app-1.0", "0", |img, _| {
        put(img, "/usr/bin/con-app", 0o755, &app_v1);
    })
    .unwrap();

    // Convert `dev-libs/con-1.0` into a consolidated-only `#format=1` VDB dir (`delete_individual=True`).
    let con_vdb = fx.cfg.vdb_dir.join("dev-libs/con-1.0");
    for f in ["SLOT", "COUNTER", "DEFINED_PHASES", "EAPI"] {
        let _ = fs::remove_file(con_vdb.join(f));
    }
    stamp_format1(
        &con_vdb,
        "#format=1\nCOUNTER=500\nDEFINED_PHASES=prerm\nEAPI=8\nSLOT=2\n",
    );

    // `next_counter` must honor consolidated COUNTER=500!
    assert!(next_counter(&fx.cfg.eroot, &fx.cfg.vdb_dir).unwrap() > 500);

    // Upgrade `dev-libs/con-2.0` in SLOT=2 -> must match consolidated-only con-1.0 and preserve libcon.so.1.
    fx.merge("dev-libs/con-2.0", "2", |img, _| {
        put(img, "/usr/lib64/libcon.so.2", 0o755, &lib_v2);
    })
    .unwrap();
    assert!(!con_vdb.exists());
    assert!(fx.cfg.root.join("usr/lib64/custom/libcon.so.1").is_file());

    // Convert `dev-libs/con-2.0` to consolidated-only too, with extra NEEDED.ELF.2 line for preserved lib.
    let con2_vdb = fx.cfg.vdb_dir.join("dev-libs/con-2.0");
    fs::write(
        con2_vdb.join("NEEDED.ELF.2"),
        "X86_64;/usr/lib64/custom/libcon.so.1;libcon.so.1;;;x86_64\n\
         X86_64;/usr/lib64/libcon.so.2;libcon.so.2;;;x86_64\n",
    )
    .unwrap();
    for f in ["SLOT", "COUNTER", "EAPI"] {
        let _ = fs::remove_file(con2_vdb.join(f));
    }
    stamp_format1(&con2_vdb, "#format=1\nCOUNTER=505\nEAPI=8\nSLOT=2\n");

    // Upgrade consumer so libcon.so.1 becomes unused -> pruned from disk, CONTENTS, NEEDED.ELF.2,
    // empty dir `/usr/lib64/custom` removed, AND consolidated `#format=1` metadata preserved!
    fx.merge("app-misc/con-app-2.0", "0", |img, _| {
        put(img, "/usr/bin/con-app", 0o755, &app_v2);
    })
    .unwrap();
    assert!(!fx.cfg.root.join("usr/lib64/custom/libcon.so.1").exists());
    assert!(
        !fx.cfg.root.join("usr/lib64/custom").exists(),
        "empty parent dir left by pruned preserved lib should be removed"
    );
    let needed_after = fs::read_to_string(con2_vdb.join("NEEDED.ELF.2")).unwrap();
    assert!(!needed_after.contains("libcon.so.1"));
    assert!(needed_after.contains("libcon.so.2"));
    let meta_after = fs::read_to_string(con2_vdb.join("metadata")).unwrap();
    assert!(meta_after.contains("SLOT=2\n"));
    assert!(meta_after.contains("COUNTER=505\n"));
}

// ---------------------------------------------------------------------------
// VDB-11: world_sets and symlinked world preservation
// ---------------------------------------------------------------------------

#[test]
fn vdb11_world_sets_routing_and_symlinked_world_preserved() {
    let fx = Fx::new("vdb11");
    let var_portage = fx.cfg.eroot.join("var/lib/portage");
    fs::create_dir_all(&var_portage).unwrap();
    // Confined absolute symlink inside ROOT (`/etc/portage/real-world`).
    let real_world = fx.cfg.root.join("etc/portage/real-world");
    fs::create_dir_all(real_world.parent().unwrap()).unwrap();
    fs::write(&real_world, "sys-apps/existing\n").unwrap();
    symlink("/etc/portage/real-world", var_portage.join("world")).unwrap();

    let out = update_world_locked(
        &fx.cfg.eroot,
        &["app-misc/foo".into(), "@desktop".into()],
        &["sys-apps/existing".into()],
    )
    .unwrap();
    assert_eq!(out.recorded_world, vec!["app-misc/foo", "@desktop"]);
    assert_eq!(out.deselected_world, vec!["sys-apps/existing"]);

    // Symlink MUST remain a symlink and its ROOT-confined target gets updated!
    assert!(
        fs::symlink_metadata(var_portage.join("world"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(&real_world).unwrap(), "app-misc/foo\n");
    assert_eq!(
        fs::read_to_string(var_portage.join("world_sets")).unwrap(),
        "@desktop\n"
    );

    let out2 = update_world_locked(&fx.cfg.eroot, &[], &["@desktop".into()]).unwrap();
    assert_eq!(out2.deselected_world, vec!["@desktop"]);
    assert_eq!(
        fs::read_to_string(var_portage.join("world_sets")).unwrap(),
        ""
    );
}

// ---------------------------------------------------------------------------
// VDB-14: mtimedb cross-root, unknown keys, 1-pkg backup preservation, promote remap
// ---------------------------------------------------------------------------

#[test]
fn vdb14_mtimedb_cross_root_unknown_keys_backup_guard_and_promote_remap() {
    let fx = Fx::new("vdb14");
    let eroot = &fx.cfg.eroot;
    let norm = MtimeDb::normalize_root_str(eroot);
    let path = MtimeDb::path_for(eroot);
    fs::create_dir_all(path.parent().unwrap()).unwrap();

    // Cross-root Portage mtimedb mixing "/" host BDEPEND + target eroot + installed uninstall + unknown keys.
    let raw = json!({
        "info": {},
        "ldpath": {},
        "starttime": 1,
        "updates": {},
        "version": "3.0.83",
        "future_top_key": {"a": 1},
        "resume": {
            "favorites": ["@world"],
            "future_resume_key": "keep-me",
            "mergelist": [
                ["ebuild", "/", "dev-build/cmake-3.30", "merge"],
                ["ebuild", norm, "app-misc/a-1.0", "merge"],
                ["installed", norm, "app-misc/blocker-1.0", "uninstall"],
                ["ebuild", norm, "app-misc/b-1.0", "merge"]
            ],
            "myopts": {"--update": true}
        }
    });
    fs::write(&path, serde_json::to_string_pretty(&raw).unwrap()).unwrap();

    let mut db = MtimeDb::load(eroot).unwrap();
    assert_eq!(db.extra.get("future_top_key"), Some(&json!({"a": 1})));
    assert_eq!(db.resume.as_ref().unwrap().mergelist.len(), 2);

    // Promote b-1.0 first -> installed uninstall entry anchored before b-1.0 remaps cleanly!
    assert!(db.promote_failed_first(&["app-misc/b-1.0".into()]));
    db.save(eroot).unwrap();

    let saved: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(saved["future_top_key"], json!({"a": 1}));
    assert_eq!(saved["resume"]["future_resume_key"], json!("keep-me"));
    let ml = saved["resume"]["mergelist"].as_array().unwrap();
    assert_eq!(ml.len(), 4);
    assert!(
        ml.iter()
            .any(|t| t[1] == "/" && t[2] == "dev-build/cmake-3.30")
    );
    assert!(
        ml.iter()
            .any(|t| t[0] == "installed" && t[2] == "app-misc/blocker-1.0")
    );

    // 1-package wave MUST NOT clobber an existing multi-package `resume_backup`!
    let big_backup = ResumeList {
        mergelist: vec![
            ResumeEntry {
                pkg_type: ResumePkgType::Ebuild,
                root: norm.clone(),
                cpv: "dev-libs/x-1.0".into(),
                action: "merge".into(),
            },
            ResumeEntry {
                pkg_type: ResumePkgType::Ebuild,
                root: norm.clone(),
                cpv: "dev-libs/y-1.0".into(),
                action: "merge".into(),
            },
        ],
        favorites: vec!["@world".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    };
    let one_pkg = ResumeList {
        mergelist: vec![ResumeEntry {
            pkg_type: ResumePkgType::Ebuild,
            root: norm.clone(),
            cpv: "app-misc/one-1.0".into(),
            action: "merge".into(),
        }],
        favorites: vec!["app-misc/one".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    };
    // Strict `prev.mergelist.len() > 1` (`_emerge/actions.py:902`): a 1-package
    // wave must NOT rotate into `resume_backup` even when `resume_backup` is None!
    let mut db_strict = MtimeDb::default();
    db_strict.begin_resume(one_pkg.clone());
    assert!(db_strict.resume_backup.is_none());
    db_strict.begin_resume(big_backup.clone());
    assert!(
        db_strict.resume_backup.is_none(),
        "1-entry resume must not rotate into empty resume_backup"
    );

    let mut db2 = MtimeDb::default();
    db2.begin_resume(big_backup.clone());
    db2.begin_resume(one_pkg);
    assert_eq!(db2.resume_backup.as_ref(), Some(&big_backup));
    // Starting another wave when active `resume` has len == 1 keeps `big_backup` intact!
    db2.begin_resume(ResumeList::default());
    assert_eq!(db2.resume_backup.as_ref(), Some(&big_backup));
}

// ---------------------------------------------------------------------------
// FS-13: !mtime check, FIFO unmerge-orphans gate, SUID hardlink _security_check & chmod(0)
// ---------------------------------------------------------------------------

#[test]
fn fs13_mtime_check_fifo_guard_and_suid_hardlink_protection() {
    let mut fx = Fx::new("fs13");
    fx.merge("app-misc/sec-1.0", "0", |img, _| {
        put(img, "/usr/bin/touched", 0o755, b"same-bytes");
        put(img, "/usr/bin/suid-bin", 0o4755, b"suid-prog");
        mkfifo(&img.join("usr/lib/pipe"), 0o644);
    })
    .unwrap();

    // Bump mtime without altering bytes -> `!mtime` preserves `/usr/bin/touched`.
    let touched = fx.cfg.root.join("usr/bin/touched");
    fs::File::options()
        .write(true)
        .open(&touched)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000))
        .unwrap();

    // External hardlink to installed SUID binary -> BOTH upgrade AND standalone
    // unmerge abort via `_security_check` (`M-09`)!
    let suid = fx.cfg.root.join("usr/bin/suid-bin");
    let ext_link = fx.cfg.root.join("tmp-ext-suid");
    fs::hard_link(&suid, &ext_link).unwrap();
    let up_err = fx
        .merge("app-misc/sec-2.0", "0", |img, _| {
            put(img, "/usr/bin/suid-bin", 0o4755, b"suid-v2");
        })
        .unwrap_err();
    assert!(matches!(up_err, MergeError::Vdb(m) if m.contains("suid/sgid")));

    let rm_err = MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .unmerge("app-misc/sec-1.0", "test")
        .unwrap_err();
    assert!(matches!(rm_err, MergeError::Vdb(m) if m.contains("suid/sgid")));
    assert!(suid.is_file());
    assert!(fx.cfg.vdb_dir.join("app-misc/sec-1.0").is_dir());

    // Defense-in-depth in `unmerge_contents_diff`: if an external hardlink to an
    // unmerged SUID file exists during unlink, it is disarmed via `chmod(0)` first.
    let contents = mortis_merge::vdb_write::parse_contents(
        &fs::read_to_string(fx.cfg.vdb_dir.join("app-misc/sec-1.0/CONTENTS")).unwrap(),
    )
    .unwrap();
    let protect = ConfigProtect::new_in_eroot(
        &fx.cfg.root,
        &fx.cfg.eroot,
        &fx.cfg.config_protect,
        &fx.cfg.config_protect_mask,
    );
    let diff_rep =
        mortis_merge::fs_ops::unmerge_contents_diff(&fx.cfg, &contents, &[], &[], &protect)
            .unwrap();
    assert!(touched.is_file(), "!mtime must preserve touched file");
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("usr/lib/pipe"))
            .unwrap()
            .file_type()
            .is_fifo(),
        "FIFO must survive normal unmerge"
    );
    assert!(!suid.exists());
    assert_eq!(
        fs::symlink_metadata(&ext_link).unwrap().mode() & 0o7777,
        0,
        "external hardlink to unmerged SUID binary must be chmod(0)'d"
    );
    assert_eq!(diff_rep.removed_files, 1);

    // Once the suspicious external hardlink is gone (or file already unlinked),
    // standalone `unmerge` completes cleanly while preserving `!mtime` & FIFO!
    let _ = fs::remove_file(&ext_link);
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .unmerge("app-misc/sec-1.0", "test")
        .unwrap();
    assert!(!fx.cfg.vdb_dir.join("app-misc/sec-1.0").exists());
    assert!(touched.is_file());
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("usr/lib/pipe"))
            .unwrap()
            .file_type()
            .is_fifo()
    );

    // With `unmerge-orphans`, live FIFO IS unlinked!
    fx.cfg.features.unmerge_orphans = true;
    fx.merge("app-misc/fifo-uo-1.0", "0", |img, _| {
        mkfifo(&img.join("usr/lib/pipe2"), 0o644);
    })
    .unwrap();
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .unmerge("app-misc/fifo-uo-1.0", "test")
        .unwrap();
    assert!(!fx.cfg.root.join("usr/lib/pipe2").exists());
}

// ---------------------------------------------------------------------------
// FS-14: Non-incremental package.env replacement & trailing-slash negation
// ---------------------------------------------------------------------------

#[test]
fn fs14_package_env_replaces_non_incrementals_and_normalizes_trailing_slash_negation() {
    let mut pcfg = PortageConfig::default();
    pcfg.vars
        .insert("INSTALL_MASK".into(), "/usr/share/doc".into());
    pcfg.vars
        .insert("COLLISION_IGNORE".into(), "/opt/old".into());
    pcfg.vars
        .insert("PORTAGE_XATTR_EXCLUDE".into(), "security.evm".into());
    pcfg.vars
        .insert("CONFIG_PROTECT".into(), "/etc/ /var/lib/ -/etc".into());
    pcfg.user_package_env
        .push(("app-misc/override".into(), vec!["clear.conf".into()]));
    let mut env = BTreeMap::new();
    env.insert("INSTALL_MASK".into(), String::new());
    env.insert("COLLISION_IGNORE".into(), "/opt/new".into());
    env.insert("PORTAGE_XATTR_EXCLUDE".into(), String::new());
    pcfg.env_files.insert("clear.conf".into(), env);

    let mut mcfg = MergeConfig::from_portage_config(&pcfg);
    // Trailing-slash negation removed `/etc/`!
    assert_eq!(mcfg.config_protect, vec!["/var/lib/"]);

    mcfg.apply_package_env(&pcfg, "app-misc/override-1.0", "0", None);
    assert!(mcfg.install_mask.is_empty());
    assert_eq!(mcfg.collision_ignore, vec!["/opt/new"]);
    assert!(mcfg.xattr_exclude.is_empty());

    let cp = ConfigProtect::new(Path::new("/"), &["/etc/ /opt/keep -/etc".into()], &[]);
    assert!(!mortis_merge::protect::is_protected(
        &cp,
        Path::new("/etc/app.conf")
    ));
}

// ---------------------------------------------------------------------------
// FS-15: CONFIG_PROTECT regular-file-over-dir & owned symlink-to-foreign-file -> dir
// ---------------------------------------------------------------------------

#[test]
fn fs15_config_protect_file_over_dir_and_owned_symlink_to_foreign_file_to_dir() {
    let fx = Fx::new("fs15");

    // 1. Regular file over directory under CONFIG_PROTECT="/etc" writes `._cfg0000_item`.
    fx.merge("app-misc/protdir-1.0", "0", |img, _| {
        fs::create_dir_all(img.join("etc/app/item")).unwrap();
        put(img, "/etc/app/item/inside", 0o644, b"keep");
    })
    .unwrap();
    fx.merge("app-misc/protdir-2.0", "0", |img, _| {
        put(img, "/etc/app/item", 0o644, b"now-a-file");
    })
    .unwrap();
    assert!(fx.cfg.root.join("etc/app/item").is_dir());
    assert_eq!(
        fs::read(fx.cfg.root.join("etc/app/._cfg0000_item")).unwrap(),
        b"now-a-file"
    );

    // 2. Foreign B owns `/usr/share/real`; A-1.0 owns symlink `/usr/share/link -> real`;
    //    A-2.0 turns `/usr/share/link` into directory `/usr/share/link/child`.
    fx.merge("app-misc/foreign-b-1.0", "0", |img, _| {
        put(img, "/usr/share/real", 0o644, b"foreign-real");
    })
    .unwrap();
    fx.merge("app-misc/pkg-a-1.0", "0", |img, _| {
        fs::create_dir_all(img.join("usr/share")).unwrap();
        symlink("real", img.join("usr/share/link")).unwrap();
    })
    .unwrap();
    fx.merge("app-misc/pkg-a-2.0", "0", |img, _| {
        put(img, "/usr/share/link/child", 0o644, b"child-data");
    })
    .unwrap();
    assert_eq!(
        fs::read(fx.cfg.root.join("usr/share/real")).unwrap(),
        b"foreign-real"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("usr/share/link/child")).unwrap(),
        b"child-data"
    );
}

// ---------------------------------------------------------------------------
// FS-19 + VDB-15: RO-mount parser, empty-abort, merge-sync, INFOPATH,
//                 INSTALL_MASK persistence, and read-only old VDB replacement
// ---------------------------------------------------------------------------

#[test]
fn fs19_vdb15_ro_mount_empty_abort_merge_sync_infopath_install_mask_and_ro_vdb() {
    let mut fx = Fx::new("fs19-vdb15");
    fx.cfg.features.package_empty_abort = true;
    fx.cfg.features.merge_sync = true;
    fx.cfg.install_mask = vec!["/usr/share/masked".into()];
    fx.cfg = fx
        .cfg
        .clone()
        .with_infopath(vec!["/usr/share/gcc-data/info".into()]);

    // Zero-hook merge persists INSTALL_MASK, flags custom INFOPATH, and runs merge-sync.
    let res = fx
        .merge("app-misc/custom-1.0", "0", |img, _| {
            put(img, "/usr/share/gcc-data/info/gcc.info", 0o644, b"info");
            put(img, "/usr/share/masked/drop.txt", 0o644, b"masked");
        })
        .unwrap();
    assert!(res.touched_info_dir);
    assert!(!fx.cfg.root.join("usr/share/masked/drop.txt").exists());
    assert_eq!(
        fs::read_to_string(fx.cfg.vdb_dir.join("app-misc/custom-1.0/INSTALL_MASK"))
            .unwrap()
            .trim(),
        "/usr/share/masked"
    );

    // PORTAGE_PACKAGE_EMPTY_ABORT=1 aborts empty package replacing non-empty!
    let err = fx
        .merge("app-misc/custom-2.0", "0", |img, _| {
            fs::create_dir_all(img.join("usr/bin")).unwrap();
        })
        .unwrap_err();
    assert!(
        matches!(err, MergeError::InvalidInput(m) if m.contains("PORTAGE_PACKAGE_EMPTY_ABORT"))
    );

    // `find_ro_mounts_from_mountinfo` matches RO mounts by longest prefix / superblock
    // without false EROFS on single-file RO bind mounts or RW submounts under RO parents.
    let target_dir = fx.cfg.root.to_string_lossy();
    let mountinfo_ro = format!(
        "10 1 0:99 / {target_dir} ro,relatime - tmpfs tmpfs ro\n\
         11 1 0:98 / /nonexistent rw,relatime - ext4 /dev/sda1 rw\n"
    );
    assert_eq!(
        find_ro_mounts_from_mountinfo(&mountinfo_ro, std::slice::from_ref(&fx.cfg.root)),
        vec![target_dir.to_string()]
    );
    let mountinfo_rw = format!(
        "10 1 0:99 / {} rw,relatime - tmpfs tmpfs rw\n",
        fx.cfg.root.display()
    );
    assert!(
        find_ro_mounts_from_mountinfo(&mountinfo_rw, std::slice::from_ref(&fx.cfg.root)).is_empty()
    );

    // Container/bwrap single-file RO bind mount sharing the same `st_dev` as RW parent
    // MUST NOT poison sibling directories!
    let single_file = fx.cfg.root.join("etc/resolv.conf");
    fs::create_dir_all(single_file.parent().unwrap()).unwrap();
    fs::write(&single_file, b"nameserver 1.1.1.1\n").unwrap();
    let ro_sub = fx.cfg.root.join("ro_bind");
    let rw_under_ro = ro_sub.join("rw_sub");
    fs::create_dir_all(&rw_under_ro).unwrap();
    let mountinfo_container = format!(
        "10 1 0:99 / {target_dir} rw,relatime - ext4 /dev/sda1 rw\n\
         11 10 0:99 /etc/resolv.conf {} ro,nosuid - ext4 /dev/sda1 rw\n\
         12 10 0:99 /ro_bind {} ro,nosuid - ext4 /dev/sda1 rw\n\
         13 12 0:99 /rw_sub {} rw,relatime - ext4 /dev/sda1 rw\n",
        single_file.display(),
        ro_sub.display(),
        rw_under_ro.display(),
    );
    assert!(
        find_ro_mounts_from_mountinfo(
            &mountinfo_container,
            &[fx.cfg.root.join("etc"), fx.cfg.vdb_dir.clone(), rw_under_ro],
        )
        .is_empty(),
        "single-file RO bind mount and RW submount under RO bind mount must not false-trigger EROFS"
    );
    assert_eq!(
        find_ro_mounts_from_mountinfo(&mountinfo_container, std::slice::from_ref(&ro_sub)),
        vec![ro_sub.to_string_lossy().into_owned()]
    );

    // `commit_vdb_dir` succeeds even when old VDB contains 0555 read-only subdir (`VDB-15`).
    let old_ro = fx.cfg.vdb_dir.join("app-misc/ro-1.0");
    let old_ro_sub = old_ro.join("ro_sub");
    fs::create_dir_all(&old_ro_sub).unwrap();
    fs::write(old_ro_sub.join("file"), b"locked").unwrap();
    fs::set_permissions(&old_ro_sub, Permissions::from_mode(0o555)).unwrap();
    let staging = fx.cfg.vdb_dir.join("app-misc/-MERGING-ro-1.0");
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("SLOT"), "0\n").unwrap();
    commit_vdb_dir(&staging, &old_ro).unwrap();
    assert_eq!(fs::read_to_string(old_ro.join("SLOT")).unwrap(), "0\n");
}
