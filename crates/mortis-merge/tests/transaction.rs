//! End-to-end transaction integration tests for `mortis_merge::transaction`:
//! - Fresh `.gpkg.tar` install + zero-bash fast path + VDB `#format=1` parity
//! - Declared lifecycle hook ordering (`setup`/`preinst`/`prerm`/`postrm`/`postinst`)
//!   + non-fatal `pkg_postinst`
//! - `CONFIG_PROTECT` `._cfgNNNN_` creation + `ConfMem` deduplication
//! - ELF64 SONAME bump -> `preserved_libs_registry` -> automatic post-consumer pruning
//! - Same-CPV reinstall, multi-slot coexistence, and subslot replacement
//! - Blocking `protect-owned` collision abort before `pkg_preinst`
//! - Standalone `unmerge` with hooks, modified config preservation, and VDB removal

use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use flate2::Compression as GzLevel;
use flate2::write::GzEncoder;
use mortis_merge::elf::PreservedLibRegistry;
use mortis_merge::protect::ConfMem;
use mortis_merge::{
    BinpkgMergeInput, LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeFeatures,
    PhaseKind, PhaseRequest, StagedMergeInput,
};
use mortis_store::digest::HashAlgo;
use mortis_store::vdb::load_vdb;

const TAR_BLOCK: usize = 512;
const USTAR_MAGIC: &[u8; 8] = b"ustar\x0000";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-txn-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedCall {
    cpv: String,
    phase: PhaseKind,
    ebuild_path: Option<PathBuf>,
    replacing: Vec<String>,
    replaced_by: Option<String>,
    is_binpkg: bool,
}

#[derive(Default)]
struct RecordingHook {
    calls: Mutex<Vec<RecordedCall>>,
    fail_on: Option<PhaseKind>,
}

impl RecordingHook {
    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl LifecycleHook for RecordingHook {
    fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
        self.calls.lock().unwrap().push(RecordedCall {
            cpv: req.cpv.clone(),
            phase: req.phase,
            ebuild_path: req.ebuild_path.clone(),
            replacing: req.replacing_versions.clone(),
            replaced_by: req.replaced_by_version.clone(),
            is_binpkg: req.is_binpkg,
        });
        if self.fail_on == Some(req.phase) {
            return Err(MergeError::Hook {
                phase: req.phase.as_str(),
                message: "simulated hook failure".into(),
            });
        }
        Ok(Vec::new())
    }

    fn finalize_env(&self, _root: &Path) -> Result<Vec<String>, MergeError> {
        Ok(Vec::new())
    }
}

#[derive(Default)]
struct TarBuilder(Vec<u8>);

impl TarBuilder {
    fn raw(&mut self, name: &str, typeflag: u8, mode: u32, data: &[u8]) {
        let mut hdr = [0u8; TAR_BLOCK];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000u64).as_bytes());
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..265].copy_from_slice(USTAR_MAGIC);
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        self.0.extend_from_slice(&hdr);
        self.0.extend_from_slice(data);
        let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
        self.0.resize(self.0.len() + pad, 0);
    }

    fn file(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.raw(name, b'0', mode, data);
    }

    fn dir(&mut self, name: &str, mode: u32) {
        self.raw(name, b'5', mode, b"");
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
        self.raw("PaxHeaders/0", b'x', 0o644, &payload);
    }

    fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        self.0
    }
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), GzLevel::fast());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn build_gpkg(
    dest: &Path,
    cpv: &str,
    slot: &str,
    defined_phases: &str,
    files: &[(&str, u32, &[u8])],
    xattr_file: Option<(&str, &str, &[u8])>,
) -> BinpkgMergeInput {
    let (cat, pf) = cpv.split_once('/').unwrap();
    let mut meta_tar = TarBuilder::default();
    for (k, v) in [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", slot),
        ("EAPI", "8"),
        ("DEFINED_PHASES", defined_phases),
        ("SIZE", "12345"),
    ] {
        meta_tar.file(&format!("metadata/{k}"), 0o644, format!("{v}\n").as_bytes());
    }
    meta_tar.file(&format!("metadata/{pf}.ebuild"), 0o644, b"EAPI=8\nSLOT=0\n");
    let meta_gz = gzip_bytes(&meta_tar.finish());

    let mut img_tar = TarBuilder::default();
    img_tar.dir("image/usr/share/readonly-dir/", 0o555);
    for &(rel, mode, data) in files {
        let entry = format!("image/{}", rel.trim_start_matches('/'));
        if let Some((target, key, val)) = xattr_file
            && target == rel
        {
            img_tar.pax(&format!("SCHILY.xattr.{key}"), val);
        }
        img_tar.file(&entry, mode, data);
    }
    let img_gz = gzip_bytes(&img_tar.finish());

    let mut manifest = String::new();
    let mut outer = TarBuilder::default();
    for (name, data) in [
        ("gpkg-1", &b""[..]),
        ("metadata.tar.gz", &meta_gz[..]),
        ("image.tar.gz", &img_gz[..]),
    ] {
        let b2 = HashAlgo::Blake2b.hex_digest(data);
        let s512 = HashAlgo::Sha512.hex_digest(data);
        manifest.push_str(&format!(
            "DATA {name} {} BLAKE2B {b2} SHA512 {s512}\n",
            data.len()
        ));
        outer.file(&format!("{pf}/{name}"), 0o644, data);
    }
    outer.file(&format!("{pf}/Manifest"), 0o644, manifest.as_bytes());
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(dest, outer.finish()).unwrap();
    BinpkgMergeInput {
        cpv: cpv.into(),
        slot: slot.into(),
        pkg_path: dest.to_path_buf(),
        build_id: Some(1),
        repo: Some("gentoo".into()),
        defined_phases: Vec::new(),
    }
}

fn build_elf64_le(e_type: u16, soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut add = |s: &str| -> u64 {
        let off = strtab.len() as u64;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };
    let soname_off = soname.map(&mut add);
    let mut dyns: Vec<(u64, u64)> = needed.iter().map(|s| (1, add(s))).collect();
    if let Some(o) = soname_off {
        dyns.push((14, o));
    }
    let (ehdr_sz, phdr_sz, phnum) = (64usize, 56usize, 2usize);
    let dyn_off = ehdr_sz + phnum * phdr_sz;
    let dyn_sz = (dyns.len() + 3) * 16;
    let strtab_off = dyn_off + dyn_sz;
    let vaddr = 0x40_0000u64;
    let total = strtab_off + strtab.len();
    dyns.extend([
        (5, vaddr + strtab_off as u64),
        (10, strtab.len() as u64),
        (0, 0),
    ]);

    let put_u16 =
        |buf: &mut [u8], o: usize, v: u16| buf[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put_u64 =
        |buf: &mut [u8], o: usize, v: u64| buf[o..o + 8].copy_from_slice(&v.to_le_bytes());
    let mut b = vec![0u8; total];
    b[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    put_u16(&mut b, 16, e_type);
    put_u16(&mut b, 18, 62);
    b[20] = 1;
    put_u64(&mut b, 32, ehdr_sz as u64);
    put_u16(&mut b, 52, ehdr_sz as u16);
    put_u16(&mut b, 54, phdr_sz as u16);
    put_u16(&mut b, 56, phnum as u16);
    for (idx, (ptype, off, va, sz)) in [
        (1u32, 0u64, vaddr, total as u64),
        (2, dyn_off as u64, vaddr + dyn_off as u64, dyn_sz as u64),
    ]
    .into_iter()
    .enumerate()
    {
        let base = ehdr_sz + idx * phdr_sz;
        b[base..base + 4].copy_from_slice(&ptype.to_le_bytes());
        put_u64(&mut b, base + 8, off);
        put_u64(&mut b, base + 16, va);
        put_u64(&mut b, base + 32, sz);
        put_u64(&mut b, base + 40, sz);
    }
    for (i, (tag, val)) in dyns.into_iter().enumerate() {
        put_u64(&mut b, dyn_off + i * 16, tag);
        put_u64(&mut b, dyn_off + i * 16 + 8, val);
    }
    b[strtab_off..].copy_from_slice(&strtab);
    b
}

fn make_config(base: &Path) -> MergeConfig {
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
        xattr_exclude: vec!["security.evm".into()],
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    }
}

fn merge_staged_one(
    engine: &MergeEngine<'_>,
    base: &Path,
    cpv: &str,
    slot: &str,
    phases: &str,
    files: &[(&str, u32, &[u8])],
) -> Result<mortis_merge::MergeResult, MergeError> {
    static TAG: AtomicU64 = AtomicU64::new(0);
    let (cat, pf) = cpv.split_once('/').unwrap();
    let build_dir = base
        .join("staged")
        .join(format!("{pf}-{}", TAG.fetch_add(1, Ordering::Relaxed)));
    let (image_dir, build_info_dir) = (build_dir.join("image"), build_dir.join("build-info"));
    fs::create_dir_all(&image_dir).unwrap();
    fs::create_dir_all(&build_info_dir).unwrap();
    for (k, v) in [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", slot),
        ("EAPI", "8"),
        ("DEFINED_PHASES", phases),
    ] {
        fs::write(build_info_dir.join(k), format!("{v}\n")).unwrap();
    }
    let ebuild = build_info_dir.join(format!("{pf}.ebuild"));
    fs::write(&ebuild, "EAPI=8\n").unwrap();
    for &(rel, mode, data) in files {
        let p = image_dir.join(rel.trim_start_matches('/'));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
    }
    engine.merge_staged(&StagedMergeInput {
        cpv: cpv.into(),
        slot: slot.into(),
        ebuild_path: Some(ebuild),
        build_dir,
        image_dir,
        build_info_dir,
        defined_phases: phases
            .split_whitespace()
            .filter(|s| *s != "-")
            .map(str::to_owned)
            .collect(),
    })
}

#[test]
fn gpkg_fresh_install_zero_hook_fast_path_and_vdb_parity() {
    let tmp = TempDir::new("gpkg-fresh");
    let cfg = make_config(&tmp.0);
    let hook = RecordingHook::default();
    let engine = MergeEngine::new(&cfg, &hook);

    let input = build_gpkg(
        &tmp.0.join("pkgs/app-misc/demo-1.0-1.gpkg.tar"),
        "app-misc/demo-1.0",
        "0",
        "compile install",
        &[("/usr/bin/demo", 0o755, b"#!/bin/sh\necho ok\n")],
        Some(("/usr/bin/demo", "user.mortis_test", b"cap-ok")),
    );
    let res = engine.merge_binpkg(&input).unwrap();

    assert!(
        hook.calls().is_empty(),
        "zero-hook package must invoke 0 hooks"
    );
    assert_eq!(res.cpv, "app-misc/demo-1.0");
    assert!(res.unmerged_old_cpvs.is_empty());
    assert_eq!(
        fs::read(cfg.root.join("usr/bin/demo")).unwrap(),
        b"#!/bin/sh\necho ok\n"
    );

    let vdb_pkg = cfg.vdb_dir.join("app-misc/demo-1.0");
    for f in ["CONTENTS", "SIZE", "COUNTER", "BINPKGMD5"] {
        assert!(vdb_pkg.join(f).is_file(), "missing {f}");
    }
    // Pre-existing build-info/SIZE from archive must be preserved untouched (#253 #5).
    assert_eq!(
        fs::read_to_string(vdb_pkg.join("SIZE")).unwrap().trim(),
        "12345"
    );
    let meta = fs::read_to_string(vdb_pkg.join("metadata")).unwrap();
    assert!(meta.starts_with("#format=1\n") && meta.contains("#dir_mtime="));
    assert!(!cfg.vdb_dir.join("app-misc/-MERGING-demo-1.0").exists());

    let loaded = load_vdb(&cfg.root).unwrap();
    assert_eq!(loaded.len(), 1);
    let installed = loaded.find(&"app-misc/demo-1.0".parse().unwrap()).unwrap();
    assert_eq!(installed.slot.slot, "0");
    assert_eq!(installed.eapi, "8");
    assert_eq!(installed.counter, 1);
    assert!(installed.binpkg_md5.is_some());
    assert_eq!(installed.defined_phases, vec!["compile", "install"]);
}

#[test]
fn lifecycle_hook_phase_order_fresh_upgrade_and_nonfatal_postinst() {
    let tmp = TempDir::new("hooks");
    let cfg = make_config(&tmp.0);
    let hook1 = RecordingHook::default();
    let engine1 = MergeEngine::new(&cfg, &hook1);

    let in1 = build_gpkg(
        &tmp.0.join("pkgs/app-misc/hooked-1.0-1.gpkg.tar"),
        "app-misc/hooked-1.0",
        "0",
        "setup preinst postinst prerm postrm",
        &[("/usr/bin/v1", 0o755, b"v1")],
        None,
    );
    engine1.merge_binpkg(&in1).unwrap();
    let phases1: Vec<PhaseKind> = hook1.calls().iter().map(|c| c.phase).collect();
    assert_eq!(
        phases1,
        vec![PhaseKind::Setup, PhaseKind::Preinst, PhaseKind::Postinst]
    );
    assert!(
        hook1
            .calls()
            .iter()
            .all(|c| c.is_binpkg && c.replacing.is_empty())
    );

    // Upgrade to 2.0 with simulated non-fatal pkg_postinst failure.
    let hook2 = RecordingHook {
        calls: Mutex::new(Vec::new()),
        fail_on: Some(PhaseKind::Postinst),
    };
    let engine2 = MergeEngine::new(&cfg, &hook2);
    let in2 = build_gpkg(
        &tmp.0.join("pkgs/app-misc/hooked-2.0-1.gpkg.tar"),
        "app-misc/hooked-2.0",
        "0",
        "setup preinst postinst prerm postrm",
        &[("/usr/bin/v2", 0o755, b"v2")],
        None,
    );
    let res = engine2.merge_binpkg(&in2).unwrap();

    let calls2 = hook2.calls();
    let phases2: Vec<PhaseKind> = calls2.iter().map(|c| c.phase).collect();
    assert_eq!(
        phases2,
        vec![
            PhaseKind::Setup,
            PhaseKind::Preinst,
            PhaseKind::Prerm,
            PhaseKind::Postrm,
            PhaseKind::Postinst
        ]
    );
    assert_eq!(calls2[0].replacing, vec!["1.0"]);
    assert_eq!(calls2[1].replacing, vec!["1.0"]);
    assert_eq!(calls2[2].cpv, "app-misc/hooked-1.0");
    assert_eq!(calls2[2].replaced_by.as_deref(), Some("2.0"));
    assert_eq!(calls2[3].cpv, "app-misc/hooked-1.0");
    assert_eq!(calls2[3].replaced_by.as_deref(), Some("2.0"));
    assert_eq!(calls2[4].replacing, vec!["1.0"]);
    assert_eq!(res.unmerged_old_cpvs, vec!["app-misc/hooked-1.0"]);
    assert!(
        res.notices
            .iter()
            .any(|n| n.contains("pkg_postinst warning"))
    );
    assert!(!cfg.root.join("usr/bin/v1").exists());
    assert!(cfg.root.join("usr/bin/v2").is_file());
    assert!(!cfg.vdb_dir.join("app-misc/hooked-1.0").exists());
    assert!(cfg.vdb_dir.join("app-misc/hooked-2.0/metadata").is_file());
}

#[test]
fn upgrade_config_protect_and_confmem_dedup() {
    let tmp = TempDir::new("protect");
    let (cfg, hook) = (make_config(&tmp.0), RecordingHook::default());
    let eng = MergeEngine::new(&cfg, &hook);
    let m = |cpv, data| {
        merge_staged_one(
            &eng,
            &tmp.0,
            cpv,
            "0",
            "-",
            &[("/etc/demo.conf", 0o644, data)],
        )
    };

    m("app-misc/cfg-1.0", b"v1\n").unwrap();
    let live_cfg = cfg.root.join("etc/demo.conf");
    fs::write(&live_cfg, b"user-edit\n").unwrap();

    let r2 = m("app-misc/cfg-2.0", b"v2\n").unwrap();
    let cfg0 = cfg.root.join("etc/._cfg0000_demo.conf");
    assert_eq!(fs::read(&live_cfg).unwrap(), b"user-edit\n");
    assert_eq!(fs::read(&cfg0).unwrap(), b"v2\n");
    assert_eq!(r2.protected_files, vec![cfg0]);
    // Portage CONFIG_MEMORY_FILE lives at var/lib/portage/config (#253 #4).
    assert!(cfg.eroot.join("var/lib/portage/config").is_file());
    assert!(!cfg.eroot.join("var/cache/edb/config").exists());

    let r2b = m("app-misc/cfg-2.0", b"v2\n").unwrap();
    assert!(r2b.protected_files.is_empty());
    assert!(!cfg.root.join("etc/._cfg0001_demo.conf").exists());
}

#[test]
fn elf_soname_bump_preserves_and_prunes_shared_lib() {
    let tmp = TempDir::new("elf-preserve");
    let (cfg, hook) = (make_config(&tmp.0), RecordingHook::default());
    let eng = MergeEngine::new(&cfg, &hook);
    let m = |cpv, slot, f: &[(&str, u32, &[u8])]| {
        merge_staged_one(&eng, &tmp.0, cpv, slot, "-", f).unwrap()
    };

    let lib1 = build_elf64_le(3, Some("libfoo.so.1"), &[]);
    let lib2 = build_elf64_le(3, Some("libfoo.so.2"), &[]);
    let bin1 = build_elf64_le(2, None, &["libfoo.so.1"]);
    let bin2 = build_elf64_le(2, None, &["libfoo.so.2"]);

    m(
        "dev-libs/foo-1.0",
        "0/1",
        &[("/usr/lib64/libfoo.so.1", 0o755, &lib1)],
    );
    m("app-misc/bar-1.0", "0", &[("/usr/bin/bar", 0o755, &bin1)]);
    assert!(cfg.vdb_dir.join("app-misc/bar-1.0/NEEDED.ELF.2").is_file());

    // Upgrade to SONAME 2 -> new foo-2.0 owns preserved libfoo.so.1 in CONTENTS & registry (#253 #6).
    let r_foo2 = m(
        "dev-libs/foo-2.0",
        "0/2",
        &[("/usr/lib64/libfoo.so.2", 0o755, &lib2)],
    );
    let preserved = cfg.root.join("usr/lib64/libfoo.so.1");
    assert!(preserved.is_file() && cfg.root.join("usr/lib64/libfoo.so.2").is_file());
    assert_eq!(
        r_foo2.preserved_libs,
        vec![PathBuf::from("/usr/lib64/libfoo.so.1")]
    );

    let foo2_vdb = cfg.vdb_dir.join("dev-libs/foo-2.0");
    let foo2_contents = fs::read_to_string(foo2_vdb.join("CONTENTS")).unwrap();
    assert!(foo2_contents.contains("obj /usr/lib64/libfoo.so.1 "));
    let foo2_counter: u64 = fs::read_to_string(foo2_vdb.join("COUNTER"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    let reg_path = cfg.eroot.join("var/lib/portage/preserved_libs_registry");
    let reg = PreservedLibRegistry::load(&cfg.root, &reg_path).unwrap();
    let entry = reg
        .entries
        .get("dev-libs/foo:0")
        .expect("registry entry for dev-libs/foo:0");
    assert_eq!(entry.cpv, "dev-libs/foo-2.0");
    assert_eq!(entry.counter, foo2_counter);

    // Consumer upgrades -> libfoo.so.1 unlinked, dropped from foo-2.0 CONTENTS, metadata refreshed.
    m("app-misc/bar-2.0", "0", &[("/usr/bin/bar", 0o755, &bin2)]);
    assert!(!preserved.exists());
    assert!(
        PreservedLibRegistry::load(&cfg.root, &reg_path)
            .unwrap()
            .entries
            .is_empty()
    );
    let foo2_contents_after = fs::read_to_string(foo2_vdb.join("CONTENTS")).unwrap();
    assert!(!foo2_contents_after.contains("/usr/lib64/libfoo.so.1"));
    assert!(foo2_contents_after.contains("/usr/lib64/libfoo.so.2"));
    assert!(
        load_vdb(&cfg.root)
            .unwrap()
            .find(&"dev-libs/foo-2.0".parse().unwrap())
            .is_some()
    );

    // Cross-package preserved-lib handoff removes path from previous owner's VDB CONTENTS.
    let lib3 = build_elf64_le(3, Some("libfoo.so.3"), &[]);
    m(
        "dev-libs/foo-3.0",
        "0/3",
        &[("/usr/lib64/libfoo.so.3", 0o755, &lib3)],
    );
    let foo3_vdb = cfg.vdb_dir.join("dev-libs/foo-3.0");
    assert!(
        fs::read_to_string(foo3_vdb.join("CONTENTS"))
            .unwrap()
            .contains("/usr/lib64/libfoo.so.2")
    );
    m(
        "dev-libs/compat-foo-2.0",
        "0",
        &[("/usr/lib64/libfoo.so.2", 0o755, &lib2)],
    );
    assert!(
        PreservedLibRegistry::load(&cfg.root, &reg_path)
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(
        !fs::read_to_string(foo3_vdb.join("CONTENTS"))
            .unwrap()
            .contains("/usr/lib64/libfoo.so.2")
    );
    assert!(
        load_vdb(&cfg.root)
            .unwrap()
            .find(&"dev-libs/foo-3.0".parse().unwrap())
            .is_some()
    );
}

#[test]
fn same_cpv_reinstall_multislot_and_subslot_replacement() {
    let tmp = TempDir::new("slots");
    let (cfg, hook) = (make_config(&tmp.0), RecordingHook::default());
    let eng = MergeEngine::new(&cfg, &hook);
    let m = |cpv, slot, f: &[(&str, u32, &[u8])]| {
        merge_staged_one(&eng, &tmp.0, cpv, slot, "-", f).unwrap()
    };

    m(
        "dev-lang/demo-1.0",
        "1/1.0",
        &[
            ("/usr/bin/v1-only", 0o755, b"old"),
            ("/usr/bin/shared-1", 0o755, b"a"),
        ],
    );
    let r_re = m(
        "dev-lang/demo-1.0",
        "1/1.0",
        &[
            ("/usr/bin/shared-1", 0o755, b"b"),
            ("/usr/bin/v1-new", 0o755, b"new"),
        ],
    );
    assert!(r_re.unmerged_old_cpvs.is_empty());
    assert!(
        !cfg.root.join("usr/bin/v1-only").exists() && cfg.root.join("usr/bin/v1-new").is_file()
    );
    assert_eq!(fs::read(cfg.root.join("usr/bin/shared-1")).unwrap(), b"b");

    let r2 = m(
        "dev-lang/demo-2.0",
        "2/2.0",
        &[("/usr/bin/v2", 0o755, b"v2")],
    );
    assert!(r2.unmerged_old_cpvs.is_empty());
    assert!(
        cfg.vdb_dir.join("dev-lang/demo-1.0").is_dir()
            && cfg.vdb_dir.join("dev-lang/demo-2.0").is_dir()
    );

    let r_up = m(
        "dev-lang/demo-1.1",
        "1/1.1",
        &[("/usr/bin/v1-1", 0o755, b"1.1")],
    );
    assert_eq!(r_up.unmerged_old_cpvs, vec!["dev-lang/demo-1.0"]);
    assert!(!cfg.vdb_dir.join("dev-lang/demo-1.0").exists());
    assert!(
        cfg.vdb_dir.join("dev-lang/demo-1.1").is_dir()
            && cfg.vdb_dir.join("dev-lang/demo-2.0").is_dir()
    );
}

#[test]
fn collision_protect_aborts_before_preinst_without_mutating_vdb() {
    let tmp = TempDir::new("collision");
    let (cfg, hook) = (make_config(&tmp.0), RecordingHook::default());
    let eng = MergeEngine::new(&cfg, &hook);

    merge_staged_one(
        &eng,
        &tmp.0,
        "app-misc/owner-1.0",
        "0",
        "-",
        &[("/usr/bin/clash", 0o755, b"owner")],
    )
    .unwrap();
    let err = merge_staged_one(
        &eng,
        &tmp.0,
        "app-misc/intruder-1.0",
        "0",
        "preinst postinst",
        &[("/usr/bin/clash", 0o755, b"intruder")],
    )
    .unwrap_err();
    assert!(matches!(err, MergeError::Collision { .. }), "got {err:?}");
    assert!(hook.calls().is_empty(), "must abort before pkg_preinst");
    assert_eq!(fs::read(cfg.root.join("usr/bin/clash")).unwrap(), b"owner");
    assert!(!cfg.vdb_dir.join("app-misc/intruder-1.0").exists());
    assert!(!cfg.vdb_dir.join("app-misc/-MERGING-intruder-1.0").exists());
}

#[test]
fn standalone_unmerge_runs_hooks_preserves_modified_config_and_removes_vdb() {
    let tmp = TempDir::new("unmerge");
    let (cfg, hook) = (make_config(&tmp.0), RecordingHook::default());
    let eng = MergeEngine::new(&cfg, &hook);

    merge_staged_one(
        &eng,
        &tmp.0,
        "app-misc/rem-1.0",
        "0",
        "prerm postrm",
        &[
            ("/usr/bin/rem", 0o755, b"bin"),
            ("/etc/rem.conf", 0o644, b"default\n"),
        ],
    )
    .unwrap();
    assert!(hook.calls().is_empty());

    let conf = cfg.root.join("etc/rem.conf");
    fs::write(&conf, b"user-modified\n").unwrap();

    let rep = eng.unmerge("app-misc/rem-1.0", "test").unwrap();
    let phases: Vec<PhaseKind> = hook.calls().iter().map(|c| c.phase).collect();
    assert_eq!(phases, vec![PhaseKind::Prerm, PhaseKind::Postrm]);
    assert!(!cfg.root.join("usr/bin/rem").exists());
    assert_eq!(fs::read(&conf).unwrap(), b"user-modified\n");
    assert_eq!(rep.preserved_files, vec![conf]);
    assert!(!cfg.vdb_dir.join("app-misc/rem-1.0").exists());
}

#[test]
fn source_postinst_prefers_existing_repo_ebuild_and_falls_back_to_vdb() {
    let tmp = TempDir::new("src-postinst-path");
    let (cfg, hook) = (make_config(&tmp.0), RecordingHook::default());
    let eng = MergeEngine::new(&cfg, &hook);
    let make_staged = |tag: &str, pf: &str, ebuild_path: PathBuf| {
        let bdir = tmp.0.join("staged").join(tag);
        let (img, bi) = (bdir.join("image"), bdir.join("build-info"));
        fs::create_dir_all(img.join("usr/bin")).unwrap();
        fs::create_dir_all(&bi).unwrap();
        fs::write(img.join("usr/bin/srcpkg"), tag.as_bytes()).unwrap();
        for (k, v) in [
            ("CATEGORY", "app-misc"),
            ("PF", pf),
            ("SLOT", "0"),
            ("EAPI", "8"),
            ("DEFINED_PHASES", "install postinst"),
        ] {
            fs::write(bi.join(k), format!("{v}\n")).unwrap();
        }
        fs::write(bi.join(format!("{pf}.ebuild")), "EAPI=8\nSLOT=0\n").unwrap();
        StagedMergeInput {
            cpv: format!("app-misc/{pf}"),
            slot: "0".into(),
            ebuild_path: Some(ebuild_path),
            build_dir: bdir,
            image_dir: img,
            build_info_dir: bi,
            defined_phases: vec!["install".into(), "postinst".into()],
        }
    };

    // 1. Source merge with existing repo ebuild -> Postinst prefers repo ebuild over VDB copy.
    let repo_ebuild = tmp.0.join("repo/app-misc/srcpkg/srcpkg-1.0.ebuild");
    fs::create_dir_all(repo_ebuild.parent().unwrap()).unwrap();
    fs::write(&repo_ebuild, "EAPI=8\nSLOT=0\n").unwrap();
    eng.merge_staged(&make_staged("s1", "srcpkg-1.0", repo_ebuild.clone()))
        .unwrap();
    assert_eq!(hook.calls().len(), 1);
    assert_eq!(hook.calls()[0].phase, PhaseKind::Postinst);
    assert_eq!(hook.calls()[0].ebuild_path.as_ref(), Some(&repo_ebuild));

    // 2. Source merge when input.ebuild_path is absent on disk -> falls back to VDB copy.
    eng.merge_staged(&make_staged(
        "s2",
        "srcpkg-2.0",
        tmp.0.join("missing/srcpkg-2.0.ebuild"),
    ))
    .unwrap();
    let vdb_ebuild = cfg.vdb_dir.join("app-misc/srcpkg-2.0/srcpkg-2.0.ebuild");
    assert_eq!(
        hook.calls().last().unwrap().ebuild_path.as_ref(),
        Some(&vdb_ebuild)
    );
}

#[test]
fn unmerge_prunes_stale_confmem_and_preserves_surviving_or_replaced_entries() {
    let tmp = TempDir::new("unmerge-confmem");
    let (cfg, hook) = (make_config(&tmp.0), RecordingHook::default());
    let eng = MergeEngine::new(&cfg, &hook);
    let cm_path = cfg.eroot.join("var/lib/portage/config");
    let m = |cpv, files: &[(&str, u32, &[u8])]| {
        merge_staged_one(&eng, &tmp.0, cpv, "0", "-", files).unwrap()
    };

    // 1. Unmerging when no protected configs exist leaves ConfMem empty and
    //    uses Portage's direct lock (`wantnewlockfile=False`, no sidecar file).
    m("app-misc/nocfg-1.0", &[("/usr/bin/nocfg", 0o755, b"bin\n")]);
    eng.unmerge("app-misc/nocfg-1.0", "prune").unwrap();
    assert!(ConfMem::load(&cm_path).unwrap().entries.is_empty());
    assert!(!mortis_store::lock::LockGuard::lock_path(&cm_path).exists());

    // 2. Populate ConfMem entries for two protected configs in `rem` and one in `keep`.
    m(
        "app-misc/rem-1.0",
        &[
            ("/etc/rem.conf", 0o644, b"rem-v1\n"),
            ("/etc/rem-drop.conf", 0o644, b"drop-v1\n"),
        ],
    );
    m("app-misc/keep-1.0", &[("/etc/keep.conf", 0o644, b"k1\n")]);
    fs::write(cfg.root.join("etc/rem.conf"), b"user-rem\n").unwrap();
    fs::write(cfg.root.join("etc/rem-drop.conf"), b"user-drop\n").unwrap();
    fs::write(cfg.root.join("etc/keep.conf"), b"user-keep\n").unwrap();

    // Reinstall rem-1.0 with new content so both paths enter ConfMem; upgrade keep -> 2.0.
    m(
        "app-misc/rem-1.0",
        &[
            ("/etc/rem.conf", 0o644, b"rem-v1b\n"),
            ("/etc/rem-drop.conf", 0o644, b"drop-v1b\n"),
        ],
    );
    m("app-misc/keep-2.0", &[("/etc/keep.conf", 0o644, b"k2\n")]);
    let cm_before_up = ConfMem::load(&cm_path).unwrap();
    assert!(cm_before_up.entries.contains_key("/etc/rem.conf"));
    assert!(cm_before_up.entries.contains_key("/etc/rem-drop.conf"));
    let keep_md5 = cm_before_up.entries["/etc/keep.conf"].clone();

    // 3. Upgrade rem-1.0 -> rem-2.0 keeping /etc/rem.conf and dropping /etc/rem-drop.conf:
    //    replacement preserves /etc/rem.conf's new ConfMem hash and prunes /etc/rem-drop.conf.
    m("app-misc/rem-2.0", &[("/etc/rem.conf", 0o644, b"rem-v2\n")]);
    let cm_after_up = ConfMem::load(&cm_path).unwrap();
    assert_ne!(
        cm_after_up.entries.get("/etc/rem.conf"),
        cm_before_up.entries.get("/etc/rem.conf"),
        "upgrade must record replacement version's new confmem digest"
    );
    let rem_v2_md5 = cm_after_up.entries["/etc/rem.conf"].clone();
    assert!(!cm_after_up.entries.contains_key("/etc/rem-drop.conf"));
    assert_eq!(
        fs::read(cfg.root.join("etc/rem-drop.conf")).unwrap(),
        b"user-drop\n"
    );

    // Same-CPV reinstall of rem-2.0 must keep its ConfMem entry and deduplicate.
    let re = m("app-misc/rem-2.0", &[("/etc/rem.conf", 0o644, b"rem-v2\n")]);
    assert!(re.protected_files.is_empty());
    assert_eq!(
        ConfMem::load(&cm_path)
            .unwrap()
            .entries
            .get("/etc/rem.conf"),
        Some(&rem_v2_md5)
    );

    // 4. Unmerging an unrelated package with no ConfMem matches must not rewrite mtime.
    m("app-misc/other-1.0", &[("/usr/bin/other", 0o755, b"x\n")]);
    let sentinel_mtime = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    File::options()
        .write(true)
        .open(&cm_path)
        .unwrap()
        .set_modified(sentinel_mtime)
        .unwrap();
    eng.unmerge("app-misc/other-1.0", "prune").unwrap();
    assert_eq!(
        fs::metadata(&cm_path).unwrap().modified().unwrap(),
        sentinel_mtime
    );

    // 5. Standalone unmerge of rem-2.0 removes /etc/rem.conf from ConfMem even though
    //    the modified file stays on disk, while surviving keep-2.0's entry is untouched.
    let rep = eng.unmerge("app-misc/rem-2.0", "prune").unwrap();
    let rem_live = cfg.root.join("etc/rem.conf");
    assert_eq!(fs::read(&rem_live).unwrap(), b"user-rem\n");
    assert_eq!(rep.preserved_files, vec![rem_live]);

    let cm_after_rem = ConfMem::load(&cm_path).unwrap();
    assert!(!cm_after_rem.entries.contains_key("/etc/rem.conf"));
    assert_eq!(cm_after_rem.entries.get("/etc/keep.conf"), Some(&keep_md5));

    // 6. Unmerging the last package clears var/lib/portage/config to empty (Portage parity).
    eng.unmerge("app-misc/keep-2.0", "prune").unwrap();
    assert!(ConfMem::load(&cm_path).unwrap().entries.is_empty());
}
