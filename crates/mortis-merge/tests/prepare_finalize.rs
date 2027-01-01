//! Integration tests for two-phase lock-free binpkg preparation
//! (`prepare_binpkg` / `commit_prepared_binpkg`), wave-touch telemetry
//! (`touched_env_d` / `touched_shared_libs`), and pure-Rust wave-finalization
//! primitives (`update_world_locked`, `find_cfg_updates`,
//! `read_preserved_libs_summary`).

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression as GzLevel;
use flate2::write::GzEncoder;
use mortis_merge::elf::{PreservedLibEntry, PreservedLibRegistry};
use mortis_merge::finalize::{
    WorldUpdateOutcome, find_cfg_updates, read_preserved_libs_summary, update_world_locked,
};
use mortis_merge::{
    BinpkgMergeInput, LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeFeatures,
    NoopLifecycleHook, PhaseKind, PhaseRequest, PreparedBinpkg, StagedMergeInput,
    commit_prepared_binpkg, prepare_binpkg,
};
use mortis_store::digest::HashAlgo;

const TAR_BLOCK: usize = 512;
const USTAR_MAGIC: &[u8; 8] = b"ustar\x0000";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-pf-{tag}-{}-{}",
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
    extra_meta: &[(&str, &str)],
    files: &[(&str, u32, &[u8])],
) -> BinpkgMergeInput {
    let (cat, pf) = cpv.split_once('/').unwrap();
    let mut meta_tar = TarBuilder::default();
    for (k, v) in [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", slot),
        ("EAPI", "8"),
        ("DEFINED_PHASES", defined_phases),
    ] {
        meta_tar.file(&format!("metadata/{k}"), 0o644, format!("{v}\n").as_bytes());
    }
    for &(k, v) in extra_meta {
        meta_tar.file(&format!("metadata/{k}"), 0o644, v.as_bytes());
    }
    meta_tar.file(&format!("metadata/{pf}.ebuild"), 0o644, b"EAPI=8\nSLOT=0\n");
    let meta_gz = gzip_bytes(&meta_tar.finish());

    let mut img_tar = TarBuilder::default();
    for &(rel, mode, data) in files {
        let entry = format!("image/{}", rel.trim_start_matches('/'));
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
        config_protect_mask: vec!["/etc/env.d".into()],
        collision_ignore: Vec::new(),
        xattr_exclude: vec!["security.evm".into()],
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    }
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, (u32, Vec<u8>)> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, (u32, Vec<u8>)>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&path).unwrap();
            let mode = meta.mode() & 0o7777;
            if meta.file_type().is_dir() {
                out.insert(format!("{rel}/"), (mode, Vec::new()));
                walk(base, &path, out);
            } else if meta.file_type().is_file() {
                let mut bytes = fs::read(&path).unwrap();
                // Normalize wall-clock `#dir_mtime=` trailer in consolidated VDB `metadata`
                // while verifying the marker is present and numeric.
                if path.file_name().and_then(|s| s.to_str()) == Some("metadata")
                    && rel.starts_with("var/db/pkg/")
                {
                    let text = String::from_utf8(bytes).unwrap();
                    let mut normalized = String::new();
                    let mut saw_mtime = false;
                    for line in text.lines() {
                        if let Some(val) = line.strip_prefix("#dir_mtime=") {
                            assert!(val.parse::<i128>().is_ok(), "invalid #dir_mtime: {val}");
                            saw_mtime = true;
                            normalized.push_str("#dir_mtime=<normalized>\n");
                        } else {
                            normalized.push_str(line);
                            normalized.push('\n');
                        }
                    }
                    assert!(saw_mtime, "missing #dir_mtime in {rel}");
                    bytes = normalized.into_bytes();
                }
                out.insert(rel, (mode, bytes));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn merge_staged_files(
    engine: &MergeEngine<'_>,
    base: &Path,
    cpv: &str,
    files: &[(&str, u32, &[u8])],
    extra_dirs: &[&str],
) -> mortis_merge::MergeResult {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let (cat, pf) = cpv.split_once('/').unwrap();
    let bdir = base.join(format!(
        "staged-{pf}-{}",
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let (img, bi) = (bdir.join("image"), bdir.join("build-info"));
    fs::create_dir_all(&img).unwrap();
    fs::create_dir_all(&bi).unwrap();
    for d in extra_dirs {
        fs::create_dir_all(img.join(d.trim_start_matches('/'))).unwrap();
    }
    for &(rel, mode, data) in files {
        let p = img.join(rel.trim_start_matches('/'));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
    }
    for (k, v) in [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", "0"),
        ("EAPI", "8"),
        ("DEFINED_PHASES", "-"),
    ] {
        fs::write(bi.join(k), format!("{v}\n")).unwrap();
    }
    engine
        .merge_staged(&StagedMergeInput {
            cpv: cpv.into(),
            slot: "0".into(),
            ebuild_path: None,
            build_dir: bdir,
            image_dir: img,
            build_info_dir: bi,
            defined_phases: Vec::new(),
        })
        .unwrap()
}

#[test]
fn prepared_binpkg_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PreparedBinpkg>();
}

#[test]
fn two_phase_prepare_and_commit_matches_merge_binpkg_byte_for_byte() {
    let tmp = TempDir::new("parity");
    let pkgs = tmp.0.join("pkgs");

    let lib1 = build_elf64_le(3, Some("libfoo.so.1"), &[]);
    let lib2 = build_elf64_le(3, Some("libfoo.so.2"), &[]);
    let bin1 = build_elf64_le(2, None, &["libfoo.so.1"]);

    let foo1 = build_gpkg(
        &pkgs.join("dev-libs/foo-1.0-1.gpkg.tar"),
        "dev-libs/foo-1.0",
        "0/1",
        "compile install",
        &[],
        &[
            ("/usr/lib64/libfoo.so.1", 0o755, &lib1),
            ("/usr/bin/suid-helper", 0o4755, b"helper"),
            ("/etc/foo.conf", 0o644, b"v1\n"),
            ("/usr/share/doc/foo/README", 0o644, b"masked-doc"),
        ],
    );
    let bar1 = build_gpkg(
        &pkgs.join("app-misc/bar-1.0-1.gpkg.tar"),
        "app-misc/bar-1.0",
        "0",
        "-",
        &[],
        &[("/usr/bin/bar", 0o755, &bin1)],
    );
    let foo2 = build_gpkg(
        &pkgs.join("dev-libs/foo-2.0-1.gpkg.tar"),
        "dev-libs/foo-2.0",
        "0/2",
        "compile install",
        &[],
        &[
            ("/usr/lib64/libfoo.so.2", 0o755, &lib2),
            ("/etc/foo.conf", 0o644, b"v2\n"),
        ],
    );

    let mut cfg_direct = make_config(&tmp.0.join("direct"));
    cfg_direct.features.sfperms = true;
    cfg_direct.features.nodoc = true;

    let mut cfg_two = make_config(&tmp.0.join("two"));
    cfg_two.features.sfperms = true;
    cfg_two.features.nodoc = true;

    let eng_direct = MergeEngine::new(&cfg_direct, &NoopLifecycleHook);
    let eng_two = MergeEngine::new(&cfg_two, &NoopLifecycleHook);

    // Run direct `merge_binpkg` path.
    let d1 = eng_direct.merge_binpkg(&foo1).unwrap();
    let d2 = eng_direct.merge_binpkg(&bar1).unwrap();
    let d3 = eng_direct.merge_binpkg(&foo2).unwrap();

    // Run two-phase `prepare_binpkg` (lock-free) + `commit_prepared_binpkg` path.
    let p1 = prepare_binpkg(&cfg_two, &foo1).unwrap();
    assert_eq!(p1.cpv(), "dev-libs/foo-1.0");
    assert_eq!(p1.slot(), "0/1");
    assert_eq!(p1.defined_phases(), &["compile", "install"]);
    assert!(p1.has_pre_scanned_elfs());
    assert!(p1.staging_dir().is_dir());
    let dbg_str = format!("{p1:?}");
    assert!(dbg_str.contains("PreparedBinpkg") && dbg_str.contains("dev-libs/foo-1.0"));
    let p1_stage = p1.staging_dir().to_path_buf();

    let p2 = prepare_binpkg(&cfg_two, &bar1).unwrap();
    assert!(p2.has_pre_scanned_elfs());
    let p3 = prepare_binpkg(&cfg_two, &foo2).unwrap();
    assert!(p3.has_pre_scanned_elfs());

    let t1 = eng_two.commit_prepared_binpkg(p1).unwrap();
    assert!(
        !p1_stage.exists(),
        "staging dir must be cleaned after commit"
    );
    // `sfperms` and `nodoc` were applied exactly once during preparation.
    assert_eq!(
        fs::symlink_metadata(cfg_two.root.join("usr/bin/suid-helper"))
            .unwrap()
            .mode()
            & 0o7777,
        0o4711
    );
    assert!(!cfg_two.root.join("usr/share/doc/foo/README").exists());
    let t2 = commit_prepared_binpkg(&eng_two, p2).unwrap();
    let t3 = eng_two.commit_prepared_binpkg(p3).unwrap();

    assert_eq!(d1, t1);
    assert_eq!(d2, t2);
    assert_eq!(d3, t3);

    // Verify full `/` tree, CONTENTS, metadata (sans wall-clock #dir_mtime),
    // NEEDED.ELF.2, SIZE, BINPKGMD5, and preserved_libs_registry match byte-for-byte.
    let snap_direct = snapshot_tree(&cfg_direct.root);
    let snap_two = snapshot_tree(&cfg_two.root);
    assert_eq!(snap_direct, snap_two);

    // Double-check key VDB files & registry explicitly exist in both trees.
    for rel in [
        "var/db/pkg/dev-libs/foo-2.0/CONTENTS",
        "var/db/pkg/dev-libs/foo-2.0/metadata",
        "var/db/pkg/dev-libs/foo-2.0/NEEDED.ELF.2",
        "var/db/pkg/dev-libs/foo-2.0/SIZE",
        "var/db/pkg/dev-libs/foo-2.0/BINPKGMD5",
        "var/lib/portage/preserved_libs_registry",
    ] {
        assert!(snap_two.contains_key(rel), "missing {rel}");
    }
    assert!(!cfg_two.root.join("usr/bin/suid-helper").exists());
    assert!(!cfg_two.root.join("usr/share/doc/foo/README").exists());
}

#[test]
fn prescan_skipped_when_preinst_or_bashrc_or_instprep_and_reflects_preinst_mutation() {
    let tmp = TempDir::new("prescan");
    let lib1 = build_elf64_le(3, Some("libbase.so.1"), &[]);
    let injected_lib = build_elf64_le(3, Some("libinjected.so.9"), &[]);

    // 1. No preinst -> pre-scanned.
    let cfg = make_config(&tmp.0.join("c1"));
    let gpkg_no_preinst = build_gpkg(
        &tmp.0.join("pkgs/nopre-1.0.gpkg.tar"),
        "app-misc/nopre-1.0",
        "0",
        "compile install",
        &[],
        &[("/usr/lib64/libbase.so.1", 0o755, &lib1)],
    );
    let prep_no = prepare_binpkg(&cfg, &gpkg_no_preinst).unwrap();
    assert!(prep_no.has_pre_scanned_elfs());
    drop(prep_no);

    // 2. Declared `preinst` -> NOT pre-scanned, and ELF added in `pkg_preinst`
    //    is captured in final VDB `NEEDED.ELF.2`.
    let gpkg_preinst = build_gpkg(
        &tmp.0.join("pkgs/withpre-1.0.gpkg.tar"),
        "app-misc/withpre-1.0",
        "0",
        "preinst",
        &[],
        &[("/usr/lib64/libbase.so.1", 0o755, &lib1)],
    );
    let prep_pre = prepare_binpkg(&cfg, &gpkg_preinst).unwrap();
    assert!(
        !prep_pre.has_pre_scanned_elfs(),
        "preinst package must defer ELF scanning until after pkg_preinst"
    );

    struct InjectElfPreinst(Vec<u8>);
    impl LifecycleHook for InjectElfPreinst {
        fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
            if req.phase == PhaseKind::Preinst {
                let target = req
                    .image_dir
                    .as_ref()
                    .unwrap()
                    .join("usr/lib64/libinjected.so.9");
                fs::create_dir_all(target.parent().unwrap()).unwrap();
                fs::write(&target, &self.0).unwrap();
                fs::set_permissions(&target, Permissions::from_mode(0o755)).unwrap();
            }
            Ok(Vec::new())
        }
        fn finalize_env(&self, _root: &Path) -> Result<Vec<String>, MergeError> {
            Ok(Vec::new())
        }
    }

    let hook = InjectElfPreinst(injected_lib);
    let eng = MergeEngine::new(&cfg, &hook);
    eng.commit_prepared_binpkg(prep_pre).unwrap();
    let needed = fs::read_to_string(cfg.vdb_dir.join("app-misc/withpre-1.0/NEEDED.ELF.2")).unwrap();
    assert!(needed.contains("/usr/lib64/libbase.so.1"));
    assert!(
        needed.contains("/usr/lib64/libinjected.so.9"),
        "NEEDED.ELF.2 must reflect pkg_preinst mutations to ${{ED}}: {needed}"
    );

    // 3. `has_user_bashrc == true` -> NOT pre-scanned even when DEFINED_PHASES="-".
    let mut cfg_bashrc = make_config(&tmp.0.join("c2"));
    cfg_bashrc.has_user_bashrc = true;
    let prep_brc = prepare_binpkg(&cfg_bashrc, &gpkg_no_preinst).unwrap();
    assert!(!prep_brc.has_pre_scanned_elfs());

    // 4. `needs_instprep == true` -> NOT pre-scanned.
    let mut cfg_instprep = make_config(&tmp.0.join("c3"));
    cfg_instprep.features.needs_instprep = true;
    let prep_inst = prepare_binpkg(&cfg_instprep, &gpkg_no_preinst).unwrap();
    assert!(!prep_inst.has_pre_scanned_elfs());

    // 5. Archive already shipping `NEEDED.ELF.2` -> skips redundant ELF scan.
    let gpkg_with_needed = build_gpkg(
        &tmp.0.join("pkgs/prebuilt-1.0.gpkg.tar"),
        "app-misc/prebuilt-1.0",
        "0",
        "-",
        &[(
            "NEEDED.ELF.2",
            "X86_64;/usr/lib64/libbase.so.1;libbase.so.1;;;x86_64\n",
        )],
        &[("/usr/lib64/libbase.so.1", 0o755, &lib1)],
    );
    let prep_prebuilt = prepare_binpkg(&cfg, &gpkg_with_needed).unwrap();
    assert!(!prep_prebuilt.has_pre_scanned_elfs());
}

#[test]
fn dropping_uncommitted_prepared_binpkg_cleans_staging_dir_unless_noclean() {
    let tmp = TempDir::new("raii-drop");
    let gpkg = build_gpkg(
        &tmp.0.join("pkgs/drop-1.0.gpkg.tar"),
        "app-misc/drop-1.0",
        "0",
        "-",
        &[],
        &[("/usr/bin/dropme", 0o755, b"hi")],
    );

    let cfg = make_config(&tmp.0.join("clean"));
    let prep = prepare_binpkg(&cfg, &gpkg).unwrap();
    let stage = prep.staging_dir().to_path_buf();
    assert!(stage.is_dir());
    drop(prep);
    assert!(
        !stage.exists(),
        "dropping uncommitted PreparedBinpkg must delete staging dir"
    );

    let mut cfg_noclean = make_config(&tmp.0.join("noclean"));
    cfg_noclean.features.noclean = true;
    let prep_nc = prepare_binpkg(&cfg_noclean, &gpkg).unwrap();
    let stage_nc = prep_nc.staging_dir().to_path_buf();
    drop(prep_nc);
    assert!(
        stage_nc.is_dir(),
        "FEATURES=noclean must preserve staging dir on drop"
    );
}

#[test]
fn wave_touch_telemetry_for_env_d_shared_libs_plain_and_preserved_prune() {
    let tmp = TempDir::new("telemetry");
    let cfg = make_config(&tmp.0);
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);

    // 1. Plain executable -> neither flag set (both merge and unmerge).
    let r_plain = merge_staged_files(
        &eng,
        &tmp.0,
        "app-misc/hello-1.0",
        &[("/usr/bin/hello", 0o755, b"bin")],
        &["/etc/env.d"], // directory-only `/etc/env.d` must NOT trigger `touched_env_d`
    );
    assert!(!r_plain.touched_env_d);
    assert!(!r_plain.touched_shared_libs);
    let u_plain = eng.unmerge("app-misc/hello-1.0", "test").unwrap();
    assert!(!u_plain.touched_env_d);
    assert!(!u_plain.touched_shared_libs);

    // 2. `/etc/env.d/99foo` -> `touched_env_d == true`, `touched_shared_libs == false`.
    let r_env = merge_staged_files(
        &eng,
        &tmp.0,
        "app-misc/envpkg-1.0",
        &[("/etc/env.d/99foo", 0o644, b"FOO=1\n")],
        &[],
    );
    assert!(r_env.touched_env_d);
    assert!(!r_env.touched_shared_libs);
    let u_env = eng.unmerge("app-misc/envpkg-1.0", "test").unwrap();
    assert!(u_env.touched_env_d);
    assert!(!u_env.touched_shared_libs);

    // 3. Shared library `/usr/lib64/libfoo.so.1` -> `touched_shared_libs == true`.
    let lib1 = build_elf64_le(3, Some("libfoo.so.1"), &[]);
    let lib2 = build_elf64_le(3, Some("libfoo.so.2"), &[]);
    let bin1 = build_elf64_le(2, None, &["libfoo.so.1"]);
    let bin2 = build_elf64_le(2, None, &["libfoo.so.2"]);

    let r_lib = merge_staged_files(
        &eng,
        &tmp.0,
        "dev-libs/foo-1.0",
        &[("/usr/lib64/libfoo.so.1", 0o755, &lib1)],
        &[],
    );
    assert!(!r_lib.touched_env_d);
    assert!(r_lib.touched_shared_libs);

    // Consumer binary itself has no `.so`, so initial merge has `touched_shared_libs == false`.
    let r_bin1 = merge_staged_files(
        &eng,
        &tmp.0,
        "app-misc/bar-1.0",
        &[("/usr/bin/bar", 0o755, &bin1)],
        &[],
    );
    assert!(!r_bin1.touched_shared_libs);

    // Upgrade foo -> preserves `libfoo.so.1` and installs `libfoo.so.2`.
    let r_foo2 = merge_staged_files(
        &eng,
        &tmp.0,
        "dev-libs/foo-2.0",
        &[("/usr/lib64/libfoo.so.2", 0o755, &lib2)],
        &[],
    );
    assert!(!r_foo2.preserved_libs.is_empty());
    assert!(r_foo2.touched_shared_libs);

    // Upgrade consumer `bar-2.0` (only `/usr/bin/bar`, no `.so`) prunes `libfoo.so.1`
    // from `preserved_libs_registry`, which MUST set `touched_shared_libs == true`!
    let r_bin2 = merge_staged_files(
        &eng,
        &tmp.0,
        "app-misc/bar-2.0",
        &[("/usr/bin/bar", 0o755, &bin2)],
        &[],
    );
    assert!(
        r_bin2.touched_shared_libs,
        "pruning preserved_libs_registry must mark touched_shared_libs"
    );

    let u_lib = eng.unmerge("dev-libs/foo-2.0", "test").unwrap();
    assert!(!u_lib.touched_env_d);
    assert!(u_lib.touched_shared_libs);

    // 4. Prefixed `<EPREFIX>/etc/env.d/50pref` triggers `touched_env_d`.
    let mut cfg_pref = make_config(&tmp.0.join("prefixed"));
    cfg_pref.eroot = cfg_pref.root.join("opt/gentoo");
    cfg_pref.vdb_dir = cfg_pref.eroot.join("var/db/pkg");
    let eng_pref = MergeEngine::new(&cfg_pref, &NoopLifecycleHook);
    let r_pref = merge_staged_files(
        &eng_pref,
        &tmp.0,
        "app-misc/prefenv-1.0",
        &[("/opt/gentoo/etc/env.d/50pref", 0o644, b"BAR=1\n")],
        &[],
    );
    assert!(r_pref.touched_env_d);
    assert!(!r_pref.touched_shared_libs);
    assert!(!r_pref.touched_info_dir);

    // 5. `/usr/share/info/*` and `<EPREFIX>/usr/share/info/*` trigger `touched_info_dir`
    //    (both merge and unmerge), while directory-only `/usr/share/info` does not.
    let r_info_dir_only = merge_staged_files(
        &eng,
        &tmp.0,
        "app-misc/infodir-1.0",
        &[("/usr/bin/infodir-only", 0o755, b"bin")],
        &["/usr/share/info"],
    );
    assert!(!r_info_dir_only.touched_info_dir);
    let r_info = merge_staged_files(
        &eng,
        &tmp.0,
        "app-misc/infopkg-1.0",
        &[("/usr/share/info/demo.info.bz2", 0o644, b"info")],
        &[],
    );
    assert!(r_info.touched_info_dir);
    assert!(!r_info.touched_env_d);
    assert!(!r_info.touched_shared_libs);
    let u_info = eng.unmerge("app-misc/infopkg-1.0", "test").unwrap();
    assert!(u_info.touched_info_dir);
    let r_pref_info = merge_staged_files(
        &eng_pref,
        &tmp.0,
        "app-misc/prefinfo-1.0",
        &[("/opt/gentoo/usr/share/info/pref.info", 0o644, b"info")],
        &[],
    );
    assert!(r_pref_info.touched_info_dir);
}

#[test]
fn update_world_locked_handles_noop_record_dedup_deselect_sort_and_permissions() {
    let tmp = TempDir::new("world");
    let eroot = tmp.0.join("eroot");
    let world = eroot.join("var/lib/portage/world");

    // 1. Empty record + deselect is a fast no-op and does not create directories.
    let noop = update_world_locked(&eroot, &[], &[]).unwrap();
    assert_eq!(noop, WorldUpdateOutcome::default());
    assert!(!eroot.join("var/lib/portage").exists());

    // 2. Deselect when world file is absent is also a clean no-op.
    let absent_rm = update_world_locked(&eroot, &[], &["app-misc/missing".into()]).unwrap();
    assert_eq!(absent_rm, WorldUpdateOutcome::default());
    assert!(!world.exists());

    // 3. Record unsorted + duplicate atoms creates `var/lib/portage` (0755) and sorted `world` (0644).
    let rec1 = update_world_locked(
        &eroot,
        &[
            "sys-apps/ripgrep".into(),
            "app-misc/hello".into(),
            "sys-apps/ripgrep".into(),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(
        rec1.recorded_world,
        vec!["sys-apps/ripgrep", "app-misc/hello"]
    );
    assert!(rec1.deselected_world.is_empty());
    assert_eq!(
        rec1.world_notices,
        vec![
            "recorded sys-apps/ripgrep in @world",
            "recorded app-misc/hello in @world",
        ]
    );
    assert_eq!(
        fs::read_to_string(&world).unwrap(),
        "app-misc/hello\nsys-apps/ripgrep\n"
    );
    assert_eq!(fs::metadata(&world).unwrap().mode() & 0o777, 0o644);
    assert!(
        !eroot
            .join("var/lib/portage/.world.portage_lockfile")
            .exists()
    );

    // 4. Preserve custom permissions + ignore blank lines + already-present still reported.
    fs::write(&world, "\napp-misc/hello\n\nsys-apps/ripgrep\n").unwrap();
    fs::set_permissions(&world, Permissions::from_mode(0o640)).unwrap();

    let rec2 = update_world_locked(
        &eroot,
        &[
            "app-misc/hello".into(),
            "dev-lang/rust:stable".into(),
            "app-misc/hello".into(),
        ],
        &["sys-apps/ripgrep".into(), "app-misc/not-there".into()],
    )
    .unwrap();
    assert_eq!(
        rec2.recorded_world,
        vec!["app-misc/hello", "dev-lang/rust:stable"]
    );
    assert_eq!(rec2.deselected_world, vec!["sys-apps/ripgrep"]);
    assert_eq!(
        rec2.world_notices,
        vec![
            "recorded app-misc/hello in @world",
            "recorded dev-lang/rust:stable in @world",
            "deselected sys-apps/ripgrep from @world",
        ]
    );
    assert_eq!(
        fs::read_to_string(&world).unwrap(),
        "app-misc/hello\ndev-lang/rust:stable\n"
    );
    assert_eq!(fs::metadata(&world).unwrap().mode() & 0o777, 0o640);

    // 5. Deselecting all remaining atoms leaves an empty world file cleanly.
    let rm_all = update_world_locked(
        &eroot,
        &[],
        &[
            "app-misc/hello".into(),
            "dev-lang/rust:stable".into(),
            "app-misc/hello".into(),
        ],
    )
    .unwrap();
    assert_eq!(
        rm_all.deselected_world,
        vec!["app-misc/hello", "dev-lang/rust:stable"]
    );
    assert_eq!(fs::read_to_string(&world).unwrap(), "");
}

#[test]
fn find_cfg_updates_honors_negations_masks_four_digits_and_single_files() {
    let tmp = TempDir::new("cfg-updates");
    let eroot = fs::canonicalize(&tmp.0).unwrap();

    let write_rel = |rel: &str| {
        let p = eroot.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"data").unwrap();
        p.to_string_lossy().into_owned()
    };

    let want_a = write_rel("etc/._cfg0000_foo.conf");
    let want_b = write_rel("etc/sub/._cfg0012_bar.conf");
    let want_reprotected = write_rel("etc/env.d/keep/._cfg0003_special");
    let want_single = write_rel("opt/app/._cfg0001_target.ini");
    let _masked_dir = write_rel("etc/env.d/._cfg0000_99skip");
    let _masked_file = write_rel("etc/._cfg0000_ca-certificates.conf");
    let _non_digit = write_rel("etc/._cfgabcd_bad.conf");
    let _short_digit = write_rel("etc/._cfg000_short.conf");
    let _tilde = write_rel("etc/._cfg0000_foo.conf~");
    let _bak = write_rel("etc/._cfg0000_foo.conf.BAK");
    let _hidden_dir = write_rel("etc/.hidden/._cfg0000_secret.conf");
    let _negated_dir = write_rel("usr/share/config/._cfg0000_neg.conf");
    let _cleared_dir = write_rel("var/old/._cfg0000_old.conf");
    let _other_single = write_rel("opt/app/._cfg0000_other.ini");

    // Protected symlink (even dangling) should also be discovered.
    let want_sym = eroot.join("etc/._cfg0002_link.conf");
    symlink("new-target.conf", &want_sym).unwrap();
    let want_sym = want_sym.to_string_lossy().into_owned();

    let found = find_cfg_updates(
        &eroot,
        &[
            "/var/old".into(),
            "-*".into(),
            "/etc".into(),
            "/usr/share/config/".into(),
            "-/usr/share/config".into(),
            "/etc/env.d/keep".into(),
            "/opt/app/target.ini".into(),
            "/etc".into(), // duplicate must be deduplicated
        ],
        &["/etc/env.d".into(), "/etc/ca-certificates.conf".into()],
    );

    let mut expected = vec![want_a, want_b, want_reprotected, want_single, want_sym];
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn read_preserved_libs_summary_groups_sorts_dedups_and_prunes_missing() {
    let tmp = TempDir::new("plib-summary");
    let eroot = tmp.0.join("eroot");
    fs::create_dir_all(eroot.join("usr/lib64")).unwrap();

    // Missing registry -> empty summary.
    assert!(read_preserved_libs_summary(&eroot).unwrap().is_empty());

    fs::write(eroot.join("usr/lib64/libz.so.1"), b"elf").unwrap();
    fs::write(eroot.join("usr/lib64/liba.so.1"), b"elf").unwrap();
    fs::write(eroot.join("usr/lib64/libb.so.2"), b"elf").unwrap();

    let reg_path = eroot.join("var/lib/portage/preserved_libs_registry");
    let mut reg = PreservedLibRegistry::default();
    reg.register(
        "dev-libs/zeta:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/zeta-2.0".into(),
            counter: 20,
            paths: vec![
                "/usr/lib64/libz.so.1".into(),
                "/usr/lib64/libmissing.so.9".into(),
                "/usr/lib64/libz.so.1".into(),
            ],
        },
    );
    reg.register(
        "dev-libs/alpha:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/alpha-1.0".into(),
            counter: 10,
            paths: vec!["/usr/lib64/libb.so.2".into(), "/usr/lib64/liba.so.1".into()],
        },
    );
    PreservedLibRegistry::store_standalone(&reg, &reg_path).unwrap();

    let summary = read_preserved_libs_summary(&eroot).unwrap();
    assert_eq!(
        summary,
        vec![
            (
                "dev-libs/alpha-1.0".to_owned(),
                vec![
                    "/usr/lib64/liba.so.1".to_owned(),
                    "/usr/lib64/libb.so.2".to_owned(),
                ],
            ),
            (
                "dev-libs/zeta-2.0".to_owned(),
                vec!["/usr/lib64/libz.so.1".to_owned()],
            ),
        ]
    );
}
