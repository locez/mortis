//! Regression tests covering all Wave 1 `mortis-merge` parity and security
//! audit fixes (`MERGE-1..6`, `MERGE-8..12`, `SEC-4`, `SEC-5`, `SEC-9`).
//! (`MERGE-13` is also tested in `mortis-store/src/elf.rs` and
//! `archive_elf_hardening.rs`; `SEC-5` `info/dir` and `SEC-6` `install-info`
//! are tested in `finalize_tests.rs`; low-level `safe_fs` invariants are tested
//! in `safe_fs.rs`.)

use std::fs::{self, File, Permissions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_merge::archive::{
    Compression, decompress_reader, detect_unsupported_gpkg_compression,
    detect_unsupported_gpkg_compression_file, extract_binpkg, probe_compression,
};
use mortis_merge::elf::{LinkageMap, PreservedLibRegistry};
use mortis_merge::finalize::{find_cfg_updates_in_root, read_preserved_libs_summary_in_root};
use mortis_merge::mask::{apply_install_mask, apply_sfperms};
use mortis_merge::mtimedb::MtimeDb;
use mortis_merge::vdb_write::next_counter;
use mortis_merge::{
    LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeFeatures, MergeResult,
    NoopLifecycleHook, PhaseKind, PhaseRequest, StagedMergeInput,
};
use mortis_store::config::{LoadOptions, PortageConfig};
use mortis_store::digest::HashAlgo;

struct Fx {
    dir: PathBuf,
    cfg: MergeConfig,
}

impl Fx {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-w1-audit-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("root");
        let tmpdir = dir.join("tmp");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&tmpdir).unwrap();
        let cfg = MergeConfig {
            root: root.clone(),
            eroot: root.clone(),
            config_root: root.clone(),
            vdb_dir: root.join("var/db/pkg"),
            tmpdir,
            config_protect: vec!["/etc".into()],
            config_protect_mask: Vec::new(),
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
        build: impl FnOnce(&Path, &Path),
    ) -> StagedMergeInput {
        static S: AtomicU64 = AtomicU64::new(0);
        let id = S.fetch_add(1, Ordering::Relaxed);
        let bdir = self.dir.join(format!("stage-{id}"));
        let img = bdir.join("image");
        let binfo = bdir.join("build-info");
        fs::create_dir_all(&img).unwrap();
        fs::create_dir_all(&binfo).unwrap();
        let (cat, pf) = cpv.split_once('/').unwrap();
        fs::write(binfo.join("CATEGORY"), format!("{cat}\n")).unwrap();
        fs::write(binfo.join("PF"), format!("{pf}\n")).unwrap();
        fs::write(binfo.join("SLOT"), format!("{slot}\n")).unwrap();
        fs::write(binfo.join("EAPI"), "8\n").unwrap();
        fs::write(binfo.join("DEFINED_PHASES"), format!("{defined_phases}\n")).unwrap();
        build(&img, &binfo);
        StagedMergeInput {
            cpv: cpv.to_owned(),
            slot: slot.to_owned(),
            ebuild_path: None,
            build_dir: bdir,
            image_dir: img,
            build_info_dir: binfo,
            defined_phases: if defined_phases == "-" {
                Vec::new()
            } else {
                defined_phases
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect()
            },
        }
    }

    fn merge(
        &self,
        cpv: &str,
        slot: &str,
        build: impl FnOnce(&Path),
    ) -> Result<MergeResult, MergeError> {
        let inp = self.stage(cpv, slot, "-", |img, _| build(img));
        MergeEngine::new(&self.cfg, &NoopLifecycleHook).merge_staged(&inp)
    }

    fn reg_path(&self) -> PathBuf {
        self.cfg
            .eroot
            .join("var/lib/portage/preserved_libs_registry")
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn put(root: &Path, rel: &str, mode: u32, data: &[u8]) {
    let p = root.join(rel.trim_start_matches('/'));
    if let Some(par) = p.parent() {
        fs::create_dir_all(par).unwrap();
    }
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
}

/// Builds a minimal valid ELF64 little-endian x86_64 shared object / binary
/// with optional `DT_SONAME`, `DT_NEEDED`, and `DT_RUNPATH`.
fn build_elf64_le(soname: Option<&str>, needed: &[&str], runpath: Option<&str>) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut add = |s: &str| -> u64 {
        let off = strtab.len() as u64;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };
    let mut dyns: Vec<(u64, u64)> = needed.iter().map(|s| (1, add(s))).collect();
    if let Some(sn) = soname {
        dyns.push((14, add(sn)));
    }
    if let Some(rp) = runpath {
        dyns.push((29, add(rp)));
    }
    let dyn_off = 64usize + 2 * 56;
    let dyn_sz = (dyns.len() + 3) * 16;
    let strtab_off = dyn_off + dyn_sz;
    let vaddr = 0x40_0000u64;
    let total = strtab_off + strtab.len();
    dyns.extend([
        (5, vaddr + strtab_off as u64),
        (10, strtab.len() as u64),
        (0, 0),
    ]);

    let w = |b: &mut [u8], o: usize, v: u64, n: usize| {
        b[o..o + n].copy_from_slice(&v.to_le_bytes()[..n]);
    };
    let mut b = vec![0u8; total];
    b[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    w(&mut b, 16, if soname.is_some() { 3 } else { 2 }, 2);
    w(&mut b, 18, 62, 2);
    w(&mut b, 20, 1, 4);
    w(&mut b, 32, 64, 8);
    w(&mut b, 52, 64, 2);
    w(&mut b, 54, 56, 2);
    w(&mut b, 56, 2, 2);

    for (base, ptype, off, va, sz) in [
        (64usize, 1u64, 0u64, vaddr, total as u64),
        (
            120,
            2,
            dyn_off as u64,
            vaddr + dyn_off as u64,
            dyn_sz as u64,
        ),
    ] {
        w(&mut b, base, ptype, 4);
        w(&mut b, base + 8, off, 8);
        w(&mut b, base + 16, va, 8);
        w(&mut b, base + 32, sz, 8);
        w(&mut b, base + 40, sz, 8);
    }
    for (i, (tag, val)) in dyns.into_iter().enumerate() {
        let o = dyn_off + i * 16;
        w(&mut b, o, tag, 8);
        w(&mut b, o + 8, val, 8);
    }
    b[strtab_off..].copy_from_slice(&strtab);
    b
}

/// Minimal ustar tar writer for synthetic `.gpkg.tar` fixtures.
fn tar_append_file(tar: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let sz = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(sz.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cs = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cs.as_bytes());
    tar.extend_from_slice(&hdr);
    tar.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        tar.resize(tar.len() + (512 - rem), 0);
    }
}

fn build_synthetic_gpkg(out_path: &Path, image_member: &str, image_bytes: &[u8]) {
    let mut meta_tar = Vec::new();
    for (k, v) in [
        ("CATEGORY", "app-misc\n"),
        ("PF", "demo-1.0\n"),
        ("SLOT", "0\n"),
        ("EAPI", "8\n"),
        ("DEFINED_PHASES", "-\n"),
    ] {
        tar_append_file(&mut meta_tar, &format!("metadata/{k}"), v.as_bytes());
    }
    meta_tar.extend_from_slice(&[0u8; 1024]);

    let sha256 = |b: &[u8]| HashAlgo::Sha256.hex_digest(b);
    let manifest = format!(
        "DATA gpkg-1 0 SHA256 {}\nDATA metadata.tar {} SHA256 {}\nDATA {image_member} {} SHA256 {}\n",
        sha256(b""),
        meta_tar.len(),
        sha256(&meta_tar),
        image_bytes.len(),
        sha256(image_bytes),
    );

    let mut outer = Vec::new();
    tar_append_file(&mut outer, "demo-1.0/gpkg-1", b"");
    tar_append_file(&mut outer, "demo-1.0/metadata.tar", &meta_tar);
    tar_append_file(&mut outer, &format!("demo-1.0/{image_member}"), image_bytes);
    tar_append_file(&mut outer, "demo-1.0/Manifest", manifest.as_bytes());
    outer.extend_from_slice(&[0u8; 1024]);
    fs::write(out_path, outer).unwrap();
}

// ---------------------------------------------------------------------------
// MERGE-1: CONFIG_PROTECT under symlinked /etc subdirectories
// ---------------------------------------------------------------------------

#[test]
fn merge1_config_protect_symlinked_etc_subdir_merge_unmerge_collision_and_root_jail() {
    let mut fx = Fx::new("merge1");
    fx.cfg.config_protect = vec!["/etc".into()];
    fx.cfg.config_protect_mask = vec!["/etc/nginx/auto".into()];
    fx.cfg.features.collision_protect = true;
    fx.cfg.features.unmerge_orphans = true;

    // Relative symlink `/etc/nginx -> ../persist/nginx` AND absolute ROOT-confined
    // symlink `/etc/abs -> /persist/abs` (must NEVER touch host `/persist`).
    fs::create_dir_all(fx.cfg.root.join("etc")).unwrap();
    fs::create_dir_all(fx.cfg.root.join("persist/nginx/auto")).unwrap();
    fs::create_dir_all(fx.cfg.root.join("persist/abs")).unwrap();
    symlink("../persist/nginx", fx.cfg.root.join("etc/nginx")).unwrap();
    symlink("/persist/abs", fx.cfg.root.join("etc/abs")).unwrap();

    // Pre-existing user-edited config files on disk.
    put(
        &fx.cfg.root,
        "/persist/nginx/nginx.conf",
        0o644,
        b"user-edited\n",
    );
    put(
        &fx.cfg.root,
        "/persist/nginx/auto/gen.conf",
        0o644,
        b"old-auto\n",
    );
    put(
        &fx.cfg.root,
        "/persist/abs/app.conf",
        0o644,
        b"abs-edited\n",
    );

    // 1. Merge under `collision-protect`: NO false collision abort on protected
    //    symlinked `/etc/nginx/nginx.conf` or `/etc/abs/app.conf`, preserves
    //    admin edits, writes `._cfg0000_*`, and overwrites masked `/etc/nginx/auto`.
    let res = fx
        .merge("www-servers/nginx-1.0", "0", |img| {
            put(img, "/etc/nginx/nginx.conf", 0o644, b"pkg-default\n");
            put(img, "/etc/abs/app.conf", 0o644, b"abs-default\n");
        })
        .expect("collision-protect must exempt protected symlinked /etc subdirs");
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/nginx/nginx.conf")).unwrap(),
        b"user-edited\n",
        "admin config behind /etc/nginx symlink must NEVER be overwritten"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/nginx/._cfg0000_nginx.conf")).unwrap(),
        b"pkg-default\n"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/abs/app.conf")).unwrap(),
        b"abs-edited\n"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/abs/._cfg0000_app.conf")).unwrap(),
        b"abs-default\n"
    );
    assert_eq!(res.protected_files.len(), 2);

    // Masked path under symlinked `/etc/nginx/auto` IS unprotected (overwritten).
    fx.cfg.features.collision_protect = false;
    fx.merge("www-servers/nginx-auto-1.0", "0", |img| {
        put(img, "/etc/nginx/auto/gen.conf", 0o644, b"new-auto\n");
    })
    .unwrap();
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/nginx/auto/gen.conf")).unwrap(),
        b"new-auto\n"
    );
    assert!(
        !fx.cfg
            .root
            .join("persist/nginx/auto/._cfg0000_gen.conf")
            .exists()
    );

    // 2. Upgrade dropping `/etc/nginx/nginx.conf` under `FEATURES=unmerge-orphans`
    //    must preserve user-edited config behind `/etc/nginx -> ../persist/nginx`.
    fx.merge("www-servers/nginx-2.0", "0", |img| {
        put(img, "/usr/share/nginx/v2.txt", 0o644, b"v2");
    })
    .unwrap();
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/nginx/nginx.conf")).unwrap(),
        b"user-edited\n",
        "unmerge-orphans must NEVER delete protected config behind symlinked /etc subdir"
    );
    // Foreign co-owner `nginx-auto-1.0` still owns `/etc/nginx`, whereas unowned
    // `/etc/abs` symlink is unlinked while `persist/abs/app.conf` survives.
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("etc/nginx"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "foreign-owned /etc/nginx dir symlink must survive upgrade"
    );
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("etc/abs")).is_err(),
        "unowned /etc/abs dir symlink must be unlinked on upgrade"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/abs/app.conf")).unwrap(),
        b"abs-edited\n"
    );
}

#[test]
fn merge1_standalone_unmerge_unlinks_unowned_dir_symlink_and_preserves_protected_configs() {
    let mut fx = Fx::new("merge1-unmerge-solo");
    fx.cfg.config_protect = vec!["/etc".into()];

    // Pre-existing relative `/etc/nginx -> ../persist/nginx` and ROOT-confined
    // absolute `/etc/sub/abs -> /persist/abs` symlinks to real directories.
    fs::create_dir_all(fx.cfg.root.join("etc/sub")).unwrap();
    fs::create_dir_all(fx.cfg.root.join("persist/nginx")).unwrap();
    fs::create_dir_all(fx.cfg.root.join("persist/abs")).unwrap();
    symlink("../persist/nginx", fx.cfg.root.join("etc/nginx")).unwrap();
    symlink("/persist/abs", fx.cfg.root.join("etc/sub/abs")).unwrap();

    // Install v1, edit config, upgrade to v2 (creating `._cfg0000_nginx.conf`),
    // then standalone-unmerge with NO surviving owner of `/etc/nginx` or `/etc/sub/abs`.
    fx.merge("www-servers/nginx-demo-1.0", "0", |img| {
        put(img, "/etc/nginx/nginx.conf", 0o644, b"v1-default\n");
        put(img, "/etc/sub/abs/app.conf", 0o644, b"abs-v1\n");
    })
    .unwrap();
    put(
        &fx.cfg.root,
        "/persist/nginx/nginx.conf",
        0o644,
        b"admin-edited\n",
    );
    fx.merge("www-servers/nginx-demo-2.0", "0", |img| {
        put(img, "/etc/nginx/nginx.conf", 0o644, b"v2-default\n");
        put(img, "/etc/sub/abs/app.conf", 0o644, b"abs-v2\n");
    })
    .unwrap();
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/nginx/._cfg0000_nginx.conf")).unwrap(),
        b"v2-default\n"
    );
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("etc/nginx"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "keep_contents ownership on upgrade must preserve /etc/nginx dir symlink"
    );

    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .unmerge("www-servers/nginx-demo-2.0", "test")
        .unwrap();

    // Matches Portage 3.0.83 (`vartree.py:3077` -> `_unmerge_protected_symlinks`):
    // unowned `dir`-typed symlinks are unlinked and empty parent `/etc/sub` is pruned,
    // while `persist/nginx/{nginx.conf,._cfg0000_nginx.conf}` survive intact.
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("etc/nginx")).is_err(),
        "unowned /etc/nginx dir symlink must be unlinked on standalone unmerge"
    );
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("etc/sub/abs")).is_err(),
        "unowned ROOT-confined absolute /etc/sub/abs dir symlink must be unlinked"
    );
    assert!(
        !fx.cfg.root.join("etc/sub").exists(),
        "empty parent dir /etc/sub must be pruned after unlinking dir symlink"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/nginx/nginx.conf")).unwrap(),
        b"admin-edited\n"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/nginx/._cfg0000_nginx.conf")).unwrap(),
        b"v2-default\n"
    );
    assert!(!fx.cfg.root.join("persist/abs/app.conf").exists());
    assert!(fx.cfg.root.join("persist/abs").is_dir());
}

#[test]
fn merge1_dir_symlink_unmerge_honors_foreign_owners_uninstall_ignore_and_libdir_protection() {
    let mut fx = Fx::new("merge1-dirsym-prot");
    fx.cfg.config_protect = vec!["/etc".into()];
    // Custom `UNINSTALL_IGNORE` protects `/etc/ignored` (and tests that target-path
    // `/persist/*` does NOT spuriously protect `/etc/targetonly`), while omitting
    // `/lib`, `/usr/lib`, `/usr/local/lib` to prove hardcoded Portage protection!
    fx.cfg.features.uninstall_ignore = vec!["/etc/ignored".into(), "/persist/*".into()];

    for d in [
        "etc",
        "usr/lib64",
        "usr/local/lib64",
        "persist/foreign_dir",
        "persist/foreign_implicit",
        "persist/foreign_sym",
        "persist/ignored",
        "persist/targetonly",
    ] {
        fs::create_dir_all(fx.cfg.root.join(d)).unwrap();
    }
    symlink("../persist/foreign_dir", fx.cfg.root.join("etc/fdir")).unwrap();
    symlink(
        "../persist/foreign_implicit",
        fx.cfg.root.join("etc/fimplicit"),
    )
    .unwrap();
    symlink("../persist/foreign_sym", fx.cfg.root.join("etc/fsym")).unwrap();
    symlink("../persist/ignored", fx.cfg.root.join("etc/ignored")).unwrap();
    symlink("../persist/targetonly", fx.cfg.root.join("etc/targetonly")).unwrap();
    symlink("usr/lib64", fx.cfg.root.join("lib")).unwrap();
    symlink("lib64", fx.cfg.root.join("usr/lib")).unwrap();
    symlink("lib64", fx.cfg.root.join("usr/local/lib")).unwrap();

    // Surviving foreign owners:
    // 1. Explicit `dir /etc/fdir` + file via `/etc/fdir/other.conf`.
    fx.merge("app-misc/coowner-dir-1.0", "0", |img| {
        put(img, "/etc/fdir/other.conf", 0o644, b"coowner\n");
    })
    .unwrap();
    // 2. Implicit parent dir ONLY (`obj /etc/fimplicit/only.conf`, no `dir /etc/fimplicit` line).
    fx.merge("app-misc/coowner-implicit-1.0", "0", |img| {
        put(img, "/etc/fimplicit/only.conf", 0o644, b"implicit\n");
    })
    .unwrap();
    let implicit_contents = fx
        .cfg
        .vdb_dir
        .join("app-misc/coowner-implicit-1.0/CONTENTS");
    let stripped: String = fs::read_to_string(&implicit_contents)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("dir "))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&implicit_contents, stripped).unwrap();
    // 3. Surviving `sym /etc/fsym -> ../persist/foreign_sym` (like `baselayout`).
    fx.merge("sys-apps/layout-sym-1.0", "0", |img| {
        fs::create_dir_all(img.join("etc")).unwrap();
        symlink("../persist/foreign_sym", img.join("etc/fsym")).unwrap();
    })
    .unwrap();
    // 4. Foreign package owning ONLY `/persist/targetonly/other.conf` (NOT via `/etc/targetonly`).
    fx.merge("app-misc/target-only-1.0", "0", |img| {
        put(img, "/persist/targetonly/other.conf", 0o644, b"target\n");
    })
    .unwrap();

    // Target package installs files through every symlinked directory above.
    fx.merge("www-servers/nginx-multi-1.0", "0", |img| {
        put(img, "/etc/fdir/a.conf", 0o644, b"a\n");
        put(img, "/etc/fimplicit/a.conf", 0o644, b"a\n");
        put(img, "/etc/fsym/a.conf", 0o644, b"a\n");
        put(img, "/etc/ignored/a.conf", 0o644, b"a\n");
        put(img, "/etc/targetonly/a.conf", 0o644, b"a\n");
        put(img, "/lib/a.dat", 0o644, b"a\n");
        put(img, "/usr/lib/b.dat", 0o644, b"b\n");
        put(img, "/usr/local/lib/c.dat", 0o644, b"c\n");
    })
    .unwrap();

    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .unmerge("www-servers/nginx-multi-1.0", "test")
        .unwrap();

    for must_keep in [
        "etc/fdir",
        "etc/fimplicit",
        "etc/fsym",
        "etc/ignored",
        "lib",
        "usr/lib",
        "usr/local/lib",
    ] {
        assert!(
            fs::symlink_metadata(fx.cfg.root.join(must_keep))
                .unwrap_or_else(|e| panic!("expected protected symlink {must_keep}: {e}"))
                .file_type()
                .is_symlink(),
            "protected directory symlink {must_keep} must survive unmerge"
        );
    }
    // Foreign ownership of `/persist/targetonly` (not `/etc/targetonly`) and
    // `UNINSTALL_IGNORE=/persist/*` MUST NOT prevent unlinking unowned `/etc/targetonly`.
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("etc/targetonly")).is_err(),
        "unowned /etc/targetonly symlink must be unlinked even when target dir is foreign-owned"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("persist/targetonly/other.conf")).unwrap(),
        b"target\n"
    );
}

// ---------------------------------------------------------------------------
// MERGE-2: Transitive preserved libraries in private dirs (same-owner runpath)
// ---------------------------------------------------------------------------

#[test]
fn merge2_transitive_private_dir_preserved_libs_survive_step10_and_upgrade2() {
    let fx = Fx::new("merge2");
    put(&fx.cfg.root, "/etc/ld.so.conf", 0o644, b"/usr/lib64\n");

    let libb_v1 = build_elf64_le(Some("libb.so.1"), &[], None);
    // `liba.so.1` needs `libb.so.1` in the same private dir WITHOUT DT_RUNPATH.
    let liba_v1 = build_elf64_le(Some("liba.so.1"), &["libb.so.1"], None);
    let liba_v2 = build_elf64_le(Some("liba.so.2"), &[], None);
    let liba_v3 = build_elf64_le(Some("liba.so.3"), &[], None);
    let consumer = build_elf64_le(None, &["liba.so.1"], Some("/usr/lib64/priv"));

    fx.merge("dev-libs/priv-1.0", "0", |img| {
        put(img, "/usr/lib64/priv/liba.so.1", 0o755, &liba_v1);
        put(img, "/usr/lib64/priv/libb.so.1", 0o755, &libb_v1);
    })
    .unwrap();
    fx.merge("app-misc/consumer-1.0", "0", |img| {
        put(img, "/usr/bin/consumer", 0o755, &consumer);
    })
    .unwrap();

    // Upgrade 1: BOTH `liba.so.1` and transitive `libb.so.1` MUST survive Step 10!
    fx.merge("dev-libs/priv-2.0", "0", |img| {
        put(img, "/usr/lib64/priv/liba.so.2", 0o755, &liba_v2);
    })
    .unwrap();
    assert!(fx.cfg.root.join("usr/lib64/priv/liba.so.1").is_file());
    assert!(
        fx.cfg.root.join("usr/lib64/priv/libb.so.1").is_file(),
        "transitive private-dir preserved libb.so.1 must NOT be pruned in Step 10"
    );
    let reg1 = PreservedLibRegistry::load(&fx.cfg.root, &fx.reg_path()).unwrap();
    assert_eq!(
        reg1.entries["dev-libs/priv:0"].paths,
        vec![
            "/usr/lib64/priv/liba.so.1".to_owned(),
            "/usr/lib64/priv/libb.so.1".to_owned(),
        ]
    );

    // Upgrade 2 (`prior_preserved_paths`): BOTH still survive!
    fx.merge("dev-libs/priv-3.0", "0", |img| {
        put(img, "/usr/lib64/priv/liba.so.3", 0o755, &liba_v3);
    })
    .unwrap();
    assert!(fx.cfg.root.join("usr/lib64/priv/liba.so.1").is_file());
    assert!(fx.cfg.root.join("usr/lib64/priv/libb.so.1").is_file());

    // Unmerging the consumer prunes BOTH private-dir preserved libraries cleanly.
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .unmerge("app-misc/consumer-1.0", "test")
        .unwrap();
    assert!(!fx.cfg.root.join("usr/lib64/priv/liba.so.1").exists());
    assert!(!fx.cfg.root.join("usr/lib64/priv/libb.so.1").exists());
}

// ---------------------------------------------------------------------------
// MERGE-3: Unowned directory symlink pointing to foreign/non-empty dir
// ---------------------------------------------------------------------------

#[test]
fn merge3_unowned_dir_symlink_unmerged_and_parent_cleaned_while_target_survives() {
    let fx = Fx::new("merge3");

    fx.merge("app-a/target-1.0", "0", |img| {
        put(img, "/usr/share/target/keep.txt", 0o644, b"keep-me");
    })
    .unwrap();
    fx.merge("app-b/linker-1.0", "0", |img| {
        fs::create_dir_all(img.join("usr/share/linker")).unwrap();
        symlink("../target", img.join("usr/share/linker/link")).unwrap();
    })
    .unwrap();

    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .unmerge("app-b/linker-1.0", "test")
        .unwrap();

    assert!(
        fs::symlink_metadata(fx.cfg.root.join("usr/share/linker/link")).is_err(),
        "unowned directory symlink must be unlinked even when target dir is foreign-owned/non-empty"
    );
    assert!(
        !fx.cfg.root.join("usr/share/linker").exists(),
        "empty parent dir of unlinked dir symlink must be pruned"
    );
    assert_eq!(
        fs::read(fx.cfg.root.join("usr/share/target/keep.txt")).unwrap(),
        b"keep-me"
    );
}

// ---------------------------------------------------------------------------
// MERGE-4: FEATURES=packdebug
// ---------------------------------------------------------------------------

#[test]
fn merge4_features_packdebug_preserves_tarball_and_ignores_collision() {
    let fx = Fx::new("merge4");
    let mut pcfg = PortageConfig {
        root: fx.cfg.root.clone(),
        config_root: fx.cfg.config_root.clone(),
        ..PortageConfig::default()
    };
    pcfg.features.insert("packdebug".into());
    pcfg.features.insert("collision-protect".into());
    pcfg.features.insert("preserve-libs".into());

    let mut cfg = MergeConfig::from_portage_config(&pcfg);
    cfg.tmpdir = fx.cfg.tmpdir.clone();
    assert!(
        cfg.features
            .uninstall_ignore
            .iter()
            .any(|p| p == "/usr/lib/debug/.tarball/*")
    );
    assert!(
        cfg.collision_ignore
            .iter()
            .any(|p| p == "/usr/lib/debug/.tarball/*")
    );

    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);
    let tarball_rel = "/usr/lib/debug/.tarball/app-misc/dbg/dbg-1.0-1-debug.tar.xz";
    let inp1 = fx.stage("app-misc/dbg-1.0", "0", "-", |img, _| {
        put(img, tarball_rel, 0o644, b"debug-tarball-v1");
        put(img, "/usr/bin/dbg", 0o755, b"bin");
    });
    eng.merge_staged(&inp1).unwrap();
    eng.unmerge("app-misc/dbg-1.0", "test").unwrap();

    // Tarball MUST survive unmerge while normal binary is removed.
    assert_eq!(
        fs::read(cfg.root.join(tarball_rel.trim_start_matches('/'))).unwrap(),
        b"debug-tarball-v1"
    );
    assert!(!cfg.root.join("usr/bin/dbg").exists());

    // Re-merging over the orphaned tarball under `collision-protect` MUST succeed.
    let inp2 = fx.stage("app-misc/dbg-1.0", "0", "-", |img, _| {
        put(img, tarball_rel, 0o644, b"debug-tarball-v2");
        put(img, "/usr/bin/dbg", 0o755, b"bin2");
    });
    eng.merge_staged(&inp2)
        .expect("packdebug tarball must not trigger collision-protect");
    assert_eq!(
        fs::read(cfg.root.join(tarball_rel.trim_start_matches('/'))).unwrap(),
        b"debug-tarball-v2"
    );
}

// ---------------------------------------------------------------------------
// MERGE-5: Shadowed SONAME library check
// ---------------------------------------------------------------------------

#[test]
fn merge5_shadowed_soname_lib_not_preserved_and_pruned_when_repointed() {
    let fx = Fx::new("merge5");
    put(&fx.cfg.root, "/etc/ld.so.conf", 0o644, b"/usr/lib64\n");

    let lib1 = build_elf64_le(Some("libsh.so.1"), &[], None);
    let lib2 = build_elf64_le(Some("libsh.so.2"), &[], None);
    let consumer = build_elf64_le(None, &["libsh.so.1"], None);

    // Part A: SONAME symlink repointed to an unowned external file BEFORE upgrade ->
    // `libsh.so.1.0` is shadowed and MUST NOT be preserved.
    fx.merge("dev-libs/sh-1.0", "0", |img| {
        put(img, "/usr/lib64/libsh.so.1.0", 0o755, &lib1);
        symlink("libsh.so.1.0", img.join("usr/lib64/libsh.so.1")).unwrap();
    })
    .unwrap();
    fx.merge("app-misc/usesh-1.0", "0", |img| {
        put(img, "/usr/bin/usesh", 0o755, &consumer);
    })
    .unwrap();
    put(&fx.cfg.root, "/usr/lib64/libsh.so.1.1", 0o755, &lib1);
    fs::remove_file(fx.cfg.root.join("usr/lib64/libsh.so.1")).unwrap();
    symlink("libsh.so.1.1", fx.cfg.root.join("usr/lib64/libsh.so.1")).unwrap();

    let res = fx
        .merge("dev-libs/sh-2.0", "0", |img| {
            put(img, "/usr/lib64/libsh.so.2.0", 0o755, &lib2);
        })
        .unwrap();
    assert!(
        res.preserved_libs.is_empty(),
        "shadowed libsh.so.1.0 must not be preserved: {:?}",
        res.preserved_libs
    );
    assert!(!fx.cfg.root.join("usr/lib64/libsh.so.1.0").exists());

    // Part B: Library preserved first, THEN SONAME symlink repointed ->
    // `find_unused_preserved_libs` and Step 10 prune MUST remove it!
    let libb1 = build_elf64_le(Some("libshb.so.1"), &[], None);
    let libb2 = build_elf64_le(Some("libshb.so.2"), &[], None);
    let consb = build_elf64_le(None, &["libshb.so.1"], None);
    fx.merge("dev-libs/shb-1.0", "0", |img| {
        put(img, "/usr/lib64/libshb.so.1.0", 0o755, &libb1);
        symlink("libshb.so.1.0", img.join("usr/lib64/libshb.so.1")).unwrap();
    })
    .unwrap();
    fx.merge("app-misc/useshb-1.0", "0", |img| {
        put(img, "/usr/bin/useshb", 0o755, &consb);
    })
    .unwrap();
    fx.merge("dev-libs/shb-2.0", "0", |img| {
        put(img, "/usr/lib64/libshb.so.2.0", 0o755, &libb2);
    })
    .unwrap();
    assert!(fx.cfg.root.join("usr/lib64/libshb.so.1.0").is_file());

    // Repoint SONAME symlink to external `libshb.so.1.1`.
    put(&fx.cfg.root, "/usr/lib64/libshb.so.1.1", 0o755, &libb1);
    fs::remove_file(fx.cfg.root.join("usr/lib64/libshb.so.1")).unwrap();
    symlink("libshb.so.1.1", fx.cfg.root.join("usr/lib64/libshb.so.1")).unwrap();

    let lmap = LinkageMap::from_vdb(&fx.cfg.vdb_dir).unwrap();
    let reg = PreservedLibRegistry::load(&fx.cfg.root, &fx.reg_path()).unwrap();
    let unused = lmap.find_unused_preserved_libs_in_eroot(&reg, &fx.cfg.root, &fx.cfg.eroot, &[]);
    assert!(
        unused
            .get("dev-libs/shb-2.0")
            .is_some_and(|v| v.contains(&"/usr/lib64/libshb.so.1.0".to_owned())),
        "shadowed preserved lib must be marked unused: {unused:?}"
    );

    // Next transaction prunes it cleanly.
    fx.merge("app-misc/trigger-1.0", "0", |img| {
        put(img, "/usr/share/doc/trig", 0o644, b"ok");
    })
    .unwrap();
    assert!(!fx.cfg.root.join("usr/lib64/libshb.so.1.0").exists());
}

// ---------------------------------------------------------------------------
// MERGE-6: FEATURES=-preserve-libs still prunes already-tracked unused libs
// ---------------------------------------------------------------------------

#[test]
fn merge6_negative_preserve_libs_still_prunes_existing_unused_preserved_libs() {
    let mut fx = Fx::new("merge6");
    put(&fx.cfg.root, "/etc/ld.so.conf", 0o644, b"/usr/lib64\n");

    let lib1 = build_elf64_le(Some("libold.so.1"), &[], None);
    let lib2 = build_elf64_le(Some("libold.so.2"), &[], None);
    let cons_old = build_elf64_le(None, &["libold.so.1"], None);
    let cons_new = build_elf64_le(None, &["libold.so.2"], None);

    fx.merge("dev-libs/old-1.0", "0", |img| {
        put(img, "/usr/lib64/libold.so.1", 0o755, &lib1);
    })
    .unwrap();
    fx.merge("app-misc/c1-1.0", "0", |img| {
        put(img, "/usr/bin/c1", 0o755, &cons_old);
    })
    .unwrap();
    fx.merge("dev-libs/old-2.0", "0", |img| {
        put(img, "/usr/lib64/libold.so.2", 0o755, &lib2);
    })
    .unwrap();
    assert!(fx.cfg.root.join("usr/lib64/libold.so.1").is_file());

    // Disable `preserve-libs` and upgrade sole consumer -> Step 10 MUST prune `libold.so.1`!
    fx.cfg.features.preserve_libs = false;
    fx.merge("app-misc/c1-2.0", "0", |img| {
        put(img, "/usr/bin/c1", 0o755, &cons_new);
    })
    .unwrap();
    assert!(
        !fx.cfg.root.join("usr/lib64/libold.so.1").exists(),
        "Step 10 must prune unused preserved lib even under FEATURES=-preserve-libs"
    );
    assert!(
        PreservedLibRegistry::load(&fx.cfg.root, &fx.reg_path())
            .unwrap()
            .entries
            .is_empty()
    );

    // Repeat for standalone `unmerge` with `FEATURES=-preserve-libs`.
    fx.cfg.features.preserve_libs = true;
    let lib3 = build_elf64_le(Some("libold.so.3"), &[], None);
    fx.merge("dev-libs/old-3.0", "0", |img| {
        put(img, "/usr/lib64/libold.so.3", 0o755, &lib3);
    })
    .unwrap();
    assert!(fx.cfg.root.join("usr/lib64/libold.so.2").is_file());

    fx.cfg.features.preserve_libs = false;
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .unmerge("app-misc/c1-2.0", "test")
        .unwrap();
    assert!(
        !fx.cfg.root.join("usr/lib64/libold.so.2").exists(),
        "unmerge must prune unused preserved lib even under FEATURES=-preserve-libs"
    );
}

// ---------------------------------------------------------------------------
// MERGE-8: has_bashrc_for cross-repo profile parents, recursive dirs, repo atoms
// ---------------------------------------------------------------------------

#[test]
fn merge8_has_bashrc_for_cross_repo_profile_parent_recursive_and_repo_scoped_atom() {
    let fx = Fx::new("merge8");
    let cfg_root = fx.dir.join("cfg");
    let gentoo_repo = fx.dir.join("repos/gentoo");
    let my_repo = fx.dir.join("repos/myrepo");

    fs::create_dir_all(gentoo_repo.join("profiles/default")).unwrap();
    fs::create_dir_all(gentoo_repo.join("metadata")).unwrap();
    fs::write(gentoo_repo.join("profiles/repo_name"), "gentoo\n").unwrap();
    fs::write(
        gentoo_repo.join("metadata/layout.conf"),
        "masters =\nprofile-formats = portage-2\n",
    )
    .unwrap();

    fs::create_dir_all(my_repo.join("profiles/base/package.bashrc/nested")).unwrap();
    fs::create_dir_all(my_repo.join("metadata")).unwrap();
    fs::write(my_repo.join("profiles/repo_name"), "myrepo\n").unwrap();
    fs::write(
        my_repo.join("metadata/layout.conf"),
        "masters = gentoo\nprofile-formats = portage-2 profile-bashrcs\n",
    )
    .unwrap();
    fs::write(
        my_repo.join("profiles/base/package.bashrc/nested/10-hook"),
        "app-misc/target::myrepo myhook.sh\n",
    )
    .unwrap();
    // Cross-repo `repo:path` parent in active profile.
    fs::write(gentoo_repo.join("profiles/default/parent"), "myrepo:base\n").unwrap();

    fs::create_dir_all(cfg_root.join("etc/portage/repos.conf")).unwrap();
    fs::write(
        cfg_root.join("etc/portage/repos.conf/repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n\
             [gentoo]\nlocation = {}\n\n\
             [myrepo]\nlocation = {}\n",
            gentoo_repo.display(),
            my_repo.display(),
        ),
    )
    .unwrap();
    symlink(
        gentoo_repo.join("profiles/default"),
        cfg_root.join("etc/portage/make.profile"),
    )
    .unwrap();

    let pcfg = PortageConfig::load(&LoadOptions {
        config_root: cfg_root,
        root: fx.cfg.root.clone(),
        ..LoadOptions::default()
    })
    .unwrap();
    let mut mcfg = MergeConfig::from_portage_config(&pcfg);
    mcfg.tmpdir = fx.cfg.tmpdir.clone();

    assert!(mcfg.has_bashrc_for("app-misc/target-1.0", "0", Some("myrepo")));
    assert!(!mcfg.has_bashrc_for("app-misc/target-1.0", "0", Some("gentoo")));
    assert!(!mcfg.has_bashrc_for("app-misc/target-1.0", "0", None));
    assert!(!mcfg.has_bashrc_for("app-misc/other-1.0", "0", Some("myrepo")));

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

    let hook_match = RecHook(Mutex::new(Vec::new()));
    let inp_match = fx.stage("app-misc/target-1.0", "0", "-", |img, binfo| {
        fs::write(binfo.join("repository"), "myrepo\n").unwrap();
        put(img, "/usr/bin/target", 0o755, b"ok");
    });
    MergeEngine::new(&mcfg, &hook_match)
        .merge_staged(&inp_match)
        .unwrap();
    assert!(hook_match.0.lock().unwrap().contains(&PhaseKind::Preinst));
    assert!(hook_match.0.lock().unwrap().contains(&PhaseKind::Postinst));

    let hook_miss = RecHook(Mutex::new(Vec::new()));
    let inp_miss = fx.stage("app-misc/target-2.0", "0", "-", |img, binfo| {
        fs::write(binfo.join("repository"), "gentoo\n").unwrap();
        put(img, "/usr/bin/target", 0o755, b"ok2");
    });
    MergeEngine::new(&mcfg, &hook_miss)
        .merge_staged(&inp_miss)
        .unwrap();
    // Preinst/Postinst for `target-2.0::gentoo` must NOT run (only `target-1.0::myrepo`'s Prerm/Postrm ran!).
    assert!(!hook_miss.0.lock().unwrap().contains(&PhaseKind::Preinst));
    assert!(!hook_miss.0.lock().unwrap().contains(&PhaseKind::Postinst));
    assert!(hook_miss.0.lock().unwrap().contains(&PhaseKind::Prerm));
}

// ---------------------------------------------------------------------------
// MERGE-9: Regular file over owned dir -> `.backup.0000`; symlink over dir banned
// ---------------------------------------------------------------------------

#[test]
fn merge9_regular_file_over_owned_dir_routes_to_backup_while_symlink_still_blocked() {
    let mut fx = Fx::new("merge9");

    // Test under BOTH `protect-owned` and `collision-protect`.
    for (idx, coll_prot) in [(1, false), (2, true)] {
        fx.cfg.features.collision_protect = coll_prot;
        let cpv1 = format!("app-misc/d2f{idx}-1.0");
        let cpv2 = format!("app-misc/d2f{idx}-2.0");
        let item_rel = format!("/usr/share/item{idx}");

        fx.merge(&cpv1, "0", |img| {
            put(img, &format!("{item_rel}/keep.txt"), 0o644, b"inside");
        })
        .unwrap();
        let res = fx
            .merge(&cpv2, "0", |img| {
                put(img, &item_rel, 0o644, b"now-a-regular-file");
            })
            .expect("regular file replacing owned dir outside CONFIG_PROTECT must route to .backup.0000");

        assert!(fx.cfg.root.join(item_rel.trim_start_matches('/')).is_dir());
        assert_eq!(
            fs::read(
                fx.cfg
                    .root
                    .join(format!("{}.backup.0000", item_rel.trim_start_matches('/')))
            )
            .unwrap(),
            b"now-a-regular-file"
        );
        assert!(
            res.notices.iter().any(|n| n.contains(".backup.0000")),
            "expected .backup.0000 notice, got {:?}",
            res.notices
        );
    }

    // Symlink over directory remains strictly banned even under `CollisionPolicy::None`.
    fx.cfg.features.collision_protect = false;
    fx.cfg.features.protect_owned = false;
    let err = fx
        .merge("app-misc/d2f1-3.0", "0", |img| {
            fs::create_dir_all(img.join("usr/share")).unwrap();
            symlink("/usr/share/other", img.join("usr/share/item1")).unwrap();
        })
        .unwrap_err();
    assert!(matches!(err, MergeError::Collision { .. }), "got {err:?}");
}

// ---------------------------------------------------------------------------
// MERGE-10: lz4 / lzip / lzop magic detection & GPKG probe
// ---------------------------------------------------------------------------

#[test]
fn merge10_detect_unsupported_gpkg_compression_lz4_lzip_lzop() {
    let fx = Fx::new("merge10");

    assert_eq!(
        probe_compression(&[0x04, 0x22, 0x4d, 0x18, 0x60]),
        Compression::Lz4
    );
    assert_eq!(
        probe_compression(&[0x02, 0x21, 0x4c, 0x18, 0x00]),
        Compression::Lz4
    );
    assert_eq!(probe_compression(b"LZIP\x01\x0c"), Compression::Lzip);
    assert_eq!(
        probe_compression(b"\x89LZO\x00\x0d\x0a\x1a\x0a\x10"),
        Compression::Lzop
    );

    for (comp, want) in [
        (Compression::Lz4, "lz4"),
        (Compression::Lzip, "lzip"),
        (Compression::Lzop, "lzop"),
    ] {
        let err = decompress_reader(comp, Box::new(&b""[..])).err().unwrap();
        assert!(
            matches!(err, MergeError::UnsupportedCompression(ref s) if s == want),
            "expected UnsupportedCompression({want}), got {err:?}"
        );
    }

    for (ext, magic, want) in [
        (
            "lz4",
            &b"\x04\x22\x4d\x18\x64\x40\xa7\x00\x00\x00\x00"[..],
            "lz4",
        ),
        ("lz", &b"LZIP\x01\x0c\x00\x00\x00\x00"[..], "lzip"),
        ("lzo", &b"\x89LZO\x00\x0d\x0a\x1a\x0a\x10\x40"[..], "lzop"),
    ] {
        let pkg = fx.dir.join(format!("demo-{ext}.gpkg.tar"));
        build_synthetic_gpkg(&pkg, &format!("image.tar.{ext}"), magic);

        assert_eq!(
            detect_unsupported_gpkg_compression(&pkg).unwrap(),
            Some(want)
        );
        let mut f = File::open(&pkg).unwrap();
        assert_eq!(
            detect_unsupported_gpkg_compression_file(&mut f, &pkg).unwrap(),
            Some(want)
        );
        assert_eq!(f.stream_position().unwrap(), 0, "probe must rewind fd to 0");

        let work = fx.dir.join(format!("work-{ext}"));
        let err = extract_binpkg(&pkg, &work).unwrap_err();
        assert!(
            matches!(err, MergeError::UnsupportedCompression(ref s) if s == want),
            "extract_binpkg must return UnsupportedCompression({want}), got {err:?}"
        );
    }

    // Native uncompressed/zstd GPKG returns Ok(None).
    let zstd_pkg = fx.dir.join("demo-zst.gpkg.tar");
    build_synthetic_gpkg(&zstd_pkg, "image.tar.zst", &[0x28, 0xb5, 0x2f, 0xfd, 0x00]);
    assert_eq!(
        detect_unsupported_gpkg_compression(&zstd_pkg).unwrap(),
        None
    );
}

// ---------------------------------------------------------------------------
// MERGE-11: find_cfg_updates_in_root avoids host fs::canonicalize(eroot)
// ---------------------------------------------------------------------------

#[test]
fn merge11_find_cfg_updates_in_root_confines_eroot_symlinks_without_host_canonicalize() {
    let fx = Fx::new("merge11");
    let root = fx.dir.join("jail-root");
    fs::create_dir_all(root.join("opt")).unwrap();
    fs::create_dir_all(root.join("real/pfx/etc")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();

    // Absolute symlink INSIDE `root`: `<root>/opt/pfx -> /real/pfx`.
    // Host `/real/pfx` does not exist, so host `fs::canonicalize(eroot)` fails
    // and previously reset `eprefix = ""`, scanning `<root>/etc` instead!
    symlink("/real/pfx", root.join("opt/pfx")).unwrap();
    put(&root, "/real/pfx/etc/._cfg0000_pfx.conf", 0o644, b"pfx");
    put(&root, "/etc/._cfg0000_wrong.conf", 0o644, b"wrong");

    let updates = find_cfg_updates_in_root(&root, &root.join("opt/pfx"), &["/etc".into()], &[]);
    assert_eq!(
        updates,
        vec![
            root.join("real/pfx/etc/._cfg0000_pfx.conf")
                .to_string_lossy()
                .into_owned()
        ]
    );
}

// ---------------------------------------------------------------------------
// MERGE-12 + SEC-9: mtimedb cross-root host-only BDEPEND & bounded O_NONBLOCK read
// ---------------------------------------------------------------------------

#[test]
fn merge12_and_sec9_mtimedb_host_bdepend_only_resume_and_bounded_nonblock_reads() {
    let fx = Fx::new("merge12-sec9");
    let eroot = fx.dir.join("cross-eroot");
    let path = MtimeDb::path_for(&eroot);
    fs::create_dir_all(path.parent().unwrap()).unwrap();

    // MERGE-12: Only host `"/"` BDEPEND entry remains in cross-root `resume`.
    let payload = serde_json::json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["@world"],
            "mergelist": [
                ["ebuild", "/", "dev-build/cmake-3.31.0", "merge"]
            ],
            "myopts": { "--update": true }
        }
    });
    fs::write(&path, serde_json::to_string_pretty(&payload).unwrap()).unwrap();

    let db = MtimeDb::load(&eroot).unwrap();
    assert!(
        db.resume.is_some(),
        "cross-root resume list with only host '/' BDEPEND entries must be preserved"
    );
    assert_eq!(
        db.resume_installed_entries(),
        vec![[
            "ebuild".to_owned(),
            "/".to_owned(),
            "dev-build/cmake-3.31.0".to_owned(),
            "merge".to_owned()
        ]]
    );
    db.save(&eroot).unwrap();
    assert_eq!(MtimeDb::load(&eroot).unwrap(), db);

    // SEC-9a: FIFO at `mtimedb` path MUST fail immediately without blocking.
    let eroot_fifo = fx.dir.join("fifo-eroot");
    let fifo_path = MtimeDb::path_for(&eroot_fifo);
    fs::create_dir_all(fifo_path.parent().unwrap()).unwrap();
    let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    #[allow(unsafe_code)]
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0);
    assert!(MtimeDb::load(&eroot_fifo).is_err());

    // SEC-9b: 40 MiB sparse `mtimedb` MUST be rejected without reading 40 MiB.
    let eroot_big = fx.dir.join("big-eroot");
    let big_path = MtimeDb::path_for(&eroot_big);
    fs::create_dir_all(big_path.parent().unwrap()).unwrap();
    let mut f = File::create(&big_path).unwrap();
    f.seek(SeekFrom::Start(40 * 1024 * 1024)).unwrap();
    f.write_all(b"}").unwrap();
    drop(f);
    assert!(MtimeDb::load(&eroot_big).is_err());
}

// ---------------------------------------------------------------------------
// SEC-4: mask.rs apply_sfperms & apply_install_mask never follow symlinks
// ---------------------------------------------------------------------------

#[test]
fn sec4_mask_and_sfperms_never_follow_symlinks() {
    let fx = Fx::new("sec4-mask");
    let victim_file = fx.dir.join("victim-sgid");
    fs::write(&victim_file, b"host-binary").unwrap();
    fs::set_permissions(&victim_file, Permissions::from_mode(0o2755)).unwrap();

    let victim_dir = fx.dir.join("victim-ro-dir");
    fs::create_dir_all(&victim_dir).unwrap();
    fs::write(victim_dir.join("keep"), b"secret").unwrap();
    fs::set_permissions(&victim_dir, Permissions::from_mode(0o500)).unwrap();

    let img = fx.dir.join("image");
    put(&img, "/usr/bin/real-sgid", 0o2755, b"pkg-bin");
    put(&img, "/usr/share/doc/pkg/README", 0o644, b"doc");
    symlink(&victim_file, img.join("usr/bin/link-sgid")).unwrap();
    symlink(&victim_dir, img.join("usr/share/doc/link-dir")).unwrap();

    apply_sfperms(&img).unwrap();
    assert_eq!(
        fs::symlink_metadata(img.join("usr/bin/real-sgid"))
            .unwrap()
            .mode()
            & 0o7777,
        0o2751,
        "real SGID file must have o+r stripped"
    );
    assert_eq!(
        fs::symlink_metadata(&victim_file).unwrap().mode() & 0o7777,
        0o2755,
        "apply_sfperms must NEVER follow symlinks to chmod external target"
    );

    apply_install_mask(&img, "", &["/usr/share/doc".into()]).unwrap();
    assert!(!img.join("usr/share/doc").exists());
    assert_eq!(
        fs::symlink_metadata(&victim_dir).unwrap().mode() & 0o777,
        0o500,
        "apply_install_mask must NEVER widen or delete external symlinked dir"
    );
    fs::set_permissions(&victim_dir, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::read(victim_dir.join("keep")).unwrap(), b"secret");
}

// ---------------------------------------------------------------------------
// SEC-5: ROOT != / symlink escapes on var/db/pkg, counter, mtimedb, confmem, plib
// ---------------------------------------------------------------------------

#[test]
fn sec5_root_confinement_blocks_symlink_escapes_on_state_paths() {
    let fx = Fx::new("sec5");
    let outside = fx.dir.join("host-outside");
    fs::create_dir_all(&outside).unwrap();
    let victim = outside.join("victim");
    fs::write(&victim, b"untouched").unwrap();

    // 1. Intermediate absolute symlink `<eroot>/var -> /escaped` stays confined
    //    inside `<eroot>/escaped/...` (NEVER touches host `/escaped`).
    let eroot_rel = fx.dir.join("eroot-confined");
    fs::create_dir_all(eroot_rel.join("escaped")).unwrap();
    symlink("/escaped", eroot_rel.join("var")).unwrap();
    let c = next_counter(&eroot_rel, &eroot_rel.join("var/db/pkg")).unwrap();
    assert_eq!(c, 1);
    assert!(eroot_rel.join("escaped/cache/edb/counter").is_file());
    let db = MtimeDb::default();
    db.save(&eroot_rel).unwrap();
    assert!(eroot_rel.join("escaped/cache/edb/mtimedb").is_file());

    // 2. Symlink leaf on `var/cache/edb/counter` fails closed with PermissionDenied.
    let eroot_cnt = fx.dir.join("eroot-sym-counter");
    fs::create_dir_all(eroot_cnt.join("var/cache/edb")).unwrap();
    symlink(&victim, eroot_cnt.join("var/cache/edb/counter")).unwrap();
    let err = next_counter(&eroot_cnt, &eroot_cnt.join("var/db/pkg")).unwrap_err();
    assert!(
        matches!(err, MergeError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied)
    );
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");

    // 3. Symlink leaf on `var/cache/edb/mtimedb` fails closed on both load & save.
    let eroot_mt = fx.dir.join("eroot-sym-mtimedb");
    fs::create_dir_all(eroot_mt.join("var/cache/edb")).unwrap();
    symlink(&victim, eroot_mt.join("var/cache/edb/mtimedb")).unwrap();
    assert!(MtimeDb::load(&eroot_mt).is_err());
    assert!(MtimeDb::default().save(&eroot_mt).is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");

    // 4. Symlink leaf on `var/lib/portage/preserved_libs_registry` fails closed.
    let eroot_plib = fx.dir.join("eroot-sym-plib");
    fs::create_dir_all(eroot_plib.join("var/lib/portage")).unwrap();
    symlink(
        &victim,
        eroot_plib.join("var/lib/portage/preserved_libs_registry"),
    )
    .unwrap();
    assert!(read_preserved_libs_summary_in_root(&eroot_plib, &eroot_plib).is_err());

    // 5. Symlink leaf on `var/db/pkg` blocks merge transaction cleanly.
    let fx_vdb = Fx::new("sec5-vdb");
    fs::create_dir_all(fx_vdb.cfg.root.join("var/db")).unwrap();
    symlink(&outside, fx_vdb.cfg.root.join("var/db/pkg")).unwrap();
    let err = fx_vdb
        .merge("app-misc/escape-1.0", "0", |img| {
            put(img, "/usr/bin/a", 0o755, b"x");
        })
        .unwrap_err();
    assert!(
        matches!(err, MergeError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied),
        "expected PermissionDenied on symlink var/db/pkg, got {err:?}"
    );
    assert!(!outside.join("app-misc").exists());

    // 6. Symlink leaf on `var/lib/portage/config` (confmem) blocks merge transaction cleanly.
    let fx_cm = Fx::new("sec5-cm");
    fs::create_dir_all(fx_cm.cfg.root.join("var/lib/portage")).unwrap();
    symlink(&victim, fx_cm.cfg.root.join("var/lib/portage/config")).unwrap();
    let err = fx_cm
        .merge("app-misc/escape-cm-1.0", "0", |img| {
            put(img, "/usr/bin/a", 0o755, b"x");
        })
        .unwrap_err();
    assert!(
        matches!(err, MergeError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied),
        "expected PermissionDenied on symlink confmem, got {err:?}"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
}
