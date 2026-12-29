//! Comprehensive regression tests for Wave 1 `mortis-merge` security,
//! atomicity, and Portage parity hardening (`M-01`..`M-07`, `M-09`..`M-12`,
//! `M-16`, `M-17`, `S-05`, `S-12`, `X-01`).

use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{Cursor, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression as GzLevel;
use flate2::write::GzEncoder;
use md5::{Digest as _, Md5};
use mortis_merge::archive::{Compression, decompress_reader};
use mortis_merge::collision::{CollisionPolicy, check_collisions};
use mortis_merge::elf::{LinkageMap, NeededEntry, PreservedLibRegistry};
use mortis_merge::finalize::{
    find_cfg_updates_in_root, read_preserved_libs_summary_in_root, update_world_locked,
    update_world_locked_in_root,
};
use mortis_merge::fs_ops::{compute_md5, install_image_tree, unmerge_contents_diff};
use mortis_merge::mask::apply_install_mask;
use mortis_merge::mtimedb::{MtimeDb, ResumeEntry, ResumeList, ResumePkgType};
use mortis_merge::protect::{
    ConfMem, ConfigProtect, ProtectDecision, decide_protect, new_protect_filename,
};
use mortis_merge::vdb_write::{ContentsEntry, parse_contents};
use mortis_merge::{
    BinpkgMergeInput, LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeFeatures,
    NoopLifecycleHook, PhaseKind, PhaseRequest, StagedMergeInput, commit_prepared_binpkg,
    prepare_binpkg, prepare_binpkg_from_file,
};
use mortis_store::digest::HashAlgo;

// ---------------------------------------------------------------------------
// Shared compact test helpers (Rule of Two)
// ---------------------------------------------------------------------------

struct Fx {
    dir: PathBuf,
    cfg: MergeConfig,
}

impl Fx {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-audit-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("root");
        let tmpdir = dir.join("tmp");
        fs::create_dir_all(root.join("var/db/pkg")).unwrap();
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
        phases: &str,
        setup: impl FnOnce(&Path, &Path),
    ) -> StagedMergeInput {
        static STAGE_N: AtomicU64 = AtomicU64::new(0);
        let n = STAGE_N.fetch_add(1, Ordering::Relaxed);
        let build_dir = self.dir.join(format!("stage-{n}"));
        let image_dir = build_dir.join("image");
        let build_info_dir = build_dir.join("build-info");
        fs::create_dir_all(&image_dir).unwrap();
        fs::create_dir_all(&build_info_dir).unwrap();
        let (cat, pf) = cpv.split_once('/').unwrap();
        fs::write(build_info_dir.join("CATEGORY"), format!("{cat}\n")).unwrap();
        fs::write(build_info_dir.join("PF"), format!("{pf}\n")).unwrap();
        fs::write(build_info_dir.join("SLOT"), format!("{slot}\n")).unwrap();
        fs::write(build_info_dir.join("EAPI"), "8\n").unwrap();
        fs::write(build_info_dir.join("DEFINED_PHASES"), format!("{phases}\n")).unwrap();
        setup(&image_dir, &build_info_dir);
        StagedMergeInput {
            cpv: cpv.to_owned(),
            slot: slot.to_owned(),
            ebuild_path: None,
            build_dir,
            image_dir,
            build_info_dir,
            defined_phases: phases
                .split_whitespace()
                .filter(|s| *s != "-")
                .map(str::to_owned)
                .collect(),
        }
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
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

fn hex_md5(data: &[u8]) -> String {
    Md5::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn build_elf64_le(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    let mut dynstr = vec![0u8];
    let mut add_str = |s: &str| -> u64 {
        let off = dynstr.len() as u64;
        dynstr.extend_from_slice(s.as_bytes());
        dynstr.push(0);
        off
    };
    let mut dyns: Vec<(u64, u64)> = Vec::new();
    if let Some(sn) = soname {
        dyns.push((14, add_str(sn))); // DT_SONAME
    }
    for req in needed {
        dyns.push((1, add_str(req))); // DT_NEEDED
    }
    let dyn_off = 64u64 + 2 * 56u64;
    let dyn_len = ((dyns.len() + 3) * 16) as u64;
    let str_off = dyn_off + dyn_len;
    dyns.push((5, str_off)); // DT_STRTAB
    dyns.push((10, dynstr.len() as u64)); // DT_STRSZ
    dyns.push((0, 0)); // DT_NULL

    let mut out = vec![0u8; str_off as usize + dynstr.len()];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // 64-bit
    out[5] = 1; // LE
    out[6] = 1;
    out[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    // PT_LOAD covering entire file at vaddr == file offset
    let write_phdr = |buf: &mut [u8], off: usize, p_type: u32, p_off: u64, p_sz: u64| {
        buf[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&5u32.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&p_off.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&p_off.to_le_bytes());
        buf[off + 24..off + 32].copy_from_slice(&p_off.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&p_sz.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&p_sz.to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    let total_len = out.len() as u64;
    write_phdr(&mut out, 64, 1, 0, total_len);
    write_phdr(&mut out, 64 + 56, 2, dyn_off, dyn_len);

    for (i, (tag, val)) in dyns.into_iter().enumerate() {
        let pos = dyn_off as usize + i * 16;
        out[pos..pos + 8].copy_from_slice(&tag.to_le_bytes());
        out[pos + 8..pos + 16].copy_from_slice(&val.to_le_bytes());
    }
    out[str_off as usize..].copy_from_slice(&dynstr);
    out
}

struct GpkgFile<'a> {
    rel: &'a str,
    mode: u32,
    uname: &'a str,
    gname: &'a str,
    gid: u32,
    data: &'a [u8],
    pax: &'a [(&'a str, &'a [u8])],
}

fn push_tar_entry(tar: &mut Vec<u8>, name: &str, f: &GpkgFile<'_>) {
    if !f.pax.is_empty() {
        let mut body = Vec::new();
        for &(k, v) in f.pax {
            let mut tail = Vec::new();
            tail.extend_from_slice(k.as_bytes());
            tail.push(b'=');
            tail.extend_from_slice(v);
            tail.push(b'\n');
            let mut len = tail.len() + 2;
            while format!("{len} ").len() + tail.len() != len {
                len = format!("{len} ").len() + tail.len();
            }
            body.extend_from_slice(format!("{len} ").as_bytes());
            body.extend_from_slice(&tail);
        }
        let mut ph = [0u8; 512];
        ph[..6].copy_from_slice(b"PaxH/0");
        ph[100..108].copy_from_slice(b"0000644\0");
        ph[108..116].copy_from_slice(b"0000000\0");
        ph[116..124].copy_from_slice(b"0000000\0");
        ph[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
        ph[136..148].copy_from_slice(b"00000000000\0");
        ph[148..156].fill(b' ');
        ph[156] = b'x';
        ph[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = ph.iter().map(|&b| u32::from(b)).sum();
        ph[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        tar.extend_from_slice(&ph);
        tar.extend_from_slice(&body);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(format!("{:07o}\0", f.mode).as_bytes());
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(format!("{:07o}\0", f.gid).as_bytes());
    h[124..136].copy_from_slice(format!("{:011o}\0", f.data.len()).as_bytes());
    h[136..148].copy_from_slice(b"14700000000\0");
    h[148..156].fill(b' ');
    h[156] = b'0';
    h[257..265].copy_from_slice(b"ustar\x0000");
    h[265..265 + f.uname.len()].copy_from_slice(f.uname.as_bytes());
    h[297..297 + f.gname.len()].copy_from_slice(f.gname.as_bytes());
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    tar.extend_from_slice(&h);
    tar.extend_from_slice(f.data);
    tar.resize(tar.len().next_multiple_of(512), 0);
}

fn push_plain_tar_entry(tar: &mut Vec<u8>, name: &str, data: &[u8]) {
    push_tar_entry(
        tar,
        name,
        &GpkgFile {
            rel: name,
            mode: 0o644,
            uname: "root",
            gname: "root",
            gid: 0,
            data,
            pax: &[],
        },
    );
}

fn build_gpkg(
    dest: &Path,
    cpv: &str,
    phases: &str,
    extra_meta: &[(&str, &[u8])],
    files: &[GpkgFile<'_>],
) -> BinpkgMergeInput {
    let (cat, pf) = cpv.split_once('/').unwrap();
    let mut meta_tar = Vec::new();
    for (k, v) in [
        ("CATEGORY", format!("{cat}\n").into_bytes()),
        ("PF", format!("{pf}\n").into_bytes()),
        ("SLOT", b"0\n".to_vec()),
        ("EAPI", b"8\n".to_vec()),
        ("DEFINED_PHASES", format!("{phases}\n").into_bytes()),
    ] {
        push_plain_tar_entry(&mut meta_tar, &format!("metadata/{k}"), &v);
    }
    for &(k, v) in extra_meta {
        push_plain_tar_entry(&mut meta_tar, &format!("metadata/{k}"), v);
    }
    meta_tar.extend_from_slice(&[0u8; 1024]);

    let mut img_tar = Vec::new();
    for f in files {
        let p = format!("image/{}", f.rel.trim_start_matches('/'));
        push_tar_entry(&mut img_tar, &p, f);
    }
    img_tar.extend_from_slice(&[0u8; 1024]);

    let gz = |raw: &[u8]| {
        let mut enc = GzEncoder::new(Vec::new(), GzLevel::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    };
    let meta_gz = gz(&meta_tar);
    let img_gz = gz(&img_tar);
    let gpkg1 = b"";
    let line = |name: &str, bytes: &[u8]| {
        format!(
            "DATA {name} {} BLAKE2B {} SHA512 {}\n",
            bytes.len(),
            HashAlgo::Blake2b.hex_digest(bytes),
            HashAlgo::Sha512.hex_digest(bytes),
        )
    };
    let manifest = format!(
        "{}{}{}",
        line("gpkg-1", gpkg1),
        line("metadata.tar.gz", &meta_gz),
        line("image.tar.gz", &img_gz),
    );
    let mut outer = Vec::new();
    for (name, bytes) in [
        ("gpkg-1", gpkg1.as_slice()),
        ("metadata.tar.gz", meta_gz.as_slice()),
        ("image.tar.gz", img_gz.as_slice()),
        ("Manifest", manifest.as_bytes()),
    ] {
        push_plain_tar_entry(&mut outer, &format!("{pf}/{name}"), bytes);
    }
    outer.extend_from_slice(&[0u8; 1024]);
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(dest, &outer).unwrap();

    BinpkgMergeInput {
        cpv: cpv.to_owned(),
        slot: "0".to_owned(),
        pkg_path: dest.to_path_buf(),
        build_id: Some(1),
        repo: Some("test".to_owned()),
        defined_phases: phases
            .split_whitespace()
            .filter(|s| *s != "-")
            .map(str::to_owned)
            .collect(),
    }
}

fn plant_40_hop_escape(base: &Path, outside_dir: &Path) {
    fs::create_dir_all(base.join("real_dir")).unwrap();
    for i in 0..40 {
        let target = if i == 39 {
            "real_dir".to_owned()
        } else {
            format!("d{}", i + 1)
        };
        symlink(&target, base.join(format!("d{i}"))).unwrap();
    }
    symlink(outside_dir, base.join("real_dir/escape")).unwrap();
}

struct RecordingCbHook<F: Fn(&PhaseRequest) -> Result<(), MergeError> + Send + Sync> {
    phases: Mutex<Vec<PhaseKind>>,
    cb: F,
}

impl<F: Fn(&PhaseRequest) -> Result<(), MergeError> + Send + Sync> RecordingCbHook<F> {
    fn new(cb: F) -> Self {
        Self {
            phases: Mutex::new(Vec::new()),
            cb,
        }
    }
    fn recorded(&self) -> Vec<PhaseKind> {
        self.phases.lock().unwrap().clone()
    }
}

impl<F: Fn(&PhaseRequest) -> Result<(), MergeError> + Send + Sync> LifecycleHook
    for RecordingCbHook<F>
{
    fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
        self.phases.lock().unwrap().push(req.phase);
        (self.cb)(req)?;
        Ok(Vec::new())
    }
    fn finalize_env(&self, _root: &Path) -> Result<Vec<String>, MergeError> {
        Ok(Vec::new())
    }
}

// ---------------------------------------------------------------------------
// M-01 [Critical]: 40-hop symlink fallthrough jail escape (install & unmerge)
// ---------------------------------------------------------------------------

#[test]
fn m01_40_hop_symlink_escape_fails_closed_with_eloop_on_install_and_unmerge() {
    let fx = Fx::new("m01");
    let outside = fx.dir.join("outside_host");
    fs::create_dir_all(&outside).unwrap();
    let victim = outside.join("pwn");
    fs::write(&victim, b"host-secret").unwrap();
    let victim_mtime = fs::symlink_metadata(&victim).unwrap().mtime();
    let victim_md5 = compute_md5(&victim).unwrap();

    plant_40_hop_escape(&fx.cfg.root, &outside);

    // 1. Direct `install_image_tree` MUST fail closed with ELOOP and never touch host file.
    let img = fx.dir.join("img");
    put(&img, "/d0/escape/pwn", 0o644, b"ATTACKER");
    let protect = ConfigProtect::new(&fx.cfg.root, &[], &[]);
    let mut confmem = ConfMem::default();
    let err = install_image_tree(&fx.cfg, &img, &protect, &mut confmem, None, false).unwrap_err();
    assert!(
        matches!(&err, MergeError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)),
        "install must fail closed with ELOOP, got {err:?}"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"host-secret");

    // 2. Full `merge_staged` MUST fail closed with ELOOP too.
    let staged = fx.stage("app-misc/esc-1.0", "0", "-", |img_dir, _| {
        put(img_dir, "/d0/escape/pwn", 0o644, b"ATTACKER2");
    });
    let err2 = MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .merge_staged(&staged)
        .unwrap_err();
    assert!(
        matches!(&err2, MergeError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)),
        "merge_staged must fail closed with ELOOP, got {err2:?}"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"host-secret");

    // 3. `unmerge_contents_diff` MUST fail closed with ELOOP and never unlink/chmod host file.
    let old = vec![ContentsEntry::Obj {
        path: "/d0/escape/pwn".into(),
        md5: victim_md5,
        mtime_sec: victim_mtime,
    }];
    let err3 = unmerge_contents_diff(&fx.cfg, &old, &[], &[], &protect).unwrap_err();
    assert!(
        matches!(&err3, MergeError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)),
        "unmerge must fail closed with ELOOP, got {err3:?}"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"host-secret");
}

// ---------------------------------------------------------------------------
// M-02 & X-01: world/world_sets + find_cfg_updates_in_root + preserved_libs ROOT jail
// ---------------------------------------------------------------------------

#[test]
fn m02_x01_finalize_world_cfg_updates_and_preserved_summary_stay_confined_to_root() {
    let fx = Fx::new("m02-x01");
    let outside = fx.dir.join("outside_host");
    fs::create_dir_all(&outside).unwrap();
    let host_world = outside.join("world-victim");
    let host_cfg = outside.join("._cfg0000_host.conf");
    fs::write(&host_world, "host-untouched\n").unwrap();
    fs::write(&host_cfg, "host-cfg\n").unwrap();

    let eroot = fx.cfg.root.join("opt/prefix");
    let var_portage = eroot.join("var/lib/portage");
    fs::create_dir_all(&var_portage).unwrap();

    // 1. Absolute symlink to outside host file MUST NOT modify host file.
    symlink(&host_world, var_portage.join("world")).unwrap();
    let res = update_world_locked_in_root(&fx.cfg.root, &eroot, &["app-misc/escaped".into()], &[]);
    assert!(res.is_err(), "escaped target parent does not exist in root");
    assert_eq!(fs::read_to_string(&host_world).unwrap(), "host-untouched\n");

    // 2. Relative `..` traversal symlink clamps strictly inside ROOT (never host).
    fs::remove_file(var_portage.join("world")).unwrap();
    symlink(
        "../../../../../../../../outside_host/world-victim",
        var_portage.join("world"),
    )
    .unwrap();
    let confined_victim = fx.cfg.root.join("outside_host/world-victim");
    fs::create_dir_all(confined_victim.parent().unwrap()).unwrap();
    fs::write(&confined_victim, "in-root\n").unwrap();
    update_world_locked_in_root(&fx.cfg.root, &eroot, &["app-misc/safe".into()], &[]).unwrap();
    assert_eq!(fs::read_to_string(&host_world).unwrap(), "host-untouched\n");
    assert!(
        fs::read_to_string(&confined_victim)
            .unwrap()
            .contains("app-misc/safe")
    );
    assert!(
        fs::symlink_metadata(var_portage.join("world"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // 3. `update_world_locked` (single-arg) also confines to `eroot`!
    let host_sets = outside.join("sets-victim");
    fs::write(&host_sets, "@host-set\n").unwrap();
    symlink(&host_sets, var_portage.join("world_sets")).unwrap();
    let _ = update_world_locked(&eroot, &["@injected".into()], &[]);
    assert_eq!(fs::read_to_string(&host_sets).unwrap(), "@host-set\n");

    // 4. `find_cfg_updates_in_root` and `read_preserved_libs_summary_in_root` confine symlinks & loops.
    fs::create_dir_all(eroot.join("etc")).unwrap();
    symlink(&outside, eroot.join("etc/escape")).unwrap();
    symlink("/opt/prefix/etc/loop_b", eroot.join("etc/loop_a")).unwrap();
    symlink("/opt/prefix/etc/loop_a", eroot.join("etc/loop_b")).unwrap();
    put(&eroot, "/etc/._cfg0000_local.conf", 0o644, b"local");
    let found = find_cfg_updates_in_root(
        &fx.cfg.root,
        &eroot,
        &["/etc".into(), "/etc/escape".into(), "/etc/loop_a".into()],
        &[],
    );
    assert_eq!(
        found.len(),
        1,
        "must not leak outside cfg updates: {found:?}"
    );
    assert!(found[0].ends_with("._cfg0000_local.conf"));

    // Preserved libs summary prunes outside-root / missing paths and keeps confined ones.
    let lib_in_root = put(
        &fx.cfg.root,
        "/opt/prefix/usr/lib64/libx.so.1",
        0o755,
        b"elf",
    );
    assert!(lib_in_root.is_file());
    fs::write(
        var_portage.join("preserved_libs_registry"),
        r#"{"dev-libs/x:0":["dev-libs/x-1.0","1",["/opt/prefix/usr/lib64/libx.so.1","/nonexistent.so"]]}"#,
    )
    .unwrap();
    let summary = read_preserved_libs_summary_in_root(&fx.cfg.root, &eroot).unwrap();
    assert_eq!(
        summary,
        vec![(
            "dev-libs/x-1.0".to_owned(),
            vec!["/opt/prefix/usr/lib64/libx.so.1".to_owned()]
        )]
    );
}

// ---------------------------------------------------------------------------
// M-03: Cross-dir SONAME symlinks in preserved-libs discovery & pruning
// ---------------------------------------------------------------------------

#[test]
fn m03_cross_dir_soname_symlinks_preserved_and_pruned_accurately() {
    let fx = Fx::new("m03");
    // Explicitly configure `/etc/ld.so.conf` with ONLY `/usr/lib64` (NOT `/usr/lib64/pkg`).
    put(&fx.cfg.root, "/etc/ld.so.conf", 0o644, b"/usr/lib64\n");
    let eng = MergeEngine::new(&fx.cfg, &NoopLifecycleHook);

    let lib_v1 = build_elf64_le(Some("libfoo.so.1"), &[]);
    let lib_v2 = build_elf64_le(Some("libfoo.so.2"), &[]);
    let consumer_v1 = build_elf64_le(None, &["libfoo.so.1"]);
    let consumer_v2 = build_elf64_le(None, &["libfoo.so.2"]);

    // 1. Install `dev-libs/foo-1.0` with `/usr/lib64/pkg/libfoo.so.1.0.0` +
    //    cross-dir SONAME symlink `/usr/lib64/libfoo.so.1 -> pkg/libfoo.so.1.0.0`.
    eng.merge_staged(&fx.stage("dev-libs/foo-1.0", "0", "-", |img, _| {
        put(img, "/usr/lib64/pkg/libfoo.so.1.0.0", 0o755, &lib_v1);
        symlink("pkg/libfoo.so.1.0.0", img.join("usr/lib64/libfoo.so.1")).unwrap();
    }))
    .unwrap();

    // 2. Install `app-misc/consumer-1.0` needing `libfoo.so.1` via default `/usr/lib64`.
    eng.merge_staged(&fx.stage("app-misc/consumer-1.0", "0", "-", |img, _| {
        put(img, "/usr/bin/consumer", 0o755, &consumer_v1);
    }))
    .unwrap();

    // 3. Upgrade `foo-1.0 -> foo-2.0` (drops libfoo.so.1): MUST preserve BOTH
    //    `/usr/lib64/pkg/libfoo.so.1.0.0` AND `/usr/lib64/libfoo.so.1`!
    let res = eng
        .merge_staged(&fx.stage("dev-libs/foo-2.0", "0", "-", |img, _| {
            put(img, "/usr/lib64/pkg/libfoo.so.2.0.0", 0o755, &lib_v2);
            symlink("pkg/libfoo.so.2.0.0", img.join("usr/lib64/libfoo.so.2")).unwrap();
        }))
        .unwrap();
    assert_eq!(
        res.preserved_libs,
        vec![
            PathBuf::from("/usr/lib64/libfoo.so.1"),
            PathBuf::from("/usr/lib64/pkg/libfoo.so.1.0.0"),
        ],
        "both cross-dir SONAME symlink and target object must be preserved"
    );

    // 4. Subsequent unrelated merge triggers `find_unused_preserved_libs_in_eroot`:
    //    MUST NOT prune the cross-dir preserved lib while consumer-1.0 still needs it!
    eng.merge_staged(&fx.stage("app-misc/unrelated-1.0", "0", "-", |img, _| {
        put(img, "/usr/bin/unrelated", 0o755, b"ok");
    }))
    .unwrap();
    assert!(fx.cfg.root.join("usr/lib64/pkg/libfoo.so.1.0.0").is_file());
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("usr/lib64/libfoo.so.1"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // 5. Upgrade `consumer-1.0 -> consumer-2.0` (links against libfoo.so.2):
    //    NOW both the cross-dir symlink and target object MUST be pruned!
    eng.merge_staged(&fx.stage("app-misc/consumer-2.0", "0", "-", |img, _| {
        put(img, "/usr/bin/consumer", 0o755, &consumer_v2);
    }))
    .unwrap();
    assert!(!fx.cfg.root.join("usr/lib64/pkg/libfoo.so.1.0.0").exists());
    assert!(fs::symlink_metadata(fx.cfg.root.join("usr/lib64/libfoo.so.1")).is_err());

    // 6. Installed VDB cross-dir provider (`dev-libs/alt-1.0` providing
    //    `/usr/lib64/alt/libfoo.so.2.0.0` + VDB CONTENTS `sym /usr/lib64/libfoo.so.2`)
    //    satisfies `consumer-2.0` when `foo-2.0` is unmerged -> no redundant preserve!
    eng.merge_staged(&fx.stage("dev-libs/alt-1.0", "0", "-", |img, _| {
        put(img, "/usr/lib64/alt/libfoo.so.2.0.0", 0o755, &lib_v2);
        // Install into `/usr/lib64/libfoo.so.2` via symlink in an alternate dir on ld.so.conf
        put(
            img,
            "/etc/ld.so.conf.d/alt.conf",
            0o644,
            b"/usr/lib64/altlink\n",
        );
        fs::create_dir_all(img.join("usr/lib64/altlink")).unwrap();
        symlink(
            "../alt/libfoo.so.2.0.0",
            img.join("usr/lib64/altlink/libfoo.so.2"),
        )
        .unwrap();
    }))
    .unwrap();
    put(
        &fx.cfg.root,
        "/etc/ld.so.conf",
        0o644,
        b"/usr/lib64\ninclude /etc/ld.so.conf.d/*.conf\n",
    );
    let lm = LinkageMap::from_vdb(&fx.cfg.vdb_dir).unwrap();
    let foo2_contents = parse_contents(
        &fs::read_to_string(fx.cfg.vdb_dir.join("dev-libs/foo-2.0/CONTENTS")).unwrap(),
    )
    .unwrap();
    let preserved_on_rm = lm.find_preserved_libs_in_eroot(
        &fx.cfg.root,
        &fx.cfg.eroot,
        &["dev-libs/foo-2.0".into()],
        &foo2_contents,
        &[],
        &[],
        &[],
        None,
        Some("dev-libs/foo:0"),
    );
    assert!(
        preserved_on_rm.is_empty(),
        "VDB cross-dir SONAME symlink provider alt-1.0 must satisfy consumer-2.0: {preserved_on_rm:?}"
    );
}

// ---------------------------------------------------------------------------
// M-04: Stale NEEDED.ELF.2 filtered after INSTALL_MASK and rescanned after preinst
// ---------------------------------------------------------------------------

#[test]
fn m04_stale_needed_elf_2_filtered_after_mask_rescanned_after_preinst_and_ghosts_ignored() {
    let fx = Fx::new("m04");
    let lib1 = build_elf64_le(Some("libx.so.1"), &[]);
    let lib2 = build_elf64_le(Some("libx.so.2"), &[]);
    let app = build_elf64_le(None, &["libx.so.1"]);

    // 1. Install libx-1.0 and consumer needing libx.so.1.
    let eng = MergeEngine::new(&fx.cfg, &NoopLifecycleHook);
    eng.merge_staged(&fx.stage("dev-libs/libx-1.0", "0", "-", |img, _| {
        put(img, "/usr/lib64/libx.so.1", 0o755, &lib1);
    }))
    .unwrap();
    eng.merge_staged(&fx.stage("app-misc/usex-1.0", "0", "-", |img, _| {
        put(img, "/usr/bin/usex", 0o755, &app);
    }))
    .unwrap();

    // 2. Upgrade to libx-2.0 shipping BOTH libx.so.1 + libx.so.2 and a pre-built
    //    NEEDED.ELF.2 listing both, while INSTALL_MASK removes `/usr/lib64/libx.so.1`!
    let mut masked_cfg = fx.cfg.clone();
    masked_cfg.install_mask = vec!["/usr/lib64/libx.so.1".into()];
    let gpkg = build_gpkg(
        &fx.dir.join("pkgs/libx-2.0.gpkg.tar"),
        "dev-libs/libx-2.0",
        "-",
        &[(
            "NEEDED.ELF.2",
            b"X86_64;/usr/lib64/libx.so.1;libx.so.1;;;x86_64\n\
              X86_64;/usr/lib64/libx.so.2;libx.so.2;;;x86_64\n",
        )],
        &[
            GpkgFile {
                rel: "/usr/lib64/libx.so.1",
                mode: 0o755,
                uname: "root",
                gname: "root",
                gid: 0,
                data: &lib1,
                pax: &[],
            },
            GpkgFile {
                rel: "/usr/lib64/libx.so.2",
                mode: 0o755,
                uname: "root",
                gname: "root",
                gid: 0,
                data: &lib2,
                pax: &[],
            },
        ],
    );
    let res = MergeEngine::new(&masked_cfg, &NoopLifecycleHook)
        .merge_binpkg(&gpkg)
        .unwrap();
    let vdb_needed =
        fs::read_to_string(fx.cfg.vdb_dir.join("dev-libs/libx-2.0/NEEDED.ELF.2")).unwrap();
    assert!(
        !vdb_needed.contains("libx.so.1") && vdb_needed.contains("libx.so.2"),
        "masked ELF must be stripped from VDB NEEDED.ELF.2: {vdb_needed}"
    );
    assert_eq!(
        res.preserved_libs,
        vec![PathBuf::from("/usr/lib64/libx.so.1")],
        "old libx.so.1 must be preserved when incoming copy was masked"
    );

    // 3. Pre-existing NEEDED.ELF.2 MUST be re-scanned when `pkg_preinst` mutates `${D}`.
    let lib_post_preinst = build_elf64_le(Some("libfresh.so.9"), &[]);
    let staged_pre = fx.stage("app-misc/mut-1.0", "0", "preinst", |img, bi| {
        put(img, "/usr/lib64/libstale.so.1", 0o755, &lib1);
        fs::write(
            bi.join("NEEDED.ELF.2"),
            "X86_64;/usr/lib64/libstale.so.1;libstale.so.1;;;x86_64\n",
        )
        .unwrap();
    });
    let hook = RecordingCbHook::new(|req: &PhaseRequest| {
        if req.phase == PhaseKind::Preinst {
            let img = req.image_dir.as_ref().unwrap();
            fs::remove_file(img.join("usr/lib64/libstale.so.1")).unwrap();
            put(img, "/usr/lib64/libfresh.so.9", 0o755, &lib_post_preinst);
        }
        Ok(())
    });
    MergeEngine::new(&fx.cfg, &hook)
        .merge_staged(&staged_pre)
        .unwrap();
    let mut_needed =
        fs::read_to_string(fx.cfg.vdb_dir.join("app-misc/mut-1.0/NEEDED.ELF.2")).unwrap();
    assert!(
        !mut_needed.contains("libstale.so.1") && mut_needed.contains("libfresh.so.9"),
        "NEEDED.ELF.2 must be rescanned after pkg_preinst: {mut_needed}"
    );

    // 3b. Existing empty `NEEDED.ELF.2` on a non-ELF package with `pkg_preinst`
    //     must be preserved as empty `""` (matching Portage `ref=''`) instead of unlinked,
    //     and unchanged ELFs under `pkg_preinst` must keep their original line order/arch.
    let staged_non_elf = fx.stage("app-misc/noelf-1.0", "0", "preinst", |img, bi| {
        put(img, "/usr/share/noelf/readme.txt", 0o644, b"plain text\n");
        fs::write(bi.join("NEEDED.ELF.2"), "").unwrap();
    });
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .merge_staged(&staged_non_elf)
        .unwrap();
    let noelf_needed = fx.cfg.vdb_dir.join("app-misc/noelf-1.0/NEEDED.ELF.2");
    assert!(
        noelf_needed.is_file(),
        "pre-existing empty NEEDED.ELF.2 must be kept on disk"
    );
    assert_eq!(fs::read_to_string(&noelf_needed).unwrap(), "");

    let lib_keep_z = build_elf64_le(Some("libkeepz.so.1"), &[]);
    let lib_keep_a = build_elf64_le(Some("libkeepa.so.1"), &[]);
    let custom_order = "X86_64;/usr/lib64/libz_first.so.1;libkeepz.so.1;;;x86_64\n\
                        X86_64;/usr/lib64/liba_second.so.1;libkeepa.so.1;;;x86_64\n";
    let staged_keep = fx.stage("app-misc/keeporder-1.0", "0", "preinst", |img, bi| {
        put(img, "/usr/lib64/libz_first.so.1", 0o755, &lib_keep_z);
        put(img, "/usr/lib64/liba_second.so.1", 0o755, &lib_keep_a);
        fs::write(bi.join("NEEDED.ELF.2"), custom_order).unwrap();
    });
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .merge_staged(&staged_keep)
        .unwrap();
    assert_eq!(
        fs::read_to_string(fx.cfg.vdb_dir.join("app-misc/keeporder-1.0/NEEDED.ELF.2")).unwrap(),
        custom_order,
        "unchanged ELFs under pkg_preinst must preserve original NEEDED.ELF.2 verbatim"
    );

    // 4. `index_new_providers` directly skips ghost `new_elfs` absent from `new_contents`.
    let lm = LinkageMap::from_vdb(&fx.cfg.vdb_dir).unwrap();
    let ghost = vec![NeededEntry {
        arch: "X86_64".into(),
        filename: "/usr/lib64/libx.so.1".into(),
        soname: "libx.so.1".into(),
        runpaths: Vec::new(),
        needed: Vec::new(),
        multilib_category: Some("x86_64".into()),
    }];
    let old_only = vec![ContentsEntry::Obj {
        path: "/usr/lib64/libx.so.1".into(),
        md5: hex_md5(&lib1),
        mtime_sec: 1,
    }];
    let preserved = lm.find_preserved_libs_with_context(
        &fx.cfg.root,
        &["dev-libs/libx-2.0".into()],
        &old_only,
        &[],
        &["/usr/lib64/libx.so.1".into()],
        &ghost,
    );
    assert!(
        preserved.iter().any(|p| p == "/usr/lib64/libx.so.1"),
        "ghost new_elfs absent from new_contents must not defeat preserved-libs: {preserved:?}"
    );
}

// ---------------------------------------------------------------------------
// M-05: Streaming `-MERGING-<pf>/CONTENTS` crash recovery
// ---------------------------------------------------------------------------

#[test]
fn m05_streaming_merging_contents_survives_mid_install_failure() {
    let mut fx = Fx::new("m05-stream");
    fx.cfg.features.collision_protect = false;
    fx.cfg.features.protect_owned = false;

    // Pre-plant a dangling symlink `/zzz -> /bbb` in `root`, then stage:
    // 1. `/aaa/first.txt` (installs & streams into `-MERGING-*/CONTENTS` first)
    // 2. `/bbb -> /zzz` (closes a symlink loop `/zzz -> /bbb -> /zzz` mid-install)
    // 3. `/zzz/fail.txt` (aborts with `ELOOP` mid-install after `/aaa/first.txt` landed).
    symlink("/bbb", fx.cfg.root.join("zzz")).unwrap();
    let staged = fx.stage("app-misc/crash-1.0", "0", "-", |img, _| {
        put(img, "/aaa/first.txt", 0o644, b"already-on-disk");
        symlink("/zzz", img.join("bbb")).unwrap();
        put(img, "/zzz/fail.txt", 0o644, b"unreachable");
    });
    let err = MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .merge_staged(&staged)
        .unwrap_err();
    assert!(
        matches!(&err, MergeError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)),
        "expected mid-install ELOOP error, got {err:?}"
    );
    assert!(fx.cfg.root.join("aaa/first.txt").is_file());

    let merging_contents = fx.cfg.vdb_dir.join("app-misc/-MERGING-crash-1.0/CONTENTS");
    let recorded = fs::read_to_string(&merging_contents).unwrap();
    assert!(
        recorded.contains("obj /aaa/first.txt "),
        "streamed -MERGING-*/CONTENTS must record already-placed files before mid-install abort: {recorded}"
    );
    assert!(!recorded.contains("fail.txt"));
}

// ---------------------------------------------------------------------------
// M-06: Binpkg phase ordering (`pretend -> setup -> instprep -> mask/coll -> preinst`)
//       & `has_bashrc` triggering `pkg_setup`
// ---------------------------------------------------------------------------

#[test]
fn m06_binpkg_runs_pretend_and_setup_before_instprep_mask_and_collisions_and_honors_bashrc() {
    let fx = Fx::new("m06");
    let mut cfg = fx.cfg.clone();
    cfg.features.needs_instprep = true;

    // 1. Full phase order on clean binpkg merge: Pretend -> Setup -> Instprep -> Preinst -> Postinst.
    let gpkg = build_gpkg(
        &fx.dir.join("pkgs/order-1.0.gpkg.tar"),
        "app-misc/order-1.0",
        "pretend setup preinst postinst",
        &[],
        &[GpkgFile {
            rel: "/usr/bin/order",
            mode: 0o755,
            uname: "root",
            gname: "root",
            gid: 0,
            data: b"ok",
            pax: &[],
        }],
    );
    let hook = RecordingCbHook::new(|_| Ok(()));
    MergeEngine::new(&cfg, &hook).merge_binpkg(&gpkg).unwrap();
    assert_eq!(
        hook.recorded(),
        vec![
            PhaseKind::Pretend,
            PhaseKind::Setup,
            PhaseKind::Instprep,
            PhaseKind::Preinst,
            PhaseKind::Postinst,
        ]
    );

    // 2. When a collision occurs on binpkg, Pretend -> Setup -> Instprep run BEFORE
    //    collision check aborts, and Preinst does NOT run!
    let gpkg_clash = build_gpkg(
        &fx.dir.join("pkgs/clash-1.0.gpkg.tar"),
        "app-misc/clash-1.0",
        "pretend setup preinst postinst",
        &[],
        &[GpkgFile {
            rel: "/usr/bin/order",
            mode: 0o755,
            uname: "root",
            gname: "root",
            gid: 0,
            data: b"clash",
            pax: &[],
        }],
    );
    let hook_clash = RecordingCbHook::new(|_| Ok(()));
    let err = MergeEngine::new(&cfg, &hook_clash)
        .merge_binpkg(&gpkg_clash)
        .unwrap_err();
    assert!(matches!(err, MergeError::Collision { .. }), "got {err:?}");
    assert_eq!(
        hook_clash.recorded(),
        vec![PhaseKind::Pretend, PhaseKind::Setup, PhaseKind::Instprep]
    );

    // 3. `has_user_bashrc = true` with `DEFINED_PHASES="-"` triggers Setup + Preinst + Postinst on binpkg.
    let mut cfg_brc = fx.cfg.clone();
    cfg_brc.has_user_bashrc = true;
    let gpkg_brc = build_gpkg(
        &fx.dir.join("pkgs/brc-1.0.gpkg.tar"),
        "app-misc/brc-1.0",
        "-",
        &[],
        &[GpkgFile {
            rel: "/usr/bin/brc",
            mode: 0o755,
            uname: "root",
            gname: "root",
            gid: 0,
            data: b"ok",
            pax: &[],
        }],
    );
    let hook_brc = RecordingCbHook::new(|_| Ok(()));
    MergeEngine::new(&cfg_brc, &hook_brc)
        .merge_binpkg(&gpkg_brc)
        .unwrap();
    assert_eq!(
        hook_brc.recorded(),
        vec![PhaseKind::Setup, PhaseKind::Preinst, PhaseKind::Postinst]
    );
}

// ---------------------------------------------------------------------------
// M-07 & S-05: Parallel staging ownership re-resolution + single-fd binpkg APIs
// ---------------------------------------------------------------------------

#[test]
fn m07_s05_prepared_commit_reresolves_accounts_and_single_fd_apis_resist_pkgdir_toctou() {
    let fx = Fx::new("m07-s05");
    put(
        &fx.cfg.root,
        "/etc/passwd",
        0o644,
        b"root:x:0:0::/root:/bin/sh\n",
    );
    put(&fx.cfg.root, "/etc/group", 0o644, b"root:x:0:\n");

    let good_path = fx.dir.join("pkgs/app-misc/good-1.0.gpkg.tar");
    let good_in = build_gpkg(
        &good_path,
        "app-misc/good-1.0",
        "-",
        &[],
        &[GpkgFile {
            rel: "/usr/bin/chage",
            mode: 0o2755,
            uname: "root",
            gname: "shadow",
            gid: 42,
            data: b"GOOD-VERIFIED-PAYLOAD",
            pax: &[],
        }],
    );

    // 1. S-05: Open verified fd ONCE, then atomically rename-swap `good_path` on
    //    disk with a tampered archive (classic `$PKGDIR` TOCTOU swap)!
    let verified_fd = File::open(&good_path).unwrap();
    let evil_tmp = fx.dir.join("pkgs/app-misc/evil-swap.gpkg.tar");
    let _tampered = build_gpkg(
        &evil_tmp,
        "app-misc/good-1.0",
        "-",
        &[],
        &[GpkgFile {
            rel: "/usr/bin/chage",
            mode: 0o755,
            uname: "root",
            gname: "root",
            gid: 0,
            data: b"EVIL-SWAPPED-PAYLOAD",
            pax: &[],
        }],
    );
    fs::rename(&evil_tmp, &good_path).unwrap();

    // Phase 1 via `prepare_binpkg_from_file` reads ONLY from `verified_fd`.
    let prepared = prepare_binpkg_from_file(&fx.cfg, &good_in, verified_fd).unwrap();
    // M-07: Mutate `/etc/group` between Phase 1 and Phase 2 commit.
    put(
        &fx.cfg.root,
        "/etc/group",
        0o644,
        b"root:x:0:\nshadow:x:978:\n",
    );
    commit_prepared_binpkg(&MergeEngine::new(&fx.cfg, &NoopLifecycleHook), prepared).unwrap();

    assert_eq!(
        fs::read(fx.cfg.root.join("usr/bin/chage")).unwrap(),
        b"GOOD-VERIFIED-PAYLOAD"
    );
    assert_eq!(
        fs::symlink_metadata(fx.cfg.root.join("usr/bin/chage"))
            .unwrap()
            .mode()
            & 0o7777,
        0o2755,
        "SGID bit must survive Phase 2 ownership re-resolution"
    );

    // 2. S-05: `MergeEngine::merge_binpkg_from_file` works even after `pkg_path` is unlinked!
    let good2_path = fx.dir.join("pkgs/app-misc/good2-1.0.gpkg.tar");
    let good2_in = build_gpkg(
        &good2_path,
        "app-misc/good2-1.0",
        "-",
        &[],
        &[GpkgFile {
            rel: "/usr/bin/good2",
            mode: 0o755,
            uname: "root",
            gname: "root",
            gid: 0,
            data: b"FROM-UNLINKED-FD",
            pax: &[],
        }],
    );
    let fd2 = File::open(&good2_path).unwrap();
    fs::remove_file(&good2_path).unwrap();
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .merge_binpkg_from_file(&good2_in, fd2)
        .unwrap();
    assert_eq!(
        fs::read(fx.cfg.root.join("usr/bin/good2")).unwrap(),
        b"FROM-UNLINKED-FD"
    );
}

// ---------------------------------------------------------------------------
// M-09: INSTALL_MASK always persisted (incl. run_preinst) + unanchored dir fnmatch
// ---------------------------------------------------------------------------

#[test]
fn m09_install_mask_overwrites_stale_binhost_even_with_preinst_and_matches_empty_dirs() {
    let fx = Fx::new("m09");
    let mut cfg = fx.cfg.clone();
    cfg.install_mask = vec!["/usr/share/local-mask".into()];

    // 1. Binpkg with `preinst` + stale binhost `INSTALL_MASK` MUST record local `effective_mask`.
    let gpkg = build_gpkg(
        &fx.dir.join("pkgs/mask1-1.0.gpkg.tar"),
        "app-misc/mask1-1.0",
        "preinst",
        &[("INSTALL_MASK", b"/stale/binhost\n")],
        &[
            GpkgFile {
                rel: "/usr/bin/keep",
                mode: 0o755,
                uname: "root",
                gname: "root",
                gid: 0,
                data: b"keep",
                pax: &[],
            },
            GpkgFile {
                rel: "/usr/share/local-mask/drop",
                mode: 0o644,
                uname: "root",
                gname: "root",
                gid: 0,
                data: b"drop",
                pax: &[],
            },
        ],
    );
    MergeEngine::new(&cfg, &NoopLifecycleHook)
        .merge_binpkg(&gpkg)
        .unwrap();
    assert_eq!(
        fs::read_to_string(cfg.vdb_dir.join("app-misc/mask1-1.0/INSTALL_MASK"))
            .unwrap()
            .trim(),
        "/usr/share/local-mask"
    );

    // 2. Empty local `INSTALL_MASK` MUST remove stale binhost `INSTALL_MASK`.
    let gpkg2 = build_gpkg(
        &fx.dir.join("pkgs/mask2-1.0.gpkg.tar"),
        "app-misc/mask2-1.0",
        "-",
        &[("INSTALL_MASK", b"/stale/binhost\n")],
        &[GpkgFile {
            rel: "/usr/bin/keep2",
            mode: 0o755,
            uname: "root",
            gname: "root",
            gid: 0,
            data: b"keep2",
            pax: &[],
        }],
    );
    MergeEngine::new(&fx.cfg, &NoopLifecycleHook)
        .merge_binpkg(&gpkg2)
        .unwrap();
    assert!(
        !fx.cfg
            .vdb_dir
            .join("app-misc/mask2-1.0/INSTALL_MASK")
            .exists()
    );

    // 3. Unanchored `*` removes empty directories (fnmatch("*", "") == true) while
    //    `*.la` leaves directories intact (fnmatch("*.la", "") == false).
    let img = fx.dir.join("mask-dir");
    put(&img, "/usr/share/foo/drop.txt", 0o644, b"x");
    put(&img, "/usr/bin/keep", 0o755, b"y");
    apply_install_mask(&img, "", &["*".into(), "-/usr/bin".into()]).unwrap();
    assert!(img.join("usr/bin/keep").is_file());
    assert!(
        !img.join("usr/share/foo").exists() && !img.join("usr/share").exists(),
        "unanchored '*' must prune empty masked directories"
    );

    let img2 = fx.dir.join("mask-la");
    put(&img2, "/usr/lib64/libfoo.la", 0o644, b"la");
    apply_install_mask(&img2, "", &["*.la".into()]).unwrap();
    assert!(!img2.join("usr/lib64/libfoo.la").exists());
    assert!(
        img2.join("usr/lib64").is_dir(),
        "unanchored '*.la' must NOT remove empty directories"
    );
}

// ---------------------------------------------------------------------------
// M-11: Non-UTF8 paths fail closed & raw OsStr symlink target comparison
// ---------------------------------------------------------------------------

#[test]
fn m11_non_utf8_image_paths_fail_closed_and_unmerge_compares_raw_symlink_bytes() {
    let fx = Fx::new("m11");

    // 1. Two distinct non-UTF-8 filenames must fail closed across merge_staged,
    //    install_image_tree, and check_collisions (never collapsing to U+FFFD).
    let staged = fx.stage("app-misc/badutf8-1.0", "0", "-", |img, _| {
        let dir = img.join("usr/share");
        fs::create_dir_all(&dir).unwrap();
        let f1 = dir.join(OsStr::from_bytes(b"file_\x80"));
        let f2 = dir.join(OsStr::from_bytes(b"file_\x81"));
        fs::write(f1, b"first").unwrap();
        fs::write(f2, b"second").unwrap();
    });
    assert!(matches!(
        MergeEngine::new(&fx.cfg, &NoopLifecycleHook).merge_staged(&staged),
        Err(MergeError::InvalidInput(_))
    ));
    let protect = ConfigProtect::new(&fx.cfg.root, &[], &[]);
    let mut confmem = ConfMem::default();
    assert!(matches!(
        install_image_tree(
            &fx.cfg,
            &staged.image_dir,
            &protect,
            &mut confmem,
            None,
            false
        ),
        Err(MergeError::InvalidInput(_))
    ));
    assert!(matches!(
        check_collisions(
            &fx.cfg,
            &staged.image_dir,
            CollisionPolicy::ProtectOwned,
            &[],
            &PreservedLibRegistry::default()
        ),
        Err(MergeError::InvalidInput(_))
    ));

    // 2. Unmerge symlink target check compares raw OsStr bytes (must NOT match
    //    raw non-UTF-8 `\x80` against U+FFFD recorded in CONTENTS).
    let sym_live = fx.cfg.root.join("usr/bin/rawsym");
    fs::create_dir_all(sym_live.parent().unwrap()).unwrap();
    symlink(OsStr::from_bytes(b"target_\x80"), &sym_live).unwrap();
    let sym_mtime = fs::symlink_metadata(&sym_live).unwrap().mtime();
    let old = vec![ContentsEntry::Sym {
        path: "/usr/bin/rawsym".into(),
        target: "target_\u{FFFD}".into(),
        mtime_sec: sym_mtime,
    }];
    let rep = unmerge_contents_diff(&fx.cfg, &old, &[], &[], &protect).unwrap();
    assert_eq!(rep.removed_files, 0);
    assert!(
        fs::symlink_metadata(&sym_live).is_ok(),
        "live symlink with raw non-UTF-8 target must not match U+FFFD lossily"
    );
}

// ---------------------------------------------------------------------------
// M-12: Deferred dir-symlink removal after bottom-up rmdir & ENOTDIR skip
// ---------------------------------------------------------------------------

#[test]
fn m12_unmerge_removes_dangling_dir_symlinks_after_rmdir_and_skips_enotdir() {
    let fx = Fx::new("m12");
    let eng = MergeEngine::new(&fx.cfg, &NoopLifecycleHook);

    // 1. Package owns real dir + subdir + file + dir symlink + wrapped dir symlink.
    eng.merge_staged(&fx.stage("app-misc/dirsym-1.0", "0", "-", |img, _| {
        put(img, "/opt/real/sub/data.txt", 0o644, b"hello");
        symlink("real", img.join("opt/link")).unwrap();
        fs::create_dir_all(img.join("opt/wrap")).unwrap();
        symlink("../real", img.join("opt/wrap/nested_link")).unwrap();
    }))
    .unwrap();
    eng.unmerge("app-misc/dirsym-1.0", "test").unwrap();

    assert!(!fx.cfg.root.join("opt/real").exists());
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("opt/link")).is_err(),
        "dangling dir symlink /opt/link must be removed after bottom-up rmdir"
    );
    assert!(
        fs::symlink_metadata(fx.cfg.root.join("opt/wrap/nested_link")).is_err(),
        "dangling nested dir symlink must be removed"
    );
    assert!(
        !fx.cfg.root.join("opt/wrap").exists(),
        "parent dir emptied by deferred dir-symlink removal must be rmdir'd"
    );

    // 2. ENOTDIR skip: old_contents has `/usr/share/item/child`, but `/usr/share/item`
    //    is now a regular file on live disk.
    put(&fx.cfg.root, "/usr/share/item", 0o644, b"now-a-file");
    let old = vec![
        ContentsEntry::Dir {
            path: "/usr/share/item".into(),
        },
        ContentsEntry::Obj {
            path: "/usr/share/item/child".into(),
            md5: hex_md5(b"old"),
            mtime_sec: 1,
        },
    ];
    let protect = ConfigProtect::new(&fx.cfg.root, &[], &[]);
    let rep = unmerge_contents_diff(&fx.cfg, &old, &[], &[], &protect).unwrap();
    assert_eq!(rep.removed_files, 0);
    assert_eq!(
        fs::read(fx.cfg.root.join("usr/share/item")).unwrap(),
        b"now-a-file"
    );
}

// ---------------------------------------------------------------------------
// M-16: `MtimeDb::update_locked_for_roots` preserves cross-root & skips noop rewrite
// ---------------------------------------------------------------------------

#[test]
fn m16_mtimedb_update_locked_for_roots_preserves_cross_root_and_skips_noop_writes() {
    let fx = Fx::new("m16");
    let eroot = fx.cfg.eroot.join("target");
    let broot = fx.dir.join("custom_broot");
    let eroot_norm = MtimeDb::normalize_root_str(&eroot);
    let broot_norm = MtimeDb::normalize_root_str(&broot);
    let path = MtimeDb::path_for(&eroot);
    fs::create_dir_all(path.parent().unwrap()).unwrap();

    // Seed mtimedb with both target `eroot` and cross-root `broot` entries.
    let seeded = serde_json::json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["@world"],
            "mergelist": [
                ["ebuild", broot_norm, "dev-build/cmake-3.31.0", "merge"],
                ["binary", eroot_norm, "app-misc/foo-1.0", "merge"],
                ["binary", eroot_norm, "app-misc/bar-1.0", "merge"]
            ],
            "myopts": {"--update": true}
        }
    });
    fs::write(&path, serde_json::to_string_pretty(&seeded).unwrap()).unwrap();

    // 1. No-op update MUST NOT rewrite disk (inode unchanged!).
    let ino_before = fs::symlink_metadata(&path).unwrap().ino();
    let (changed, warn) = MtimeDb::update_locked_for_roots(&eroot, &[broot.as_path()], |db| {
        db.mark_merged("app-misc/not-present-1.0")
    })
    .unwrap();
    assert!(!changed);
    assert!(warn.is_none());
    assert_eq!(
        fs::symlink_metadata(&path).unwrap().ino(),
        ino_before,
        "no-op update_locked_for_roots must skip atomic rewrite"
    );

    // 2. Real update preserves cross-root `broot` entry!
    let (changed2, warn2) = MtimeDb::update_locked_for_roots(&eroot, &[broot.as_path()], |db| {
        db.mark_merged("app-misc/foo-1.0")
    })
    .unwrap();
    assert!(changed2);
    assert!(warn2.is_none());
    let reloaded = MtimeDb::load_for_roots(&eroot, &[broot.as_path()]).unwrap();
    assert_eq!(reloaded.resume.as_ref().unwrap().mergelist.len(), 1);
    assert_eq!(
        reloaded.resume_installed_entries(),
        vec![[
            "ebuild".to_owned(),
            broot_norm,
            "dev-build/cmake-3.31.0".to_owned(),
            "merge".to_owned()
        ]]
    );

    // 3. Corrupt mtimedb + no-op update propagates warning AND does not overwrite corrupt file!
    let corrupt = b"{not valid json!!!";
    fs::write(&path, corrupt).unwrap();
    let corrupt_ino = fs::symlink_metadata(&path).unwrap().ino();
    let ((), warn3) = MtimeDb::update_locked_for_roots(&eroot, &[], |_db| {}).unwrap();
    assert!(
        warn3.as_deref().is_some_and(|w| w.contains("corrupt JSON")),
        "expected corrupt JSON warning, got {warn3:?}"
    );
    assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), corrupt_ino);
    assert_eq!(fs::read(&path).unwrap(), corrupt);

    // Verify unused imports aren't triggered if ResumeEntry/ResumeList used cleanly.
    let mut db = MtimeDb::default();
    db.begin_resume(ResumeList {
        mergelist: vec![ResumeEntry {
            pkg_type: ResumePkgType::Binary,
            root: eroot_norm,
            cpv: "app-misc/ok-1.0".into(),
            action: "merge".into(),
        }],
        favorites: vec!["@world".into()],
        ..ResumeList::default()
    });
    assert!(db.resume.is_some());
}

// ---------------------------------------------------------------------------
// M-17 & S-12: zstd window_log cap, PAX image_xattrs collision, protect type match
// ---------------------------------------------------------------------------

#[test]
fn m17_s12_zstd_window_cap_pax_xattr_collision_and_protect_type_mismatch() {
    let fx = Fx::new("m17-s12");

    // 1. S-12: zstd stream requiring window_log=28 (256 MiB > 128 MiB cap) MUST be rejected!
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    enc.window_log(28).unwrap();
    enc.write_all(b"small payload with huge declared window")
        .unwrap();
    let framed = enc.finish().unwrap();
    let mut dec = decompress_reader(Compression::Zstd, Box::new(Cursor::new(framed))).unwrap();
    let mut sink = Vec::new();
    let err = dec.read_to_end(&mut sink).unwrap_err();
    assert!(
        err.to_string().to_ascii_lowercase().contains("window")
            || err.kind() == std::io::ErrorKind::Other,
        "expected zstd window_log limit rejection, got {err:?}"
    );

    // 2. M-17: PAX `image_xattrs` differing between merged-usr `/bin/tool` and `/usr/bin/tool`
    //    MUST trigger an internal collision even with `CollisionPolicy::None`!
    fs::create_dir_all(fx.cfg.root.join("usr/bin")).unwrap();
    symlink("usr/bin", fx.cfg.root.join("bin")).unwrap();
    let gpkg_xattr = build_gpkg(
        &fx.dir.join("pkgs/xcoll-1.0.gpkg.tar"),
        "app-misc/xcoll-1.0",
        "-",
        &[],
        &[
            GpkgFile {
                rel: "/bin/tool",
                mode: 0o755,
                uname: "root",
                gname: "root",
                gid: 0,
                data: b"identical-bytes",
                pax: &[("SCHILY.xattr.user.cap", b"cap_net_raw")],
            },
            GpkgFile {
                rel: "/usr/bin/tool",
                mode: 0o755,
                uname: "root",
                gname: "root",
                gid: 0,
                data: b"identical-bytes",
                pax: &[],
            },
        ],
    );
    let mut cfg_none = fx.cfg.clone();
    cfg_none.features.protect_owned = false;
    cfg_none.features.collision_protect = false;
    let coll_err = MergeEngine::new(&cfg_none, &NoopLifecycleHook)
        .merge_binpkg(&gpkg_xattr)
        .unwrap_err();
    assert!(
        matches!(coll_err, MergeError::Collision { .. }),
        "differing PAX image_xattrs on merged-usr paths must trigger collision, got {coll_err:?}"
    );
    // Excluding `user.cap` via PORTAGE_XATTR_EXCLUDE makes the two entries equivalent -> succeeds!
    cfg_none.xattr_exclude = vec!["user.cap".into()];
    let prep_ok = prepare_binpkg(&cfg_none, &gpkg_xattr).unwrap();
    commit_prepared_binpkg(&MergeEngine::new(&cfg_none, &NoopLifecycleHook), prep_ok).unwrap();

    // 3. M-17: `new_protect_filename` / `decide_protect` must NEVER cross-match symlink vs regular file!
    let etc = fx.cfg.root.join("etc");
    fs::create_dir_all(&etc).unwrap();
    let cp = ConfigProtect::new(&fx.cfg.root, &["/etc".into()], &[]);
    let mut cm = ConfMem::default();

    // 3a. Existing `._cfg0000_foo` is symlink -> "bar"; incoming regular file has content "bar".
    let dest_foo = etc.join("foo");
    fs::write(&dest_foo, b"live-admin").unwrap();
    symlink("bar", etc.join("._cfg0000_foo")).unwrap();
    let bar_md5 = hex_md5(b"bar");
    let dec_a = decide_protect(
        &cp, &mut cm, false, true, &dest_foo, "/etc/foo", &bar_md5, None, None,
    )
    .unwrap();
    assert_eq!(
        dec_a,
        ProtectDecision::Protect {
            dest: etc.join("._cfg0001_foo")
        },
        "regular file must not dedup against symlink ._cfg0000_foo"
    );
    assert_eq!(
        new_protect_filename(&dest_foo, Some(&bar_md5), true).unwrap(),
        etc.join("._cfg0001_foo")
    );

    // 3b. Existing `._cfg0000_bar` is regular file with content "hello";
    //     incoming symlink target literally equals md5("hello").
    let dest_bar = etc.join("bar");
    fs::write(&dest_bar, b"live-admin").unwrap();
    fs::write(etc.join("._cfg0000_bar"), b"hello").unwrap();
    let hello_md5 = hex_md5(b"hello");
    let dec_b = decide_protect(
        &cp,
        &mut cm,
        false,
        true,
        &dest_bar,
        "/etc/bar",
        &hex_md5(hello_md5.as_bytes()),
        Some(&hello_md5),
        None,
    )
    .unwrap();
    assert_eq!(
        dec_b,
        ProtectDecision::Protect {
            dest: etc.join("._cfg0001_bar")
        },
        "symlink must not dedup against regular file ._cfg0000_bar"
    );
}
