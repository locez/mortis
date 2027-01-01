//! Regression tests for Round 2 Wave 1A `mortis-merge` hardening:
//! - `M-01` + `M-10`: crash-safe two-phase `preserved_libs_registry`,
//!   `cp_slot` self-masking, `ForeignVdbOwners` prune guard, and unlink error retention
//! - `M-02`: bounded `XzReader` LZMA2 dictionary memory cap
//! - `M-07`: `ConfMem` persisted right before `_cm_lock` drop
//! - `M-11`: EAPI 9 hyphenated/unknown `symlink_rewrite` + ELF `.dynstr` sanitization
//! - `M-12`: `.keep*` over dir under `CONFIG_PROTECT`, `S_IFSOCK` preflight rejection,
//!   and verified `-MERGING-<pf>/CONTENTS` `--resume` self-healing

use std::fs::{self, Permissions};
use std::io::{Cursor, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_merge::archive::{Compression, decompress_reader, probe_compression};
use mortis_merge::elf::{
    PreservedLibEntry, PreservedLibRegistry, format_needed_elf_2, parse_needed_elf_2, scan_elf_file,
};
use mortis_merge::fs_ops::compute_md5;
use mortis_merge::protect::ConfMem;
use mortis_merge::vdb_write::{ContentsEntry, format_contents};
use mortis_merge::{
    MergeConfig, MergeEngine, MergeError, MergeFeatures, NoopLifecycleHook, StagedMergeInput,
};

// ---------------------------------------------------------------------------
// Shared compact test fixtures (Rule of Two)
// ---------------------------------------------------------------------------

struct Fx {
    dir: PathBuf,
    cfg: MergeConfig,
}

impl Fx {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-w1a-{tag}-{}-{}",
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
        eapi: &str,
        setup: impl FnOnce(&Path),
    ) -> StagedMergeInput {
        static N: AtomicU64 = AtomicU64::new(0);
        let build_dir = self
            .dir
            .join(format!("stage-{}", N.fetch_add(1, Ordering::Relaxed)));
        let image_dir = build_dir.join("image");
        let build_info_dir = build_dir.join("build-info");
        fs::create_dir_all(&image_dir).unwrap();
        fs::create_dir_all(&build_info_dir).unwrap();
        let (cat, pf) = cpv.split_once('/').unwrap();
        fs::write(build_info_dir.join("CATEGORY"), format!("{cat}\n")).unwrap();
        fs::write(build_info_dir.join("PF"), format!("{pf}\n")).unwrap();
        fs::write(build_info_dir.join("SLOT"), format!("{slot}\n")).unwrap();
        fs::write(build_info_dir.join("EAPI"), format!("{eapi}\n")).unwrap();
        fs::write(build_info_dir.join("DEFINED_PHASES"), "-\n").unwrap();
        setup(&image_dir);
        StagedMergeInput {
            cpv: cpv.to_owned(),
            slot: slot.to_owned(),
            ebuild_path: None,
            build_dir,
            image_dir,
            build_info_dir,
            defined_phases: Vec::new(),
        }
    }

    fn merge(
        &self,
        cpv: &str,
        slot: &str,
        setup: impl FnOnce(&Path),
    ) -> Result<mortis_merge::MergeResult, MergeError> {
        let input = self.stage(cpv, slot, "8", setup);
        MergeEngine::new(&self.cfg, &NoopLifecycleHook).merge_staged(&input)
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

fn put(base: &Path, rel: &str, mode: u32, data: &[u8]) -> PathBuf {
    let p = base.join(rel.trim_start_matches('/'));
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
    p
}

fn build_elf64_le(soname: Option<&str>, needed: &[&str], runpath: Option<&str>) -> Vec<u8> {
    let mut dynstr = vec![0u8];
    let mut add = |s: &str| -> u64 {
        let off = dynstr.len() as u64;
        dynstr.extend_from_slice(s.as_bytes());
        dynstr.push(0);
        off
    };
    let mut dyns: Vec<(u64, u64)> = Vec::new();
    if let Some(sn) = soname {
        dyns.push((14, add(sn))); // DT_SONAME
    }
    for req in needed {
        dyns.push((1, add(req))); // DT_NEEDED
    }
    if let Some(rp) = runpath {
        dyns.push((29, add(rp))); // DT_RUNPATH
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
    write_phdr(&mut out, 64, 1, 0, total_len); // PT_LOAD
    write_phdr(&mut out, 64 + 56, 2, dyn_off, dyn_len); // PT_DYNAMIC
    for (idx, (tag, val)) in dyns.into_iter().enumerate() {
        let base = dyn_off as usize + idx * 16;
        out[base..base + 8].copy_from_slice(&tag.to_le_bytes());
        out[base + 8..base + 16].copy_from_slice(&val.to_le_bytes());
    }
    out[str_off as usize..].copy_from_slice(&dynstr);
    out
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// M-01 + M-10: Crash-safe preserved_libs_registry, cp_slot self-masking,
//              ForeignVdbOwners prune guard, and unlink error retention
// ---------------------------------------------------------------------------

#[test]
fn m01_cp_slot_self_masking_foreign_prune_guard_and_unmerge_crash_recovery() {
    let fx = Fx::new("m01");
    let eng = MergeEngine::new(&fx.cfg, &NoopLifecycleHook);
    put(&fx.cfg.root, "/etc/ld.so.conf", 0o644, b"/usr/lib64\n");

    let lib1 = build_elf64_le(Some("libfoo.so.1"), &[], None);
    let lib2 = build_elf64_le(Some("libfoo.so.2"), &[], None);
    let lib3 = build_elf64_le(Some("libfoo.so.3"), &[], None);
    let consumer = build_elf64_le(None, &["libfoo.so.1"], None);

    // 1. Self-masking scenario: unmerge foo-1.0 (leaving preserved entry for foo-1.0
    //    under slot `dev-libs/foo:0`), then install foo-2.0, then upgrade to foo-3.0.
    //    `dev-libs/foo:0`'s own registry entry must NEVER mask itself as `other_providers`!
    fx.merge("dev-libs/foo-1.0", "0", |img| {
        put(img, "/usr/lib64/libfoo.so.1", 0o755, &lib1);
    })
    .unwrap();
    fx.merge("app-misc/app-1.0", "0", |img| {
        put(img, "/usr/bin/app", 0o755, &consumer);
    })
    .unwrap();
    eng.unmerge("dev-libs/foo-1.0", "test").unwrap();
    assert!(fx.cfg.root.join("usr/lib64/libfoo.so.1").is_file());

    fx.merge("dev-libs/foo-2.0", "0", |img| {
        put(img, "/usr/lib64/libfoo.so.2", 0o755, &lib2);
    })
    .unwrap();
    fx.merge("dev-libs/foo-3.0", "0", |img| {
        put(img, "/usr/lib64/libfoo.so.3", 0o755, &lib3);
    })
    .unwrap();
    assert!(
        fx.cfg.root.join("usr/lib64/libfoo.so.1").is_file(),
        "libfoo.so.1 must survive foo-2.0 -> foo-3.0 without cp_slot self-masking"
    );
    let reg = PreservedLibRegistry::load(&fx.cfg.root, &fx.reg_path()).unwrap();
    assert_eq!(
        reg.entries["dev-libs/foo:0"].paths,
        vec!["/usr/lib64/libfoo.so.1".to_owned()]
    );

    // 2. Crash between Step 8a (new package `dev-libs/reprovide-1.0` committed owning
    //    `/usr/lib64/libbar.so.1`) and Step 8b (stale `preserved_libs_registry` still
    //    tracking `dev-libs/old-1.0 -> [/usr/lib64/libbar.so.1]`).
    //    Triggering `prune_unused_preserved` must NOT unlink `reprovide-1.0`'s live file!
    let libbar = build_elf64_le(Some("libbar.so.1"), &[], None);
    fx.merge("dev-libs/reprovide-1.0", "0", |img| {
        put(img, "/usr/lib64/libbar.so.1", 0o755, &libbar);
    })
    .unwrap();
    let mut reg_with_stale = PreservedLibRegistry::load(&fx.cfg.root, &fx.reg_path()).unwrap();
    reg_with_stale.register(
        "dev-libs/old:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/old-1.0".into(),
            counter: 1,
            paths: vec!["/usr/lib64/libbar.so.1".into()],
        },
    );
    PreservedLibRegistry::store_standalone(&reg_with_stale, &fx.reg_path()).unwrap();
    // Merge an unrelated package to invoke Step 10 `prune_unused_preserved`.
    fx.merge("app-misc/trigger-1.0", "0", |img| {
        put(img, "/usr/share/doc/trigger", 0o644, b"ok");
    })
    .unwrap();
    assert!(
        fx.cfg.root.join("usr/lib64/libbar.so.1").is_file(),
        "ForeignVdbOwners guard in prune_unused_preserved must never unlink reprovide-1.0's live .so"
    );
    let reg_after = PreservedLibRegistry::load(&fx.cfg.root, &fx.reg_path()).unwrap();
    assert!(
        !reg_after.entries.contains_key("dev-libs/old:0"),
        "stale foreign-owned entry should be stripped from registry: {:?}",
        reg_after.entries
    );

    // 3. Unmerge Phase 3 crash recovery: registry persisted BEFORE VDB deleted.
    //    Simulate SIGKILL after `store_unlocked` before `vdb_dir` deletion, then retry unmerge.
    let libbaz = build_elf64_le(Some("libbaz.so.1"), &[], None);
    let usebaz = build_elf64_le(None, &["libbaz.so.1"], None);
    fx.merge("dev-libs/baz-1.0", "0", |img| {
        put(img, "/usr/lib64/libbaz.so.1", 0o755, &libbaz);
    })
    .unwrap();
    fx.merge("app-misc/usebaz-1.0", "0", |img| {
        put(img, "/usr/bin/usebaz", 0o755, &usebaz);
    })
    .unwrap();
    let mut reg_pre_crash = PreservedLibRegistry::load(&fx.cfg.root, &fx.reg_path()).unwrap();
    reg_pre_crash.register(
        "dev-libs/baz:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/baz-1.0".into(),
            counter: 99,
            paths: vec!["/usr/lib64/libbaz.so.1".into()],
        },
    );
    PreservedLibRegistry::store_standalone(&reg_pre_crash, &fx.reg_path()).unwrap();
    // Retry unmerge while VDB entry still exists AND registry already holds `dev-libs/baz:0`.
    eng.unmerge("dev-libs/baz-1.0", "retry-after-crash")
        .unwrap();
    assert!(!fx.cfg.vdb_dir.join("dev-libs/baz-1.0").exists());
    assert!(
        fx.cfg.root.join("usr/lib64/libbaz.so.1").is_file(),
        "retry unmerge after Phase-3 crash must preserve libbaz.so.1"
    );
}

#[test]
fn m10_prune_unused_preserved_retains_tracking_on_unlink_eacces() {
    #[allow(unsafe_code)]
    if unsafe { libc::geteuid() } == 0 {
        // Root bypasses directory `0555` DAC checks via CAP_DAC_OVERRIDE.
        return;
    }
    let fx = Fx::new("m10-eacces");
    let eng = MergeEngine::new(&fx.cfg, &NoopLifecycleHook);
    put(&fx.cfg.root, "/etc/ld.so.conf", 0o644, b"/usr/lib64/sub\n");

    let lib1 = build_elf64_le(Some("libro.so.1"), &[], None);
    let lib2 = build_elf64_le(Some("libro.so.2"), &[], None);
    let app = build_elf64_le(None, &["libro.so.1"], None);

    fx.merge("dev-libs/ro-1.0", "0", |img| {
        put(img, "/usr/lib64/sub/libro.so.1", 0o755, &lib1);
    })
    .unwrap();
    fx.merge("app-misc/roapp-1.0", "0", |img| {
        put(img, "/usr/bin/roapp", 0o755, &app);
    })
    .unwrap();
    fx.merge("dev-libs/ro-2.0", "0", |img| {
        put(img, "/usr/lib64/sub/libro.so.2", 0o755, &lib2);
    })
    .unwrap();
    let sub_dir = fx.cfg.root.join("usr/lib64/sub");
    let plib = sub_dir.join("libro.so.1");
    assert!(plib.is_file());

    // Make parent dir read-only so `fs::remove_file(&plib)` fails with EACCES.
    fs::set_permissions(&sub_dir, Permissions::from_mode(0o555)).unwrap();
    let unmerge_rep = eng.unmerge("app-misc/roapp-1.0", "test").unwrap();
    fs::set_permissions(&sub_dir, Permissions::from_mode(0o755)).unwrap();

    assert!(
        plib.is_file(),
        "unremovable preserved lib must still exist on disk"
    );
    assert!(
        unmerge_rep
            .notices
            .iter()
            .any(|n| n.contains("failed to remove unused preserved library")),
        "expected warning notice on EACCES unlink, got {:?}",
        unmerge_rep.notices
    );
    let reg = PreservedLibRegistry::load(&fx.cfg.root, &fx.reg_path()).unwrap();
    assert!(
        reg.entries
            .get("dev-libs/ro:0")
            .is_some_and(|e| e.paths.contains(&"/usr/lib64/sub/libro.so.1".to_owned())),
        "unremoved preserved lib must remain in registry (never orphaned): {:?}",
        reg.entries
    );
    let vdb_contents = fs::read_to_string(fx.cfg.vdb_dir.join("dev-libs/ro-2.0/CONTENTS")).unwrap();
    assert!(
        vdb_contents.contains("/usr/lib64/sub/libro.so.1"),
        "unremoved preserved lib must remain in VDB CONTENTS: {vdb_contents}"
    );

    // Once writable again, a subsequent transaction prunes it cleanly.
    fx.merge("app-misc/cleanup-1.0", "0", |img| {
        put(img, "/usr/share/doc/cleanup", 0o644, b"ok");
    })
    .unwrap();
    assert!(!plib.exists());
    let reg_final = PreservedLibRegistry::load(&fx.cfg.root, &fx.reg_path()).unwrap();
    assert!(reg_final.entries.is_empty());
}

// ---------------------------------------------------------------------------
// M-02: Bounded `XzReader` LZMA2 dictionary memory cap
// ---------------------------------------------------------------------------

#[test]
fn m02_xz_huge_dict_bomb_fails_fast_and_normal_xz_succeeds() {
    // 1. Valid 25-byte XZ stream declaring a 4 GiB LZMA2 dictionary (`prop = 40`).
    let mut bomb = Vec::new();
    // Stream Header (12 bytes): magic + flags (CRC32) + CRC32(flags)
    bomb.extend_from_slice(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
    let stream_flags = [0x00u8, 0x01];
    bomb.extend_from_slice(&stream_flags);
    bomb.extend_from_slice(&crc32_ieee(&stream_flags).to_le_bytes());
    // Block Header (12 bytes): size=12 (encoded 0x02), 1 filter, LZMA2 (0x21), prop len 1, dict 40
    let block_hdr = [0x02u8, 0x00, 0x21, 0x01, 40, 0x00, 0x00, 0x00];
    bomb.extend_from_slice(&block_hdr);
    bomb.extend_from_slice(&crc32_ieee(&block_hdr).to_le_bytes());
    bomb.push(0x00); // LZMA2 end marker

    assert_eq!(probe_compression(&bomb), Compression::Xz);
    let mut dec = decompress_reader(Compression::Xz, Box::new(Cursor::new(bomb))).unwrap();
    let mut out = Vec::new();
    let err = dec.read_to_end(&mut out).unwrap_err();
    assert!(
        err.kind() == ErrorKind::OutOfMemory
            || err.to_string().contains("mem_limit")
            || err.to_string().contains("memory"),
        "expected fast XZ memory-limit error, got {err:?}"
    );

    // 2. Normal XZ stream still decompresses cleanly within the 256 MiB cap.
    let mut xz_buf = Vec::new();
    {
        let mut enc =
            lzma_rust2::XzWriter::new(&mut xz_buf, lzma_rust2::XzOptions::with_preset(1)).unwrap();
        enc.write_all(b"normal-xz-payload").unwrap();
        enc.finish().unwrap();
    }
    let mut ok_dec = decompress_reader(Compression::Xz, Box::new(Cursor::new(xz_buf))).unwrap();
    let mut ok_out = Vec::new();
    ok_dec.read_to_end(&mut ok_out).unwrap();
    assert_eq!(ok_out, b"normal-xz-payload");
}

// ---------------------------------------------------------------------------
// M-07 + M-11: ConfMem persistence, EAPI 9 hyphenated symlink_rewrite,
//              and ELF `.dynstr` sanitization
// ---------------------------------------------------------------------------

#[test]
fn m07_and_m11_confmem_eapi9_symlink_rewrite_and_elf_dynstr_sanitization() {
    let fx = Fx::new("m07-m11");
    let eng = MergeEngine::new(&fx.cfg, &NoopLifecycleHook);

    // M-07: ConfMem is persisted atomically right before `_cm_lock` drops,
    //       recording protected updates and deduplicating subsequent merges.
    fx.merge("app-misc/cfg-1.0", "0", |img| {
        put(img, "/etc/app.conf", 0o644, b"v1\n");
    })
    .unwrap();
    // Admin edits `/etc/app.conf`, then upgrade to v2 triggers CONFIG_PROTECT + ConfMem write.
    put(&fx.cfg.root, "/etc/app.conf", 0o644, b"admin-edited\n");
    let up = fx
        .merge("app-misc/cfg-2.0", "0", |img| {
            put(img, "/etc/app.conf", 0o644, b"v2\n");
        })
        .unwrap();
    assert_eq!(up.protected_files.len(), 1);
    let cm_path = fx.cfg.eroot.join("var/lib/portage/config");
    let cm = ConfMem::load(&cm_path).unwrap();
    assert!(
        cm.entries.contains_key("/etc/app.conf"),
        "ConfMem must persist /etc/app.conf entry before _cm_lock drop: {:?}",
        cm.entries
    );
    // Re-merging identical v2 hits ConfMem skip without creating `._cfg0001_app.conf`.
    let up2 = fx
        .merge("app-misc/cfg-2.0", "0", |img| {
            put(img, "/etc/app.conf", 0o644, b"v2\n");
        })
        .unwrap();
    assert!(up2.protected_files.is_empty());

    // M-11a: EAPI `9-pre1` and `future-eapi` do NOT rewrite `${D}` symlinks; EAPI `8` DOES.
    for (cpv, eapi, should_rewrite) in [
        ("app-misc/eapi8-1.0", "8", true),
        ("app-misc/eapi9pre-1.0", "9-pre1", false),
        ("app-misc/eapifuture-1.0", "future-eapi", false),
    ] {
        let rel_target = format!("/usr/bin/target-{eapi}");
        let input = fx.stage(cpv, "0", eapi, |img| {
            let target = put(img, &rel_target, 0o755, b"bin");
            symlink(&target, img.join(format!("usr/bin/link-{eapi}"))).unwrap();
        });
        let expected_raw = input.image_dir.join(rel_target.trim_start_matches('/'));
        eng.merge_staged(&input).unwrap();
        let live_target = fs::read_link(fx.cfg.root.join(format!("usr/bin/link-{eapi}"))).unwrap();
        if should_rewrite {
            assert_eq!(live_target, PathBuf::from(&rel_target));
        } else {
            assert_eq!(
                live_target, expected_raw,
                "EAPI '{eapi}' must NOT rewrite ${{D}} symlinks"
            );
        }
    }

    // M-11b: Malformed `.dynstr` tokens containing `\n`, `\r`, or `;` are filtered
    //        out so `NEEDED.ELF.2` always round-trips cleanly.
    let bad_elf = build_elf64_le(
        Some("libbad.so;injected\nX86_64;/evil;;"),
        &["libc.so.6", "libsemi;bad.so", "libcr\r.so", "libnl\n.so"],
        Some("/usr/lib64:/bad;rpath:/nl\nrpath:/cr\rrpath"),
    );
    let elf_path = fx.dir.join("malformed.so");
    fs::write(&elf_path, &bad_elf).unwrap();
    let entry = scan_elf_file(&elf_path, "/usr/lib64/malformed.so")
        .unwrap()
        .unwrap();
    assert_eq!(entry.soname, "");
    assert_eq!(entry.needed, vec!["libc.so.6".to_owned()]);
    assert_eq!(entry.runpaths, vec!["/usr/lib64".to_owned()]);
    let formatted = format_needed_elf_2(std::slice::from_ref(&entry));
    let parsed = parse_needed_elf_2(&formatted).unwrap();
    assert_eq!(parsed, vec![entry]);
}

// ---------------------------------------------------------------------------
// M-12: `.keep*` over dir, `S_IFSOCK` preflight, and verified `-MERGING-*/CONTENTS`
//       `--resume` self-healing under `collision-protect`
// ---------------------------------------------------------------------------

#[test]
fn m12_keep_over_dir_socket_preflight_and_merging_contents_resume_recovery() {
    let mut fx = Fx::new("m12");
    fx.cfg.features.collision_protect = true;
    let eng = MergeEngine::new(&fx.cfg, &NoopLifecycleHook);

    // 1. `.keep*` zero-byte file over an existing directory under CONFIG_PROTECT must
    //    be caught in collision preflight BEFORE mutating `/`.
    fs::create_dir_all(fx.cfg.root.join("etc/demo/.keep_app-misc_keeppkg-0")).unwrap();
    let keep_err = fx
        .merge("app-misc/keeppkg-1.0", "0", |img| {
            put(img, "/usr/bin/should-not-install", 0o755, b"no");
            put(img, "/etc/demo/.keep_app-misc_keeppkg-0", 0o644, b"");
        })
        .unwrap_err();
    assert!(
        matches!(keep_err, MergeError::Collision { .. }),
        "expected collision error on .keep* over dir, got {keep_err:?}"
    );
    assert!(!fx.cfg.root.join("usr/bin/should-not-install").exists());

    // 2. Stray S_IFSOCK in `${D}` rejected in preflight BEFORE mutating `/` or VDB.
    let sock_err = fx
        .merge("app-misc/sockpkg-1.0", "0", |img| {
            put(img, "/aaa/first.txt", 0o644, b"no");
            let sd = img.join("zzz");
            fs::create_dir_all(&sd).unwrap();
            let _l = UnixListener::bind(sd.join("bad.sock")).unwrap();
        })
        .unwrap_err();
    assert!(
        matches!(sock_err, MergeError::InvalidInput(ref m) if m.contains("unsupported special file type")),
        "expected preflight socket rejection, got {sock_err:?}"
    );
    assert!(!fx.cfg.root.join("aaa/first.txt").exists());
    assert!(
        !fx.cfg
            .vdb_dir
            .join("app-misc/-MERGING-sockpkg-1.0")
            .exists()
    );

    // 3. Verified `-MERGING-<pf>/CONTENTS` self-healing under `collision-protect`.
    let live_file = put(&fx.cfg.root, "/usr/bin/resumed", 0o755, b"exact-bytes");
    let live_link = fx.cfg.root.join("usr/bin/resumed-link");
    symlink("resumed", &live_link).unwrap();
    let file_md5 = compute_md5(&live_file).unwrap();
    let file_mtime = fs::symlink_metadata(&live_file).unwrap().mtime();
    let link_mtime = fs::symlink_metadata(&live_link).unwrap().mtime();

    let merging_dir = fx.cfg.vdb_dir.join("app-misc/-MERGING-resume-1.0");
    fs::create_dir_all(&merging_dir).unwrap();
    let mut partial_contents = format_contents(&[
        ContentsEntry::Obj {
            path: "/usr/bin/resumed".into(),
            md5: file_md5.clone(),
            mtime_sec: file_mtime,
        },
        ContentsEntry::Sym {
            path: "/usr/bin/resumed-link".into(),
            target: "resumed".into(),
            mtime_sec: link_mtime,
        },
    ]);
    // Append a truncated trailing line simulating SIGKILL mid-flush.
    partial_contents.push_str("obj /usr/bin/trun");
    fs::write(merging_dir.join("CONTENTS"), &partial_contents).unwrap();

    // 3a. Exact match + no foreign VDB owner -> `--resume` self-heals cleanly!
    let resumed_input = fx.stage("app-misc/resume-1.0", "0", "8", |img| {
        put(img, "/usr/bin/resumed", 0o755, b"exact-bytes");
        symlink("resumed", img.join("usr/bin/resumed-link")).unwrap();
        put(img, "/usr/bin/second", 0o755, b"second-bytes");
    });
    eng.merge_staged(&resumed_input).unwrap();
    assert!(
        fx.cfg
            .vdb_dir
            .join("app-misc/resume-1.0/CONTENTS")
            .is_file()
    );
    assert!(fx.cfg.root.join("usr/bin/second").is_file());

    // 3b. Tampered live file (MD5 mismatch vs `-MERGING-*/CONTENTS`) -> MUST still collide!
    let bad_file = put(&fx.cfg.root, "/usr/bin/tampered", 0o755, b"user-edited");
    let bad_mtime = fs::symlink_metadata(&bad_file).unwrap().mtime();
    let m2 = fx.cfg.vdb_dir.join("app-misc/-MERGING-tamper-1.0");
    fs::create_dir_all(&m2).unwrap();
    fs::write(
        m2.join("CONTENTS"),
        format_contents(&[ContentsEntry::Obj {
            path: "/usr/bin/tampered".into(),
            md5: "0".repeat(32),
            mtime_sec: bad_mtime,
        }]),
    )
    .unwrap();
    let tamper_err = fx
        .merge("app-misc/tamper-1.0", "0", |img| {
            put(img, "/usr/bin/tampered", 0o755, b"pkg-bytes");
        })
        .unwrap_err();
    assert!(matches!(tamper_err, MergeError::Collision { .. }));

    // 3c. Foreign VDB package owns the path -> MUST still collide even if `-MERGING-` matches!
    let owned_file = put(&fx.cfg.root, "/usr/bin/foreign", 0o755, b"owned-bytes");
    let owned_md5 = compute_md5(&owned_file).unwrap();
    let owned_mtime = fs::symlink_metadata(&owned_file).unwrap().mtime();
    let foreign_vdb = fx.cfg.vdb_dir.join("other/owner-1.0");
    fs::create_dir_all(&foreign_vdb).unwrap();
    fs::write(
        foreign_vdb.join("CONTENTS"),
        format_contents(&[ContentsEntry::Obj {
            path: "/usr/bin/foreign".into(),
            md5: owned_md5.clone(),
            mtime_sec: owned_mtime,
        }]),
    )
    .unwrap();
    let m3 = fx.cfg.vdb_dir.join("app-misc/-MERGING-steal-1.0");
    fs::create_dir_all(&m3).unwrap();
    fs::write(
        m3.join("CONTENTS"),
        format_contents(&[ContentsEntry::Obj {
            path: "/usr/bin/foreign".into(),
            md5: owned_md5,
            mtime_sec: owned_mtime,
        }]),
    )
    .unwrap();
    let foreign_err = fx
        .merge("app-misc/steal-1.0", "0", |img| {
            put(img, "/usr/bin/foreign", 0o755, b"owned-bytes");
        })
        .unwrap_err();
    assert!(matches!(foreign_err, MergeError::Collision { .. }));
}
