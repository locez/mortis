//! Regression tests for preserved-libs and `CONFIG_PROTECT` P0/P1 fixes:
//! - Multi-upgrade (`A-1.0 -> A-2.0 -> A-3.0`) & rebuild `preserved-libs` survival
//! - Multilib `USE="-abi_x86_32"` 32-bit preserved-lib survival despite 64-bit counterpart
//! - Multi-hop SONAME symlink chains (3+ hops), cycle detection, and merged-usr registry parity
//! - `CONFIG_PROTECT` longest-prefix ordering (`/etc/env.d/99local /etc`), symlinked rules,
//!   and non-existent parent directories

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_merge::elf::{LinkageMap, PreservedLibEntry, PreservedLibRegistry};
use mortis_merge::protect::{ConfigProtect, is_protected};
use mortis_merge::{MergeConfig, MergeEngine, MergeFeatures, NoopLifecycleHook, StagedMergeInput};

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-plib-prot-{tag}-{}-{}",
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

fn build_elf(
    is_64: bool,
    e_type: u16,
    e_machine: u16,
    soname: Option<&str>,
    needed: &[&str],
) -> Vec<u8> {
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
    let ehdr_sz = if is_64 { 64usize } else { 52usize };
    let phdr_sz = if is_64 { 56usize } else { 32usize };
    let dyn_step = if is_64 { 16usize } else { 8usize };
    let w_sz = if is_64 { 8usize } else { 4usize };
    let dyn_off = ehdr_sz + 2 * phdr_sz;
    let dyn_sz = (dyns.len() + 3) * dyn_step;
    let strtab_off = dyn_off + dyn_sz;
    let vaddr = 0x40_0000u64;
    let total = strtab_off + strtab.len();
    dyns.extend([
        (5, vaddr + strtab_off as u64),
        (10, strtab.len() as u64),
        (0, 0),
    ]);

    let w_le = |b: &mut [u8], o: usize, v: u64, n: usize| {
        b[o..o + n].copy_from_slice(&v.to_le_bytes()[..n]);
    };
    let mut b = vec![0u8; total];
    b[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if is_64 { 2 } else { 1 }, 1, 1]);
    w_le(&mut b, 16, u64::from(e_type), 2);
    w_le(&mut b, 18, u64::from(e_machine), 2);
    w_le(&mut b, 20, 1, 4);
    let (phoff_o, ehsz_o, phent_o, phnum_o) = if is_64 {
        (32, 52, 54, 56)
    } else {
        (28, 40, 42, 44)
    };
    w_le(&mut b, phoff_o, ehdr_sz as u64, w_sz);
    w_le(&mut b, ehsz_o, ehdr_sz as u64, 2);
    w_le(&mut b, phent_o, phdr_sz as u64, 2);
    w_le(&mut b, phnum_o, 2, 2);

    let write_phdr = |buf: &mut [u8], base: usize, ptype: u32, off: u64, va: u64, sz: u64| {
        w_le(buf, base, u64::from(ptype), 4);
        let (o1, o2, o3, o4) = if is_64 {
            (8, 16, 32, 40)
        } else {
            (4, 8, 16, 20)
        };
        w_le(buf, base + o1, off, w_sz);
        w_le(buf, base + o2, va, w_sz);
        w_le(buf, base + o3, sz, w_sz);
        w_le(buf, base + o4, sz, w_sz);
    };
    write_phdr(&mut b, ehdr_sz, 1, 0, vaddr, total as u64);
    write_phdr(
        &mut b,
        ehdr_sz + phdr_sz,
        2,
        dyn_off as u64,
        vaddr + dyn_off as u64,
        dyn_sz as u64,
    );
    let half = dyn_step / 2;
    for (i, (tag, val)) in dyns.into_iter().enumerate() {
        w_le(&mut b, dyn_off + i * dyn_step, tag, w_sz);
        w_le(&mut b, dyn_off + i * dyn_step + half, val, w_sz);
    }
    b[strtab_off..].copy_from_slice(&strtab);
    b
}

fn merge_pkg(
    eng: &MergeEngine<'_>,
    base: &Path,
    cpv: &str,
    slot: &str,
    populate: impl FnOnce(&Path),
) -> mortis_merge::MergeResult {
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
    eng.merge_staged(&StagedMergeInput {
        cpv: cpv.into(),
        slot: slot.into(),
        ebuild_path: None,
        build_dir: bdir,
        image_dir: img,
        build_info_dir: bi,
        defined_phases: Vec::new(),
    })
    .unwrap()
}

fn put(img: &Path, rel: &str, data: &[u8]) {
    let p = img.join(rel.trim_start_matches('/'));
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn multi_upgrade_and_rebuild_preserve_earlier_preserved_libs() {
    let tmp = Tmp::new("multi-upgrade");
    let cfg = make_cfg(&tmp.0);
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);
    let reg_path = cfg.eroot.join("var/lib/portage/preserved_libs_registry");

    let lib1 = build_elf(true, 3, 62, Some("libfoo.so.1"), &[]);
    let lib2 = build_elf(true, 3, 62, Some("libfoo.so.2"), &[]);
    let lib3 = build_elf(true, 3, 62, Some("libfoo.so.3"), &[]);
    let bin1 = build_elf(true, 2, 62, None, &["libfoo.so.1"]);
    let bin2 = build_elf(true, 2, 62, None, &["libfoo.so.2"]);
    let bin3 = build_elf(true, 2, 62, None, &["libfoo.so.3"]);

    merge_pkg(&eng, &tmp.0, "dev-libs/foo-1.0", "0/1", |img| {
        put(img, "/usr/lib64/libfoo.so.1.0", &lib1);
        symlink("libfoo.so.1.0", img.join("usr/lib64/libfoo.so.1")).unwrap();
    });
    merge_pkg(&eng, &tmp.0, "app-misc/c1-1.0", "0", |img| {
        put(img, "/usr/bin/c1", &bin1);
    });

    // Upgrade 1: foo-1.0 -> foo-2.0 preserves libfoo.so.1.
    merge_pkg(&eng, &tmp.0, "dev-libs/foo-2.0", "0/2", |img| {
        put(img, "/usr/lib64/libfoo.so.2.0", &lib2);
        symlink("libfoo.so.2.0", img.join("usr/lib64/libfoo.so.2")).unwrap();
    });
    merge_pkg(&eng, &tmp.0, "app-misc/c2-1.0", "0", |img| {
        put(img, "/usr/bin/c2", &bin2);
    });

    // Upgrade 2: foo-2.0 -> foo-3.0 MUST preserve BOTH libfoo.so.1 AND libfoo.so.2!
    let r3 = merge_pkg(&eng, &tmp.0, "dev-libs/foo-3.0", "0/3", |img| {
        put(img, "/usr/lib64/libfoo.so.3.0", &lib3);
        symlink("libfoo.so.3.0", img.join("usr/lib64/libfoo.so.3")).unwrap();
    });
    for keep in [
        "usr/lib64/libfoo.so.1.0",
        "usr/lib64/libfoo.so.1",
        "usr/lib64/libfoo.so.2.0",
        "usr/lib64/libfoo.so.2",
        "usr/lib64/libfoo.so.3.0",
    ] {
        assert!(
            cfg.root.join(keep).exists(),
            "missing after upgrade 2: {keep}"
        );
    }
    assert_eq!(r3.preserved_libs.len(), 4);
    let reg = PreservedLibRegistry::load(&cfg.root, &reg_path).unwrap();
    assert_eq!(reg.entries["dev-libs/foo:0"].paths.len(), 4);

    // Same-CPV rebuild of foo-3.0 MUST STILL retain both preserved libraries!
    merge_pkg(&eng, &tmp.0, "dev-libs/foo-3.0", "0/3", |img| {
        put(img, "/usr/lib64/libfoo.so.3.0", &lib3);
        symlink("libfoo.so.3.0", img.join("usr/lib64/libfoo.so.3")).unwrap();
    });
    assert!(cfg.root.join("usr/lib64/libfoo.so.1.0").is_file());
    assert!(cfg.root.join("usr/lib64/libfoo.so.2.0").is_file());

    // Rebuilding c1 prunes ONLY libfoo.so.1; libfoo.so.2 survives for c2.
    merge_pkg(&eng, &tmp.0, "app-misc/c1-2.0", "0", |img| {
        put(img, "/usr/bin/c1", &bin3);
    });
    assert!(!cfg.root.join("usr/lib64/libfoo.so.1.0").exists());
    assert!(cfg.root.join("usr/lib64/libfoo.so.2.0").is_file());

    // Rebuilding c2 prunes libfoo.so.2 and empties the registry.
    merge_pkg(&eng, &tmp.0, "app-misc/c2-2.0", "0", |img| {
        put(img, "/usr/bin/c2", &bin3);
    });
    assert!(!cfg.root.join("usr/lib64/libfoo.so.2.0").exists());
    assert!(
        PreservedLibRegistry::load(&cfg.root, &reg_path)
            .unwrap()
            .entries
            .is_empty()
    );
}

#[test]
fn multilib_abi_x86_32_drop_preserves_32bit_lib_despite_64bit_counterpart() {
    let tmp = Tmp::new("abi-x86-32");
    let cfg = make_cfg(&tmp.0);
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);

    let lib64_v1 = build_elf(true, 3, 62, Some("libz.so.1"), &[]);
    let lib32_v1 = build_elf(false, 3, 3, Some("libz.so.1"), &[]);
    let lib64_v2 = build_elf(true, 3, 62, Some("libz.so.1"), &[]);
    let app32 = build_elf(false, 2, 3, None, &["libz.so.1"]);

    merge_pkg(&eng, &tmp.0, "sys-libs/zlib-1.0", "0", |img| {
        put(img, "/usr/lib64/libz.so.1.0", &lib64_v1);
        symlink("libz.so.1.0", img.join("usr/lib64/libz.so.1")).unwrap();
        put(img, "/usr/lib/libz.so.1.0", &lib32_v1);
        symlink("libz.so.1.0", img.join("usr/lib/libz.so.1")).unwrap();
    });
    merge_pkg(&eng, &tmp.0, "app-emulation/wine-1.0", "0", |img| {
        put(img, "/usr/bin/wine32", &app32);
    });

    // Drop `USE="-abi_x86_32"`: only 64-bit `/usr/lib64/libz.so.1` remains in zlib-1.1!
    let res = merge_pkg(&eng, &tmp.0, "sys-libs/zlib-1.1", "0", |img| {
        put(img, "/usr/lib64/libz.so.1.1", &lib64_v2);
        symlink("libz.so.1.1", img.join("usr/lib64/libz.so.1")).unwrap();
    });

    assert_eq!(
        res.preserved_libs,
        vec![
            PathBuf::from("/usr/lib/libz.so.1"),
            PathBuf::from("/usr/lib/libz.so.1.0"),
        ],
        "32-bit libz.so.1 MUST be preserved despite 64-bit /usr/lib64/libz.so.1"
    );
    assert!(cfg.root.join("usr/lib/libz.so.1.0").is_file());
    assert!(cfg.root.join("usr/lib/libz.so.1").is_symlink());
}

#[test]
fn multihop_soname_symlink_chain_cycle_detection_and_merged_usr_registry() {
    let tmp = Tmp::new("multihop-merged-usr");
    let cfg = make_cfg(&tmp.0);
    let eng = MergeEngine::new(&cfg, &NoopLifecycleHook);

    // Merged-usr layout: `/lib64 -> usr/lib64`.
    fs::create_dir_all(cfg.root.join("usr/lib64")).unwrap();
    symlink("usr/lib64", cfg.root.join("lib64")).unwrap();

    let lib1 = build_elf(true, 3, 62, Some("libchain.so.1"), &[]);
    let lib2 = build_elf(true, 3, 62, Some("libchain.so.2"), &[]);
    let bin1 = build_elf(true, 2, 62, None, &["libchain.so.1"]);

    // 3-hop SONAME chain: libchain.so.1 -> libchain.so.1.2 -> libchain.so.1.2.3 -> libchain.so.1.2.3.4
    // plus unversioned linker symlink `libchain.so` and a symlink cycle.
    merge_pkg(&eng, &tmp.0, "dev-libs/chain-1.0", "0/1", |img| {
        put(img, "/usr/lib64/libchain.so.1.2.3.4", &lib1);
        symlink(
            "libchain.so.1.2.3.4",
            img.join("usr/lib64/libchain.so.1.2.3"),
        )
        .unwrap();
        symlink("libchain.so.1.2.3", img.join("usr/lib64/libchain.so.1.2")).unwrap();
        symlink("libchain.so.1.2", img.join("usr/lib64/libchain.so.1")).unwrap();
        symlink("libchain.so.1", img.join("usr/lib64/libchain.so")).unwrap();
        symlink("libloop.so.1.a", img.join("usr/lib64/libloop.so.1")).unwrap();
        symlink("libloop.so.1", img.join("usr/lib64/libloop.so.1.a")).unwrap();
    });
    merge_pkg(&eng, &tmp.0, "app-misc/usechain-1.0", "0", |img| {
        put(img, "/usr/bin/usechain", &bin1);
    });

    let res = merge_pkg(&eng, &tmp.0, "dev-libs/chain-2.0", "0/2", |img| {
        put(img, "/usr/lib64/libchain.so.2.0", &lib2);
        symlink("libchain.so.2.0", img.join("usr/lib64/libchain.so.2")).unwrap();
    });

    // All intermediate hops + real object preserved; unversioned `.so` and cycle omitted!
    assert_eq!(
        res.preserved_libs,
        vec![
            PathBuf::from("/usr/lib64/libchain.so.1"),
            PathBuf::from("/usr/lib64/libchain.so.1.2"),
            PathBuf::from("/usr/lib64/libchain.so.1.2.3"),
            PathBuf::from("/usr/lib64/libchain.so.1.2.3.4"),
        ]
    );
    assert!(!cfg.root.join("usr/lib64/libchain.so").exists());

    // Registry reload / prune_non_existing keeps multi-hop chains AND merged-usr `/lib64/...` aliases!
    let reg_path = cfg.eroot.join("var/lib/portage/preserved_libs_registry");
    let mut reg = PreservedLibRegistry::load(&cfg.root, &reg_path).unwrap();
    assert_eq!(reg.entries["dev-libs/chain:0"].paths.len(), 4);

    // Register merges instead of overwriting existing `cp_slot`, and merged-usr `/lib64` alias survives prune.
    reg.register(
        "dev-libs/chain:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/chain-2.0".into(),
            counter: 99,
            paths: vec!["/lib64/libchain.so.1".into()],
        },
    );
    reg.prune_non_existing(&cfg.root);
    let paths = &reg.entries["dev-libs/chain:0"].paths;
    assert!(paths.contains(&"/usr/lib64/libchain.so.1.2.3.4".to_owned()));
    assert!(paths.contains(&"/lib64/libchain.so.1".to_owned()));

    // LinkageMap::find_unused_preserved_libs sees the multi-hop chain as STILL NEEDED.
    let lmap = LinkageMap::from_vdb(&cfg.vdb_dir).unwrap();
    assert!(
        lmap.find_unused_preserved_libs(&reg, &cfg.root, &[])
            .is_empty()
    );
}

#[test]
fn config_protect_longest_prefix_ordering_symlinks_and_future_parents() {
    let tmp = Tmp::new("protect-rules");
    let root = tmp.0.join("root");
    fs::create_dir_all(root.join("etc/env.d")).unwrap();
    fs::create_dir_all(root.join("usr/lib")).unwrap();
    fs::create_dir_all(root.join("run")).unwrap();
    fs::create_dir_all(root.join("var")).unwrap();
    symlink("usr/lib", root.join("lib")).unwrap();
    symlink("/run", root.join("var/run")).unwrap();

    // 1. More-specific rule BEFORE shorter parent rule MUST NOT be shrunk by `/etc`!
    let cp = ConfigProtect::new(
        &root,
        &[
            "/etc/env.d/99local".into(),
            "/etc".into(),
            "/lib".into(),
            "/var/run".into(),
            "/opt/future/nested/etc".into(), // parent does not exist yet!
        ],
        &["/etc/env.d".into()],
    );
    assert!(
        is_protected(&cp, &root.join("etc/env.d/99local")),
        "shorter parent /etc must never shrink more-specific /etc/env.d/99local"
    );
    assert!(!is_protected(&cp, &root.join("etc/env.d/50other")));
    assert!(is_protected(&cp, &root.join("etc/other.conf")));

    // 2. Portage `ConfigProtect` lexical matching with `ROOT`-confined dir-ness check
    //    (`MERGE-1`): logical paths under `/lib` and `/var/run` are protected (their
    //    symlinks resolve to directories inside `root`), while unrelated paths outside
    //    the declared prefixes (`/usr/lib`, `/run`) are NOT implicitly protected.
    assert!(is_protected(&cp, &root.join("lib/foo.conf")));
    assert!(!is_protected(&cp, &root.join("usr/lib/foo.conf")));
    assert!(is_protected(&cp, &root.join("var/run/app.conf")));
    assert!(!is_protected(&cp, &root.join("run/app.conf")));

    // 3. Non-existent future parent directory rule is retained!
    assert!(is_protected(
        &cp,
        &root.join("opt/future/nested/etc/app.conf")
    ));

    // 4. More-specific mask BEFORE shorter mask must not shrink `masked` either!
    let cp_mask = ConfigProtect::new(
        &root,
        &["/etc".into(), "/etc/env.d".into()],
        &["/etc/env.d/99skip".into(), "/etc/env.d".into()],
    );
    assert!(!is_protected(&cp_mask, &root.join("etc/env.d/99skip")));
}
