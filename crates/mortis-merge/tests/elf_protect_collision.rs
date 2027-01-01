//! Pure-Rust integration tests for `mortis-merge` modules:
//! - `elf`: ELF32/ELF64 (LE+BE) `PT_DYNAMIC` scanner, `NEEDED.ELF.2`,
//!   `LinkageMap` preserve & prune lifecycle, and `PreservedLibRegistry` JSON.
//! - `protect`: `ConfigProtect`/`CONFIG_PROTECT_MASK`, 3-way MD5/symlink check,
//!   `.keep*` bypass, `ConfMem`, and `._cfgNNNN_` allocation & deduplication.
//! - `collision`: merged-usr `/lib64 -> usr/lib64` `ParentFileKey`,
//!   `ProtectOwned` vs `CollisionProtect`, `COLLISION_IGNORE`, `CONFIG_PROTECT`
//!   exemption, symlink-over-dir PMS ban, and preserved-lib handoff.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use md5::{Digest, Md5};
use mortis_merge::collision::{CollisionPolicy, canonical_parent_key, check_collisions};
use mortis_merge::elf::{
    LinkageMap, PreservedLibEntry, PreservedLibRegistry, format_needed_elf_2, parse_needed_elf_2,
    scan_elf_file, scan_image_elfs,
};
use mortis_merge::protect::{
    ConfMem, ConfigProtect, ProtectDecision, decide_protect, is_protected, new_protect_filename,
};
use mortis_merge::vdb_write::ContentsEntry;
use mortis_merge::{MergeConfig, MergeFeatures};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_tmp(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mortis-merge-solver-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn md5_hex(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    let mut s = String::with_capacity(32);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum ElfKind {
    Rel,
    Exec,
    Dyn,
    PieFlags,
    PieInterp,
}

/// Builds a minimal valid ELF32/ELF64 (LE/BE) object with `PT_LOAD`,
/// `PT_DYNAMIC` (plus optional `PT_INTERP` / `DF_1_PIE`), and `.dynstr`.
fn build_minimal_elf(
    is_64: bool,
    is_le: bool,
    kind: ElfKind,
    e_machine: u16,
    soname: Option<&str>,
    needed: &[&str],
    runpath: Option<&str>,
) -> Vec<u8> {
    let e_type: u16 = match kind {
        ElfKind::Rel => 1,
        ElfKind::Exec => 2,
        ElfKind::Dyn | ElfKind::PieFlags | ElfKind::PieInterp => 3,
    };
    let mut strtab: Vec<u8> = vec![0];
    let mut add_str = |s: &str| -> u64 {
        let off = strtab.len() as u64;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };
    let soname_off = soname.map(&mut add_str);
    let needed_offs: Vec<u64> = needed.iter().map(|s| add_str(s)).collect();
    let runpath_off = runpath.map(&mut add_str);

    let ehdr_sz: usize = if is_64 { 64 } else { 52 };
    let phdr_sz: usize = if is_64 { 56 } else { 32 };
    let phnum: usize = if kind == ElfKind::PieInterp { 3 } else { 2 };
    let dyn_off = ehdr_sz + phnum * phdr_sz;

    let mut dyn_entries: Vec<(u64, u64)> = needed_offs.into_iter().map(|o| (1, o)).collect();
    if let Some(off) = soname_off {
        dyn_entries.push((14, off)); // DT_SONAME
    }
    if let Some(off) = runpath_off {
        dyn_entries.push((29, off)); // DT_RUNPATH
    }
    if kind == ElfKind::PieFlags {
        dyn_entries.push((0x6fff_fffb, 0x0800_0000)); // DT_FLAGS_1 = DF_1_PIE
    }
    let dyn_step = if is_64 { 16 } else { 8 };
    // +3 for DT_STRTAB, DT_STRSZ, DT_NULL
    let dyn_sz = (dyn_entries.len() + 3) * dyn_step;
    let strtab_off = dyn_off + dyn_sz;
    let vaddr_base: u64 = 0x40_0000;
    let total_sz = strtab_off + strtab.len();

    dyn_entries.push((5, vaddr_base + strtab_off as u64)); // DT_STRTAB
    dyn_entries.push((10, strtab.len() as u64)); // DT_STRSZ
    dyn_entries.push((0, 0)); // DT_NULL

    let mut buf = vec![0u8; total_sz];
    let w_int = |b: &mut [u8], o: usize, v: u64, n: usize| {
        let raw = if is_le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        let src = if is_le { &raw[..n] } else { &raw[8 - n..] };
        b[o..o + n].copy_from_slice(src);
    };
    let w_sz = if is_64 { 8 } else { 4 };

    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = if is_64 { 2 } else { 1 };
    buf[5] = if is_le { 1 } else { 2 };
    buf[6] = 1;
    w_int(&mut buf, 16, u64::from(e_type), 2);
    w_int(&mut buf, 18, u64::from(e_machine), 2);
    w_int(&mut buf, 20, 1, 4);

    let (phoff_o, ehsz_o, phent_o, phnum_o) = if is_64 {
        (32, 52, 54, 56)
    } else {
        (28, 40, 42, 44)
    };
    w_int(&mut buf, phoff_o, ehdr_sz as u64, w_sz);
    w_int(&mut buf, ehsz_o, ehdr_sz as u64, 2);
    w_int(&mut buf, phent_o, phdr_sz as u64, 2);
    w_int(&mut buf, phnum_o, phnum as u64, 2);

    let write_phdr = |b: &mut [u8], base: usize, ptype: u32, off: u64, va: u64, sz: u64| {
        w_int(b, base, u64::from(ptype), 4);
        let (o1, o2, o3, o4) = if is_64 {
            (8, 16, 32, 40)
        } else {
            (4, 8, 16, 20)
        };
        w_int(b, base + o1, off, w_sz);
        w_int(b, base + o2, va, w_sz);
        w_int(b, base + o3, sz, w_sz);
        w_int(b, base + o4, sz, w_sz);
    };
    write_phdr(&mut buf, ehdr_sz, 1, 0, vaddr_base, total_sz as u64);
    write_phdr(
        &mut buf,
        ehdr_sz + phdr_sz,
        2,
        dyn_off as u64,
        vaddr_base + dyn_off as u64,
        dyn_sz as u64,
    );
    if kind == ElfKind::PieInterp {
        write_phdr(&mut buf, ehdr_sz + 2 * phdr_sz, 3, 0, vaddr_base, 0);
    }

    let half = dyn_step / 2;
    for (i, (tag, val)) in dyn_entries.into_iter().enumerate() {
        let off = dyn_off + i * dyn_step;
        w_int(&mut buf, off, tag, w_sz);
        w_int(&mut buf, off + half, val, w_sz);
    }

    buf[strtab_off..].copy_from_slice(&strtab);
    buf
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn obj(path: &str, md5: impl Into<String>) -> ContentsEntry {
    ContentsEntry::Obj {
        path: path.into(),
        md5: md5.into(),
        mtime_sec: 100,
    }
}

fn sym(path: &str, target: &str) -> ContentsEntry {
    ContentsEntry::Sym {
        path: path.into(),
        target: target.into(),
        mtime_sec: 100,
    }
}

fn elf64(kind: ElfKind, soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    build_minimal_elf(true, true, kind, 62, soname, needed, None)
}

fn elf64_so(soname: &str, needed: &[&str]) -> Vec<u8> {
    elf64(ElfKind::Dyn, Some(soname), needed)
}

fn elf64_bin(needed: &[&str], runpath: Option<&str>) -> Vec<u8> {
    build_minimal_elf(true, true, ElfKind::Exec, 62, None, needed, runpath)
}

#[test]
fn elf32_elf64_le_be_scanner_and_needed_elf_2_roundtrip() {
    let dir = fresh_tmp("elf-scan");
    let img = dir.join("image");

    let elf64_le = build_minimal_elf(
        true,
        true,
        ElfKind::Dyn,
        62,
        Some("libfoo.so.1"),
        &["libbar.so.2", "libc.so.6"],
        Some("$ORIGIN:/usr/lib64/custom"),
    );
    let elf32_le = build_minimal_elf(
        false,
        true,
        ElfKind::Dyn,
        3,
        Some("libfoo.so.1"),
        &["libc.so.6"],
        None,
    );
    let elf64_be = build_minimal_elf(true, false, ElfKind::Exec, 21, None, &["libc.so.6"], None);

    write_file(&img.join("usr/lib64/libfoo.so.1.0"), &elf64_le);
    write_file(
        &img.join("usr/lib64/libc.so.6"),
        &elf64(ElfKind::PieInterp, Some("libc.so.6"), &[]),
    );
    write_file(
        &img.join("usr/lib64/ext_mod.so"),
        &elf64(ElfKind::Dyn, None, &["libc.so.6"]),
    );
    write_file(&img.join("usr/lib/libfoo.so.1.0"), &elf32_le);
    write_file(
        &img.join("usr/bin/pie_flags"),
        &elf64(ElfKind::PieFlags, None, &["libc.so.6"]),
    );
    write_file(
        &img.join("usr/bin/pie_interp"),
        &elf64(ElfKind::PieInterp, None, &["libc.so.6"]),
    );
    write_file(&img.join("usr/bin/ppc64tool"), &elf64_be);
    write_file(
        &img.join("usr/lib64/obj.o"),
        &elf64(ElfKind::Rel, None, &[]),
    );
    write_file(&img.join("usr/share/readme.txt"), b"not an elf");
    symlink("libfoo.so.1.0", img.join("usr/lib64/libfoo.so.1")).unwrap();

    // Non-ELF and ET_REL return Ok(None).
    for rel in ["/usr/share/readme.txt", "/usr/lib64/obj.o"] {
        assert_eq!(scan_elf_file(&img.join(&rel[1..]), rel).unwrap(), None);
    }

    let scanned = scan_image_elfs(&img).unwrap();
    let expected = concat!(
        "X86_64;/usr/bin/pie_flags;;;libc.so.6;x86_64\n",
        "X86_64;/usr/bin/pie_interp;;;libc.so.6;x86_64\n",
        "PPC64;/usr/bin/ppc64tool;;;libc.so.6;ppc_64\n",
        "386;/usr/lib/libfoo.so.1.0;libfoo.so.1;;libc.so.6;x86_32\n",
        "X86_64;/usr/lib64/ext_mod.so;ext_mod.so;;libc.so.6;x86_64\n",
        "X86_64;/usr/lib64/libc.so.6;libc.so.6;;;x86_64\n",
        "X86_64;/usr/lib64/libfoo.so.1.0;libfoo.so.1;$ORIGIN:/usr/lib64/custom;libbar.so.2,libc.so.6;x86_64\n",
    );
    let text = format_needed_elf_2(&scanned);
    assert_eq!(text, expected);
    assert_eq!(parse_needed_elf_2(&text).unwrap(), scanned);

    let dash_rpath = "X86_64;/lib64/libc.so;libc.so;  -  ;;x86_64\n";
    let parsed_dash = parse_needed_elf_2(dash_rpath).unwrap();
    assert!(parsed_dash[0].runpaths.is_empty());
    assert!(parse_needed_elf_2("malformed;only;three\n").is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn linkage_map_and_preserved_libs_full_preserve_and_prune_lifecycle() {
    let root = fresh_tmp("preserved-libs");
    let vdb = root.join("var/db/pkg");
    let reg_path = root.join("var/lib/portage/preserved_libs_registry");

    // Live ELF files on disk: libfoo.so.1.0 (needs libdep.so.1), libdep.so.1.0, and consumer.
    let libdep_bytes = elf64_so("libdep.so.1", &[]);
    let libfoo_bytes = elf64_so("libfoo.so.1", &["libdep.so.1"]);
    let consumer_bytes = elf64_bin(&["libfoo.so.1"], None);
    write_file(&root.join("usr/lib64/libdep.so.1.0"), &libdep_bytes);
    write_file(&root.join("usr/lib64/libfoo.so.1.0"), &libfoo_bytes);
    symlink("libfoo.so.1.0", root.join("usr/lib64/libfoo.so.1")).unwrap();
    write_file(&root.join("usr/bin/consumer"), &consumer_bytes);

    // Populate VDB NEEDED.ELF.2 for foo-1.0, bar-1.0, and consumer-1.0.
    write_file(
        &vdb.join("dev-libs/foo-1.0/NEEDED.ELF.2"),
        b"X86_64;/usr/lib64/libfoo.so.1.0;libfoo.so.1;;libdep.so.1;x86_64\n",
    );
    write_file(
        &vdb.join("dev-libs/bar-1.0/NEEDED.ELF.2"),
        b"X86_64;/usr/lib64/libbar.so.1.0;libbar.so.1;;;x86_64\n",
    );
    write_file(
        &vdb.join("app-misc/consumer-1.0/NEEDED.ELF.2"),
        b"X86_64;/usr/bin/consumer;;;libfoo.so.1,libbar.so.1;x86_64\n",
    );

    let lmap = LinkageMap::from_vdb(&vdb).unwrap();
    assert_eq!(lmap.by_cpv.len(), 3);

    // (1) SONAME bump on foo-1.0 -> foo-2.0 preserves ONLY libfoo.so.1.0 and its
    //     `basename == soname` symlink (`libfoo.so.1`), never unversioned `.so` or minor links!
    let old_foo = vec![
        obj("/usr/lib64/libfoo.so.1.0", md5_hex(&libfoo_bytes)),
        sym("/usr/lib64/libfoo.so.1", "libfoo.so.1.0"),
        sym("/usr/lib64/libfoo.so.1.0.0", "libfoo.so.1.0"),
        sym("/usr/lib64/libfoo.so", "libfoo.so.1.0"),
    ];
    let new_foo = vec![
        obj("/usr/lib64/libfoo.so.2.0", "0".repeat(32)),
        sym("/usr/lib64/libfoo.so.2", "libfoo.so.2.0"),
    ];
    let preserved =
        lmap.find_preserved_libs(&root, &["dev-libs/foo-1.0".into()], &old_foo, &new_foo);
    assert_eq!(
        preserved,
        ["/usr/lib64/libfoo.so.1", "/usr/lib64/libfoo.so.1.0"]
    );

    // (2) Same-SONAME patch upgrade on bar-1.0 -> bar-1.1 (keeps libbar.so.1) preserves NOTHING!
    let old_bar = vec![
        obj("/usr/lib64/libbar.so.1.0", "1".repeat(32)),
        sym("/usr/lib64/libbar.so.1", "libbar.so.1.0"),
    ];
    let new_bar = vec![
        obj("/usr/lib64/libbar.so.1.1", "2".repeat(32)),
        sym("/usr/lib64/libbar.so.1", "libbar.so.1.1"),
    ];
    assert!(
        lmap.find_preserved_libs(&root, &["dev-libs/bar-1.0".into()], &old_bar, &new_bar)
            .is_empty()
    );

    // (3) PreservedLibRegistry tab-indented JSON store + load + pruneNonExisting parity.
    let mut reg = PreservedLibRegistry::default();
    reg.register(
        "dev-libs/foo:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/foo-1.0".into(),
            counter: 42,
            paths: preserved.clone(),
        },
    );
    reg.register(
        "dev-libs/dep:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/dep-1.0".into(),
            counter: 7,
            paths: vec!["/usr/lib64/libdep.so.1.0".into()],
        },
    );
    PreservedLibRegistry::store_standalone(&reg, &reg_path).unwrap();
    let json_text = fs::read_to_string(&reg_path).unwrap();
    assert!(json_text.contains("\t\"dev-libs/foo:0\": ["));
    assert!(json_text.contains("\"42\""));

    let reloaded = PreservedLibRegistry::load(&root, &reg_path).unwrap();
    assert_eq!(reloaded.entries.len(), 2);

    // (4) While consumer-1.0 needs libfoo.so.1 (which transitively needs preserved libdep.so.1),
    //     neither preserved library is unused!
    let mut lmap_after_foo = lmap.clone();
    lmap_after_foo.by_cpv.remove("dev-libs/foo-1.0");
    assert!(
        lmap_after_foo
            .find_unused_preserved_libs(&reloaded, &root, &[])
            .is_empty()
    );

    // (5) Once consumer-1.0 is upgraded (or excluded), BOTH foo and transitive dep become unused!
    let unused = lmap_after_foo.find_unused_preserved_libs(
        &reloaded,
        &root,
        &["app-misc/consumer-1.0".into()],
    );
    assert_eq!(
        unused.get("dev-libs/foo-1.0").unwrap(),
        &vec![
            "/usr/lib64/libfoo.so.1".to_owned(),
            "/usr/lib64/libfoo.so.1.0".to_owned(),
        ]
    );
    assert_eq!(
        unused.get("dev-libs/dep-1.0").unwrap(),
        &vec!["/usr/lib64/libdep.so.1.0".to_owned()]
    );

    // (6) Deleting the regular file causes prune_non_existing to drop its dangling symlink too!
    fs::remove_file(root.join("usr/lib64/libfoo.so.1.0")).unwrap();
    let pruned = PreservedLibRegistry::load(&root, &reg_path).unwrap();
    assert!(!pruned.entries.contains_key("dev-libs/foo:0"));
    assert!(pruned.entries.contains_key("dev-libs/dep:0"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn config_protect_three_way_confmem_keep_and_cfg_dedup() {
    let root = fresh_tmp("protect");
    fs::create_dir_all(root.join("etc/env.d")).unwrap();
    fs::create_dir_all(root.join("etc/conf.d")).unwrap();

    let cp = ConfigProtect::new(
        &root,
        &[
            "/etc".into(),
            "/var/lib".into(),
            "-/var/lib".into(),
            "/etc/env.d/special.conf".into(),
        ],
        &["/etc/env.d".into()],
    );
    assert!(is_protected(&cp, &root.join("etc/app.conf")));
    assert!(!is_protected(&cp, &root.join("etcfake/app.conf")));
    assert!(!is_protected(&cp, &root.join("etc/env.d/99foo")));
    assert!(is_protected(&cp, &root.join("etc/env.d/special.conf")));
    assert!(!is_protected(&cp, &root.join("var/lib/data")));

    let confmem_path = root.join("var/lib/portage/config");
    let mut confmem = ConfMem::load(&confmem_path).unwrap();
    assert!(confmem.entries.is_empty());

    let eval_f = |cm: &mut ConfMem, rel: &str, bytes: &[u8], inst: Option<&ContentsEntry>| {
        let dst = root.join(rel.trim_start_matches('/'));
        decide_protect(&cp, cm, true, false, &dst, rel, &md5_hex(bytes), None, inst).unwrap()
    };

    // Zero-byte `.keep*` file is never protected.
    write_file(&root.join("etc/conf.d/.keep_app-misc_demo-0"), b"edited");
    assert_eq!(
        eval_f(&mut confmem, "/etc/conf.d/.keep_app-misc_demo-0", b"", None),
        ProtectDecision::Overwrite
    );

    // (1) Untouched file on disk (`disk_md5 == installed_md5`) -> Overwrite!
    let dest = root.join("etc/app.conf");
    let (v1, v2, v3) = (b"version=1\n", b"version=2\n", b"version=3\n");
    write_file(&dest, v1);
    let inst_v1 = obj("/etc/app.conf", md5_hex(v1));
    assert_eq!(
        eval_f(&mut confmem, "/etc/app.conf", v2, Some(&inst_v1)),
        ProtectDecision::Overwrite
    );

    // (2) Admin modified file on disk -> allocates `._cfg0000_app.conf` & records in ConfMem.
    write_file(&dest, b"admin=custom\n");
    let cfg0 = root.join("etc/._cfg0000_app.conf");
    assert_eq!(
        eval_f(&mut confmem, "/etc/app.conf", v2, Some(&inst_v1)),
        ProtectDecision::Protect { dest: cfg0.clone() }
    );
    write_file(&cfg0, v2);

    ConfMem::store_standalone(&confmem, &confmem_path).unwrap();
    let mut confmem2 = ConfMem::load(&confmem_path).unwrap();
    assert_eq!(confmem2.entries.get("/etc/app.conf"), Some(&md5_hex(v2)));

    // (3) Identical update -> SkipConfMem; with `ignore_confmem=true` -> dedups to `._cfg0000_`!
    assert_eq!(
        eval_f(&mut confmem2, "/etc/app.conf", v2, Some(&inst_v1)),
        ProtectDecision::SkipConfMem
    );
    let dedup = decide_protect(
        &cp,
        &mut confmem2,
        true,
        true,
        &dest,
        "/etc/app.conf",
        &md5_hex(v2),
        None,
        Some(&inst_v1),
    )
    .unwrap();
    assert_eq!(dedup, ProtectDecision::Protect { dest: cfg0.clone() });

    // (4) New content v3 -> allocates `._cfg0001_app.conf`!
    assert_eq!(
        eval_f(&mut confmem2, "/etc/app.conf", v3, Some(&inst_v1)),
        ProtectDecision::Protect {
            dest: root.join("etc/._cfg0001_app.conf")
        }
    );

    // (5) Admin deleted previously installed config -> forces `._cfg0000_` (bug #523684)!
    let inst_del = obj("/etc/deleted.conf", md5_hex(v1));
    assert_eq!(
        eval_f(&mut confmem2, "/etc/deleted.conf", v2, Some(&inst_del)),
        ProtectDecision::Protect {
            dest: root.join("etc/._cfg0000_deleted.conf")
        }
    );

    // (6) Symlink protection & target deduplication.
    let sym_dest = root.join("etc/localtime");
    symlink("/usr/share/zoneinfo/Asia/Shanghai", &sym_dest).unwrap();
    let inst_sym = sym("/etc/localtime", "/usr/share/zoneinfo/UTC");
    let sym_new = "/usr/share/zoneinfo/Etc/UTC";
    let sym_cfg0 = root.join("etc/._cfg0000_localtime");
    let sym_dec = decide_protect(
        &cp,
        &mut confmem2,
        true,
        false,
        &sym_dest,
        "/etc/localtime",
        &md5_hex(sym_new.as_bytes()),
        Some(sym_new),
        Some(&inst_sym),
    )
    .unwrap();
    assert_eq!(
        sym_dec,
        ProtectDecision::Protect {
            dest: sym_cfg0.clone()
        }
    );
    symlink(sym_new, &sym_cfg0).unwrap();
    assert_eq!(
        new_protect_filename(&sym_dest, Some(sym_new), true).unwrap(),
        sym_cfg0
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn collision_merged_usr_ignore_protect_and_preserved_lib_handoff() {
    let dir = fresh_tmp("collision");
    let root = dir.join("root");
    let img = dir.join("image");
    let vdb = root.join("var/db/pkg");

    // Merged-usr layout: `/lib64 -> usr/lib64`.
    fs::create_dir_all(root.join("usr/lib64")).unwrap();
    symlink("usr/lib64", root.join("lib64")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("usr/share/ignored")).unwrap();
    fs::create_dir_all(root.join("usr/bin/dir_target")).unwrap();

    // Verify merged-usr ParentFileKey reconciles `/lib64/foo` == `/usr/lib64/foo`!
    assert_eq!(
        canonical_parent_key(&root.join("lib64/libself.so")).unwrap(),
        canonical_parent_key(&root.join("usr/lib64/libself.so")).unwrap()
    );

    // Live files on ROOT & incoming image files:
    for (base, rel, data) in [
        (&root, "usr/lib64/libself.so", &b"old-self"[..]),
        (&root, "usr/lib64/libforeign.so", b"foreign"),
        (&root, "usr/lib64/libpreserved.so.1", b"preserved"),
        (&root, "usr/bin/stray", b"unowned"),
        (&root, "usr/share/ignored/cache.pyc", b"pyc"),
        (&root, "etc/app.conf", b"protected-cfg"),
        (&img, "usr/lib64/libself.so", b"new-self"),
        (&img, "usr/lib64/libforeign.so", b"collide"),
        (&img, "usr/lib64/libpreserved.so.1", b"re-adopt"),
        (&img, "usr/bin/stray", b"collide-unowned"),
        (&img, "usr/share/ignored/cache.pyc", b"new-pyc"),
        (&img, "etc/app.conf", b"new-cfg"),
    ] {
        write_file(&base.join(rel), data);
    }

    // VDB records (pre-merged-usr `/lib64/...` paths):
    write_file(
        &vdb.join("dev-libs/self-1.0/CONTENTS"),
        b"obj /lib64/libself.so 00000000000000000000000000000000 100\n",
    );
    write_file(
        &vdb.join("dev-libs/foreign-1.0/CONTENTS"),
        b"obj /lib64/libforeign.so 11111111111111111111111111111111 100\n",
    );
    fs::create_dir_all(img.join("usr/bin")).unwrap();
    symlink("something", img.join("usr/bin/dir_target")).unwrap();

    let mut preserved = PreservedLibRegistry::default();
    preserved.register(
        "dev-libs/old:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/old-1.0".into(),
            counter: 9,
            paths: vec!["/lib64/libpreserved.so.1".into()],
        },
    );

    let config = MergeConfig {
        root: root.clone(),
        eroot: root.clone(),
        config_root: root.clone(),
        vdb_dir: vdb,
        tmpdir: dir.join("tmp"),
        config_protect: vec!["/etc".into()],
        config_protect_mask: Vec::new(),
        collision_ignore: vec!["*.py[co]".into(), "/usr/share/ignored".into()],
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    };

    let run = |pol| {
        check_collisions(
            &config,
            &img,
            pol,
            &["dev-libs/self-1.0".into()],
            &preserved,
        )
        .unwrap()
    };

    // (1) ProtectOwned: blocks foreign + sym-over-dir, allows unowned stray + replacing + ignored + protected,
    //     and routes preserved library into `preserved_lib_handoffs`!
    let rep_po = run(CollisionPolicy::ProtectOwned);
    let paths = |r: &mortis_merge::collision::CollisionReport| {
        r.collisions
            .iter()
            .map(|c| c.path.clone())
            .collect::<Vec<_>>()
    };
    let (p_dir, p_for, p_stray) = (
        root.join("usr/bin/dir_target"),
        root.join("usr/lib64/libforeign.so"),
        root.join("usr/bin/stray"),
    );
    assert_eq!(paths(&rep_po), [p_dir.clone(), p_for.clone()]);
    assert_eq!(
        rep_po.collisions[1].owner_cpv.as_deref(),
        Some("dev-libs/foreign-1.0")
    );
    assert_eq!(rep_po.preserved_lib_handoffs.len(), 1);
    let ho = &rep_po.preserved_lib_handoffs[0];
    assert_eq!(ho.path, root.join("usr/lib64/libpreserved.so.1"));
    assert_eq!(ho.preserved_lib_owner.as_deref(), Some("dev-libs/old-1.0"));

    // (2) CollisionProtect: ALSO blocks the unowned stray file (`owner_cpv == None`)!
    let rep_cp = run(CollisionPolicy::CollisionProtect);
    assert_eq!(paths(&rep_cp), [p_dir, p_stray, p_for]);
    assert_eq!(rep_cp.collisions[1].owner_cpv, None);
    assert_eq!(rep_cp.preserved_lib_handoffs.len(), 1);

    // (3) CollisionPolicy::None skips all collision checks.
    let rep_none = run(CollisionPolicy::None);
    assert!(rep_none.collisions.is_empty() && rep_none.preserved_lib_handoffs.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn linkage_map_honors_ld_so_conf_includes_runpath_and_merged_usr() {
    let root = fresh_tmp("ld-so-conf");
    let vdb = root.join("var/db/pkg");

    // Merged-usr `/lib64 -> usr/lib64`, with `/etc/ld.so.conf` including `ld.so.conf.d/*.conf`.
    fs::create_dir_all(root.join("usr/lib64")).unwrap();
    symlink("usr/lib64", root.join("lib64")).unwrap();
    write_file(
        &root.join("etc/ld.so.conf"),
        b"include ld.so.conf.d/*.conf\n",
    );
    write_file(&root.join("etc/ld.so.conf.d/00-lib64.conf"), b"/lib64\n");

    let libhidden = elf64_so("libhidden.so.1", &[]);
    let libint = elf64_so("libint.so.1", &[]);
    let libsys = elf64_so("libsys.so.1", &["libint.so.1"]);
    let libpriv = elf64_so("libpriv.so.1", &[]);
    let app = elf64_bin(&["libhidden.so.1", "libsys.so.1"], None);
    let tool = elf64_bin(&["libpriv.so.1"], Some("$ORIGIN/../lib"));

    write_file(&root.join("opt/hidden/lib/libhidden.so.1.0"), &libhidden);
    write_file(&root.join("usr/lib64/libint.so.1.0"), &libint);
    symlink("libint.so.1.0", root.join("usr/lib64/libint.so.1")).unwrap();
    write_file(&root.join("usr/lib64/libsys.so.1.0"), &libsys);
    symlink("libsys.so.1.0", root.join("usr/lib64/libsys.so.1")).unwrap();
    write_file(&root.join("opt/app/lib/libpriv.so.1.0"), &libpriv);
    symlink("libpriv.so.1.0", root.join("opt/app/lib/libpriv.so.1")).unwrap();
    write_file(&root.join("usr/bin/app"), &app);
    write_file(&root.join("opt/app/bin/tool"), &tool);

    write_file(
        &vdb.join("dev-libs/bundle-1.0/NEEDED.ELF.2"),
        concat!(
            "X86_64;/opt/hidden/lib/libhidden.so.1.0;libhidden.so.1;;;x86_64\n",
            "X86_64;/usr/lib64/libint.so.1.0;libint.so.1;;;x86_64\n",
            "X86_64;/usr/lib64/libsys.so.1.0;libsys.so.1;;libint.so.1;x86_64\n",
            "X86_64;/opt/app/lib/libpriv.so.1.0;libpriv.so.1;;;x86_64\n",
        )
        .as_bytes(),
    );
    write_file(
        &vdb.join("app-misc/app-1.0/NEEDED.ELF.2"),
        b"X86_64;/usr/bin/app;;;libhidden.so.1,libsys.so.1;x86_64\n",
    );
    write_file(
        &vdb.join("app-misc/tool-1.0/NEEDED.ELF.2"),
        b"X86_64;/opt/app/bin/tool;;$ORIGIN/../lib;libpriv.so.1;x86_64\n",
    );

    let lmap = LinkageMap::from_vdb(&vdb).unwrap();
    let old_bundle = vec![
        obj("/opt/hidden/lib/libhidden.so.1.0", md5_hex(&libhidden)),
        obj("/usr/lib64/libint.so.1.0", md5_hex(&libint)),
        sym("/usr/lib64/libint.so.1", "libint.so.1.0"),
        sym("/usr/lib64/libint.so", "libint.so.1.0"),
        obj("/usr/lib64/libsys.so.1.0", md5_hex(&libsys)),
        sym("/usr/lib64/libsys.so.1", "libsys.so.1.0"),
        sym("/usr/lib64/libsys.so", "libsys.so.1.0"),
        obj("/opt/app/lib/libpriv.so.1.0", md5_hex(&libpriv)),
        sym("/opt/app/lib/libpriv.so.1", "libpriv.so.1.0"),
        sym("/opt/app/lib/libpriv.so", "libpriv.so.1.0"),
    ];
    let preserved =
        lmap.find_preserved_libs(&root, &["dev-libs/bundle-1.0".into()], &old_bundle, &[]);
    // `/opt/hidden/lib` is NOT in `ld.so.conf` or any consumer RUNPATH -> omitted;
    // `/usr/lib64` matches `/lib64` in `ld.so.conf` via merged-usr (and `libsys` transitively
    // pulls intra-pkg `libint`); `/opt/app/lib` matches `tool`'s `$ORIGIN/../lib` RUNPATH;
    // unversioned `.so` symlinks are NEVER preserved!
    assert_eq!(
        preserved,
        [
            "/opt/app/lib/libpriv.so.1",
            "/opt/app/lib/libpriv.so.1.0",
            "/usr/lib64/libint.so.1",
            "/usr/lib64/libint.so.1.0",
            "/usr/lib64/libsys.so.1",
            "/usr/lib64/libsys.so.1.0",
        ]
    );

    let mut reg = PreservedLibRegistry::default();
    reg.register(
        "dev-libs/bundle:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/bundle-1.0".into(),
            counter: 1,
            paths: vec![
                "/opt/hidden/lib/libhidden.so.1.0".into(),
                "/opt/app/lib/libpriv.so.1.0".into(),
                "/opt/app/lib/libpriv.so.1".into(),
            ],
        },
    );
    let mut lmap_post = lmap.clone();
    lmap_post.by_cpv.remove("dev-libs/bundle-1.0");
    // `libhidden` is outside `app`'s search paths -> unused immediately; `libpriv` still used by `tool`!
    let unused_now = lmap_post.find_unused_preserved_libs(&reg, &root, &[]);
    assert_eq!(
        unused_now.get("dev-libs/bundle-1.0").unwrap(),
        &vec!["/opt/hidden/lib/libhidden.so.1.0".to_owned()]
    );
    // Removing `tool` makes `libpriv` (and its SONAME symlink) unused too.
    let unused_after =
        lmap_post.find_unused_preserved_libs(&reg, &root, &["app-misc/tool-1.0".into()]);
    assert_eq!(
        unused_after.get("dev-libs/bundle-1.0").unwrap(),
        &vec![
            "/opt/app/lib/libpriv.so.1".to_owned(),
            "/opt/app/lib/libpriv.so.1.0".to_owned(),
            "/opt/hidden/lib/libhidden.so.1.0".to_owned(),
        ]
    );

    let _ = fs::remove_dir_all(&root);
}
