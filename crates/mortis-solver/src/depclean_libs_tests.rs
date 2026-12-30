use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::config::{PortageConfig, PreservedLib};
use mortis_store::sys::root_path::MAX_SYMLINK_HOPS;
use mortis_store::vdb::load_vdb;

use super::*;

struct TempRoot {
    dir: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-depclean-libs-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Builds a minimal valid ELF64 little-endian `ET_DYN` shared object with `DT_SONAME`.
fn make_minimal_elf64_so(soname: &str) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let soname_off = strtab.len() as u64;
    strtab.extend_from_slice(soname.as_bytes());
    strtab.push(0);

    let ehdr_sz = 64usize;
    let phdr_sz = 56usize;
    let phnum = 2usize;
    let dyn_off = ehdr_sz + phnum * phdr_sz;
    let dyn_entries: [(u64, u64); 4] = [
        (14, soname_off),          // DT_SONAME
        (5, 0),                    // DT_STRTAB (patched below)
        (10, strtab.len() as u64), // DT_STRSZ
        (0, 0),                    // DT_NULL
    ];
    let dyn_sz = dyn_entries.len() * 16;
    let str_off = dyn_off + dyn_sz;
    let total_sz = str_off + strtab.len();

    let mut buf = vec![0u8; total_sz];
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&(ehdr_sz as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&(ehdr_sz as u16).to_le_bytes());
    buf[54..56].copy_from_slice(&(phdr_sz as u16).to_le_bytes());
    buf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

    let p0 = ehdr_sz;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[p0 + 32..p0 + 40].copy_from_slice(&(total_sz as u64).to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&(total_sz as u64).to_le_bytes());

    let p1 = ehdr_sz + phdr_sz;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
    buf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&(dyn_sz as u64).to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&(dyn_sz as u64).to_le_bytes());

    for (i, (tag, val)) in dyn_entries.into_iter().enumerate() {
        let v = if tag == 5 { str_off as u64 } else { val };
        let o = dyn_off + i * 16;
        buf[o..o + 8].copy_from_slice(&tag.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&v.to_le_bytes());
    }
    buf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
    buf
}

fn write_consumer_vdb_pkg(root: &Path, cat: &str, pf: &str, needed_elf_2: &str) {
    let dir = root.join("var/db/pkg").join(cat).join(pf);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("EAPI"), "8\n").unwrap();
    fs::write(dir.join("SLOT"), "0\n").unwrap();
    fs::write(dir.join("COUNTER"), "1\n").unwrap();
    fs::write(dir.join("NEEDED.ELF.2"), needed_elf_2).unwrap();
}

fn config_with_preserved(root: &Path, paths: Vec<String>) -> PortageConfig {
    let mut cfg = PortageConfig {
        root: root.to_path_buf(),
        ..Default::default()
    };
    cfg.sets.preserved_rebuild.push(PreservedLib {
        key: "dev-libs/foo:0".into(),
        cpv: "dev-libs/foo-1.0".into(),
        counter: "1".into(),
        paths,
    });
    cfg
}

#[test]
fn intermediate_dir_absolute_symlink_escape_stays_confined_inside_root() {
    let tmp = TempRoot::new("abs-escape");
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(root.join("opt")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Host files outside `root`: a real ELF shared library and an ld.so.conf snippet.
    let outside_elf = outside.join("libescape.so.1");
    fs::write(&outside_elf, make_minimal_elf64_so("libescape.so.1")).unwrap();
    fs::write(outside.join("evil.conf"), "/evil/host/libdir\n").unwrap();
    fs::write(outside.join("host_ld.conf"), "/evil/direct/libdir\n").unwrap();

    let outside_dir_meta = fs::metadata(&outside).unwrap();
    let outside_dir_key = DirKey::Inode(outside_dir_meta.dev(), outside_dir_meta.ino());
    let outside_elf_meta = fs::metadata(&outside_elf).unwrap();
    let outside_inodes = HashSet::from([(outside_elf_meta.dev(), outside_elf_meta.ino())]);

    // Guest intermediate symlink escaping via absolute target to `outside`.
    symlink(&outside, root.join("opt/vendor")).unwrap();

    // 1. `dir_key` MUST stay confined (must NOT match host `outside` directory inode).
    let dk = dir_key(&root, "/opt/vendor");
    assert_eq!(dk, DirKey::Path("/opt/vendor".into()));
    assert_ne!(dk, outside_dir_key);

    // 2. `is_preserved_obj` MUST NOT stat or match the host ELF inode.
    assert!(!is_preserved_obj(
        &root,
        "/opt/vendor/libescape.so.1",
        &HashSet::new(),
        &outside_inodes
    ));

    // 3. `active_preserved_entry_paths` MUST NOT lstat/load host ELF through intermediate symlink.
    assert!(active_preserved_entry_paths(&root, &["/opt/vendor/libescape.so.1".into()]).is_empty());

    // 4. `default_lib_dir_keys` / `read_ld_so_conf` MUST NOT escape via include dir or file symlink.
    symlink(&outside, root.join("etc/ld.so.conf.d")).unwrap();
    fs::write(root.join("etc/ld.so.conf"), "include ld.so.conf.d/*.conf\n").unwrap();
    let cfg = config_with_preserved(&root, vec!["/opt/vendor/libescape.so.1".into()]);
    let defpaths = default_lib_dir_keys(&cfg, &root);
    assert!(
        !defpaths.contains(&DirKey::Path("/evil/host/libdir".into())),
        "ld.so.conf include dir symlink escaped root: {defpaths:?}"
    );

    // Also verify symlinked `/etc/ld.so.conf` itself cannot escape to host.
    fs::remove_file(root.join("etc/ld.so.conf")).unwrap();
    symlink(outside.join("host_ld.conf"), root.join("etc/ld.so.conf")).unwrap();
    let defpaths2 = default_lib_dir_keys(&cfg, &root);
    assert!(
        !defpaths2.contains(&DirKey::Path("/evil/direct/libdir".into())),
        "symlinked ld.so.conf escaped root: {defpaths2:?}"
    );

    // 5. `preserved_rebuild_consumers` MUST NOT read host ELF or report consumers.
    write_consumer_vdb_pkg(
        &root,
        "app-misc",
        "consumer-1.0",
        "x86_64;/usr/bin/app;;/opt/vendor;libescape.so.1;x86_64\n",
    );
    let vdb = load_vdb(&root).unwrap();
    assert!(
        preserved_rebuild_consumers(&cfg, &vdb).is_empty(),
        "preserved_rebuild_consumers must not scan host ELF via escaping symlink"
    );
}

#[test]
fn chained_intermediate_symlinks_resolve_inside_root() {
    let tmp = TempRoot::new("chained");
    let root = tmp.path().join("root");
    fs::create_dir_all(root.join("c")).unwrap();
    fs::create_dir_all(root.join("etc/ld.so.conf.d")).unwrap();
    symlink("/b", root.join("a")).unwrap();
    symlink("/c", root.join("b")).unwrap();

    let lib_disk = root.join("c/libfoo.so.1");
    fs::write(&lib_disk, make_minimal_elf64_so("libfoo.so.1")).unwrap();
    let c_meta = fs::metadata(root.join("c")).unwrap();
    let lib_meta = fs::metadata(&lib_disk).unwrap();

    assert_eq!(
        dir_key(&root, "/a"),
        DirKey::Inode(c_meta.dev(), c_meta.ino())
    );
    assert_eq!(dir_key(&root, "/a"), dir_key(&root, "/c"));

    let active = active_preserved_entry_paths(&root, &["/a/libfoo.so.1".into()]);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].0, "/a/libfoo.so.1");
    assert_eq!(active[0].1, lib_disk);
    assert_eq!(active[0].2, (lib_meta.dev(), lib_meta.ino()));

    let inodes = HashSet::from([(lib_meta.dev(), lib_meta.ino())]);
    assert!(is_preserved_obj(
        &root,
        "/a/libfoo.so.1",
        &HashSet::new(),
        &inodes
    ));

    // Include `/c` via `ld.so.conf` and verify `preserved_rebuild_consumers` matches consumer.
    fs::write(root.join("etc/ld.so.conf"), "include ld.so.conf.d/*.conf\n").unwrap();
    fs::write(root.join("etc/ld.so.conf.d/custom.conf"), "/c\n").unwrap();
    write_consumer_vdb_pkg(
        &root,
        "app-misc",
        "app-1.0",
        "x86_64;/usr/bin/app;;;libfoo.so.1;x86_64\n",
    );
    let cfg = config_with_preserved(&root, vec!["/a/libfoo.so.1".into()]);
    let vdb = load_vdb(&root).unwrap();
    let consumers = preserved_rebuild_consumers(&cfg, &vdb);
    assert_eq!(consumers, vec![0]);
}

#[test]
fn eloop_cycle_and_41_hop_chain_fail_closed_without_touching_host() {
    let tmp = TempRoot::new("eloop");
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(root.join("real_dir")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let outside_elf = outside.join("libhop.so.1");
    fs::write(&outside_elf, make_minimal_elf64_so("libhop.so.1")).unwrap();
    fs::write(outside.join("hop.conf"), "/evil/hop/libdir\n").unwrap();
    let outside_dir_meta = fs::metadata(&outside).unwrap();
    let outside_dir_key = DirKey::Inode(outside_dir_meta.dev(), outside_dir_meta.ino());
    let outside_elf_meta = fs::metadata(&outside_elf).unwrap();
    let outside_inodes = HashSet::from([(outside_elf_meta.dev(), outside_elf_meta.ino())]);

    // 2-node symlink cycle.
    symlink("/cyc_b", root.join("cyc_a")).unwrap();
    symlink("/cyc_a", root.join("cyc_b")).unwrap();

    // 41-hop chain: d0 -> d1 -> ... -> d39 -> real_dir (40 hops), then
    // real_dir/escape -> <outside> (41st hop -> ELOOP).
    for i in 0..MAX_SYMLINK_HOPS {
        let target = if i + 1 == MAX_SYMLINK_HOPS {
            "real_dir".to_owned()
        } else {
            format!("d{}", i + 1)
        };
        symlink(&target, root.join(format!("d{i}"))).unwrap();
    }
    symlink(&outside, root.join("real_dir/escape")).unwrap();

    // Verify 2-node cycle fails closed everywhere.
    assert_eq!(dir_key(&root, "/cyc_a"), DirKey::Path("/cyc_a".into()));
    assert!(!is_preserved_obj(
        &root,
        "/cyc_a/libhop.so.1",
        &HashSet::new(),
        &outside_inodes
    ));
    assert!(active_preserved_entry_paths(&root, &["/cyc_a/libhop.so.1".into()]).is_empty());

    // Verify 41st hop fails closed without matching host `outside` directory or ELF inode.
    let dk41 = dir_key(&root, "/d0/escape");
    assert_eq!(dk41, DirKey::Path("/d0/escape".into()));
    assert_ne!(dk41, outside_dir_key);
    assert!(!is_preserved_obj(
        &root,
        "/d0/escape/libhop.so.1",
        &HashSet::new(),
        &outside_inodes
    ));
    assert!(active_preserved_entry_paths(&root, &["/d0/escape/libhop.so.1".into()]).is_empty());

    // Verify `ld.so.conf` including cyclic and 41-hop targets fails closed.
    fs::write(
        root.join("etc/ld.so.conf"),
        "include /cyc_a/*.conf\ninclude /d0/escape/*.conf\n",
    )
    .unwrap();
    write_consumer_vdb_pkg(
        &root,
        "app-misc",
        "hop-app-1.0",
        "x86_64;/usr/bin/app;;/d0/escape;libhop.so.1;x86_64\n",
    );
    let cfg = config_with_preserved(
        &root,
        vec!["/cyc_a/libhop.so.1".into(), "/d0/escape/libhop.so.1".into()],
    );
    let defpaths = default_lib_dir_keys(&cfg, &root);
    assert!(!defpaths.contains(&DirKey::Path("/evil/hop/libdir".into())));
    let vdb = load_vdb(&root).unwrap();
    assert!(preserved_rebuild_consumers(&cfg, &vdb).is_empty());
}

#[test]
fn root_slash_normal_behavior_preserved() {
    let tmp = TempRoot::new("root-slash");
    let lib_dir = tmp.path().join("lib");
    let alias_dir = tmp.path().join("lib-link");
    fs::create_dir_all(&lib_dir).unwrap();
    symlink(&lib_dir, &alias_dir).unwrap();

    let elf = lib_dir.join("libslash.so.1");
    fs::write(&elf, make_minimal_elf64_so("libslash.so.1")).unwrap();

    let slash = Path::new("/");
    let dir_meta = fs::metadata(&lib_dir).unwrap();
    let elf_meta = fs::metadata(&elf).unwrap();
    let lib_dir_s = lib_dir.to_string_lossy().into_owned();
    let alias_dir_s = alias_dir.to_string_lossy().into_owned();
    let alias_elf_s = alias_dir
        .join("libslash.so.1")
        .to_string_lossy()
        .into_owned();

    assert_eq!(
        dir_key(slash, &lib_dir_s),
        DirKey::Inode(dir_meta.dev(), dir_meta.ino())
    );
    assert_eq!(dir_key(slash, &alias_dir_s), dir_key(slash, &lib_dir_s));

    let active = active_preserved_entry_paths(slash, std::slice::from_ref(&alias_elf_s));
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].2, (elf_meta.dev(), elf_meta.ino()));

    let inodes = HashSet::from([(elf_meta.dev(), elf_meta.ino())]);
    assert!(is_preserved_obj(
        slash,
        &alias_elf_s,
        &HashSet::new(),
        &inodes
    ));
}

#[test]
fn cross_root_vdb_and_needed_elf2_symlinks_cannot_escape_root() {
    let tmp = TempRoot::new("vdb-escape");
    let root = tmp.path().join("guest");
    let outside = tmp.path().join("host-secret");
    fs::create_dir_all(outside.join("vdb/app-misc/evil-1.0")).unwrap();
    fs::write(
        outside.join("vdb/app-misc/evil-1.0/NEEDED.ELF.2"),
        "x86_64;/usr/bin/evil;;/usr/lib64;libvdb.so.1;x86_64\n",
    )
    .unwrap();
    fs::write(
        outside.join("host-needed.txt"),
        "x86_64;/usr/bin/app;;/usr/lib64;libvdb.so.1;x86_64\n",
    )
    .unwrap();
    fs::write(outside.join("host-provides.txt"), "x86_64: libvdb.so.1\n").unwrap();
    fs::write(outside.join("host-requires.txt"), "x86_64: libvdb.so.1\n").unwrap();

    // Case A: `<root>/var/db/pkg` itself symlinks to an outside host VDB directory.
    fs::create_dir_all(root.join("var/db")).unwrap();
    fs::create_dir_all(root.join("usr/lib64")).unwrap();
    fs::write(
        root.join("usr/lib64/libvdb.so.1"),
        make_minimal_elf64_so("libvdb.so.1"),
    )
    .unwrap();
    symlink(outside.join("vdb"), root.join("var/db/pkg")).unwrap();

    // `confined_vdb_root` resets absolute symlink target inside `root` (where it does not exist),
    // never probing the host `outside/vdb` directory.
    assert!(confined_vdb_root(&root, &root).is_none());
    let cfg_a = config_with_preserved(&root, vec!["/usr/lib64/libvdb.so.1".into()]);
    let vdb_a = VdbIndex::from_packages(vec![mortis_store::vdb::VdbPkg {
        cpv: "app-misc/evil-1.0".parse().unwrap(),
        cpn: "app-misc/evil".parse().unwrap(),
        slot: "0".parse().unwrap(),
        eapi: "8".into(),
        keywords: Vec::new(),
        use_enabled: BTreeSet::new(),
        iuse: Vec::new(),
        iuse_effective: None,
        rdepend: String::new(),
        pdepend: String::new(),
        depend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        restrict: String::new(),
        properties: String::new(),
        license: String::new(),
        chost: String::new(),
        repo: "gentoo".into(),
        counter: 1,
        build_time: 0,
        build_id: None,
        size: 0,
        binpkg_md5: None,
        defined_phases: Vec::new(),
        description: String::new(),
        homepage: String::new(),
    }]);
    assert!(
        preserved_rebuild_consumers(&cfg_a, &vdb_a).is_empty(),
        "symlinked guest var/db/pkg must never read host VDB NEEDED.ELF.2"
    );

    // Case B: real guest VDB dir, but individual `NEEDED.ELF.2`, `PROVIDES`, `REQUIRES`,
    // and `<pf>` symlinks point outside `root`.
    fs::remove_file(root.join("var/db/pkg")).unwrap();
    let pkg_dir = root.join("var/db/pkg/app-misc/evil-1.0");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(pkg_dir.join("EAPI"), "8\n").unwrap();
    fs::write(pkg_dir.join("SLOT"), "0\n").unwrap();
    fs::write(pkg_dir.join("COUNTER"), "1\n").unwrap();
    symlink(
        outside.join("host-needed.txt"),
        pkg_dir.join("NEEDED.ELF.2"),
    )
    .unwrap();
    symlink(outside.join("host-provides.txt"), pkg_dir.join("PROVIDES")).unwrap();
    symlink(outside.join("host-requires.txt"), pkg_dir.join("REQUIRES")).unwrap();

    let vdb_b = load_vdb(&root).unwrap();
    assert!(
        preserved_rebuild_consumers(&cfg_a, &vdb_b).is_empty(),
        "symlinked NEEDED.ELF.2 must stay confined inside ROOT"
    );
    let objs = read_pkg_elf_objects(&root, &pkg_dir);
    assert!(
        objs.needed_entries.is_empty(),
        "read_pkg_elf_objects must not read host NEEDED.ELF.2"
    );
    assert!(
        objs.fallback_provides.is_empty() && objs.fallback_needs.is_empty(),
        "read_pkg_elf_objects must not read host PROVIDES/REQUIRES"
    );

    // Symlinked `<pf>` package dir escaping `root` also fails closed.
    let esc_pkg = root.join("var/db/pkg/app-misc/escaped-1.0");
    symlink(outside.join("vdb/app-misc/evil-1.0"), &esc_pkg).unwrap();
    let resolved_esc = resolve_in_root_path(&root, &esc_pkg, true).unwrap();
    assert!(
        resolved_esc.starts_with(&root),
        "escaped <pf> symlink must remain confined inside root"
    );
    assert!(
        read_pkg_elf_objects(&root, &resolved_esc)
            .needed_entries
            .is_empty()
    );
}

#[test]
fn vdb_elf_reader_honors_format1_precedence_unnormalized_paths_and_rejects_fifos() {
    let tmp = TempRoot::new("vdb-format1-fifo");
    let root = tmp.path().join("guest");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(
        outside.join("host-needed.txt"),
        "x86_64;/usr/bin/evil;;/usr/lib64;libescape.so.1;x86_64\n",
    )
    .unwrap();
    fs::write(
        outside.join("host-provides.txt"),
        "x86_64: libescape.so.1\n",
    )
    .unwrap();
    fs::write(
        outside.join("host-requires.txt"),
        "x86_64: libescape.so.2\n",
    )
    .unwrap();

    // (a) Fresh `#format=1` metadata wins even when PROVIDES is a symlink and REQUIRES
    //     is omitted from metadata (must NOT fall back to the symlinked REQUIRES file),
    //     and works with unnormalized `root` / `pkg_dir` (trailing `/` and `.`).
    let pkg_a = root.join("var/db/pkg/dev-libs/con-1.0");
    fs::create_dir_all(&pkg_a).unwrap();
    symlink(outside.join("host-provides.txt"), pkg_a.join("PROVIDES")).unwrap();
    symlink(outside.join("host-requires.txt"), pkg_a.join("REQUIRES")).unwrap();
    let meta_a = pkg_a.join("metadata");
    fs::write(&meta_a, "#format=1\nPROVIDES=x86_64: libfrommeta.so.1\n").unwrap();
    let st_a = fs::metadata(&pkg_a).unwrap();
    let mtime_a = i128::from(st_a.mtime()) * 1_000_000_000 + i128::from(st_a.mtime_nsec());
    fs::write(
        &meta_a,
        format!("#format=1\nPROVIDES=x86_64: libfrommeta.so.1\n#dir_mtime={mtime_a}\n"),
    )
    .unwrap();

    // (b) Unnormalized `root` and `pkg_dir` (trailing `/` and `.`).
    let unnorm_root = PathBuf::from(format!("{}/./", root.display()));
    let unnorm_pkg_a = PathBuf::from(format!("{}/./var/db/pkg/dev-libs/con-1.0/", root.display()));
    let objs_a = read_pkg_elf_objects(&unnorm_root, &unnorm_pkg_a);
    assert!(objs_a.needed_entries.is_empty());
    assert_eq!(
        objs_a.fallback_provides,
        BTreeSet::from([("x86_64".to_owned(), "libfrommeta.so.1".to_owned())])
    );
    assert!(
        objs_a.fallback_needs.is_empty(),
        "omitted REQUIRES in fresh #format=1 metadata must not fall back to symlink"
    );

    // Also verify unnormalized root/pkg_dir works when NEEDED.ELF.2 is a regular file.
    let pkg_b = root.join("var/db/pkg/app-misc/normal-1.0");
    fs::create_dir_all(&pkg_b).unwrap();
    fs::write(
        pkg_b.join("NEEDED.ELF.2"),
        "x86_64;/usr/bin/app;;;libfrommeta.so.1;x86_64\n",
    )
    .unwrap();
    let unnorm_pkg_b = PathBuf::from(format!(
        "{}/./var/db/pkg/app-misc/normal-1.0/",
        root.display()
    ));
    let objs_b = read_pkg_elf_objects(&unnorm_root, &unnorm_pkg_b);
    assert_eq!(objs_b.needed_entries.len(), 1);
    assert_eq!(objs_b.needed_entries[0].needed, vec!["libfrommeta.so.1"]);

    // (c) Symlink, FIFO, and directory on NEEDED.ELF.2 or fallback PROVIDES/REQUIRES
    //     neither hang nor escape ROOT.
    let pkg_c = root.join("var/db/pkg/app-misc/hazards-1.0");
    fs::create_dir_all(&pkg_c).unwrap();
    let mkfifo = |p: &Path| {
        assert!(
            std::process::Command::new("mkfifo")
                .arg(p)
                .status()
                .unwrap()
                .success()
        );
    };
    mkfifo(&pkg_c.join("NEEDED.ELF.2"));
    mkfifo(&pkg_c.join("PROVIDES"));
    fs::create_dir_all(pkg_c.join("REQUIRES")).unwrap();
    let objs_c = read_pkg_elf_objects(&root, &pkg_c);
    assert!(objs_c.needed_entries.is_empty());
    assert!(objs_c.fallback_provides.is_empty());
    assert!(objs_c.fallback_needs.is_empty());

    // In-root symlink on NEEDED.ELF.2 and fallback PROVIDES is also refused by O_NOFOLLOW.
    let pkg_d = root.join("var/db/pkg/app-misc/inroot-sym-1.0");
    fs::create_dir_all(&pkg_d).unwrap();
    fs::write(
        root.join("var/db/pkg/secret-provides"),
        "x86_64: libsecret.so.1\n",
    )
    .unwrap();
    symlink(pkg_b.join("NEEDED.ELF.2"), pkg_d.join("NEEDED.ELF.2")).unwrap();
    symlink(
        root.join("var/db/pkg/secret-provides"),
        pkg_d.join("PROVIDES"),
    )
    .unwrap();
    let objs_d = read_pkg_elf_objects(&root, &pkg_d);
    assert!(objs_d.needed_entries.is_empty());
    assert!(objs_d.fallback_provides.is_empty());
}
