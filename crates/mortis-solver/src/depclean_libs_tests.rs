use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::config::{PortageConfig, PreservedLib};
use mortis_store::snapshot::collect_elf_linkage;
use mortis_store::sys::root_path::{MAX_SYMLINK_HOPS, resolve_in_root_path};
use mortis_store::vdb::{VdbIndex, load_vdb};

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

    let outside_elf = outside.join("libescape.so.1");
    fs::write(&outside_elf, make_minimal_elf64_so("libescape.so.1")).unwrap();
    fs::write(outside.join("evil.conf"), "/evil/host/libdir\n").unwrap();
    fs::write(outside.join("host_ld.conf"), "/evil/direct/libdir\n").unwrap();

    symlink(&outside, root.join("opt/vendor")).unwrap();
    symlink(&outside, root.join("etc/ld.so.conf.d")).unwrap();
    fs::write(root.join("etc/ld.so.conf"), "include ld.so.conf.d/*.conf\n").unwrap();
    write_consumer_vdb_pkg(
        &root,
        "app-misc",
        "consumer-1.0",
        "x86_64;/usr/bin/app;;/opt/vendor;libescape.so.1;x86_64\n",
    );

    let cfg = config_with_preserved(&root, vec!["/opt/vendor/libescape.so.1".into()]);
    let vdb = load_vdb(&root).unwrap();
    let elf = collect_elf_linkage(&cfg, &vdb);
    assert!(
        !elf.default_lib_dirs
            .iter()
            .any(|d| d == "/evil/host/libdir"),
        "ld.so.conf include dir symlink escaped root: {:?}",
        elf.default_lib_dirs
    );
    assert!(
        preserved_rebuild_consumers(Some(&elf)).is_empty(),
        "preserved_rebuild_consumers must not scan host ELF via escaping symlink"
    );

    fs::remove_file(root.join("etc/ld.so.conf")).unwrap();
    symlink(outside.join("host_ld.conf"), root.join("etc/ld.so.conf")).unwrap();
    let elf2 = collect_elf_linkage(&cfg, &vdb);
    assert!(
        !elf2
            .default_lib_dirs
            .iter()
            .any(|d| d == "/evil/direct/libdir"),
        "symlinked ld.so.conf escaped root: {:?}",
        elf2.default_lib_dirs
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
    let elf = collect_elf_linkage(&cfg, &vdb);
    assert_eq!(elf.canonical_dir("/a"), elf.canonical_dir("/c"));
    assert_eq!(preserved_rebuild_consumers(Some(&elf)), vec![0]);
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

    symlink("/cyc_b", root.join("cyc_a")).unwrap();
    symlink("/cyc_a", root.join("cyc_b")).unwrap();

    for i in 0..MAX_SYMLINK_HOPS {
        let target = if i + 1 == MAX_SYMLINK_HOPS {
            "real_dir".to_owned()
        } else {
            format!("d{}", i + 1)
        };
        symlink(&target, root.join(format!("d{i}"))).unwrap();
    }
    symlink(&outside, root.join("real_dir/escape")).unwrap();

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
    let vdb = load_vdb(&root).unwrap();
    let elf = collect_elf_linkage(&cfg, &vdb);
    assert!(!elf.default_lib_dirs.iter().any(|d| d == "/evil/hop/libdir"));
    assert!(preserved_rebuild_consumers(Some(&elf)).is_empty());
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

    fs::create_dir_all(root.join("var/db")).unwrap();
    fs::create_dir_all(root.join("usr/lib64")).unwrap();
    fs::write(
        root.join("usr/lib64/libvdb.so.1"),
        make_minimal_elf64_so("libvdb.so.1"),
    )
    .unwrap();
    symlink(outside.join("vdb"), root.join("var/db/pkg")).unwrap();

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
    let elf_a = collect_elf_linkage(&cfg_a, &vdb_a);
    assert!(
        preserved_rebuild_consumers(Some(&elf_a)).is_empty(),
        "symlinked guest var/db/pkg must never read host VDB NEEDED.ELF.2"
    );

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
    let elf_b = collect_elf_linkage(&cfg_a, &vdb_b);
    assert!(
        preserved_rebuild_consumers(Some(&elf_b)).is_empty(),
        "symlinked NEEDED.ELF.2 must stay confined inside ROOT"
    );
    assert!(elf_b.packages[0].needed_entries.is_empty());
    assert!(
        elf_b.packages[0].fallback_provides.is_empty()
            && elf_b.packages[0].fallback_needs.is_empty()
    );

    let esc_pkg = root.join("var/db/pkg/app-misc/escaped-1.0");
    symlink(outside.join("vdb/app-misc/evil-1.0"), &esc_pkg).unwrap();
    let resolved_esc = resolve_in_root_path(&root, &esc_pkg, true).unwrap();
    assert!(resolved_esc.starts_with(&root));
}

#[test]
fn vdb_elf_reader_honors_format1_precedence_and_rejects_fifos() {
    let tmp = TempRoot::new("vdb-format1-fifo");
    let root = tmp.path().join("guest");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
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

    let pkg_a = root.join("var/db/pkg/dev-libs/con-1.0");
    fs::create_dir_all(&pkg_a).unwrap();
    fs::write(pkg_a.join("EAPI"), "8\n").unwrap();
    fs::write(pkg_a.join("SLOT"), "0\n").unwrap();
    fs::write(pkg_a.join("COUNTER"), "1\n").unwrap();
    symlink(outside.join("host-provides.txt"), pkg_a.join("PROVIDES")).unwrap();
    symlink(outside.join("host-requires.txt"), pkg_a.join("REQUIRES")).unwrap();
    let meta_a = pkg_a.join("metadata");
    fs::write(
        &meta_a,
        "#format=1\nEAPI=8\nSLOT=0\nCOUNTER=1\nPROVIDES=x86_64: libfrommeta.so.1\n",
    )
    .unwrap();
    let st_a = fs::metadata(&pkg_a).unwrap();
    let mtime_a = i128::from(st_a.mtime()) * 1_000_000_000 + i128::from(st_a.mtime_nsec());
    fs::write(
        &meta_a,
        format!(
            "#format=1\nEAPI=8\nSLOT=0\nCOUNTER=1\nPROVIDES=x86_64: libfrommeta.so.1\n#dir_mtime={mtime_a}\n"
        ),
    )
    .unwrap();

    let pkg_c = root.join("var/db/pkg/app-misc/hazards-1.0");
    fs::create_dir_all(&pkg_c).unwrap();
    fs::write(pkg_c.join("EAPI"), "8\n").unwrap();
    fs::write(pkg_c.join("SLOT"), "0\n").unwrap();
    fs::write(pkg_c.join("COUNTER"), "2\n").unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(pkg_c.join("NEEDED.ELF.2"))
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("mkfifo")
            .arg(pkg_c.join("PROVIDES"))
            .status()
            .unwrap()
            .success()
    );
    fs::create_dir_all(pkg_c.join("REQUIRES")).unwrap();

    let cfg = PortageConfig {
        root: root.clone(),
        ..Default::default()
    };
    let vdb = load_vdb(&root).unwrap();
    let elf = collect_elf_linkage(&cfg, &vdb);
    let idx_a = vdb
        .packages
        .iter()
        .position(|p| p.cpv.package == "con")
        .unwrap();
    let idx_c = vdb
        .packages
        .iter()
        .position(|p| p.cpv.package == "hazards")
        .unwrap();
    assert_eq!(
        elf.packages[idx_a].fallback_provides,
        BTreeSet::from([("x86_64".to_owned(), "libfrommeta.so.1".to_owned())])
    );
    assert!(elf.packages[idx_a].fallback_needs.is_empty());
    assert!(elf.packages[idx_c].needed_entries.is_empty());
    assert!(elf.packages[idx_c].fallback_provides.is_empty());
    assert!(elf.packages[idx_c].fallback_needs.is_empty());
}
