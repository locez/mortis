//! Wave-1 regression tests for `mortis-store` hardening fixes:
//! - `VDB-6`: `LockGuard::acquire_direct` / `try_acquire_direct` (`wantnewlockfile=False`)
//! - `VDB-5`: `#format=1`-aware `read_vdb_fields` / `read_vdb_field` / `read_vdb_consolidated_seed`
//! - `VDB-9b`: `ContentsKind::Fif` and `ContentsKind::Dev` parsing
//! - `VDB-4`: Prefix-aware `find_file_owners_in_eroot` and `vdb_packages_owning_in_eroot`

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_pms::Cpv;
use mortis_store::contents::{
    ContentsKind, find_file_owners, find_file_owners_in_eroot, parse_contents_line,
    read_vdb_contents,
};
use mortis_store::lock::LockGuard;
use mortis_store::vdb::{
    load_vdb, read_vdb_consolidated_seed, read_vdb_field, read_vdb_fields,
    vdb_packages_owning_in_eroot,
};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-store-hardening-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.0.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
        p
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stamp_consolidated_metadata(pkg_dir: &Path, body: &str) {
    let meta_path = pkg_dir.join("metadata");
    fs::write(&meta_path, body).unwrap();
    let st = fs::metadata(pkg_dir).unwrap();
    let mtime_ns = i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec());
    let mut full = fs::read_to_string(&meta_path).unwrap();
    full.push_str(&format!("#dir_mtime={mtime_ns}\n"));
    fs::write(&meta_path, full).unwrap();
}

#[test]
fn direct_lock_targets_file_without_sidecar_unlinks_never_and_interlocks_portage_lockf() {
    let tmp = TempRoot::new("direct-lock");
    let target = tmp.write("var/lib/portage/preserved_libs_registry", "{\"ok\":1}\n");

    let guard = LockGuard::acquire_direct(&target).unwrap();
    assert!(
        !LockGuard::lock_path(&target).exists(),
        "direct lock must not create .portage_lockfile sidecar"
    );
    assert!(
        LockGuard::try_acquire_direct(&target).unwrap().is_none(),
        "second direct lock must contend in-process"
    );
    drop(guard);

    // Dropping a direct lock MUST NOT unlink the target file or alter its contents!
    assert!(target.is_file());
    assert_eq!(fs::read_to_string(&target).unwrap(), "{\"ok\":1}\n");
    assert!(LockGuard::try_acquire_direct(&target).unwrap().is_some());

    // Cross-process interop against Python `fcntl.lockf` (exact Portage `wantnewlockfile=0`).
    if let Ok(mut child) = Command::new("python3")
        .arg("-c")
        .arg(
            "import fcntl, sys; \
             f = open(sys.argv[1], 'r+b'); \
             fcntl.lockf(f.fileno(), fcntl.LOCK_EX); \
             print('LOCKED', flush=True); \
             sys.stdin.read()",
        )
        .arg(&target)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = lines.by_ref().map_while(Result::ok).any(|l| l == "LOCKED");
        assert!(ready, "python helper failed to lock target");
        assert!(
            LockGuard::try_acquire_direct(&target).unwrap().is_none(),
            "direct OFD lock must conflict with Portage fcntl.lockf"
        );
        drop(child.stdin.take());
        lines.for_each(drop);
        assert!(child.wait().unwrap().success());
        assert!(LockGuard::try_acquire_direct(&target).unwrap().is_some());
    }
}

#[test]
fn vdb_field_readers_honor_consolidated_only_format1_and_stale_fallback() {
    let tmp = TempRoot::new("format1-reader");

    // 1. Consolidated-only `#format=1` VDB dir (`delete_individual=True`: no individual files!).
    let pkg_dir = tmp.0.join("var/db/pkg/dev-libs/onlymeta-1.0");
    fs::create_dir_all(&pkg_dir).unwrap();
    stamp_consolidated_metadata(
        &pkg_dir,
        "#format=1\n\
         CHOST=x86_64-pc-linux-gnu\n\
         COUNTER=77\n\
         DEFINED_PHASES=prerm postrm\n\
         PROVIDES=x86_64: libdemo.so.1\n\
         REQUIRES=x86_64: libc.so.6\n\
         RESTRICT=preserve-libs\n\
         SLOT=2/2\n",
    );

    assert_eq!(read_vdb_field(&pkg_dir, "SLOT").as_deref(), Some("2/2"));
    assert_eq!(read_vdb_field(&pkg_dir, "COUNTER").as_deref(), Some("77"));
    assert_eq!(
        read_vdb_field(&pkg_dir, "DEFINED_PHASES").as_deref(),
        Some("prerm postrm")
    );
    assert_eq!(
        read_vdb_field(&pkg_dir, "RESTRICT").as_deref(),
        Some("preserve-libs")
    );
    let fields = read_vdb_fields(&pkg_dir);
    assert_eq!(
        fields.get("CHOST").map(String::as_str),
        Some("x86_64-pc-linux-gnu")
    );
    assert_eq!(
        fields.get("PROVIDES").map(String::as_str),
        Some("x86_64: libdemo.so.1")
    );
    assert_eq!(
        fields.get("REQUIRES").map(String::as_str),
        Some("x86_64: libc.so.6")
    );

    // 2. Stale `#dir_mtime`: `read_vdb_field` falls back to individual files, while
    //    `read_vdb_consolidated_seed` still recovers the consolidated-only fields!
    let stale_dir = tmp.0.join("var/db/pkg/dev-libs/stale-1.0");
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(
        stale_dir.join("metadata"),
        "#format=1\nSLOT=9/9\nCOUNTER=55\n#dir_mtime=1\n",
    )
    .unwrap();
    fs::write(stale_dir.join("SLOT"), "3\n").unwrap();
    assert_eq!(read_vdb_field(&stale_dir, "SLOT").as_deref(), Some("3"));
    let seed = read_vdb_consolidated_seed(&stale_dir);
    assert_eq!(seed.get("COUNTER").map(String::as_str), Some("55"));
}

#[test]
fn contents_parses_fif_and_dev_entries_alongside_dir_obj_sym() {
    let tmp = TempRoot::new("fif-dev");
    let cpv: Cpv = "sys-apps/special-1.0".parse().unwrap();
    tmp.write(
        "var/db/pkg/sys-apps/special-1.0/CONTENTS",
        concat!(
            "dir /var/run/my app\n",
            "obj /usr/bin/my tool 0123456789abcdef0123456789abcdef 1700000001\n",
            "sym /usr/bin/link -> my tool 1700000002\n",
            "fif /var/run/my app/ctl.pipe\n",
            "dev /dev/null\n",
        ),
    );

    let fif = parse_contents_line("fif /var/run/ctl.pipe").unwrap();
    assert_eq!(fif.kind, ContentsKind::Fif);
    assert_eq!(fif.path, "/var/run/ctl.pipe");

    let dev = parse_contents_line("dev /dev/null").unwrap();
    assert_eq!(dev.kind, ContentsKind::Dev);
    assert_eq!(dev.path, "/dev/null");

    let entries = read_vdb_contents(&tmp.0, &cpv).unwrap();
    let kinds: Vec<ContentsKind> = entries.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            ContentsKind::Dir,
            ContentsKind::Obj,
            ContentsKind::Sym,
            ContentsKind::Fif,
            ContentsKind::Dev,
        ]
    );
    assert_eq!(entries[3].path, "/var/run/my app/ctl.pipe");
    assert_eq!(entries[4].path, "/dev/null");
}

#[test]
fn eprefix_find_file_owners_and_vdb_packages_owning_match_prefixed_contents() {
    let tmp = TempRoot::new("eprefix-owners");
    let root = tmp.0.join("sysroot");
    let eroot = root.join("opt/gentoo");
    fs::create_dir_all(eroot.join("usr/lib/modules/6.12")).unwrap();
    fs::create_dir_all(eroot.join("usr/bin")).unwrap();
    symlink("usr/lib", eroot.join("lib")).unwrap();

    // Package 1: regular binary + merged-usr library + kernel module under EPREFIX
    let p1 = eroot.join("var/db/pkg/sys-fs/zfs-2.4.4");
    fs::create_dir_all(&p1).unwrap();
    fs::write(p1.join("SLOT"), "0\n").unwrap();
    fs::write(
        p1.join("CONTENTS"),
        concat!(
            "obj /opt/gentoo/usr/bin/zpool 00000000000000000000000000000001 100\n",
            "obj /opt/gentoo/usr/lib/libzfs.so 00000000000000000000000000000002 100\n",
            "obj /opt/gentoo/usr/lib/modules/6.12/zfs.ko 00000000000000000000000000000003 100\n",
        ),
    )
    .unwrap();

    // Package 2: distribution kernel owning both modules and /usr/src/linux-* -> excluded
    let p2 = eroot.join("var/db/pkg/sys-kernel/dist-6.12");
    fs::create_dir_all(&p2).unwrap();
    fs::write(p2.join("SLOT"), "6.12\n").unwrap();
    fs::write(
        p2.join("CONTENTS"),
        concat!(
            "obj /opt/gentoo/usr/lib/modules/6.12/vmlinuz 00000000000000000000000000000004 100\n",
            "obj /opt/gentoo/usr/src/linux-6.12/Makefile 00000000000000000000000000000005 100\n",
        ),
    )
    .unwrap();

    let queries = vec![
        eroot.join("usr/bin/zpool").to_string_lossy().into_owned(),
        "/opt/gentoo/usr/bin/zpool".to_owned(),
        "/usr/bin/zpool".to_owned(),
        "/opt/gentoo/lib/libzfs.so".to_owned(),
    ];
    let res = find_file_owners_in_eroot(&root, &eroot, &queries).unwrap();
    for (q, hits) in &res {
        assert_eq!(
            hits.len(),
            1,
            "query '{q}' should match exactly 1 Prefix owner, got {hits:?}"
        );
        assert_eq!(hits[0].cpv.to_string(), "sys-fs/zfs-2.4.4");
    }

    // Single-arg `find_file_owners(&eroot, ...)` also matches when CONTENTS has full eroot prefix.
    let host_pfx = TempRoot::new("host-pfx");
    let pfx_str = host_pfx.0.to_string_lossy().into_owned();
    host_pfx.write(
        "var/db/pkg/app-misc/hi-1.0/CONTENTS",
        &format!("obj {pfx_str}/usr/bin/hi 00000000000000000000000000000009 100\n"),
    );
    let single = find_file_owners(&host_pfx.0, &[format!("{pfx_str}/usr/bin/hi")]).unwrap();
    assert_eq!(single[0].1.len(), 1);
    assert_eq!(single[0].1[0].cpv.to_string(), "app-misc/hi-1.0");

    // Prefix `@module-rebuild` via `vdb_packages_owning_in_eroot`.
    let vdb = load_vdb(&eroot).unwrap();
    let owners: Vec<String> =
        vdb_packages_owning_in_eroot(&root, &eroot, &vdb, &["/lib/modules"], &["/usr/src/linux*"])
            .into_iter()
            .map(|p| p.cpv.to_string())
            .collect();
    assert_eq!(owners, vec!["sys-fs/zfs-2.4.4"]);
}
