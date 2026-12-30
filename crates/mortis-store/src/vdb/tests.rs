use super::*;
use std::sync::atomic::AtomicU64;

pub(super) struct TempVdb(pub(super) PathBuf);

impl TempVdb {
    pub(super) fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-vdb-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(super) fn write(&self, rel: &str, content: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }
}

impl Drop for TempVdb {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn honors_fresh_metadata_and_falls_back_when_stale_or_absent() {
    let tmp = TempVdb::new("mixed");

    // 1. Fresh consolidated metadata (#format=1 + exact #dir_mtime)
    let fresh_dir = tmp.0.join("var/db/pkg/sys-libs/pam-1.7.4");
    fs::create_dir_all(&fresh_dir).unwrap();
    tmp.write(
        "var/db/pkg/sys-libs/pam-1.7.4/IUSE_EFFECTIVE",
        "nls amd64\n",
    );
    tmp.write("var/db/pkg/sys-libs/pam-1.7.4/SIZE", "123456\n");
    tmp.write("var/db/pkg/sys-libs/pam-1.7.4/BINPKGMD5", "deadbeef\n");
    // Write individual files that DIFFER from metadata to prove fast path ran!
    tmp.write("var/db/pkg/sys-libs/pam-1.7.4/SLOT", "99\n");
    tmp.write("var/db/pkg/sys-libs/pam-1.7.4/CHOST", "wrong-chost\n");
    tmp.write(
        "var/db/pkg/sys-libs/pam-1.7.4/PROVIDES",
        "x86_64: libwrong.so.1\n",
    );
    tmp.write(
        "var/db/pkg/sys-libs/pam-1.7.4/REQUIRES",
        "x86_64: libwrongreq.so.1\n",
    );
    let meta_path = fresh_dir.join("metadata");
    fs::write(
        &meta_path,
        "#format=1\nEAPI=8\nSLOT=0/2\nCHOST=x86_64-pc-linux-gnu\nPROVIDES=x86_64: libpam.so.0\nREQUIRES=x86_64: libc.so.6\nUSE=nls amd64\nIUSE=nls\nRDEPEND=sys-libs/gdbm:0/6=\nDESCRIPTION=Linux-PAM (Pluggable Authentication Modules)\nHOMEPAGE=https://github.com/linux-pam/linux-pam\nPROPERTIES=live interactive\nCOUNTER=42\nBUILD_TIME=1700000000\nBUILD_ID=3\nrepository=gentoo\n",
    )
    .unwrap();
    // Stamp #dir_mtime AFTER all directory mutations (just like Portage!).
    let st = fs::metadata(&fresh_dir).unwrap();
    let mtime_ns = i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec());
    let mut meta = fs::read_to_string(&meta_path).unwrap();
    meta.push_str(&format!("#dir_mtime={mtime_ns}\n"));
    fs::write(&meta_path, meta).unwrap();

    // 2. Stale metadata (#dir_mtime mismatch -> falls back to individual files)
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/metadata",
        "#format=1\nSLOT=wrong\nCHOST=stale-chost\n#dir_mtime=1\n",
    );
    tmp.write("var/db/pkg/dev-libs/stale-1.0/SLOT", "0/5\n");
    tmp.write("var/db/pkg/dev-libs/stale-1.0/EAPI", "8\n");
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/CHOST",
        "aarch64-unknown-linux-gnu\n",
    );
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/PROVIDES",
        "arm_64: libstale.so.1\n",
    );
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/REQUIRES",
        "arm_64: libc.so.6\n",
    );
    tmp.write("var/db/pkg/dev-libs/stale-1.0/USE", "ssl\n");
    tmp.write("var/db/pkg/dev-libs/stale-1.0/repository", "overlay\n");
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/DESCRIPTION",
        "Legacy standalone description\n",
    );
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/HOMEPAGE",
        "https://example.invalid/stale\n",
    );
    tmp.write("var/db/pkg/dev-libs/stale-1.0/PROPERTIES", "live\n");

    // 3. Minimal entry with absent DESCRIPTION/HOMEPAGE/PROPERTIES/CHOST/PROVIDES/REQUIRES defaults to empty strings
    tmp.write("var/db/pkg/dev-libs/minimal-1.0/SLOT", "0\n");

    // 4. -MERGING- directory must be skipped
    tmp.write("var/db/pkg/dev-libs/-MERGING-tmp-1.0/SLOT", "0\n");

    let idx = load_vdb(&tmp.0).unwrap();
    assert_eq!(idx.len(), 3);

    let pam = idx.find(&"sys-libs/pam-1.7.4".parse().unwrap()).unwrap();
    assert_eq!(pam.slot.slot, "0");
    assert_eq!(pam.slot.subslot.as_deref(), Some("2"));
    assert_eq!(pam.chost, "x86_64-pc-linux-gnu");
    assert_eq!(
        read_vdb_field(&fresh_dir, "PROVIDES").as_deref(),
        Some("x86_64: libpam.so.0")
    );
    assert_eq!(
        read_vdb_field(&fresh_dir, "REQUIRES").as_deref(),
        Some("x86_64: libc.so.6")
    );
    assert_eq!(pam.counter, 42);
    assert_eq!(pam.build_id, Some(3));
    assert_eq!(pam.size, 123_456);
    assert_eq!(pam.binpkg_md5.as_deref(), Some("deadbeef"));
    assert_eq!(
        pam.description,
        "Linux-PAM (Pluggable Authentication Modules)"
    );
    assert_eq!(pam.homepage, "https://github.com/linux-pam/linux-pam");
    assert_eq!(pam.properties, "live interactive");
    assert!(pam.use_enabled.contains("nls"));
    assert!(pam.iuse_effective.as_ref().unwrap().contains("amd64"));

    let stale = idx.find(&"dev-libs/stale-1.0".parse().unwrap()).unwrap();
    assert_eq!(stale.slot.subslot.as_deref(), Some("5"));
    let stale_dir = tmp.0.join("var/db/pkg/dev-libs/stale-1.0");
    assert_eq!(stale.chost, "aarch64-unknown-linux-gnu");
    assert_eq!(
        read_vdb_field(&stale_dir, "PROVIDES").as_deref(),
        Some("arm_64: libstale.so.1")
    );
    assert_eq!(
        read_vdb_field(&stale_dir, "REQUIRES").as_deref(),
        Some("arm_64: libc.so.6")
    );
    assert_eq!(stale.repo, "overlay");
    assert_eq!(stale.description, "Legacy standalone description");
    assert_eq!(stale.homepage, "https://example.invalid/stale");
    assert_eq!(stale.properties, "live");
    assert_eq!(stale.size, 0);

    let minimal = idx.find(&"dev-libs/minimal-1.0".parse().unwrap()).unwrap();
    assert!(minimal.chost.is_empty());
    assert!(minimal.description.is_empty());
    assert!(minimal.homepage.is_empty());
    assert!(minimal.properties.is_empty());
}

#[test]
fn corrupt_or_empty_vdb_slot_coerces_to_slot_zero_instead_of_dropping_package() {
    let tmp = TempVdb::new("corrupt-slot");
    tmp.write("var/db/pkg/app-misc/badslot-1.0/SLOT", "not/a/valid/slot\n");
    tmp.write("var/db/pkg/app-misc/badslot-1.0/EAPI", "8\n");
    tmp.write("var/db/pkg/app-misc/emptyslot-1.0/SLOT", "   \n");
    tmp.write("var/db/pkg/app-misc/emptyslot-1.0/EAPI", "8\n");

    let idx = load_vdb(&tmp.0).unwrap();
    assert_eq!(idx.len(), 2);

    let bad_cpv: Cpv = "app-misc/badslot-1.0".parse().unwrap();
    let bad = idx.find(&bad_cpv).expect("badslot must not be dropped");
    assert_eq!(bad.slot.slot, "0");
    assert_eq!(bad.slot.subslot, None);
    assert!(
        idx.warnings
            .iter()
            .any(|w| w.contains("app-misc/badslot-1.0") && w.contains("defaulting to '0'")),
        "expected warning for corrupt SLOT, got {:?}",
        idx.warnings
    );

    let single = load_vdb_pkg(&tmp.0, &bad_cpv)
        .unwrap()
        .expect("load_vdb_pkg must also coerce corrupt SLOT to 0");
    assert_eq!(single, *bad);

    let empty = idx
        .find(&"app-misc/emptyslot-1.0".parse().unwrap())
        .expect("emptyslot must load");
    assert_eq!(empty.slot.slot, "0");
    assert_eq!(empty.slot.subslot, None);
}

#[test]
fn load_vdb_names_handles_missing_dir_skips_merging_and_reads_lazy_metadata() {
    // 1. Missing /var/db/pkg returns empty index cleanly.
    let empty = TempVdb::new("shallow-missing");
    let empty_idx = load_vdb_names(&empty.0).unwrap();
    assert!(empty_idx.by_cpn.is_empty());
    assert!(
        empty_idx
            .get(&"sys-apps/coreutils".parse().unwrap())
            .is_empty()
    );

    // 2. Populated VDB with >4 categories (exercises parallel branch),
    //    multi-version slot sorting, -MERGING- / hidden / non-CPV skips,
    //    fresh #format=1 metadata, stale #format=1 fallback, and legacy files.
    let tmp = TempVdb::new("shallow");

    // Fresh #format=1 consolidated metadata (differs from individual files to prove fast path).
    let fresh_dir = tmp.0.join("var/db/pkg/sys-libs/pam-1.7.4");
    fs::create_dir_all(&fresh_dir).unwrap();
    tmp.write("var/db/pkg/sys-libs/pam-1.7.4/repository", "wrong-repo\n");
    tmp.write("var/db/pkg/sys-libs/pam-1.7.4/DESCRIPTION", "wrong desc\n");
    let meta_path = fresh_dir.join("metadata");
    fs::write(
        &meta_path,
        "#format=1\nrepository=gentoo\nDESCRIPTION=Linux-PAM modules\n",
    )
    .unwrap();
    let st = fs::metadata(&fresh_dir).unwrap();
    let mtime_ns = dir_mtime_ns(&st);
    let mut meta = fs::read_to_string(&meta_path).unwrap();
    meta.push_str(&format!("#dir_mtime={mtime_ns}\n"));
    fs::write(&meta_path, meta).unwrap();

    // Stale #format=1 metadata falls back to individual files.
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/metadata",
        "#format=1\nrepository=stale\nDESCRIPTION=stale\n#dir_mtime=1\n",
    );
    tmp.write("var/db/pkg/dev-libs/stale-1.0/repository", "overlay\n");
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/DESCRIPTION",
        "Legacy fallback description\n",
    );

    // Legacy individual files + multi-version sorting.
    tmp.write("var/db/pkg/dev-lang/python-3.13.1/repository", "gentoo\n");
    tmp.write(
        "var/db/pkg/dev-lang/python-3.13.1/DESCRIPTION",
        "Python 3.13\n",
    );
    tmp.write("var/db/pkg/dev-lang/python-3.12.8/repository", "gentoo\n");
    tmp.write(
        "var/db/pkg/dev-lang/python-3.12.8/DESCRIPTION",
        "Python 3.12\n",
    );

    // Extra categories (>4 total) plus minimal entry with missing files.
    fs::create_dir_all(tmp.0.join("var/db/pkg/app-misc/minimal-1.0")).unwrap();
    fs::create_dir_all(tmp.0.join("var/db/pkg/sys-apps/coreutils-9.5")).unwrap();

    // Entries that MUST be skipped.
    fs::create_dir_all(tmp.0.join("var/db/pkg/sys-apps/-MERGING-coreutils-9.6")).unwrap();
    fs::create_dir_all(tmp.0.join("var/db/pkg/sys-apps/.hidden-1.0")).unwrap();
    fs::create_dir_all(tmp.0.join("var/db/pkg/sys-apps/not-a-cpv")).unwrap();
    tmp.write("var/db/pkg/sys-apps/plain-file-1.0", "not a dir\n");
    fs::create_dir_all(tmp.0.join("var/db/pkg/.hidden-cat/pkg-1.0")).unwrap();

    let shallow = load_vdb_names(&tmp.0).unwrap();
    assert_eq!(shallow.by_cpn.len(), 5);

    let py_cpn: Cpn = "dev-lang/python".parse().unwrap();
    let py_cpvs = shallow.get(&py_cpn);
    assert_eq!(
        py_cpvs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        vec!["dev-lang/python-3.12.8", "dev-lang/python-3.13.1"]
    );

    let core_cpn: Cpn = "sys-apps/coreutils".parse().unwrap();
    assert_eq!(shallow.get(&core_cpn).len(), 1);
    assert_eq!(
        shallow.get(&core_cpn)[0].to_string(),
        "sys-apps/coreutils-9.5"
    );

    // Lazy metadata reads match full VDB semantics.
    assert_eq!(
        shallow.read_repo_and_description(&"sys-libs/pam-1.7.4".parse().unwrap()),
        ("gentoo".to_owned(), "Linux-PAM modules".to_owned())
    );
    assert_eq!(
        shallow.read_repo_and_description(&"dev-libs/stale-1.0".parse().unwrap()),
        (
            "overlay".to_owned(),
            "Legacy fallback description".to_owned()
        )
    );
    assert_eq!(
        shallow.read_repo_and_description(&"dev-lang/python-3.13.1".parse().unwrap()),
        ("gentoo".to_owned(), "Python 3.13".to_owned())
    );
    assert_eq!(
        shallow.read_repo_and_description(&"app-misc/minimal-1.0".parse().unwrap()),
        (String::new(), String::new())
    );
}

#[test]
#[allow(unsafe_code)]
fn read_vdb_field_in_root_enforces_format1_precedence_unnormalized_paths_and_nofollow() {
    use std::os::unix::fs::symlink;

    let tmp = TempVdb::new("confined-field");
    let root = tmp.0.join("guest");
    let outside = tmp.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("host-provides"), "x86_64: libescape.so.1\n").unwrap();

    // (a) Fresh `#format=1` metadata is authoritative even when PROVIDES is a symlink
    //     or REQUIRES is omitted in metadata while a stale/symlink REQUIRES exists on disk.
    let pkg_dir = root.join("var/db/pkg/dev-libs/foo-1.0");
    fs::create_dir_all(&pkg_dir).unwrap();
    symlink(outside.join("host-provides"), pkg_dir.join("PROVIDES")).unwrap();
    symlink(outside.join("host-provides"), pkg_dir.join("REQUIRES")).unwrap();
    let meta_path = pkg_dir.join("metadata");
    fs::write(&meta_path, "#format=1\nPROVIDES=x86_64: libmeta.so.1\n").unwrap();
    let st = fs::metadata(&pkg_dir).unwrap();
    let mtime_ns = dir_mtime_ns(&st);
    fs::write(
        &meta_path,
        format!("#format=1\nPROVIDES=x86_64: libmeta.so.1\n#dir_mtime={mtime_ns}\n"),
    )
    .unwrap();

    // (b) Unnormalized root & pkg_dir (trailing `/` and `.`) still resolve cleanly.
    let unnorm_root = PathBuf::from(format!("{}/./", root.display()));
    let unnorm_pkg = PathBuf::from(format!("{}/./var/db/pkg/dev-libs/foo-1.0/", root.display()));
    assert_eq!(
        read_vdb_field_in_root(&unnorm_root, &unnorm_pkg, "PROVIDES").as_deref(),
        Some("x86_64: libmeta.so.1")
    );
    // Omitted consolidated key in fresh `#format=1` MUST return None (never fall back to symlink).
    assert_eq!(
        read_vdb_field_in_root(&unnorm_root, &unnorm_pkg, "REQUIRES"),
        None
    );

    // (c) Stale metadata falls back to regular file only, rejecting symlinks, FIFOs, and dirs.
    fs::write(
        &meta_path,
        "#format=1\nPROVIDES=x86_64: libstale.so.1\n#dir_mtime=1\n",
    )
    .unwrap();
    assert_eq!(read_vdb_field_in_root(&root, &pkg_dir, "PROVIDES"), None);
    let fifo = pkg_dir.join("FIFO_KEY");
    let c_fifo = crate::sys::safe_fs::path_to_cstring(&fifo).unwrap();
    // SAFETY: `c_fifo` is NUL-terminated and `0o600` is a valid POSIX FIFO mode.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    assert_eq!(read_vdb_field_in_root(&root, &pkg_dir, "FIFO_KEY"), None);
    fs::create_dir_all(pkg_dir.join("DIR_KEY")).unwrap();
    assert_eq!(read_vdb_field_in_root(&root, &pkg_dir, "DIR_KEY"), None);
    assert_eq!(read_vdb_field_in_root(&root, &pkg_dir, "../escape"), None);
}
