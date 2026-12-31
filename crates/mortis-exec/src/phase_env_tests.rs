use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use bzip2::Compression;
use bzip2::write::BzEncoder;

use super::*;

fn mk_tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mortis-phase-env-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bz2_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = BzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

#[allow(unsafe_code)]
fn mkfifo(path: &Path) {
    let c = mortis_store::sys::safe_fs::path_to_cstring(path).unwrap();
    // SAFETY: `c` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
}

#[test]
fn sec2_phase_env_blocks_symlinks_hardlinks_fifos_and_bz2_bombs_and_succeeds_on_valid_bz2() {
    let root = mk_tmp("sec2");
    let victim = root.join("victim.txt");
    fs::write(&victim, b"ORIGINAL_SECRET").unwrap();
    fs::set_permissions(&victim, Permissions::from_mode(0o600)).unwrap();

    let bdir = root.join("bdir");
    fs::create_dir_all(bdir.join("temp")).unwrap();
    fs::create_dir_all(bdir.join("build-info")).unwrap();
    fs::write(
        bdir.join("build-info/environment.bz2"),
        bz2_bytes(b"export FOO=bar\n"),
    )
    .unwrap();

    let env_path = bdir.join("temp/environment");
    let raw_path = bdir.join("temp/environment.raw");

    // 1. Live symlink at temp/environment -> ELOOP, victim untouched.
    symlink(&victim, &env_path).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL_SECRET");
    fs::remove_file(&env_path).unwrap();

    // 2. Dangling symlink at temp/environment -> ELOOP, target not created.
    let dangling = root.join("must-not-create");
    symlink(&dangling, &env_path).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(!dangling.exists());
    fs::remove_file(&env_path).unwrap();

    // 3. Hardlink at temp/environment -> EPERM, victim untouched.
    fs::hard_link(&victim, &env_path).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EPERM), "{err}");
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL_SECRET");
    fs::remove_file(&env_path).unwrap();

    // 4. Live symlink at temp/environment.raw -> ELOOP, victim untouched, partial temp/environment cleaned.
    symlink(&victim, &raw_path).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL_SECRET");
    assert!(
        fs::symlink_metadata(&env_path).is_err(),
        "partial temp/environment must be unlinked on error"
    );
    fs::remove_file(&raw_path).unwrap();

    // 5. Hardlink at temp/environment.raw -> EPERM, victim untouched, partial temp/environment cleaned.
    fs::hard_link(&victim, &raw_path).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EPERM), "{err}");
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL_SECRET");
    assert!(fs::symlink_metadata(&env_path).is_err());
    fs::remove_file(&raw_path).unwrap();

    // 6. FIFO at temp/environment -> fails closed without blocking.
    mkfifo(&env_path);
    assert!(stage_phase_build_dir(Some(&bdir), None, false).is_err());
    fs::remove_file(&env_path).unwrap();

    // 7. FIFO at temp/environment.raw -> fails closed without blocking and cleans partial temp/environment.
    mkfifo(&raw_path);
    assert!(stage_phase_build_dir(Some(&bdir), None, false).is_err());
    assert!(fs::symlink_metadata(&env_path).is_err());
    fs::remove_file(&raw_path).unwrap();

    // 8. Symlinked temp/ directory escaping build_dir -> refused, outside dir untouched.
    let outside = root.join("outside-temp");
    fs::create_dir_all(&outside).unwrap();
    fs::remove_dir(bdir.join("temp")).unwrap();
    symlink(&outside, bdir.join("temp")).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, false).unwrap_err();
    assert!(
        matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
        "{err}"
    );
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    fs::remove_file(bdir.join("temp")).unwrap();
    fs::create_dir_all(bdir.join("temp")).unwrap();

    // 9. Symlinked source build-info/environment.bz2 -> refused.
    let real_bz = root.join("real.bz2");
    fs::write(&real_bz, bz2_bytes(b"export LEAK=1\n")).unwrap();
    fs::remove_file(bdir.join("build-info/environment.bz2")).unwrap();
    symlink(&real_bz, bdir.join("build-info/environment.bz2")).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(fs::symlink_metadata(&env_path).is_err());
    fs::remove_file(bdir.join("build-info/environment.bz2")).unwrap();

    // 10. FIFO source build-info/environment.bz2 -> refused without blocking.
    mkfifo(&bdir.join("build-info/environment.bz2"));
    assert!(stage_phase_build_dir(Some(&bdir), None, false).is_err());
    fs::remove_file(bdir.join("build-info/environment.bz2")).unwrap();

    // 11. bz2 decompression bomb exceeding cap fails closed and cleans partial file.
    fs::write(
        bdir.join("build-info/environment.bz2"),
        bz2_bytes(&vec![b'A'; 200_000]),
    )
    .unwrap();
    let err = stage_phase_build_dir_with_limit(Some(&bdir), None, false, 65_536).unwrap_err();
    assert!(err.to_string().contains("exceeds"), "{err}");
    assert!(
        fs::symlink_metadata(&env_path).is_err(),
        "oversized partial temp/environment must be unlinked"
    );

    // 12. Valid multi-stream environment.bz2 succeeds cleanly and creates environment.raw.
    let mut multi = bz2_bytes(b"export A=1\n");
    multi.extend_from_slice(&bz2_bytes(b"export B=2\n"));
    fs::write(bdir.join("build-info/environment.bz2"), multi).unwrap();
    let staged = stage_phase_build_dir(Some(&bdir), None, false).unwrap();
    assert!(!staged.owns_temp_dir());
    assert_eq!(staged.path(), bdir.as_path());
    assert_eq!(fs::read(&env_path).unwrap(), b"export A=1\nexport B=2\n");
    assert!(raw_path.is_file());
    assert_eq!(fs::metadata(&raw_path).unwrap().len(), 0);

    // 13. Pre-existing regular temp/environment is preserved without re-extracting.
    fs::write(bdir.join("build-info/environment.bz2"), b"corrupt-bz2").unwrap();
    stage_phase_build_dir(Some(&bdir), None, false).unwrap();
    assert_eq!(fs::read(&env_path).unwrap(), b"export A=1\nexport B=2\n");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase_env_raii_temp_dir_cleans_readonly_subdirs_and_respects_is_rm_source_selection() {
    let root = mk_tmp("raii-rm");
    let vdb = root.join("vdb");
    fs::create_dir_all(&vdb).unwrap();
    fs::write(
        vdb.join("environment.bz2"),
        bz2_bytes(b"export FROM_VDB=1\n"),
    )
    .unwrap();

    // 1. When build_dir is None, creates a 2-level nested private temp dir under
    //    `owned_temp_root`, extracts VDB environment.bz2, and cleans up on Drop
    //    even if a phase created 0000/0555 subdirs and external symlinks!
    let ext_dir = root.join("ext-keep");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(ext_dir.join("keep.txt"), b"KEEP").unwrap();
    fs::set_permissions(&ext_dir, Permissions::from_mode(0o500)).unwrap();

    let temp_root_path;
    {
        let staged = stage_phase_build_dir(None, Some(&vdb), true).unwrap();
        assert!(staged.owns_temp_dir());
        let tr = staged.temp_root().unwrap().to_path_buf();
        assert_eq!(staged.path(), tr.join("stage/pkg"));
        assert_eq!(
            fs::read(staged.path().join("temp/environment")).unwrap(),
            b"export FROM_VDB=1\n"
        );
        assert!(staged.path().join("temp/environment.raw").is_file());

        // Simulate ebuild phase leaving read-only 0555/0000 subdirs + symlink to ext_dir.
        let ro_a = staged.path().join("work/a");
        let ro_b = ro_a.join("b");
        fs::create_dir_all(&ro_b).unwrap();
        fs::write(ro_b.join("leaf"), b"x").unwrap();
        fs::set_permissions(ro_b.join("leaf"), Permissions::from_mode(0o444)).unwrap();
        symlink(&ext_dir, ro_a.join("link-ext")).unwrap();
        fs::set_permissions(&ro_b, Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&ro_a, Permissions::from_mode(0o555)).unwrap();

        temp_root_path = tr;
    }
    assert!(
        !temp_root_path.exists(),
        "RAII Drop must remove temp build_dir including 0000/0555 subdirs"
    );
    assert_eq!(
        fs::symlink_metadata(&ext_dir).unwrap().mode() & 0o777,
        0o500
    );
    fs::set_permissions(&ext_dir, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::read(ext_dir.join("keep.txt")).unwrap(), b"KEEP");

    // 2. When `is_rm == true`, skips `build-info/environment.bz2` and reads `vdb_dir/environment.bz2`.
    let bdir = root.join("rm-bdir");
    fs::create_dir_all(bdir.join("build-info")).unwrap();
    fs::write(
        bdir.join("build-info/environment.bz2"),
        bz2_bytes(b"export FROM_BUILD_INFO=1\n"),
    )
    .unwrap();
    stage_phase_build_dir(Some(&bdir), Some(&vdb), true).unwrap();
    assert_eq!(
        fs::read(bdir.join("temp/environment")).unwrap(),
        b"export FROM_VDB=1\n"
    );

    // 3. Intermediate symlink in missing `build_dir` MUST fail closed with ELOOP
    //    without creating directories through the symlink target.
    let target = root.join("symlink-target");
    fs::create_dir_all(&target).unwrap();
    let link_parent = root.join("sym-parent");
    symlink(&target, &link_parent).unwrap();
    let nested_bdir = link_parent.join("pkg");
    let err = stage_phase_build_dir(Some(&nested_bdir), Some(&vdb), true).unwrap_err();
    assert!(
        matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
        "{err}"
    );
    assert!(
        !target.join("pkg").exists(),
        "must not traverse symlinked ancestor when creating missing build_dir"
    );

    // 4. Explicit `fchmod_fd(0o644)` restores readable `0o644` mode on both
    //    `temp/environment` and `temp/environment.raw` (preventing root umask
    //    0077/0027 from breaking `FEATURES=userpriv` `pkg_pretend`).
    let perm_bdir = root.join("perm-bdir");
    fs::create_dir_all(perm_bdir.join("temp")).unwrap();
    let pre_raw = perm_bdir.join("temp/environment.raw");
    fs::write(&pre_raw, b"stale").unwrap();
    fs::set_permissions(&pre_raw, Permissions::from_mode(0o600)).unwrap();
    stage_phase_build_dir(Some(&perm_bdir), Some(&vdb), true).unwrap();
    assert_eq!(
        fs::metadata(perm_bdir.join("temp/environment"))
            .unwrap()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(&pre_raw).unwrap().mode() & 0o777,
        0o644,
        "fchmod_fd must enforce 0o644 on environment.raw regardless of prior mode/umask"
    );
    assert_eq!(fs::metadata(&pre_raw).unwrap().len(), 0);

    let _ = fs::remove_dir_all(&root);
}
