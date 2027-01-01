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
    let err = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL_SECRET");
    fs::remove_file(&env_path).unwrap();

    // 2. Dangling symlink at temp/environment -> ELOOP, target not created.
    let dangling = root.join("must-not-create");
    symlink(&dangling, &env_path).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(!dangling.exists());
    fs::remove_file(&env_path).unwrap();

    // 3. Hardlink at temp/environment -> EPERM, victim untouched.
    fs::hard_link(&victim, &env_path).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EPERM), "{err}");
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL_SECRET");
    fs::remove_file(&env_path).unwrap();

    // 4. Live symlink at temp/environment.raw -> ELOOP, victim untouched, partial temp/environment cleaned.
    symlink(&victim, &raw_path).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL_SECRET");
    assert!(
        fs::symlink_metadata(&env_path).is_err(),
        "partial temp/environment must be unlinked on error"
    );
    fs::remove_file(&raw_path).unwrap();

    // 5. Hardlink at temp/environment.raw -> EPERM, victim untouched, partial temp/environment cleaned.
    fs::hard_link(&victim, &raw_path).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EPERM), "{err}");
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL_SECRET");
    assert!(fs::symlink_metadata(&env_path).is_err());
    fs::remove_file(&raw_path).unwrap();

    // 6. FIFO at temp/environment -> fails closed without blocking.
    mkfifo(&env_path);
    assert!(stage_phase_build_dir(Some(&bdir), None, &root, None, false).is_err());
    fs::remove_file(&env_path).unwrap();

    // 7. FIFO at temp/environment.raw -> fails closed without blocking and cleans partial temp/environment.
    mkfifo(&raw_path);
    assert!(stage_phase_build_dir(Some(&bdir), None, &root, None, false).is_err());
    assert!(fs::symlink_metadata(&env_path).is_err());
    fs::remove_file(&raw_path).unwrap();

    // 8. Symlinked temp/ directory escaping build_dir -> refused with ELOOP, outside dir untouched.
    let outside = root.join("outside-temp");
    fs::create_dir_all(&outside).unwrap();
    fs::remove_dir(bdir.join("temp")).unwrap();
    symlink(&outside, bdir.join("temp")).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    fs::remove_file(bdir.join("temp")).unwrap();
    fs::create_dir_all(bdir.join("temp")).unwrap();

    // 9. Symlinked build-info/ directory -> refused with ELOOP when !is_rm.
    let outside_bi = root.join("outside-build-info");
    fs::create_dir_all(&outside_bi).unwrap();
    fs::write(
        outside_bi.join("environment.bz2"),
        bz2_bytes(b"export LEAK_BI=1\n"),
    )
    .unwrap();
    fs::remove_dir_all(bdir.join("build-info")).unwrap();
    symlink(&outside_bi, bdir.join("build-info")).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(fs::symlink_metadata(&env_path).is_err());
    fs::remove_file(bdir.join("build-info")).unwrap();
    fs::create_dir_all(bdir.join("build-info")).unwrap();

    // 10. Symlinked source build-info/environment.bz2 -> refused.
    let real_bz = root.join("real.bz2");
    fs::write(&real_bz, bz2_bytes(b"export LEAK=1\n")).unwrap();
    symlink(&real_bz, bdir.join("build-info/environment.bz2")).unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(fs::symlink_metadata(&env_path).is_err());
    fs::remove_file(bdir.join("build-info/environment.bz2")).unwrap();

    // 11. FIFO source build-info/environment.bz2 -> refused without blocking.
    mkfifo(&bdir.join("build-info/environment.bz2"));
    assert!(stage_phase_build_dir(Some(&bdir), None, &root, None, false).is_err());
    fs::remove_file(bdir.join("build-info/environment.bz2")).unwrap();

    // 12. bz2 decompression bomb exceeding cap fails closed and cleans partial file.
    fs::write(
        bdir.join("build-info/environment.bz2"),
        bz2_bytes(&vec![b'A'; 200_000]),
    )
    .unwrap();
    let err = stage_phase_build_dir_with_limit(Some(&bdir), None, &root, None, false, 65_536)
        .unwrap_err();
    assert!(err.to_string().contains("exceeds"), "{err}");
    assert!(
        fs::symlink_metadata(&env_path).is_err(),
        "oversized partial temp/environment must be unlinked"
    );

    // 13. Valid multi-stream environment.bz2 succeeds cleanly and creates environment.raw.
    let mut multi = bz2_bytes(b"export A=1\n");
    multi.extend_from_slice(&bz2_bytes(b"export B=2\n"));
    fs::write(bdir.join("build-info/environment.bz2"), multi).unwrap();
    let staged = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap();
    assert!(!staged.owns_temp_dir());
    assert_eq!(staged.path(), bdir.as_path());
    assert_eq!(fs::read(&env_path).unwrap(), b"export A=1\nexport B=2\n");
    assert!(raw_path.is_file());
    assert_eq!(fs::metadata(&raw_path).unwrap().len(), 0);

    // 14. Pre-existing regular temp/environment (nlink == 1) is preserved without re-extracting.
    fs::write(bdir.join("build-info/environment.bz2"), b"corrupt-bz2").unwrap();
    stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap();
    assert_eq!(fs::read(&env_path).unwrap(), b"export A=1\nexport B=2\n");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase_env_boundaries_corrupt_truncated_empty_dos_cap_and_missing_source() {
    let root = mk_tmp("bounds");
    let bdir = root.join("bdir");
    fs::create_dir_all(bdir.join("temp")).unwrap();
    fs::create_dir_all(bdir.join("build-info")).unwrap();
    let env_bz2 = bdir.join("build-info/environment.bz2");
    let env_path = bdir.join("temp/environment");
    let raw_path = bdir.join("temp/environment.raw");

    let reset_temp = || {
        let _ = fs::remove_file(&env_path);
        let _ = fs::remove_file(&raw_path);
    };

    // 1. Missing environment.bz2 (both build-info and vdb_dir absent/missing) succeeds cleanly.
    stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap();
    assert!(fs::symlink_metadata(&env_path).is_err());
    assert!(fs::symlink_metadata(&raw_path).is_err());

    let missing_vdb = root.join("var/db/pkg/app-misc/none-1.0");
    stage_phase_build_dir(Some(&bdir), Some(&missing_vdb), &root, None, true).unwrap();
    assert!(fs::symlink_metadata(&env_path).is_err());
    assert!(fs::symlink_metadata(&raw_path).is_err());

    // 2. Exact byte boundary: max_bytes passes, max_bytes + 1 fails and cleans partial output.
    for limit in [128u64, 65_536u64] {
        reset_temp();
        let exact = vec![b'X'; limit as usize];
        fs::write(&env_bz2, bz2_bytes(&exact)).unwrap();
        stage_phase_build_dir_with_limit(Some(&bdir), None, &root, None, false, limit).unwrap();
        assert_eq!(fs::read(&env_path).unwrap(), exact);
        assert!(raw_path.is_file());

        reset_temp();
        let over = vec![b'X'; (limit + 1) as usize];
        fs::write(&env_bz2, bz2_bytes(&over)).unwrap();
        let err = stage_phase_build_dir_with_limit(Some(&bdir), None, &root, None, false, limit)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds"), "{err}");
        assert!(
            fs::symlink_metadata(&env_path).is_err(),
            "max_bytes+1 failure must unlink partial temp/environment"
        );
        assert!(fs::symlink_metadata(&raw_path).is_err());
    }

    // 3. Corrupt environment.bz2 fails when temp/environment is absent and cleans up.
    reset_temp();
    fs::write(&env_bz2, b"not-a-valid-bzip2-stream").unwrap();
    assert!(stage_phase_build_dir(Some(&bdir), None, &root, None, false).is_err());
    assert!(fs::symlink_metadata(&env_path).is_err());
    assert!(fs::symlink_metadata(&raw_path).is_err());

    // 4. Mid-stream corrupt trailing stream cleans up already-written partial temp/environment.
    reset_temp();
    let mut partial_corrupt = bz2_bytes(&vec![b'Z'; 100_000]);
    partial_corrupt.extend_from_slice(b"corrupt-second-stream");
    fs::write(&env_bz2, partial_corrupt).unwrap();
    assert!(stage_phase_build_dir(Some(&bdir), None, &root, None, false).is_err());
    assert!(
        fs::symlink_metadata(&env_path).is_err(),
        "mid-stream corruption must unlink partial temp/environment"
    );
    assert!(fs::symlink_metadata(&raw_path).is_err());

    // 5. Truncated environment.bz2 fails and cleans up.
    reset_temp();
    let full = bz2_bytes(b"export FOO=bar\nexport BAZ=qux\n");
    fs::write(&env_bz2, &full[..10]).unwrap();
    assert!(stage_phase_build_dir(Some(&bdir), None, &root, None, false).is_err());
    assert!(fs::symlink_metadata(&env_path).is_err());
    assert!(fs::symlink_metadata(&raw_path).is_err());

    // 6. Empty (0-byte) environment.bz2 fails closed with InvalidData and leaves no outputs.
    reset_temp();
    fs::write(&env_bz2, b"").unwrap();
    let err = stage_phase_build_dir(Some(&bdir), None, &root, None, false).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(err.to_string().contains("empty"), "{err}");
    assert!(fs::symlink_metadata(&env_path).is_err());
    assert!(fs::symlink_metadata(&raw_path).is_err());

    // 7. Exact compressed-input boundary: cap_limit = 11 -> max_compressed = 65_548 = 14 * 4_682.
    //    Exact 4_682 concatenated empty bzip2 streams (65_548 bytes) pass; max_compressed + 1
    //    (and 4_683 streams) fail closed with InvalidData without leaving temp/environment.
    reset_temp();
    let empty_stream = bz2_bytes(b"");
    assert_eq!(empty_stream.len(), 14);
    let cap_limit = 11u64;
    let max_comp = max_compressed_env_bytes(cap_limit);
    assert_eq!(max_comp, 65_548);
    assert_eq!(max_comp as usize % empty_stream.len(), 0);
    let exact_streams = max_comp as usize / empty_stream.len();
    let mut exact_bomb = Vec::with_capacity(max_comp as usize);
    for _ in 0..exact_streams {
        exact_bomb.extend_from_slice(&empty_stream);
    }
    assert_eq!(exact_bomb.len() as u64, max_comp);
    fs::write(&env_bz2, &exact_bomb).unwrap();
    stage_phase_build_dir_with_limit(Some(&bdir), None, &root, None, false, cap_limit).unwrap();
    assert_eq!(fs::read(&env_path).unwrap(), b"");
    assert!(raw_path.is_file());

    reset_temp();
    let mut over_by_one = exact_bomb.clone();
    over_by_one.push(0);
    assert_eq!(over_by_one.len() as u64, max_comp + 1);
    fs::write(&env_bz2, &over_by_one).unwrap();
    let err = stage_phase_build_dir_with_limit(Some(&bdir), None, &root, None, false, cap_limit)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(err.to_string().contains("compressed"), "{err}");
    assert!(fs::symlink_metadata(&env_path).is_err());
    assert!(fs::symlink_metadata(&raw_path).is_err());

    reset_temp();
    let mut over_stream = exact_bomb;
    over_stream.extend_from_slice(&empty_stream);
    fs::write(&env_bz2, &over_stream).unwrap();
    let err = stage_phase_build_dir_with_limit(Some(&bdir), None, &root, None, false, cap_limit)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(err.to_string().contains("compressed"), "{err}");
    assert!(fs::symlink_metadata(&env_path).is_err());
    assert!(fs::symlink_metadata(&raw_path).is_err());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase_env_raii_temp_dir_cleans_readonly_subdirs_and_respects_is_rm_source_selection() {
    let root = mk_tmp("raii-rm");
    let vdb = root.join("var/db/pkg/app-misc/demo-1.0");
    fs::create_dir_all(&vdb).unwrap();
    fs::write(
        vdb.join("environment.bz2"),
        bz2_bytes(b"export FROM_VDB=1\n"),
    )
    .unwrap();

    // 1. When build_dir is None, creates a 2-level nested private 0o700 temp dir under
    //    `portage_tmpdir`, extracts VDB environment.bz2 via pinned fds, and cleans up on Drop
    //    even if a phase created 0000/0555 subdirs and external symlinks!
    let ptmp = root.join("portage-tmpdir");
    fs::create_dir_all(&ptmp).unwrap();
    let ext_dir = root.join("ext-keep");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(ext_dir.join("keep.txt"), b"KEEP").unwrap();
    fs::set_permissions(&ext_dir, Permissions::from_mode(0o500)).unwrap();

    let temp_root_path;
    {
        let staged = stage_phase_build_dir(None, Some(&vdb), &root, Some(&ptmp), true).unwrap();
        assert!(staged.owns_temp_dir());
        let tr = staged.temp_root().unwrap().to_path_buf();
        assert!(
            tr.starts_with(fs::canonicalize(&ptmp).unwrap()),
            "temp root {} must prefer portage_tmpdir {}",
            tr.display(),
            ptmp.display()
        );
        assert_eq!(
            fs::symlink_metadata(&tr).unwrap().mode() & 0o7777,
            0o700,
            "temp_root must remain strictly 0o700"
        );
        assert_eq!(
            fs::symlink_metadata(tr.join("stage")).unwrap().mode() & 0o7777,
            0o700,
            "stage dir must remain strictly 0o700"
        );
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
    stage_phase_build_dir(Some(&bdir), Some(&vdb), &root, Some(&ptmp), true).unwrap();
    assert_eq!(
        fs::read(bdir.join("temp/environment")).unwrap(),
        b"export FROM_VDB=1\n"
    );

    // 3. Explicit `fchmod_fd(0o644)` restores readable `0o644` mode on both
    //    `temp/environment` and `temp/environment.raw`.
    let perm_bdir = root.join("perm-bdir");
    fs::create_dir_all(perm_bdir.join("temp")).unwrap();
    let pre_raw = perm_bdir.join("temp/environment.raw");
    fs::write(&pre_raw, b"stale").unwrap();
    fs::set_permissions(&pre_raw, Permissions::from_mode(0o600)).unwrap();
    stage_phase_build_dir(Some(&perm_bdir), Some(&vdb), &root, None, true).unwrap();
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

#[test]
fn phase_env_enforces_root_confinement_two_level_symlinks_traversability_and_panic_cleanup() {
    let root = mk_tmp("confine");
    let sysroot = root.join("sysroot");
    let outside = root.join("outside");
    fs::create_dir_all(sysroot.join("var/db/pkg/app-misc")).unwrap();
    fs::create_dir_all(outside.join("pkg/app-misc/demo-1.0")).unwrap();
    fs::write(
        outside.join("environment.bz2"),
        bz2_bytes(b"export OUTSIDE_LEAF=1\n"),
    )
    .unwrap();
    fs::write(
        outside.join("pkg/app-misc/demo-1.0/environment.bz2"),
        bz2_bytes(b"export OUTSIDE_INTERMEDIATE=1\n"),
    )
    .unwrap();

    // 1. Direct out-of-ROOT vdb_dir fails closed with PermissionDenied.
    let bdir1 = root.join("bdir1");
    let err =
        stage_phase_build_dir(Some(&bdir1), Some(&outside), &sysroot, None, true).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");

    // 2. Parent traversal `..` in vdb_dir fails closed with PermissionDenied under BOTH
    //    `ROOT != /` (escaping, internal, and relative `..`) AND `ROOT == /`.
    let dotdot_vdb = sysroot.join("var/db/../../../outside");
    let err =
        stage_phase_build_dir(Some(&bdir1), Some(&dotdot_vdb), &sysroot, None, true).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");

    fs::create_dir_all(sysroot.join("tmp/evil-vdb")).unwrap();
    fs::write(
        sysroot.join("tmp/evil-vdb/environment.bz2"),
        bz2_bytes(b"export EVIL_INTERNAL=1\n"),
    )
    .unwrap();
    let internal_dotdot = sysroot.join("var/db/pkg/../../../tmp/evil-vdb");
    let err = stage_phase_build_dir(Some(&bdir1), Some(&internal_dotdot), &sysroot, None, true)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");

    let rel_dotdot = Path::new("../tmp/evil-vdb");
    let err =
        stage_phase_build_dir(Some(&bdir1), Some(rel_dotdot), &sysroot, None, true).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");

    let root_slash_dotdot =
        PathBuf::from("/var/db/pkg/../../../../..").join(outside.strip_prefix("/").unwrap());
    let err = stage_phase_build_dir(
        Some(&bdir1),
        Some(&root_slash_dotdot),
        Path::new("/"),
        None,
        true,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");
    assert!(fs::symlink_metadata(bdir1.join("temp/environment")).is_err());

    // 3. Final symlinked vdb_dir inside ROOT escaping outside fails closed with ELOOP.
    let sym_vdb = sysroot.join("var/db/pkg/app-misc/demo-1.0");
    symlink(&outside, &sym_vdb).unwrap();
    let err =
        stage_phase_build_dir(Some(&bdir1), Some(&sym_vdb), &sysroot, None, true).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(fs::symlink_metadata(bdir1.join("temp/environment")).is_err());

    // 4. Intermediate symlink inside ROOT (`sysroot/var/db -> outside`) stays jailed inside
    //    ROOT and NEVER reads host `outside/pkg/app-misc/demo-1.0/environment.bz2`.
    let sysroot2 = root.join("sysroot2");
    fs::create_dir_all(sysroot2.join("var")).unwrap();
    symlink(&outside, sysroot2.join("var/db")).unwrap();
    let escaped_vdb = sysroot2.join("var/db/pkg/app-misc/demo-1.0");
    let bdir2 = root.join("bdir2");
    stage_phase_build_dir(Some(&bdir2), Some(&escaped_vdb), &sysroot2, None, true).unwrap();
    assert!(
        fs::symlink_metadata(bdir2.join("temp/environment")).is_err(),
        "intermediate symlink inside ROOT must never read host outside environment.bz2"
    );

    // 5. Intermediate self-loop symlink (`sysroot3/var/db -> /var/db`) fails closed with ELOOP.
    let sysroot3 = root.join("sysroot3");
    fs::create_dir_all(sysroot3.join("var")).unwrap();
    symlink("/var/db", sysroot3.join("var/db")).unwrap();
    let loop_vdb = sysroot3.join("var/db/pkg/app-misc/demo-1.0");
    let err =
        stage_phase_build_dir(Some(&bdir2), Some(&loop_vdb), &sysroot3, None, true).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");

    // 6. 2-level intermediate symlink (`sym-parent/existing-sub/pkg`) fails closed with ELOOP
    //    BOTH when `pkg` is missing AND when `pkg` already exists!
    let sym_target = root.join("symlink-target");
    fs::create_dir_all(sym_target.join("existing-sub")).unwrap();
    let link_parent = root.join("sym-parent");
    symlink(&sym_target, &link_parent).unwrap();

    let two_level_missing = link_parent.join("existing-sub/pkg");
    let err =
        stage_phase_build_dir(Some(&two_level_missing), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(
        !sym_target.join("existing-sub/pkg").exists(),
        "2-level intermediate symlink must never create dir inside symlink target"
    );

    fs::create_dir_all(sym_target.join("existing-sub/pkg")).unwrap();
    let err =
        stage_phase_build_dir(Some(&two_level_missing), None, &root, None, false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(
        !sym_target.join("existing-sub/pkg/temp").exists(),
        "2-level intermediate symlink must fail closed even when leaf dir exists"
    );

    // 7. Legitimate host symlink AT trusted `portage_tmpdir` (e.g. `/var/tmp -> /data/tmp`)
    //    works cleanly while symlinks BELOW `portage_tmpdir` still fail with ELOOP.
    let real_data_tmp = root.join("real-data-tmp");
    fs::create_dir_all(&real_data_tmp).unwrap();
    let var_tmp_link = root.join("var-tmp-link");
    symlink(&real_data_tmp, &var_tmp_link).unwrap();

    let ok_bdir = var_tmp_link.join("portage/app-misc/ok-1.0");
    stage_phase_build_dir(Some(&ok_bdir), None, &root, Some(&var_tmp_link), false).unwrap();
    assert!(real_data_tmp.join("portage/app-misc/ok-1.0/temp").is_dir());

    symlink(&sym_target, real_data_tmp.join("bad-sym")).unwrap();
    let bad_under_ptmp = var_tmp_link.join("bad-sym/existing-sub/leaf");
    let err = stage_phase_build_dir(
        Some(&bad_under_ptmp),
        None,
        &root,
        Some(&var_tmp_link),
        false,
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(!sym_target.join("existing-sub/leaf").exists());

    // 7b. Deeper symlinked trusted base (`effective_root`) nested inside shallower
    //     `portage_tmpdir` wins over shallower base (SF-C2), while symlinks BELOW
    //     that deeper trusted base still fail closed with ELOOP.
    let shallow_ptmp = root.join("shallow-ptmp");
    let real_nested_root = root.join("real-nested-root");
    fs::create_dir_all(&shallow_ptmp).unwrap();
    fs::create_dir_all(&real_nested_root).unwrap();
    let nested_root_link = shallow_ptmp.join("my-root-link");
    symlink(&real_nested_root, &nested_root_link).unwrap();

    let nested_ok_bdir = nested_root_link.join("work/pkg");
    stage_phase_build_dir(
        Some(&nested_ok_bdir),
        None,
        &nested_root_link,
        Some(&shallow_ptmp),
        false,
    )
    .unwrap();
    assert!(real_nested_root.join("work/pkg/temp").is_dir());

    symlink(&sym_target, real_nested_root.join("nested-bad-sym")).unwrap();
    let nested_bad_bdir = nested_root_link.join("nested-bad-sym/existing-sub/pkg");
    let err = stage_phase_build_dir(
        Some(&nested_bad_bdir),
        None,
        &nested_root_link,
        Some(&shallow_ptmp),
        false,
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(!sym_target.join("existing-sub/pkg/temp").exists());

    // 8. Root `0o700 $TMPDIR` untraversable by `portage` falls back cleanly to `/tmp`.
    let private_tmpdir = root.join("root-0700-tmpdir");
    fs::create_dir_all(&private_tmpdir).unwrap();
    fs::set_permissions(&private_tmpdir, Permissions::from_mode(0o700)).unwrap();
    let meta = fs::metadata(&private_tmpdir).unwrap();
    let other_uid = meta.uid().wrapping_add(1);
    let other_gid = meta.gid().wrapping_add(1);
    assert_eq!(
        validate_phase_temp_base_dir(&private_tmpdir, true, Some((Some(other_uid), other_gid)))
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    let fallback_temp = create_temp_phase_build_dir_with_candidates(
        None,
        &private_tmpdir,
        Path::new("/tmp"),
        true,
        Some((Some(other_uid), other_gid)),
    )
    .unwrap();
    let fb_root = fallback_temp.staged.temp_root().unwrap().to_path_buf();
    assert!(
        fb_root.starts_with(fs::canonicalize("/tmp").unwrap()),
        "untraversable 0700 TMPDIR must fall back to /tmp, got {}",
        fb_root.display()
    );
    assert_eq!(
        fs::symlink_metadata(&fb_root).unwrap().mode() & 0o7777,
        0o700
    );
    drop(fallback_temp);
    assert!(!fb_root.exists());

    // 9. `UnlinkOnDrop` removes partial file even across panic unwind.
    let panic_dir = root.join("panic-unlink");
    fs::create_dir_all(&panic_dir).unwrap();
    let panic_dfd = open_dir_nofollow(&panic_dir).unwrap();
    let panic_file = panic_dir.join("environment");
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _f = openat_nofollow(
            panic_dfd.as_raw_fd(),
            c"environment",
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
            0o644,
        )
        .unwrap();
        let _guard = UnlinkOnDrop::new(panic_dfd.as_raw_fd(), c"environment");
        panic!("simulated panic during decompression");
    }));
    assert!(res.is_err());
    assert!(
        fs::symlink_metadata(&panic_file).is_err(),
        "UnlinkOnDrop must unlink partial environment file on panic unwind"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase_env_allows_trusted_portage_subdir_symlink_and_blocks_deeper_or_untrusted_symlinks() {
    let root = mk_tmp("portage-sym");
    let ptmp = root.join("var-tmp");
    let tmpfs_portage = root.join("mnt-tmpfs-portage");
    fs::create_dir_all(&ptmp).unwrap();
    fs::create_dir_all(tmpfs_portage.join("app-misc/demo-1.0/build-info")).unwrap();
    fs::write(
        tmpfs_portage.join("app-misc/demo-1.0/build-info/environment.bz2"),
        bz2_bytes(b"export FROM_TMPFS_PORTAGE=1\n"),
    )
    .unwrap();

    // 1. `<tmpdir>/portage -> <real_target>` symlink owned by current user succeeds
    //    for `stage_phase_build_dir` and extracts `temp/environment` + `temp/environment.raw`.
    symlink(&tmpfs_portage, ptmp.join("portage")).unwrap();
    let bdir = ptmp.join("portage/app-misc/demo-1.0");
    let staged = stage_phase_build_dir(Some(&bdir), None, &root, Some(&ptmp), false).unwrap();
    assert!(!staged.owns_temp_dir());
    assert_eq!(staged.path(), bdir.as_path());
    assert_eq!(
        fs::read(tmpfs_portage.join("app-misc/demo-1.0/temp/environment")).unwrap(),
        b"export FROM_TMPFS_PORTAGE=1\n"
    );
    assert!(
        tmpfs_portage
            .join("app-misc/demo-1.0/temp/environment.raw")
            .is_file()
    );

    // 2. Non-`portage` symlink directly under `<tmpdir>` STILL fails closed with ELOOP.
    let evil = root.join("evil-target");
    fs::create_dir_all(&evil).unwrap();
    symlink(&evil, ptmp.join("other")).unwrap();
    let err = stage_phase_build_dir(
        Some(&ptmp.join("other/app-misc/pkg-1.0")),
        None,
        &root,
        Some(&ptmp),
        false,
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");

    // 3. Symlinks deeper inside (`<tmpdir>/portage/<cat>` and `<tmpdir>/portage/<cat>/<pf>`)
    //    STILL fail closed with ELOOP and never touch the symlink target.
    symlink(&evil, tmpfs_portage.join("evil-cat")).unwrap();
    let err = stage_phase_build_dir(
        Some(&ptmp.join("portage/evil-cat/demo-1.0")),
        None,
        &root,
        Some(&ptmp),
        false,
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(!evil.join("demo-1.0").exists());

    fs::create_dir_all(tmpfs_portage.join("app-misc")).unwrap();
    symlink(&evil, tmpfs_portage.join("app-misc/evil-pkg-1.0")).unwrap();
    let err = stage_phase_build_dir(
        Some(&ptmp.join("portage/app-misc/evil-pkg-1.0")),
        None,
        &root,
        Some(&ptmp),
        false,
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    assert!(!evil.join("temp").exists());

    // 4. Symlink `<tmpdir>/portage` pointing to a regular file or dangling target fails closed.
    let file_target = root.join("not-a-dir");
    fs::write(&file_target, b"plain").unwrap();
    let ptmp_file = root.join("ptmp-file");
    fs::create_dir_all(&ptmp_file).unwrap();
    symlink(&file_target, ptmp_file.join("portage")).unwrap();
    let err = stage_phase_build_dir(
        Some(&ptmp_file.join("portage/app-misc/demo-1.0")),
        None,
        &root,
        Some(&ptmp_file),
        false,
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR), "{err}");

    let ptmp_dangling = root.join("ptmp-dangling");
    fs::create_dir_all(&ptmp_dangling).unwrap();
    symlink(root.join("does-not-exist"), ptmp_dangling.join("portage")).unwrap();
    let err = stage_phase_build_dir(
        Some(&ptmp_dangling.join("portage/app-misc/demo-1.0")),
        None,
        &root,
        Some(&ptmp_dangling),
        false,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound, "{err}");
    assert!(!root.join("does-not-exist").exists());

    // 5. Direct fd-level untrusted-owner check: simulating root (`euid == 0`) MUST reject
    //    a non-root symlink with ELOOP EVEN WHEN `portage_uid == Some(current_euid())`!
    let euid = current_euid();
    if euid != 0 {
        let ptmp_fd = open_dir_nofollow(&ptmp).unwrap();
        let other_portage_uid = euid.wrapping_add(1).max(1);
        let err_portage_sym =
            maybe_follow_trusted_portage_symlink(ptmp_fd.as_raw_fd(), 0, Some(euid)).unwrap_err();
        assert_eq!(
            err_portage_sym.raw_os_error(),
            Some(libc::ELOOP),
            "root must reject portage-owned symlink: {err_portage_sym}"
        );
        let err =
            maybe_follow_trusted_portage_symlink(ptmp_fd.as_raw_fd(), 0, Some(other_portage_uid))
                .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
        let err_none =
            maybe_follow_trusted_portage_symlink(ptmp_fd.as_raw_fd(), 0, None).unwrap_err();
        assert_eq!(err_none.raw_os_error(), Some(libc::ELOOP), "{err_none}");
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase_env_portage_symlink_owner_policy_enforces_root_and_nonroot_rules() {
    // Symlink owner policy:
    // - Root mode (`euid == 0`): ONLY uid 0 is trusted (NEVER `portage_uid`!).
    assert!(is_trusted_portage_symlink_owner(0, 0));
    assert!(!is_trusted_portage_symlink_owner(250, 0));
    assert!(!is_trusted_portage_symlink_owner(1000, 0));

    // - Non-root mode (`euid != 0`): ONLY uid 0 or `euid` is trusted.
    assert!(is_trusted_portage_symlink_owner(1000, 1000));
    assert!(is_trusted_portage_symlink_owner(0, 1000));
    assert!(!is_trusted_portage_symlink_owner(250, 1000));
    assert!(!is_trusted_portage_symlink_owner(1001, 1000));

    // Target directory owner policy:
    // - Root mode (`euid == 0`): uid 0 or `portage_uid` is trusted; other users rejected.
    assert!(is_trusted_portage_target_dir_owner(0, 0, Some(250)));
    assert!(is_trusted_portage_target_dir_owner(250, 0, Some(250)));
    assert!(!is_trusted_portage_target_dir_owner(1000, 0, Some(250)));
    assert!(is_trusted_portage_target_dir_owner(0, 0, None));
    assert!(!is_trusted_portage_target_dir_owner(250, 0, None));

    // - Non-root mode (`euid != 0`): uid 0, `portage_uid`, or `euid` is trusted.
    assert!(is_trusted_portage_target_dir_owner(1000, 1000, Some(250)));
    assert!(is_trusted_portage_target_dir_owner(0, 1000, Some(250)));
    assert!(is_trusted_portage_target_dir_owner(250, 1000, Some(250)));
    assert!(!is_trusted_portage_target_dir_owner(1001, 1000, Some(250)));
    assert!(is_trusted_portage_target_dir_owner(1000, 1000, None));
    assert!(is_trusted_portage_target_dir_owner(0, 1000, None));
    assert!(!is_trusted_portage_target_dir_owner(1001, 1000, None));
}

#[test]
fn phase_env_portage_symlink_hop_by_hop_chains_relative_targets_loops_and_target_owner() {
    let root = mk_tmp("portage-hops");
    let euid = current_euid();

    // 1. Multi-hop trusted symlink chain (abs hop1 -> rel hop2 with `..` & `.` -> real target).
    let real_target = root.join("real-target/portage-dir");
    fs::create_dir_all(real_target.join("app-misc/hop-1.0/build-info")).unwrap();
    fs::write(
        real_target.join("app-misc/hop-1.0/build-info/environment.bz2"),
        bz2_bytes(b"export HOP_OK=1\n"),
    )
    .unwrap();
    let mid_dir = root.join("mid");
    fs::create_dir_all(&mid_dir).unwrap();
    let hop2 = mid_dir.join("hop2");
    symlink("../real-target/./portage-dir", &hop2).unwrap();

    let ptmp = root.join("ptmp");
    fs::create_dir_all(&ptmp).unwrap();
    symlink(&hop2, ptmp.join("portage")).unwrap();

    let bdir = ptmp.join("portage/app-misc/hop-1.0");
    stage_phase_build_dir(Some(&bdir), None, &root, Some(&ptmp), false).unwrap();
    assert_eq!(
        fs::read(real_target.join("app-misc/hop-1.0/temp/environment")).unwrap(),
        b"export HOP_OK=1\n"
    );

    // 2. Relative first-hop symlink (`portage -> ../real-target/portage-dir`) succeeds.
    let ptmp_rel = root.join("ptmp-rel");
    fs::create_dir_all(&ptmp_rel).unwrap();
    symlink("../real-target/portage-dir", ptmp_rel.join("portage")).unwrap();
    let ptmp_rel_fd = open_dir_nofollow(&ptmp_rel).unwrap();
    let resolved_fd = maybe_follow_trusted_portage_symlink(ptmp_rel_fd.as_raw_fd(), euid, None)
        .unwrap()
        .expect("relative symlink should resolve");
    let st_real = fstat_fd(open_dir_nofollow(&real_target).unwrap().as_raw_fd()).unwrap();
    let st_got = fstat_fd(resolved_fd.as_raw_fd()).unwrap();
    assert_eq!(
        (st_got.st_dev, st_got.st_ino),
        (st_real.st_dev, st_real.st_ino)
    );

    // 3. Untrusted 2nd hop fails closed with ELOOP when verified under `euid == 0`.
    if euid != 0 {
        let mid_fd = open_dir_nofollow(&mid_dir).unwrap();
        let err_hop2 = read_trusted_symlink(mid_fd.as_raw_fd(), c"hop2", 0).unwrap_err();
        assert_eq!(err_hop2.raw_os_error(), Some(libc::ELOOP), "{err_hop2}");

        // 4. Target dir owner check: root accepts `portage_uid` as target dir owner,
        //    but rejects an unrelated user's target directory with PermissionDenied.
        let real_fd = open_dir_nofollow(&real_target).unwrap();
        verify_portage_target_dir(real_fd.as_raw_fd(), 0, Some(euid)).unwrap();
        let other_uid = euid.wrapping_add(1).max(1);
        let err_owner =
            verify_portage_target_dir(real_fd.as_raw_fd(), 0, Some(other_uid)).unwrap_err();
        assert_eq!(err_owner.kind(), ErrorKind::PermissionDenied, "{err_owner}");
        let err_none = verify_portage_target_dir(real_fd.as_raw_fd(), 0, None).unwrap_err();
        assert_eq!(err_none.kind(), ErrorKind::PermissionDenied, "{err_none}");
    }

    // 5. Symlink loop (`a -> b`, `b -> a`) and >16-hop chain fail closed with ELOOP.
    let loop_dir = root.join("loop-ptmp");
    fs::create_dir_all(&loop_dir).unwrap();
    symlink("loop-b", loop_dir.join("portage")).unwrap();
    symlink("portage", loop_dir.join("loop-b")).unwrap();
    let loop_fd = open_dir_nofollow(&loop_dir).unwrap();
    let err_loop =
        maybe_follow_trusted_portage_symlink(loop_fd.as_raw_fd(), euid, None).unwrap_err();
    assert_eq!(err_loop.raw_os_error(), Some(libc::ELOOP), "{err_loop}");

    let deep_dir = root.join("deep-ptmp");
    fs::create_dir_all(&deep_dir).unwrap();
    symlink(&real_target, deep_dir.join("h17")).unwrap();
    for i in (1..=16).rev() {
        symlink(format!("h{}", i + 1), deep_dir.join(format!("h{i}"))).unwrap();
    }
    symlink("h1", deep_dir.join("portage")).unwrap();
    let deep_fd = open_dir_nofollow(&deep_dir).unwrap();
    let err_deep =
        maybe_follow_trusted_portage_symlink(deep_fd.as_raw_fd(), euid, None).unwrap_err();
    assert_eq!(err_deep.raw_os_error(), Some(libc::ELOOP), "{err_deep}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase_env_package_env_symlinked_portage_tmpdir_override_resolves_and_stages() {
    use crate::portage_merge::resolve_phase_portage_tmpdir;

    let root = mk_tmp("pkg-env-tmpdir");
    let global_tmpdir = root.join("global-tmp");
    let real_fast = root.join("mnt-nvme/fast");
    let real_fast_portage = root.join("mnt-tmpfs/fast-portage");
    fs::create_dir_all(&global_tmpdir).unwrap();
    fs::create_dir_all(real_fast.join("tmp")).unwrap();
    fs::create_dir_all(real_fast_portage.join("app-misc/fastpkg-1.0/build-info")).unwrap();
    fs::write(
        real_fast_portage.join("app-misc/fastpkg-1.0/build-info/environment.bz2"),
        bz2_bytes(b"export FAST_ENV=1\n"),
    )
    .unwrap();

    // Symlinked ancestor `/fast -> <real>/fast` AND symlinked `/fast/tmp/portage -> <tmpfs>`.
    let fast_link = root.join("fast");
    symlink(&real_fast, &fast_link).unwrap();
    let pkg_tmpdir = fast_link.join("tmp");
    symlink(&real_fast_portage, real_fast.join("tmp/portage")).unwrap();

    // 1. Payload `portage_tmpdir` override takes precedence over global `default_tmpdir`.
    let req = serde_json::json!({
        "phase": "postinst",
        "cpv": "app-misc/fastpkg-1.0",
        "portage_tmpdir": pkg_tmpdir,
    });
    let resolved = resolve_phase_portage_tmpdir(&req, Some(&global_tmpdir));
    assert_eq!(resolved.as_deref(), Some(pkg_tmpdir.as_path()));

    // Missing, null, blank, relative, or `..`-containing payload `portage_tmpdir`
    // falls back safely to global `default_tmpdir`.
    for fallback_req in [
        serde_json::json!({"phase": "postinst"}),
        serde_json::json!({"phase": "postinst", "portage_tmpdir": null}),
        serde_json::json!({"phase": "postinst", "portage_tmpdir": "   "}),
        serde_json::json!({"phase": "postinst", "portage_tmpdir": "rel/tmp"}),
        serde_json::json!({"phase": "postinst", "portage_tmpdir": "./rel/tmp"}),
        serde_json::json!({"phase": "postinst", "portage_tmpdir": "/var/tmp/../etc"}),
        serde_json::json!({"phase": "postinst", "portage_tmpdir": "/var/tmp/.."}),
    ] {
        assert_eq!(
            resolve_phase_portage_tmpdir(&fallback_req, Some(&global_tmpdir)).as_deref(),
            Some(global_tmpdir.as_path()),
            "unsafe override should fall back: {fallback_req}"
        );
    }
    assert_eq!(
        resolve_phase_portage_tmpdir(
            &serde_json::json!({"phase": "postinst", "portage_tmpdir": "rel/tmp"}),
            Some(Path::new("/var/tmp/../etc")),
        ),
        None
    );

    // 2. Without the per-package override (only global_tmpdir + effective_root = `/`),
    //    staging under symlinked `/fast/tmp/portage/app-misc/fastpkg-1.0` fails with ELOOP
    //    when effective_root is `/` (or outside `root`).
    let build_dir = pkg_tmpdir.join("portage/app-misc/fastpkg-1.0");
    let err_without_override = stage_phase_build_dir(
        Some(&build_dir),
        None,
        &global_tmpdir,
        Some(&global_tmpdir),
        false,
    )
    .unwrap_err();
    assert_eq!(
        err_without_override.raw_os_error(),
        Some(libc::ELOOP),
        "{err_without_override}"
    );

    // 3. With `resolve_phase_portage_tmpdir` supplying `pkg_tmpdir`, staging succeeds
    //    across BOTH `<fast>/tmp/portage/<cat>/<pf>` AND `<fast>/tmp/mortis-gpkg-1/<cat>/<pf>`!
    stage_phase_build_dir(
        Some(&build_dir),
        None,
        &global_tmpdir,
        resolved.as_deref(),
        false,
    )
    .unwrap();
    assert_eq!(
        fs::read(real_fast_portage.join("app-misc/fastpkg-1.0/temp/environment")).unwrap(),
        b"export FAST_ENV=1\n"
    );

    let gpkg_stage = pkg_tmpdir.join("mortis-gpkg-1/app-misc/fastpkg-1.0");
    fs::create_dir_all(real_fast.join("tmp/mortis-gpkg-1/app-misc/fastpkg-1.0/build-info"))
        .unwrap();
    fs::write(
        real_fast.join("tmp/mortis-gpkg-1/app-misc/fastpkg-1.0/build-info/environment.bz2"),
        bz2_bytes(b"export GPKG_FAST=1\n"),
    )
    .unwrap();
    stage_phase_build_dir(
        Some(&gpkg_stage),
        None,
        &global_tmpdir,
        resolved.as_deref(),
        false,
    )
    .unwrap();
    assert_eq!(
        fs::read(real_fast.join("tmp/mortis-gpkg-1/app-misc/fastpkg-1.0/temp/environment"))
            .unwrap(),
        b"export GPKG_FAST=1\n"
    );

    let _ = fs::remove_dir_all(&root);
}
