use std::fs::{self, File, Permissions};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

fn mk_tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mortis-sys-safefs-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[allow(unsafe_code)]
fn mkfifo_test(path: &Path, mode: libc::mode_t) {
    let c = path_to_cstring(path).unwrap();
    // SAFETY: `c` is NUL-terminated and `mode` is a valid POSIX FIFO mode.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), mode) }, 0);
}

#[test]
fn open_regular_verified_rejects_symlinks_and_inode_swaps() {
    let tmp = mk_tmp("open-verified");
    let real = tmp.join("real");
    let other = tmp.join("other");
    let link = tmp.join("link");
    fs::write(&real, b"hello").unwrap();
    fs::write(&other, b"swapped").unwrap();
    symlink(&real, &link).unwrap();

    let meta_real = fs::symlink_metadata(&real).unwrap();
    let meta_other = fs::symlink_metadata(&other).unwrap();

    assert!(open_regular_verified(&real, meta_real.dev(), meta_real.ino()).is_ok());
    assert!(open_regular_verified(&link, meta_real.dev(), meta_real.ino()).is_err());

    let err = open_regular_verified(&real, meta_other.dev(), meta_other.ino()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn read_regular_file_capped_rejects_fifo_symlink_and_oversized_sparse() {
    let tmp = mk_tmp("capped-read");
    let ok = tmp.join("ok.json");
    fs::write(&ok, b"{}").unwrap();
    assert_eq!(read_regular_file_capped(&ok, 16).unwrap(), b"{}");
    assert_eq!(read_regular_to_string_nofollow(&ok, 16).unwrap(), "{}");

    // Reject symlink.
    let link = tmp.join("link");
    symlink(&ok, &link).unwrap();
    assert!(read_regular_file_capped(&link, 16).is_err());

    // Reject FIFO without blocking (`O_NONBLOCK`).
    let fifo = tmp.join("pipe");
    mkfifo_test(&fifo, 0o600);
    let err = read_regular_file_capped(&fifo, 16).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // Reject oversized sparse file without allocating it.
    let big = tmp.join("big.sparse");
    let f = File::create(&big).unwrap();
    f.set_len(1024 * 1024).unwrap();
    let err = read_regular_file_capped(&big, 1024).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn fchmod_regular_at_nofollow_handles_unreadable_file_and_ignores_symlink() {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    assert_eq!(SYS_FCHMODAT2, libc::SYS_fchmodat2);

    let tmp = mk_tmp("fchmod-unreadable");
    let unreadable = tmp.join("unreadable");
    let target = tmp.join("victim");
    let link = tmp.join("link");
    fs::write(&unreadable, b"x").unwrap();
    fs::write(&target, b"y").unwrap();
    fs::set_permissions(&unreadable, Permissions::from_mode(0o004)).unwrap();
    fs::set_permissions(&target, Permissions::from_mode(0o004)).unwrap();
    symlink(&target, &link).unwrap();

    let dir_fd = open_dir_nofollow(&tmp).unwrap();
    let res = fchmod_regular_at_nofollow(dir_fd.as_raw_fd(), c"unreadable", |m| m & !0o004);
    match res {
        Ok(()) => {
            assert_eq!(
                fs::symlink_metadata(&unreadable).unwrap().mode() & 0o777,
                0o000
            );
        }
        Err(ref e) if e.raw_os_error() == Some(libc::ENOSYS) => {}
        Err(err) => panic!("unexpected fchmod_regular_at_nofollow error: {err}"),
    }

    fchmod_regular_at_nofollow(dir_fd.as_raw_fd(), c"link", |m| m & !0o004).unwrap();
    assert_eq!(
        fs::symlink_metadata(&target).unwrap().mode() & 0o777,
        0o004,
        "symlink target must never be modified"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn remove_dir_all_writable_handles_0000_0555_and_does_not_touch_symlink_target() {
    let tmp = mk_tmp("rm-writable");
    let victim_dir = tmp.join("victim-dir");
    let victim_file = victim_dir.join("secret");
    fs::create_dir_all(&victim_dir).unwrap();
    fs::write(&victim_file, b"keep").unwrap();
    fs::set_permissions(&victim_dir, Permissions::from_mode(0o500)).unwrap();

    let target = tmp.join("build-dir");
    let nested_ro = target.join("a/b");
    let nested_zero = target.join("zero");
    fs::create_dir_all(&nested_ro).unwrap();
    fs::create_dir_all(&nested_zero).unwrap();
    fs::write(nested_ro.join("f"), b"drop").unwrap();
    fs::write(nested_zero.join("z"), b"drop0").unwrap();
    symlink(&victim_dir, target.join("link-to-victim")).unwrap();
    fs::set_permissions(&nested_ro, Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(target.join("a"), Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&nested_zero, Permissions::from_mode(0o000)).unwrap();

    remove_dir_all_writable(&target).unwrap();
    assert!(!target.exists());
    assert_eq!(
        fs::symlink_metadata(&victim_dir).unwrap().mode() & 0o777,
        0o500,
        "victim directory mode must not be widened through symlink"
    );

    // Top-level symlink is unlinked without touching target.
    let top_link = tmp.join("top-link");
    symlink(&victim_dir, &top_link).unwrap();
    remove_dir_all_writable(&top_link).unwrap();
    assert!(fs::symlink_metadata(&top_link).is_err());
    assert_eq!(
        fs::symlink_metadata(&victim_dir).unwrap().mode() & 0o777,
        0o500
    );

    // Missing path returns NotFound from remove_dir_all_writable and Ok(()) from remove_path_nofollow.
    assert_eq!(
        remove_dir_all_writable(&target).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    remove_path_nofollow(&target).unwrap();

    fs::set_permissions(&victim_dir, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::read(&victim_file).unwrap(), b"keep");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn rename_source_trust_disables_root_rename_from_non_root_or_writable_staging() {
    let tmp = mk_tmp("rename-trust");
    let img = tmp.join("image");
    let nested = img.join("usr/bin");
    fs::create_dir_all(&nested).unwrap();
    let file = nested.join("tool");
    fs::write(&file, b"bin").unwrap();
    let meta = fs::symlink_metadata(&file).unwrap();

    assert!(is_staging_dir_trusted_for_rename_with_euid(&img, 1000));
    assert!(is_rename_source_path_trusted_with_euid(
        1000, &img, &file, &meta, false
    ));

    assert!(!is_rename_source_path_trusted_with_euid(
        0, &img, &file, &meta, false
    ));
    fs::set_permissions(img.join("usr"), Permissions::from_mode(0o775)).unwrap();
    assert!(!is_rename_source_path_trusted_with_euid(
        0, &img, &file, &meta, true
    ));
    fs::set_permissions(&img, Permissions::from_mode(0o775)).unwrap();
    assert!(!is_staging_dir_trusted_for_rename_with_euid(&img, 0));

    // Relative paths and `.` / `..` components MUST fail closed under euid == 0,
    // even when pointing at real root-owned `0755` directories such as `/usr`.
    if let Ok(usr_bin_meta) = fs::symlink_metadata("/usr/bin")
        && usr_bin_meta.uid() == 0
        && (usr_bin_meta.mode() & 0o022) == 0
        && is_staging_dir_trusted_for_rename_with_euid(Path::new("/usr"), 0)
    {
        assert!(is_rename_source_path_trusted_with_euid(
            0,
            Path::new("/usr"),
            Path::new("/usr/bin"),
            &usr_bin_meta,
            true
        ));
        for bad_dir in [
            Path::new("usr"),
            Path::new("."),
            Path::new("./usr"),
            Path::new("//"),
            Path::new("/usr/"),
            Path::new("/usr/."),
            Path::new("/usr/./bin"),
            Path::new("/usr/bin/.."),
        ] {
            assert!(
                !is_staging_dir_trusted_for_rename_with_euid(bad_dir, 0),
                "expected euid=0 staging trust check to reject {}",
                bad_dir.display()
            );
        }
        for (bad_stage, bad_src) in [
            (Path::new("/usr"), Path::new("usr/bin")),
            (Path::new("usr"), Path::new("/usr/bin")),
            (Path::new("/usr/"), Path::new("/usr/bin")),
            (Path::new("/usr"), Path::new("/usr/bin/")),
            (Path::new("/usr"), Path::new("/usr/./bin")),
            (Path::new("/usr"), Path::new("/usr/bin/../bin")),
            (Path::new("/usr/.."), Path::new("/usr/bin")),
            (Path::new("/usr/share"), Path::new("/usr/bin")),
            (Path::new("/usr/bin"), Path::new("/usr/bin")),
        ] {
            assert!(
                !is_rename_source_path_trusted_with_euid(
                    0,
                    bad_stage,
                    bad_src,
                    &usr_bin_meta,
                    true
                ),
                "expected euid=0 rename source trust check to reject stage={} src={}",
                bad_stage.display(),
                bad_src.display()
            );
        }

        // Trailing-slash symlink bypass regression: POSIX `lstat("<link>/")` follows
        // the symlink, so a non-root symlink `<temp_dir>/usr-link -> /usr` inside
        // sticky `/tmp` MUST be rejected with trailing `/` for both staging and source.
        let usr_link =
            std::env::temp_dir().join(format!("mortis-safefs-usrlink-{}", std::process::id()));
        let _ = fs::remove_file(&usr_link);
        symlink("/usr", &usr_link).unwrap();
        let link_with_slash = PathBuf::from(format!("{}/", usr_link.display()));
        let link_child = usr_link.join("bin");
        let stage_trusted = is_staging_dir_trusted_for_rename_with_euid(&link_with_slash, 0);
        let src_trusted = is_rename_source_path_trusted_with_euid(
            0,
            &link_with_slash,
            &link_child,
            &usr_bin_meta,
            true,
        );
        let _ = fs::remove_file(&usr_link);
        assert!(
            !stage_trusted,
            "trailing-slash symlink {} must not be trusted under euid=0",
            link_with_slash.display()
        );
        assert!(
            !src_trusted,
            "trailing-slash symlink staging dir {} must not be trusted for rename under euid=0",
            link_with_slash.display()
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn dir_chain_helpers_renameat_noreplace_and_temp_dir() {
    let tmp = mk_tmp("misc");
    assert!(is_root_slash(Path::new("/")));
    assert!(!is_root_slash(Path::new("/usr")));
    assert_eq!(
        validate_normal_rel_path(Path::new("a/b")).unwrap(),
        PathBuf::from("a/b")
    );
    assert!(validate_normal_rel_path(Path::new("../a")).is_err());
    assert!(validate_single_normal_segment("foo").is_ok());
    assert!(validate_single_normal_segment("a/b").is_err());
    assert!(validate_single_normal_segment("..").is_err());

    let ensured = ensure_real_dir_chain(&tmp, Path::new("x/y")).unwrap();
    assert_eq!(ensured, tmp.join("x/y"));
    assert_eq!(
        verify_existing_real_dir_chain(&tmp, Path::new("x/y")).unwrap(),
        Some(tmp.join("x/y"))
    );
    assert_eq!(
        verify_existing_real_dir_chain(&tmp, Path::new("x/missing")).unwrap(),
        None
    );

    let dir_fd = open_dir_nofollow(&tmp).unwrap();
    fs::write(tmp.join("src"), b"1").unwrap();
    fs::write(tmp.join("exists"), b"2").unwrap();
    assert!(
        !renameat_noreplace(dir_fd.as_raw_fd(), c"src", dir_fd.as_raw_fd(), c"exists").unwrap()
    );
    assert!(renameat_noreplace(dir_fd.as_raw_fd(), c"src", dir_fd.as_raw_fd(), c"dst").unwrap());
    assert_eq!(fs::read(tmp.join("dst")).unwrap(), b"1");

    // `classify_openat_err` distinguishes symlink vs regular file vs missing.
    symlink(tmp.join("x"), tmp.join("sym_dir")).unwrap();
    let e_sym = openat_dir_nofollow(dir_fd.as_raw_fd(), c"sym_dir").unwrap_err();
    assert!(matches!(
        classify_openat_err(dir_fd.as_raw_fd(), c"sym_dir", e_sym),
        OpenDirErr::Symlink
    ));
    let e_file = openat_dir_nofollow(dir_fd.as_raw_fd(), c"dst").unwrap_err();
    assert!(matches!(
        classify_openat_err(dir_fd.as_raw_fd(), c"dst", e_file),
        OpenDirErr::NotDir
    ));
    let e_miss = openat_dir_nofollow(dir_fd.as_raw_fd(), c"nope").unwrap_err();
    assert!(matches!(
        classify_openat_err(dir_fd.as_raw_fd(), c"nope", e_miss),
        OpenDirErr::NotFound
    ));

    // `create_private_temp_dir` creates a 0700 directory owned by current euid
    // and rejects unsafe prefixes.
    let priv_dir = create_private_temp_dir("mortis-safefs-test").unwrap();
    let priv_meta = fs::symlink_metadata(&priv_dir).unwrap();
    assert_eq!(priv_meta.mode() & 0o777, 0o700);
    assert_eq!(priv_meta.uid(), current_euid());
    let _ = fs::remove_dir_all(&priv_dir);

    for bad_prefix in [
        "",
        ".",
        "..",
        "a/b",
        "foo/",
        "foo/.",
        "/abs",
        "foo\0bar",
        "a..b",
        "../escape",
    ] {
        let err = create_private_temp_dir(bad_prefix).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidInput,
            "prefix {bad_prefix:?} must be rejected with InvalidInput"
        );
    }

    // `enforce_private_dir_fd` fails closed on mismatched uid, tightens overly
    // permissive modes via `fchmod`, and propagates `fchmod` failures.
    let check_dir = tmp.join("priv-check");
    fs::create_dir(&check_dir).unwrap();
    fs::set_permissions(&check_dir, Permissions::from_mode(0o755)).unwrap();
    let check_fd = open_dir_nofollow(&check_dir).unwrap();
    let uid_err =
        tree::enforce_private_dir_fd(check_fd.as_raw_fd(), current_euid().wrapping_add(1))
            .unwrap_err();
    assert_eq!(uid_err.kind(), ErrorKind::PermissionDenied);
    // Tightening 0o755 -> 0o700 succeeds for matching owner.
    tree::enforce_private_dir_fd(check_fd.as_raw_fd(), current_euid()).unwrap();
    assert_eq!(
        fs::symlink_metadata(&check_dir).unwrap().mode() & 0o777,
        0o700
    );
    // When `fchmod` cannot modify the descriptor (e.g. an `O_PATH` fd on a 0755 dir),
    // `enforce_private_dir_fd` propagates the error instead of succeeding.
    fs::set_permissions(&check_dir, Permissions::from_mode(0o755)).unwrap();
    let c_check = path_to_cstring(&check_dir).unwrap();
    #[allow(unsafe_code)]
    let opath_fd = {
        // SAFETY: `c_check` is NUL-terminated; `O_PATH` yields a valid owned fd where
        // `fstat` succeeds and `fchmod` fails with `EBADF`.
        let raw = unsafe {
            libc::open(
                c_check.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(raw >= 0);
        // SAFETY: `raw >= 0` is a freshly opened owned descriptor.
        unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) }
    };
    assert!(tree::enforce_private_dir_fd(opath_fd.as_raw_fd(), current_euid()).is_err());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn openat_nofollow_creates_sets_cloexec_blocks_symlinks_and_handles_fifos() {
    use std::io::{Read, Write};

    let tmp = mk_tmp("openat-nofollow");
    let dir_fd = open_dir_nofollow(&tmp).unwrap();

    // 1. O_WRONLY | O_CREAT | O_EXCL creates a new file with FD_CLOEXEC set.
    let mut created = openat_nofollow(
        dir_fd.as_raw_fd(),
        c"regular.txt",
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
        0o600,
    )
    .unwrap();
    #[allow(unsafe_code)]
    let fd_flags = unsafe { libc::fcntl(created.as_raw_fd(), libc::F_GETFD) };
    assert!(fd_flags >= 0 && (fd_flags & libc::FD_CLOEXEC) != 0);
    created.write_all(b"hello-openat").unwrap();
    drop(created);

    // Re-creating with O_EXCL fails with AlreadyExists.
    let excl_err = openat_nofollow(
        dir_fd.as_raw_fd(),
        c"regular.txt",
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )
    .unwrap_err();
    assert_eq!(excl_err.kind(), ErrorKind::AlreadyExists);

    // Reading back via openat_nofollow succeeds and preserves content.
    let mut opened =
        openat_nofollow(dir_fd.as_raw_fd(), c"regular.txt", libc::O_RDONLY, 0).unwrap();
    let mut content = String::new();
    opened.read_to_string(&mut content).unwrap();
    assert_eq!(content, "hello-openat");

    // 2. Live symlink -> ELOOP on both read and write, target untouched.
    let victim = tmp.join("victim.txt");
    fs::write(&victim, b"SECRET").unwrap();
    symlink(&victim, tmp.join("live-link")).unwrap();
    let rd_sym = openat_nofollow(dir_fd.as_raw_fd(), c"live-link", libc::O_RDONLY, 0).unwrap_err();
    assert_eq!(rd_sym.raw_os_error(), Some(libc::ELOOP));
    let wr_sym = openat_nofollow(
        dir_fd.as_raw_fd(),
        c"live-link",
        libc::O_WRONLY | libc::O_CREAT,
        0o600,
    )
    .unwrap_err();
    assert_eq!(wr_sym.raw_os_error(), Some(libc::ELOOP));
    assert_eq!(fs::read(&victim).unwrap(), b"SECRET");

    // 3. Dangling symlink -> ELOOP with O_CREAT, dangling target NOT created.
    let dangling = tmp.join("must-not-exist");
    symlink(&dangling, tmp.join("dangling-link")).unwrap();
    let d_err = openat_nofollow(
        dir_fd.as_raw_fd(),
        c"dangling-link",
        libc::O_WRONLY | libc::O_CREAT,
        0o600,
    )
    .unwrap_err();
    assert_eq!(d_err.raw_os_error(), Some(libc::ELOOP));
    assert!(!dangling.exists());

    // 4. FIFO: O_RDONLY | O_NONBLOCK opens without blocking; openat_regular_nofollow rejects it.
    let fifo = tmp.join("pipe");
    mkfifo_test(&fifo, 0o600);
    let _fifo_fd = openat_nofollow(
        dir_fd.as_raw_fd(),
        c"pipe",
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )
    .unwrap();
    let reg_err = openat_regular_nofollow(dir_fd.as_raw_fd(), c"pipe").unwrap_err();
    assert_eq!(reg_err.kind(), ErrorKind::InvalidInput);

    let _ = fs::remove_dir_all(&tmp);
}
