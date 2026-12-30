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

    // `create_private_temp_dir` creates a 0700 directory.
    let priv_dir = create_private_temp_dir("mortis-safefs-test").unwrap();
    assert_eq!(
        fs::symlink_metadata(&priv_dir).unwrap().mode() & 0o777,
        0o700
    );
    let _ = fs::remove_dir_all(&priv_dir);

    let _ = fs::remove_dir_all(&tmp);
}
