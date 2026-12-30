use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicU64, Ordering};

fn mk_tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mortis-safefs-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn sec4_remove_dir_all_writable_cleans_readonly_trees_without_following_symlinks() {
    let base = mk_tmp("sec4-rm");
    let ext_file = base.join("external-file");
    let ext_dir = base.join("external-dir");
    fs::write(&ext_file, b"SECRET").unwrap();
    fs::set_permissions(&ext_file, Permissions::from_mode(0o400)).unwrap();
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(ext_dir.join("keep.txt"), b"KEEP").unwrap();
    fs::set_permissions(&ext_dir, Permissions::from_mode(0o500)).unwrap();

    // Build a read-only nested directory tree (`0000` inside `0555`) containing
    // symlinks pointing to the external `0400` file and `0500` directory.
    let tree = base.join("portage-bdir");
    let ro_outer = tree.join("ro-outer");
    let ro_inner = ro_outer.join("ro-inner");
    fs::create_dir_all(&ro_inner).unwrap();
    fs::write(ro_inner.join("file.txt"), b"data").unwrap();
    fs::set_permissions(ro_inner.join("file.txt"), Permissions::from_mode(0o444)).unwrap();
    symlink(&ext_file, ro_outer.join("link-file")).unwrap();
    symlink(&ext_dir, ro_outer.join("link-dir")).unwrap();
    fs::set_permissions(&ro_inner, Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&ro_outer, Permissions::from_mode(0o555)).unwrap();

    remove_dir_all_writable(&tree).expect("fd-safe cleanup must remove 0000/0555 tree");
    assert!(!tree.exists(), "target tree must be completely removed");

    // External symlink targets MUST remain untouched with their original permissions!
    assert_eq!(fs::read(&ext_file).unwrap(), b"SECRET");
    assert_eq!(
        fs::symlink_metadata(&ext_file).unwrap().mode() & 0o777,
        0o400,
        "SEC-4: symlink target file mode must never be modified"
    );
    assert_eq!(
        fs::symlink_metadata(&ext_dir).unwrap().mode() & 0o777,
        0o500,
        "SEC-4: symlink target dir mode must never be modified"
    );
    fs::set_permissions(&ext_dir, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::read(ext_dir.join("keep.txt")).unwrap(), b"KEEP");

    // Calling `remove_dir_all_writable` on a top-level symlink unlinks only the symlink.
    let top_link = base.join("top-link");
    symlink(&ext_dir, &top_link).unwrap();
    remove_dir_all_writable(&top_link).unwrap();
    assert!(fs::symlink_metadata(&top_link).is_err());
    assert!(ext_dir.join("keep.txt").is_file());

    fs::set_permissions(&ext_file, Permissions::from_mode(0o600)).unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn par5_clean_build_dir_for_features_honors_keepwork_and_keeptemp() {
    let base = mk_tmp("par5-clean");
    let seed = |name: &str| -> PathBuf {
        let bdir = base.join(name);
        for sub in [
            "image/usr/bin",
            "homedir",
            "empty",
            "distdir",
            "temp",
            "work/src",
            "build-info",
            ".ipc",
        ] {
            fs::create_dir_all(bdir.join(sub)).unwrap();
        }
        fs::write(bdir.join("image/usr/bin/app"), b"bin").unwrap();
        fs::write(bdir.join("temp/build.log"), b"log").unwrap();
        fs::write(bdir.join("work/src/main.c"), b"int main(){}").unwrap();
        fs::write(bdir.join("build-info/EAPI"), b"8\n").unwrap();
        for stamp in [".installed", ".unpacked", ".compiled", "files"] {
            fs::write(bdir.join(stamp), b"").unwrap();
        }
        bdir
    };

    // 1. Neither `keepwork` nor `keeptemp`: entire build_dir removed.
    let b_full = seed("full");
    clean_build_dir_for_features(&b_full, false, false).unwrap();
    assert!(!b_full.exists());

    // 2. `keeptemp` only: preserves `temp/`, removes `image/`, `work/`, `build-info/`, stamps.
    let b_temp = seed("keeptemp");
    clean_build_dir_for_features(&b_temp, false, true).unwrap();
    assert!(b_temp.join("temp/build.log").is_file());
    for gone in [
        "image",
        "homedir",
        "empty",
        "distdir",
        "work",
        "build-info",
        ".ipc",
        "files",
        ".installed",
        ".unpacked",
        ".compiled",
    ] {
        assert!(!b_temp.join(gone).exists(), "keeptemp must remove {gone}");
    }

    // 3. `keepwork`: preserves `temp/`, `work/`, `build-info/`, `.ipc/`, `files`, and phase stamps;
    //    removes `image/`, `homedir/`, `empty/`, `distdir/`, `.installed`.
    let b_work = seed("keepwork");
    clean_build_dir_for_features(&b_work, true, false).unwrap();
    assert!(b_work.join("temp/build.log").is_file());
    assert!(b_work.join("work/src/main.c").is_file());
    assert!(b_work.join("build-info/EAPI").is_file());
    assert!(b_work.join(".unpacked").is_file());
    assert!(b_work.join(".compiled").is_file());
    for gone in ["image", "homedir", "empty", "distdir", ".installed"] {
        assert!(!b_work.join(gone).exists(), "keepwork must remove {gone}");
    }

    let _ = fs::remove_dir_all(&base);
}
