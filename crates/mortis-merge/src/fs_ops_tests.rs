use super::*;

#[test]
fn apply_attrs_prefers_live_src_xattrs_over_stale_pax_xattrs() {
    let dir = std::env::temp_dir().join(format!("mortis-xattr-order-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::write(&src, b"bin").unwrap();
    fs::write(&dst, b"bin").unwrap();

    let mut live = BTreeMap::new();
    live.insert("user.fcaps".to_owned(), b"from-preinst".to_vec());
    live.insert("user.liveonly".to_owned(), b"live-val".to_vec());
    let mut warnings = Vec::new();
    set_xattr_entries(&src, &live, &[], &mut warnings).unwrap();
    // Skip only if filesystem does not support user.* xattrs (e.g. tmpfs without CONFIG_TMPFS_XATTR).
    if read_xattrs(&src, &[]).get("user.fcaps").map(Vec::as_slice) != Some(b"from-preinst") {
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let mut pax = BTreeMap::new();
    pax.insert("user.fcaps".to_owned(), b"stale-archive".to_vec());
    pax.insert("user.paxonly".to_owned(), b"from-archive".to_vec());
    let cfg = MergeConfig {
        root: dir.clone(),
        eroot: dir.clone(),
        config_root: dir.clone(),
        vdb_dir: dir.join("vdb"),
        tmpdir: dir.join("tmp"),
        config_protect: Vec::new(),
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: crate::MergeFeatures::default(),
    };
    let meta = fs::symlink_metadata(&src).unwrap();
    apply_attrs(&src, &dst, &meta, Some(&pax), &cfg, &mut warnings).unwrap();

    let got = read_xattrs(&dst, &[]);
    assert_eq!(
        got.get("user.fcaps").map(Vec::as_slice),
        Some(&b"from-preinst"[..])
    );
    assert_eq!(
        got.get("user.liveonly").map(Vec::as_slice),
        Some(&b"live-val"[..])
    );
    assert_eq!(
        got.get("user.paxonly").map(Vec::as_slice),
        Some(&b"from-archive"[..])
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_dir_mode_sets_0700_and_copy_file_sparse_preserves_holes() {
    let dir = std::env::temp_dir().join(format!("mortis-fsops-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // FS-16: create_dir_mode(0o700) never exposes group/other bits even under 0022 umask.
    let secret = dir.join("secret-dir");
    create_dir_mode(&secret, 0o700).unwrap();
    assert_eq!(fs::symlink_metadata(&secret).unwrap().mode() & 0o777, 0o700);

    // FS-17: copy_file_sparse preserves sparse holes and trailing hole length.
    let src_p = dir.join("sparse.src");
    let dst_p = dir.join("sparse.dst");
    let total = 2 * 1024 * 1024u64;
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = File::create(&src_p).unwrap();
        f.write_all(&[0xAAu8; 4096]).unwrap();
        f.seek(SeekFrom::Start(1024 * 1024)).unwrap();
        f.write_all(&[0x55u8; 4096]).unwrap();
        f.set_len(total).unwrap();
    }
    let src_meta = fs::metadata(&src_p).unwrap();
    let mut r = File::open(&src_p).unwrap();
    let mut w = File::create(&dst_p).unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    copy_file_sparse(&mut r, &src_p, &mut w, &dst_p, &mut buf).unwrap();
    drop(w);
    let dst_meta = fs::metadata(&dst_p).unwrap();
    assert_eq!(dst_meta.len(), total);
    assert_eq!(compute_md5(&src_p).unwrap(), compute_md5(&dst_p).unwrap());
    if src_meta.blocks() < 512 {
        assert!(
            dst_meta.blocks() < 512,
            "expected sparse destination (<512 blocks), got {}",
            dst_meta.blocks()
        );
    }

    // FS-18: user.* xattr on a 0444 file applied before chmod succeeds as non-root.
    let ro_src = dir.join("ro.src");
    let ro_dst = dir.join("ro.dst");
    fs::write(&ro_src, b"readonly").unwrap();
    fs::set_permissions(&ro_src, Permissions::from_mode(0o444)).unwrap();
    let probe = dir.join("xattr.probe");
    fs::write(&probe, b"p").unwrap();
    let mut probe_map = BTreeMap::new();
    probe_map.insert("user.probe".to_owned(), b"1".to_vec());
    let mut w_probe = Vec::new();
    set_xattr_entries(&probe, &probe_map, &[], &mut w_probe).unwrap();
    if read_xattrs(&probe, &[]).contains_key("user.probe") {
        let mut pax = BTreeMap::new();
        pax.insert("user.keep".to_owned(), b"val".to_vec());
        pax.insert("user.drop1".to_owned(), b"nope".to_vec());
        let cfg = MergeConfig {
            root: dir.clone(),
            eroot: dir.clone(),
            config_root: dir.clone(),
            vdb_dir: dir.join("vdb"),
            tmpdir: dir.join("tmp"),
            config_protect: Vec::new(),
            config_protect_mask: Vec::new(),
            collision_ignore: Vec::new(),
            xattr_exclude: vec!["user.drop[0-9]".into()],
            install_mask: Vec::new(),
            has_user_bashrc: false,
            features: crate::MergeFeatures::default(),
        };
        let meta = fs::symlink_metadata(&ro_src).unwrap();
        let mut src_file = open_regular_verified(&ro_src, meta.dev(), meta.ino()).unwrap();
        let mut notices = Vec::new();
        let (tmp, journal) = copy_to_secure_temp_from_fd(
            &mut src_file,
            &ro_src,
            &ro_dst,
            &meta,
            Some(&pax),
            &cfg,
            &mut buf,
            &mut notices,
            None,
        )
        .unwrap();
        fs::rename(&tmp, &ro_dst).unwrap();
        let _ = journal.commit();
        assert_eq!(fs::symlink_metadata(&ro_dst).unwrap().mode() & 0o777, 0o444);
        let got = read_xattrs(&ro_dst, &[]);
        assert_eq!(got.get("user.keep").map(Vec::as_slice), Some(&b"val"[..]));
        assert!(!got.contains_key("user.drop1"));
    }

    let _ = fs::remove_dir_all(&dir);
}

fn test_cfg(dir: &Path) -> MergeConfig {
    MergeConfig {
        root: dir.to_path_buf(),
        eroot: dir.to_path_buf(),
        config_root: dir.to_path_buf(),
        vdb_dir: dir.join("vdb"),
        tmpdir: dir.join("tmp"),
        config_protect: Vec::new(),
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: crate::MergeFeatures::default(),
    }
}

#[test]
fn m04_cross_fs_merged_usr_hardlink_does_not_leak_tmp_file() {
    let dir = std::env::temp_dir().join(format!("mortis-m04-hl-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let src_dir = dir.join("stage/usr/bin");
    let dst_dir = dir.join("root/usr/bin");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&dst_dir).unwrap();

    // Stage two intra-package hardlinks (`nlink == 2`) in `stage`.
    let src1 = src_dir.join("tool1");
    let src2 = src_dir.join("tool2");
    fs::write(&src1, b"binary-payload").unwrap();
    fs::hard_link(&src1, &src2).unwrap();
    let meta = fs::symlink_metadata(&src2).unwrap();
    assert_eq!(meta.nlink(), 2);

    // Pre-place `dest` as a distinct inode (simulating Entry 1 already copied
    // across mounts onto `root/usr/bin/tool`, with `hardlinks[key] = [dest]`).
    let dest = dst_dir.join("tool");
    fs::write(&dest, b"binary-payload").unwrap();
    let mut hardlinks: HashMap<(u64, u64), Vec<PathBuf>> = HashMap::new();
    hardlinks.insert((meta.dev(), meta.ino()), vec![dest.clone()]);

    let cfg = test_cfg(&dir.join("root"));
    let mut buf = vec![0u8; 4096];
    let mut notices = Vec::new();
    let mut src_file = open_regular_verified(&src2, meta.dev(), meta.ino()).unwrap();
    let md5 = compute_md5_fd(&mut src_file, &src2, &mut buf).unwrap();
    install_regular(
        src2.parent().unwrap(),
        &mut src_file,
        &src2,
        &dest,
        &meta,
        &md5,
        true,
        None,
        &cfg,
        &mut hardlinks,
        &mut buf,
        &mut notices,
    )
    .unwrap();

    let entries: Vec<String> = fs::read_dir(&dst_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries,
        vec!["tool".to_owned()],
        "cross-FS merged-usr hardlink must not leak .mortis-tmp.* siblings: {entries:?}"
    );
    assert_eq!(fs::symlink_metadata(&dest).unwrap().nlink(), 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn m08_deferred_ro_dir_applies_writable_target_mode_immediately_before_finalize() {
    let dir = std::env::temp_dir().join(format!("mortis-m08-rodir-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let cfg = test_cfg(&dir);

    for (src_mode, expected_initial) in [(0o555, 0o755), (0o550, 0o750), (0o500, 0o700)] {
        let src = dir.join(format!("src-{src_mode:o}"));
        let dst = dir.join(format!("dst-{src_mode:o}"));
        fs::create_dir(&src).unwrap();
        fs::set_permissions(&src, Permissions::from_mode(src_mode)).unwrap();
        create_dir_mode(&dst, 0o700).unwrap();

        let meta = fs::symlink_metadata(&src).unwrap();
        let mut notices = Vec::new();
        let post_xattrs =
            apply_ro_dir_initial_attrs(&src, &dst, &meta, None, &cfg, &mut notices).unwrap();
        assert_eq!(
            fs::symlink_metadata(&dst).unwrap().mode() & 0o7777,
            expected_initial,
            "initial mode for {src_mode:o} must widen only owner-write bit"
        );

        finalize_ro_dir_attrs(&dst, &meta, &post_xattrs, &cfg, &mut notices).unwrap();
        assert_eq!(
            fs::symlink_metadata(&dst).unwrap().mode() & 0o7777,
            src_mode,
            "finalized mode must restore exact {src_mode:o}"
        );
        let _ = fs::set_permissions(&src, Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&dst, Permissions::from_mode(0o700));
    }

    let _ = fs::remove_dir_all(&dir);
}
