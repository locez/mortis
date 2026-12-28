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
