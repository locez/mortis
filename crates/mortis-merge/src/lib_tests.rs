use super::*;

#[test]
fn merge_config_derives_paths_incrementals_and_features() {
    let mut cfg = PortageConfig {
        config_root: PathBuf::from("/mnt/cfg"),
        root: PathBuf::from("/mnt/root"),
        ..PortageConfig::default()
    };
    cfg.vars.insert("PORTAGE_TMPDIR".into(), "/mnt/tmp".into());
    cfg.vars.insert(
        "CONFIG_PROTECT".into(),
        "/etc /usr/share -/usr/share /var/lib".into(),
    );
    cfg.vars
        .insert("CONFIG_PROTECT_MASK".into(), "/etc/env.d /etc/gconf".into());
    cfg.vars.insert(
        "COLLISION_IGNORE".into(),
        "/lib/modules/* /usr/share/info/dir".into(),
    );
    cfg.vars.insert(
        "PORTAGE_XATTR_EXCLUDE".into(),
        "btrfs.* security.evm".into(),
    );
    cfg.vars.insert("INSTALL_MASK".into(), "*.la".into());
    cfg.features.insert("preserve-libs".into());
    cfg.features.insert("collision-protect".into());
    cfg.features.insert("xattr".into());
    cfg.features.insert("sfperms".into());
    cfg.features.insert("nodoc".into());
    cfg.features.insert("binpkg-docompress".into());

    let m = MergeConfig::from_portage_config(&cfg);
    assert_eq!(m.root, PathBuf::from("/mnt/root"));
    assert_eq!(m.eroot, PathBuf::from("/mnt/root"));
    assert_eq!(m.vdb_dir, PathBuf::from("/mnt/root/var/db/pkg"));
    assert_eq!(m.tmpdir, PathBuf::from("/mnt/tmp"));
    assert_eq!(m.config_protect, vec!["/etc", "/var/lib"]);
    assert_eq!(m.config_protect_mask, vec!["/etc/env.d", "/etc/gconf"]);
    assert_eq!(m.collision_ignore.len(), 2);
    assert_eq!(m.xattr_exclude.len(), 2);
    assert_eq!(m.install_mask, vec!["*.la", "/usr/share/doc"]);
    assert!(!m.has_user_bashrc);
    assert!(m.features.preserve_libs && m.features.collision_protect && m.features.xattr);
    assert!(m.features.sfperms && m.features.nodoc && m.features.needs_instprep);
    assert!(!m.features.protect_owned && !m.features.noconfmem && !m.features.noman);

    // Per-package `/etc/portage/package.env` + `/etc/portage/env/<cat>/<pn>` bashrc.
    let tmp = std::env::temp_dir().join(format!("mortis-penv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("etc/portage/env/app-misc")).unwrap();
    std::fs::write(
        tmp.join("etc/portage/env/app-misc/foo"),
        "post_pkg_preinst() { :; }\n",
    )
    .unwrap();
    cfg.user_package_env
        .push(("app-misc/foo".into(), vec!["extra.conf".into()]));
    let mut ev = std::collections::BTreeMap::new();
    ev.insert("INSTALL_MASK".into(), "/usr/share/drop".into());
    ev.insert("FEATURES".into(), "-sfperms unmerge-orphans".into());
    ev.insert("CONFIG_PROTECT".into(), "-* /forbidden".into());
    cfg.env_files.insert("extra.conf".into(), ev);
    let mut m2 = m.clone();
    m2.config_root = tmp.clone();
    m2.apply_package_env(&cfg, "app-misc/foo-1.0-r1", "0", None);
    assert!(m2.install_mask.iter().any(|p| p == "/usr/share/drop"));
    assert!(!m2.features.sfperms && m2.features.unmerge_orphans);
    assert_eq!(
        m2.config_protect,
        vec!["/etc", "/var/lib"],
        "CONFIG_PROTECT must ignore package.env (global_only_vars)"
    );
    assert!(m2.has_bashrc_for("app-misc/foo-1.0-r1", "0", None));
    assert!(!m2.has_bashrc_for("app-misc/other-1.0", "0", None));

    // Process env_overrides beat package.env (env > pkg > conf) and FEATURES="-*".
    cfg.make_conf
        .insert("INSTALL_MASK".into(), "/usr/share/conf".into());
    cfg.make_conf
        .insert("FEATURES".into(), "preserve-libs sfperms".into());
    cfg.env_overrides
        .insert("INSTALL_MASK".into(), String::new());
    cfg.env_overrides
        .insert("FEATURES".into(), "sfperms".into());
    cfg.env_files
        .get_mut("extra.conf")
        .unwrap()
        .insert("FEATURES".into(), "-* unmerge-orphans".into());
    let mut m3 = m.clone();
    m3.apply_package_env(&cfg, "app-misc/foo-1.0-r1", "0", None);
    assert!(
        m3.install_mask.is_empty(),
        "env INSTALL_MASK=\"\" must clear package.env INSTALL_MASK"
    );
    assert!(
        !m3.features.preserve_libs && m3.features.unmerge_orphans && m3.features.sfperms,
        "FEATURES=\"-*\" clears pre-env then env_overrides re-applies sfperms"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}
