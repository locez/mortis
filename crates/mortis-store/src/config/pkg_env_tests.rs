use super::*;

#[test]
fn resolve_pkg_var_and_features_enforce_env_gt_pkg_gt_conf_reset_and_global_only() {
    let mut cfg = PortageConfig::default();
    cfg.make_globals
        .insert("FEATURES".into(), "sandbox preserve-libs".into());
    cfg.make_conf
        .insert("INSTALL_MASK".into(), "/usr/share/man".into());
    cfg.make_conf
        .insert("PORTAGE_TMPDIR".into(), "/conf/tmp".into());
    cfg.make_conf.insert("MAKEOPTS".into(), "-j8".into());
    cfg.make_conf.insert("ALLOW_TEST".into(), "network".into());
    cfg.make_conf
        .insert("CONFIG_PROTECT_MASK".into(), "/etc/env.d".into());
    cfg.vars.insert("CONFIG_PROTECT".into(), "/etc".into());

    cfg.user_package_env
        .push(("app-misc/demo".into(), vec!["override.conf".into()]));
    cfg.env_files.insert(
        "override.conf".into(),
        BTreeMap::from([
            (
                "FEATURES".into(),
                "-test -sandbox -binpkg-request-signature".into(),
            ),
            ("INSTALL_MASK".into(), "/usr/share/doc".into()),
            ("PORTAGE_TMPDIR".into(), "/penv/tmp".into()),
            ("MAKEOPTS".into(), "-j16".into()),
            ("ALLOW_TEST".into(), "none".into()),
            ("CONFIG_PROTECT".into(), "-* /forbidden".into()),
            ("CONFIG_PROTECT_MASK".into(), "/etc/gconf".into()),
        ]),
    );

    cfg.env_overrides
        .insert("FEATURES".into(), "test binpkg-request-signature".into());
    cfg.env_overrides
        .insert("INSTALL_MASK".into(), String::new());
    cfg.env_overrides
        .insert("PORTAGE_TMPDIR".into(), "/env/tmp".into());
    cfg.env_overrides.insert("MAKEOPTS".into(), "-j1".into());
    cfg.env_overrides.insert("ALLOW_TEST".into(), "all".into());
    cfg.env_overrides
        .insert("CONFIG_PROTECT_MASK".into(), "-/etc/gconf".into());

    let feats = cfg.resolve_pkg_features("app-misc/demo-1.0", "0", Some("gentoo"));
    assert!(feats.contains("test"));
    assert!(feats.contains("binpkg-request-signature"));
    assert!(feats.contains("preserve-libs"));
    assert!(!feats.contains("sandbox"));

    assert_eq!(
        cfg.resolve_pkg_var("INSTALL_MASK", "app-misc/demo-1.0", "0", None)
            .as_deref(),
        Some("")
    );
    assert_eq!(
        cfg.resolve_pkg_var("PORTAGE_TMPDIR", "app-misc/demo-1.0", "0", None)
            .as_deref(),
        Some("/env/tmp")
    );
    assert_eq!(
        cfg.resolve_pkg_var("MAKEOPTS", "app-misc/demo-1.0", "0", None)
            .as_deref(),
        Some("-j1")
    );
    assert_eq!(
        cfg.resolve_pkg_var("ALLOW_TEST", "app-misc/demo-1.0", "0", None)
            .as_deref(),
        Some("all")
    );
    assert_eq!(
        cfg.resolve_pkg_var("CONFIG_PROTECT", "app-misc/demo-1.0", "0", None)
            .as_deref(),
        Some("/etc")
    );
    assert_eq!(
        cfg.resolve_pkg_var("CONFIG_PROTECT_MASK", "app-misc/demo-1.0", "0", None)
            .as_deref(),
        Some("/etc/env.d")
    );

    cfg.env_files
        .get_mut("override.conf")
        .unwrap()
        .insert("FEATURES".into(), "-* userpriv".into());
    let feats_reset = cfg.resolve_pkg_features("app-misc/demo-1.0", "0", None);
    assert!(!feats_reset.contains("preserve-libs"));
    assert!(feats_reset.contains("userpriv"));
    assert!(feats_reset.contains("test"));
    assert!(feats_reset.contains("binpkg-request-signature"));
}
