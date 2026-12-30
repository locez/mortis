//! Wave 3 environment-variable hardening regression suite for `mortis-store`
//! covering E1-01, E1-02/E3-02, E3-08, E2-01, E2-04, E2-05, E2-06, E2-07,
//! E2-09, E2-10, E2-11, E2-13, and `PROFILE_ONLY_VARIABLES` baseline hermeticity.

mod common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::TempRoot;
use mortis_pms::{Cpv, IuseEntry, Keyword, Slot};
use mortis_store::StoreError;
use mortis_store::cache::{EbuildHydrator, PortageHydrator, load_repos};
use mortis_store::config::{
    DEFAULT_FETCH_RESUME_MIN_SIZE, LoadOptions, PortageConfig, PortageSetExpander,
    SetPluginExpander, parse_fetch_resume_min_size,
};
use mortis_store::digest::{ChecksumFilter, DigestPolicy, HashAlgo, MultiHasher};
use mortis_store::use_eval::{PkgMeta, UseEvaluator};

/// Minimal self-contained fixture helper for Wave 3 config tests.
struct EnvFixture {
    tmp: TempRoot,
    env: BTreeMap<String, String>,
    unset_root: bool,
}

impl EnvFixture {
    fn new(tag: &str) -> Self {
        let tmp = TempRoot::new(tag);
        let repo = tmp.0.join("repos/gentoo");
        tmp.write(
            "etc/portage/repos.conf/gentoo.conf",
            &format!(
                "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
                repo.display()
            ),
        );
        tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");
        tmp.write("repos/gentoo/profiles/repo_name", "gentoo\n");
        tmp.write("repos/gentoo/profiles/p/eapi", "8\n");
        tmp.write(
            "repos/gentoo/profiles/p/make.defaults",
            "ARCH=\"amd64\"\nELIBC=\"glibc\"\nKERNEL=\"linux\"\nACCEPT_KEYWORDS=\"amd64\"\nUSE_EXPAND=\"VIDEO_CARDS\"\n",
        );
        let profile_link = tmp.0.join("etc/portage/make.profile");
        if let Some(parent) = profile_link.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        std::os::unix::fs::symlink(tmp.0.join("repos/gentoo/profiles/p"), &profile_link).unwrap();
        Self {
            tmp,
            env: BTreeMap::new(),
            unset_root: false,
        }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        self.tmp.write(rel, content)
    }

    fn load_result(&self) -> Result<PortageConfig, StoreError> {
        let mut opts = LoadOptions {
            config_root: self.tmp.0.clone(),
            root: self.tmp.0.clone(),
            repo_overrides: Vec::new(),
            env_overrides: self.env.clone(),
        };
        if self.unset_root {
            opts = opts.with_unset_root();
        }
        PortageConfig::load(&opts)
    }

    fn load(&self) -> PortageConfig {
        self.load_result().unwrap()
    }
}

#[test]
fn e1_01_and_e2_10_with_host_env_survives_non_utf8_and_keeps_cargo_build_jobs() {
    // Subprocess verifies real `LoadOptions::with_host_env()` when ambient process
    // environment contains invalid non-UTF-8 bytes alongside `CARGO_BUILD_JOBS`.
    const CHILD_FLAG: &str = "MORTIS_W3_NONUTF8_CHILD";
    if std::env::var_os(CHILD_FLAG).is_some() {
        let opts = LoadOptions::default().with_host_env();
        assert_eq!(
            opts.env_overrides
                .get("CARGO_BUILD_JOBS")
                .map(String::as_str),
            Some("3")
        );
        assert_eq!(
            opts.env_overrides.get("USE").map(String::as_str),
            Some("ssl")
        );
        assert!(!opts.env_overrides.contains_key("CARGO_HOME"));
        assert!(!opts.env_overrides.contains_key("CARGO_TARGET_DIR"));
        assert!(!opts.env_overrides.contains_key("MORTIS_NONUTF8_TEST"));
        assert!(!opts.env_overrides.contains_key("FEATURES"));
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let bad_val = OsString::from_vec(b"\xff\xfeinvalid".to_vec());
    let status = Command::new(exe)
        .args([
            "--exact",
            "e1_01_and_e2_10_with_host_env_survives_non_utf8_and_keeps_cargo_build_jobs",
            "--nocapture",
        ])
        .env(CHILD_FLAG, "1")
        .env("MORTIS_NONUTF8_TEST", &bad_val)
        .env("FEATURES", &bad_val)
        .env("CARGO_BUILD_JOBS", "3")
        .env("CARGO_HOME", "/tmp/ignored-cargo-home")
        .env("CARGO_TARGET_DIR", "/tmp/ignored-target")
        .env("USE", "ssl")
        .status()
        .unwrap();
    assert!(status.success(), "child panicked on non-UTF-8 ambient env");
}

#[test]
fn e1_02_e3_02_e3_08_python_helpers_resist_cwd_venv_pythonpath_and_sysroot() {
    const CHILD_FLAG: &str = "MORTIS_W3_PY_HELPER_CHILD";
    if let Some(root_os) = std::env::var_os(CHILD_FLAG) {
        let root = PathBuf::from(root_os);
        // 1. PortageSetExpander must succeed cleanly despite poisoned CWD, fake venv,
        //    hostile PYTHONPATH/PYTHONUSERBASE/PYTHONWARNINGS, and SYSROOT=/mnt/cross!
        let err = PortageSetExpander
            .expand_set_in_prefix(Path::new("/"), Path::new("/"), "", "mortis-no-such-set-w3")
            .unwrap_err();
        assert!(
            err.contains("PackageSetNotFound"),
            "expected clean Portage PackageSetNotFound (not CWD hijack or SYSROOT crash): {err}"
        );

        // 2. PortageHydrator targeting ROOT=/ must also resist poisoned CWD/venv/SYSROOT.
        let overlay = root.join("ov");
        let cfg = PortageConfig {
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            repos: vec![mortis_store::config::RepoConfig {
                name: "w3-ov".into(),
                location: overlay,
                priority: 50,
                masters: vec!["gentoo".into()],
                auto_sync: false,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut idx = load_repos(&cfg).unwrap();
        let pending = idx.take_uncached(&["app-misc/w3-demo".parse().unwrap()]);
        let out = PortageHydrator.hydrate(&cfg, &pending).unwrap();
        assert_eq!(out.packages.len(), 1, "warnings: {:?}", out.warnings);
        assert_eq!(out.packages[0].description, "Wave 3 isolated hydrator");
        return;
    }

    let has_portage = Command::new("/usr/bin/python3")
        .args(["-I", "-X", "utf8", "-c", "import portage"])
        .env("PORTAGE_CONFIGROOT", "/")
        .env("ROOT", "/")
        .env("SYSROOT", "/")
        .env_remove("PORTAGE_OVERRIDE_EPREFIX")
        .env_remove("PORTAGE_REPOSITORIES")
        .env_remove("EPREFIX")
        .status()
        .is_ok_and(|s| s.success());
    if !has_portage {
        return;
    }

    let tmp = TempRoot::new("w3-py-hijack");
    let poison_cwd = tmp.0.join("poison_cwd");
    fs::create_dir_all(&poison_cwd).unwrap();
    tmp.write("poison_cwd/portage.py", "raise SystemExit(42)\n");
    tmp.write("poison_cwd/json.py", "raise SystemExit(43)\n");

    let poison_pypath = tmp.0.join("poison_pypath");
    tmp.write("poison_pypath/portage.py", "raise SystemExit(44)\n");
    tmp.write(
        "poison_pypath/sitecustomize.py",
        "print('CORRUPT_STDOUT_FROM_SITECUSTOMIZE')\n",
    );

    let fake_venv = tmp.0.join("fake_venv");
    let fake_py = tmp.write("fake_venv/bin/python3", "#!/bin/sh\nexit 45\n");
    fs::set_permissions(&fake_py, fs::Permissions::from_mode(0o755)).unwrap();

    // Overlay for PortageHydrator test.
    tmp.write("ov/profiles/repo_name", "w3-ov\n");
    tmp.write(
        "ov/metadata/layout.conf",
        "masters = gentoo\nthin-manifests = true\n",
    );
    tmp.write(
        "ov/app-misc/w3-demo/w3-demo-1.0.ebuild",
        "EAPI=8\nDESCRIPTION=\"Wave 3 isolated hydrator\"\nSLOT=0\nKEYWORDS=\"amd64\"\n",
    );

    let path_with_venv = format!(
        "{}:{}",
        fake_venv.join("bin").display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into())
    );
    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .args([
            "--exact",
            "e1_02_e3_02_e3_08_python_helpers_resist_cwd_venv_pythonpath_and_sysroot",
            "--nocapture",
        ])
        .current_dir(&poison_cwd)
        .env(CHILD_FLAG, &tmp.0)
        .env("PATH", path_with_venv)
        .env("VIRTUAL_ENV", &fake_venv)
        .env("PYTHONPATH", &poison_pypath)
        .env("PYTHONUSERBASE", &poison_pypath)
        .env("PYTHONWARNINGS", "error")
        .env("PYTHONIOENCODING", "ascii")
        .env("PYTHONVERBOSE", "1")
        .env("SYSROOT", "/mnt/nonexistent-cross-sysroot")
        .env_remove("PORTAGE_OVERRIDE_EPREFIX")
        .env_remove("PORTAGE_REPOSITORIES")
        .env_remove("EPREFIX")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "poisoned child failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn e2_01_package_env_vs_process_env_precedence_features_reset_and_global_only() {
    let mut fx = EnvFixture::new("e2-01");
    fx.write(
        "etc/portage/make.conf",
        concat!(
            "FEATURES=\"test sandbox binpkg-request-signature\"\n",
            "INSTALL_MASK=\"/conf/mask\"\n",
            "PORTAGE_TMPDIR=\"/conf/tmp\"\n",
            "MAKEOPTS=\"-j8\"\n",
            "ALLOW_TEST=\"none\"\n",
            "CONFIG_PROTECT=\"/etc\"\n",
            "CONFIG_PROTECT_MASK=\"/etc/base\"\n",
        ),
    );
    fx.write("etc/portage/package.env", "app-misc/demo demo.conf\n");
    fx.write(
        "etc/portage/env/demo.conf",
        concat!(
            "FEATURES=\"-test -sandbox -binpkg-request-signature\"\n",
            "INSTALL_MASK=\"/usr/share/doc\"\n",
            "PORTAGE_TMPDIR=\"/penv/tmp\"\n",
            "MAKEOPTS=\"-j16\"\n",
            "ALLOW_TEST=\"none\"\n",
            "CONFIG_PROTECT=\"/evil/protect\"\n",
            "CONFIG_PROTECT_MASK=\"/etc/pkg\"\n",
        ),
    );
    fx.env
        .insert("FEATURES".into(), "test binpkg-request-signature".into());
    fx.env.insert("INSTALL_MASK".into(), String::new());
    fx.env.insert("PORTAGE_TMPDIR".into(), "/env/tmp".into());
    fx.env.insert("MAKEOPTS".into(), "-j1".into());
    fx.env.insert("ALLOW_TEST".into(), "all".into());
    fx.env
        .insert("CONFIG_PROTECT_MASK".into(), "-/etc/pkg".into());

    let cfg = fx.load();
    // CONFIG_PROTECT must be stripped from env_files (`global_only_vars`).
    assert!(!cfg.env_files["demo.conf"].contains_key("CONFIG_PROTECT"));

    let cpv: Cpv = "app-misc/demo-1.0".parse().unwrap();
    let slot: Slot = "0".parse().unwrap();
    let eff = cfg.effective_vars_for_pkg(&cpv, Some(&slot), Some("gentoo"));
    assert_eq!(eff["INSTALL_MASK"], "");
    assert_eq!(eff["PORTAGE_TMPDIR"], "/env/tmp");
    assert_eq!(eff["MAKEOPTS"], "-j1");
    assert_eq!(eff["ALLOW_TEST"], "all");
    assert!(
        eff["CONFIG_PROTECT"]
            .split_whitespace()
            .any(|p| p == "/etc")
    );
    assert!(!eff["CONFIG_PROTECT"].contains("/evil/protect"));
    assert!(
        eff["CONFIG_PROTECT_MASK"]
            .split_whitespace()
            .any(|p| p == "/etc/base")
    );
    assert!(!eff["CONFIG_PROTECT_MASK"].contains("/etc/pkg"));

    let feats = cfg.pkg_features_for(&cpv, Some(&slot), Some("gentoo"));
    assert!(feats.contains("test"));
    assert!(feats.contains("binpkg-request-signature"));
    assert!(!feats.contains("sandbox"));

    // UseEvaluator::pkg_features and RESTRICT="test" + ALLOW_TEST must match `env > pkg > conf`.
    let eval = UseEvaluator::new(&cfg);
    let iuse = vec![IuseEntry {
        flag: "test".into(),
        default: None,
    }];
    let kws = vec!["amd64".parse::<Keyword>().unwrap()];
    let meta = PkgMeta {
        cpv: &cpv,
        slot: &slot,
        repo: Some("gentoo"),
        eapi: "8",
        keywords: &kws,
        iuse: &iuse,
        restrict: "test",
        properties: "",
        license: "",
        build_id: None,
    };
    let eval_feats = eval.pkg_features(&meta);
    assert_eq!(eval_feats, feats);
    let eff_use = eval.eval_use(&meta);
    assert!(
        eff_use.enabled.contains("test"),
        "env ALLOW_TEST=all must beat package.env ALLOW_TEST=none and keep test enabled"
    );

    // FEATURES="-*" in package.env wipes conf features while env FEATURES still re-applies.
    fx.write("etc/portage/env/demo.conf", "FEATURES=\"-* keepme\"\n");
    let cfg2 = fx.load();
    let feats2 = cfg2.pkg_features_for(&cpv, Some(&slot), Some("gentoo"));
    assert!(feats2.contains("keepme"));
    assert!(feats2.contains("test"));
    assert!(feats2.contains("binpkg-request-signature"));
    assert!(!feats2.contains("sandbox"));
}

#[test]
fn e2_04_builtin_expand_map_expands_all_nine_builtins_in_defaults_and_make_conf() {
    let mut fx = EnvFixture::new("e2-04");
    let overlay = fx.tmp.0.join("repos/overlay");
    fx.write(
        "etc/portage/repos.conf/gentoo.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[overlay]\nlocation = {}\n",
            fx.tmp.0.join("repos/gentoo").display(),
            overlay.display()
        ),
    );
    fx.write("repos/overlay/metadata/layout.conf", "masters = gentoo\n");
    fx.write("repos/overlay/profiles/repo_name", "overlay\n");
    fx.write(
        "repos/gentoo/profiles/p/make.defaults",
        concat!(
            "ARCH=\"amd64\"\n",
            "PROF_PORTDIR=\"${PORTDIR}/eclass\"\n",
            "PROF_EPFX=\"${EPREFIX}/usr\"\n",
        ),
    );
    fx.write(
        "etc/portage/make.conf",
        concat!(
            "DISTDIR=\"${EPREFIX}/var/cache/distfiles\"\n",
            "PKGDIR=\"${EROOT}my_pkg\"\n",
            "PORTAGE_LOGDIR=\"${PORTAGE_CONFIGROOT}logs\"\n",
            "FROM_ROOT=\"${ROOT}var\"\n",
            "FROM_BROOT=\"${BROOT}/bin\"\n",
            "FROM_SYS=\"${SYSROOT}|${ESYSROOT}\"\n",
            "FROM_PORTDIR=\"${PORTDIR}/custom\"\n",
            "FROM_OVERLAY=\"${PORTDIR_OVERLAY}\"\n",
        ),
    );
    fx.env.insert("EPREFIX".into(), "/opt/gentoo".into());
    fx.env
        .insert("PORTAGE_OVERRIDE_EPREFIX".into(), "/opt/broot".into());
    fx.env.insert("SYSROOT".into(), "/mnt/sys".into());

    let cfg = fx.load();
    assert_eq!(
        cfg.distdir,
        PathBuf::from("/opt/gentoo/var/cache/distfiles")
    );
    assert_eq!(
        cfg.pkgdir,
        PathBuf::from(format!("{}/opt/gentoo/my_pkg", fx.tmp.0.display()))
    );
    assert_eq!(
        cfg.var("PORTAGE_LOGDIR"),
        Some(format!("{}/logs", fx.tmp.0.display()).as_str())
    );
    assert_eq!(
        cfg.var("FROM_ROOT"),
        Some(format!("{}/var", fx.tmp.0.display()).as_str())
    );
    assert_eq!(cfg.var("FROM_BROOT"), Some("/opt/broot/bin"));
    assert_eq!(cfg.var("FROM_SYS"), Some("/mnt/sys/|/mnt/sys/"));
    assert_eq!(
        cfg.var("FROM_PORTDIR"),
        Some(format!("{}/repos/gentoo/custom", fx.tmp.0.display()).as_str())
    );
    assert_eq!(
        cfg.var("FROM_OVERLAY"),
        Some(overlay.display().to_string().as_str())
    );
    assert_eq!(
        cfg.var("PROF_PORTDIR"),
        Some(format!("{}/repos/gentoo/eclass", fx.tmp.0.display()).as_str())
    );
    assert_eq!(cfg.var("PROF_EPFX"), Some("/opt/gentoo/usr"));
    // Blacklisted vars remain stripped from final make_conf.
    assert!(!cfg.make_conf.contains_key("ROOT"));
    assert!(!cfg.make_conf.contains_key("EROOT"));
    assert!(!cfg.make_conf.contains_key("PORTAGE_CONFIGROOT"));
    assert!(!cfg.make_conf.contains_key("BROOT"));
}

#[test]
fn e2_05_eprefix_precedence_matches_portage() {
    let mut fx = EnvFixture::new("e2-05");
    fx.write("etc/portage/make.conf", "EPREFIX=\"/from-conf\"\n");

    // 1. EPREFIX beats PORTAGE_OVERRIDE_EPREFIX.
    fx.env
        .insert("PORTAGE_OVERRIDE_EPREFIX".into(), "/tmp".into());
    fx.env.insert("EPREFIX".into(), "/var".into());
    assert_eq!(fx.load().eprefix, "/var");

    // 2. Explicit empty EPREFIX="" beats PORTAGE_OVERRIDE_EPREFIX and make.conf.
    fx.env.insert("EPREFIX".into(), String::new());
    let cfg_empty = fx.load();
    assert_eq!(cfg_empty.eprefix, "");
    assert_eq!(cfg_empty.eroot(), fx.tmp.0);

    // 3. Empty PORTAGE_OVERRIDE_EPREFIX="" does NOT shadow EPREFIX="/var".
    fx.env
        .insert("PORTAGE_OVERRIDE_EPREFIX".into(), String::new());
    fx.env.insert("EPREFIX".into(), "/var".into());
    assert_eq!(fx.load().eprefix, "/var");

    // 4. Empty PORTAGE_OVERRIDE_EPREFIX="" with unset EPREFIX ignores make.conf
    //    EPREFIX (Portage `special_env_vars.py:36` + `config.py:767` blacklist).
    fx.env.remove("EPREFIX");
    let cfg_blacklisted = fx.load();
    assert_eq!(cfg_blacklisted.eprefix, "");
    assert_eq!(cfg_blacklisted.eroot(), fx.tmp.0);
    assert!(!cfg_blacklisted.make_conf.contains_key("EPREFIX"));
}

#[test]
fn e2_06_gpg_dir_precedence_never_shadowed_by_host_make_globals() {
    let mut fx = EnvFixture::new("e2-06");

    // 1. Without local gnupg or explicit vars under non-`/` config_root, host make.globals
    //    must NOT escape --config-root to `/etc/portage/gnupg`.
    assert_eq!(fx.load().gpg_dir, None);

    // 2. Creating `<config_root>/etc/portage/gnupg` resolves to target keyring (not host).
    let local_gnupg = fx.tmp.0.join("etc/portage/gnupg");
    fs::create_dir_all(&local_gnupg).unwrap();
    assert_eq!(fx.load().gpg_dir, Some(local_gnupg.clone()));

    // 3. `PORTAGE_GPG_DIR` in make.conf beats local gnupg and host make.globals.
    fx.write("etc/portage/make.conf", "PORTAGE_GPG_DIR=\"/conf/gpg\"\n");
    assert_eq!(fx.load().gpg_dir, Some(PathBuf::from("/conf/gpg")));

    // 4. `BINPKG_GPG_VERIFY_GPG_HOME` in make.conf beats `PORTAGE_GPG_DIR` in same layer.
    fx.write(
        "etc/portage/make.conf",
        "PORTAGE_GPG_DIR=\"/conf/gpg\"\nBINPKG_GPG_VERIFY_GPG_HOME=\"/conf/verify\"\n",
    );
    assert_eq!(fx.load().gpg_dir, Some(PathBuf::from("/conf/verify")));

    // 5. Env `PORTAGE_GPG_DIR` beats make.conf `BINPKG_GPG_VERIFY_GPG_HOME`.
    fx.env.insert("PORTAGE_GPG_DIR".into(), "/env/gpg".into());
    assert_eq!(fx.load().gpg_dir, Some(PathBuf::from("/env/gpg")));
}

#[test]
fn e2_07_trailing_slashes_collapsed_and_make_conf_root_honored_when_unset() {
    let mut fx = EnvFixture::new("e2-07");
    let target_root = fx.tmp.0.join("target-root");
    fs::create_dir_all(&target_root).unwrap();
    fx.write(
        "etc/portage/make.conf",
        &format!("ROOT=\"{}///\"\n", target_root.display()),
    );
    let repo_under_root = target_root.join("var/db/repos/r1");
    fs::create_dir_all(&repo_under_root).unwrap();
    fx.write(
        "etc/portage/repos.conf/gentoo.conf",
        "[DEFAULT]\nmain-repo = r1\n[r1]\nlocation = %(ROOT)s/var/db/repos/r1\n",
    );

    // Unset ROOT via `with_unset_root()` honors `make.conf` ROOT and collapses `///`.
    fx.unset_root = true;
    let cfg = fx.load();
    assert_eq!(cfg.root, target_root);
    assert_eq!(cfg.repos.len(), 1);
    assert_eq!(cfg.repos[0].location, repo_under_root);

    // Explicit `ROOT=/mnt///` collapses trailing slashes and overrides make.conf ROOT.
    let opts = LoadOptions {
        config_root: fx.tmp.0.clone(),
        root: PathBuf::from(format!("{}///", fx.tmp.0.display())),
        ..Default::default()
    };
    let cfg2 = PortageConfig::load(&opts).unwrap();
    assert_eq!(cfg2.root, fx.tmp.0);
}

#[test]
fn e2_09_package_env_global_wildcard_promoted_to_conf_layer() {
    let fx = EnvFixture::new("e2-09");
    fx.write(
        "etc/portage/make.conf",
        "FEATURES=\"sandbox\"\nVIDEO_CARDS=\"nouveau\"\n",
    );
    fx.write("etc/portage/package.env", "*/* global.conf\n");
    fx.write(
        "etc/portage/env/global.conf",
        concat!(
            "FEATURES=\"test binpkg-request-signature\"\n",
            "EMERGE_DEFAULT_OPTS=\"--jobs=4 --verbose\"\n",
            "VIDEO_CARDS=\"amdgpu\"\n",
            "PORTAGE_TMPDIR=\"/global/tmp\"\n",
        ),
    );
    fx.write(
        "etc/portage/package.use",
        "app-misc/gpu VIDEO_CARDS: intel\n",
    );

    let cfg = fx.load();
    // Exact `*/*` entry popped out of user_package_env and promoted into make_conf.
    assert!(cfg.user_package_env.is_empty());
    assert!(cfg.features.contains("sandbox"));
    assert!(cfg.features.contains("test"));
    assert!(cfg.features.contains("binpkg-request-signature"));
    assert_eq!(cfg.emerge_default_opts, vec!["--jobs=4", "--verbose"]);
    assert_eq!(cfg.var("PORTAGE_TMPDIR"), Some("/global/tmp"));

    // Because `*/*` ran in `"conf"` (not `"pkg"`), per-package `package.use` wins!
    let eval = UseEvaluator::new(&cfg);
    let cpv: Cpv = "app-misc/gpu-1.0".parse().unwrap();
    let slot: Slot = "0".parse().unwrap();
    let iuse = vec![
        IuseEntry {
            flag: "video_cards_amdgpu".into(),
            default: None,
        },
        IuseEntry {
            flag: "video_cards_intel".into(),
            default: None,
        },
    ];
    let kws = vec!["amd64".parse::<Keyword>().unwrap()];
    let meta = PkgMeta {
        cpv: &cpv,
        slot: &slot,
        repo: Some("gentoo"),
        eapi: "8",
        keywords: &kws,
        iuse: &iuse,
        restrict: "",
        properties: "",
        license: "",
        build_id: None,
    };
    let eff = eval.eval_use(&meta);
    assert!(eff.enabled.contains("video_cards_intel"));
}

#[test]
fn e2_11_empty_portage_repositories_and_empty_dir_overrides() {
    let mut fx = EnvFixture::new("e2-11");
    fx.env.insert("PORTAGE_REPOSITORIES".into(), String::new());
    let cfg = fx.load();
    assert!(
        cfg.repos.is_empty(),
        "explicit PORTAGE_REPOSITORIES=\"\" must produce empty repo set, got {:?}",
        cfg.repos
    );

    // Explicit empty DISTDIR / PKGDIR / PORTAGE_TMPDIR in env must fail cleanly.
    fx.env.remove("PORTAGE_REPOSITORIES");
    for var in ["DISTDIR", "PKGDIR", "PORTAGE_TMPDIR"] {
        let mut bad = EnvFixture::new("e2-11-empty");
        bad.env.insert(var.into(), String::new());
        let err = bad.load_result().unwrap_err();
        assert!(
            matches!(err, StoreError::Parse { .. }) && err.to_string().contains(var),
            "expected explicit parse error for empty {var}, got {err:?}"
        );
    }

    // Unset DISTDIR/PKGDIR retain defaults.
    let clean = EnvFixture::new("e2-11-defaults").load();
    assert_eq!(clean.distdir, PathBuf::from("/var/cache/distfiles"));
    assert_eq!(clean.pkgdir, PathBuf::from("/var/cache/binpkgs"));
}

#[test]
fn e2_13_user_group_resume_min_size_and_checksum_filter_with_strong_floor() {
    let fx = EnvFixture::new("e2-13");
    let def = fx.load();
    assert_eq!(def.portage_username(), "portage");
    assert_eq!(def.portage_grpname(), "portage");
    assert_eq!(def.fetch_resume_min_size(), DEFAULT_FETCH_RESUME_MIN_SIZE);
    assert!(def.checksum_filter().is_transparent());

    fx.write(
        "etc/portage/make.conf",
        "PORTAGE_USERNAME=\"builduser\"\nPORTAGE_GRPNAME=\"buildgrp\"\nPORTAGE_FETCH_RESUME_MIN_SIZE=\"64K\"\nPORTAGE_CHECKSUM_FILTER=\"-* sha512\"\n",
    );
    let custom = fx.load();
    assert_eq!(custom.portage_username(), "builduser");
    assert_eq!(custom.portage_grpname(), "buildgrp");
    assert_eq!(custom.fetch_resume_min_size(), 64 * 1024);
    assert!(!custom.checksum_filter().is_transparent());
    assert!(custom.checksum_filter().allows(HashAlgo::Sha512));
    assert!(!custom.checksum_filter().allows(HashAlgo::Blake2b));

    assert_eq!(parse_fetch_resume_min_size("350K"), Some(350 * 1024));
    assert_eq!(parse_fetch_resume_min_size(" 2 m "), Some(2 * 1024 * 1024));
    assert_eq!(parse_fetch_resume_min_size("1024"), Some(1024));
    assert_eq!(parse_fetch_resume_min_size(""), None);
    assert_eq!(parse_fetch_resume_min_size("bad"), None);

    // ChecksumFilter honors filtering AND retains DigestPolicy::StrongRequired floor.
    let payload = b"mortis-wave3";
    let mut digests = BTreeMap::from([
        ("BLAKE2B".into(), "00".repeat(64)), // intentionally corrupt
        ("SHA512".into(), HashAlgo::Sha512.hex_digest(payload)),
        ("MD5".into(), HashAlgo::Md5.hex_digest(payload)),
    ]);

    // Filter to SHA512 only -> skips corrupt BLAKE2B and passes (SHA512 is strong!).
    let f_sha512 = ChecksumFilter::parse("-* sha512");
    let mut h =
        MultiHasher::for_digests_filtered(&digests, &f_sha512, DigestPolicy::StrongRequired);
    h.update(payload);
    h.verify_with_policy(
        Some(payload.len() as u64),
        &digests,
        DigestPolicy::StrongRequired,
    )
    .unwrap();

    // Filter to MD5 only under StrongRequired -> MUST retain strongest strong digest
    // (BLAKE2B) and reject the corrupt file rather than weakening to MD5!
    let f_md5 = ChecksumFilter::parse("-* md5");
    let mut h_floor =
        MultiHasher::for_digests_filtered(&digests, &f_md5, DigestPolicy::StrongRequired);
    h_floor.update(payload);
    let err = h_floor
        .verify_with_policy(
            Some(payload.len() as u64),
            &digests,
            DigestPolicy::StrongRequired,
        )
        .unwrap_err();
    assert!(matches!(err, StoreError::Mismatch { ref field, .. } if field == "BLAKE2B"));

    // Under AllowLegacyWeak with SHA1+MD5 only, `-* md5` skips corrupt SHA1.
    digests.clear();
    digests.insert("SHA1".into(), "00".repeat(20));
    digests.insert("MD5".into(), HashAlgo::Md5.hex_digest(payload));
    let mut h_weak =
        MultiHasher::for_digests_filtered(&digests, &f_md5, DigestPolicy::AllowLegacyWeak);
    h_weak.update(payload);
    h_weak
        .verify_with_policy(
            Some(payload.len() as u64),
            &digests,
            DigestPolicy::AllowLegacyWeak,
        )
        .unwrap();
}

#[test]
fn profile_only_vars_baseline_blocks_ambient_arch_without_make_globals() {
    let mut fx = EnvFixture::new("profile-only-baseline");
    fx.env.insert("ARCH".into(), "arm64".into());
    fx.env.insert("KERNEL".into(), "FreeBSD".into());
    fx.env.insert("ELIBC".into(), "musl".into());
    let cfg = fx.load();
    assert_eq!(cfg.var("ARCH"), Some("amd64"));
    assert_eq!(cfg.var("KERNEL"), Some("linux"));
    assert_eq!(cfg.var("ELIBC"), Some("glibc"));

    // Explicit `-ARCH` in profile PROFILE_ONLY_VARIABLES still permits ARCH override.
    fx.write(
        "repos/gentoo/profiles/p/make.defaults",
        "ARCH=\"amd64\"\nPROFILE_ONLY_VARIABLES=\"-ARCH\"\n",
    );
    let cfg2 = fx.load();
    assert_eq!(cfg2.var("ARCH"), Some("arm64"));
}
