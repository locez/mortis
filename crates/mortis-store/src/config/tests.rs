use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

pub(super) struct TempRoot(pub(super) PathBuf);

impl TempRoot {
    pub(super) fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-config-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(super) fn write(&self, rel: &str, content: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn parses_shell_quotes_continuations_and_var_expansion() {
    let base = BTreeMap::from([("BASE".to_owned(), "foo".to_owned())]);
    let text = concat!(
        "# comment\n",
        "COMMON=\"-O2 -pipe\"\n",
        "CFLAGS=\"${COMMON} -march=native\"\n",
        "FEATURES=\"a b\n",
        "  c\"\n",
        "FEATURES=\"${FEATURES} $BASE\"\n",
        "SINGLE='${COMMON}' # inline comment\n",
        "ESC=\"\\${LITERAL}\"\n",
        "CONT=one\\\n",
        "two\n",
    );
    let vars = parse::parse_shell_vars(text, &base);
    assert_eq!(vars["CFLAGS"], "-O2 -pipe -march=native");
    assert_eq!(vars["FEATURES"], "a b\n  c foo");
    assert_eq!(vars["SINGLE"], "${COMMON}");
    assert_eq!(vars["ESC"], "${LITERAL}");
    assert_eq!(vars["CONT"], "onetwo");
}

#[test]
fn loads_cascading_cross_repo_profiles_sets_and_user_rules() {
    let tmp = TempRoot::new("full");
    let gentoo = tmp.0.join("repos/gentoo");
    let overlay = tmp.0.join("repos/overlay");

    tmp.write(
        "etc/portage/repos.conf/00.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[overlay]\nlocation = {}\npriority = 50\n",
            gentoo.display(),
            overlay.display()
        ),
    );
    tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");
    tmp.write(
        "repos/overlay/metadata/layout.conf",
        "masters = gentoo\nprofile_eapi_when_unspecified = 8\n",
    );
    tmp.write("repos/gentoo/profiles/license_groups", "FREE GPL-2 MIT\n");
    tmp.write(
        "repos/gentoo/profiles/thirdpartymirrors",
        "gnu https://ftpmirror.gnu.org\n",
    );
    tmp.write("repos/gentoo/profiles/package.mask", "=cat/broken-1\n");

    tmp.write("repos/gentoo/profiles/base/eapi", "8\n");
    tmp.write(
        "repos/gentoo/profiles/base/make.defaults",
        "ARCH=\"amd64\"\nUSE=\"ssl nls\"\nUSE_EXPAND=\"VIDEO_CARDS\"\n",
    );
    tmp.write(
        "repos/gentoo/profiles/base/packages",
        "*sys-apps/baselayout\n*sys-apps/old\n",
    );
    tmp.write(
        "repos/overlay/profiles/mixin/packages",
        "app-misc/mixin-pkg\n",
    );
    tmp.write(
        "repos/overlay/profiles/host/parent",
        "gentoo:base\n:mixin\n",
    );
    tmp.write(
        "repos/overlay/profiles/host/packages",
        "-*sys-apps/old\napp-misc/host-pkg\n",
    );
    std::os::unix::fs::symlink(
        overlay.join("profiles/host"),
        tmp.0.join("etc/portage/make.profile"),
    )
    .unwrap();

    tmp.write(
        "usr/share/portage/config/make.globals",
        "FEATURES=\"sandbox userpriv\"\nDISTDIR=\"/var/cache/distfiles\"\n",
    );
    tmp.write(
        "etc/portage/make.conf",
        "FEATURES=\"${FEATURES} -sandbox test\"\nACCEPT_LICENSE=\"@FREE\"\nGENTOO_MIRRORS=\"https://m.example/\"\n",
    );
    tmp.write(
        "etc/portage/binrepos.conf",
        "[DEFAULT]\nverify-signature = true\n[gentoo]\nsync-uri = https://bin.example/amd64/\npriority = 10\n",
    );
    tmp.write(
        "etc/portage/mirrors",
        "local https://local.example/\ngnu https://my-gnu.example\n",
    );
    tmp.write(
        "etc/portage/package.use/00-base",
        "dev-libs/openssl asm # inline comment\n",
    );
    tmp.write(
        "etc/portage/package.use/.ignored",
        "dev-libs/openssl -asm\n",
    );
    tmp.write("etc/portage/package.env/a", "cat/a no-lto.conf\n");
    tmp.write("etc/portage/env/no-lto.conf", "FEATURES=\"-test\"\n");
    tmp.write("etc/portage/sets/my-set", "app-misc/from-set\n");
    tmp.write("etc/portage/sets.conf", "[smart-live]\nclass = demo\n");
    tmp.write("var/lib/portage/world", "app-misc/hello\n");
    tmp.write("var/lib/portage/world_sets", "@my-set\n");
    tmp.write(
        "var/lib/portage/preserved_libs_registry",
        r#"{"dev-libs/foo:0": ["dev-libs/foo-1.0", "42", ["/usr/lib64/libfoo.so.1"]]}"#,
    );

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        repo_overrides: Vec::new(),
        env_overrides: BTreeMap::new(),
    })
    .unwrap();

    assert_eq!(cfg.main_repo, "gentoo");
    assert_eq!(cfg.repos.len(), 2);
    assert_eq!(cfg.profiles.len(), 3);
    assert_eq!(cfg.profiles[0].repo.as_deref(), Some("gentoo"));
    assert_eq!(cfg.profiles[1].eapi, "8");
    assert!(cfg.features.contains("userpriv"));
    assert!(cfg.features.contains("test"));
    assert!(!cfg.features.contains("sandbox"));
    assert_eq!(cfg.local_mirrors, vec!["https://local.example"]);
    assert_eq!(cfg.gentoo_mirrors, vec!["https://m.example"]);
    assert_eq!(cfg.binrepos.len(), 1);
    assert_eq!(cfg.binrepos[0].verify_signature, Some(true));
    assert_eq!(
        cfg.binrepos[0].location.as_deref(),
        Some(tmp.0.join("var/cache/binhost/gentoo").as_path())
    );
    assert_eq!(cfg.sets.system, vec!["sys-apps/baselayout"]);
    assert_eq!(
        cfg.sets.profile,
        vec!["app-misc/mixin-pkg", "app-misc/host-pkg"]
    );
    assert_eq!(
        cfg.sets.selected,
        vec!["app-misc/hello", "app-misc/from-set"]
    );
    assert_eq!(cfg.sets.sets_conf["smart-live"]["class"], "demo");
    assert_eq!(cfg.sets.preserved_rebuild.len(), 1);
    assert_eq!(cfg.sets.preserved_rebuild[0].cpv, "dev-libs/foo-1.0");
    assert!(cfg.sets.preserved_rebuild_error.is_none());
    assert_eq!(cfg.user_package_use.len(), 1);
    assert_eq!(cfg.env_files["no-lto.conf"]["FEATURES"], "-test");
    assert_eq!(cfg.repo_rules[0].package_mask, vec!["=cat/broken-1"]);
}

#[test]
fn verify_signature_tristate_and_make_conf_use_isolation() {
    let tmp = TempRoot::new("tristate");
    let repo = tmp.0.join("repos/gentoo");
    tmp.write(
        "etc/portage/repos.conf",
        &format!("[gentoo]\nlocation = {}\n", repo.display()),
    );
    tmp.write("repos/gentoo/profiles/p/eapi", "8\n");
    tmp.write("repos/gentoo/profiles/p/make.defaults", "USE=\"-* bar\"\n");
    std::os::unix::fs::symlink(
        repo.join("profiles/p"),
        tmp.0.join("etc/portage/make.profile"),
    )
    .unwrap();
    tmp.write(
        "etc/portage/make.conf",
        "USE=\"${USE} foo\"\nPORTAGE_BINHOST=\"https://legacy.example/pkgs\"\n",
    );
    tmp.write(
        "etc/portage/binrepos.conf",
        "[DEFAULT]\nverify-signature = true\n[signed]\nsync-uri = https://s.example\n[unsigned]\nsync-uri = https://u.example\nverify-signature = false\n",
    );

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        repo_overrides: Vec::new(),
        env_overrides: BTreeMap::new(),
    })
    .unwrap();

    // make.conf USE must NOT inherit `-* bar` from profile defaults_scope.
    assert_eq!(cfg.make_conf["USE"].trim(), "foo");

    let by_uri: BTreeMap<&str, Option<bool>> = cfg
        .binrepos
        .iter()
        .map(|b| (b.sync_uri.as_str(), b.verify_signature))
        .collect();
    assert_eq!(by_uri["https://s.example"], Some(true));
    assert_eq!(by_uri["https://u.example"], Some(false));
    // PORTAGE_BINHOST must NOT inherit [DEFAULT] verify-signature = true.
    assert_eq!(by_uri["https://legacy.example/pkgs"], None);
}

#[test]
fn host_env_forwards_merge_vars_and_make_globals_falls_back() {
    let env = BTreeMap::from([
        ("INSTALL_MASK", "*.la /usr/share/doc"),
        ("PORTAGE_TMPDIR", "/tmp/portage"),
        ("CONFIG_PROTECT", "/etc /opt/conf"),
        ("CONFIG_PROTECT_MASK", "/etc/env.d"),
        ("COLLISION_IGNORE", "/lib/modules/*"),
        ("PORTAGE_XATTR_EXCLUDE", "security.evm"),
        ("NOCONFMEM", "1"),
        ("UNRELATED_VAR", "ignored"),
    ]);
    let opts = LoadOptions::default().with_env_lookup(|k| env.get(k).map(|v| (*v).to_owned()));
    for key in [
        "INSTALL_MASK",
        "PORTAGE_TMPDIR",
        "CONFIG_PROTECT",
        "CONFIG_PROTECT_MASK",
        "COLLISION_IGNORE",
        "PORTAGE_XATTR_EXCLUDE",
        "NOCONFMEM",
    ] {
        assert_eq!(opts.env_overrides[key], env[key]);
    }
    assert!(!opts.env_overrides.contains_key("UNRELATED_VAR"));

    let tmp = TempRoot::new("globals-fallback");
    let fallback = tmp.0.join("host/make.globals");
    tmp.write(
        "host/make.globals",
        "FEATURES=\"binpkg-docompress binpkg-dostrip\"\n",
    );
    let cfg_root = tmp.0.join("isolated");
    let inherited = load_make_globals(&cfg_root, &fallback).unwrap();
    assert_eq!(inherited["FEATURES"], "binpkg-docompress binpkg-dostrip");

    tmp.write(
        "isolated/usr/share/portage/config/make.globals",
        "FEATURES=\"custom-only\"\n",
    );
    let local = load_make_globals(&cfg_root, &fallback).unwrap();
    assert_eq!(local["FEATURES"], "custom-only");
}

#[test]
fn repos_and_binrepos_fall_back_to_host_global_config() {
    let tmp = TempRoot::new("global-repos-fallback");
    let host_repo = tmp.0.join("host-repos/gentoo");
    let overlay_repo = tmp.0.join("host-repos/overlay");
    let local_repo = tmp.0.join("local-repos/synth");
    fs::create_dir_all(&host_repo).unwrap();
    fs::create_dir_all(&overlay_repo).unwrap();
    fs::create_dir_all(&local_repo).unwrap();

    let host_repos_conf = tmp.0.join("host/repos.conf");
    tmp.write(
        "host/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
            host_repo.display()
        ),
    );
    let host_binrepos_conf = tmp.0.join("host/binrepos.conf");
    tmp.write("host/binrepos.conf", "[DEFAULT]\nverify-signature = true\n");

    let cfg_root = tmp.0.join("isolated");
    let etc_portage = cfg_root.join("etc/portage");
    fs::create_dir_all(&etc_portage).unwrap();
    let opts = LoadOptions {
        config_root: cfg_root.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };

    // 1. No local repos.conf anywhere under config_root (stage3 --config-root case):
    //    inherits [gentoo] from host fallback.
    let mut warnings = Vec::new();
    let (main_repo, repos) =
        load_repos_conf(&opts, &etc_portage, &host_repos_conf, &mut warnings).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(main_repo, "gentoo");
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0].name, "gentoo");
    assert_eq!(repos[0].location, host_repo);

    // 2. Overlay-only etc/portage/repos.conf merges on top of host fallback [gentoo].
    tmp.write(
        "isolated/etc/portage/repos.conf/overlay.conf",
        &format!(
            "[overlay]\nlocation = {}\npriority = 50\n",
            overlay_repo.display()
        ),
    );
    let (_, merged) =
        load_repos_conf(&opts, &etc_portage, &host_repos_conf, &mut warnings).unwrap();
    assert_eq!(
        merged.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["gentoo", "overlay"]
    );

    // 3. binrepos.conf inherits [DEFAULT] verify-signature = true from host fallback.
    tmp.write(
        "isolated/etc/portage/binrepos.conf",
        "[remote]\nsync-uri = https://bin.example/amd64/\n",
    );
    let binrepos = load_binrepos_conf(
        &opts,
        &etc_portage,
        &host_binrepos_conf,
        &BTreeMap::new(),
        &mut warnings,
    )
    .unwrap();
    assert_eq!(binrepos.len(), 1);
    assert_eq!(binrepos[0].verify_signature, Some(true));

    // 4. Local <config_root>/usr/share/portage/config/{repos,binrepos}.conf overrides
    //    host fallback completely (PORTAGE_OVERRIDE_EPREFIX / isolated fixtures).
    tmp.write(
        "isolated/usr/share/portage/config/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = synth\n[synth]\nlocation = {}\n",
            local_repo.display()
        ),
    );
    tmp.write(
        "isolated/usr/share/portage/config/binrepos.conf",
        "[DEFAULT]\nverify-signature = false\n",
    );
    let (local_main, local_repos) =
        load_repos_conf(&opts, &etc_portage, &host_repos_conf, &mut warnings).unwrap();
    assert_eq!(local_main, "synth");
    assert_eq!(
        local_repos
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        ["synth", "overlay"]
    );
    let local_binrepos = load_binrepos_conf(
        &opts,
        &etc_portage,
        &host_binrepos_conf,
        &BTreeMap::new(),
        &mut warnings,
    )
    .unwrap();
    assert_eq!(local_binrepos[0].verify_signature, Some(false));

    // 5. Self-contained etc/portage/repos.conf defining its own main-repo + location
    //    must stay isolated and NOT pull in host fallback [gentoo].
    let custom_root = tmp.0.join("custom-isolated");
    let custom_etc = custom_root.join("etc/portage");
    tmp.write(
        "custom-isolated/etc/portage/repos.conf/custom.conf",
        &format!(
            "[DEFAULT]\nmain-repo = synth\n[synth]\nlocation = {}\n",
            local_repo.display()
        ),
    );
    let custom_opts = LoadOptions {
        config_root: custom_root,
        root: tmp.0.clone(),
        ..Default::default()
    };
    let (custom_main, custom_repos) =
        load_repos_conf(&custom_opts, &custom_etc, &host_repos_conf, &mut warnings).unwrap();
    assert_eq!(custom_main, "synth");
    assert_eq!(
        custom_repos
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        ["synth"]
    );
}
