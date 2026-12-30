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
    assert_eq!(vars["FEATURES"], "a b   c foo");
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
        "masters = gentoo\nprofile-formats = portage-2 profile-default-eapi profile-set\nprofile_eapi_when_unspecified = 8\n",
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

    let load = || {
        PortageConfig::load(&LoadOptions {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            ..Default::default()
        })
        .unwrap()
    };
    let cfg = load();
    // Per Portage `config.py:678-715`, leaf profile `USE` stays in `expand_map`
    // for `make.conf`, while `/etc/portage/profile` pops `USE` before itself.
    assert_eq!(cfg.make_conf["USE"].trim(), "-* bar foo");
    fs::create_dir_all(tmp.0.join("etc/portage/profile")).unwrap();
    assert_eq!(load().make_conf["USE"].trim(), "foo");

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
        ("INPUT_DEVICES", "libinput synaptics"),
        ("LLVM_TARGETS", "X86 AMDGPU"),
        ("GRUB_PLATFORMS", "efi-64"),
        ("PATH", "/usr/bin"),
        ("HOME", "/home/user"),
        ("XDG_SESSION_TYPE", "wayland"),
        ("PF", "spoofed-1.0"),
        ("PORTAGE_CONFIGROOT", "/spoofed"),
        ("lowercase_var", "ignored"),
    ]);
    let opts = LoadOptions::default()
        .with_env_pairs(env.iter().map(|(&k, &v)| (k.to_owned(), v.to_owned())));
    for key in [
        "INSTALL_MASK",
        "PORTAGE_TMPDIR",
        "CONFIG_PROTECT",
        "CONFIG_PROTECT_MASK",
        "COLLISION_IGNORE",
        "PORTAGE_XATTR_EXCLUDE",
        "NOCONFMEM",
        "INPUT_DEVICES",
        "LLVM_TARGETS",
        "GRUB_PLATFORMS",
    ] {
        assert_eq!(opts.env_overrides[key], env[key]);
    }
    for blocked in [
        "PATH",
        "HOME",
        "XDG_SESSION_TYPE",
        "PF",
        "PORTAGE_CONFIGROOT",
        "lowercase_var",
    ] {
        assert!(
            !opts.env_overrides.contains_key(blocked),
            "{blocked} must be filtered"
        );
    }

    let tmp = TempRoot::new("globals-fallback");
    let fallback = tmp.0.join("host/make.globals");
    tmp.write(
        "host/make.globals",
        "FEATURES=\"binpkg-docompress binpkg-dostrip\"\n",
    );
    let cfg_root = tmp.0.join("isolated");
    let empty = BTreeMap::new();
    let (inherited, is_local) = load_make_globals(&cfg_root, &fallback, None, &empty).unwrap();
    assert!(!is_local);
    assert_eq!(inherited["FEATURES"], "binpkg-docompress binpkg-dostrip");

    let globals_rel = "isolated/usr/share/portage/config/make.globals";
    tmp.write(globals_rel, "FEATURES=\"custom-only\"\n");
    let (local, is_local) = load_make_globals(&cfg_root, &fallback, None, &empty).unwrap();
    assert!(is_local);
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
    let loaded = load_repos_conf(
        &opts,
        &etc_portage,
        &host_repos_conf,
        "",
        &opts.root,
        None,
        false,
        &mut warnings,
    )
    .unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(loaded.main_repo, "gentoo");
    assert_eq!(loaded.repos.len(), 1);
    assert_eq!(loaded.repos[0].name, "gentoo");
    assert_eq!(loaded.repos[0].location, host_repo);

    // 2. Overlay-only etc/portage/repos.conf merges on top of host fallback [gentoo].
    tmp.write(
        "isolated/etc/portage/repos.conf/overlay.conf",
        &format!(
            "[overlay]\nlocation = {}\npriority = 50\n",
            overlay_repo.display()
        ),
    );
    let merged = load_repos_conf(
        &opts,
        &etc_portage,
        &host_repos_conf,
        "",
        &opts.root,
        None,
        false,
        &mut warnings,
    )
    .unwrap()
    .repos;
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
        "",
        &opts.root,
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
    let local_loaded = load_repos_conf(
        &opts,
        &etc_portage,
        &host_repos_conf,
        "",
        &opts.root,
        None,
        false,
        &mut warnings,
    )
    .unwrap();
    assert_eq!(local_loaded.main_repo, "synth");
    assert_eq!(
        local_loaded
            .repos
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        ["synth", "overlay"]
    );
    let local_binrepos = load_binrepos_conf(
        &opts,
        &etc_portage,
        &host_binrepos_conf,
        "",
        &opts.root,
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
    let custom_loaded = load_repos_conf(
        &custom_opts,
        &custom_etc,
        &host_repos_conf,
        "",
        &custom_opts.root,
        None,
        false,
        &mut warnings,
    )
    .unwrap();
    assert_eq!(custom_loaded.main_repo, "synth");
    assert_eq!(
        custom_loaded
            .repos
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        ["synth"]
    );
}

#[test]
fn configured_sets_merge_order_skips_multiset_and_honors_overrides() {
    let tmp = TempRoot::new("configured-sets");

    // Global sets/*.conf (portage.conf then xorg.conf lexicographically).
    tmp.write(
        "usr/share/portage/config/sets/portage.conf",
        concat!(
            "[usersets]\n",
            "class = portage.sets.files.StaticFileSet\n",
            "multiset = TRUE\n",
            "directory = %(PORTAGE_CONFIGROOT)setc/portage/sets\n\n",
            "[live-rebuild]\n",
            "class = portage.sets.dbapi.VariableSet\n",
            "variable = PROPERTIES\n",
            "includes = live\n\n",
            "[module-rebuild]\n",
            "class = portage.sets.dbapi.OwnerSet\n",
            "files = /lib/modules\n",
            "exclude-files = /usr/src/linux*\n\n",
            "[x11-module-rebuild]\n",
            "class = portage.sets.dbapi.OwnerSet\n",
            "files = /usr/lib*/xorg/modules\n",
            "exclude-files = /usr/bin/Xorg\n",
        ),
    );
    tmp.write(
        "usr/share/portage/config/sets/xorg.conf",
        concat!(
            "[x11-module-rebuild]\n",
            "class = portage.sets.dbapi.VariableSet\n",
            "world-candidate = false\n",
            "variable = CATEGORY\n",
            "includes = x11-drivers\n",
        ),
    );

    // Repo-level sets.conf overrides or adds sets before /etc/portage/sets.conf.
    let repo_dir = tmp.0.join("repos/gentoo");
    tmp.write(
        "etc/portage/repos.conf",
        &format!("[gentoo]\nlocation = {}\n", repo_dir.display()),
    );
    tmp.write(
        "repos/gentoo/sets.conf",
        "[repo-extra]\nclass = demo.RepoSet\n",
    );

    // User /etc/portage/sets.conf overrides global/repo sets and adds plugin set.
    tmp.write(
        "etc/portage/sets.conf",
        concat!(
            "[smart-live-rebuild]\n",
            "class = smartliverebuild.sets.SmartLiveRebuildSet\n",
            "world-candidate = False\n\n",
            "[custom-multi]\n",
            "class = portage.sets.dbapi.CategorySet\n",
            "multiset = yes\n\n",
            "[module-rebuild]\n",
            "exclude-files = /usr/src/linux* /usr/src/custom*\n",
        ),
    );
    tmp.write("etc/portage/sets/desktop", "app-misc/foo\n");
    tmp.write("etc/portage/sets/.hidden", "app-misc/ignored\n");
    tmp.write("etc/portage/sets/backup~", "app-misc/ignored\n");

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    })
    .unwrap();

    // multiset = true/yes sections must never be exposed.
    assert!(!cfg.sets.configured_sets.contains_key("usersets"));
    assert!(!cfg.sets.configured_sets.contains_key("custom-multi"));

    // xorg.conf overrode [x11-module-rebuild] from OwnerSet to VariableSet.
    let x11 = &cfg.sets.configured_sets["x11-module-rebuild"];
    assert_eq!(x11.class, "portage.sets.dbapi.VariableSet");
    assert_eq!(x11.fields["variable"], "CATEGORY");
    assert_eq!(x11.fields["includes"], "x11-drivers");

    // /etc/portage/sets.conf merged on top of portage.conf [module-rebuild].
    let mods = &cfg.sets.configured_sets["module-rebuild"];
    assert_eq!(mods.class, "portage.sets.dbapi.OwnerSet");
    assert_eq!(mods.fields["files"], "/lib/modules");
    assert_eq!(
        mods.fields["exclude-files"],
        "/usr/src/linux* /usr/src/custom*"
    );

    assert_eq!(
        cfg.sets.configured_sets["live-rebuild"].fields["variable"],
        "PROPERTIES"
    );
    assert_eq!(cfg.sets.configured_sets["repo-extra"].class, "demo.RepoSet");
    assert_eq!(
        cfg.sets.configured_sets["smart-live-rebuild"].class,
        "smartliverebuild.sets.SmartLiveRebuildSet"
    );

    // Lightweight zero-VDB discovery returns builtins, configured sets, and
    // static file sets while omitting multiset/hidden/backup entries.
    let discovered = discover_set_names(&tmp.0);
    assert!(discovered.contains_key("world"));
    assert!(discovered.contains_key("live-rebuild"));
    assert!(discovered.contains_key("module-rebuild"));
    assert!(discovered.contains_key("x11-module-rebuild"));
    assert!(discovered.contains_key("smart-live-rebuild"));
    assert_eq!(discovered["desktop"], "Custom Portage set");
    assert!(!discovered.contains_key("usersets"));
    assert!(!discovered.contains_key("custom-multi"));
    assert!(!discovered.contains_key(".hidden"));
    assert!(!discovered.contains_key("backup~"));
}

#[test]
fn discover_set_names_falls_back_to_global_dir_when_local_absent() {
    let tmp = TempRoot::new("sets-fallback");
    tmp.write(
        "host-sets/portage.conf",
        concat!(
            "[usersets]\nmultiset = true\n",
            "[rust-rebuild]\nclass = portage.sets.dbapi.VariableSet\nvariable = BDEPEND\nincludes = dev-lang/rust\n",
            "[my-plugin]\nclass = vendor.sets.CustomPlugin\n",
        ),
    );
    let cfg_root = tmp.0.join("isolated");
    fs::create_dir_all(cfg_root.join("etc/portage")).unwrap();

    let names = sets::discover_set_names_with_fallback(&cfg_root, &tmp.0.join("host-sets"));
    assert!(names.contains_key("rust-rebuild"));
    assert_eq!(names["my-plugin"], "vendor.sets.CustomPlugin");
    assert!(!names.contains_key("usersets"));

    // Creating a local <config_root>/usr/share/portage/config/sets dir isolates from host fallback.
    tmp.write(
        "isolated/usr/share/portage/config/sets/only.conf",
        "[local-only]\nclass = local.Set\n",
    );
    let local_names = sets::discover_set_names_with_fallback(&cfg_root, &tmp.0.join("host-sets"));
    assert_eq!(local_names["local-only"], "local.Set");
    assert!(!local_names.contains_key("my-plugin"));
    assert!(!local_names.contains_key("rust-rebuild"));
}

#[test]
fn walk_config_files_visits_files_and_subdirs_in_ascending_dfs_order() {
    let tmp = TempRoot::new("walk-order");
    tmp.write("dir/10-z.conf", "z\n");
    tmp.write("dir/00-a.conf", "a\n");
    tmp.write("dir/05-sub/b.conf", "b\n");
    tmp.write("dir/05-sub/a.conf", "a\n");
    tmp.write("dir/.hidden.conf", "ignored\n");
    tmp.write("dir/01-backup~", "ignored\n");

    let rels: Vec<String> = parse::walk_config_files(&tmp.0.join("dir"))
        .unwrap()
        .into_iter()
        .map(|p| {
            p.strip_prefix(tmp.0.join("dir"))
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        rels,
        vec!["00-a.conf", "05-sub/a.conf", "05-sub/b.conf", "10-z.conf",]
    );
}

#[test]
fn parse_logical_lines_strips_comments_and_normalizes_whitespace() {
    let text = concat!(
        "\n",
        "   # full-line comment\n",
        "  cat/pkg   foo\t-bar   # inline comment\n",
        "cat/pkg2 foo#kept # trailing\n",
        "   \t  \n",
    );
    assert_eq!(
        parse_logical_lines(text),
        vec![
            vec!["cat/pkg".to_owned(), "foo".to_owned(), "-bar".to_owned()],
            vec!["cat/pkg2".to_owned(), "foo#kept".to_owned()],
        ]
    );
}

#[test]
fn shell_parser_handles_utf8_escapes_comments_multi_assign_and_json_surrogates() {
    let vars = parse::parse_shell_vars(
        concat!(
            "UTF8_ESC=\\é\n",
            "EMOJI_ESC=\\😀tail\n",
            "URL=https://example.org/a/b#frag\n",
            "URL_QUOTED=\"https://example.org/a/b#frag\"\n",
            "URL_ESC=https://example.org/a/b\\#frag # trailing comment\n",
            "QUOTED_HASH=\"a\"#b\n",
            "EMPTY_HASH=# whole value commented\n",
            "FIRST=\"one two\" SECOND='three' THIRD=four # comment\n",
        ),
        &BTreeMap::new(),
    );
    assert_eq!(vars["UTF8_ESC"], "é");
    assert_eq!(vars["EMOJI_ESC"], "😀tail");
    assert_eq!(vars["URL"], "https://example.org/a/b");
    assert_eq!(vars["URL_QUOTED"], "https://example.org/a/b#frag");
    assert_eq!(vars["URL_ESC"], "https://example.org/a/b#frag");
    assert_eq!(vars["QUOTED_HASH"], "a");
    assert_eq!(vars["EMPTY_HASH"], "");
    assert_eq!(vars["FIRST"], "one two");
    assert_eq!(vars["SECOND"], "three");
    assert_eq!(vars["THIRD"], "four");

    // UTF-16 surrogate pair `\uD83D\uDE00` decodes to U+1F600 (`😀`), while
    // unpaired surrogates are rejected cleanly.
    let json = r#"{"dev-libs/foo:0": ["dev-libs/foo-1.0", "1", ["/usr/lib/\uD83D\uDE00/caf\u00e9/libé.so"]]}"#;
    let parsed = parse::parse_preserved_libs_json(json).unwrap();
    assert_eq!(parsed[0].paths, vec!["/usr/lib/😀/café/libé.so"]);

    assert!(parse::parse_preserved_libs_json(r#"{"k": ["a", "1", ["\uD83D"]]}"#).is_err());
    assert!(parse::parse_preserved_libs_json(r#"{"k": ["a", "1", ["\uDE00"]]}"#).is_err());
}

#[test]
fn profile_set_eapi5_diamond_inheritance_user_parent_make_defaults_dir_and_sets() {
    let tmp = TempRoot::new("profile-fixes");
    let gentoo = tmp.0.join("repos/gentoo");
    tmp.write(
        "etc/portage/repos.conf",
        &format!("[gentoo]\nlocation = {}\n", gentoo.display()),
    );
    tmp.write(
        "repos/gentoo/metadata/layout.conf",
        "masters =\nprofile-formats = portage-2 profile-set\n",
    );

    // Diamond DAG: leaf -> left, right; left -> shared; right -> shared.
    // `shared` sets EAPI 5 + bare package atom (must populate @profile via profile-formats!)
    // and USE="diamond_flag"; `left` disables it; `right` inherits `shared` again!
    tmp.write("repos/gentoo/profiles/shared/eapi", "5\n");
    tmp.write(
        "repos/gentoo/profiles/shared/packages",
        "*sys-apps/base\napp-misc/eapi5-prof-pkg\n",
    );
    tmp.write(
        "repos/gentoo/profiles/shared/make.defaults/01-base",
        "USE=\"a diamond_flag\"\n",
    );
    tmp.write(
        "repos/gentoo/profiles/shared/make.defaults/02-extra",
        "USE=\"${USE} b\"\n",
    );

    tmp.write("repos/gentoo/profiles/left/parent", "../shared\n");
    tmp.write(
        "repos/gentoo/profiles/left/make.defaults",
        "USE=\"-diamond_flag\"\n",
    );
    tmp.write("repos/gentoo/profiles/right/parent", "../shared\n");
    tmp.write("repos/gentoo/profiles/leaf/parent", "../left\n../right\n");
    std::os::unix::fs::symlink(
        gentoo.join("profiles/leaf"),
        tmp.0.join("etc/portage/make.profile"),
    )
    .unwrap();

    // `/etc/portage/profile/parent` is NEVER recursed (`LocationsManager.py:169-190`),
    // while `/etc/portage/profile` always carries `profile-set`.
    tmp.write("repos/gentoo/profiles/user-parent/eapi", "8\n");
    tmp.write(
        "repos/gentoo/profiles/user-parent/packages",
        "app-misc/from-user-parent\n",
    );
    tmp.write("etc/portage/profile/parent", "gentoo:user-parent\n");
    tmp.write(
        "etc/portage/profile/packages",
        "app-misc/from-user-profile\n",
    );

    // `profiles/updates` loaded automatically into `cfg.updates`.
    tmp.write(
        "repos/gentoo/profiles/updates/1Q-2026",
        "move dev-libs/legacy dev-libs/modern\n",
    );

    // Separate `selected_packages` (/var/lib/portage/world) vs `world_sets_atoms`
    // (recursively expanded custom sets, no raw `@nested` leaking into atoms).
    tmp.write(
        "etc/portage/sets/top",
        "app-misc/top-pkg\n@nested\n@missing\n",
    );
    tmp.write("etc/portage/sets/nested", "app-misc/nested-pkg\n@top\n");
    tmp.write("var/lib/portage/world", "app-misc/world-only\n");
    tmp.write("var/lib/portage/world_sets", "@top\n");

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    })
    .unwrap();

    // Diamond parent `shared` appears twice in DFS order; `/etc/portage/profile/parent` is ignored.
    let names: Vec<_> = cfg
        .profiles
        .iter()
        .map(|p| p.path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        ["shared", "left", "shared", "right", "leaf", "profile"]
    );
    // `make.defaults/` directory preserved `a` across `01-base` -> `02-extra`.
    assert_eq!(cfg.profiles[0].make_defaults["USE"], "a diamond_flag b");

    // EAPI 5 + `/etc/portage/profile` populate `@profile` via `profile-set` (ignoring `parent`).
    assert_eq!(
        cfg.sets.profile,
        ["app-misc/eapi5-prof-pkg", "app-misc/from-user-profile"]
    );
    // `selected_packages` is strictly `/var/lib/portage/world`; `world_sets_atoms`
    // has recursively expanded custom sets with no `@...` strings leaking in.
    assert_eq!(cfg.sets.selected_packages, vec!["app-misc/world-only"]);
    assert_eq!(
        cfg.sets.world_sets_atoms,
        vec!["app-misc/top-pkg", "app-misc/nested-pkg"]
    );
    assert_eq!(
        cfg.sets.selected,
        vec![
            "app-misc/world-only",
            "app-misc/top-pkg",
            "app-misc/nested-pkg"
        ]
    );
    assert_eq!(
        cfg.updates
            .rewrite_cpn(&"dev-libs/legacy".parse().unwrap())
            .to_string(),
        "dev-libs/modern"
    );
}

#[test]
fn eprefix_env_overrides_and_portage_repositories_unification() {
    let tmp = TempRoot::new("eprefix");
    let repo_dir = tmp.0.join("env-repo");
    fs::create_dir_all(&repo_dir).unwrap();
    tmp.write(
        "opt/pfx/var/lib/portage/world",
        "app-misc/prefix-world-pkg\n",
    );
    tmp.write(
        "etc/portage/binrepos.conf",
        "[remote]\nsync-uri = https://bin.example/pfx/\nlocation = %(EROOT)s/custom%(EPREFIX)s/cache\n[def]\nsync-uri = https://bin.example/def/\n",
    );

    let repos_ini = format!(
        "[DEFAULT]\nmain-repo = envrepo\n[envrepo]\nlocation = {}\n",
        repo_dir.display()
    );
    let env = BTreeMap::from([
        ("PORTAGE_OVERRIDE_EPREFIX", "/opt/pfx/"),
        ("PORTAGE_REPOSITORIES", repos_ini.as_str()),
        ("PYTHON_TARGETS", "python3_13"),
        ("PYTHON_SINGLE_TARGET", "python3_13"),
        ("VIDEO_CARDS", "amdgpu"),
        ("ABI_X86", "64 32"),
        ("L10N", "en"),
        ("LUA_TARGETS", "lua5-4"),
        ("LUA_SINGLE_TARGET", "lua5-4"),
        ("RUBY_TARGETS", "ruby33"),
        ("QEMU_SOFTMMU_TARGETS", "x86_64"),
        ("QEMU_USER_TARGETS", "aarch64"),
        ("CPU_FLAGS_X86", "avx2"),
        ("ALLOW_TEST", "network"),
    ]);
    let mut opts = LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    }
    .with_env_pairs(env.iter().map(|(&k, &v)| (k.to_owned(), v.to_owned())));
    assert_eq!(opts.env_overrides["PYTHON_TARGETS"], "python3_13");
    assert_eq!(opts.env_overrides["VIDEO_CARDS"], "amdgpu");
    assert_eq!(opts.env_overrides["CPU_FLAGS_X86"], "avx2");
    assert_eq!(opts.env_overrides["ALLOW_TEST"], "network");

    let cfg = PortageConfig::load(&opts).unwrap();
    assert_eq!(cfg.eprefix, "/opt/pfx");
    assert_eq!(cfg.eroot(), tmp.0.join("opt/pfx"));
    assert_eq!(cfg.main_repo, "envrepo");
    assert_eq!(cfg.repos.len(), 1);
    assert_eq!(
        cfg.sets.selected_packages,
        vec!["app-misc/prefix-world-pkg"]
    );

    let by_name: BTreeMap<&str, &BinrepoConfig> =
        cfg.binrepos.iter().map(|b| (b.name.as_str(), b)).collect();
    assert_eq!(
        by_name["remote"].location.as_deref(),
        Some(
            PathBuf::from(format!(
                "{}/custom/opt/pfx/cache",
                tmp.0.join("opt/pfx").display()
            ))
            .as_path()
        )
    );
    assert_eq!(
        by_name["def"].location.as_deref(),
        Some(tmp.0.join("opt/pfx/var/cache/binhost/def").as_path())
    );

    // Explicit `EPREFIX` beats `PORTAGE_OVERRIDE_EPREFIX` (Portage 3.0.83 E2-05).
    opts.env_overrides.insert("EPREFIX".into(), "/alt".into());
    let cfg2 = PortageConfig::load(&opts).unwrap();
    assert_eq!(cfg2.eprefix, "/alt");
    assert_eq!(cfg2.eroot(), tmp.0.join("alt"));

    // Explicit empty `EPREFIX=""` overrides `PORTAGE_OVERRIDE_EPREFIX` to unprefixed `/`.
    opts.env_overrides.insert("EPREFIX".into(), String::new());
    let cfg3 = PortageConfig::load(&opts).unwrap();
    assert_eq!(cfg3.eprefix, "");
    assert_eq!(cfg3.eroot(), tmp.0);
}

#[test]
fn auto_sync_ignores_layout_conf_and_honors_repos_conf_precedence() {
    let tmp = TempRoot::new("auto-sync-layout-ignore");
    let cases = [
        ("gentoo", "", None, true),
        ("ov-layout-false", "auto-sync = false\n", None, true),
        ("ov-layout-true", "auto-sync = true\n", None, true),
        ("ov-empty", "auto-sync = true\n", Some(""), false),
        ("ov-yes", "auto-sync = false\n", Some("YES"), true),
        ("ov-true", "auto-sync = false\n", Some("True"), true),
        ("ov-no", "auto-sync = true\n", Some("no"), false),
        ("ov-false", "auto-sync = true\n", Some("false"), false),
        ("ov-one", "", Some("1"), false),
        ("ov-invalid", "", Some("bogus"), false),
    ];
    let loc = |name: &str| tmp.0.join("repos").join(name).display().to_string();
    let mut ini = String::from("[DEFAULT]\nmain-repo = gentoo\n");
    for (name, extra, val, _) in cases {
        let masters = if name == "gentoo" { "" } else { "gentoo" };
        tmp.write(
            &format!("repos/{name}/metadata/layout.conf"),
            &format!("masters = {masters}\n{extra}"),
        );
        ini.push_str(&format!("[{name}]\nlocation = {}\n", loc(name)));
        if let Some(v) = val {
            ini.push_str(&format!("auto-sync = {v}\n"));
        }
    }
    let opts = LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };

    // 1. Unset [DEFAULT]: default is true (ignoring layout.conf); only yes/true are true.
    tmp.write("etc/portage/repos.conf", &ini);
    let cfg = PortageConfig::load(&opts).unwrap();
    for (name, _, _, expected) in cases {
        assert_eq!(
            cfg.repo(name).unwrap().auto_sync,
            expected,
            "unset default: {name}"
        );
    }

    // 2. [DEFAULT] auto-sync = no: [section] > [DEFAULT] > default true, ignoring layout.conf.
    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\nauto-sync = no\n\
             [gentoo]\nlocation = {}\n\
             [ov-layout-true]\nlocation = {}\n\
             [ov-yes]\nlocation = {}\nauto-sync = yes\n\
             [ov-no]\nlocation = {}\nauto-sync = no\n",
            loc("gentoo"),
            loc("ov-layout-true"),
            loc("ov-yes"),
            loc("ov-no"),
        ),
    );
    let cfg = PortageConfig::load(&opts).unwrap();
    assert!(!cfg.repo("gentoo").unwrap().auto_sync);
    assert!(!cfg.repo("ov-layout-true").unwrap().auto_sync);
    assert!(cfg.repo("ov-yes").unwrap().auto_sync);
    assert!(!cfg.repo("ov-no").unwrap().auto_sync);

    // 3. Explicit empty `auto-sync =` in [section] overrides [DEFAULT] auto-sync = yes to false.
    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\nauto-sync = yes\n\
             [gentoo]\nlocation = {}\n\
             [ov-empty]\nlocation = {}\nauto-sync =\n",
            loc("gentoo"),
            loc("ov-empty"),
        ),
    );
    let cfg = PortageConfig::load(&opts).unwrap();
    assert!(cfg.repo("gentoo").unwrap().auto_sync);
    assert!(!cfg.repo("ov-empty").unwrap().auto_sync);
}
