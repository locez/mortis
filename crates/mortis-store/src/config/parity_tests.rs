//! Focused Portage 3.0.83 parity regression tests for H11, H12, M11, M12, M13,
//! M14, M15, and low-severity config fixes.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use mortis_pms::{PackagePattern, PatternOptions};

use super::paths::{load_make_globals, resolve_global_config_with_prefix};
use super::sets::discover_set_names_with_fallback;
use super::tests::TempRoot;
use super::*;

/// Minimal isolated Portage fixture root with one `gentoo` repo and optional
/// profile symlink, suppressing host `/usr/share/portage/config/*` fallback.
struct ParityFixture {
    tmp: TempRoot,
    env: BTreeMap<String, String>,
}

impl ParityFixture {
    fn new(tag: &str, layout_conf: &str) -> Self {
        let tmp = TempRoot::new(tag);
        let gentoo = tmp.0.join("repos/gentoo");
        tmp.write(
            "etc/portage/repos.conf",
            &format!(
                "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
                gentoo.display()
            ),
        );
        tmp.write("repos/gentoo/metadata/layout.conf", layout_conf);
        tmp.write("usr/share/portage/config/make.globals", "");
        tmp.write("usr/share/portage/config/sets/portage.conf", "");
        Self {
            tmp,
            env: BTreeMap::new(),
        }
    }

    fn write(&self, rel: &str, content: &str) {
        self.tmp.write(rel, content);
    }

    fn set_profile(&self, rel: &str) {
        let link = self.tmp.0.join("etc/portage/make.profile");
        let _ = fs::remove_file(&link);
        symlink(self.tmp.0.join(rel), link).unwrap();
    }

    fn load_res(&self) -> Result<PortageConfig, StoreError> {
        PortageConfig::load(&LoadOptions {
            config_root: self.tmp.0.clone(),
            root: self.tmp.0.clone(),
            env_overrides: self.env.clone(),
            ..Default::default()
        })
    }

    fn load(&self) -> PortageConfig {
        self.load_res().unwrap()
    }
}

#[test]
fn h11_sets_conf_default_inheritance_interpolation_multisets_and_usersets_override() {
    let fx = ParityFixture::new("h11-sets", "masters =\n");
    fx.write(
        "usr/share/portage/config/sets/portage.conf",
        concat!(
            "[DEFAULT]\n",
            "world-candidate = False\n",
            "shared-base = %(PORTAGE_CONFIGROOT)setc/portage\n\n",
            "[usersets]\n",
            "class = portage.sets.files.StaticFileSet\n",
            "multiset = true\n",
            "directory = %(PORTAGE_CONFIGROOT)setc/portage/sets\n",
            "world-candidate = True\n",
        ),
    );
    fx.write(
        "etc/portage/sets.conf",
        concat!(
            "[usersets]\n",
            "directory = %(shared-base)s/custom-sets\n",
            "name_pattern = user/${name}\n",
            "greedy = true\n\n",
            "[repo-static-dir]\n",
            "multiset = true\n",
            "directory = ${repository:gentoo}/sets\n",
            "name_pattern = repo/$name\n\n",
            "[cat-multi]\n",
            "class = portage.sets.dbapi.CategorySet\n",
            "multiset = yes\n",
            "categories = dev-libs app-misc\n",
            "name_pattern = $category/*\n\n",
            "[cfg-multi]\n",
            "class = portage.sets.files.ConfigFileSet\n",
            "multiset = true\n",
            "directory = %(PORTAGE_CONFIGROOT)setc/portage\n",
            "name_pattern = cfg/$suffix\n\n",
            "[single-repo-file]\n",
            "filename = ${repository:gentoo}/sets/single\n",
            "greedy = yes\n",
        ),
    );
    // Old default `/etc/portage/sets` must be ignored because `[usersets]` moved `directory`.
    fx.write("etc/portage/sets/ignored-default", "app-misc/old-default\n");
    fx.write(
        "etc/portage/custom-sets/desktop",
        "app-misc/desktop-app # comment\n",
    );
    fx.write("repos/gentoo/sets/base", "sys-apps/from-repo-dir\n");
    fx.write("repos/gentoo/sets/single", "dev-libs/from-single\n");
    fx.write(
        "var/lib/portage/world_sets",
        "@user/desktop\n@repo/base\n@single-repo-file\n",
    );

    let cfg = fx.load();

    // `[DEFAULT]` inherited and interpolated into single and multiset sections;
    // `${repository:<name>}` preserved for single-pass builder substitution.
    let single = &cfg.sets.configured_sets["single-repo-file"];
    assert_eq!(single.fields["world-candidate"], "False");
    assert!(!single.world_candidate());
    assert!(single.is_greedy());
    assert_eq!(
        single.fields["filename"],
        "${repository:gentoo}/sets/single"
    );

    // Raw multiset section names stay out of `configured_sets` and live in `multiset_configs`.
    assert!(!cfg.sets.configured_sets.contains_key("usersets"));
    assert!(!cfg.sets.configured_sets.contains_key("cat-multi"));
    assert!(!cfg.sets.configured_sets.contains_key("cfg-multi"));
    assert!(!cfg.sets.configured_sets.contains_key("repo-static-dir"));

    let cat_multi = &cfg.sets.multiset_configs["cat-multi"];
    assert_eq!(cat_multi.class, "portage.sets.dbapi.CategorySet");
    assert_eq!(cat_multi.fields["categories"], "dev-libs app-misc");
    assert_eq!(cat_multi.fields["world-candidate"], "False");

    let cfg_multi = &cfg.sets.multiset_configs["cfg-multi"];
    assert_eq!(cfg_multi.class, "portage.sets.files.ConfigFileSet");
    assert_eq!(
        cfg_multi.fields["directory"],
        fx.tmp.0.join("etc/portage").to_string_lossy()
    );

    // `[usersets]` override and custom `StaticFileSet` multiset materialized into `custom` + metadata.
    assert!(!cfg.sets.custom.contains_key("ignored-default"));
    assert_eq!(
        cfg.sets.custom["user/desktop"],
        vec!["app-misc/desktop-app"]
    );
    assert_eq!(cfg.sets.custom["repo/base"], vec!["sys-apps/from-repo-dir"]);

    let desktop_meta = &cfg.sets.custom_set_meta["user/desktop"];
    assert!(desktop_meta.greedy);
    assert!(desktop_meta.world_candidate);
    assert_eq!(desktop_meta.creator, "usersets");

    let repo_meta = &cfg.sets.custom_set_meta["repo/base"];
    assert!(!repo_meta.greedy);
    assert_eq!(repo_meta.creator, "repo-static-dir");

    // `world_sets` expanded overridden `[usersets]`, repo static multiset, and single repo file.
    assert_eq!(
        cfg.sets.world_sets_atoms,
        vec![
            "app-misc/desktop-app",
            "sys-apps/from-repo-dir",
            "dev-libs/from-single",
        ]
    );

    // Lightweight completion discovery respects `[usersets]` `directory` + `name_pattern`.
    let discovered = discover_set_names_with_fallback(&fx.tmp.0, Path::new("/nonexistent"));
    assert_eq!(
        discovered.get("user/desktop").map(String::as_str),
        Some("Custom Portage set")
    );
    assert!(!discovered.contains_key("ignored-default"));
    assert!(!discovered.contains_key("usersets"));
    assert!(!discovered.contains_key("cat-multi"));
}

#[test]
fn h12_bare_dash_star_resets_packages_and_package_provided() {
    let fx = ParityFixture::new(
        "h12-reset",
        "masters =\nprofile-formats = portage-2 profile-set\n",
    );
    fx.write("repos/gentoo/profiles/base/eapi", "6\n");
    fx.write(
        "repos/gentoo/profiles/base/packages",
        "*sys-apps/base-sys\napp-misc/base-prof\n",
    );
    fx.write(
        "repos/gentoo/profiles/base/package.provided",
        "dev-libs/prov-a-1.0\ndev-libs/prov-b-2.0\n",
    );

    // Child profile resets both `@system`/`@profile` and `package.provided` via bare `-*`.
    fx.write("repos/gentoo/profiles/child/eapi", "6\n");
    fx.write("repos/gentoo/profiles/child/parent", "../base\n");
    fx.write(
        "repos/gentoo/profiles/child/packages",
        "-*\n*sys-apps/new-sys\napp-misc/new-prof\n",
    );
    fx.write(
        "repos/gentoo/profiles/child/package.provided",
        "-*\ndev-libs/prov-c-3.0\n",
    );
    fx.set_profile("repos/gentoo/profiles/child");

    let cfg = fx.load();
    assert_eq!(cfg.sets.system, vec!["sys-apps/new-sys"]);
    assert_eq!(cfg.sets.profile, vec!["app-misc/new-prof"]);
    assert_eq!(cfg.package_provided, vec!["dev-libs/prov-c-3.0"]);

    // `/etc/portage/profile/{packages,package.provided}` bare `-*` clears all parent entries too.
    fx.write("etc/portage/profile/packages", "-*\n*sys-apps/user-only\n");
    fx.write("etc/portage/profile/package.provided", "-*\n");
    let cfg_user = fx.load();
    assert_eq!(cfg_user.sets.system, vec!["sys-apps/user-only"]);
    assert!(cfg_user.sets.profile.is_empty());
    assert!(cfg_user.package_provided.is_empty());

    // Non-`profile-set` profile bare `-*` clears `@system` ONLY, preserving `@profile`.
    let fx2 = ParityFixture::new(
        "h12-non-profile-set",
        "masters =\nprofile-formats = portage-2\n",
    );
    let ov = fx2.tmp.0.join("repos/ov");
    fx2.write(
        "etc/portage/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[ov]\nlocation = {}\n",
            fx2.tmp.0.join("repos/gentoo").display(),
            ov.display()
        ),
    );
    fx2.write(
        "repos/ov/metadata/layout.conf",
        "masters = gentoo\nprofile-formats = portage-2 profile-set\n",
    );
    fx2.write("repos/ov/profiles/base/eapi", "8\n");
    fx2.write(
        "repos/ov/profiles/base/packages",
        "*sys-apps/ov-sys\napp-misc/ov-prof\n",
    );
    fx2.write("repos/gentoo/profiles/child/eapi", "8\n");
    fx2.write("repos/gentoo/profiles/child/parent", "ov:base\n");
    fx2.write(
        "repos/gentoo/profiles/child/packages",
        "-*\n*sys-apps/g-sys\n",
    );
    fx2.set_profile("repos/gentoo/profiles/child");
    let cfg2 = fx2.load();
    assert_eq!(cfg2.sets.system, vec!["sys-apps/g-sys"]);
    assert_eq!(cfg2.sets.profile, vec!["app-misc/ov-prof"]);
}

#[test]
fn m12_shell_multiline_folding_missing_source_error_and_eprefix_blacklist() {
    let fx = ParityFixture::new("m12-shell", "masters =\n");
    fx.write(
        "etc/portage/make.conf",
        concat!(
            "COMMON=\"-O2\"\n",
            "CFLAGS=\"${COMMON}\n",
            "  -pipe\"\n",
            "SINGLE='${COMMON}'\n",
            "EPREFIX=\"/from-make-conf\"\n",
        ),
    );
    fx.write(
        "etc/portage/env/custom.conf",
        "EPREFIX=\"/from-env-file\"\nUSE=\"foo\"\n",
    );
    fx.write("repos/gentoo/profiles/base/eapi", "8\n");
    fx.write(
        "repos/gentoo/profiles/base/make.defaults",
        "ARCH=\"amd64\"\nEPREFIX=\"/from-profile\"\n",
    );
    fx.set_profile("repos/gentoo/profiles/base");

    let cfg = fx.load();
    // Multiline `\n` folded to space in double quotes; single quotes stay POSIX literal.
    assert_eq!(cfg.make_conf["CFLAGS"], "-O2   -pipe");
    assert_eq!(cfg.make_conf["SINGLE"], "${COMMON}");
    // `EPREFIX` in make.conf / profile / env/* is blacklisted (Portage `special_env_vars.py:36`).
    assert_eq!(cfg.eprefix, "");
    assert_eq!(cfg.eroot(), fx.tmp.0);
    assert!(!cfg.make_conf.contains_key("EPREFIX"));
    assert!(!cfg.vars.contains_key("EPREFIX"));
    assert!(!cfg.env_files["custom.conf"].contains_key("EPREFIX"));

    // Missing `source` target fails closed with `StoreError::Parse` (Portage `tolerant=False`).
    fx.write(
        "etc/portage/make.conf",
        "source does-not-exist.conf\nUSE=\"foo\"\n",
    );
    let err = fx.load_res().unwrap_err();
    assert!(
        matches!(err, StoreError::Parse { ref reason, .. } if reason.contains("sourced file not found")),
        "expected ParseError for missing source, got {err:?}"
    );
}

#[test]
fn m13_world_and_world_sets_item_file_loader_semantics() {
    let fx = ParityFixture::new("m13-world", "masters =\n");
    fx.write(
        "var/lib/portage/world",
        concat!(
            "# header comment\n",
            "app-misc/first trailing note without hash\n",
            "app-misc/first duplicate ignored\n",
            "dev-libs/second\t# inline comment\n",
        ),
    );
    fx.write(
        "var/lib/portage/world_sets",
        concat!(
            "@good-set trailing note\n",
            "@good-set\n",
            "missing-at-prefix\n",
            "@\n",
        ),
    );
    fx.write(
        "etc/portage/sets/good-set",
        "app-misc/from-set extra text\n",
    );

    let cfg = fx.load();
    assert_eq!(
        cfg.sets.selected_packages,
        vec!["app-misc/first", "dev-libs/second"]
    );
    assert_eq!(cfg.sets.world_sets, vec!["good-set"]);
    assert_eq!(cfg.sets.custom["good-set"], vec!["app-misc/from-set"]);
    assert_eq!(cfg.sets.world_sets_atoms, vec!["app-misc/from-set"]);
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("missing-at-prefix") && w.contains("must start with '@'")),
        "expected warning for missing @ prefix: {:?}",
        cfg.warnings
    );
}

#[test]
fn m14_profile_eapi_validation_and_parent_colon_format_gating() {
    // 1. `pattern_allowed_in_profile_eapi` matches Portage `Atom(..., eapi=...)`.
    let parse_pat =
        |s: &str| PackagePattern::parse_with_options(s, PatternOptions::user_config()).unwrap();
    let p_plain = parse_pat("cat/pkg");
    let p_slot = parse_pat("cat/pkg:0");
    let p_use = parse_pat("cat/pkg[foo]");
    let p_use_def = parse_pat("cat/pkg[foo(+)]");
    let p_subslot = parse_pat("cat/pkg:0/1");
    let p_slot_op = parse_pat("cat/pkg:=");

    assert!(pattern_allowed_in_profile_eapi(&p_plain, Some("0")));
    assert!(!pattern_allowed_in_profile_eapi(&p_slot, Some("0")));
    assert!(pattern_allowed_in_profile_eapi(&p_slot, Some("1")));
    assert!(!pattern_allowed_in_profile_eapi(&p_use, Some("1")));
    assert!(pattern_allowed_in_profile_eapi(&p_use, Some("2")));
    assert!(!pattern_allowed_in_profile_eapi(&p_use_def, Some("2")));
    assert!(pattern_allowed_in_profile_eapi(&p_use_def, Some("4")));
    assert!(!pattern_allowed_in_profile_eapi(&p_subslot, Some("4")));
    assert!(!pattern_allowed_in_profile_eapi(&p_slot_op, Some("4")));
    assert!(pattern_allowed_in_profile_eapi(&p_subslot, Some("5")));
    assert!(pattern_allowed_in_profile_eapi(&p_slot_op, Some("5")));
    assert!(pattern_allowed_in_profile_eapi(&p_slot_op, None));

    // 2. Omitting `profile-formats` defaults to `portage-1` -> rejects `repo:path` parent.
    let fx = ParityFixture::new("m14-parent-colon", "masters =\n");
    fx.write("repos/gentoo/profiles/base/eapi", "8\n");
    fx.write("repos/gentoo/profiles/child/eapi", "8\n");
    fx.write("repos/gentoo/profiles/child/parent", "gentoo:base\n");
    fx.set_profile("repos/gentoo/profiles/child");
    assert!(
        fx.load_res().is_err(),
        "repo:path parent must fail when profile-formats omits portage-2"
    );

    // Adding `profile-formats = portage-2` enables `repo:path` parent.
    fx.write(
        "repos/gentoo/metadata/layout.conf",
        "masters =\nprofile-formats = portage-2\n",
    );
    assert!(fx.load_res().is_ok());

    // 3. Profile EAPI metadata + `verify_eapi=True` on `package.mask` and `packages`.
    fx.write("repos/gentoo/profiles/eapi", "0\n");
    fx.write(
        "repos/gentoo/profiles/package.mask",
        "app-misc/ok\napp-misc/slot-disallowed:0\n",
    );
    fx.write("repos/gentoo/profiles/child/eapi", "0\n");
    fx.write(
        "repos/gentoo/profiles/child/packages",
        "*sys-apps/ok-sys\n*sys-apps/bad-slot:0\n",
    );
    fx.write(
        "repos/gentoo/profiles/child/package.mask",
        "app-misc/valid-mask\napp-misc/bad-use[foo]\n",
    );
    let cfg = fx.load();
    assert_eq!(cfg.repo_rules[0].effective_eapi(), Some("0"));
    assert_eq!(cfg.repo_rules[0].package_mask, vec!["app-misc/ok"]);
    let child = cfg.profiles.last().unwrap();
    assert_eq!(child.effective_eapi(), Some("0"));
    assert_eq!(child.packages, vec!["*sys-apps/ok-sys"]);
    assert_eq!(child.package_mask, vec!["app-misc/valid-mask"]);
}

#[test]
fn m15_global_config_checks_portage_override_eprefix_before_host() {
    let tmp = TempRoot::new("m15-global");
    let cfg_root = tmp.0.join("alt-cfg");
    let prefix_root = tmp.0.join("prefix");
    let host_root = tmp.0.join("host");
    fs::create_dir_all(&cfg_root).unwrap();

    tmp.write("host/make.globals", "FEATURES=\"from-host\"\n");
    tmp.write(
        "prefix/usr/share/portage/config/make.globals",
        "FEATURES=\"from-prefix\"\n",
    );
    tmp.write(
        "prefix/usr/share/portage/config/sets/portage.conf",
        "[prefix-set]\nclass = demo.PrefixSet\n",
    );

    let prefix_str = prefix_root.to_string_lossy().into_owned();
    let (vars, is_local) = load_make_globals(
        &cfg_root,
        &host_root.join("make.globals"),
        Some(&prefix_str),
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(is_local);
    assert_eq!(vars["FEATURES"], "from-prefix");

    let resolved_sets = resolve_global_config_with_prefix(
        &cfg_root,
        "usr/share/portage/config/sets",
        &host_root.join("sets"),
        Some(&prefix_str),
    );
    assert_eq!(
        resolved_sets,
        Some(prefix_root.join("usr/share/portage/config/sets"))
    );

    // Full `PortageConfig::load` with separate `--config-root` + `PORTAGE_OVERRIDE_EPREFIX`
    // loads `<PORTAGE_OVERRIDE_EPREFIX>/usr/share/portage/config/{make.globals,sets/*}`.
    tmp.write("alt-cfg/etc/portage/repos.conf", "");
    let mut env = BTreeMap::new();
    env.insert("PORTAGE_OVERRIDE_EPREFIX".into(), prefix_str);
    let cfg = PortageConfig::load(&LoadOptions {
        config_root: cfg_root,
        root: tmp.0.join("target-root"),
        env_overrides: env,
        ..Default::default()
    })
    .unwrap();
    assert!(cfg.features.contains("from-prefix"));
    assert!(cfg.sets.configured_sets.contains_key("prefix-set"));
}

#[test]
fn low_with_host_env_unset_root_and_invalid_user_profile_eapi() {
    let fx = ParityFixture::new("low-root-eapi", "masters =\n");
    fx.write("repos/gentoo/profiles/base/eapi", "8\n");
    fx.set_profile("repos/gentoo/profiles/base");
    let make_conf_root = fx.tmp.0.join("from-make-conf");
    let env_root = fx.tmp.0.join("from-env");
    fs::create_dir_all(&make_conf_root).unwrap();
    fs::create_dir_all(&env_root).unwrap();
    fx.write(
        "etc/portage/make.conf",
        &format!("ROOT=\"{}\"\n", make_conf_root.display()),
    );

    // 1. `with_unset_root().with_env_pairs([("ROOT", ...)])` honors env ROOT over make.conf ROOT.
    let opts = LoadOptions {
        config_root: fx.tmp.0.clone(),
        ..Default::default()
    }
    .with_unset_root()
    .with_env_pairs([("ROOT", env_root.to_string_lossy().into_owned())]);
    let cfg = PortageConfig::load(&opts).unwrap();
    assert_eq!(cfg.root, env_root);
    assert!(!cfg.env_overrides.contains_key("ROOT"));

    // 2. Multi-line or empty `/etc/portage/profile/eapi` warns and defaults to `None` (no abort).
    fx.write("etc/portage/profile/eapi", "8\n9\n");
    let cfg_multi = fx.load();
    let user_node = cfg_multi.profiles.last().unwrap();
    assert_eq!(user_node.effective_eapi(), None);
    assert!(user_node.user_config);
    assert!(
        cfg_multi
            .warnings
            .iter()
            .any(|w| w.contains("doesn't contain exactly one line")),
        "{:?}",
        cfg_multi.warnings
    );

    fx.write("etc/portage/profile/eapi", "");
    let cfg_empty = fx.load();
    assert_eq!(cfg_empty.profiles.last().unwrap().effective_eapi(), None);
}

#[test]
fn m11_real_portage_plugin_lazily_populates_bintree_and_forwards_repo_override() {
    let has_portage = super::python::python_helper_command("")
        .args(["-c", "import portage"])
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

    let fx = ParityFixture::new("m11-plugin-live", "masters =\n");
    fx.write("repos/gentoo/profiles/repo_name", "gentoo\n");
    fx.write("repos/gentoo/profiles/categories", "app-misc\n");
    fx.write("repos/gentoo/profiles/base/eapi", "8\n");
    fx.write(
        "repos/gentoo/profiles/base/make.defaults",
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    );
    fx.set_profile("repos/gentoo/profiles/base");
    // Override repo with a custom `sets.conf` to verify `--repo-override` forwarding.
    let ov_repo = fx.tmp.0.join("repos/ov-override");
    fx.write(
        "repos/ov-override/metadata/layout.conf",
        "masters = gentoo\n",
    );
    fx.write("repos/ov-override/profiles/repo_name", "ov\n");
    fx.write(
        "repos/ov-override/sets.conf",
        "[from-override]\nclass = portage.sets.base.DummyPackageSet\npackages = app-misc/overridden\n",
    );

    // Installed VDB has `foo-1.0` (present in local `$PKGDIR`) and `bar-1.0` (absent from `$PKGDIR`).
    for (pkg, bt) in [("foo-1.0", "100"), ("bar-1.0", "100")] {
        fx.write(&format!("var/db/pkg/app-misc/{pkg}/EAPI"), "8\n");
        fx.write(&format!("var/db/pkg/app-misc/{pkg}/SLOT"), "0\n");
        fx.write(
            &format!("var/db/pkg/app-misc/{pkg}/BUILD_TIME"),
            &format!("{bt}\n"),
        );
        fx.write(&format!("var/db/pkg/app-misc/{pkg}/repository"), "gentoo\n");
    }
    let pkgdir = fx.tmp.0.join("pkgdir");
    fx.write("pkgdir/app-misc/foo-1.0.tbz2", "dummy");
    let meta = fs::metadata(pkgdir.join("app-misc/foo-1.0.tbz2")).unwrap();
    let sz = meta.len();
    let mtime = meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    fx.write(
        "pkgdir/Packages",
        &format!(
            "VERSION: 0\nTIMESTAMP: 1700000000\n\n\
             CPV: app-misc/foo-1.0\n\
             EAPI: 8\n\
             SLOT: 0\n\
             KEYWORDS: amd64\n\
             BUILD_TIME: 200\n\
             SIZE: {sz}\n\
             MTIME: {mtime}\n\
             PATH: app-misc/foo-1.0.tbz2\n"
        ),
    );
    fx.write(
        "etc/portage/make.conf",
        &format!(
            "FEATURES=\"-binpkg-request-signature -binpkg-multi-instance pkgdir-index-trusted\"\nPKGDIR=\"{}\"\n",
            pkgdir.display()
        ),
    );
    fx.write(
        "etc/portage/sets.conf",
        concat!(
            "[bin-cat]\n",
            "class = portage.sets.dbapi.CategorySet\n",
            "category = app-misc\n",
            "repository = bintree\n",
            "only_visible = false\n\n",
            "[unavail-bin]\n",
            "class = portage.sets.dbapi.UnavailableSet\n",
            "metadata-source = bintree\n",
        ),
    );

    let mut env = BTreeMap::new();
    env.insert("EPREFIX".into(), String::new());
    let overrides = vec![("ov".to_owned(), ov_repo)];
    let ctx = SetExpandContext {
        config_root: &fx.tmp.0,
        root: &fx.tmp.0,
        eprefix: "",
        repo_overrides: &overrides,
        env_overrides: &env,
        getbinpkgs: false,
    };

    // 1. Bintree-backed sets lazily populate `bintree` and see `app-misc/foo-1.0` in `$PKGDIR`.
    let bin_cat = PortageSetExpander
        .expand_set_with_context(&ctx, "bin-cat")
        .unwrap();
    assert_eq!(bin_cat, vec!["app-misc/foo"]);

    let unavail = PortageSetExpander
        .expand_set_with_context(&ctx, "unavail-bin")
        .unwrap();
    assert_eq!(unavail, vec!["app-misc/bar:0"]);

    // 2. `--repo-override` repo's `sets.conf` is visible inside the plugin subprocess.
    let from_ov = PortageSetExpander
        .expand_set_with_context(&ctx, "from-override")
        .unwrap();
    assert_eq!(from_ov, vec!["app-misc/overridden"]);
}
