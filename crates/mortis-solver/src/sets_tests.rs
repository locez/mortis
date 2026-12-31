//! Unit tests for `sets.rs`: `StaticFileSet` `${repository:<name>}` &
//! `greedy = true` (H11), Prefix `expand_set_in_prefix` propagation (M11),
//! and `world_sets` unknown-set error handling (M13).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::{ResolveRequest, ResolveStatus};
use mortis_store::cache::load_repos;
use mortis_store::config::{
    ConfiguredSet, PortageConfig, RepoConfig, RepoUpdates, SetExpandContext, SetPluginExpander,
    StaticSetMeta,
};
use mortis_store::digest::HashAlgo;
use mortis_store::vdb::{VdbIndex, load_vdb};

use crate::{Engine, SolverData};

use super::{ExpandedSet, SetExpansionCache, expand_set, known_set_names_with_disk};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-sets-unit-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedContextCall {
    config_root: PathBuf,
    root: PathBuf,
    eprefix: String,
    env_overrides: BTreeMap<String, String>,
    getbinpkgs: bool,
    set_name: String,
}

#[derive(Debug, Default)]
struct RecordingExpander {
    calls: Mutex<Vec<RecordedContextCall>>,
    result: Vec<String>,
    error: Option<String>,
}

impl RecordingExpander {
    fn with_atoms(atoms: &[&str]) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            result: atoms.iter().map(|s| (*s).to_owned()).collect(),
            error: None,
        }
    }

    fn with_error(msg: &str) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            result: Vec::new(),
            error: Some(msg.to_owned()),
        }
    }

    fn calls(&self) -> Vec<RecordedContextCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl SetPluginExpander for RecordingExpander {
    fn expand_set(
        &self,
        _config_root: &Path,
        _root: &Path,
        _set_name: &str,
    ) -> Result<Vec<String>, String> {
        panic!("expected expand_set_with_context to be called instead of expand_set");
    }

    fn expand_set_in_prefix(
        &self,
        _config_root: &Path,
        _root: &Path,
        _eprefix: &str,
        _set_name: &str,
    ) -> Result<Vec<String>, String> {
        panic!("expected expand_set_with_context to be called instead of expand_set_in_prefix");
    }

    fn expand_set_with_context(
        &self,
        ctx: &SetExpandContext<'_>,
        set_name: &str,
    ) -> Result<Vec<String>, String> {
        self.calls.lock().unwrap().push(RecordedContextCall {
            config_root: ctx.config_root.to_path_buf(),
            root: ctx.root.to_path_buf(),
            eprefix: ctx.eprefix.to_owned(),
            env_overrides: ctx.env_overrides.clone(),
            getbinpkgs: ctx.getbinpkgs,
            set_name: set_name.to_owned(),
        });
        if let Some(err) = &self.error {
            return Err(err.clone());
        }
        Ok(self.result.clone())
    }
}

fn static_set(class: &str, pairs: &[(&str, &str)]) -> ConfiguredSet {
    ConfiguredSet {
        class: class.to_owned(),
        fields: pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

fn write_vdb_pkg(
    tmp: &TempDir,
    cat_pf: &str,
    slot: &str,
    repo: &str,
    iuse: &[&str],
    enabled: &[&str],
) {
    let base = format!("var/db/pkg/{cat_pf}");
    tmp.write(&format!("{base}/EAPI"), "8\n");
    tmp.write(&format!("{base}/SLOT"), &format!("{slot}\n"));
    tmp.write(&format!("{base}/repository"), &format!("{repo}\n"));
    tmp.write(&format!("{base}/LICENSE"), "MIT\n");
    tmp.write(&format!("{base}/KEYWORDS"), "amd64\n");
    if !iuse.is_empty() {
        let joined = iuse.join(" ");
        tmp.write(&format!("{base}/IUSE"), &format!("{joined}\n"));
        tmp.write(&format!("{base}/IUSE_EFFECTIVE"), &format!("{joined}\n"));
    }
    if !enabled.is_empty() {
        tmp.write(&format!("{base}/USE"), &format!("{}\n", enabled.join(" ")));
    }
}

fn write_md5_repo_pkg(tmp: &TempDir, repo_rel: &str, cat: &str, pf: &str, slot: &str) {
    let pn = pf.rsplit_once('-').unwrap().0;
    let body = format!("EAPI=8\nSLOT=\"{slot}\"\nKEYWORDS=\"amd64\"\nLICENSE=\"MIT\"\n");
    tmp.write(&format!("{repo_rel}/{cat}/{pn}/{pf}.ebuild"), &body);
    let md5 = HashAlgo::Md5.hex_digest(body.as_bytes());
    let cache = format!("EAPI=8\nSLOT={slot}\nKEYWORDS=amd64\nLICENSE=MIT\n_md5_={md5}\n");
    tmp.write(&format!("{repo_rel}/metadata/md5-cache/{cat}/{pf}"), &cache);
}

fn expand_atoms(
    config: &PortageConfig,
    vdb: &VdbIndex,
    expander: &dyn SetPluginExpander,
    name: &str,
    strict: bool,
) -> Result<Vec<String>, crate::target::TargetError> {
    let mut visited = HashSet::new();
    let mut cache = SetExpansionCache::new(expander);
    let mut out = ExpandedSet::default();
    expand_set(
        config,
        vdb,
        name,
        &mut visited,
        &mut cache,
        strict,
        &mut out,
    )?;
    Ok(out.atoms.into_iter().map(|a| a.to_string()).collect())
}

#[test]
fn static_file_set_substitutes_repo_vars_and_aliases_without_rescanning() {
    let tmp = TempDir::new("repo-var");
    let cfg_root = tmp.0.join("cfgroot");
    fs::create_dir_all(&cfg_root).unwrap();

    // Place repos outside `cfgroot` to prove repo substitution is NOT falsely
    // prefixed with `config.config_root`.
    let gentoo_dir = tmp.0.join("repos/gentoo");
    tmp.write("repos/gentoo/sets/core", "app-misc/from-gentoo\n");
    let alias_dir = tmp.0.join("repos/my-overlay");
    tmp.write("repos/my-overlay/sets/ovl", "app-misc/from-alias\n");
    // Hostile path literally containing `${repository:evil}` must not loop.
    let evil_dir = tmp.0.join("repos/${repository:evil}");
    tmp.write(
        "repos/${repository:evil}/sets/list",
        "app-misc/from-evil-path\n",
    );

    let mut cfg = PortageConfig {
        config_root: cfg_root,
        root: tmp.0.clone(),
        repos: vec![
            RepoConfig {
                name: "other".into(),
                location: alias_dir,
                aliases: vec!["gentoo".into(), "my-alias".into()],
                ..Default::default()
            },
            RepoConfig {
                name: "gentoo".into(),
                location: gentoo_dir,
                ..Default::default()
            },
            RepoConfig {
                name: "evil".into(),
                location: evil_dir,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    cfg.sets.configured_sets.insert(
        "canonical".into(),
        static_set(
            "portage.sets.files.StaticFileSet",
            &[("filename", "${repository:gentoo}/sets/core")],
        ),
    );
    cfg.sets.configured_sets.insert(
        "via-alias".into(),
        static_set(
            "portage._sets.files.StaticFileSet",
            &[("filename", "${repository:my-alias}/sets/ovl")],
        ),
    );
    cfg.sets.configured_sets.insert(
        "evil-path".into(),
        static_set(
            "files.StaticFileSet",
            &[("filename", "${repository:evil}/sets/list")],
        ),
    );
    cfg.sets.configured_sets.insert(
        "missing-repo".into(),
        static_set(
            "portage.sets.files.StaticFileSet",
            &[("filename", "${repository:no-such-repo}/sets/x")],
        ),
    );

    let vdb = VdbIndex::default();
    let exp = RecordingExpander::default();

    // Canonical `gentoo` wins over `other`'s alias `gentoo`, with zero plugin calls.
    assert_eq!(
        expand_atoms(&cfg, &vdb, &exp, "canonical", false).unwrap(),
        ["app-misc/from-gentoo"]
    );
    assert_eq!(
        expand_atoms(&cfg, &vdb, &exp, "via-alias", false).unwrap(),
        ["app-misc/from-alias"]
    );
    assert_eq!(
        expand_atoms(&cfg, &vdb, &exp, "evil-path", false).unwrap(),
        ["app-misc/from-evil-path"]
    );

    // Unknown repository errors cleanly instead of silently returning empty.
    let err = expand_atoms(&cfg, &vdb, &exp, "missing-repo", false).unwrap_err();
    assert!(
        err.summary.contains("no-such-repo") && err.summary.contains("@missing-repo"),
        "{err:?}"
    );
    assert!(exp.calls().is_empty());
}

#[test]
fn static_file_set_greedy_expands_matching_vdb_slots_and_preserves_atom() {
    let tmp = TempDir::new("greedy");
    let set_file = tmp.write(
        "greedy.set",
        concat!(
            "dev-lang/python\n",
            ">=dev-libs/foo-2.0\n",
            "app-misc/flagged[ssl]\n",
            "app-misc/not-installed\n",
            "@nested\n",
        ),
    );
    let mut cfg = PortageConfig {
        root: tmp.0.clone(),
        ..Default::default()
    };
    cfg.sets
        .custom
        .insert("nested".into(), vec!["app-misc/from-nested".into()]);
    cfg.sets.configured_sets.insert(
        "my-greedy".into(),
        static_set(
            "portage.sets.files.StaticFileSet",
            &[
                ("filename", &set_file.to_string_lossy()),
                ("greedy", "true"),
            ],
        ),
    );
    cfg.sets.configured_sets.insert(
        "non-greedy".into(),
        static_set(
            "portage.sets.files.StaticFileSet",
            &[
                ("filename", &set_file.to_string_lossy()),
                ("greedy", "false"),
            ],
        ),
    );
    cfg.sets.configured_sets.insert(
        "bad-greedy".into(),
        static_set(
            "portage.sets.files.StaticFileSet",
            &[
                ("filename", &set_file.to_string_lossy()),
                ("greedy", "maybe"),
            ],
        ),
    );

    write_vdb_pkg(&tmp, "dev-lang/python-3.12.1", "3.12", "gentoo", &[], &[]);
    write_vdb_pkg(&tmp, "dev-lang/python-3.13.2", "3.13", "gentoo", &[], &[]);
    write_vdb_pkg(&tmp, "dev-libs/foo-1.0", "1", "gentoo", &[], &[]);
    write_vdb_pkg(&tmp, "dev-libs/foo-2.1", "2", "gentoo", &[], &[]);
    write_vdb_pkg(&tmp, "app-misc/flagged-1.0", "1", "gentoo", &["ssl"], &[]);
    write_vdb_pkg(
        &tmp,
        "app-misc/flagged-2.0",
        "2",
        "gentoo",
        &["ssl"],
        &["ssl"],
    );
    write_vdb_pkg(&tmp, "app-misc/from-nested-1.0", "1", "gentoo", &[], &[]);
    write_vdb_pkg(&tmp, "app-misc/from-nested-2.0", "2", "gentoo", &[], &[]);
    let vdb = load_vdb(&tmp.0).unwrap();
    let exp = RecordingExpander::default();

    // `greedy = true`: emits every matching installed slot PLUS the original atom;
    // nested `@nested` uses its own (non-greedy) semantics.
    let greedy_atoms = expand_atoms(&cfg, &vdb, &exp, "my-greedy", false).unwrap();
    assert_eq!(
        greedy_atoms,
        [
            "dev-lang/python:3.12",
            "dev-lang/python:3.13",
            "dev-lang/python",
            "dev-libs/foo:2",
            ">=dev-libs/foo-2.0",
            "app-misc/flagged:2",
            "app-misc/flagged[ssl]",
            "app-misc/not-installed",
            "app-misc/from-nested",
        ]
    );

    // `greedy = false`: emits only the declared atoms.
    let plain_atoms = expand_atoms(&cfg, &vdb, &exp, "non-greedy", false).unwrap();
    assert_eq!(
        plain_atoms,
        [
            "dev-lang/python",
            ">=dev-libs/foo-2.0",
            "app-misc/flagged[ssl]",
            "app-misc/not-installed",
            "app-misc/from-nested",
        ]
    );

    // Invalid boolean value fails cleanly (matching Portage `get_boolean`).
    let bad = expand_atoms(&cfg, &vdb, &exp, "bad-greedy", false).unwrap_err();
    assert!(
        bad.summary.contains("greedy") && bad.summary.contains("maybe"),
        "{bad:?}"
    );
    assert!(exp.calls().is_empty());
}

#[test]
fn plugin_set_expansion_propagates_full_context_to_expand_set_with_context() {
    let mut cfg = PortageConfig {
        config_root: PathBuf::from("/mnt/cfg"),
        root: PathBuf::from("/mnt/root"),
        eprefix: "/opt/gentoo".into(),
        ..Default::default()
    };
    cfg.env_overrides
        .insert("PKGDIR".into(), "/var/cache/custom-binpkgs".into());
    cfg.features.insert("getbinpkg".into());
    cfg.sets.configured_sets.insert(
        "security".into(),
        ConfiguredSet {
            class: "portage.sets.security.NewAffectedSet".into(),
            fields: BTreeMap::new(),
        },
    );

    let vdb = VdbIndex::default();
    let exp = RecordingExpander::with_atoms(&["app-misc/vuln:0"]);
    let atoms = expand_atoms(&cfg, &vdb, &exp, "security", false).unwrap();
    assert_eq!(atoms, ["app-misc/vuln:0"]);
    assert_eq!(
        exp.calls(),
        [RecordedContextCall {
            config_root: PathBuf::from("/mnt/cfg"),
            root: PathBuf::from("/mnt/root"),
            eprefix: "/opt/gentoo".to_owned(),
            env_overrides: BTreeMap::from([(
                "PKGDIR".to_owned(),
                "/var/cache/custom-binpkgs".to_owned(),
            )]),
            getbinpkgs: true,
            set_name: "security".to_owned(),
        }]
    );
}

#[test]
fn unknown_world_sets_entry_aborts_world_and_selected_with_deselect_hint() {
    let mut cfg = PortageConfig::default();
    cfg.sets.selected_packages.push("app-misc/ok".into());
    cfg.sets.world_sets.push("typo-set".into());
    cfg.sets
        .custom
        .insert("type-set".into(), vec!["app-misc/real".into()]);

    let vdb = VdbIndex::default();
    let exp = RecordingExpander::default();

    for target in ["world", "selected", "selected-sets"] {
        let err = expand_atoms(&cfg, &vdb, &exp, target, false).unwrap_err();
        assert!(
            err.summary.contains("@typo-set") && err.summary.contains("world_sets"),
            "{target}: {err:?}"
        );
        assert!(
            err.hints.iter().any(|h| h.contains("--deselect @typo-set")),
            "{target}: missing --deselect hint in {err:?}"
        );
        assert!(
            err.hints.iter().any(|h| h.contains("@type-set")),
            "{target}: missing fuzzy suggestion in {err:?}"
        );
    }

    // Nested unknown set inside a valid world_sets entry also aborts, without
    // falsely telling the user to `--deselect` the outer valid set.
    let mut nested_cfg = PortageConfig::default();
    nested_cfg.sets.world_sets.push("outer".into());
    nested_cfg
        .sets
        .custom
        .insert("outer".into(), vec!["@missing-inner".into()]);
    let nested_err = expand_atoms(&nested_cfg, &vdb, &exp, "world", false).unwrap_err();
    assert!(
        nested_err.summary.contains("@missing-inner"),
        "{nested_err:?}"
    );
    assert!(
        !nested_err
            .hints
            .iter()
            .any(|h| h.contains("--deselect @outer")),
        "{nested_err:?}"
    );
}

#[test]
fn greedy_static_set_honors_moves_and_end_to_end_multi_slot_solve() {
    let tmp = TempDir::new("greedy-e2e");
    let repo_dir = tmp.0.join("repos/gentoo");
    tmp.write("repos/gentoo/sets/py", "dev-lang/old-py\n");

    let mut cfg = PortageConfig {
        root: tmp.0.clone(),
        repos: vec![RepoConfig {
            name: "gentoo".into(),
            location: repo_dir,
            ..Default::default()
        }],
        updates: RepoUpdates {
            entries: RepoUpdates::parse_str("move dev-lang/old-py dev-lang/python\n"),
        },
        ..Default::default()
    };
    cfg.vars.insert("ARCH".into(), "amd64".into());
    cfg.vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    cfg.vars.insert("ACCEPT_LICENSE".into(), "*".into());
    cfg.sets.configured_sets.insert(
        "py-greedy".into(),
        static_set(
            "portage.sets.files.StaticFileSet",
            &[
                ("filename", "${repository:gentoo}/sets/py"),
                ("greedy", "yes"),
            ],
        ),
    );

    tmp.write("repos/gentoo/profiles/categories", "dev-lang\n");
    tmp.write(
        "repos/gentoo/metadata/layout.conf",
        "masters =\ncache-formats = md5-dict\n",
    );
    write_md5_repo_pkg(&tmp, "repos/gentoo", "dev-lang", "python-3.12.1", "3.12");
    write_md5_repo_pkg(&tmp, "repos/gentoo", "dev-lang", "python-3.13.1", "3.13");
    write_md5_repo_pkg(&tmp, "repos/gentoo", "dev-lang", "python-3.14.0", "3.14");

    // Two installed slots under the pre-move name + newer patch versions in repo
    // + a brand-new slot 3.14 available in repo.
    write_vdb_pkg(&tmp, "dev-lang/old-py-3.12.0", "3.12", "gentoo", &[], &[]);
    write_vdb_pkg(&tmp, "dev-lang/old-py-3.13.0", "3.13", "gentoo", &[], &[]);
    let vdb = load_vdb(&tmp.0).unwrap();
    let repos = load_repos(&cfg).unwrap();
    let data = SolverData {
        config: cfg.clone(),
        vdb,
        repos,
        binpkgs: Default::default(),
    };

    let req = ResolveRequest {
        targets: vec!["@py-greedy".into()],
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let plan = Engine::resolve_loaded(&data, &req);
    assert_eq!(plan.status, ResolveStatus::Resolved, "{:?}", plan.conflict);
    let mut cpvs: Vec<&str> = plan.actions.iter().map(|a| a.cpv.as_str()).collect();
    cpvs.sort_unstable();
    assert_eq!(
        cpvs,
        [
            "dev-lang/python-3.12.1",
            "dev-lang/python-3.13.1",
            "dev-lang/python-3.14.0",
        ]
    );

    // End-to-end M13: unknown set in `world_sets` makes `resolve @world` UNSAT.
    let mut bad_data = data;
    bad_data.config.sets.world_sets.push("ghost-set".into());
    let world_plan = Engine::resolve_loaded(
        &bad_data,
        &ResolveRequest {
            targets: vec!["@world".into()],
            upgrade: mortis_plan::UpgradePolicy {
                update: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert_eq!(world_plan.status, ResolveStatus::Unsat);
    let conflict = world_plan.conflict.as_ref().unwrap();
    assert!(conflict.summary.contains("@ghost-set"), "{conflict:?}");
    assert!(
        conflict
            .hints
            .iter()
            .any(|h| h.contains("--deselect @ghost-set")),
        "{conflict:?}"
    );
}

#[test]
fn custom_userset_honors_custom_set_meta_greedy_without_plugin() {
    let tmp = TempDir::new("userset-greedy");
    write_vdb_pkg(&tmp, "dev-lang/python-3.12.1", "3.12", "gentoo", &[], &[]);
    write_vdb_pkg(&tmp, "dev-lang/python-3.13.2", "3.13", "gentoo", &[], &[]);
    let vdb = load_vdb(&tmp.0).unwrap();

    let mut cfg = PortageConfig {
        root: tmp.0.clone(),
        ..Default::default()
    };
    cfg.sets
        .custom
        .insert("py-tools".into(), vec!["dev-lang/python".into()]);
    cfg.sets.custom_set_meta.insert(
        "py-tools".into(),
        StaticSetMeta {
            path: tmp.0.join("etc/portage/sets/py-tools"),
            greedy: true,
            world_candidate: true,
            creator: "usersets".into(),
        },
    );

    let exp = RecordingExpander::default();
    let atoms = expand_atoms(&cfg, &vdb, &exp, "py-tools", false).unwrap();
    assert_eq!(
        atoms,
        [
            "dev-lang/python:3.12",
            "dev-lang/python:3.13",
            "dev-lang/python",
        ]
    );
    assert!(exp.calls().is_empty());
}

#[test]
fn config_file_set_single_and_multiset_expand_natively_matching_keylist_loader() {
    let tmp = TempDir::new("config-file-set");
    tmp.write(
        "etc/portage/package.use/01-main",
        concat!(
            "# comment line\n",
            "app-misc/foo bar baz\n",
            ">=dev-libs/bar-1.0:2 ssl\n",
            "*/* CPU_FLAGS_X86: avx2\n",
            "app-misc/repo-qualified::gentoo foo\n",
            "!app-misc/blocked foo\n",
            "@other-set foo\n",
        ),
    );
    // Dotfiles, backup `*~` files, and `CVS/` dirs must be skipped.
    tmp.write("etc/portage/package.use/.hidden", "app-misc/hidden foo\n");
    tmp.write("etc/portage/package.use/old~", "app-misc/backup foo\n");
    tmp.write("etc/portage/package.use/CVS/entries", "app-misc/cvs foo\n");
    tmp.write(
        "etc/portage/package.mask",
        "app-misc/masked-pkg\n-app-misc/unmasked-line\n",
    );
    let single_file = tmp.write("custom/single.use", "dev-libs/single-pkg debug\n");

    let mut cfg = PortageConfig {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };
    cfg.sets.configured_sets.insert(
        "single-cfg".into(),
        static_set(
            "portage.sets.files.ConfigFileSet",
            &[("filename", &single_file.to_string_lossy())],
        ),
    );
    cfg.sets.multiset_configs.insert(
        "cfg-multi".into(),
        static_set("portage.sets.files.ConfigFileSet", &[]),
    );

    let vdb = VdbIndex::default();
    let exp = RecordingExpander::default();

    assert_eq!(
        expand_atoms(&cfg, &vdb, &exp, "single-cfg", false).unwrap(),
        ["dev-libs/single-pkg"]
    );
    assert_eq!(
        expand_atoms(&cfg, &vdb, &exp, "sets/package_use", false).unwrap(),
        ["app-misc/foo", ">=dev-libs/bar-1.0:2"]
    );
    assert_eq!(
        expand_atoms(&cfg, &vdb, &exp, "sets/package_mask", false).unwrap(),
        ["app-misc/masked-pkg"]
    );
    // Missing package.keywords file expands cleanly to empty.
    assert!(
        expand_atoms(&cfg, &vdb, &exp, "sets/package_keywords", false)
            .unwrap()
            .is_empty()
    );
    let known = known_set_names_with_disk(&cfg, None, true);
    for expected in [
        "sets/package_use",
        "sets/package_mask",
        "sets/package_unmask",
        "sets/package_keywords",
    ] {
        assert!(known.contains(expected), "missing {expected} in {known:?}");
    }
    assert!(exp.calls().is_empty());
}

#[test]
fn category_set_vartree_native_and_porttree_plugin_fallback_with_known_names() {
    let tmp = TempDir::new("category-set");
    let repo_dir = tmp.0.join("repos/gentoo");
    tmp.write(
        "repos/gentoo/profiles/categories",
        "app-misc\ndev-libs\nsys-apps\n",
    );
    write_vdb_pkg(&tmp, "app-misc/beta-1.0", "0", "gentoo", &[], &[]);
    write_vdb_pkg(&tmp, "app-misc/alpha-2.0", "2", "gentoo", &[], &[]);
    write_vdb_pkg(&tmp, "dev-libs/other-1.0", "0", "gentoo", &[], &[]);
    let vdb = load_vdb(&tmp.0).unwrap();

    let mut cfg = PortageConfig {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        repos: vec![RepoConfig {
            name: "gentoo".into(),
            location: repo_dir,
            ..Default::default()
        }],
        ..Default::default()
    };
    cfg.sets.multiset_configs.insert(
        "installed-cats".into(),
        static_set(
            "portage.sets.dbapi.CategorySet",
            &[
                ("repository", "vartree"),
                ("name_pattern", "installed/$category"),
            ],
        ),
    );
    cfg.sets.multiset_configs.insert(
        "port-cats".into(),
        static_set(
            "portage.sets.dbapi.CategorySet",
            &[("categories", "sys-apps")],
        ),
    );
    cfg.sets.configured_sets.insert(
        "bad-cat".into(),
        static_set(
            "portage.sets.dbapi.CategorySet",
            &[("category", "no-such-cat"), ("repository", "vartree")],
        ),
    );

    let known = known_set_names_with_disk(&cfg, None, true);
    assert!(known.contains("installed/app-misc"));
    assert!(known.contains("installed/dev-libs"));
    assert!(known.contains("sys-apps/*"));
    assert!(!known.contains("app-misc/*"));

    // `repository = vartree` runs natively in pure Rust with zero plugin spawns.
    let exp_v = RecordingExpander::default();
    assert_eq!(
        expand_atoms(&cfg, &vdb, &exp_v, "installed/app-misc", false).unwrap(),
        ["app-misc/alpha", "app-misc/beta"]
    );
    assert!(exp_v.calls().is_empty());

    // Invalid category fails cleanly without calling plugin.
    let bad = expand_atoms(&cfg, &vdb, &exp_v, "bad-cat", false).unwrap_err();
    assert!(bad.summary.contains("no-such-cat"), "{bad:?}");
    assert!(exp_v.calls().is_empty());

    // `repository = porttree` delegates lazily to SetPluginExpander.
    let exp_p = RecordingExpander::with_atoms(&["sys-apps/coreutils"]);
    assert_eq!(
        expand_atoms(&cfg, &vdb, &exp_p, "sys-apps/*", false).unwrap(),
        ["sys-apps/coreutils"]
    );
    assert_eq!(exp_p.calls().len(), 1);
    assert_eq!(exp_p.calls()[0].set_name, "sys-apps/*");
}

#[test]
fn third_party_multiset_plugin_fallback_and_not_found_fallthrough() {
    let mut cfg = PortageConfig::default();
    cfg.sets.multiset_configs.insert(
        "custom-multi".into(),
        static_set(
            "thirdparty.sets.DynamicMultiSet",
            &[("name_pattern", "ext-$name")],
        ),
    );
    let vdb = VdbIndex::default();

    // Matching `name_pattern` delegates to plugin expander.
    let exp_ok = RecordingExpander::with_atoms(&["app-misc/from-plugin"]);
    assert_eq!(
        expand_atoms(&cfg, &vdb, &exp_ok, "ext-alpha", false).unwrap(),
        ["app-misc/from-plugin"]
    );
    assert_eq!(exp_ok.calls().len(), 1);

    // Non-matching set name fails immediately as unknown with ZERO plugin calls.
    let exp_unused = RecordingExpander::with_atoms(&["app-misc/should-not-run"]);
    let err = expand_atoms(&cfg, &vdb, &exp_unused, "unrelated-typo", false).unwrap_err();
    assert!(
        err.summary
            .contains("unknown package set '@unrelated-typo'")
    );
    assert!(exp_unused.calls().is_empty());

    // Plugin `PackageSetNotFound` falls through cleanly to unknown package set.
    let exp_not_found = RecordingExpander::with_error("PackageSetNotFound: ext-missing");
    let nf = expand_atoms(&cfg, &vdb, &exp_not_found, "ext-missing", false).unwrap_err();
    assert!(nf.summary.contains("unknown package set '@ext-missing'"));
    assert_eq!(exp_not_found.calls().len(), 1);
}
