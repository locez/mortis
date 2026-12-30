//! Unit tests for `doctor_checks` (atom parsing, keyword unlocking, missing
//! env files, and `\` logical line continuations preserving starting line numbers).

use super::*;

#[test]
fn parse_rule_atom_handles_exact_versioned_globs_and_skips_wildcards() {
    let plain = parse_rule_atom("app-misc/ripgrep").unwrap();
    assert_eq!(plain.cpn_str, "app-misc/ripgrep");
    assert!(plain.is_plain_cpn);

    let pinned = parse_rule_atom("=sys-apps/pkg-1.2.3-r1:0::gentoo").unwrap();
    assert_eq!(pinned.cpn_str, "sys-apps/pkg");
    assert_eq!(pinned.op, "=");
    assert_eq!(pinned.repo.as_deref(), Some("gentoo"));
    assert!(pinned.has_slot && !pinned.is_plain_cpn);

    let ver_glob = parse_rule_atom("=dev-lang/python-3.13*").unwrap();
    assert_eq!(ver_glob.cpn_str, "dev-lang/python");
    assert_eq!(ver_glob.op, "=");

    let live_glob = parse_rule_atom("=app-misc/foo-*9999*").unwrap();
    assert_eq!(live_glob.cpn_str, "app-misc/foo");

    for skip in [
        "*/*",
        "*/*::overlay",
        "dev-python/*",
        "*/foo",
        "@world",
        "-*",
    ] {
        assert!(parse_rule_atom(skip).is_none(), "expected skip for {skip}");
    }
}

#[test]
fn check_redundant_accept_keywords_uses_evaluator_for_testing_live_default_and_profile_rules() {
    use mortis_store::config::ProfileNode;

    let mut p0 = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    p0.make_defaults.insert("ARCH".into(), "amd64".into());
    p0.make_defaults
        .insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    // Profile `package.keywords` overrides an ebuild's KEYWORDS from `amd64` to `~amd64`.
    p0.package_keywords.push((
        "app-misc/prof-kw".into(),
        vec!["-amd64".into(), "~amd64".into()],
    ));

    let mut cfg = PortageConfig {
        profiles: vec![p0],
        ..PortageConfig::default()
    };
    cfg.vars.insert("ARCH".into(), "amd64".into());
    cfg.vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    let evals = DoctorEvaluators::new(&cfg);

    let mk_pkg = |cpv_str: &str, kws: &str| RepoPkg {
        cpn: cpv_str.rsplit_once('-').unwrap().0.parse().unwrap(),
        cpv: cpv_str.parse().unwrap(),
        repo: "gentoo".into(),
        eapi: "8".into(),
        slot: "0".parse().unwrap(),
        keywords: kws.split_whitespace().map(|k| k.parse().unwrap()).collect(),
        iuse: Vec::new(),
        depend: String::new(),
        rdepend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        src_uri: String::new(),
        license: String::new(),
        description: String::new(),
        homepage: String::new(),
        required_use: String::new(),
        restrict: String::new(),
        properties: String::new(),
        defined_phases: Vec::new(),
        ebuild_md5: None,
    };

    let testing = mk_pkg("app-misc/testing-1.0", "~amd64");
    let live = mk_pkg("app-misc/live-9999", "");
    let arm_only = mk_pkg("app-misc/arm-1.0", "~arm64");
    let prof_kw = mk_pkg("app-misc/prof-kw-1.0", "amd64");

    assert!(check_redundant_accept_keywords(&["~amd64"], &[&testing], &[], &evals).is_none());
    assert!(check_redundant_accept_keywords(&[], &[&testing], &[], &evals).is_none());
    assert!(check_redundant_accept_keywords(&["~amd64"], &[&live], &[], &evals).is_some());
    assert!(check_redundant_accept_keywords(&["**"], &[&live], &[], &evals).is_none());
    assert!(check_redundant_accept_keywords(&[], &[&arm_only], &[], &evals).is_some());
    assert!(check_redundant_accept_keywords(&["~amd64"], &[&prof_kw], &[], &evals).is_none());
}

#[test]
fn check_world_missing_allows_builtin_sets_without_global_portage_conf() {
    let dir = std::env::temp_dir().join(format!("mortis-doctor-sets-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("var/lib/portage")).unwrap();
    fs::write(
        dir.join("var/lib/portage/world_sets"),
        concat!(
            "@system\n",
            "@profile\n",
            "@selected\n",
            "@selected-packages\n",
            "@selected-sets\n",
            "@installed\n",
            "@preserved-rebuild\n",
            "@module-rebuild\n",
            "@live-rebuild\n",
            "@x11-module-rebuild\n",
            "@golang-rebuild\n",
            "@rust-rebuild\n",
            "@my-wrapper\n",
            "@truly-undefined\n",
        ),
    )
    .unwrap();

    let mut cfg = PortageConfig {
        root: dir.clone(),
        ..PortageConfig::default()
    };
    cfg.sets
        .custom
        .insert("my-wrapper".into(), vec!["@live-rebuild".into()]);
    assert!(cfg.sets.configured_sets.is_empty());

    let (missing, warnings) = check_world_missing(&cfg, &VdbIndex::default());
    let _ = fs::remove_dir_all(&dir);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(missing, vec!["@truly-undefined"]);
}

#[test]
fn check_missing_env_files_flags_missing_and_dirs_with_dedup() {
    let dir = std::env::temp_dir().join(format!("mortis-doctor-env-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("ok.conf"), "CFLAGS=\"-O2\"\n").unwrap();
    let loc = RuleLoc {
        category: "package.env",
        file: "/etc/portage/package.env/test",
        line: 4,
        atom: "sys-apps/foo",
        zz_mortis: false,
    };
    let mut out = Vec::new();
    let hit = check_missing_env_files(
        &loc,
        &["ok.conf", "gone.conf", "gone.conf", "sub"],
        &dir,
        &mut out,
    );
    let _ = fs::remove_dir_all(&dir);
    assert!(hit && out.len() == 2);
    assert_eq!(out[0].kind, ObsoleteRuleKind::MissingEnvFile);
    assert_eq!(
        out[0].reason,
        "env file '/etc/portage/env/gone.conf' does not exist"
    );
    assert_eq!(
        out[1].reason,
        "env file '/etc/portage/env/sub' does not exist"
    );
}

#[test]
fn logical_lines_join_backslash_continuations_and_preserve_start_lineno() {
    let text = "\
# comment on line 1
app-misc/foo \\
  ssl \\
  -debug # inline comment

dev-libs/bar wayland
";
    let parsed = parse_logical_lines_with_lineno(text);
    assert_eq!(
        parsed,
        vec![
            (
                2,
                vec![
                    "app-misc/foo".to_owned(),
                    "ssl".to_owned(),
                    "-debug".to_owned(),
                ]
            ),
            (6, vec!["dev-libs/bar".to_owned(), "wayland".to_owned()]),
        ]
    );
}
