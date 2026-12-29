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
fn rule_unlocks_keywords_handles_testing_live_and_default_arch() {
    let global = vec!["amd64".to_owned()];
    let no_env: Vec<String> = Vec::new();
    let empty: &[&str] = &[];
    assert!(rule_unlocks_keywords(
        &global,
        &no_env,
        &["~amd64".into()],
        &["~amd64"]
    ));
    assert!(!rule_unlocks_keywords(
        &global,
        &no_env,
        &["~amd64".into()],
        empty
    ));
    assert!(rule_unlocks_keywords(
        &global,
        &no_env,
        &["**".into()],
        empty
    ));
    assert!(rule_unlocks_keywords(&global, &no_env, &[], &["~amd64"]));
    assert!(!rule_unlocks_keywords(&global, &no_env, &[], &["~arm64"]));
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
