//! Comprehensive integration tests for `why_all` (full-repository reverse
//! dependency lookup) and `deps_tree` (forward dependency tree).

mod common;

use common::EcoBuilder;
use mortis_solver::{
    DepsTreeNode, DepsTreeOptions, DepsTreeReport, WhyAllDependent, WhyAllEdge, WhyAllReport,
    deps_tree, why_all,
};

fn assert_serialize<T: serde::Serialize>(_: &T) {}

fn find_child<'a>(node: &'a DepsTreeNode, cpn: &str) -> Option<&'a DepsTreeNode> {
    node.children.iter().find(|c| c.cpn == cpn)
}

#[test]
fn why_all_finds_installed_and_uninstalled_dependents_across_classes_and_use_guards() {
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/pcre2-10.45")
        .description("Perl-compatible regular expression library");
    eco.vdb("dev-libs/pcre2-10.45");
    // Similar-prefix package must NOT falsely match `dev-libs/pcre2`.
    eco.repo("dev-libs/pcre2-extra-1.0");
    eco.repo("app-misc/prefix-only-1.0")
        .rdepend("dev-libs/pcre2-extra");

    // Installed + repo dependent with multiple versions (including unkeyworded live 9999)
    // and identical edges that should deduplicate across versions.
    eco.repo("sys-apps/ripgrep-14.1.0")
        .rdepend(">=dev-libs/pcre2-10.40")
        .depend(">=dev-libs/pcre2-10.40");
    eco.repo("sys-apps/ripgrep-14.1.1")
        .rdepend(">=dev-libs/pcre2-10.40")
        .bdepend("test? ( dev-libs/pcre2 )");
    eco.repo("sys-apps/ripgrep-9999")
        .keywords("")
        .rdepend(">=dev-libs/pcre2-10.40");
    eco.vdb("sys-apps/ripgrep-14.1.1")
        .rdepend(">=dev-libs/pcre2-10.40");

    // Uninstalled repo dependent with positive, negated, and nested USE guards
    // across RDEPEND, IDEPEND, and PDEPEND.
    eco.repo("net-misc/curl-8.10.0")
        .rdepend("ssl? ( !minimal? ( >=dev-libs/pcre2-10.42 ) )")
        .idepend("dev-libs/pcre2")
        .pdepend("!minimal? ( dev-libs/pcre2:0 )");

    // Retired VDB-only installed dependent (not present in repos).
    eco.vdb("app-misc/legacy-tool-0.9")
        .repo_name("old-overlay")
        .rdepend("dev-libs/pcre2");

    // Soft and hard blockers must be ignored completely.
    eco.repo("app-misc/blocker-only-1.0")
        .rdepend("!dev-libs/pcre2 !!>=dev-libs/pcre2-10.0");

    let data = eco.build();
    let report: WhyAllReport = why_all(&data.config, &data.repos, &data.vdb, "pcre2").unwrap();
    assert_serialize(&report);

    assert_eq!(report.target, "pcre2");
    assert_eq!(report.target_cpn, "dev-libs/pcre2");
    assert_eq!(report.installed_versions, vec!["dev-libs/pcre2-10.45"]);

    let dep_cpns: Vec<&str> = report.dependents.iter().map(|d| d.cpn.as_str()).collect();
    assert_eq!(
        dep_cpns,
        vec!["app-misc/legacy-tool", "net-misc/curl", "sys-apps/ripgrep"]
    );

    // VDB-only retired dependent is discovered and flagged installed.
    let legacy: &WhyAllDependent = &report.dependents[0];
    assert_serialize(legacy);
    assert!(legacy.installed);
    assert_eq!(legacy.cpv, "app-misc/legacy-tool-0.9");
    assert_eq!(legacy.repo, "old-overlay");
    assert_eq!(legacy.matching_versions, 1);
    assert_eq!(
        legacy.edges,
        vec![WhyAllEdge {
            dep_class: "RDEPEND".into(),
            atom: "dev-libs/pcre2".into(),
            use_conditions: Vec::new(),
        }]
    );

    // Uninstalled repo dependent extracts USE?, !USE?, and nested guards across classes.
    let curl = &report.dependents[1];
    assert!(!curl.installed);
    assert_eq!(curl.cpv, "net-misc/curl-8.10.0");
    assert_eq!(
        curl.edges,
        vec![
            WhyAllEdge {
                dep_class: "RDEPEND".into(),
                atom: ">=dev-libs/pcre2-10.42".into(),
                use_conditions: vec!["ssl?".into(), "!minimal?".into()],
            },
            WhyAllEdge {
                dep_class: "IDEPEND".into(),
                atom: "dev-libs/pcre2".into(),
                use_conditions: Vec::new(),
            },
            WhyAllEdge {
                dep_class: "PDEPEND".into(),
                atom: "dev-libs/pcre2:0".into(),
                use_conditions: vec!["!minimal?".into()],
            },
        ]
    );

    // Multi-version dependent picks highest visible (14.1.1 over unkeyworded 9999),
    // counts all 3 matching versions, deduplicates RDEPEND, and preserves BDEPEND guard.
    let rg = &report.dependents[2];
    assert!(rg.installed);
    assert_eq!(rg.cpv, "sys-apps/ripgrep-14.1.1");
    assert_eq!(rg.matching_versions, 3);
    assert_eq!(
        rg.edges,
        vec![
            WhyAllEdge {
                dep_class: "RDEPEND".into(),
                atom: ">=dev-libs/pcre2-10.40".into(),
                use_conditions: Vec::new(),
            },
            WhyAllEdge {
                dep_class: "DEPEND".into(),
                atom: ">=dev-libs/pcre2-10.40".into(),
                use_conditions: Vec::new(),
            },
            WhyAllEdge {
                dep_class: "BDEPEND".into(),
                atom: "dev-libs/pcre2".into(),
                use_conditions: vec!["test?".into()],
            },
        ]
    );
}

#[test]
fn why_all_supports_versioned_slot_ambiguous_and_fuzzy_targets() {
    let mut eco = EcoBuilder::new();
    eco.repo("dev-lang/python-3.12.7").slot("3.12");
    eco.repo("dev-lang/python-3.13.2").slot("3.13");
    eco.vdb("dev-lang/python-3.12.7").slot("3.12");
    eco.vdb("dev-lang/python-3.13.2").slot("3.13");

    eco.repo("app-misc/py312-only-1.0")
        .rdepend("dev-lang/python:3.12");
    eco.repo("app-misc/py313-only-1.0")
        .rdepend("dev-lang/python:3.13");
    eco.repo("app-misc/py-any-1.0")
        .rdepend(">=dev-lang/python-3.11");
    eco.repo("app-misc/py-old-1.0")
        .rdepend("<dev-lang/python-3.13");

    // Ambiguous bare name across two categories.
    eco.repo("app-misc/foo-1.0")
        .slot("1")
        .description("Foo CLI tool");
    eco.vdb("app-misc/foo-1.0")
        .slot("1")
        .description("Foo CLI tool");
    eco.repo("dev-libs/foo-2.0")
        .slot("2")
        .description("Foo C library");
    eco.repo("app-misc/uses-libfoo-1.0")
        .rdepend("dev-libs/foo:2");

    let data = eco.build();

    // Slot query `:3.13` excludes `:3.12` and `<3.13`, includes `:3.13` and `>=3.11`.
    let py313 = why_all(&data.config, &data.repos, &data.vdb, "dev-lang/python:3.13").unwrap();
    assert_eq!(py313.installed_versions, vec!["dev-lang/python-3.13.2"]);
    let py313_deps: Vec<&str> = py313.dependents.iter().map(|d| d.cpn.as_str()).collect();
    assert_eq!(py313_deps, vec!["app-misc/py-any", "app-misc/py313-only"]);

    // Exact version query `=dev-lang/python-3.12.7` includes `:3.12`, `>=3.11`, and `<3.13`.
    let py312 = why_all(
        &data.config,
        &data.repos,
        &data.vdb,
        "=dev-lang/python-3.12.7",
    )
    .unwrap();
    assert_eq!(py312.installed_versions, vec!["dev-lang/python-3.12.7"]);
    let py312_deps: Vec<&str> = py312.dependents.iter().map(|d| d.cpn.as_str()).collect();
    assert_eq!(
        py312_deps,
        vec!["app-misc/py-any", "app-misc/py-old", "app-misc/py312-only"]
    );

    // Ambiguous bare `foo` lists both categories with `[installed]` + description.
    let err_amb = why_all(&data.config, &data.repos, &data.vdb, "foo")
        .unwrap_err()
        .to_string();
    assert!(
        err_amb.contains("app-misc/foo [installed] - Foo CLI tool"),
        "{err_amb}"
    );
    assert!(
        err_amb.contains("dev-libs/foo - Foo C library"),
        "{err_amb}"
    );

    // Slot qualifier `foo:2` disambiguates cleanly to `dev-libs/foo`.
    let disamb = why_all(&data.config, &data.repos, &data.vdb, "foo:2").unwrap();
    assert_eq!(disamb.target_cpn, "dev-libs/foo");
    assert_eq!(disamb.dependents.len(), 1);
    assert_eq!(disamb.dependents[0].cpn, "app-misc/uses-libfoo");

    // Fuzzy suggestions for nonexistent bare and qualified targets.
    let err_bare = why_all(&data.config, &data.repos, &data.vdb, "pythn")
        .unwrap_err()
        .to_string();
    assert!(
        err_bare.contains("did you mean: dev-lang/python?"),
        "{err_bare}"
    );
    let err_qual = why_all(&data.config, &data.repos, &data.vdb, "dev-lang/pythn")
        .unwrap_err()
        .to_string();
    assert!(
        err_qual.contains("did you mean: dev-lang/python?"),
        "{err_qual}"
    );

    // Invalid empty, blocker, and unprefixed versioned targets return helpful errors.
    assert!(why_all(&data.config, &data.repos, &data.vdb, "   ").is_err());
    assert!(why_all(&data.config, &data.repos, &data.vdb, "!dev-lang/python").is_err());
    let err_ver = why_all(
        &data.config,
        &data.repos,
        &data.vdb,
        "dev-lang/python-3.13.2",
    )
    .unwrap_err()
    .to_string();
    assert!(err_ver.contains("=dev-lang/python-3.13.2"), "{err_ver}");
}

#[test]
fn why_all_parallel_scan_across_many_ebuilds_is_deterministic() {
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/core-1.0");
    for i in 0..260usize {
        let name = format!("app-bench/pkg{i:03}-1.0");
        if i % 30 == 0 {
            eco.repo(&name).rdepend("flag? ( dev-libs/core )");
        } else {
            eco.repo(&name).rdepend("dev-libs/other");
        }
    }
    let data = eco.build();

    let report = why_all(&data.config, &data.repos, &data.vdb, "dev-libs/core").unwrap();
    let expected: Vec<String> = (0..260usize)
        .filter(|i| i % 30 == 0)
        .map(|i| format!("app-bench/pkg{i:03}"))
        .collect();
    let actual: Vec<String> = report.dependents.iter().map(|d| d.cpn.clone()).collect();
    assert_eq!(actual, expected);
    assert!(
        report
            .dependents
            .iter()
            .all(|d| d.edges.len() == 1 && d.edges[0].use_conditions == ["flag?"])
    );
}

#[test]
fn deps_tree_mixes_installed_vdb_repo_use_evaluator_fallbacks_and_unresolved() {
    let mut eco = EcoBuilder::new();
    eco.make_use("-foo -bar");
    eco.config
        .user_package_use
        .push(("app-misc/demo".into(), vec!["bar".into()]));
    eco.config
        .user_package_mask
        .push("=dev-libs/masked-dep-1.0".into());

    // Root in repo (uninstalled): real UseEvaluator turns `-foo` off and `bar` on!
    eco.repo("app-misc/demo-1.0")
        .iuse("+foo bar")
        .rdepend(
            "foo? ( dev-libs/dep-a ) !foo? ( dev-libs/dep-b ) bar? ( dev-libs/dep-c ) !dev-libs/blocker",
        )
        .pdepend("dev-libs/testing-dep dev-libs/masked-dep dev-libs/missing-dep");

    eco.repo("dev-libs/dep-a-1.0");
    // dep-b is installed in VDB (preferred over newer repo version) and has a repo child.
    eco.vdb("dev-libs/dep-b-1.0")
        .slot("0/1")
        .rdepend("dev-libs/leaf-vdb");
    eco.repo("dev-libs/dep-b-2.0");
    eco.vdb("dev-libs/leaf-vdb-1.0");

    // dep-c is uninstalled in repo and depends on a duplicate of leaf-vdb + idepend.
    eco.repo("dev-libs/dep-c-1.0")
        .rdepend("dev-libs/dep-b")
        .idepend("dev-libs/install-helper");
    eco.repo("dev-libs/install-helper-1.0");

    // Testing-only (`~amd64`) and hard-masked fallbacks still resolve cleanly.
    eco.repo("dev-libs/testing-dep-2.0").keywords("~amd64");
    eco.repo("dev-libs/masked-dep-1.0");
    eco.repo("dev-libs/blocker-1.0");

    let data = eco.build();
    let report: DepsTreeReport = deps_tree(&data, "demo", DepsTreeOptions::default()).unwrap();
    assert_serialize(&report);

    assert_eq!(report.target, "demo");
    assert_eq!(report.root.cpn, "app-misc/demo");
    assert_eq!(report.root.cpv.as_deref(), Some("app-misc/demo-1.0"));
    assert!(!report.root.installed);
    assert_eq!(report.root.dep_class, None);

    // `foo` disabled via make.conf -> dep-a absent, dep-b present!
    assert!(find_child(&report.root, "dev-libs/dep-a").is_none());
    // Blocker ignored!
    assert!(find_child(&report.root, "dev-libs/blocker").is_none());

    // dep-b resolved from installed VDB 1.0 (not repo 2.0) and expanded its VDB child!
    let dep_b = find_child(&report.root, "dev-libs/dep-b").unwrap();
    assert!(dep_b.installed);
    assert_eq!(dep_b.cpv.as_deref(), Some("dev-libs/dep-b-1.0"));
    assert_eq!(dep_b.slot, "0/1");
    assert_eq!(dep_b.dep_class.as_deref(), Some("RDEPEND"));
    let leaf = find_child(dep_b, "dev-libs/leaf-vdb").unwrap();
    assert!(leaf.installed);

    // dep-c resolved from repo; its dep on dep-b is marked already_shown!
    let dep_c = find_child(&report.root, "dev-libs/dep-c").unwrap();
    assert!(!dep_c.installed);
    let dep_b_again = find_child(dep_c, "dev-libs/dep-b").unwrap();
    assert!(dep_b_again.already_shown);
    assert!(dep_b_again.children.is_empty());
    let helper = find_child(dep_c, "dev-libs/install-helper").unwrap();
    assert_eq!(helper.dep_class.as_deref(), Some("IDEPEND"));

    // Testing and masked fallbacks carry explicit status flags.
    let testing = find_child(&report.root, "dev-libs/testing-dep").unwrap();
    assert!(testing.testing);
    assert!(!testing.masked);
    assert_eq!(testing.dep_class.as_deref(), Some("PDEPEND"));

    let masked = find_child(&report.root, "dev-libs/masked-dep").unwrap();
    assert!(masked.masked);

    // Unresolved child node is marked unresolved with cpv = None.
    let missing = find_child(&report.root, "dev-libs/missing-dep").unwrap();
    assert!(missing.unresolved);
    assert_eq!(missing.cpv, None);

    // Unique stats & flat_cpns include root and all unique nodes (sorted, deduped).
    assert_eq!(
        report.flat_cpns,
        vec![
            "app-misc/demo",
            "dev-libs/dep-b",
            "dev-libs/dep-c",
            "dev-libs/install-helper",
            "dev-libs/leaf-vdb",
            "dev-libs/masked-dep",
            "dev-libs/missing-dep",
            "dev-libs/testing-dep",
        ]
    );
    assert_eq!(report.total_unique, 8);
    assert_eq!(report.installed_unique, 2); // dep-b, leaf-vdb
}

#[test]
fn deps_tree_any_of_branch_selection_and_with_bdeps_toggle() {
    let mut eco = EcoBuilder::new();
    eco.config
        .user_package_mask
        .push("=dev-libs/masked-first-1.0".into());

    eco.repo("app-misc/app-1.0")
        .rdepend(
            "|| ( dev-libs/alt-uninst dev-libs/alt-inst ) \
             || ( dev-libs/masked-first dev-libs/vis-second ) \
             || ( dev-libs/vis-first dev-libs/vis-other ) \
             || ( ( dev-libs/pair-a dev-libs/pair-b ) dev-libs/solo-inst )",
        )
        .bdepend("dev-build/cmake");

    eco.repo("dev-libs/alt-uninst-1.0");
    eco.repo("dev-libs/alt-inst-1.0");
    eco.vdb("dev-libs/alt-inst-1.0");

    eco.repo("dev-libs/masked-first-1.0");
    eco.repo("dev-libs/vis-second-1.0");
    eco.repo("dev-libs/vis-first-1.0");
    eco.repo("dev-libs/vis-other-1.0");

    eco.vdb("dev-libs/pair-a-1.0");
    eco.repo("dev-libs/pair-b-1.0");
    eco.vdb("dev-libs/solo-inst-1.0");

    eco.repo("dev-build/cmake-3.30.0")
        .rdepend("dev-libs/cmake-dep");
    eco.repo("dev-libs/cmake-dep-1.0");

    let data = eco.build();

    // Default (`with_bdeps: false`): BDEPEND omitted; `|| ( )` picks installed / first visible.
    let no_bdeps = deps_tree(&data, "app-misc/app", DepsTreeOptions::default()).unwrap();
    let child_cpns: Vec<&str> = no_bdeps
        .root
        .children
        .iter()
        .map(|c| c.cpn.as_str())
        .collect();
    assert_eq!(
        child_cpns,
        vec![
            "dev-libs/alt-inst",
            "dev-libs/vis-second",
            "dev-libs/vis-first",
            "dev-libs/solo-inst",
        ]
    );
    assert!(no_bdeps.root.children.iter().all(|c| c.any_of));
    assert_eq!(
        find_child(&no_bdeps.root, "dev-libs/alt-inst")
            .unwrap()
            .any_of_alternatives,
        vec!["dev-libs/alt-uninst"]
    );
    assert_eq!(
        find_child(&no_bdeps.root, "dev-libs/vis-second")
            .unwrap()
            .any_of_alternatives,
        vec!["dev-libs/masked-first"]
    );
    assert_eq!(
        find_child(&no_bdeps.root, "dev-libs/vis-first")
            .unwrap()
            .any_of_alternatives,
        vec!["dev-libs/vis-other"]
    );
    assert_eq!(
        find_child(&no_bdeps.root, "dev-libs/solo-inst")
            .unwrap()
            .any_of_alternatives,
        vec!["dev-libs/pair-a", "dev-libs/pair-b"]
    );
    assert!(!no_bdeps.flat_cpns.iter().any(|c| c == "dev-build/cmake"));

    // `with_bdeps: true`: BDEPEND and its transitive deps are expanded!
    let with_bdeps = deps_tree(
        &data,
        "app-misc/app",
        DepsTreeOptions {
            max_depth: None,
            with_bdeps: true,
        },
    )
    .unwrap();
    let cmake = find_child(&with_bdeps.root, "dev-build/cmake").expect("cmake bdep");
    assert_eq!(cmake.dep_class.as_deref(), Some("BDEPEND"));
    assert!(cmake.any_of_alternatives.is_empty());
    assert!(find_child(cmake, "dev-libs/cmake-dep").is_some());
    assert!(with_bdeps.flat_cpns.iter().any(|c| c == "dev-build/cmake"));
    assert!(
        with_bdeps
            .flat_cpns
            .iter()
            .any(|c| c == "dev-libs/cmake-dep")
    );
}

#[test]
fn deps_tree_any_of_alternatives_dedup_excludes_chosen_and_blockers() {
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/multi-1.0").rdepend(
        "|| ( dev-libs/same:1 dev-libs/same:2 ) \
         || ( dev-libs/m1 dev-libs/m2 dev-libs/m3 dev-libs/m2 !dev-libs/blk dev-libs/m4 ) \
         || ( ( dev-libs/pa dev-libs/pb ) dev-libs/fallback )",
    );
    eco.repo("dev-libs/same-1.0").slot("1");
    eco.repo("dev-libs/same-2.0").slot("2");
    eco.vdb("dev-libs/m1-1.0");
    eco.repo("dev-libs/m1-1.0");
    eco.repo("dev-libs/m2-1.0");
    eco.repo("dev-libs/m3-1.0");
    eco.repo("dev-libs/m4-1.0");
    eco.vdb("dev-libs/pa-1.0");
    eco.vdb("dev-libs/pb-1.0");
    eco.repo("dev-libs/fallback-1.0");

    let data = eco.build();
    let report = deps_tree(&data, "app-misc/multi", DepsTreeOptions::default()).unwrap();
    assert_serialize(&report);

    // Same-CPN disjunction leaves `any_of_alternatives` empty.
    let same = find_child(&report.root, "dev-libs/same").unwrap();
    assert!(same.any_of);
    assert!(same.any_of_alternatives.is_empty());

    // Multi-branch disjunction deduplicates alternatives, keeps order, omits chosen & blockers.
    let m1 = find_child(&report.root, "dev-libs/m1").unwrap();
    assert!(m1.any_of);
    assert_eq!(
        m1.any_of_alternatives,
        vec!["dev-libs/m2", "dev-libs/m3", "dev-libs/m4"]
    );

    // Multi-atom winning branch attaches the other branch's CPN to every emitted child.
    let pa = find_child(&report.root, "dev-libs/pa").unwrap();
    let pb = find_child(&report.root, "dev-libs/pb").unwrap();
    assert_eq!(pa.any_of_alternatives, vec!["dev-libs/fallback"]);
    assert_eq!(pb.any_of_alternatives, vec!["dev-libs/fallback"]);
}

#[test]
fn deps_tree_depth_truncation_diamond_already_shown_and_cycle_termination() {
    let mut eco = EcoBuilder::new();
    // Diamond + depth fixture:
    // root -> branch-a -> shared -> deep-leaf
    // root -> branch-b -> shared -> deep-leaf
    // root -> shallow-leaf (no deps)
    eco.repo("app-misc/root-1.0")
        .rdepend("dev-libs/branch-a dev-libs/branch-b dev-libs/shallow-leaf");
    eco.repo("dev-libs/branch-a-1.0").rdepend("dev-libs/shared");
    eco.repo("dev-libs/branch-b-1.0").rdepend("dev-libs/shared");
    eco.repo("dev-libs/shared-1.0")
        .rdepend("dev-libs/deep-leaf");
    eco.repo("dev-libs/deep-leaf-1.0");
    eco.repo("dev-libs/shallow-leaf-1.0");

    // Asymmetric diamond for depth interaction:
    // asym-root -> asym-mid -> asym-shared -> asym-leaf
    // asym-root -> asym-shared -> asym-leaf
    eco.repo("app-misc/asym-root-1.0")
        .rdepend("dev-libs/asym-mid dev-libs/asym-shared");
    eco.repo("dev-libs/asym-mid-1.0")
        .rdepend("dev-libs/asym-shared");
    eco.repo("dev-libs/asym-shared-1.0")
        .rdepend("dev-libs/asym-leaf");
    eco.repo("dev-libs/asym-leaf-1.0");

    // 2-node cycle + self-cycle:
    eco.repo("app-misc/cyc-a-1.0").rdepend("app-misc/cyc-b");
    eco.repo("app-misc/cyc-b-1.0").rdepend("app-misc/cyc-a");
    eco.repo("app-misc/self-cyc-1.0")
        .rdepend("app-misc/self-cyc");

    let data = eco.build();

    // Full depth: diamond deduplicates second `shared` with `already_shown: true`.
    let full = deps_tree(&data, "app-misc/root", DepsTreeOptions::default()).unwrap();
    let ba = find_child(&full.root, "dev-libs/branch-a").unwrap();
    let s1 = find_child(ba, "dev-libs/shared").unwrap();
    assert!(!s1.already_shown);
    assert_eq!(s1.children.len(), 1);
    assert_eq!(s1.children[0].cpn, "dev-libs/deep-leaf");

    let bb = find_child(&full.root, "dev-libs/branch-b").unwrap();
    let s2 = find_child(bb, "dev-libs/shared").unwrap();
    assert!(s2.already_shown);
    assert!(!s2.cycle);
    assert!(s2.children.is_empty());
    assert_eq!(full.total_unique, 6);

    // `max_depth: Some(1)`: branch-a & branch-b truncated (`depth_truncated: true`),
    // shallow-leaf NOT truncated (`depth_truncated: false`).
    let d1 = deps_tree(
        &data,
        "app-misc/root",
        DepsTreeOptions {
            max_depth: Some(1),
            with_bdeps: false,
        },
    )
    .unwrap();
    assert!(!d1.root.depth_truncated);
    assert!(
        find_child(&d1.root, "dev-libs/branch-a")
            .unwrap()
            .depth_truncated
    );
    assert!(
        find_child(&d1.root, "dev-libs/branch-b")
            .unwrap()
            .depth_truncated
    );
    assert!(
        !find_child(&d1.root, "dev-libs/shallow-leaf")
            .unwrap()
            .depth_truncated
    );
    assert!(!d1.flat_cpns.iter().any(|c| c == "dev-libs/shared"));

    // `max_depth: Some(0)`: root itself is depth-truncated with no children.
    let d0 = deps_tree(
        &data,
        "app-misc/root",
        DepsTreeOptions {
            max_depth: Some(0),
            with_bdeps: false,
        },
    )
    .unwrap();
    assert!(d0.root.depth_truncated);
    assert!(d0.root.children.is_empty());
    assert_eq!(d0.total_unique, 1);

    // Asymmetric diamond with `max_depth: Some(2)`: first encounter of `asym-shared`
    // at depth 2 is depth-truncated, so second encounter at depth 1 still expands!
    let asym = deps_tree(
        &data,
        "app-misc/asym-root",
        DepsTreeOptions {
            max_depth: Some(2),
            with_bdeps: false,
        },
    )
    .unwrap();
    let via_mid = find_child(
        find_child(&asym.root, "dev-libs/asym-mid").unwrap(),
        "dev-libs/asym-shared",
    )
    .unwrap();
    assert!(via_mid.depth_truncated);
    assert!(!via_mid.already_shown);

    let direct_shared = find_child(&asym.root, "dev-libs/asym-shared").unwrap();
    assert!(!direct_shared.already_shown);
    assert!(!direct_shared.depth_truncated);
    assert_eq!(direct_shared.children.len(), 1);
    assert_eq!(direct_shared.children[0].cpn, "dev-libs/asym-leaf");

    // 2-node cycle terminates cleanly with `cycle: true` on the back-edge!
    let cyc = deps_tree(&data, "app-misc/cyc-a", DepsTreeOptions::default()).unwrap();
    let cyc_b = find_child(&cyc.root, "app-misc/cyc-b").unwrap();
    let cyc_a_back = find_child(cyc_b, "app-misc/cyc-a").unwrap();
    assert!(cyc_a_back.cycle);
    assert!(!cyc_a_back.already_shown);
    assert!(cyc_a_back.children.is_empty());
    assert_eq!(cyc.total_unique, 2);

    // Self-dependency terminates cleanly with `cycle: true`!
    let self_cyc = deps_tree(&data, "app-misc/self-cyc", DepsTreeOptions::default()).unwrap();
    assert_eq!(self_cyc.root.children.len(), 1);
    assert!(self_cyc.root.children[0].cycle);
    assert_eq!(self_cyc.total_unique, 1);
}

#[test]
fn deps_tree_target_resolution_handles_slots_repos_ambiguity_and_fuzzy_hints() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 50);
    eco.repo("dev-lang/python-3.12.7").slot("3.12");
    eco.repo("dev-lang/python-3.13.2")
        .slot("3.13")
        .repo_name("overlay");
    eco.repo("app-misc/dup-1.0").description("App dup");
    eco.repo("dev-libs/dup-1.0").description("Lib dup");
    let data = eco.build();

    let by_slot = deps_tree(&data, "python:3.13", DepsTreeOptions::default()).unwrap();
    assert_eq!(by_slot.root.cpv.as_deref(), Some("dev-lang/python-3.13.2"));
    assert_eq!(by_slot.root.repo, "overlay");

    let by_repo = deps_tree(&data, "dev-lang/python::gentoo", DepsTreeOptions::default()).unwrap();
    assert_eq!(by_repo.root.cpv.as_deref(), Some("dev-lang/python-3.12.7"));
    assert_eq!(by_repo.root.repo, "gentoo");

    let err_amb = deps_tree(&data, "dup", DepsTreeOptions::default())
        .unwrap_err()
        .to_string();
    assert!(err_amb.contains("ambiguous target 'dup'"), "{err_amb}");

    let err_fuzzy = deps_tree(&data, "dev-lang/pythn", DepsTreeOptions::default())
        .unwrap_err()
        .to_string();
    assert!(
        err_fuzzy.contains("did you mean: dev-lang/python?"),
        "{err_fuzzy}"
    );

    assert!(deps_tree(&data, "", DepsTreeOptions::default()).is_err());
    assert!(deps_tree(&data, "!dev-lang/python", DepsTreeOptions::default()).is_err());
}
