//! Pure-Rust integration tests for the `< 50 ms` VDB-only `why` reverse-dep
//! query API (`mortis_solver::why` and `Engine::why`).

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use common::EcoBuilder;
use mortis_solver::{Engine, SolverConfig, WhyChain, WhyNode, WhyReport, WhyRoot, WhyTarget, why};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_tmp(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mortis-solver-why-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_serialize<T: serde::Serialize>(_: &T) {}

#[test]
fn why_traces_all_roots_transitive_chains_and_deduplicates_dep_classes() {
    let mut eco = EcoBuilder::new();
    eco.config.sets.system.push("sys-apps/grep".into());
    eco.config.sets.profile.push("app-misc/prof-tool".into());
    eco.config.sets.world_sets.push("desktop".into());
    eco.config
        .sets
        .custom
        .insert("desktop".into(), vec!["x11-wm/sway".into()]);
    eco.world(&["sys-apps/ripgrep", "app-misc/direct"]);

    eco.vdb("app-misc/direct-1.0")
        .description("Direct world target");
    eco.vdb("sys-apps/ripgrep-14.1.1")
        .rdepend(">=dev-libs/pcre2-10.40")
        .depend(">=dev-libs/pcre2-10.40")
        .bdepend("dev-build/pkgconf");
    eco.vdb("sys-apps/grep-3.11").rdepend("dev-libs/pcre2");
    eco.vdb("app-misc/prof-tool-1.0").rdepend("dev-libs/mid");
    eco.vdb("dev-libs/mid-1.0").rdepend("dev-libs/leaf");
    eco.vdb("x11-wm/sway-1.10").rdepend("dev-libs/leaf");
    eco.vdb("dev-libs/pcre2-10.45")
        .description("Perl-compatible regular expression library");
    eco.vdb("dev-libs/leaf-2.0");
    eco.vdb("dev-build/pkgconf-2.3.0");
    eco.vdb("app-misc/orphan-1.0");
    let data = eco.build();

    // Direct @selected target.
    let r_direct: WhyReport = why(&data.config, &data.vdb, "direct").unwrap();
    assert_serialize(&r_direct);
    assert_eq!(r_direct.resolved_atom, "app-misc/direct");
    assert_eq!(r_direct.targets.len(), 1);
    let t_dir: &WhyTarget = &r_direct.targets[0];
    assert_serialize(t_dir);
    assert!(t_dir.protected);
    assert_eq!(t_dir.description, "Direct world target");
    assert_eq!(t_dir.direct_roots, [WhyRoot::Selected]);
    assert_eq!(t_dir.chains.len(), 1);
    let c_dir: &WhyChain = &t_dir.chains[0];
    assert_serialize(c_dir);
    assert_eq!(c_dir.root, WhyRoot::Selected);
    assert!(c_dir.nodes.is_empty());

    // Multi-root (`@selected` via ripgrep + `@system` via grep); duplicate DEPEND+RDEPEND
    // from ripgrep collapses to one RDEPEND hop.
    let r_pcre2 = why(&data.config, &data.vdb, "pcre2").unwrap();
    assert_eq!(r_pcre2.targets.len(), 1);
    let t_p = &r_pcre2.targets[0];
    assert!(t_p.protected);
    assert!(t_p.direct_roots.is_empty());
    assert_eq!(t_p.chains.len(), 2, "{:?}", t_p.chains);
    let rip_chain = t_p
        .chains
        .iter()
        .find(|c| c.root == WhyRoot::Selected)
        .expect("selected chain");
    assert_eq!(rip_chain.nodes.len(), 1);
    let n0: &WhyNode = &rip_chain.nodes[0];
    assert_serialize(n0);
    assert_eq!(n0.cpv, "sys-apps/ripgrep-14.1.1");
    assert_eq!(n0.dep_class.as_deref(), Some("RDEPEND"));
    assert_eq!(n0.atom, ">=dev-libs/pcre2-10.40");
    assert!(
        t_p.chains
            .iter()
            .any(|c| c.root == WhyRoot::System && c.nodes[0].cpv == "sys-apps/grep-3.11")
    );

    // Multi-hop `@profile` (`leaf <- mid <- prof-tool <- @profile`) and `@world_sets` (`@desktop`).
    let r_leaf = why(&data.config, &data.vdb, "dev-libs/leaf").unwrap();
    let t_leaf = &r_leaf.targets[0];
    assert!(t_leaf.protected);
    assert!(t_leaf.chains.iter().any(|c| {
        c.root == WhyRoot::WorldSet("desktop".into())
            && c.root.to_string() == "@desktop"
            && c.nodes.len() == 1
            && c.nodes[0].cpv == "x11-wm/sway-1.10"
    }));
    assert!(t_leaf.chains.iter().any(|c| {
        c.root == WhyRoot::Profile
            && c.nodes.len() == 2
            && c.nodes[0].cpv == "dev-libs/mid-1.0"
            && c.nodes[1].cpv == "app-misc/prof-tool-1.0"
    }));

    // BDEPEND hop is reported with dep_class = BDEPEND.
    let r_bdep = why(&data.config, &data.vdb, "=dev-build/pkgconf-2.3.0").unwrap();
    assert_eq!(
        r_bdep.targets[0].chains[0].nodes[0].dep_class.as_deref(),
        Some("BDEPEND")
    );

    // Orphan reports `protected == false` and empty chains.
    let r_orphan = why(&data.config, &data.vdb, "orphan").unwrap();
    assert!(!r_orphan.targets[0].protected);
    assert!(r_orphan.targets[0].chains.is_empty());
    assert!(r_orphan.targets[0].direct_roots.is_empty());
}

#[test]
fn why_supports_slot_repo_cpv_any_of_and_cycles_safely() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-lang/python-3.12.7").slot("3.12");
    eco.vdb("dev-lang/python-3.13.2")
        .slot("3.13")
        .repo_name("gentoo");
    eco.vdb("app-misc/pyapp-1.0")
        .rdepend("dev-lang/python:3.13");

    // Cycle A <-> B with A in @selected; plus pure orphan cycle X <-> Y.
    eco.vdb("app-misc/cyc-a-1.0").rdepend("app-misc/cyc-b");
    eco.vdb("app-misc/cyc-b-1.0").rdepend("app-misc/cyc-a");
    eco.vdb("app-misc/orp-x-1.0").rdepend("app-misc/orp-y");
    eco.vdb("app-misc/orp-y-1.0").rdepend("app-misc/orp-x");

    // `|| ( a b )` where `b` is unconditionally kept -> `b` gets reverse edge, `a` is orphan.
    eco.vdb("app-misc/any-owner-1.0")
        .rdepend("|| ( dev-libs/alt-a dev-libs/alt-b )");
    eco.vdb("app-misc/b-pin-1.0").rdepend("dev-libs/alt-b");
    eco.vdb("dev-libs/alt-a-1.0");
    eco.vdb("dev-libs/alt-b-1.0");

    eco.world(&[
        "app-misc/pyapp",
        "app-misc/cyc-a",
        "app-misc/any-owner",
        "app-misc/b-pin",
    ]);
    let data = eco.build();

    // Unslotted bare `python` returns both installed slots: 3.12 orphan, 3.13 protected.
    let all_py = why(&data.config, &data.vdb, "python").unwrap();
    assert_eq!(all_py.targets.len(), 2);
    assert_eq!(all_py.targets[0].cpv, "dev-lang/python-3.12.7");
    assert!(!all_py.targets[0].protected);
    assert_eq!(all_py.targets[1].cpv, "dev-lang/python-3.13.2");
    assert!(all_py.targets[1].protected);

    // Bare `pkg:slot` and `pkg:slot::repo` filter strictly to slot 3.13.
    for q in [
        "python:3.13",
        "dev-lang/python:3.13",
        "python:3.13::gentoo",
        "=dev-lang/python-3.13.2",
    ] {
        let r = why(&data.config, &data.vdb, q).unwrap();
        assert_eq!(r.targets.len(), 1, "query={q}");
        assert_eq!(r.targets[0].cpv, "dev-lang/python-3.13.2");
        assert!(r.targets[0].protected);
    }

    // Cycle terminates cleanly without looping!
    let r_cyc = why(&data.config, &data.vdb, "cyc-b").unwrap();
    assert!(r_cyc.targets[0].protected);
    assert_eq!(r_cyc.targets[0].chains.len(), 1);
    assert_eq!(r_cyc.targets[0].chains[0].root, WhyRoot::Selected);
    assert_eq!(
        r_cyc.targets[0].chains[0].nodes[0].cpv,
        "app-misc/cyc-a-1.0"
    );

    // Orphan cycle terminates cleanly as unprotected!
    let r_orp = why(&data.config, &data.vdb, "orp-x").unwrap();
    assert!(!r_orp.targets[0].protected);
    assert!(r_orp.targets[0].chains.is_empty());

    // Any-of settled branch agrees with depclean.
    let r_alt_a = why(&data.config, &data.vdb, "alt-a").unwrap();
    assert!(!r_alt_a.targets[0].protected);
    let r_alt_b = why(&data.config, &data.vdb, "alt-b").unwrap();
    assert!(r_alt_b.targets[0].protected);
    assert_eq!(r_alt_b.targets[0].chains.len(), 2);
}

#[test]
fn why_reports_fuzzy_suggestions_and_ambiguous_descriptions() {
    let mut eco = EcoBuilder::new();
    eco.vdb("sys-apps/ripgrep-14.1.1")
        .description("Recursively search directories for regex patterns");
    eco.vdb("app-misc/foo-1.0")
        .slot("1")
        .description("Foo command line utility");
    eco.vdb("dev-libs/foo-2.0")
        .slot("2")
        .description("Foo shared C library");
    eco.world(&["sys-apps/ripgrep", "app-misc/foo", "dev-libs/foo"]);
    let data = eco.build();

    // Bare typo -> fuzzy "did you mean: sys-apps/ripgrep?"
    let err_bare = why(&data.config, &data.vdb, "ripgrp")
        .unwrap_err()
        .to_string();
    assert!(
        err_bare.contains("did you mean: sys-apps/ripgrep?"),
        "expected fuzzy suggestion, got: {err_bare}"
    );

    // Qualified typo -> fuzzy "did you mean: sys-apps/ripgrep?"
    let err_qual = why(&data.config, &data.vdb, "sys-apps/ripgrp")
        .unwrap_err()
        .to_string();
    assert!(
        err_qual.contains("did you mean: sys-apps/ripgrep?"),
        "expected fuzzy suggestion, got: {err_qual}"
    );

    // Ambiguous bare target lists `[installed]` + 1-line description for each match.
    let err_amb = why(&data.config, &data.vdb, "foo").unwrap_err().to_string();
    assert!(
        err_amb.contains("app-misc/foo [installed] - Foo command line utility"),
        "{err_amb}"
    );
    assert!(
        err_amb.contains("dev-libs/foo [installed] - Foo shared C library"),
        "{err_amb}"
    );

    // Slot qualifier automatically disambiguates `foo:2` -> `dev-libs/foo:2`!
    let disamb = why(&data.config, &data.vdb, "foo:2").unwrap();
    assert_eq!(disamb.resolved_atom, "dev-libs/foo:2");
    assert_eq!(disamb.targets[0].cpv, "dev-libs/foo-2.0");
}

#[test]
fn engine_why_loads_only_config_and_vdb_without_repos() {
    let root = fresh_tmp("vdb-only");
    let vdb_app = root.join("var/db/pkg/app-misc/app-1.0");
    let vdb_lib = root.join("var/db/pkg/dev-libs/lib-1.0");
    fs::create_dir_all(&vdb_app).unwrap();
    fs::create_dir_all(&vdb_lib).unwrap();
    fs::create_dir_all(root.join("var/lib/portage")).unwrap();
    fs::create_dir_all(root.join("etc/portage")).unwrap();

    fs::write(root.join("var/lib/portage/world"), "app-misc/app\n").unwrap();
    fs::write(vdb_app.join("SLOT"), "0\n").unwrap();
    fs::write(vdb_app.join("EAPI"), "8\n").unwrap();
    fs::write(vdb_app.join("RDEPEND"), "dev-libs/lib\n").unwrap();
    fs::write(vdb_lib.join("SLOT"), "0\n").unwrap();
    fs::write(vdb_lib.join("EAPI"), "8\n").unwrap();
    fs::write(vdb_lib.join("DESCRIPTION"), "Core library\n").unwrap();

    let engine = Engine::new(SolverConfig {
        config_root: root.clone(),
        root: root.clone(),
        repo_overrides: Vec::new(),
    })
    .with_host_env(false);
    let report = engine.why("lib").unwrap();
    assert_eq!(report.resolved_atom, "dev-libs/lib");
    assert_eq!(report.targets.len(), 1);
    assert_eq!(report.targets[0].cpv, "dev-libs/lib-1.0");
    assert_eq!(report.targets[0].description, "Core library");
    assert!(report.targets[0].protected);
    assert_eq!(report.targets[0].chains[0].root, WhyRoot::Selected);
    assert_eq!(report.targets[0].chains[0].nodes[0].cpv, "app-misc/app-1.0");

    let _ = fs::remove_dir_all(&root);
}
