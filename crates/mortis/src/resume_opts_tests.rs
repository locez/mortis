//! Unit tests for `resume_opts`: `myopts` serialization/restoration precedence
//! over `EMERGE_DEFAULT_OPTS` (explicit false booleans & filter lists) and
//! fallback `--skipfirst` `[use]` dependency evaluation.

use mortis_store::config::PortageConfig;
use serde_json::json;

use super::*;
use crate::args::{Command, parse};
use crate::default_opts;

fn parse_weave(argv: &[&str]) -> WeaveArgs {
    match parse(argv.iter().map(Into::into)).unwrap() {
        Command::Weave(w) => w,
        other => panic!("expected Weave, got {other:?}"),
    }
}

fn mk_vdb(cpn: &str, cpv: &str, enabled: &[&str], iuse: &[&str]) -> mortis_store::vdb::VdbPkg {
    mortis_store::vdb::VdbPkg {
        cpn: cpn.parse().unwrap(),
        cpv: cpv.parse().unwrap(),
        slot: "0".parse().unwrap(),
        eapi: "8".into(),
        repo: "test".into(),
        depend: String::new(),
        rdepend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        license: String::new(),
        description: String::new(),
        homepage: String::new(),
        keywords: Vec::new(),
        use_enabled: enabled.iter().map(|s| (*s).to_owned()).collect(),
        iuse: iuse.iter().map(|s| s.parse().unwrap()).collect(),
        iuse_effective: None,
        chost: String::new(),
        provides: String::new(),
        requires: String::new(),
        counter: 1,
        build_time: 0,
        build_id: None,
        binpkg_md5: None,
        size: 0,
        defined_phases: Vec::new(),
        restrict: String::new(),
        properties: String::new(),
    }
}

#[test]
fn myopts_serializes_active_flags_explicit_false_and_omits_ephemeral_ui_flags() {
    let args = parse_weave(&[
        "weave",
        "-uDN1e",
        "-G",
        "-p",
        "-t",
        "-v",
        "--color=always",
        "--verbose-conflicts",
        "--backtrack=30",
        "--keep-going",
        "--with-bdeps=y",
        "--dynamic-deps=y",
        "--rebuilt-binaries=y",
        "--binpkg-changed-deps=n",
        "--binpkg-respect-use=n",
        "--changed-slot",
        "--newrepo",
        "--changed-deps=y",
        "--complete-graph=y",
        "--selective=n",
        "--exclude=dev-libs/foo",
        "--usepkg-exclude=app-misc/bar",
        "--usepkg-include=app-misc/*",
        "--getbinpkg-exclude=sys-apps/baz",
        "--getbinpkg-include=*/*",
        "--usepkg-exclude-live=y",
        "@world",
    ]);
    let opts = myopts_from_weave_args(&args.request, &args.exec, &args.explicit);

    for k in [
        "--update",
        "--deep",
        "--newrepo",
        "--newuse",
        "--changed-deps",
        "--complete-graph",
        "--oneshot",
        "--emptytree",
        "--changed-slot",
        "--usepkg",
        "--getbinpkg",
        "--usepkgonly",
        "--getbinpkgonly",
        "--keep-going",
        "--rebuilt-binaries",
        "--usepkg-exclude-live",
    ] {
        assert_eq!(opts.get(k), Some(&Value::Bool(true)), "missing {k}");
    }
    assert_eq!(opts.get("--selective"), Some(&json!("n")));
    assert_eq!(opts.get("--with-bdeps"), Some(&json!("y")));
    assert_eq!(opts.get("--dynamic-deps"), Some(&json!("y")));
    assert_eq!(opts.get("--binpkg-changed-deps"), Some(&json!("n")));
    assert_eq!(opts.get("--binpkg-respect-use"), Some(&json!("n")));
    assert_eq!(opts.get("--exclude"), Some(&json!(["dev-libs/foo"])));
    assert_eq!(opts.get("--usepkg-exclude"), Some(&json!(["app-misc/bar"])));
    assert_eq!(opts.get("--usepkg-include"), Some(&json!(["app-misc/*"])));
    assert_eq!(
        opts.get("--getbinpkg-exclude"),
        Some(&json!(["sys-apps/baz"]))
    );
    assert_eq!(opts.get("--getbinpkg-include"), Some(&json!(["*/*"])));
    for ephemeral in EPHEMERAL_OPTS {
        assert!(!opts.contains_key(*ephemeral), "leaked {ephemeral}");
    }

    // Explicit `false` booleans (`--usepkg=n --keep-going=n`) are serialized
    // so `EMERGE_DEFAULT_OPTS` cannot override them on `--resume`.
    let neg_args = parse_weave(&["weave", "--usepkg=n", "--keep-going=n", "app-misc/a"]);
    let neg_opts = myopts_from_weave_args(&neg_args.request, &neg_args.exec, &neg_args.explicit);
    assert_eq!(neg_opts.get("--usepkg"), Some(&json!("n")));
    assert_eq!(neg_opts.get("--keep-going"), Some(&json!("n")));
}

#[test]
fn restore_myopts_beats_emerge_default_opts_and_yields_to_explicit_cli() {
    let mut cfg = PortageConfig::default();
    cfg.vars.insert(
        "EMERGE_DEFAULT_OPTS".to_owned(),
        "--usepkg=y --keep-going=y --exclude=dev-libs/default --usepkg-exclude=dev-libs/defpkg"
            .to_owned(),
    );

    let mut myopts = BTreeMap::new();
    myopts.insert("--update".to_owned(), json!(true));
    myopts.insert("--oneshot".to_owned(), json!(true));
    myopts.insert("--keep-going".to_owned(), json!("n"));
    myopts.insert("--usepkg".to_owned(), json!("n"));
    myopts.insert("--reinstall".to_owned(), json!("changed-use"));
    myopts.insert("--with-bdeps".to_owned(), json!("y"));
    myopts.insert("--exclude".to_owned(), json!(["dev-libs/saved"]));
    myopts.insert("--usepkg-exclude".to_owned(), json!(["dev-libs/savedpkg"]));
    myopts.insert("--newrepo".to_owned(), json!(true));
    myopts.insert("--changed-deps".to_owned(), json!(true));
    myopts.insert("--complete-graph".to_owned(), json!(true));
    myopts.insert("--selective".to_owned(), json!("n"));
    // Ephemeral flags must be ignored on restore.
    myopts.insert("--ask".to_owned(), json!(true));
    myopts.insert("--tree".to_owned(), json!(true));
    myopts.insert("--color".to_owned(), json!("n"));
    myopts.insert("--skipfirst".to_owned(), json!(true));
    myopts.insert("--verbose-conflicts".to_owned(), json!(true));
    myopts.insert("--backtrack".to_owned(), json!(30));

    // Simulate `cold_start_writable` replaying EMERGE_DEFAULT_OPTS BEFORE restore_myopts.
    let baseline = parse_weave(&["--resume"]);
    let mut resumed = default_opts::replay_weave_defaults(&baseline, &cfg, false);
    assert!(resumed.request.usepkg);
    assert!(resumed.exec.keep_going);
    assert_eq!(resumed.request.exclude, vec!["dev-libs/default"]);

    restore_myopts(&mut resumed, &myopts);
    // Saved myopts MUST win over EMERGE_DEFAULT_OPTS (both explicit false and lists).
    assert!(!resumed.request.usepkg);
    assert!(!resumed.exec.keep_going);
    assert_eq!(resumed.request.exclude, vec!["dev-libs/saved"]);
    assert_eq!(resumed.request.usepkg_exclude, vec!["dev-libs/savedpkg"]);
    assert!(resumed.request.update);
    assert!(resumed.request.oneshot);
    assert!(resumed.exec.oneshot);
    assert!(resumed.request.changed_use);
    assert!(resumed.request.newrepo);
    assert!(resumed.request.changed_deps);
    assert_eq!(resumed.request.complete_graph, Some(true));
    assert_eq!(resumed.request.selective, Some(false));
    assert_eq!(resumed.request.with_bdeps, Some(true));
    assert!(!resumed.ask && !resumed.tree && !resumed.skipfirst);
    assert!(!resumed.request.verbose_conflicts && resumed.backtrack.is_none());

    // Explicit `--resume` CLI flags still take highest precedence over saved myopts.
    let cli_base = parse_weave(&[
        "--resume",
        "--keep-going=y",
        "--usepkg=y",
        "--with-bdeps=n",
        "--dynamic-deps=y",
        "--exclude=dev-libs/cli",
    ]);
    let mut overridden = default_opts::replay_weave_defaults(&cli_base, &cfg, false);
    myopts.insert("--dynamic-deps".to_owned(), json!("n"));
    restore_myopts(&mut overridden, &myopts);
    assert!(overridden.exec.keep_going);
    assert!(overridden.request.usepkg);
    assert!(overridden.request.dynamic_deps);
    assert_eq!(overridden.request.with_bdeps, Some(false));
    assert_eq!(
        overridden.request.exclude,
        vec!["dev-libs/default", "dev-libs/cli"]
    );
}

#[test]
fn fallback_dep_walker_respects_use_conditionals_use_deps_and_any_of_vdb() {
    let data = SolverData {
        config: Default::default(),
        repos: Default::default(),
        vdb: mortis_store::vdb::VdbIndex::from_packages(vec![
            mk_vdb("dev-libs/alt", "dev-libs/alt-1.0", &[], &[]),
            // Installed `dev-libs/libssl-1.0` lacks `ssl`, so VDB does NOT satisfy `dev-libs/libssl[ssl]`!
            mk_vdb(
                "dev-libs/libssl",
                "dev-libs/libssl-1.0",
                &[],
                &["ssl", "debug"],
            ),
        ]),
        binpkgs: Default::default(),
    };
    let eval = UseEvaluator::new(&data.config);
    let skipped = HashSet::from([
        "dev-libs/a-2.0".to_owned(),
        "dev-libs/libssl-1.0".to_owned(),
    ]);
    let rem = HashSet::from(["dev-libs/ok-1.0"]);
    let empty_use = BTreeSet::new();
    let foo_use = BTreeSet::from(["foo".to_owned(), "ssl".to_owned()]);

    assert!(!dep_string_broken_by_skipped(
        "foo? ( >=dev-libs/a-2.0 )",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    assert!(dep_string_broken_by_skipped(
        "foo? ( >=dev-libs/a-2.0 )",
        &foo_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    assert!(!dep_string_broken_by_skipped(
        "|| ( dev-libs/a dev-libs/alt )",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    assert!(!dep_string_broken_by_skipped(
        "|| ( dev-libs/a dev-libs/ok )",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    assert!(dep_string_broken_by_skipped(
        "|| ( dev-libs/a dev-libs/missing )",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));

    // O-05 `[use]` evaluation: installed `libssl-1.0` has `-ssl`, so:
    // - `dev-libs/libssl[ssl]` is NOT satisfied by VDB -> skipping `libssl-1.0` MUST cascade!
    assert!(dep_string_broken_by_skipped(
        "dev-libs/libssl[ssl]",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    // - `dev-libs/libssl[-ssl]` IS satisfied by VDB -> skipping `libssl-1.0` does NOT cascade!
    assert!(!dep_string_broken_by_skipped(
        "dev-libs/libssl[-ssl]",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    // - `dev-libs/libssl[ssl?]` depends on parent's `ssl` flag:
    assert!(!dep_string_broken_by_skipped(
        "dev-libs/libssl[ssl?]",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    assert!(dep_string_broken_by_skipped(
        "dev-libs/libssl[ssl?]",
        &foo_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    // - `dev-libs/libssl[missing(+)]` satisfied via `(+)` default when `missing` absent from IUSE:
    assert!(!dep_string_broken_by_skipped(
        "dev-libs/libssl[missing(+)]",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    // - `dev-libs/libssl[missing(-)]` NOT satisfied via `(-)` default:
    assert!(dep_string_broken_by_skipped(
        "dev-libs/libssl[missing(-)]",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
}

#[test]
fn fallback_dep_walker_orders_pms_prerelease_versions_accurately() {
    let skipped = HashSet::from(["dev-libs/a-1.0".to_owned()]);
    let rem = HashSet::new();
    let empty_use = BTreeSet::new();

    let rc_data = SolverData {
        config: Default::default(),
        repos: Default::default(),
        vdb: mortis_store::vdb::VdbIndex::from_packages(vec![mk_vdb(
            "dev-libs/a",
            "dev-libs/a-1.0_rc1",
            &[],
            &[],
        )]),
        binpkgs: Default::default(),
    };
    let rc_eval = UseEvaluator::new(&rc_data.config);
    assert!(dep_string_broken_by_skipped(
        ">=dev-libs/a-1.0",
        &empty_use,
        &skipped,
        &rem,
        &rc_data,
        &rc_eval,
    ));

    let p1_data = SolverData {
        config: Default::default(),
        repos: Default::default(),
        vdb: mortis_store::vdb::VdbIndex::from_packages(vec![mk_vdb(
            "dev-libs/a",
            "dev-libs/a-1.0_p1",
            &[],
            &[],
        )]),
        binpkgs: Default::default(),
    };
    let p1_eval = UseEvaluator::new(&p1_data.config);
    assert!(!dep_string_broken_by_skipped(
        ">=dev-libs/a-1.0",
        &empty_use,
        &skipped,
        &rem,
        &p1_data,
        &p1_eval,
    ));
}

#[test]
fn w2_myopts_round_trip_finite_deep_getbinpkg_n_and_new_solver_flags() {
    let args = parse_weave(&[
        "weave",
        "--deep=2",
        "--getbinpkg=n",
        "--with-bdeps-auto=n",
        "--rebuild-if-new-slot=n",
        "--binpkg-respect-user-patches=n",
        "--ignore-built-slot-operator-deps=y",
        "--rebuilt-binaries-timestamp=42",
        "--buildpkg-exclude=sys-kernel/*",
        "@world",
    ]);
    let opts = myopts_from_weave_args(&args.request, &args.exec, &args.explicit);
    assert_eq!(opts.get("--deep"), Some(&json!(2)));
    assert_eq!(opts.get("--getbinpkg"), Some(&json!("n")));
    assert_eq!(opts.get("--with-bdeps-auto"), Some(&json!("n")));
    assert_eq!(opts.get("--rebuild-if-new-slot"), Some(&json!("n")));
    assert_eq!(opts.get("--binpkg-respect-user-patches"), Some(&json!("n")));
    assert_eq!(
        opts.get("--ignore-built-slot-operator-deps"),
        Some(&json!(true))
    );
    assert_eq!(opts.get("--rebuilt-binaries-timestamp"), Some(&json!(42)));
    assert_eq!(
        opts.get("--buildpkg-exclude"),
        Some(&json!(["sys-kernel/*"]))
    );
    for k in opts.keys() {
        assert!(MANAGED_MYOPT_KEYS.contains(&k.as_str()), "unmanaged {k}");
    }

    // An inherited `EMERGE_DEFAULT_OPTS="--getbinpkg=n"` is persisted too.
    let mut cfg = PortageConfig::default();
    cfg.vars
        .insert("EMERGE_DEFAULT_OPTS".to_owned(), "--getbinpkg=n".to_owned());
    let inherited =
        default_opts::replay_weave_defaults(&parse_weave(&["weave", "@world"]), &cfg, false);
    let inh_opts = myopts_from_weave_args(&inherited.request, &inherited.exec, &inherited.explicit);
    assert_eq!(inh_opts.get("--getbinpkg"), Some(&json!("n")));

    let mut resumed = parse_weave(&["--resume"]);
    restore_myopts(&mut resumed, &opts);
    let r = &resumed.request;
    assert!(r.deep && r.deep_limit == Some(2));
    assert!(r.no_getbinpkg && !r.getbinpkg);
    assert_eq!(r.with_bdeps_auto, Some(false));
    assert_eq!(r.rebuild_if_new_slot, Some(false));
    assert_eq!(r.binpkg_respect_user_patches, Some(false));
    assert!(r.ignore_built_slot_operator_deps);
    assert_eq!(r.rebuilt_binaries_timestamp, Some(42));
    assert_eq!(r.buildpkg_exclude, vec!["sys-kernel/*"]);

    // Explicit `--resume -D` keeps unlimited deep over a saved finite depth;
    // `--select: "n"` in Portage myopts maps to oneshot.
    let mut cli = parse_weave(&["--resume", "-D"]);
    let mut with_select = opts.clone();
    with_select.insert("--select".to_owned(), json!("n"));
    restore_myopts(&mut cli, &with_select);
    assert!(cli.request.deep && cli.request.deep_limit.is_none() && cli.request.oneshot);
}
