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
    for ephemeral in [
        "--ask",
        "--color",
        "--skipfirst",
        "--tree",
        "--pretend",
        "--resume",
        "--dry-run",
        "--verbose",
        "--verbose-conflicts",
        "--quiet",
    ] {
        assert!(is_ephemeral_myopt(ephemeral), "not ephemeral: {ephemeral}");
        assert!(!opts.contains_key(ephemeral), "leaked {ephemeral}");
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
    assert!(resumed.request.binpkg.usepkg);
    assert!(resumed.exec.keep_going);
    assert_eq!(resumed.request.selection.exclude, vec!["dev-libs/default"]);

    restore_myopts(&mut resumed, &myopts);
    // Saved myopts MUST win over EMERGE_DEFAULT_OPTS (both explicit false and lists).
    assert!(!resumed.request.binpkg.usepkg);
    assert!(!resumed.exec.keep_going);
    assert_eq!(resumed.request.selection.exclude, vec!["dev-libs/saved"]);
    assert_eq!(
        resumed.request.selection.usepkg_exclude,
        vec!["dev-libs/savedpkg"]
    );
    assert!(resumed.request.upgrade.update);
    assert!(resumed.request.selection.oneshot);
    assert!(resumed.exec.oneshot);
    assert!(resumed.request.upgrade.changed_use);
    assert!(resumed.request.upgrade.newrepo);
    assert!(resumed.request.upgrade.changed_deps);
    assert_eq!(resumed.request.graph.complete_graph, Some(true));
    assert_eq!(resumed.request.selection.selective, Some(false));
    assert_eq!(resumed.request.graph.with_bdeps, Some(true));
    assert!(!resumed.ask && !resumed.tree && !resumed.skipfirst);
    assert!(!resumed.request.graph.verbose_conflicts && resumed.backtrack.is_none());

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
    assert!(overridden.request.binpkg.usepkg);
    assert!(overridden.request.graph.dynamic_deps);
    assert_eq!(overridden.request.graph.with_bdeps, Some(false));
    assert_eq!(
        overridden.request.selection.exclude,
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
        assert!(is_managed_myopt_key(k), "unmanaged {k}");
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
    assert!(r.upgrade.deep && r.upgrade.deep_limit == Some(2));
    assert!(r.binpkg.no_getbinpkg && !r.binpkg.getbinpkg);
    assert_eq!(r.graph.with_bdeps_auto, Some(false));
    assert_eq!(r.upgrade.rebuild_if_new_slot, Some(false));
    assert_eq!(r.binpkg.binpkg_respect_user_patches, Some(false));
    assert!(r.upgrade.ignore_built_slot_operator_deps);
    assert_eq!(r.binpkg.rebuilt_binaries_timestamp, Some(42));
    assert_eq!(r.selection.buildpkg_exclude, vec!["sys-kernel/*"]);

    // Explicit `--resume -D` keeps unlimited deep over a saved finite depth;
    // `--select: "n"` in Portage myopts maps to oneshot.
    let mut cli = parse_weave(&["--resume", "-D"]);
    let mut with_select = opts.clone();
    with_select.insert("--select".to_owned(), json!("n"));
    restore_myopts(&mut cli, &with_select);
    assert!(
        cli.request.upgrade.deep
            && cli.request.upgrade.deep_limit.is_none()
            && cli.request.selection.oneshot
    );
}

#[test]
fn unified_flag_table_persisted_myopts_all_have_bindings_and_round_trip() {
    use crate::flag_spec::{MyoptFormat, persisted_myopt_specs};

    let mut count = 0usize;
    for (spec, fmt) in persisted_myopt_specs() {
        count += 1;
        assert!(
            spec.binding.is_some(),
            "persisted myopt --{} must have a declarative OptBinding",
            spec.long
        );
        let key = format!("--{}", spec.long);
        assert!(is_managed_myopt_key(&key), "{key} must be managed");
        assert!(!is_ephemeral_myopt(&key), "{key} must not be ephemeral");

        // Construct a canonical active CLI invocation for this flag and verify
        // myopts serialization + restore round-trip.
        let tok = match fmt {
            MyoptFormat::Bool | MyoptFormat::OptBoolPortage => format!("--{}", spec.long),
            MyoptFormat::OptYn | MyoptFormat::AlwaysYn => format!("--{}=n", spec.long),
            MyoptFormat::Deep => "--deep=3".to_owned(),
            MyoptFormat::OptU64 => format!("--{}=99", spec.long),
            MyoptFormat::AtomList => format!("--{}=dev-libs/demo", spec.long),
        };
        let parsed = parse_weave(&["weave", &tok, "@world"]);
        let saved = myopts_from_weave_args(&parsed.request, &parsed.exec, &parsed.explicit);
        assert!(
            saved.contains_key(&key),
            "expected {key} in saved myopts for {tok}: {saved:?}"
        );
        let mut restored = parse_weave(&["--resume"]);
        restore_myopts(&mut restored, &saved);
        assert_eq!(
            restored.request.selection, parsed.request.selection,
            "selection mismatch on {tok}"
        );
        assert_eq!(
            restored.request.upgrade, parsed.request.upgrade,
            "upgrade mismatch on {tok}"
        );
        assert_eq!(
            restored.request.binpkg, parsed.request.binpkg,
            "binpkg mismatch on {tok}"
        );
        assert_eq!(
            restored.request.graph, parsed.request.graph,
            "graph mismatch on {tok}"
        );
        assert_eq!(
            restored.exec.keep_going, parsed.exec.keep_going,
            "keep_going mismatch on {tok}"
        );
    }
    assert!(
        count >= 30,
        "expected full persisted myopts table, got {count}"
    );
}

#[test]
fn restore_myopts_usepkg_n_preserves_explicit_cli_g_k_and_big_g() {
    let saved_no_usepkg = BTreeMap::from([("--usepkg".to_owned(), json!("n"))]);
    for (flag, exp_use, exp_get, exp_only) in [
        ("-G", true, true, true),
        ("-g", true, true, false),
        ("-K", true, false, true),
    ] {
        let mut args = parse_weave(&["weave", "--resume", flag]);
        restore_myopts(&mut args, &saved_no_usepkg);
        assert_eq!(
            (
                args.request.binpkg.usepkg,
                args.request.binpkg.getbinpkg,
                args.request.binpkg.usepkgonly
            ),
            (exp_use, exp_get, exp_only),
            "--resume {flag} with saved --usepkg=n"
        );
        let reencoded = myopts_from_weave_args(&args.request, &args.exec, &args.explicit);
        assert_eq!(
            reencoded.get("--usepkg"),
            Some(&Value::Bool(true)),
            "--resume {flag} must persist --usepkg=true"
        );
    }

    // Without explicit CLI binpkg flags, saved `"--usepkg": "n"` still overrides `EMERGE_DEFAULT_OPTS="-G"`.
    let mut cfg = PortageConfig::default();
    cfg.vars
        .insert("EMERGE_DEFAULT_OPTS".to_owned(), "-G".to_owned());
    let mut plain = default_opts::replay_weave_defaults(&parse_weave(&["--resume"]), &cfg, false);
    restore_myopts(&mut plain, &saved_no_usepkg);
    assert!(
        !plain.request.binpkg.usepkg
            && !plain.request.binpkg.getbinpkg
            && !plain.request.binpkg.usepkgonly
    );

    // Red-team #141 round-trip counterexample: `mortis weave -g --getbinpkgonly=n pkg`
    // persists `{"--getbinpkg": true, "--getbinpkgonly": "n", "--usepkg": true}` and
    // `--resume` MUST preserve `getbinpkg = true, usepkg = true` (BTreeMap order safe!).
    let orig_g = parse_weave(&["weave", "-g", "--getbinpkgonly=n", "app-misc/pkg"]);
    let saved_g = myopts_from_weave_args(&orig_g.request, &orig_g.exec, &orig_g.explicit);
    assert_eq!(saved_g.get("--getbinpkg"), Some(&json!(true)));
    assert_eq!(saved_g.get("--getbinpkgonly"), Some(&json!("n")));
    assert_eq!(saved_g.get("--usepkg"), Some(&json!(true)));
    let mut resumed_g = parse_weave(&["--resume"]);
    restore_myopts(&mut resumed_g, &saved_g);
    assert_eq!(
        (
            resumed_g.request.binpkg.usepkg,
            resumed_g.request.binpkg.getbinpkg,
            resumed_g.request.binpkg.usepkgonly,
            resumed_g.request.binpkg.no_getbinpkg,
        ),
        (true, true, false, false),
        "resume round-trip dropped -g from `-g --getbinpkgonly=n`"
    );

    // Same for `-K --getbinpkgonly=n` round-trip.
    let orig_k = parse_weave(&["weave", "-K", "--getbinpkgonly=n", "app-misc/pkg"]);
    let saved_k = myopts_from_weave_args(&orig_k.request, &orig_k.exec, &orig_k.explicit);
    let mut resumed_k = parse_weave(&["--resume"]);
    restore_myopts(&mut resumed_k, &saved_k);
    assert_eq!(
        (
            resumed_k.request.binpkg.usepkg,
            resumed_k.request.binpkg.getbinpkg,
            resumed_k.request.binpkg.usepkgonly,
        ),
        (true, false, true)
    );

    // Saved `--getbinpkg=n` overrides `EMERGE_DEFAULT_OPTS="-g"` cleanly (no orphan `usepkg=true`).
    let mut cfg_g = PortageConfig::default();
    cfg_g
        .vars
        .insert("EMERGE_DEFAULT_OPTS".to_owned(), "-g".to_owned());
    let mut resumed_ng =
        default_opts::replay_weave_defaults(&parse_weave(&["--resume"]), &cfg_g, false);
    restore_myopts(
        &mut resumed_ng,
        &BTreeMap::from([("--getbinpkg".to_owned(), json!("n"))]),
    );
    assert_eq!(
        (
            resumed_ng.request.binpkg.usepkg,
            resumed_ng.request.binpkg.getbinpkg,
            resumed_ng.request.binpkg.usepkgonly,
            resumed_ng.request.binpkg.no_getbinpkg,
        ),
        (false, false, false, true)
    );

    // Saved `--getbinpkgonly=n` overrides `EMERGE_DEFAULT_OPTS="-G"` cleanly without orphan flags.
    let mut resumed_ngo =
        default_opts::replay_weave_defaults(&parse_weave(&["--resume"]), &cfg, false);
    restore_myopts(
        &mut resumed_ngo,
        &BTreeMap::from([("--getbinpkgonly".to_owned(), json!("n"))]),
    );
    assert_eq!(
        (
            resumed_ngo.request.binpkg.usepkg,
            resumed_ngo.request.binpkg.getbinpkg,
            resumed_ngo.request.binpkg.usepkgonly,
        ),
        (false, false, false)
    );

    // Explicit `--resume -k` / `--usepkg=y` overrides saved `"--usepkg": "n"`.
    for flag in ["-k", "--usepkg=y"] {
        let mut args = parse_weave(&["weave", "--resume", flag]);
        restore_myopts(&mut args, &saved_no_usepkg);
        assert!(
            args.request.binpkg.usepkg
                && !args.request.binpkg.getbinpkg
                && !args.request.binpkg.usepkgonly,
            "--resume {flag} with saved --usepkg=n"
        );
    }
}

#[test]
fn fallback_dep_walker_handles_slots_repos_version_ops_inactive_anyof_and_invalid_syntax() {
    let mut vdb_slot0 = mk_vdb("dev-libs/foo", "dev-libs/foo-2.0", &[], &[]);
    vdb_slot0.slot = "0/1".parse().unwrap();
    vdb_slot0.repo = "gentoo".to_owned();
    let data = SolverData {
        config: Default::default(),
        repos: Default::default(),
        vdb: mortis_store::vdb::VdbIndex::from_packages(vec![
            vdb_slot0,
            mk_vdb("dev-libs/alt", "dev-libs/alt-1.0", &[], &[]),
        ]),
        binpkgs: Default::default(),
    };
    let eval = UseEvaluator::new(&data.config);
    let skipped = HashSet::from([
        "dev-libs/foo-2.0-r1".to_owned(),
        "dev-libs/a-2.1.0".to_owned(),
    ]);
    let rem = HashSet::new();
    let empty_use = BTreeSet::new();

    // Matching subslot & repo satisfied by VDB -> not broken.
    assert!(!dep_string_broken_by_skipped(
        "dev-libs/foo:0/1=::gentoo",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    // Mismatched subslot (`:0/2=`) or repo (`::overlay`) not satisfied by VDB -> broken by skipped foo.
    assert!(dep_string_broken_by_skipped(
        "dev-libs/foo:0/2=",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    assert!(dep_string_broken_by_skipped(
        "dev-libs/foo::overlay",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    // Version operators (`=*`, `~`, `>`, `<=`) and blockers (`!`).
    assert!(dep_string_broken_by_skipped(
        "=dev-libs/a-2.1*",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    assert!(dep_string_broken_by_skipped(
        "~dev-libs/a-2.1.0",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    assert!(!dep_string_broken_by_skipped(
        "!dev-libs/a",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    // Inactive UseCond inside `|| (...)` must NOT falsely satisfy the disjunction.
    assert!(dep_string_broken_by_skipped(
        "|| ( dev-libs/a inactive? ( dev-libs/alt ) )",
        &empty_use,
        &skipped,
        &rem,
        &data,
        &eval,
    ));
    // Unparseable dep syntax degrades gracefully to `false` without panicking.
    for malformed in [
        "foo? ( dev-libs/a",
        "invalid-atom-without-slash",
        "dev-libs/a[",
    ] {
        assert!(
            !dep_string_broken_by_skipped(malformed, &empty_use, &skipped, &rem, &data, &eval),
            "malformed dep should degrade safely: {malformed:?}"
        );
    }
}
