//! Unit tests for `default_opts` (`EMERGE_DEFAULT_OPTS` tokenization,
//! inheritance, CLI precedence, binpkg negation, verbosity, and color).

use super::*;

fn cfg_with(raw: &str) -> PortageConfig {
    let mut cfg = PortageConfig::default();
    cfg.vars
        .insert("EMERGE_DEFAULT_OPTS".into(), raw.to_owned());
    cfg
}

#[test]
fn shell_tokenizer_handles_quotes_and_escapes() {
    let toks = tokenize_default_opts(
        "--jobs 4 --load-average=28.0 --ask --exclude='dev-lang/rust' --msg \"a b\\\"c\" foo\\ bar",
    );
    assert_eq!(
        toks,
        [
            "--jobs",
            "4",
            "--load-average=28.0",
            "--ask",
            "--exclude=dev-lang/rust",
            "--msg",
            "a b\"c",
            "foo bar"
        ]
    );
}

#[test]
fn weave_inherits_make_conf_defaults_and_honors_cli_overrides() {
    let cfg = cfg_with(
        "--jobs 4 --load-average=28.0 --ask --verbose --backtrack 30 \
         --color=y --tree --autounmask=n --keep-going=y --with-bdeps=y -g",
    );
    // 1. Default weave inherits everything relevant (incl. --verbose & --color=y).
    let mut req = ResolveRequest::default();
    let mut exec = ExecOptions::default();
    let mut autounmask = AutounmaskOptions::default();
    let mut ask = false;
    let mut verb = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    apply_weave_defaults(
        &cfg,
        &mut req,
        &mut exec,
        &mut autounmask,
        false,
        &mut ask,
        &mut verb,
        &mut color,
        Output::Human,
        &ExplicitFlags::default(),
    );
    assert_eq!(exec.jobs, 4);
    assert_eq!(exec.load_average, Some(28.0));
    assert!(ask && exec.keep_going);
    assert_eq!(verb, Verbosity::Verbose);
    assert_eq!(color, ColorChoice::Always);
    assert!(req.getbinpkg && req.usepkg && req.with_bdeps == Some(true));

    // 2. Explicit CLI flags override EMERGE_DEFAULT_OPTS.
    let mut req2 = ResolveRequest {
        with_bdeps: Some(false),
        ..ResolveRequest::default()
    };
    let mut exec2 = ExecOptions {
        jobs: 8,
        load_average: Some(12.0),
        keep_going: false,
        ..ExecOptions::default()
    };
    let mut ask2 = false;
    let mut autounmask2 = AutounmaskOptions::default();
    let mut verb2 = Verbosity::Quiet;
    let mut color2 = ColorChoice::Never;
    let explicit = ExplicitFlags {
        jobs: true,
        load_average: true,
        ask: true,
        keep_going: true,
        with_bdeps: true,
        verbosity: true,
        color: true,
        ..ExplicitFlags::default()
    };
    apply_weave_defaults(
        &cfg,
        &mut req2,
        &mut exec2,
        &mut autounmask2,
        false,
        &mut ask2,
        &mut verb2,
        &mut color2,
        Output::Human,
        &explicit,
    );
    assert_eq!(exec2.jobs, 8);
    assert_eq!(exec2.load_average, Some(12.0));
    assert!(!ask2 && !exec2.keep_going);
    assert_eq!(verb2, Verbosity::Quiet);
    assert_eq!(color2, ColorChoice::Never);
    assert_eq!(req2.with_bdeps, Some(false));

    // 3. Inherited --ask is suppressed on --dry-run and --json/--ndjson.
    for (dry, out) in [
        (true, Output::Human),
        (false, Output::Json),
        (false, Output::Ndjson),
    ] {
        let mut req3 = ResolveRequest::default();
        let mut exec3 = ExecOptions {
            dry_run: dry,
            ..ExecOptions::default()
        };
        let mut ask3 = false;
        let mut autounmask3 = AutounmaskOptions::default();
        let mut verb3 = Verbosity::Normal;
        let mut color3 = ColorChoice::Auto;
        let exp3 = ExplicitFlags {
            dry_run: dry,
            ..ExplicitFlags::default()
        };
        apply_weave_defaults(
            &cfg,
            &mut req3,
            &mut exec3,
            &mut autounmask3,
            false,
            &mut ask3,
            &mut verb3,
            &mut color3,
            out,
            &exp3,
        );
        assert!(!ask3, "dry={dry} out={out:?}");
        assert_eq!(exec3.jobs, 4);
    }

    // 4. --ignore-default-opts disables inheritance completely.
    let mut req4 = ResolveRequest::default();
    let mut exec4 = ExecOptions::default();
    let mut autounmask4 = AutounmaskOptions::default();
    let mut ask4 = false;
    let mut verb4 = Verbosity::Normal;
    let mut color4 = ColorChoice::Auto;
    let exp4 = ExplicitFlags {
        ignore_default_opts: true,
        ..ExplicitFlags::default()
    };
    apply_weave_defaults(
        &cfg,
        &mut req4,
        &mut exec4,
        &mut autounmask4,
        false,
        &mut ask4,
        &mut verb4,
        &mut color4,
        Output::Human,
        &exp4,
    );
    assert_eq!(exec4.jobs, 1);
    assert_eq!(exec4.load_average, None);
    assert!(!ask4 && !req4.getbinpkg);
    assert_eq!(verb4, Verbosity::Normal);
    assert_eq!(color4, ColorChoice::Auto);
}

#[test]
fn binpkg_cli_negations_clear_inherited_g_k_and_big_g() {
    // Explicit `--usepkg=n` must clear inherited `-g`, `-K`, and `-G`.
    for default_opts in ["-g", "-K", "-G", "--getbinpkg", "--getbinpkgonly"] {
        let cfg = cfg_with(default_opts);
        let mut req = ResolveRequest::default();
        let mut verb = Verbosity::Normal;
        let mut color = ColorChoice::Auto;
        let exp = ExplicitFlags {
            usepkg: true,
            ..ExplicitFlags::default()
        };
        apply_solver_defaults(&cfg, &mut req, &mut verb, &mut color, &exp);
        assert!(
            !req.usepkg && !req.getbinpkg && !req.usepkgonly,
            "opts={default_opts:?} -> {req:?}"
        );
    }

    // Explicit `--getbinpkg=n` must clear inherited `-G` / `--getbinpkgonly`,
    // while still allowing local `-k` or `-K` if also present in EMERGE_DEFAULT_OPTS.
    let cfg_g = cfg_with("-G");
    let mut req_g = ResolveRequest::default();
    let mut verb = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let exp_ng = ExplicitFlags {
        getbinpkg: true,
        ..ExplicitFlags::default()
    };
    apply_solver_defaults(&cfg_g, &mut req_g, &mut verb, &mut color, &exp_ng);
    assert!(!req_g.usepkg && !req_g.getbinpkg && !req_g.usepkgonly);

    let cfg_kg = cfg_with("-k -G");
    let mut req_kg = ResolveRequest::default();
    apply_solver_defaults(&cfg_kg, &mut req_kg, &mut verb, &mut color, &exp_ng);
    assert!(req_kg.usepkg && !req_kg.getbinpkg && !req_kg.usepkgonly);
}

#[test]
fn resolve_inherits_solver_only_and_handles_short_clusters() {
    let cfg = cfg_with(
        "-uDNj6 -l 10.5 --ask --binpkg-respect-use=y --rebuilt-binaries=n --binpkg-changed-deps=n -q --color n",
    );
    let mut req = ResolveRequest::default();
    let mut verb = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    apply_solver_defaults(
        &cfg,
        &mut req,
        &mut verb,
        &mut color,
        &ExplicitFlags::default(),
    );
    assert!(req.update && req.deep && req.newuse);
    assert_eq!(req.binpkg_respect_use, Some(true));
    assert_eq!(req.rebuilt_binaries, Some(false));
    assert_eq!(req.binpkg_changed_deps, Some(false));
    assert_eq!(verb, Verbosity::Quiet);
    assert_eq!(color, ColorChoice::Never);

    // Explicit CLI overrides EMERGE_DEFAULT_OPTS for --rebuilt-binaries & --binpkg-changed-deps.
    let mut req_ov = ResolveRequest {
        rebuilt_binaries: Some(true),
        binpkg_changed_deps: Some(true),
        ..Default::default()
    };
    apply_solver_defaults(
        &cfg,
        &mut req_ov,
        &mut verb,
        &mut color,
        &ExplicitFlags {
            rebuilt_binaries: true,
            binpkg_changed_deps: true,
            ..Default::default()
        },
    );
    assert_eq!(req_ov.rebuilt_binaries, Some(true));
    assert_eq!(req_ov.binpkg_changed_deps, Some(true));

    let mut req_w = ResolveRequest::default();
    let mut exec_w = ExecOptions::default();
    let mut autounmask_w = AutounmaskOptions::default();
    let mut ask_w = false;
    let mut verb_w = Verbosity::Normal;
    let mut color_w = ColorChoice::Auto;
    apply_weave_defaults(
        &cfg,
        &mut req_w,
        &mut exec_w,
        &mut autounmask_w,
        false,
        &mut ask_w,
        &mut verb_w,
        &mut color_w,
        Output::Human,
        &ExplicitFlags::default(),
    );
    assert_eq!(exec_w.jobs, 6);
    assert_eq!(exec_w.load_average, Some(10.5));
    assert!(ask_w);
    assert_eq!(verb_w, Verbosity::Quiet);
    assert_eq!(color_w, ColorChoice::Never);
}

#[test]
fn prune_inherits_ask_with_bdeps_and_keep_going_preserving_none_default() {
    // Without `--with-bdeps` in EMERGE_DEFAULT_OPTS, `req.with_bdeps` stays `None`.
    let cfg = cfg_with("--jobs 4 --ask --verbose --keep-going=y --color=y");
    let mut req = DepcleanRequest::default();
    let mut keep_going = false;
    let mut ask = false;
    let mut verb = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    apply_prune_defaults(
        &cfg,
        &mut req,
        false,
        &mut keep_going,
        &mut ask,
        &mut verb,
        &mut color,
        Output::Human,
        &ExplicitFlags::default(),
    );
    assert_eq!(req.with_bdeps, None);
    assert!(req.dynamic_deps);
    assert!(ask && keep_going);
    assert_eq!(verb, Verbosity::Verbose);
    assert_eq!(color, ColorChoice::Always);

    // Explicit `--with-bdeps=n` & `--dynamic-deps=n` in EMERGE_DEFAULT_OPTS are inherited.
    let cfg_nb = cfg_with("--with-bdeps=n --dynamic-deps=n --ask");
    let mut req_nb = DepcleanRequest::default();
    let mut kg = false;
    let mut ask_nb = false;
    let mut verb_nb = Verbosity::Normal;
    let mut color_nb = ColorChoice::Auto;
    apply_prune_defaults(
        &cfg_nb,
        &mut req_nb,
        true,
        &mut kg,
        &mut ask_nb,
        &mut verb_nb,
        &mut color_nb,
        Output::Human,
        &ExplicitFlags::default(),
    );
    assert_eq!(req_nb.with_bdeps, Some(false));
    assert!(!req_nb.dynamic_deps);
    assert!(!ask_nb, "dry_run must suppress inherited --ask");

    // Space-separated `--dynamic-deps n` is also inherited cleanly.
    let cfg_sp = cfg_with("--dynamic-deps n");
    let mut req_sp = DepcleanRequest::default();
    apply_prune_defaults(
        &cfg_sp,
        &mut req_sp,
        false,
        &mut kg,
        &mut ask_nb,
        &mut verb_nb,
        &mut color_nb,
        Output::Human,
        &ExplicitFlags::default(),
    );
    assert!(!req_sp.dynamic_deps);

    // Explicit CLI `--with-bdeps=y --dynamic-deps=y` override EMERGE_DEFAULT_OPTS.
    let mut req_ov = DepcleanRequest {
        with_bdeps: Some(true),
        dynamic_deps: true,
        ..DepcleanRequest::default()
    };
    let exp = ExplicitFlags {
        with_bdeps: true,
        dynamic_deps: true,
        ask: true,
        ..ExplicitFlags::default()
    };
    apply_prune_defaults(
        &cfg_nb,
        &mut req_ov,
        false,
        &mut kg,
        &mut ask_nb,
        &mut verb_nb,
        &mut color_nb,
        Output::Human,
        &exp,
    );
    assert_eq!(req_ov.with_bdeps, Some(true));
    assert!(req_ov.dynamic_deps);
    assert!(!ask_nb);
}

#[test]
fn solver_and_weave_inherit_dynamic_deps_with_false_default_and_cli_override() {
    // Without `--dynamic-deps` in EMERGE_DEFAULT_OPTS, solver/weave stay `false`.
    let cfg_plain = cfg_with("--jobs 4 --verbose");
    let mut req_plain = ResolveRequest::default();
    let mut verb = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    apply_solver_defaults(
        &cfg_plain,
        &mut req_plain,
        &mut verb,
        &mut color,
        &ExplicitFlags::default(),
    );
    assert!(!req_plain.dynamic_deps);

    // `--dynamic-deps=y` and space-separated `--dynamic-deps y` are inherited by resolve & weave.
    for raw in ["--dynamic-deps=y", "--dynamic-deps y"] {
        let cfg = cfg_with(raw);
        let mut req_r = ResolveRequest::default();
        apply_solver_defaults(
            &cfg,
            &mut req_r,
            &mut verb,
            &mut color,
            &ExplicitFlags::default(),
        );
        assert!(req_r.dynamic_deps, "resolve should inherit {raw}");

        let mut req_w = ResolveRequest::default();
        let mut exec = ExecOptions::default();
        let mut autounmask = AutounmaskOptions::default();
        let mut ask = false;
        apply_weave_defaults(
            &cfg,
            &mut req_w,
            &mut exec,
            &mut autounmask,
            false,
            &mut ask,
            &mut verb,
            &mut color,
            Output::Human,
            &ExplicitFlags::default(),
        );
        assert!(req_w.dynamic_deps, "weave should inherit {raw}");

        // Explicit CLI `--dynamic-deps=n` overrides `EMERGE_DEFAULT_OPTS="--dynamic-deps=y"`.
        let mut req_ov = ResolveRequest {
            dynamic_deps: false,
            ..ResolveRequest::default()
        };
        let exp = ExplicitFlags {
            dynamic_deps: true,
            ..ExplicitFlags::default()
        };
        apply_weave_defaults(
            &cfg,
            &mut req_ov,
            &mut exec,
            &mut autounmask,
            false,
            &mut ask,
            &mut verb,
            &mut color,
            Output::Human,
            &exp,
        );
        assert!(!req_ov.dynamic_deps, "CLI override must win for {raw}");
    }
}

#[test]
fn autounmask_inheritance_and_pristine_baseline_idempotent_replay() {
    use crate::args::{CommandKind, MergeBackend, NativePaths};

    let baseline = WeaveArgs {
        invoked_as: CommandKind::Weave,
        paths: NativePaths::default(),
        request: ResolveRequest::default(),
        exec: ExecOptions::default(),
        pretend: false,
        merge_backend: MergeBackend::Native,
        ask: false,
        output: Output::Human,
        verbosity: Verbosity::Normal,
        color: ColorChoice::Auto,
        explicit: ExplicitFlags::default(),
        autounmask: AutounmaskOptions::default(),
        no_hooks: false,
        sync: false,
    };

    // 1. Initial make.conf sets --verbose --autounmask-write=y --autounmask-continue=y --autounmask-license=n --ask.
    let cfg_v1 = cfg_with(
        "--verbose --autounmask-write=y --autounmask-continue=y --autounmask-license=n --ask",
    );
    let pass1 = replay_weave_defaults(&baseline, &cfg_v1, false);
    assert_eq!(pass1.verbosity, Verbosity::Verbose);
    assert!(pass1.autounmask.write);
    assert_eq!(pass1.autounmask.continue_mode, AutounmaskContinue::Yes);
    assert!(!pass1.autounmask.license);
    assert!(pass1.ask);

    // 2. Suppose preflight downgraded to --pretend, and then `pre-resolve` removed
    //    `--verbose` and `--autounmask-write=y` from make.conf and returned `changed: true`.
    //    Replaying from pristine `baseline` MUST reset verbosity & autounmask.write cleanly
    //    while preserving the preflight `--pretend` downgrade (and keeping `ask == false`).
    let cfg_v2 = cfg_with("--ask");
    let pass2 = replay_weave_defaults(&baseline, &cfg_v2, true);
    assert_eq!(pass2.verbosity, Verbosity::Normal);
    assert!(!pass2.autounmask.write);
    assert_eq!(pass2.autounmask.continue_mode, AutounmaskContinue::Auto);
    assert!(pass2.autounmask.license);
    assert!(
        pass2.pretend,
        "preflight pretend downgrade must survive replay"
    );
    assert!(
        !pass2.ask,
        "pretend downgrade must keep inherited --ask off"
    );

    // 3. Explicit CLI autounmask flags override EMERGE_DEFAULT_OPTS.
    let mut cli_override = baseline;
    cli_override.autounmask.write = false;
    cli_override.autounmask.continue_mode = AutounmaskContinue::No;
    cli_override.autounmask.license = true;
    cli_override.explicit.autounmask_write = true;
    cli_override.explicit.autounmask_continue = true;
    cli_override.explicit.autounmask_license = true;
    let pass3 = replay_weave_defaults(&cli_override, &cfg_v1, false);
    assert!(!pass3.autounmask.write);
    assert_eq!(pass3.autounmask.continue_mode, AutounmaskContinue::No);
    assert!(pass3.autounmask.license);
}
