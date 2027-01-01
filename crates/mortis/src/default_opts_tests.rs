//! Unit tests for `default_opts` (`EMERGE_DEFAULT_OPTS` tokenization,
//! inheritance, CLI precedence, binpkg negation, verbosity, color, and replay).

use mortis_plan::DepcleanRequest;

use crate::args::{CommandKind, MergeBackend, NativePaths};

use super::*;

fn cfg_with(raw: &str) -> PortageConfig {
    let mut cfg = PortageConfig::default();
    cfg.vars
        .insert("EMERGE_DEFAULT_OPTS".into(), raw.to_owned());
    cfg
}

fn base_weave() -> WeaveArgs {
    WeaveArgs {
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
        tree: false,
        resume: false,
        skipfirst: false,
        backtrack: None,
    }
}

fn base_resolve() -> ResolveArgs {
    ResolveArgs {
        paths: NativePaths::default(),
        request: ResolveRequest::default(),
        explicit: ExplicitFlags::default(),
        json: false,
        verbosity: Verbosity::Normal,
        color: ColorChoice::Auto,
        no_hooks: false,
        tree: false,
        backtrack: None,
        dump_snapshot: None,
        raw_paths: false,
    }
}

fn base_prune() -> PruneArgs {
    PruneArgs {
        paths: NativePaths::default(),
        request: DepcleanRequest::default(),
        dry_run: false,
        keep_going: false,
        merge_backend: MergeBackend::Native,
        ask: false,
        output: Output::Human,
        verbosity: Verbosity::Normal,
        color: ColorChoice::Auto,
        explicit: ExplicitFlags::default(),
        no_hooks: false,
        dump_snapshot: None,
        raw_paths: false,
    }
}

fn base_deselect() -> DeselectArgs {
    DeselectArgs {
        paths: NativePaths::default(),
        targets: vec!["app-misc/ok".into()],
        dry_run: false,
        ask: false,
        json: false,
        verbosity: Verbosity::Normal,
        color: ColorChoice::Auto,
        explicit: ExplicitFlags::default(),
        no_hooks: false,
    }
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
    let w1 = replay_weave_defaults(&base_weave(), &cfg, false);
    assert_eq!(w1.exec.jobs, 4);
    assert_eq!(w1.exec.load_average, Some(28.0));
    assert!(w1.ask && w1.exec.keep_going && w1.tree);
    assert_eq!(w1.verbosity, Verbosity::Verbose);
    assert_eq!(w1.color, ColorChoice::Always);
    assert!(
        w1.request.binpkg.getbinpkg
            && w1.request.binpkg.usepkg
            && w1.request.graph.with_bdeps == Some(true)
    );

    // 2. Explicit CLI flags override EMERGE_DEFAULT_OPTS.
    let mut b2 = base_weave();
    b2.request.graph.with_bdeps = Some(false);
    b2.exec.jobs = 8;
    b2.exec.load_average = Some(12.0);
    b2.verbosity = Verbosity::Quiet;
    b2.color = ColorChoice::Never;
    b2.explicit = ExplicitFlags {
        jobs: true,
        load_average: true,
        ask: true,
        keep_going: true,
        with_bdeps: true,
        verbosity: true,
        color: true,
        tree: true,
        ..ExplicitFlags::default()
    };
    let w2 = replay_weave_defaults(&b2, &cfg, false);
    assert_eq!(w2.exec.jobs, 8);
    assert_eq!(w2.exec.load_average, Some(12.0));
    assert!(!w2.ask && !w2.exec.keep_going && !w2.tree);
    assert_eq!(w2.verbosity, Verbosity::Quiet);
    assert_eq!(w2.color, ColorChoice::Never);
    assert_eq!(w2.request.graph.with_bdeps, Some(false));

    // 3. Inherited --ask is suppressed on --dry-run and --json/--ndjson.
    for (dry, out) in [
        (true, Output::Human),
        (false, Output::Json),
        (false, Output::Ndjson),
    ] {
        let mut b3 = base_weave();
        b3.exec.dry_run = dry;
        b3.output = out;
        b3.explicit.dry_run = dry;
        let w3 = replay_weave_defaults(&b3, &cfg, false);
        assert!(!w3.ask, "dry={dry} out={out:?}");
        assert_eq!(w3.exec.jobs, 4);
    }

    // 4. --ignore-default-opts disables inheritance and falls back to smart auto jobs.
    let mut b4 = base_weave();
    b4.explicit.ignore_default_opts = true;
    let w4 = replay_weave_defaults(&b4, &cfg, false);
    assert_eq!(w4.exec.jobs, mortis_exec::auto_build_jobs());
    assert_eq!(w4.exec.load_average, None);
    assert!(!w4.ask && !w4.request.binpkg.getbinpkg && !w4.tree);
    assert_eq!(w4.verbosity, Verbosity::Normal);
    assert_eq!(w4.color, ColorChoice::Auto);
}

#[test]
fn binpkg_cli_negations_clear_inherited_g_k_and_big_g() {
    // Explicit `--usepkg=n` must clear inherited `-g`, `-K`, and `-G`.
    for default_opts in ["-g", "-K", "-G", "--getbinpkg", "--getbinpkgonly"] {
        let cfg = cfg_with(default_opts);
        let exp = ExplicitFlags {
            usepkg: true,
            ..ExplicitFlags::default()
        };
        let (req, _, _) = replay_solver_defaults(
            &ResolveRequest::default(),
            Verbosity::Normal,
            ColorChoice::Auto,
            &exp,
            &cfg,
        );
        assert!(
            !req.binpkg.usepkg && !req.binpkg.getbinpkg && !req.binpkg.usepkgonly,
            "opts={default_opts:?} -> {req:?}"
        );
    }

    // Explicit `--getbinpkg=n` must clear inherited `-G` / `--getbinpkgonly`,
    // while still allowing local `-k` or `-K` if also present in EMERGE_DEFAULT_OPTS.
    let exp_ng = ExplicitFlags {
        getbinpkg: true,
        ..ExplicitFlags::default()
    };
    let (req_g, _, _) = replay_solver_defaults(
        &ResolveRequest::default(),
        Verbosity::Normal,
        ColorChoice::Auto,
        &exp_ng,
        &cfg_with("-G"),
    );
    assert!(!req_g.binpkg.usepkg && !req_g.binpkg.getbinpkg && !req_g.binpkg.usepkgonly);

    let (req_kg, _, _) = replay_solver_defaults(
        &ResolveRequest::default(),
        Verbosity::Normal,
        ColorChoice::Auto,
        &exp_ng,
        &cfg_with("-k -G"),
    );
    assert!(req_kg.binpkg.usepkg && !req_kg.binpkg.getbinpkg && !req_kg.binpkg.usepkgonly);
}

#[test]
fn resolve_inherits_solver_only_and_handles_short_clusters() {
    let cfg = cfg_with(
        "-uDNj6 -l 10.5 --ask --binpkg-respect-use=y --rebuilt-binaries=n --binpkg-changed-deps=n -q --color n",
    );
    let (req, verb, color) = replay_solver_defaults(
        &ResolveRequest::default(),
        Verbosity::Normal,
        ColorChoice::Auto,
        &ExplicitFlags::default(),
        &cfg,
    );
    assert!(req.upgrade.update && req.upgrade.deep && req.upgrade.newuse);
    assert_eq!(req.binpkg.binpkg_respect_use, Some(true));
    assert_eq!(req.binpkg.rebuilt_binaries, Some(false));
    assert_eq!(req.binpkg.binpkg_changed_deps, Some(false));
    assert_eq!(verb, Verbosity::Quiet);
    assert_eq!(color, ColorChoice::Never);

    // Explicit CLI overrides EMERGE_DEFAULT_OPTS for --rebuilt-binaries & --binpkg-changed-deps.
    let base_ov = ResolveRequest {
        binpkg: mortis_plan::BinpkgPolicy {
            rebuilt_binaries: Some(true),
            binpkg_changed_deps: Some(true),
            ..Default::default()
        },
        ..Default::default()
    };
    let (req_ov, _, _) = replay_solver_defaults(
        &base_ov,
        Verbosity::Normal,
        ColorChoice::Auto,
        &ExplicitFlags {
            rebuilt_binaries: true,
            binpkg_changed_deps: true,
            ..Default::default()
        },
        &cfg,
    );
    assert_eq!(req_ov.binpkg.rebuilt_binaries, Some(true));
    assert_eq!(req_ov.binpkg.binpkg_changed_deps, Some(true));

    let w = replay_weave_defaults(&base_weave(), &cfg, false);
    assert_eq!(w.exec.jobs, 6);
    assert_eq!(w.exec.load_average, Some(10.5));
    assert!(w.ask);
    assert_eq!(w.verbosity, Verbosity::Quiet);
    assert_eq!(w.color, ColorChoice::Never);
}

#[test]
fn prune_and_deselect_inherit_defaults_preserving_none_and_suppressing_ask() {
    // Without `--with-bdeps` in EMERGE_DEFAULT_OPTS, `req.with_bdeps` stays `None`.
    let cfg = cfg_with("--jobs 4 --ask --verbose --keep-going=y --color=y");
    let p1 = replay_prune_defaults(&base_prune(), &cfg, false);
    assert_eq!(p1.request.with_bdeps, None);
    assert!(p1.request.dynamic_deps);
    assert!(p1.ask && p1.keep_going);
    assert_eq!(p1.verbosity, Verbosity::Verbose);
    assert_eq!(p1.color, ColorChoice::Always);

    // Explicit `--with-bdeps=n` & `--dynamic-deps=n` in EMERGE_DEFAULT_OPTS are inherited.
    let cfg_nb = cfg_with("--with-bdeps=n --dynamic-deps=n --ask");
    let mut b_dry = base_prune();
    b_dry.dry_run = true;
    let p_nb = replay_prune_defaults(&b_dry, &cfg_nb, false);
    assert_eq!(p_nb.request.with_bdeps, Some(false));
    assert!(!p_nb.request.dynamic_deps);
    assert!(!p_nb.ask, "dry_run must suppress inherited --ask");

    // Space-separated `--dynamic-deps n` is also inherited cleanly.
    let p_sp = replay_prune_defaults(&base_prune(), &cfg_with("--dynamic-deps n"), false);
    assert!(!p_sp.request.dynamic_deps);

    // Explicit CLI `--with-bdeps=y --dynamic-deps=y` override EMERGE_DEFAULT_OPTS.
    let mut b_ov = base_prune();
    b_ov.request.with_bdeps = Some(true);
    b_ov.request.dynamic_deps = true;
    b_ov.explicit = ExplicitFlags {
        with_bdeps: true,
        dynamic_deps: true,
        ask: true,
        ..ExplicitFlags::default()
    };
    let p_ov = replay_prune_defaults(&b_ov, &cfg_nb, false);
    assert_eq!(p_ov.request.with_bdeps, Some(true));
    assert!(p_ov.request.dynamic_deps);
    assert!(!p_ov.ask);

    // `apply_deselect_defaults` inherits ask/verbosity/color and suppresses ask under --dry-run/--json.
    let mut d_live = base_deselect();
    apply_deselect_defaults(&cfg, &mut d_live);
    assert!(d_live.ask);
    assert_eq!(d_live.verbosity, Verbosity::Verbose);
    assert_eq!(d_live.color, ColorChoice::Always);

    let mut d_json = base_deselect();
    d_json.json = true;
    apply_deselect_defaults(&cfg, &mut d_json);
    assert!(!d_json.ask);
    assert_eq!(d_json.verbosity, Verbosity::Verbose);

    let mut d_dry = base_deselect();
    d_dry.dry_run = true;
    apply_deselect_defaults(&cfg, &mut d_dry);
    assert!(!d_dry.ask);

    let mut d_ign = base_deselect();
    d_ign.explicit.ignore_default_opts = true;
    apply_deselect_defaults(&cfg, &mut d_ign);
    assert!(!d_ign.ask && d_ign.verbosity == Verbosity::Normal);
}

#[test]
fn solver_and_weave_inherit_dynamic_deps_with_true_default_and_cli_override() {
    // Without `--dynamic-deps` in EMERGE_DEFAULT_OPTS, solver/weave default to `true`.
    let (req_plain, _, _) = replay_solver_defaults(
        &ResolveRequest::default(),
        Verbosity::Normal,
        ColorChoice::Auto,
        &ExplicitFlags::default(),
        &cfg_with("--jobs 4 --verbose"),
    );
    assert!(req_plain.graph.dynamic_deps);
    let w_plain = replay_weave_defaults(&base_weave(), &cfg_with("--jobs 4 --verbose"), false);
    assert!(w_plain.request.graph.dynamic_deps);

    // `--dynamic-deps=n` and space-separated `--dynamic-deps n` override default `true` -> `false`.
    for raw in ["--dynamic-deps=n", "--dynamic-deps n"] {
        let cfg = cfg_with(raw);
        let (req_r, _, _) = replay_solver_defaults(
            &ResolveRequest::default(),
            Verbosity::Normal,
            ColorChoice::Auto,
            &ExplicitFlags::default(),
            &cfg,
        );
        assert!(!req_r.graph.dynamic_deps, "resolve should inherit {raw}");

        let w = replay_weave_defaults(&base_weave(), &cfg, false);
        assert!(!w.request.graph.dynamic_deps, "weave should inherit {raw}");

        // Explicit CLI `--dynamic-deps=y` overrides `EMERGE_DEFAULT_OPTS="--dynamic-deps=n"` back to `true`.
        let mut b_ov = base_weave();
        b_ov.request.graph.dynamic_deps = true;
        b_ov.explicit.dynamic_deps = true;
        let w_ov = replay_weave_defaults(&b_ov, &cfg, false);
        assert!(
            w_ov.request.graph.dynamic_deps,
            "CLI --dynamic-deps=y must override {raw}"
        );

        // `--ignore-default-opts` restores default `true`.
        let mut b_ign = base_weave();
        b_ign.explicit.ignore_default_opts = true;
        let w_ign = replay_weave_defaults(&b_ign, &cfg, false);
        assert!(
            w_ign.request.graph.dynamic_deps,
            "--ignore-default-opts must keep default true for {raw}"
        );
    }

    // Explicit CLI `--dynamic-deps=n` overrides default `true` AND `EMERGE_DEFAULT_OPTS="--dynamic-deps=y"`.
    for raw in ["--dynamic-deps=y", "--dynamic-deps y"] {
        let cfg = cfg_with(raw);
        let mut b_ov = base_weave();
        b_ov.request.graph.dynamic_deps = false;
        b_ov.explicit.dynamic_deps = true;
        let w_ov = replay_weave_defaults(&b_ov, &cfg, false);
        assert!(
            !w_ov.request.graph.dynamic_deps,
            "CLI --dynamic-deps=n must override {raw}"
        );
    }
}

#[test]
fn autounmask_inheritance_and_pristine_baseline_idempotent_replay() {
    let baseline = base_weave();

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

    // 2. Preflight downgraded to --pretend, then `pre-resolve` removed
    //    `--verbose` and `--autounmask-write=y` from make.conf and returned `changed: true`.
    let pass2 = replay_weave_defaults(&baseline, &cfg_with("--ask"), true);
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

#[test]
fn exclude_include_and_live_filters_inherit_with_portage_prepend_order() {
    let cfg = cfg_with(
        "--exclude 'dev-lang/rust sys-kernel/gentoo-sources' --exclude=app-misc/env1 \
         --usepkg-exclude sys-apps/a --usepkg-include 'dev-libs/b dev-libs/c' \
         --getbinpkg-exclude=net-misc/d --getbinpkg-include net-misc/e \
         --usepkg-exclude-live=y",
    );

    // 1. Weave prepends EMERGE_DEFAULT_OPTS filter atoms before CLI atoms so both apply.
    let mut b_weave = base_weave();
    b_weave.request.selection.exclude = vec!["app-misc/cli".into()];
    b_weave.request.selection.usepkg_exclude = vec!["sys-apps/cli".into()];
    let w1 = replay_weave_defaults(&b_weave, &cfg, false);
    assert_eq!(
        w1.request.selection.exclude,
        [
            "dev-lang/rust",
            "sys-kernel/gentoo-sources",
            "app-misc/env1",
            "app-misc/cli",
        ]
    );
    assert_eq!(
        w1.request.selection.usepkg_exclude,
        ["sys-apps/a", "sys-apps/cli"]
    );
    assert_eq!(
        w1.request.selection.usepkg_include,
        ["dev-libs/b", "dev-libs/c"]
    );
    assert_eq!(w1.request.selection.getbinpkg_exclude, ["net-misc/d"]);
    assert_eq!(w1.request.selection.getbinpkg_include, ["net-misc/e"]);
    assert_eq!(w1.request.selection.usepkg_exclude_live, Some(true));

    // Replaying against untouched pristine baseline stays idempotent (no duplicates).
    let w2 = replay_weave_defaults(&b_weave, &cfg, false);
    assert_eq!(w2.request.selection.exclude, w1.request.selection.exclude);

    // 2. Explicit CLI `--usepkg-exclude-live=n` wins over EMERGE_DEFAULT_OPTS.
    let mut b_live = base_weave();
    b_live.request.selection.usepkg_exclude_live = Some(false);
    b_live.explicit.usepkg_exclude_live = true;
    let w_live = replay_weave_defaults(&b_live, &cfg, false);
    assert_eq!(w_live.request.selection.usepkg_exclude_live, Some(false));

    // Bare and space-separated `--usepkg-exclude-live` forms in EMERGE_DEFAULT_OPTS.
    let (r_bare, _, _) = replay_solver_defaults(
        &ResolveRequest::default(),
        Verbosity::Normal,
        ColorChoice::Auto,
        &ExplicitFlags::default(),
        &cfg_with("--usepkg-exclude-live"),
    );
    assert_eq!(r_bare.selection.usepkg_exclude_live, Some(true));
    let (r_sp, _, _) = replay_solver_defaults(
        &ResolveRequest::default(),
        Verbosity::Normal,
        ColorChoice::Auto,
        &ExplicitFlags::default(),
        &cfg_with("--usepkg-exclude-live n"),
    );
    assert_eq!(r_sp.selection.usepkg_exclude_live, Some(false));

    // 3. `--ignore-default-opts` suppresses all inherited filter atoms and live toggle.
    let mut b_ign = b_weave.clone();
    b_ign.explicit.ignore_default_opts = true;
    let w_ign = replay_weave_defaults(&b_ign, &cfg, false);
    assert_eq!(w_ign.request.selection.exclude, ["app-misc/cli"]);
    assert_eq!(w_ign.request.selection.usepkg_exclude, ["sys-apps/cli"]);
    assert!(w_ign.request.selection.usepkg_include.is_empty());
    assert_eq!(w_ign.request.selection.usepkg_exclude_live, None);

    // 4. Prune inherits `--exclude` from EMERGE_DEFAULT_OPTS prepended before CLI `--exclude`.
    let mut b_prune = base_prune();
    b_prune.request.exclude = vec!["app-misc/cli-keep".into()];
    let p1 = replay_prune_defaults(&b_prune, &cfg, false);
    assert_eq!(
        p1.request.exclude,
        [
            "dev-lang/rust",
            "sys-kernel/gentoo-sources",
            "app-misc/env1",
            "app-misc/cli-keep",
        ]
    );
    let mut b_prune_ign = b_prune;
    b_prune_ign.explicit.ignore_default_opts = true;
    let p_ign = replay_prune_defaults(&b_prune_ign, &cfg, false);
    assert_eq!(p_ign.request.exclude, ["app-misc/cli-keep"]);
}

#[test]
fn tree_flag_inherits_from_default_opts_with_cli_precedence_and_replay() {
    for (raw, expected) in [
        ("-t", true),
        ("-uDNt", true),
        ("--tree", true),
        ("--tree=y", true),
        ("--tree y", true),
        ("--tree=n", false),
        ("--tree n", false),
        ("-t --tree=n", false),
        ("--tree=n -t", true),
    ] {
        let cfg = cfg_with(raw);
        let r = replay_resolve_defaults(&base_resolve(), &cfg);
        assert_eq!(r.tree, expected, "resolve {raw:?}");
        let w = replay_weave_defaults(&base_weave(), &cfg, false);
        assert_eq!(w.tree, expected, "weave {raw:?}");
    }

    // Explicit CLI `--tree=n` overrides `EMERGE_DEFAULT_OPTS="-t"`, and CLI `-t` overrides `--tree=n`.
    let mut r_cli_off = base_resolve();
    r_cli_off.explicit.tree = true;
    assert!(!replay_resolve_defaults(&r_cli_off, &cfg_with("-t")).tree);

    let mut r_cli_on = base_resolve();
    r_cli_on.tree = true;
    r_cli_on.explicit.tree = true;
    assert!(replay_resolve_defaults(&r_cli_on, &cfg_with("--tree=n")).tree);

    let mut w_cli_on = base_weave();
    w_cli_on.tree = true;
    w_cli_on.explicit.tree = true;
    assert!(replay_weave_defaults(&w_cli_on, &cfg_with("--tree=n"), false).tree);

    // `--ignore-default-opts` suppresses inherited `-t`/`--tree`.
    let mut r_ign = base_resolve();
    r_ign.explicit.ignore_default_opts = true;
    assert!(!replay_resolve_defaults(&r_ign, &cfg_with("-t")).tree);

    // Idempotent replay against untouched pristine baseline resets `tree` when removed from make.conf.
    let baseline = base_resolve();
    let pass1 = replay_resolve_defaults(&baseline, &cfg_with("--tree"));
    let pass2 = replay_resolve_defaults(&baseline, &cfg_with("--verbose"));
    assert!(pass1.tree && !pass2.tree);
}

#[test]
fn weave_jobs_precedence_and_clustered_short_j_in_default_opts() {
    let auto = mortis_exec::auto_build_jobs();
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);

    // 1. Neither CLI -j nor EMERGE_DEFAULT_OPTS --jobs -> smart auto default.
    let w_auto = replay_weave_defaults(&base_weave(), &cfg_with("--ask --verbose"), false);
    assert_eq!(w_auto.exec.jobs, auto);
    assert!(w_auto.ask && w_auto.verbosity == Verbosity::Verbose);

    // 2. EMERGE_DEFAULT_OPTS overrides auto (including explicit `--jobs=1`).
    assert_eq!(
        replay_weave_defaults(&base_weave(), &cfg_with("--jobs=1"), false)
            .exec
            .jobs,
        1
    );
    assert_eq!(
        replay_weave_defaults(&base_weave(), &cfg_with("-j3"), false)
            .exec
            .jobs,
        3
    );

    // 3. Explicit CLI `-j1` overrides both EMERGE_DEFAULT_OPTS and auto (with or without --ignore-default-opts).
    let mut b_j1 = base_weave();
    b_j1.exec.jobs = 1;
    b_j1.explicit.jobs = true;
    assert_eq!(
        replay_weave_defaults(&b_j1, &cfg_with("--jobs=4"), false)
            .exec
            .jobs,
        1
    );
    b_j1.explicit.ignore_default_opts = true;
    assert_eq!(
        replay_weave_defaults(&b_j1, &cfg_with("--jobs=4"), false)
            .exec
            .jobs,
        1
    );

    // 4. Clustered bare `-j` in EMERGE_DEFAULT_OPTS (`-ja`, `-jv`, `-ujv`) yields CPUs and preserves trailing flags.
    let w_ja = replay_weave_defaults(&base_weave(), &cfg_with("-ja"), false);
    assert_eq!(w_ja.exec.jobs, cpus);
    assert!(w_ja.ask);

    let w_jv = replay_weave_defaults(&base_weave(), &cfg_with("-jv"), false);
    assert_eq!(w_jv.exec.jobs, cpus);
    assert_eq!(w_jv.verbosity, Verbosity::Verbose);

    let w_ujv = replay_weave_defaults(&base_weave(), &cfg_with("-ujv"), false);
    assert_eq!(w_ujv.exec.jobs, cpus);
    assert!(w_ujv.request.upgrade.update && w_ujv.verbosity == Verbosity::Verbose);

    // 5. End-to-end CLI parse + EMERGE_DEFAULT_OPTS="-j4":
    //    bare clustered CLI `-ja @world` overrides EMERGE_DEFAULT_OPTS to CPUs and sets ask;
    //    CLI `-a @world` without `-j` keeps EMERGE_DEFAULT_OPTS `-j4`.
    let parse_weave = |argv: &[&str]| match crate::args::parse(argv.iter().map(Into::into)).unwrap()
    {
        crate::args::Command::Weave(w) => w,
        other => panic!("expected Weave, got {other:?}"),
    };
    let cli_ja = parse_weave(&["-ja", "@world"]);
    let w_cli_ja = replay_weave_defaults(&cli_ja, &cfg_with("-j4"), false);
    assert_eq!(w_cli_ja.exec.jobs, cpus);
    assert!(w_cli_ja.ask);

    let cli_a = parse_weave(&["-a", "@world"]);
    let w_cli_a = replay_weave_defaults(&cli_a, &cfg_with("-j4"), false);
    assert_eq!(w_cli_a.exec.jobs, 4);
    assert!(w_cli_a.ask);
}

#[test]
fn space_separated_negations_reinstall_changed_use_autounmask_and_pretend() {
    // 1. Space-separated `--usepkg n` / `--getbinpkg n` / `--usepkgonly n` / `--getbinpkgonly n`
    //    must disable (not invert to `true`).
    let (r_bin, _, _) = replay_solver_defaults(
        &ResolveRequest::default(),
        Verbosity::Normal,
        ColorChoice::Auto,
        &ExplicitFlags::default(),
        &cfg_with("-G --usepkg n --getbinpkg n --usepkgonly n --getbinpkgonly n"),
    );
    assert!(!r_bin.binpkg.usepkg && !r_bin.binpkg.getbinpkg && !r_bin.binpkg.usepkgonly);

    // 2. `=n` and space-separated `n` negate solver traversal flags.
    let (r_neg, _, _) = replay_solver_defaults(
        &ResolveRequest::default(),
        Verbosity::Normal,
        ColorChoice::Auto,
        &ExplicitFlags::default(),
        &cfg_with(
            "-uDNU1n --changed-slot --update=n --deep=n --newuse=n \
             --changed-use=n --oneshot=n --noreplace=n --changed-slot=n",
        ),
    );
    assert!(
        !r_neg.upgrade.update
            && !r_neg.upgrade.deep
            && !r_neg.upgrade.newuse
            && !r_neg.upgrade.changed_use
            && !r_neg.selection.oneshot
            && !r_neg.selection.noreplace
            && !r_neg.upgrade.changed_slot
    );

    // 3. `--reinstall=changed-use` (and space-separated) sets `changed_use = true`.
    for raw in ["--reinstall=changed-use", "--reinstall changed-use"] {
        let (r_re, _, _) = replay_solver_defaults(
            &ResolveRequest::default(),
            Verbosity::Normal,
            ColorChoice::Auto,
            &ExplicitFlags::default(),
            &cfg_with(raw),
        );
        assert!(
            r_re.upgrade.changed_use,
            "expected changed_use=true for {raw}"
        );
    }

    // 4. `--autounmask=n` disables inherited `--autounmask-write` regardless of order,
    //    while explicit CLI `--autounmask-write` still takes precedence.
    for raw in [
        "--autounmask-write=y --autounmask=n",
        "--autounmask=n --autounmask-write=y",
        "--autounmask n --autounmask-write",
    ] {
        let w = replay_weave_defaults(&base_weave(), &cfg_with(raw), false);
        assert!(
            !w.autounmask.write,
            "expected autounmask.write=false for {raw}"
        );
    }
    let mut cli_au = base_weave();
    cli_au.autounmask.write = true;
    cli_au.explicit.autounmask_write = true;
    assert!(
        replay_weave_defaults(&cli_au, &cfg_with("--autounmask=n"), false)
            .autounmask
            .write
    );

    // 5. `-p` / `--pretend` enables pretend and suppresses inherited `--ask`.
    for raw in ["-p --ask", "--pretend --ask", "--pretend=y --ask"] {
        let w = replay_weave_defaults(&base_weave(), &cfg_with(raw), false);
        assert!(w.pretend && !w.ask, "{raw}");
    }
}

#[test]
fn verbose_conflicts_and_backtrack_default_opts_inheritance_and_ignore() {
    for raw in [
        "--verbose-conflicts --backtrack=30",
        "--backtrack 30 --verbose-conflicts",
        "--backtrack=100 --verbose-conflicts --jobs 4",
    ] {
        let cfg = cfg_with(raw);
        let r = replay_resolve_defaults(&base_resolve(), &cfg);
        assert!(r.request.graph.verbose_conflicts, "resolve {raw:?}");
        assert_eq!(
            r.backtrack, None,
            "EMERGE_DEFAULT_OPTS must never set CLI backtrack: {raw:?}"
        );

        let w = replay_weave_defaults(&base_weave(), &cfg, false);
        assert!(w.request.graph.verbose_conflicts, "weave {raw:?}");
        assert_eq!(w.backtrack, None, "weave {raw:?}");

        let (f_req, _, _) = replay_solver_defaults(
            &ResolveRequest::default(),
            Verbosity::Normal,
            ColorChoice::Auto,
            &ExplicitFlags::default(),
            &cfg,
        );
        assert!(f_req.graph.verbose_conflicts, "fetch {raw:?}");

        // Non-solver commands cleanly ignore both flags in EMERGE_DEFAULT_OPTS.
        let p = replay_prune_defaults(&base_prune(), &cfg, false);
        assert!(p.request.dynamic_deps);

        // `--ignore-default-opts` suppresses inherited `--verbose-conflicts`.
        let mut r_ign = base_resolve();
        r_ign.explicit.ignore_default_opts = true;
        assert!(
            !replay_resolve_defaults(&r_ign, &cfg)
                .request
                .graph
                .verbose_conflicts
        );

        let mut w_ign = base_weave();
        w_ign.explicit.ignore_default_opts = true;
        assert!(
            !replay_weave_defaults(&w_ign, &cfg, false)
                .request
                .graph
                .verbose_conflicts
        );
    }

    // Explicit CLI `--backtrack=30` survives replay against EMERGE_DEFAULT_OPTS,
    // and idempotent replay clears inherited `verbose_conflicts` when removed.
    let mut b_cli = base_weave();
    b_cli.backtrack = Some(30);
    let pass1 = replay_weave_defaults(
        &b_cli,
        &cfg_with("--verbose-conflicts --backtrack=50"),
        false,
    );
    assert!(pass1.request.graph.verbose_conflicts && pass1.backtrack == Some(30));
    let pass2 = replay_weave_defaults(&b_cli, &cfg_with("--backtrack 50"), false);
    assert!(!pass2.request.graph.verbose_conflicts && pass2.backtrack == Some(30));
}

#[test]
fn d14_and_o17_default_opts_cover_solver_modes_and_deps_with_bdeps() {
    let cfg =
        cfg_with("--newrepo --changed-deps=y --complete-graph=y --selective=n --with-bdeps=y");

    let w = replay_weave_defaults(&base_weave(), &cfg, false);
    assert!(w.request.upgrade.newrepo);
    assert!(w.request.upgrade.changed_deps);
    assert_eq!(w.request.graph.complete_graph, Some(true));
    assert_eq!(w.request.selection.selective, Some(false));
    assert_eq!(w.request.graph.with_bdeps, Some(true));

    // Explicit CLI overrides take precedence over EMERGE_DEFAULT_OPTS.
    let mut w_cli = base_weave();
    w_cli.request.upgrade.changed_deps = false;
    w_cli.explicit.changed_deps = true;
    w_cli.request.graph.complete_graph = Some(false);
    w_cli.explicit.complete_graph = true;
    w_cli.request.selection.selective = Some(true);
    w_cli.explicit.selective = true;
    let w2 = replay_weave_defaults(&w_cli, &cfg, false);
    assert!(!w2.request.upgrade.changed_deps);
    assert_eq!(w2.request.graph.complete_graph, Some(false));
    assert_eq!(w2.request.selection.selective, Some(true));

    // O-17: `mortis deps` inherits `--with-bdeps=y` from EMERGE_DEFAULT_OPTS
    // unless explicitly overridden on the CLI.
    let mut with_bdeps = false;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    apply_deps_defaults(
        &cfg,
        &mut with_bdeps,
        &mut verbosity,
        &mut color,
        &ExplicitFlags::default(),
    );
    assert!(with_bdeps);

    let mut overridden = false;
    let explicit = ExplicitFlags {
        with_bdeps: true,
        ..ExplicitFlags::default()
    };
    apply_deps_defaults(&cfg, &mut overridden, &mut verbosity, &mut color, &explicit);
    assert!(!overridden);
}

#[test]
fn e2_13_make_conf_nocolor_disables_auto_color_unless_overridden() {
    let mut cfg = PortageConfig::default();
    cfg.vars.insert("NOCOLOR".into(), "true".into());

    let mut v = Verbosity::Normal;
    let mut c = ColorChoice::Auto;
    apply_display_defaults(&cfg, &mut v, &mut c, &ExplicitFlags::default());
    assert_eq!(c, ColorChoice::Never);

    // Explicit `--color=always` overrides make.conf NOCOLOR.
    let mut c_explicit = ColorChoice::Always;
    apply_display_defaults(
        &cfg,
        &mut v,
        &mut c_explicit,
        &ExplicitFlags {
            color: true,
            ..ExplicitFlags::default()
        },
    );
    assert_eq!(c_explicit, ColorChoice::Always);

    // `NOCOLOR=yes` also applies under `--ignore-default-opts` (not an EMERGE_DEFAULT_OPTS flag).
    cfg.vars.insert("NOCOLOR".into(), "yes".into());
    let mut c_ign = ColorChoice::Auto;
    apply_display_defaults(
        &cfg,
        &mut v,
        &mut c_ign,
        &ExplicitFlags {
            ignore_default_opts: true,
            ..ExplicitFlags::default()
        },
    );
    assert_eq!(c_ign, ColorChoice::Never);

    // `NOCOLOR=false` keeps ColorChoice::Auto.
    cfg.vars.insert("NOCOLOR".into(), "false".into());
    let mut c_false = ColorChoice::Auto;
    apply_display_defaults(&cfg, &mut v, &mut c_false, &ExplicitFlags::default());
    assert_eq!(c_false, ColorChoice::Auto);
}

#[test]
fn newrepo_default_is_a_switch_and_ignores_invalid_assignments() {
    for (opts, expected) in [
        ("--newrepo", true),
        ("--newrepo=y", false),
        ("--newrepo --newrepo=n", true),
    ] {
        let w = replay_weave_defaults(&base_weave(), &cfg_with(opts), false);
        assert_eq!(w.request.upgrade.newrepo, expected, "{opts}");
    }
}

#[test]
fn round2_autounmask_safety_guards_and_accept_opts_in_emerge_default_opts() {
    // 1. Gentoo recommended EMERGE_DEFAULT_OPTS safety guard bundle is preserved
    //    faithfully across both `weave` and `resolve` (never silently dropped!).
    let guards = cfg_with(
        "--autounmask-write=y --autounmask-keep-masks=y --autounmask-keep-keywords=y \
         --autounmask-use=n --autounmask-license=n --autounmask-backtrack=y \
         --autounmask-unrestricted-atoms=y --autounmask-only=y",
    );
    let w = replay_weave_defaults(&base_weave(), &guards, false);
    assert!(w.autounmask.write);
    assert!(w.autounmask.only);
    assert!(!w.autounmask.license);
    assert_eq!(w.request.autounmask.keep_masks, Some(true));
    assert_eq!(w.request.autounmask.keep_keywords, Some(true));
    assert_eq!(w.request.autounmask.allow_use, Some(false));
    assert_eq!(w.request.autounmask.allow_license, Some(false));
    assert_eq!(w.request.autounmask.backtrack, Some(true));
    assert_eq!(w.request.autounmask.unrestricted_atoms, Some(true));

    let r = replay_resolve_defaults(&base_resolve(), &guards);
    assert_eq!(r.request.autounmask.keep_masks, Some(true));
    assert_eq!(r.request.autounmask.keep_keywords, Some(true));
    assert_eq!(r.request.autounmask.allow_use, Some(false));
    assert_eq!(r.request.autounmask.allow_license, Some(false));
    assert_eq!(r.request.autounmask.backtrack, Some(true));
    assert_eq!(r.request.autounmask.unrestricted_atoms, Some(true));

    // 2. Explicit CLI overrides always win over EMERGE_DEFAULT_OPTS guards.
    let mut cli = base_weave();
    cli.request.autounmask.keep_masks = Some(false);
    cli.request.autounmask.keep_keywords = Some(false);
    cli.request.autounmask.allow_use = Some(true);
    cli.request.autounmask.unrestricted_atoms = Some(false);
    cli.autounmask.only = false;
    cli.explicit.autounmask_keep_masks = true;
    cli.explicit.autounmask_keep_keywords = true;
    cli.explicit.autounmask_use = true;
    cli.explicit.autounmask_unrestricted_atoms = true;
    cli.explicit.autounmask_only = true;
    let w_ov = replay_weave_defaults(&cli, &guards, false);
    assert_eq!(w_ov.request.autounmask.keep_masks, Some(false));
    assert_eq!(w_ov.request.autounmask.keep_keywords, Some(false));
    assert_eq!(w_ov.request.autounmask.allow_use, Some(true));
    assert_eq!(w_ov.request.autounmask.unrestricted_atoms, Some(false));
    assert!(!w_ov.autounmask.only);

    // 3. `--accept-properties -interactive` / `--accept-restrict -fetch` in
    //    `EMERGE_DEFAULT_OPTS` have no effect (matching Portage) and MUST NOT
    //    misparse `-interactive` as `-n`/`-t`/`-a`/`-v` short flags.
    let acc = replay_weave_defaults(
        &base_weave(),
        &cfg_with("--accept-properties -interactive --accept-restrict -fetch"),
        false,
    );
    assert!(
        !acc.request.selection.noreplace
            && !acc.tree
            && !acc.ask
            && acc.verbosity == Verbosity::Normal,
        "accept-* value leaked into short flags: {acc:?}"
    );
}

#[test]
fn emerge_default_opts_usepkg_n_preserves_explicit_cli_g_k_and_big_g() {
    let parse_weave = |argv: &[&str]| match crate::args::parse(argv.iter().map(Into::into)).unwrap()
    {
        crate::args::Command::Weave(w) => w,
        other => panic!("expected Weave, got {other:?}"),
    };
    let parse_resolve =
        |argv: &[&str]| match crate::args::parse(argv.iter().map(Into::into)).unwrap() {
            crate::args::Command::Resolve(r) => r,
            other => panic!("expected Resolve, got {other:?}"),
        };
    let cfg = cfg_with("--usepkg=n");

    // Explicit CLI -G, -g, and -K must survive EMERGE_DEFAULT_OPTS="--usepkg=n"
    // and maintain `getbinpkg || usepkgonly => usepkg`.
    for (flag, exp_use, exp_get, exp_only) in [
        ("-G", true, true, true),
        ("-g", true, true, false),
        ("-K", true, false, true),
    ] {
        let w = replay_weave_defaults(
            &parse_weave(&["weave", flag, "app-misc/hello"]),
            &cfg,
            false,
        );
        assert_eq!(
            (
                w.request.binpkg.usepkg,
                w.request.binpkg.getbinpkg,
                w.request.binpkg.usepkgonly
            ),
            (exp_use, exp_get, exp_only),
            "weave {flag} under EMERGE_DEFAULT_OPTS='--usepkg=n'"
        );
        let r = replay_resolve_defaults(&parse_resolve(&["resolve", flag, "app-misc/hello"]), &cfg);
        assert_eq!(
            (
                r.request.binpkg.usepkg,
                r.request.binpkg.getbinpkg,
                r.request.binpkg.usepkgonly
            ),
            (exp_use, exp_get, exp_only),
            "resolve {flag} under EMERGE_DEFAULT_OPTS='--usepkg=n'"
        );
    }

    // Explicit CLI `-G --usepkg=n` disables binpkgs (even with EMERGE_DEFAULT_OPTS="-G");
    // explicit CLI `--usepkg=n -G` re-enables `-G` (even with EMERGE_DEFAULT_OPTS="--usepkg=n").
    let cli_cancel = replay_weave_defaults(
        &parse_weave(&["weave", "-G", "--usepkg=n", "app-misc/hello"]),
        &cfg_with("-G"),
        false,
    );
    assert!(
        !cli_cancel.request.binpkg.usepkg
            && !cli_cancel.request.binpkg.getbinpkg
            && !cli_cancel.request.binpkg.usepkgonly
    );
    let cli_reenable = replay_weave_defaults(
        &parse_weave(&["weave", "--usepkg=n", "-G", "app-misc/hello"]),
        &cfg,
        false,
    );
    assert!(
        cli_reenable.request.binpkg.usepkg
            && cli_reenable.request.binpkg.getbinpkg
            && cli_reenable.request.binpkg.usepkgonly
    );

    // Without CLI binpkg flags, `EMERGE_DEFAULT_OPTS="-G --usepkg=n"` still clears all three.
    let env_cancel = replay_weave_defaults(&base_weave(), &cfg_with("-G --usepkg=n"), false);
    assert!(
        !env_cancel.request.binpkg.usepkg
            && !env_cancel.request.binpkg.getbinpkg
            && !env_cancel.request.binpkg.usepkgonly
    );
}

#[test]
fn cli_autounmask_n_suppresses_inherited_autounmask_write() {
    let parse_weave = |argv: &[&str]| match crate::args::parse(argv.iter().map(Into::into)).unwrap()
    {
        crate::args::Command::Weave(w) => w,
        other => panic!("expected Weave, got {other:?}"),
    };
    let w_n = replay_weave_defaults(
        &parse_weave(&["weave", "--autounmask=n", "app-misc/hello"]),
        &cfg_with("--autounmask-write=y"),
        false,
    );
    assert_eq!(w_n.request.autounmask.enabled, Some(false));
    assert!(!w_n.autounmask.write);

    // Explicit CLI `--autounmask-write=y` still takes precedence over `--autounmask=n` check.
    let w_both = replay_weave_defaults(
        &parse_weave(&[
            "weave",
            "--autounmask=n",
            "--autounmask-write=y",
            "app-misc/hello",
        ]),
        &cfg_with("--autounmask-write=y"),
        false,
    );
    assert!(w_both.autounmask.write);

    // Explicit CLI `--autounmask=y` overrides `EMERGE_DEFAULT_OPTS="--autounmask=n"`,
    // preserving inherited `--autounmask-write=y`.
    let w_y = replay_weave_defaults(
        &parse_weave(&["weave", "--autounmask=y", "app-misc/hello"]),
        &cfg_with("--autounmask=n --autounmask-write=y"),
        false,
    );
    assert_eq!(w_y.request.autounmask.enabled, Some(true));
    assert!(w_y.autounmask.write);
}

#[test]
fn unified_binpkg_state_handles_all_portage_negation_and_override_combinations() {
    let parse_weave = |argv: &[&str]| match crate::args::parse(argv.iter().map(Into::into)).unwrap()
    {
        crate::args::Command::Weave(w) => w,
        other => panic!("expected Weave, got {other:?}"),
    };
    let eval = |default_opts: &str, cli: &[&str]| {
        let mut argv = vec!["weave"];
        argv.extend_from_slice(cli);
        argv.push("app-misc/hello");
        let w = replay_weave_defaults(&parse_weave(&argv), &cfg_with(default_opts), false);
        (
            w.request.binpkg.usepkg,
            w.request.binpkg.getbinpkg,
            w.request.binpkg.usepkgonly,
            w.request.binpkg.no_getbinpkg,
        )
    };

    // Counterexamples from red-team audit (#141):
    // 1. EMERGE_DEFAULT_OPTS="-g --getbinpkgonly=n" / "-K --getbinpkgonly=n" keep -g / -K + usepkg.
    assert_eq!(
        eval("-g --getbinpkgonly=n", &[]),
        (true, true, false, false)
    );
    assert_eq!(
        eval("-K --getbinpkgonly=n", &[]),
        (true, false, true, false)
    );

    // 2. EMERGE_DEFAULT_OPTS="-g" + CLI --getbinpkg=n leaves usepkg=false (no silent -k leak!).
    assert_eq!(eval("-g", &["--getbinpkg=n"]), (false, false, false, true));

    // 3. EMERGE_DEFAULT_OPTS="-g" / "-K" + CLI --getbinpkgonly=n keeps -g / -K + usepkg.
    assert_eq!(
        eval("-g", &["--getbinpkgonly=n"]),
        (true, true, false, false)
    );
    assert_eq!(
        eval("-K", &["--getbinpkgonly=n"]),
        (true, false, true, false)
    );

    // 4. EMERGE_DEFAULT_OPTS self-canceling pairs leave usepkg=false (no orphan usepkg=true).
    assert_eq!(eval("-g --getbinpkg=n", &[]), (false, false, false, true));
    assert_eq!(eval("-K --usepkgonly=n", &[]), (false, false, false, false));
    assert_eq!(
        eval("-G --getbinpkgonly=n", &[]),
        (false, false, false, false)
    );

    // 5. EMERGE_DEFAULT_OPTS="--usepkg=n" + CLI -k / --usepkg=y / -g / -K / -G.
    assert_eq!(eval("--usepkg=n", &["-k"]), (true, false, false, false));
    assert_eq!(
        eval("--usepkg=n", &["--usepkg=y"]),
        (true, false, false, false)
    );
    assert_eq!(eval("--usepkg=n", &["-g"]), (true, true, false, false));
    assert_eq!(eval("--usepkg=n", &["-K"]), (true, false, true, false));
    assert_eq!(eval("--usepkg=n", &["-G"]), (true, true, true, false));

    // 6. CLI `-G --usepkg=n` cancels binpkgs; `--usepkg=n -G` re-enables -G.
    assert_eq!(
        eval("", &["-G", "--usepkg=n"]),
        (false, false, false, false)
    );
    assert_eq!(
        eval("-G", &["-G", "--usepkg=n"]),
        (false, false, false, false)
    );
    assert_eq!(
        eval("--usepkg=n", &["--usepkg=n", "-G"]),
        (true, true, true, false)
    );
}
