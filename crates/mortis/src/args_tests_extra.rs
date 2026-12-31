//! Unit tests for `mortis deps`, `mortis why -a`/`--all`, `-t`/`--tree[=y|n]`,
//! and `--resume`/`--skipfirst` CLI parsing and help metadata.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::args::{Command, CommandKind, Output, Verbosity, parse};
use crate::flag_spec::{HelpTopic, render_help};
use crate::output::ColorChoice;

fn parse_tokens(tokens: &[&str]) -> Result<Command, String> {
    parse(tokens.iter().map(OsString::from)).map_err(|e| e.to_string())
}

fn parse_line(line: &str) -> Result<Command, String> {
    parse(line.split_whitespace().map(OsString::from)).map_err(|e| e.to_string())
}

#[test]
fn deps_subcommand_parses_options_and_validates_depth() {
    let Command::Deps(d0) = parse_line("deps ripgrep").unwrap() else {
        panic!("expected Deps");
    };
    assert_eq!(d0.target, "ripgrep");
    assert_eq!(d0.max_depth, None);
    assert!(!d0.with_bdeps && !d0.json && !d0.explicit.with_bdeps);
    assert_eq!(d0.verbosity, Verbosity::Normal);
    assert_eq!(d0.color, ColorChoice::Auto);

    let Command::Deps(d1) = parse_line(
        "deps -d 2 --with-bdeps --json -v --color=n --root /mnt --config-root /cr \
         --repo-override gentoo=/g --repo-override ov=/o --ignore-default-opts sys-apps/ripgrep",
    )
    .unwrap() else {
        panic!("expected Deps");
    };
    assert_eq!(d1.target, "sys-apps/ripgrep");
    assert_eq!(d1.max_depth, Some(2));
    assert!(d1.with_bdeps && d1.explicit.with_bdeps && d1.json && d1.explicit.ignore_default_opts);
    assert_eq!(d1.verbosity, Verbosity::Verbose);
    assert_eq!(d1.color, ColorChoice::Never);
    assert_eq!(d1.paths.root.as_deref(), Some("/mnt".as_ref()));
    assert_eq!(d1.paths.config_root.as_deref(), Some("/cr".as_ref()));
    assert_eq!(
        d1.paths.repo_overrides,
        [
            ("gentoo".into(), PathBuf::from("/g")),
            ("ov".into(), PathBuf::from("/o")),
        ]
    );

    // Depth 0 and attached forms plus explicit `--with-bdeps=y|n`.
    for (line, depth, bdeps) in [
        ("deps -d 0 pkg", Some(0), false),
        ("deps -d0 pkg", Some(0), false),
        ("deps --depth=0 pkg", Some(0), false),
        ("deps --depth 5 --with-bdeps=y pkg", Some(5), true),
        ("deps --with-bdeps=n pkg", None, false),
    ] {
        let Command::Deps(d) = parse_line(line).unwrap() else {
            panic!("expected Deps for {line:?}");
        };
        assert_eq!(d.max_depth, depth, "{line:?}");
        assert_eq!(d.with_bdeps, bdeps, "{line:?}");
        assert_eq!(d.target, "pkg", "{line:?}");
    }

    assert_eq!(
        parse_line("deps -h").unwrap(),
        Command::Help(Some(HelpTopic::Deps), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("deps --help --color=never").unwrap(),
        Command::Help(Some(HelpTopic::Deps), ColorChoice::Never)
    );
    assert_eq!(parse_line("deps -V").unwrap(), Command::Version);

    for (argv, needle) in [
        (vec!["deps"], "missing package target"),
        (vec!["deps", "-d", "2"], "missing package target"),
        (vec!["deps", ""], "missing package target"),
        (vec!["deps", "a", "b"], "unexpected"),
        (vec!["deps", "-d", "-1", "pkg"], "non-negative integer"),
        (vec!["deps", "--depth=-2", "pkg"], "non-negative integer"),
        (
            vec!["deps", "--depth", "abc", "pkg"],
            "non-negative integer",
        ),
        (vec!["deps", "--depth=", "pkg"], "non-negative integer"),
        (vec!["deps", "--with-bdeps=maybe", "pkg"], "expected y or n"),
        (vec!["deps", "-C", "pkg"], "intentionally omitted"),
    ] {
        let err = parse_tokens(&argv).unwrap_err();
        assert!(err.contains(needle), "{argv:?}: {err}");
    }
}

#[test]
fn why_all_flag_and_repo_override_parse_cleanly() {
    let Command::Why(w0) = parse_line("why pcre2").unwrap() else {
        panic!("expected Why");
    };
    assert!(!w0.all_packages && w0.paths.repo_overrides.is_empty());

    let Command::Why(w1) = parse_line("why -a pcre2").unwrap() else {
        panic!("expected Why");
    };
    assert!(w1.all_packages && w1.target == "pcre2");

    let Command::Why(w2) = parse_line(
        "why --all -v --json --repo-override gentoo=/g --repo-override local=/l dev-libs/pcre2",
    )
    .unwrap() else {
        panic!("expected Why");
    };
    assert!(w2.all_packages && w2.json && w2.verbosity == Verbosity::Verbose);
    assert_eq!(w2.target, "dev-libs/pcre2");
    assert_eq!(
        w2.paths.repo_overrides,
        [
            ("gentoo".into(), PathBuf::from("/g")),
            ("local".into(), PathBuf::from("/l")),
        ]
    );

    assert!(
        parse_line("why -a")
            .unwrap_err()
            .contains("missing package target")
    );
    assert!(
        parse_line("why --repo-override badspec pcre2")
            .unwrap_err()
            .contains("<name>=<path>")
    );
}

#[test]
fn tree_flag_parses_across_resolve_weave_upgrade_and_top_level() {
    for (line, expected_tree) in [
        ("resolve -t @world", true),
        ("resolve --tree @world", true),
        ("resolve --tree=y @world", true),
        ("resolve --tree=n @world", false),
    ] {
        let Command::Resolve(r) = parse_line(line).unwrap() else {
            panic!("expected Resolve for {line:?}");
        };
        assert_eq!(r.tree, expected_tree, "{line:?}");
        assert!(r.explicit.tree, "{line:?}");
    }

    for (line, expected_tree, expected_kind) in [
        ("weave -t @world", true, CommandKind::Weave),
        ("weave --tree @world", true, CommandKind::Weave),
        ("weave --tree=y @world", true, CommandKind::Weave),
        ("weave --tree=n @world", false, CommandKind::Weave),
        ("weave --dry-run -uDNt -- @world", true, CommandKind::Weave),
        ("upgrade -t", true, CommandKind::Upgrade),
        ("upgrade --tree=n", false, CommandKind::Upgrade),
        ("-pvuDNt @world", true, CommandKind::Weave),
        ("--tree @world", true, CommandKind::Weave),
        ("--tree=n @world", false, CommandKind::Weave),
    ] {
        let Command::Weave(w) = parse_line(line).unwrap() else {
            panic!("expected Weave for {line:?}");
        };
        assert_eq!(w.tree, expected_tree, "{line:?}");
        assert!(w.explicit.tree, "{line:?}");
        assert_eq!(w.invoked_as, expected_kind, "{line:?}");
    }

    // Default without -t/--tree keeps `tree == false` and `explicit.tree == false`.
    let Command::Resolve(r_def) = parse_line("resolve @world").unwrap() else {
        panic!("expected Resolve");
    };
    assert!(!r_def.tree && !r_def.explicit.tree);

    let Command::Weave(w_def) = parse_line("upgrade").unwrap() else {
        panic!("expected Weave");
    };
    assert!(!w_def.tree && !w_def.explicit.tree);

    // Rejected on fetch/prune and invalid values error cleanly.
    for bad in [
        "fetch -t @world",
        "fetch --tree @world",
        "prune -t",
        "resolve --tree=maybe @world",
        "weave --tree=maybe @world",
    ] {
        assert!(parse_line(bad).is_err(), "{bad:?} should fail");
    }
}

#[test]
fn resume_and_skipfirst_parse_and_validate_combinations() {
    for (line, kind, skip) in [
        ("--resume", CommandKind::Weave, false),
        ("--resume --skipfirst", CommandKind::Weave, true),
        ("weave --resume", CommandKind::Weave, false),
        ("weave --resume --skipfirst", CommandKind::Weave, true),
        ("upgrade --resume", CommandKind::Upgrade, false),
        ("upgrade --resume --skipfirst", CommandKind::Upgrade, true),
    ] {
        let Command::Weave(w) = parse_line(line).unwrap() else {
            panic!("expected Weave for {line:?}");
        };
        assert!(w.resume, "{line:?}");
        assert_eq!(w.skipfirst, skip, "{line:?}");
        assert_eq!(w.invoked_as, kind, "{line:?}");
        assert!(
            w.request.targets.is_empty(),
            "must not inject targets: {line:?}"
        );
    }

    // Modifiers (`-p`, `-a`, `-t`, `--json`, `-j`) compose cleanly with `--resume`.
    let Command::Weave(wp) = parse_line("--resume -pa -t --json -j4").unwrap() else {
        panic!("expected Weave");
    };
    assert!(wp.resume && wp.pretend && !wp.ask && wp.tree && wp.output == Output::Json);
    assert_eq!(wp.exec.jobs, 4);

    // `--config-root /tmp/--resume` must NOT falsely enable resume mode.
    let Command::Weave(wc) = parse_line("--config-root /tmp/--resume -pv @world").unwrap() else {
        panic!("expected Weave");
    };
    assert!(!wc.resume && wc.pretend && wc.request.targets == ["@world"]);

    // Validation errors.
    for (line, needle) in [
        ("--skipfirst", "--skipfirst requires --resume"),
        ("weave --skipfirst", "--skipfirst requires --resume"),
        ("weave --skipfirst @world", "--skipfirst requires --resume"),
        ("upgrade --skipfirst", "--skipfirst requires --resume"),
        (
            "--resume @world",
            "--resume does not accept package targets",
        ),
        (
            "weave --resume app-misc/foo",
            "--resume does not accept package targets",
        ),
        (
            "upgrade --resume @world",
            "--resume does not accept package targets",
        ),
        (
            "weave --resume -- @world",
            "--resume does not accept package targets",
        ),
        (
            "upgrade --sync --resume",
            "--sync cannot be combined with --resume",
        ),
        ("--resume -a --json", "--ask cannot be combined"),
    ] {
        let err = parse_line(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }

    // Rejected on non-exec commands and never routed to standalone `--sync`.
    for bad in [
        "resolve --resume @world",
        "resolve --skipfirst @world",
        "fetch --resume @world",
        "--sync --resume",
        "--sync --skipfirst",
        "--sync -t",
        "--sync --tree",
    ] {
        assert!(parse_line(bad).is_err(), "{bad:?} should fail");
    }
}

#[test]
fn help_rendering_includes_deps_why_all_tree_and_resume() {
    let top = render_help(None);
    assert!(top.contains("deps"), "{top}");
    assert!(top.contains("--resume [--skipfirst]"), "{top}");

    let deps_h = render_help(Some(HelpTopic::Deps));
    assert!(
        deps_h.contains("Usage: mortis deps [OPTIONS] <pkg>"),
        "{deps_h}"
    );
    assert!(deps_h.contains("-d, --depth <N>"), "{deps_h}");
    assert!(deps_h.contains("--with-bdeps[=y|n]"), "{deps_h}");
    assert!(deps_h.contains("--repo-override"), "{deps_h}");

    let why_h = render_help(Some(HelpTopic::Why));
    assert!(why_h.contains("-a, --all"), "{why_h}");
    assert!(why_h.contains("--repo-override"), "{why_h}");

    let res_h = render_help(Some(HelpTopic::Resolve));
    assert!(res_h.contains("-t, --tree[=y|n]"), "{res_h}");
    assert!(!res_h.contains("--resume"), "{res_h}");
    assert!(!res_h.contains("--skipfirst"), "{res_h}");

    for topic in [HelpTopic::Weave, HelpTopic::Upgrade] {
        let h = render_help(Some(topic));
        assert!(h.contains("-t, --tree[=y|n]"), "{h}");
        assert!(h.contains("--resume"), "{h}");
        assert!(h.contains("--skipfirst"), "{h}");
    }
}

#[test]
fn top_level_version_and_color_combinations_route_cleanly() {
    for line in [
        "--version",
        "-V",
        "--color=never --version",
        "--version --color=never",
        "--version --color=n",
        "--color always --version",
        "-V --color=never",
        "--color=y -V",
    ] {
        assert_eq!(parse_line(line).unwrap(), Command::Version, "{line:?}");
    }

    assert_eq!(
        parse_line("--color=never --help").unwrap(),
        Command::Help(None, ColorChoice::Never)
    );
    assert_eq!(
        parse_line("--help --color always").unwrap(),
        Command::Help(None, ColorChoice::Always)
    );

    for (line, needle) in [
        ("--color=bogus --version", "invalid value for --color"),
        ("--version --color=bogus", "invalid value for --color"),
        ("-V --color bogus", "invalid value for --color"),
        ("--version --color", "missing argument for option '--color'"),
        ("--help --color=bogus", "invalid value for --color"),
    ] {
        let err = parse_line(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
}

#[test]
fn clustered_short_j_splits_bare_flags_and_preserves_values_and_double_dash() {
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);

    let Command::Weave(w_jp) = parse_line("-jp @world").unwrap() else {
        panic!("expected Weave");
    };
    assert_eq!(w_jp.exec.jobs, cpus);
    assert!(w_jp.explicit.jobs && w_jp.pretend && w_jp.request.targets == ["@world"]);

    let Command::Weave(w_jaudn) = parse_line("-jauDN @world").unwrap() else {
        panic!("expected Weave");
    };
    assert_eq!(w_jaudn.exec.jobs, cpus);
    assert!(
        w_jaudn.explicit.jobs
            && w_jaudn.ask
            && w_jaudn.request.upgrade.update
            && w_jaudn.request.upgrade.deep
            && w_jaudn.request.upgrade.newuse
    );

    let Command::Weave(w_udnjp) = parse_line("-uDNjp @world").unwrap() else {
        panic!("expected Weave");
    };
    assert_eq!(w_udnjp.exec.jobs, cpus);
    assert!(
        w_udnjp.explicit.jobs
            && w_udnjp.pretend
            && w_udnjp.request.upgrade.update
            && w_udnjp.request.upgrade.deep
            && w_udnjp.request.upgrade.newuse
    );

    let Command::Sync(s_jp) = parse_line("sync -jp").unwrap() else {
        panic!("expected Sync");
    };
    assert_eq!(s_jp.jobs, cpus);
    assert!(s_jp.explicit.jobs && s_jp.dry_run);

    let Command::Fetch(f_jp) = parse_line("fetch -jp @world").unwrap() else {
        panic!("expected Fetch");
    };
    assert_eq!(f_jp.jobs, cpus);
    assert!(f_jp.dry_run);

    // Value-taking short flags (`-r`, `-U`) MUST NOT be split at `j`.
    let Command::Search(sr) = parse_line("search -rjoe foo").unwrap() else {
        panic!("expected Search");
    };
    assert_eq!(sr.repo.as_deref(), Some("joe"));
    assert_eq!(sr.queries, ["foo"]);

    let Command::Search(su) = parse_line("search -Ujit foo").unwrap() else {
        panic!("expected Search");
    };
    assert_eq!(su.use_flag.as_deref(), Some("jit"));
    assert_eq!(su.queries, ["foo"]);

    // Numeric `-j` forms and strict error diagnostics stay intact.
    let Command::Weave(w_j4) = parse_line("weave -j4 @world").unwrap() else {
        panic!("expected Weave");
    };
    assert_eq!(w_j4.exec.jobs, 4);
    assert!(w_j4.explicit.jobs);
    assert!(
        parse_line("weave -j0 @world")
            .unwrap_err()
            .contains("--jobs must be at least 1")
    );
    assert!(parse_line("weave -j4p @world").is_err());

    // `--` stops both `-j` normalization and option parsing, and `__complete` receives raw tokens untouched.
    let Command::Weave(w_dd) = parse_line("-- -jp").unwrap() else {
        panic!("expected Weave");
    };
    assert_eq!(w_dd.request.targets, ["-jp"]);
    assert!(!w_dd.pretend && !w_dd.explicit.jobs);
    let Command::Search(s_dd) = parse_line("search -- -jp").unwrap() else {
        panic!("expected Search");
    };
    assert_eq!(s_dd.queries, ["-jp"]);

    let Command::Complete { words, .. } = parse_line("__complete fish mortis -jp").unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!(words, ["mortis", "-jp"]);

    // Help text documents smart auto build-jobs default.
    assert!(
        render_help(Some(HelpTopic::Weave))
            .contains("[bare: CPUs; default: EMERGE_DEFAULT_OPTS or auto (1..8 by CPU/RAM)]")
    );
}

#[test]
fn o10_native_fetch_accepts_fetch_and_meta_flags_after_solver_flags() {
    use crate::args::PlanInput;

    let Command::Fetch(f1) =
        parse_line("fetch -uDN @world --per-host 2 --distdir /tmp/d --pkgdir /tmp/p --emit-plan")
            .unwrap()
    else {
        panic!("expected Fetch");
    };
    let PlanInput::Native { request: req1, .. } = &f1.plan else {
        panic!("expected PlanInput::Native");
    };
    assert!(req1.upgrade.update && req1.upgrade.deep && req1.upgrade.newuse);
    assert_eq!(req1.targets, ["@world"]);
    assert_eq!(f1.per_host, 2);
    assert_eq!(f1.distdir, Some(PathBuf::from("/tmp/d")));
    assert_eq!(f1.pkgdir, Some(PathBuf::from("/tmp/p")));
    assert!(f1.emit_plan);

    let Command::Fetch(f2) = parse_line("-fuDN @world --per-host 3 --emit-plan").unwrap() else {
        panic!("expected Fetch");
    };
    let PlanInput::Native { request: req2, .. } = &f2.plan else {
        panic!("expected PlanInput::Native");
    };
    assert_eq!(f2.per_host, 3);
    assert!(f2.emit_plan);
    assert_eq!(req2.targets, ["@world"]);

    assert!(matches!(
        parse_line("fetch -uDN --help").unwrap(),
        Command::Help(Some(HelpTopic::Fetch), _)
    ));
    assert!(matches!(
        parse_line("-fuDN -h").unwrap(),
        Command::Help(Some(HelpTopic::Fetch), _)
    ));
    assert!(matches!(
        parse_line("fetch -uDN --version").unwrap(),
        Command::Version
    ));
    assert!(matches!(parse_line("-fuDN -V").unwrap(), Command::Version));
}

#[test]
fn o12_flag_token_scanner_handles_optional_choice_lookahead_without_eating_targets() {
    use crate::args::prune::{FlagTokenScanner, ScannedToken};

    let collect_positionals = |argv: &[&str]| -> Vec<String> {
        let mut scanner = FlagTokenScanner::default();
        argv.iter()
            .filter(|&&tok| scanner.classify(Some(tok)) == ScannedToken::Positional)
            .map(|&tok| tok.to_owned())
            .collect()
    };

    assert_eq!(
        collect_positionals(&["--ask", "y", "app-misc/hello"]),
        ["app-misc/hello"]
    );
    assert_eq!(
        collect_positionals(&["--ask", "n", "--keep-going", "y", "app-misc/hello"]),
        ["app-misc/hello"]
    );
    assert_eq!(
        collect_positionals(&["--autounmask-continue", "auto", "app-misc/hello"]),
        ["app-misc/hello"]
    );
    assert_eq!(
        collect_positionals(&[
            "--changed-slot",
            "n",
            "--changed-deps",
            "y",
            "--complete-graph",
            "n",
            "app-misc/hello"
        ]),
        ["app-misc/hello"]
    );
    // Non-choice tokens immediately after optional-value flags remain targets.
    assert_eq!(
        collect_positionals(&["--ask", "app-misc/hello"]),
        ["app-misc/hello"]
    );
    assert_eq!(
        collect_positionals(&["--autounmask-continue", "app-misc/hello"]),
        ["app-misc/hello"]
    );
}

#[test]
fn newrepo_is_a_bare_solver_flag_and_does_not_trigger_standalone_sync() {
    let Command::Weave(w) = parse_line("-pu --newrepo @world").unwrap() else {
        panic!("expected weave");
    };
    assert!(w.request.upgrade.newrepo && w.explicit.newrepo);
    assert_eq!(w.request.targets, ["@world"]);
    for line in [
        "--newrepo=y @world",
        "resolve --newrepo=n @world",
        "--sync --newrepo",
        "--newrepo --sync @world",
    ] {
        assert!(parse_line(line).is_err(), "{line}");
    }
    let Command::Weave(w) = parse_line("upgrade --sync --newrepo").unwrap() else {
        panic!("expected upgrade");
    };
    assert!(w.sync && w.request.upgrade.newrepo);
}

#[test]
fn d14_changed_deps_complete_graph_and_selective_cli_flags() {
    let Command::Weave(w1) =
        parse_line("weave --changed-deps --complete-graph --selective=n @world").unwrap()
    else {
        panic!("expected Weave");
    };
    assert!(w1.request.upgrade.changed_deps && w1.explicit.changed_deps);
    assert_eq!(w1.request.graph.complete_graph, Some(true));
    assert!(w1.explicit.complete_graph);
    assert_eq!(w1.request.selection.selective, Some(false));
    assert!(w1.explicit.selective);

    let Command::Resolve(r1) =
        parse_line("resolve --changed-deps=n --complete-graph=n --selective=y @world").unwrap()
    else {
        panic!("expected Resolve");
    };
    assert!(!r1.request.upgrade.changed_deps && r1.explicit.changed_deps);
    assert_eq!(r1.request.graph.complete_graph, Some(false));
    assert!(r1.explicit.complete_graph);
    assert_eq!(r1.request.selection.selective, Some(true));
    assert!(r1.explicit.selective);
}

#[test]
fn config_validates_one_installed_target_and_only_config_options() {
    let want = Command::Config(
        ["--ask=y", "--verbose=y", "=app-misc/demo-1:0"]
            .map(OsString::from)
            .to_vec(),
        Default::default(),
    );
    for line in [
        "config -av =app-misc/demo-1:0",
        "-av --config =app-misc/demo-1:0",
        "--config --ask=yes --verbose=y =app-misc/demo-1:0",
    ] {
        assert_eq!(parse_line(line).unwrap(), want);
    }
    assert_eq!(
        parse_line("--config -h").unwrap(),
        Command::Help(Some(HelpTopic::Config), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("config --config-root /etc/test --root=/tmp/root -y --color=never demo")
            .unwrap(),
        Command::Config(
            ["--ask=n", "--color=n", "demo"]
                .map(OsString::from)
                .to_vec(),
            crate::args::NativePaths {
                config_root: Some("/etc/test".into()),
                root: Some("/tmp/root".into()),
                ..Default::default()
            }
        )
    );
    for flag in ["--root", "--config-root"] {
        for value in ["", "  ", " -foo", "\t--pretend"] {
            assert!(parse_tokens(&["config", flag, value, "demo"]).is_err());
        }
    }
    for flag in ["-C", "--unmerge"] {
        assert!(
            parse_tokens(&["config", flag, "demo"])
                .unwrap_err()
                .contains("intentionally omitted")
        );
    }
    for line in [
        "config",
        "--config @world",
        "config demo demo",
        "-ap --config demo",
        "config --dry-run demo",
        "--sync --config demo",
        "--config -c demo",
        "config -- --unmerge",
        "config --root --pretend demo",
        "config --ask=bad demo",
    ] {
        assert!(parse_line(line).is_err(), "{line}");
    }
    assert!(matches!(
        parse_line("-p --config-root /tmp/demo demo"),
        Ok(Command::Weave(_))
    ));
    assert!(matches!(
        parse_line("-p -- --config"),
        Ok(Command::Weave(_))
    ));
}

#[test]
fn par12_negating_binpkg_flags_clears_implied_usepkg_unless_explicitly_set() {
    let parse_resolve = |line: &str| match parse_line(line).unwrap() {
        Command::Resolve(r) => r.request,
        other => panic!("expected Resolve for {line:?}, got {other:?}"),
    };

    // Negating `-G`, `-K`, or `-g` clears implied `req.usepkg` (matching `_emerge.main.parse_opts`).
    for line in [
        "resolve -G --getbinpkgonly=n app-misc/foo",
        "resolve -K --usepkgonly=n app-misc/foo",
        "resolve -g --getbinpkg=n app-misc/foo",
        "resolve -G --getbinpkg=n app-misc/foo",
        "resolve -G --usepkg=n app-misc/foo",
        "resolve -k --usepkg=n app-misc/foo",
        "resolve -k --usepkg=n -g --getbinpkg=n app-misc/foo",
        "resolve --usepkg=n -G --getbinpkgonly=n app-misc/foo",
    ] {
        let req = parse_resolve(line);
        assert!(
            !req.binpkg.usepkg && !req.binpkg.getbinpkg && !req.binpkg.usepkgonly,
            "{line:?} -> usepkg={} getbinpkg={} usepkgonly={}",
            req.binpkg.usepkg,
            req.binpkg.getbinpkg,
            req.binpkg.usepkgonly
        );
    }

    // Explicit `-k` keeps `req.usepkg = true` when `-g`/`-K`/`-G` is later negated.
    for line in [
        "resolve -k -g --getbinpkg=n app-misc/foo",
        "resolve -k -G --getbinpkgonly=n app-misc/foo",
        "resolve -k -K --usepkgonly=n app-misc/foo",
    ] {
        let req = parse_resolve(line);
        assert!(
            req.binpkg.usepkg && !req.binpkg.getbinpkg && !req.binpkg.usepkgonly,
            "{line:?} -> usepkg={} getbinpkg={} usepkgonly={}",
            req.binpkg.usepkg,
            req.binpkg.getbinpkg,
            req.binpkg.usepkgonly
        );
    }

    // Independent flag preservation: `-K -G --getbinpkgonly=n` keeps `-K`,
    // `-g -G --getbinpkgonly=n` keeps `-g`, and `--usepkg=n -g/-K/-G` honors later flags.
    let k_after_g = parse_resolve("resolve -K -G --getbinpkgonly=n app-misc/foo");
    assert!(k_after_g.binpkg.usepkg && k_after_g.binpkg.usepkgonly && !k_after_g.binpkg.getbinpkg);

    let g_after_big_g = parse_resolve("resolve -g -G --getbinpkgonly=n app-misc/foo");
    assert!(
        g_after_big_g.binpkg.usepkg
            && g_after_big_g.binpkg.getbinpkg
            && !g_after_big_g.binpkg.usepkgonly
    );

    let g_after_no_k = parse_resolve("resolve --usepkg=n -g app-misc/foo");
    assert!(
        g_after_no_k.binpkg.usepkg
            && g_after_no_k.binpkg.getbinpkg
            && !g_after_no_k.binpkg.usepkgonly
    );

    let k_after_no_k = parse_resolve("resolve --usepkg=n -K app-misc/foo");
    assert!(
        k_after_no_k.binpkg.usepkg
            && k_after_no_k.binpkg.usepkgonly
            && !k_after_no_k.binpkg.getbinpkg
    );

    let big_g_after_no_k = parse_resolve("resolve --usepkg=n -G app-misc/foo");
    assert!(
        big_g_after_no_k.binpkg.usepkg
            && big_g_after_no_k.binpkg.usepkgonly
            && big_g_after_no_k.binpkg.getbinpkg
    );

    let big_g_no_konly = parse_resolve("resolve -G --usepkgonly=n app-misc/foo");
    assert!(
        big_g_no_konly.binpkg.usepkg
            && big_g_no_konly.binpkg.usepkgonly
            && big_g_no_konly.binpkg.getbinpkg
    );

    // Same behavior across `weave` and `upgrade`.
    let Command::Weave(w) = parse_line("weave -G --getbinpkgonly=n app-misc/foo").unwrap() else {
        panic!("expected Weave");
    };
    assert!(
        !w.request.binpkg.usepkg && !w.request.binpkg.getbinpkg && !w.request.binpkg.usepkgonly
    );
}

#[test]
fn round2_all_autounmask_and_accept_properties_restrict_cli_flags_parse() {
    use crate::hook_exec::AutounmaskContinue;

    let Command::Weave(w) = parse_line(
        "weave --autounmask=n --autounmask-write=y --autounmask-continue=y \
         --autounmask-license=n --autounmask-keep-masks=y --autounmask-keep-keywords=y \
         --autounmask-use=n --autounmask-backtrack=y --autounmask-unrestricted-atoms=y \
         --autounmask-only=y --accept-properties=-interactive --accept-restrict=-fetch app-misc/foo",
    )
    .unwrap() else {
        panic!("expected Weave");
    };
    assert_eq!(w.request.autounmask.enabled, Some(false));
    assert!(w.autounmask.write && w.autounmask.only && !w.autounmask.license);
    assert_eq!(w.autounmask.continue_mode, AutounmaskContinue::Yes);
    assert_eq!(w.request.autounmask.allow_license, Some(false));
    assert_eq!(w.request.autounmask.allow_license, Some(false));
    assert_eq!(w.request.autounmask.keep_masks, Some(true));
    assert_eq!(w.request.autounmask.keep_keywords, Some(true));
    assert_eq!(w.request.autounmask.allow_use, Some(false));
    assert_eq!(w.request.autounmask.backtrack, Some(true));
    assert_eq!(w.request.autounmask.unrestricted_atoms, Some(true));
    assert!(
        w.explicit.autounmask
            && w.explicit.autounmask_write
            && w.explicit.autounmask_continue
            && w.explicit.autounmask_license
            && w.explicit.autounmask_keep_masks
            && w.explicit.autounmask_keep_keywords
            && w.explicit.autounmask_use
            && w.explicit.autounmask_backtrack
            && w.explicit.autounmask_unrestricted_atoms
            && w.explicit.autounmask_only
    );
    assert_eq!(
        w.paths
            .env_overrides
            .get("ACCEPT_PROPERTIES")
            .map(String::as_str),
        Some("-interactive")
    );
    assert_eq!(
        w.paths
            .env_overrides
            .get("ACCEPT_RESTRICT")
            .map(String::as_str),
        Some("-fetch")
    );

    // Space-separated values starting with `-` (containing `c`/`f`!) must NOT
    // trigger top-level `-c` (prune) or `-f` (fetch) dispatch.
    let Command::Weave(top) = parse_tokens(&[
        "-p",
        "--accept-properties",
        "-interactive",
        "--accept-restrict",
        "-fetch",
        "app-misc/foo",
    ])
    .unwrap() else {
        panic!("expected top-level Weave, not Prune/Fetch");
    };
    assert!(top.pretend);
    assert_eq!(
        top.paths
            .env_overrides
            .get("ACCEPT_PROPERTIES")
            .map(String::as_str),
        Some("-interactive")
    );
    assert_eq!(
        top.paths
            .env_overrides
            .get("ACCEPT_RESTRICT")
            .map(String::as_str),
        Some("-fetch")
    );

    // All 7 solver autounmask policy flags + accept-* work on `mortis resolve`.
    let Command::Resolve(r) = parse_line(
        "resolve --autounmask --autounmask-keep-masks --autounmask-keep-keywords \
         --autounmask-use=n --autounmask-license=n --autounmask-backtrack=n \
         --autounmask-unrestricted-atoms --accept-properties=* --accept-restrict=* app-misc/foo",
    )
    .unwrap() else {
        panic!("expected Resolve");
    };
    assert_eq!(r.request.autounmask.enabled, Some(true));
    assert_eq!(r.request.autounmask.keep_masks, Some(true));
    assert_eq!(r.request.autounmask.keep_keywords, Some(true));
    assert_eq!(r.request.autounmask.allow_use, Some(false));
    assert_eq!(r.request.autounmask.allow_license, Some(false));
    assert_eq!(r.request.autounmask.backtrack, Some(false));
    assert_eq!(r.request.autounmask.unrestricted_atoms, Some(true));

    // Invalid boolean values are rejected with a CLI parse error.
    for bad in [
        "weave --autounmask=maybe app-misc/foo",
        "weave --autounmask-keep-masks=maybe app-misc/foo",
        "weave --autounmask-keep-keywords=maybe app-misc/foo",
        "weave --autounmask-use=maybe app-misc/foo",
        "weave --autounmask-backtrack=maybe app-misc/foo",
        "weave --autounmask-unrestricted-atoms=maybe app-misc/foo",
        "weave --autounmask-only=maybe app-misc/foo",
    ] {
        assert!(parse_line(bad).is_err(), "expected error for {bad}");
    }
}

#[test]
fn w2_finite_deep_select_getbinpkg_n_and_new_solver_flags_parse() {
    let weave_req = |line: &str| match parse_line(line).unwrap() {
        Command::Weave(w) => w.request,
        other => panic!("expected Weave, got {other:?}"),
    };
    // Finite `--deep=<N>` (Portage `valid_integers`): `=N`, ` N`, `0` = off, bare = unlimited.
    let r = weave_req("weave --deep=2 @world");
    assert!(r.upgrade.deep && r.upgrade.deep_limit == Some(2));
    let r = weave_req("weave -uD 3 @world");
    assert!(
        r.upgrade.update
            && r.upgrade.deep
            && r.upgrade.deep_limit == Some(3)
            && r.targets == ["@world"]
    );
    let r = weave_req("weave -uDN @world");
    assert!(
        r.upgrade.update && r.upgrade.deep && r.upgrade.deep_limit.is_none() && r.upgrade.newuse
    );
    let r = weave_req("weave --deep 3 @world");
    assert!(r.upgrade.deep && r.upgrade.deep_limit == Some(3) && r.targets == ["@world"]);
    let r = weave_req("weave --deep=0 @world");
    assert!(!r.upgrade.deep && r.upgrade.deep_limit.is_none());
    let r = weave_req("weave --deep=2 -D @world");
    assert!(r.upgrade.deep && r.upgrade.deep_limit.is_none());
    let Command::Weave(up) = parse_line("upgrade --deep=2").unwrap() else {
        panic!("expected Weave");
    };
    assert!(
        up.request.upgrade.deep && up.request.upgrade.deep_limit == Some(2) && up.explicit.deep
    );
    assert!(parse_line("weave --deep=x @world").is_err());

    // `--select=n` implies `--oneshot`; `--select` clears it.
    let r = weave_req("weave --select=n @world");
    assert!(r.selection.oneshot);
    let r = weave_req("weave -1 --select @world");
    assert!(!r.selection.oneshot);

    // H5: only explicit `--getbinpkg=n` blocks `FEATURES="getbinpkg"`.
    let r = weave_req("weave --getbinpkg=n @world");
    assert!(r.binpkg.no_getbinpkg && !r.binpkg.getbinpkg && !r.remote_binpkgs_enabled(true));
    let r = weave_req("weave --usepkg=n @world");
    assert!(!r.binpkg.no_getbinpkg && r.remote_binpkgs_enabled(true));
    let r = weave_req("weave -g --usepkg=n @world");
    assert!(!r.binpkg.no_getbinpkg && r.remote_binpkgs_enabled(true));
    let r = weave_req("weave --getbinpkg=n -g @world");
    assert!(!r.binpkg.no_getbinpkg && r.binpkg.getbinpkg);
    let r = weave_req("weave --getbinpkg=n -G @world");
    assert!(!r.binpkg.no_getbinpkg && r.binpkg.getbinpkg && r.binpkg.usepkgonly);
    let r = weave_req("weave -G --getbinpkg=n @world");
    assert!(r.binpkg.no_getbinpkg && !r.binpkg.getbinpkg && !r.remote_binpkgs_enabled(true));

    // H3 / H7 / M7 solver flags.
    let r = weave_req(
        "weave --with-bdeps-auto=n --rebuild-if-new-slot=n --binpkg-respect-user-patches=n \
         --ignore-built-slot-operator-deps=y --rebuilt-binaries-timestamp=1700000000 \
         --buildpkg-exclude=sys-kernel/* @world",
    );
    assert_eq!(r.graph.with_bdeps_auto, Some(false));
    assert_eq!(r.upgrade.rebuild_if_new_slot, Some(false));
    assert_eq!(r.binpkg.binpkg_respect_user_patches, Some(false));
    assert!(r.upgrade.ignore_built_slot_operator_deps);
    assert_eq!(r.binpkg.rebuilt_binaries_timestamp, Some(1_700_000_000));
    assert_eq!(r.selection.buildpkg_exclude, vec!["sys-kernel/*"]);
    let r = weave_req("weave --rebuild-if-new-slot --binpkg-respect-user-patches @world");
    assert_eq!(r.upgrade.rebuild_if_new_slot, Some(true));
    assert_eq!(r.binpkg.binpkg_respect_user_patches, Some(true));
    let r = weave_req("weave @world");
    assert!(
        r.upgrade.rebuild_if_new_slot.is_none() && r.binpkg.binpkg_respect_user_patches.is_none()
    );
    assert!(
        !r.upgrade.ignore_built_slot_operator_deps && r.binpkg.rebuilt_binaries_timestamp.is_none()
    );
    assert!(parse_line("weave --rebuilt-binaries-timestamp=-1 @world").is_err());
    let Command::Resolve(res) =
        parse_line("resolve --deep=4 --rebuild-if-new-slot=n @world").unwrap()
    else {
        panic!("expected Resolve");
    };
    assert_eq!(res.request.upgrade.deep_limit, Some(4));
    assert_eq!(res.request.upgrade.rebuild_if_new_slot, Some(false));
}

#[test]
fn w2_default_opts_emptytree_select_finite_deep_getbinpkg_n_and_solver_flags() {
    use crate::default_opts::{
        replay_prune_defaults, replay_resolve_defaults, replay_weave_defaults,
    };
    use mortis_store::config::PortageConfig;

    let cfg_with = |raw: &str| {
        let mut c = PortageConfig::default();
        c.vars.insert("EMERGE_DEFAULT_OPTS".into(), raw.to_owned());
        c
    };
    let weave_of = |line: &str| match parse_line(line).unwrap() {
        Command::Weave(w) => w,
        other => panic!("expected Weave, got {other:?}"),
    };
    let resolve_of = |line: &str| match parse_line(line).unwrap() {
        Command::Resolve(r) => r,
        other => panic!("expected Resolve, got {other:?}"),
    };
    let prune_of = |line: &str| match parse_line(line).unwrap() {
        Command::Prune(p) => p,
        other => panic!("expected Prune, got {other:?}"),
    };

    let all = cfg_with(
        "--emptytree --select=n --deep=2 --getbinpkg=n --with-bdeps-auto=n \
         --rebuild-if-new-slot=n --binpkg-respect-user-patches=n \
         --ignore-built-slot-operator-deps=y --rebuilt-binaries-timestamp=123 \
         --buildpkg-exclude=virtual/*",
    );
    let w = replay_weave_defaults(&weave_of("weave @world"), &all, false);
    let r = &w.request;
    assert!(
        r.upgrade.empty_tree
            && r.selection.oneshot
            && w.exec.oneshot
            && r.upgrade.deep
            && r.upgrade.deep_limit == Some(2)
    );
    assert!(r.binpkg.no_getbinpkg && !r.binpkg.getbinpkg && !r.remote_binpkgs_enabled(true));
    assert_eq!(
        (
            r.graph.with_bdeps_auto,
            r.upgrade.rebuild_if_new_slot,
            r.binpkg.binpkg_respect_user_patches
        ),
        (Some(false), Some(false), Some(false))
    );
    assert!(
        r.upgrade.ignore_built_slot_operator_deps
            && r.binpkg.rebuilt_binaries_timestamp == Some(123)
    );
    assert_eq!(r.selection.buildpkg_exclude, vec!["virtual/*"]);
    assert!(
        replay_prune_defaults(&prune_of("prune"), &all, false)
            .request
            .with_bdeps
            .is_none()
    );

    let res = |raw| replay_resolve_defaults(&resolve_of("resolve @world"), &cfg_with(raw)).request;
    let r = res("-e1 --select -D2");
    assert!(
        r.upgrade.empty_tree
            && !r.selection.oneshot
            && r.upgrade.deep
            && r.upgrade.deep_limit == Some(2)
    );
    let r = res("-uD 3");
    assert!(r.upgrade.update && r.upgrade.deep && r.upgrade.deep_limit == Some(3));
    assert!(!res("--deep=0").upgrade.deep && res("--deep=2 -D").upgrade.deep_limit.is_none());
    assert!(
        !res("--usepkg=n").binpkg.no_getbinpkg && res("--usepkg=n").remote_binpkgs_enabled(true)
    );
    let r = res("--getbinpkg=n -G");
    assert!(!r.binpkg.no_getbinpkg && r.binpkg.getbinpkg && r.binpkg.usepkgonly);
    let r = replay_resolve_defaults(
        &resolve_of("resolve --usepkg=n @world"),
        &cfg_with("--getbinpkg=n"),
    )
    .request;
    assert!(r.binpkg.no_getbinpkg && !r.remote_binpkgs_enabled(true));

    // Explicit CLI flags win over every inherited value.
    let cli = weave_of(
        "weave -Dg --select --with-bdeps-auto=y --rebuild-if-new-slot=y \
         --binpkg-respect-user-patches=y --ignore-built-slot-operator-deps=n \
         --rebuilt-binaries-timestamp=9 @world",
    );
    let r = &replay_weave_defaults(&cli, &all, false).request;
    assert!(
        r.upgrade.deep
            && r.upgrade.deep_limit.is_none()
            && !r.selection.oneshot
            && r.binpkg.getbinpkg
            && !r.binpkg.no_getbinpkg
    );
    assert_eq!(r.graph.with_bdeps_auto, Some(true));
    assert_eq!(r.upgrade.rebuild_if_new_slot, Some(true));
    assert_eq!(r.binpkg.binpkg_respect_user_patches, Some(true));
    assert!(
        !r.upgrade.ignore_built_slot_operator_deps
            && r.binpkg.rebuilt_binaries_timestamp == Some(9)
    );
}
