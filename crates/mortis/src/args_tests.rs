use super::*;

fn parse_line(line: &str) -> Result<Command, String> {
    parse(line.split_whitespace().map(OsString::from)).map_err(|e| e.to_string())
}

fn fetch(line: &str) -> Result<FetchArgs, String> {
    match parse_line(line)? {
        Command::Fetch(a) => Ok(a),
        other => Err(format!("{other:?}")),
    }
}

fn resolve(line: &str) -> Result<ResolveArgs, String> {
    match parse_line(line)? {
        Command::Resolve(a) => Ok(a),
        other => Err(format!("{other:?}")),
    }
}

fn weave(line: &str) -> Result<WeaveArgs, String> {
    match parse_line(line)? {
        Command::Weave(a) => Ok(a),
        other => Err(format!("{other:?}")),
    }
}

fn prune(line: &str) -> Result<PruneArgs, String> {
    match parse_line(line)? {
        Command::Prune(a) => Ok(a),
        other => Err(format!("{other:?}")),
    }
}

fn deselect(line: &str) -> Result<DeselectArgs, String> {
    match parse_line(line)? {
        Command::Deselect(a) => Ok(a),
        other => Err(format!("{other:?}")),
    }
}

fn probe(args: &[&str]) -> PlanInput {
    PlanInput::Probe(args.iter().map(OsString::from).collect())
}

#[test]
fn emerge_args_start_at_first_foreign_token() {
    let a = fetch("fetch --solver=portage --jobs 4 --per-host=2 -uDN @world --dry-run").unwrap();
    assert_eq!((a.jobs, a.per_host, a.dry_run), (4, 2, false));
    assert_eq!(a.plan, probe(&["-uDN", "@world", "--dry-run"]));
}

#[test]
fn double_dash_passes_mortis_lookalikes_to_emerge() {
    let a = fetch("fetch --solver=portage --dry-run --json -- --jobs 2 app-misc/hello").unwrap();
    assert!(a.dry_run);
    assert_eq!(a.output, Output::Json);
    assert_eq!(a.plan, probe(&["--jobs", "2", "app-misc/hello"]));
}

#[test]
fn plan_file_and_directory_overrides() {
    let a = fetch("fetch --plan - --distdir /tmp/d --pkgdir /tmp/p --config-root /cr -j8 --ndjson")
        .unwrap();
    assert_eq!(a.plan, PlanInput::File("-".into()));
    assert_eq!(a.distdir.as_deref(), Some("/tmp/d".as_ref()));
    assert_eq!(a.pkgdir.as_deref(), Some("/tmp/p".as_ref()));
    assert_eq!(a.config_root.as_deref(), Some("/cr".as_ref()));
    assert_eq!((a.jobs, a.output), (8, Output::Ndjson));
}

#[test]
fn fetch_solver_backend_and_native_bridge() {
    // Default fetch uses native solver without `--native` or `--`.
    let a = fetch("fetch --dry-run --repo-override gentoo=/r -uDN --root /mnt @world").unwrap();
    assert!(a.dry_run);
    let PlanInput::Native {
        paths,
        request,
        explicit,
    } = a.plan
    else {
        panic!("expected native plan input by default");
    };
    assert_eq!(paths.root.as_deref(), Some("/mnt".as_ref()));
    assert_eq!(
        paths.repo_overrides,
        [("gentoo".to_owned(), PathBuf::from("/r"))]
    );
    assert!(request.update && request.deep && request.newuse);
    assert!(explicit.update && explicit.deep && explicit.newuse);
    assert_eq!(request.targets, ["@world"]);

    // `--native` and `--` remain accepted as backward-compatible forms.
    let compat = fetch("fetch --native --ignore-default-opts -- -1 @system").unwrap();
    let PlanInput::Native {
        request: creq,
        explicit: cexp,
        ..
    } = compat.plan
    else {
        panic!("expected native plan input");
    };
    assert!(creq.oneshot && cexp.ignore_default_opts);
    assert_eq!(creq.targets, ["@system"]);

    let b = fetch("fetch --solver=portage --ignore-default-opts @system").unwrap();
    assert_eq!(b.plan, probe(&["--ignore-default-opts", "@system"]));
}

#[test]
fn defaults() {
    let a = fetch("fetch @system").unwrap();
    assert_eq!((a.jobs, a.per_host, a.output), (8, 3, Output::Human));
    let PlanInput::Native { request, .. } = a.plan else {
        panic!("expected native default");
    };
    assert_eq!(request.targets, ["@system"]);
    assert!(!a.emit_plan && !a.dry_run && a.distdir.is_none());
}

#[test]
fn resolve_parses_all_emerge_solver_flags() {
    let r = resolve(
        "resolve -pv -uDNUk1e --noreplace --changed-slot --with-bdeps=y \
         --binpkg-respect-use=n --config-root /cr --root /mnt \
         --repo-override gentoo=/g --repo-override local=/l --json -- @world dev-libs/foo",
    )
    .unwrap();
    assert!(r.json);
    assert_eq!(r.paths.config_root.as_deref(), Some("/cr".as_ref()));
    assert_eq!(r.paths.root.as_deref(), Some("/mnt".as_ref()));
    assert_eq!(
        r.paths.repo_overrides,
        [
            ("gentoo".to_owned(), PathBuf::from("/g")),
            ("local".to_owned(), PathBuf::from("/l")),
        ]
    );
    let q = &r.request;
    assert!(
        q.update
            && q.deep
            && q.newuse
            && q.changed_use
            && q.usepkg
            && q.oneshot
            && q.empty_tree
            && q.noreplace
            && q.changed_slot
    );
    assert_eq!(q.with_bdeps, Some(true));
    assert_eq!(q.binpkg_respect_use, Some(false));
    assert_eq!(q.targets, ["@world", "dev-libs/foo"]);

    let g = resolve("resolve -G @profile").unwrap();
    assert!(g.request.usepkgonly && g.request.getbinpkg && g.request.usepkg);

    let k = resolve("resolve --usepkgonly --getbinpkg=n @system").unwrap();
    assert!(k.request.usepkgonly && k.request.usepkg && !k.request.getbinpkg);

    let d = resolve("resolve @system").unwrap();
    assert!(d.paths.config_root.is_none() && d.paths.root.is_none());
}

#[test]
fn rejects_bad_combinations() {
    for (line, needle) in [
        ("fetch", "nothing to fetch"),
        ("fetch --plan x.json @world", "cannot be combined"),
        ("fetch --native --plan x.json", "cannot be combined"),
        (
            "fetch --solver=portage --repo-override gentoo=/r @world",
            "requires native solver",
        ),
        (
            "fetch --plan x.json --repo-override gentoo=/r",
            "requires native solver",
        ),
        ("fetch --native -- -uDN", "nothing to resolve"),
        ("fetch --native -- --bogus @world", "bogus"),
        ("fetch --bogus @world", "bogus"),
        ("fetch --merge=native @world", "merge"),
        (
            "fetch --solver=native --solver=portage @world",
            "conflicting",
        ),
        ("fetch --solver=bogus @world", "expected portage or native"),
        ("fetch --json --ndjson @world", "mutually exclusive"),
        ("fetch --jobs 0 @world", "at least 1"),
        ("fetch --jobs x @world", "invalid digit"),
        ("frobnicate", "frobnicate"),
        ("", "missing command"),
    ] {
        let err = fetch(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
    for (line, needle) in [
        ("resolve", "nothing to resolve"),
        ("resolve --with-bdeps=maybe @world", "expected y or n"),
        ("resolve --repo-override noequals @world", "<name>=<path>"),
        ("resolve --repo-override =/p @world", "non-empty"),
        ("resolve --merge=native @world", "merge"),
    ] {
        let err = resolve(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
}

#[test]
fn weave_parses_solver_and_execution_flags() {
    let w = weave(
        "weave -a -j4 --fetch-jobs 12 --per-host 2 --load-average 6.5 \
         --keep-going -uDN1 --config-root /cr --root /mnt -- @world",
    )
    .unwrap();
    assert!(w.ask && !w.exec.dry_run && w.exec.keep_going && w.exec.oneshot);
    assert_eq!(w.merge_backend, MergeBackend::Native);
    assert_eq!(
        (w.exec.jobs, w.exec.fetch_jobs, w.exec.per_host),
        (4, 12, 2)
    );
    assert_eq!(w.exec.load_average, Some(6.5));
    assert_eq!(w.paths.config_root.as_deref(), Some("/cr".as_ref()));
    assert!(w.request.update && w.request.deep && w.request.newuse);
    assert_eq!(w.request.targets, ["@world"]);

    // `-p` / `--pretend` sets `pretend` (clean preview) without `exec.dry_run`,
    // while `--dry-run` sets `exec.dry_run` (full execution schedule). Both disable `--ask`.
    let dry = weave("weave -ap --ndjson -- -uDN @system").unwrap();
    assert!(dry.pretend && !dry.exec.dry_run && !dry.ask && dry.output == Output::Ndjson);
    assert!(dry.request.update && dry.request.deep && dry.request.newuse);
    assert_eq!(dry.request.targets, ["@system"]);

    let expl_dry = weave("weave -a --dry-run @world").unwrap();
    assert!(expl_dry.exec.dry_run && !expl_dry.pretend && !expl_dry.ask);

    // `-p` and `-a` after `--` must still be honored (never silently start a live merge!).
    let post_pretend = weave("weave -- -pv @world").unwrap();
    assert!(post_pretend.pretend && !post_pretend.exec.dry_run && !post_pretend.ask);
    assert_eq!(post_pretend.request.targets, ["@world"]);

    let post_ask = weave("weave -- -auDN @world").unwrap();
    assert!(post_ask.ask && !post_ask.pretend && !post_ask.exec.dry_run && post_ask.request.update);

    let post_both = weave("weave -- -apv @world").unwrap();
    assert!(post_both.pretend && !post_both.exec.dry_run && !post_both.ask);

    // `--ask=y|n` and all `-j4`/`-j 4`/`--jobs=4`/`--jobs 4` forms work.
    let ask_no = weave("weave --ask=n -j 6 --ignore-default-opts @world").unwrap();
    assert!(!ask_no.ask && ask_no.explicit.ask && ask_no.explicit.ignore_default_opts);
    assert_eq!(ask_no.exec.jobs, 6);
    assert_eq!(weave("weave --jobs=5 @world").unwrap().exec.jobs, 5);
    assert_eq!(weave("weave --jobs 7 @world").unwrap().exec.jobs, 7);

    // `mortis upgrade` defaults to `-uDN @world` and accepts extra flags/targets.
    let upg = weave("upgrade").unwrap();
    assert!(upg.request.update && upg.request.deep && upg.request.newuse);
    assert_eq!(upg.merge_backend, MergeBackend::Native);
    assert_eq!(upg.request.targets, ["@world"]);
    assert!(!upg.pretend && !upg.exec.dry_run && !upg.ask);

    let upg_g = weave("upgrade -p -G -j 8 @profile").unwrap();
    assert!(
        upg_g.pretend
            && !upg_g.exec.dry_run
            && !upg_g.ask
            && upg_g.request.usepkgonly
            && upg_g.request.getbinpkg
    );
    assert_eq!(upg_g.exec.jobs, 8);
    assert_eq!(upg_g.request.targets, ["@profile"]);

    // Top-level emerge muscle memory (`mortis -pvuDN @world`, `mortis -auDNG @world`).
    let mm_pv = weave("-pvuDN @world").unwrap();
    assert!(
        mm_pv.pretend
            && !mm_pv.exec.dry_run
            && !mm_pv.ask
            && mm_pv.request.update
            && mm_pv.request.deep
            && mm_pv.request.newuse
    );
    assert_eq!(mm_pv.request.targets, ["@world"]);

    let mm_au = weave("-auDNG @world").unwrap();
    assert!(
        mm_au.ask && !mm_au.exec.dry_run && mm_au.request.usepkgonly && mm_au.request.getbinpkg
    );
    assert_eq!(mm_au.request.targets, ["@world"]);

    // `--merge=native|portage` (and space-separated `--merge portage`) across weave, upgrade, shorthand.
    assert_eq!(
        weave("weave --merge=portage @world").unwrap().merge_backend,
        MergeBackend::Portage
    );
    assert_eq!(
        weave("weave --merge portage @world").unwrap().merge_backend,
        MergeBackend::Portage
    );
    assert_eq!(
        weave("upgrade --merge=portage").unwrap().merge_backend,
        MergeBackend::Portage
    );
    assert_eq!(
        weave("-pvuDN --merge=portage @world")
            .unwrap()
            .merge_backend,
        MergeBackend::Portage
    );
    assert_eq!(
        weave("weave --merge=portage --merge=native @world")
            .unwrap()
            .merge_backend,
        MergeBackend::Native
    );

    for (line, needle) in [
        ("weave", "nothing to weave"),
        ("weave -- -uDN", "nothing to weave"),
        ("weave --ask --json @world", "cannot be combined"),
        ("weave --json --ndjson @world", "mutually exclusive"),
        ("weave --load-average 0 @world", "positive finite"),
        ("weave --jobs 0 @world", "at least 1"),
        ("weave --merge=bogus @world", "expected native or portage"),
    ] {
        let err = weave(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
}

#[test]
fn prune_depclean_shorthands_and_unmerge_refusal() {
    // Bare `prune`, `-c`, `--depclean` allow empty targets (whole-system orphan cleanup).
    let p = prune("prune").unwrap();
    assert!(
        p.request.targets.is_empty()
            && p.request.deselect
            && p.request.dynamic_deps
            && p.request.with_bdeps.is_none()
    );
    assert!(!p.dry_run && !p.ask && p.merge_backend == MergeBackend::Native);

    let pc =
        prune("-pc --with-bdeps=n --dynamic-deps=n --exclude dev-lang/rust --exclude=sys-apps/foo")
            .unwrap();
    assert!(
        pc.dry_run
            && !pc.ask
            && pc.request.with_bdeps == Some(false)
            && !pc.request.dynamic_deps
            && pc.explicit.dynamic_deps
    );
    assert_eq!(pc.request.exclude, ["dev-lang/rust", "sys-apps/foo"]);

    let sep_dd = prune("--dynamic-deps n -pc").unwrap();
    assert!(sep_dd.dry_run && !sep_dd.request.dynamic_deps && sep_dd.explicit.dynamic_deps);
    let dd_y = prune("prune --dynamic-deps y").unwrap();
    assert!(dd_y.request.dynamic_deps && dd_y.explicit.dynamic_deps);

    let pvc = prune("-pvc").unwrap();
    assert!(pvc.dry_run && !pvc.ask);

    let ac = prune("-ac --deselect=n --merge=portage --keep-going app-misc/foo").unwrap();
    assert!(ac.ask && !ac.dry_run && !ac.request.deselect && ac.keep_going);
    assert_eq!(ac.merge_backend, MergeBackend::Portage);
    assert_eq!(ac.request.targets, ["app-misc/foo"]);

    let avc = prune("-avc --config-root /cr --root /mnt app-misc/bar").unwrap();
    assert!(avc.ask && !avc.dry_run);
    assert_eq!(avc.paths.config_root.as_deref(), Some("/cr".as_ref()));
    assert_eq!(avc.paths.root.as_deref(), Some("/mnt".as_ref()));
    assert_eq!(avc.request.targets, ["app-misc/bar"]);

    let dep = prune("--depclean --json --dry-run").unwrap();
    assert!(dep.dry_run && dep.output == Output::Json);

    // `-p` disables `-a` on prune just like weave.
    let pa = prune("-apc").unwrap();
    assert!(pa.dry_run && !pa.ask);

    // `--config-root /tmp/-c` must NOT falsely trigger depclean mode.
    let cr_weave = weave("--config-root /tmp/-c -pv @world").unwrap();
    assert!(cr_weave.pretend && !cr_weave.exec.dry_run);

    // Intentional safe refusal of `-C` / `--unmerge` everywhere.
    for bad in [
        "-C app-misc/foo",
        "-pC app-misc/foo",
        "--unmerge app-misc/foo",
        "prune -C app-misc/foo",
        "prune --unmerge app-misc/foo",
        "weave -C app-misc/foo",
        "weave --unmerge app-misc/foo",
        "upgrade --unmerge",
        "resolve -C app-misc/foo",
        "fetch -C app-misc/foo",
    ] {
        let err = parse_line(bad).unwrap_err();
        assert!(
            err.contains("intentionally omitted") && err.contains("mortis prune"),
            "{bad:?}: {err}"
        );
    }

    for (line, needle) in [
        ("prune --ask --json", "cannot be combined"),
        ("prune --json --ndjson", "mutually exclusive"),
        ("prune --merge=bogus", "expected native or portage"),
        ("prune --dynamic-deps=maybe", "expected y or n"),
    ] {
        let err = prune(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
}

#[test]
fn standalone_deselect_parses_options_and_rejects_invalid_forms() {
    let basic = deselect("--deselect app-misc/foo").unwrap();
    assert_eq!(basic.targets, ["app-misc/foo"]);
    assert!(!basic.dry_run && !basic.ask && !basic.json);
    assert_eq!(basic.merge_backend, MergeBackend::Native);

    let ask_bare = deselect("-a --deselect --merge=portage magpie-bin dev-libs/bar").unwrap();
    assert!(ask_bare.ask && !ask_bare.dry_run && ask_bare.explicit.ask);
    assert_eq!(ask_bare.merge_backend, MergeBackend::Portage);
    assert_eq!(ask_bare.targets, ["magpie-bin", "dev-libs/bar"]);

    let preview =
        deselect("-ap --deselect --json --root /mnt --config-root /cr app-misc/foo").unwrap();
    assert!(preview.dry_run && !preview.ask && preview.json);
    assert_eq!(preview.paths.root.as_deref(), Some("/mnt".as_ref()));
    assert_eq!(preview.paths.config_root.as_deref(), Some("/cr".as_ref()));

    assert_eq!(
        parse_line("--deselect --help").unwrap(),
        Command::Help(Some(HelpTopic::Deselect))
    );

    // `-c --deselect=n` stays `Command::Prune`, not `Command::Deselect`.
    let pc_des = prune("-c --deselect=n app-misc/foo").unwrap();
    assert!(!pc_des.request.deselect);
    // `--config-root /tmp/--deselect` must NOT falsely trigger deselect mode.
    let cr_w = weave("--config-root /tmp/--deselect -pv @world").unwrap();
    assert!(cr_w.pretend);

    for (line, needle) in [
        ("--deselect", "nothing to deselect"),
        ("--deselect --ask --json app-misc/foo", "cannot be combined"),
        ("--deselect -C app-misc/foo", "intentionally omitted"),
        ("--deselect=y app-misc/foo", "deselect"),
        (
            "--deselect --deselect=n app-misc/foo",
            "does not accept =y|n",
        ),
    ] {
        let err = parse_line(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
}

#[test]
fn help_and_version() {
    use crate::flag_spec::{
        COMPLETIONS, DESELECT, FETCH, FLAGS, HelpTopic, PRUNE, RESOLVE, SUBCOMMANDS, UPGRADE,
        ValueKind, WEAVE, render_help,
    };

    assert_eq!(parse_line("--help").unwrap(), Command::Help(None));
    assert_eq!(parse_line("-h").unwrap(), Command::Help(None));
    assert_eq!(
        parse_line("fetch -h").unwrap(),
        Command::Help(Some(HelpTopic::Fetch))
    );
    assert_eq!(
        parse_line("resolve -h").unwrap(),
        Command::Help(Some(HelpTopic::Resolve))
    );
    assert_eq!(
        parse_line("weave -h").unwrap(),
        Command::Help(Some(HelpTopic::Weave))
    );
    assert_eq!(
        parse_line("upgrade -h").unwrap(),
        Command::Help(Some(HelpTopic::Upgrade))
    );
    assert_eq!(
        parse_line("prune -h").unwrap(),
        Command::Help(Some(HelpTopic::Prune))
    );
    assert_eq!(
        parse_line("-c --help").unwrap(),
        Command::Help(Some(HelpTopic::Prune))
    );
    assert_eq!(
        parse_line("completions -h").unwrap(),
        Command::Help(Some(HelpTopic::Completions))
    );
    assert_eq!(
        parse_line("completions fish").unwrap(),
        Command::Completions(Shell::Fish)
    );
    assert_eq!(
        parse_line("completions zsh").unwrap(),
        Command::Completions(Shell::Zsh)
    );
    assert_eq!(
        parse_line("completions bash").unwrap(),
        Command::Completions(Shell::Bash)
    );
    assert!(parse_line("completions").is_err());
    assert!(parse_line("completions tcsh").is_err());
    assert_eq!(
        parse_line("__complete fish mortis weave @").unwrap(),
        Command::Complete {
            shell: Shell::Fish,
            words: vec!["mortis".into(), "weave".into(), "@".into()],
        }
    );
    assert_eq!(parse_line("-V").unwrap(), Command::Version);
    assert!(matches!(
        parse_line("fetch --solver=portage @world -h").unwrap(),
        Command::Fetch(_)
    ));

    // Generated top-level & per-subcommand help includes every declared subcommand and flag.
    let top = render_help(None);
    for sub in SUBCOMMANDS {
        assert!(top.contains(sub.name), "top help missing {}", sub.name);
        let sub_help = render_help(Some(sub.topic));
        assert!(
            sub_help.contains(&format!("Usage: mortis {}", sub.usage)),
            "{}: {sub_help}",
            sub.name
        );
    }
    assert!(render_help(Some(HelpTopic::Fetch)).contains("--solver"));
    assert!(!render_help(Some(HelpTopic::Fetch)).contains("--merge"));
    assert!(render_help(Some(HelpTopic::Weave)).contains("--merge"));
    assert!(render_help(Some(HelpTopic::Weave)).contains("Merge backend [default: native]"));
    assert!(render_help(Some(HelpTopic::Upgrade)).contains("--merge"));
    assert!(render_help(Some(HelpTopic::Prune)).contains("--deselect"));
    assert!(render_help(Some(HelpTopic::Prune)).contains("--dynamic-deps=y|n"));
    assert!(render_help(Some(HelpTopic::Prune)).contains("--exclude"));
    assert!(top.contains("mortis -pc / -ac"));
    assert!(top.contains("mortis --deselect <atoms...>"));
    assert!(render_help(Some(HelpTopic::Deselect)).contains("Usage: mortis --deselect"));
    assert!(!render_help(Some(HelpTopic::Resolve)).contains("--ask"));
    assert!(!render_help(Some(HelpTopic::Resolve)).contains("--merge"));
    assert!(render_help(Some(HelpTopic::Completions)).contains("fish"));

    // Drift-guard: every declared --long and -short flag in `flag_spec::FLAGS`
    // must be genuinely accepted by `args::parse` in every scope it declares.
    let dummy_value = |kind: ValueKind| -> Option<&'static str> {
        match kind {
            ValueKind::None | ValueKind::OptBoolYn => None,
            ValueKind::BoolYn => Some("y"),
            ValueKind::Choices(choices) => Some(choices[0].0),
            ValueKind::Dir => Some("/tmp"),
            ValueKind::File => Some("plan.json"),
            ValueKind::Num => Some("4"),
            ValueKind::Float => Some("2.5"),
            ValueKind::RepoOverride => Some("gentoo=/tmp/repo"),
            ValueKind::Atom => Some("app-misc/hello"),
        }
    };
    for &(scope, subcmd, needs_target) in &[
        (RESOLVE, "resolve", true),
        (WEAVE, "weave", true),
        (UPGRADE, "upgrade", false),
        (PRUNE, "prune", false),
        (DESELECT, "--deselect", true),
        (FETCH, "fetch", true),
        (COMPLETIONS, "completions", false),
    ] {
        for flag in FLAGS.iter().filter(|f| (f.scopes & scope) != 0) {
            if scope == DESELECT && flag.long == "deselect" {
                continue;
            }
            let mut tokens_to_test = vec![format!("--{}", flag.long)];
            if let Some(sh) = flag.short {
                tokens_to_test.push(format!("-{sh}"));
            }
            for tok in tokens_to_test {
                let mut argv = vec![OsString::from(subcmd), OsString::from(&tok)];
                if let Some(val) = dummy_value(flag.value_kind) {
                    argv.push(OsString::from(val));
                }
                if needs_target && flag.long != "plan" {
                    argv.push(OsString::from("@world"));
                }
                let res = parse(argv.clone());
                assert!(
                    res.is_ok(),
                    "drift detected: `mortis {subcmd}` rejected declared flag `{tok}` (argv={argv:?}): {res:?}"
                );
            }
        }
    }
}
