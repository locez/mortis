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

fn search(line: &str) -> Result<SearchArgs, String> {
    match parse_line(line)? {
        Command::Search(a) => Ok(a),
        other => Err(format!("{other:?}")),
    }
}

fn why_cmd(line: &str) -> Result<WhyArgs, String> {
    match parse_line(line)? {
        Command::Why(a) => Ok(a),
        other => Err(format!("{other:?}")),
    }
}

fn show_cmd(line: &str) -> Result<ShowArgs, String> {
    match parse_line(line)? {
        Command::Show(a) => Ok(a),
        other => Err(format!("{other:?}")),
    }
}

fn sync_cmd(line: &str) -> Result<SyncArgs, String> {
    match parse_line(line)? {
        Command::Sync(a) => Ok(a),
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
        backtrack,
    } = a.plan
    else {
        panic!("expected native plan input by default");
    };
    assert_eq!(backtrack, None);
    assert_eq!(paths.root.as_deref(), Some("/mnt".as_ref()));
    assert_eq!(
        paths.repo_overrides,
        [("gentoo".to_owned(), PathBuf::from("/r"))]
    );
    assert!(request.upgrade.update && request.upgrade.deep && request.upgrade.newuse);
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
    assert!(creq.selection.oneshot && cexp.ignore_default_opts);
    assert_eq!(creq.targets, ["@system"]);

    let b = fetch("fetch --solver=portage --ignore-default-opts @system").unwrap();
    assert_eq!(b.plan, probe(&["--ignore-default-opts", "@system"]));
}

#[test]
fn defaults() {
    let a = fetch("fetch @system").unwrap();
    assert_eq!((a.jobs, a.per_host, a.output), (8, 4, Output::Human));
    let PlanInput::Native { request, .. } = a.plan else {
        panic!("expected native default");
    };
    assert_eq!(request.targets, ["@system"]);
    assert!(!a.emit_plan && !a.dry_run && a.distdir.is_none());
    assert_eq!(a.verbosity, Verbosity::Normal);
    assert_eq!(a.color, ColorChoice::Auto);
}

#[test]
fn fetch_pretend_sets_dry_run_across_all_forms() {
    for line in [
        "fetch -p @world",
        "fetch --pretend @world",
        "fetch -pvuDN @world",
        "fetch -- -p @world",
        "fetch --solver=portage -p @world",
        "fetch --solver=portage -pvuDN @world",
    ] {
        let a = fetch(line).unwrap();
        assert!(a.dry_run, "expected dry_run=true for {line:?}");
    }
}

#[test]
fn changed_slot_accepts_optional_yes_no() {
    for (flag, expected) in [
        ("--changed-slot", true),
        ("--changed-slot=y", true),
        ("--changed-slot=n", false),
        ("--changed-slot n", false),
    ] {
        let args = resolve(&format!("resolve {flag} @world")).unwrap();
        assert_eq!(args.request.upgrade.changed_slot, expected);
        assert!(args.explicit.changed_slot);
        assert_eq!(args.request.targets, ["@world"]);
    }
    assert!(weave("weave --changed-slot=invalid @world").is_err());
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
        q.upgrade.update
            && q.upgrade.deep
            && q.upgrade.newuse
            && q.upgrade.changed_use
            && q.binpkg.usepkg
            && q.selection.oneshot
            && q.upgrade.empty_tree
            && q.selection.noreplace
            && q.upgrade.changed_slot
    );
    assert_eq!(q.graph.with_bdeps, Some(true));
    assert_eq!(q.binpkg.binpkg_respect_use, Some(false));
    assert_eq!(q.targets, ["@world", "dev-libs/foo"]);

    let g = resolve("resolve -G @profile").unwrap();
    assert!(g.request.binpkg.usepkgonly && g.request.binpkg.getbinpkg && g.request.binpkg.usepkg);

    let k = resolve("resolve --usepkgonly --getbinpkg=n @system").unwrap();
    assert!(k.request.binpkg.usepkgonly && k.request.binpkg.usepkg && !k.request.binpkg.getbinpkg);

    let d = resolve("resolve @system").unwrap();
    assert!(
        d.paths.config_root.is_none()
            && d.paths.root.is_none()
            && d.request.graph.dynamic_deps
            && !d.explicit.dynamic_deps
    );
    let dd_y = resolve("resolve --dynamic-deps=y @system").unwrap();
    assert!(dd_y.request.graph.dynamic_deps && dd_y.explicit.dynamic_deps);
    let dd_n = resolve("resolve --dynamic-deps n @system").unwrap();
    assert!(!dd_n.request.graph.dynamic_deps && dd_n.explicit.dynamic_deps);

    let rb_bare = resolve("resolve --rebuilt-binaries --binpkg-changed-deps @system").unwrap();
    assert_eq!(rb_bare.request.binpkg.rebuilt_binaries, Some(true));
    assert_eq!(rb_bare.request.binpkg.binpkg_changed_deps, Some(true));
    assert!(rb_bare.explicit.rebuilt_binaries && rb_bare.explicit.binpkg_changed_deps);
    let rb_n = resolve("resolve --rebuilt-binaries=n --binpkg-changed-deps=n @system").unwrap();
    assert_eq!(rb_n.request.binpkg.rebuilt_binaries, Some(false));
    assert_eq!(rb_n.request.binpkg.binpkg_changed_deps, Some(false));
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
        ("fetch --jobs=x @world", "invalid digit"),
        ("frobnicate", "frobnicate"),
        ("upgarde", "did you mean 'upgrade'?"),
        ("waeve", "did you mean 'weave'?"),
        ("serch", "did you mean 'search'?"),
        ("@world", "did you mean 'mortis weave @world'?"),
        (
            "app-misc/hello",
            "did you mean 'mortis weave app-misc/hello'?",
        ),
        (
            ">=dev-lang/rust-1.80",
            "did you mean 'mortis weave >=dev-lang/rust-1.80'?",
        ),
    ] {
        let err = fetch(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
    assert_eq!(parse_line("").unwrap(), Command::UsageHelp);
    for (line, needle) in [
        ("resolve", "nothing to resolve"),
        ("resolve --with-bdeps=maybe @world", "expected y or n"),
        ("resolve --dynamic-deps=maybe @world", "expected y or n"),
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
    assert!(w.request.upgrade.update && w.request.upgrade.deep && w.request.upgrade.newuse);
    assert_eq!(w.request.targets, ["@world"]);

    // `-p` / `--pretend` sets `pretend` (clean preview) without `exec.dry_run`,
    // while `--dry-run` sets `exec.dry_run` (full execution schedule). Both disable `--ask`.
    let dry = weave("weave -ap --ndjson -uDN -- @system").unwrap();
    assert!(dry.pretend && !dry.exec.dry_run && !dry.ask && dry.output == Output::Ndjson);
    assert!(dry.request.upgrade.update && dry.request.upgrade.deep && dry.request.upgrade.newuse);
    assert_eq!(dry.request.targets, ["@system"]);

    let expl_dry = weave("weave -a --dry-run @world").unwrap();
    assert!(expl_dry.exec.dry_run && !expl_dry.pretend && !expl_dry.ask);

    // POSIX `--` strictly ends option parsing: tokens after `--` (including
    // `--dry-run` or `-pv`) are passed verbatim as positional targets.
    let post_dd = weave("weave -- --dry-run -pv @world").unwrap();
    assert!(!post_dd.pretend && !post_dd.exec.dry_run && !post_dd.ask);
    assert_eq!(post_dd.request.targets, ["--dry-run", "-pv", "@world"]);

    // Space-separated `y`/`n` works on `--long` optional bool flags without
    // swallowing real package targets (`@world`, `net-misc/curl`, `nano`).
    let sp = weave("weave --ask n --keep-going n --autounmask-write n --usepkg n @world").unwrap();
    assert!(!sp.ask && !sp.exec.keep_going && !sp.autounmask.write && !sp.request.binpkg.usepkg);
    assert!(
        sp.explicit.ask
            && sp.explicit.keep_going
            && sp.explicit.autounmask_write
            && sp.explicit.usepkg
    );
    assert_eq!(sp.request.targets, ["@world"]);

    let bare_ask = weave("weave --ask nano").unwrap();
    assert!(bare_ask.ask && bare_ask.request.targets == ["nano"]);

    // `--ask=y|n` and all `-j4`/`-j 4`/`--jobs=4`/`--jobs 4` forms work.
    let ask_no = weave("weave --ask=n -j 6 --ignore-default-opts @world").unwrap();
    assert!(!ask_no.ask && ask_no.explicit.ask && ask_no.explicit.ignore_default_opts);
    assert_eq!(ask_no.exec.jobs, 6);
    assert_eq!(weave("weave --jobs=5 @world").unwrap().exec.jobs, 5);
    assert_eq!(weave("weave --jobs 7 @world").unwrap().exec.jobs, 7);

    // `mortis upgrade` defaults to `-uDN @world` (`dynamic_deps: true`) and accepts extra flags/targets.
    let upg = weave("upgrade").unwrap();
    assert_eq!(upg.invoked_as, CommandKind::Upgrade);
    assert!(
        upg.request.upgrade.update
            && upg.request.upgrade.deep
            && upg.request.upgrade.newuse
            && upg.request.graph.dynamic_deps
            && !upg.explicit.dynamic_deps
    );
    assert_eq!(upg.merge_backend, MergeBackend::Native);
    assert_eq!(upg.request.targets, ["@world"]);
    assert!(!upg.pretend && !upg.exec.dry_run && !upg.ask);

    let upg_dd_n = weave("upgrade --dynamic-deps=n").unwrap();
    assert!(!upg_dd_n.request.graph.dynamic_deps && upg_dd_n.explicit.dynamic_deps);
    let upg_dd_y = weave("upgrade --dynamic-deps=y").unwrap();
    assert!(upg_dd_y.request.graph.dynamic_deps && upg_dd_y.explicit.dynamic_deps);
    let weave_dd = weave("weave --dynamic-deps n @world").unwrap();
    assert!(!weave_dd.request.graph.dynamic_deps && weave_dd.explicit.dynamic_deps);
    let weave_def = weave("weave @world").unwrap();
    assert!(weave_def.request.graph.dynamic_deps && !weave_def.explicit.dynamic_deps);
    let fetch_def = fetch("fetch @world").unwrap();
    let PlanInput::Native {
        request: fdef_req,
        explicit: fdef_exp,
        ..
    } = fetch_def.plan
    else {
        panic!("expected native plan");
    };
    assert!(fdef_req.graph.dynamic_deps && !fdef_exp.dynamic_deps);
    let fetch_dd = fetch("fetch --dynamic-deps=n @world").unwrap();
    let PlanInput::Native {
        request: fdd_req,
        explicit: fdd_exp,
        ..
    } = fetch_dd.plan
    else {
        panic!("expected native plan");
    };
    assert!(!fdd_req.graph.dynamic_deps && fdd_exp.dynamic_deps);

    // Bare `-j` / `--jobs` without numeric value defaults to CPU count, matching `emerge -j`.
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    assert_eq!(weave("upgrade -j").unwrap().exec.jobs, cpus);
    assert_eq!(weave("weave -j @world").unwrap().exec.jobs, cpus);
    assert_eq!(weave("weave --jobs @world").unwrap().exec.jobs, cpus);
    assert_eq!(weave("weave -j -a @world").unwrap().exec.jobs, cpus);
    assert_eq!(fetch("fetch -j @world").unwrap().jobs, cpus);
    assert_eq!(fetch("fetch --jobs @world").unwrap().jobs, cpus);

    // `-y` / `--yes` overrides `--ask` (sets explicit.ask = true, ask = false).
    let yes_w = weave("upgrade -y").unwrap();
    assert!(!yes_w.ask && yes_w.explicit.ask);
    let yes_long = weave("weave --yes @world").unwrap();
    assert!(!yes_long.ask && yes_long.explicit.ask);

    // Verbosity & color flags wire through cleanly.
    let vc = weave("weave -v --color=y @world").unwrap();
    assert_eq!(vc.verbosity, Verbosity::Verbose);
    assert_eq!(vc.color, ColorChoice::Always);
    assert!(vc.explicit.verbosity && vc.explicit.color);
    let qn = weave("weave -q --color=never @world").unwrap();
    assert_eq!(qn.verbosity, Verbosity::Quiet);
    assert_eq!(qn.color, ColorChoice::Never);
    let vn = weave("weave --verbose=n --color=auto @world").unwrap();
    assert_eq!(vn.verbosity, Verbosity::Normal);
    assert_eq!(vn.color, ColorChoice::Auto);
    assert!(vn.explicit.verbosity && vn.explicit.color);

    let upg_g = weave("upgrade -p -G -j 8 @profile").unwrap();
    assert!(
        upg_g.pretend
            && !upg_g.exec.dry_run
            && !upg_g.ask
            && upg_g.request.binpkg.usepkgonly
            && upg_g.request.binpkg.getbinpkg
    );
    assert_eq!(upg_g.exec.jobs, 8);
    assert_eq!(upg_g.request.targets, ["@profile"]);

    // Top-level emerge muscle memory (`mortis -pvuDN @world`, `mortis -auDNG @world`).
    let mm_pv = weave("-pvuDN @world").unwrap();
    assert!(
        mm_pv.pretend
            && !mm_pv.exec.dry_run
            && !mm_pv.ask
            && mm_pv.request.upgrade.update
            && mm_pv.request.upgrade.deep
            && mm_pv.request.upgrade.newuse
    );
    assert_eq!(mm_pv.request.targets, ["@world"]);

    let mm_au = weave("-auDNG @world").unwrap();
    assert!(
        mm_au.ask
            && !mm_au.exec.dry_run
            && mm_au.request.binpkg.usepkgonly
            && mm_au.request.binpkg.getbinpkg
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
        ("weave --", "nothing to weave"),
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

    let with_y = deselect("--deselect=y -y app-misc/foo").unwrap();
    assert_eq!(with_y.targets, ["app-misc/foo"]);
    assert!(!with_y.ask && with_y.explicit.ask);

    let ask_bare = deselect("-a --deselect magpie-bin dev-libs/bar").unwrap();
    assert!(ask_bare.ask && !ask_bare.dry_run && ask_bare.explicit.ask);
    assert_eq!(ask_bare.targets, ["magpie-bin", "dev-libs/bar"]);

    let preview =
        deselect("-ap --deselect --json --root /mnt --config-root /cr app-misc/foo").unwrap();
    assert!(preview.dry_run && !preview.ask && preview.json);
    assert_eq!(preview.paths.root.as_deref(), Some("/mnt".as_ref()));
    assert_eq!(preview.paths.config_root.as_deref(), Some("/cr".as_ref()));

    assert_eq!(
        parse_line("--deselect --help").unwrap(),
        Command::Help(Some(HelpTopic::Deselect), ColorChoice::Auto)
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
        ("--deselect --merge=portage app-misc/foo", "merge"),
        ("--deselect=n app-misc/foo", "not supported"),
        ("--deselect --deselect=n app-misc/foo", "not supported"),
        ("--deselect=maybe app-misc/foo", "expected y or n"),
    ] {
        let err = parse_line(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
}

#[test]
fn query_subcommands_and_emerge_search_shorthands_parse_cleanly() {
    let s = search("search --installed -q --color=n ripgrep").unwrap();
    assert_eq!(s.scope, SearchScope::NameAndDesc);
    assert!(s.installed_only && s.verbosity == Verbosity::Quiet && s.color == ColorChoice::Never);
    assert_eq!(s.queries, ["ripgrep"]);

    let short_s = search("-s ripgrep").unwrap();
    assert_eq!(short_s.scope, SearchScope::NameOnly);
    assert_eq!(short_s.queries, ["ripgrep"]);

    let short_big_s = search("-Sq fast grep").unwrap();
    assert_eq!(short_big_s.scope, SearchScope::NameAndDesc);
    assert_eq!(short_big_s.verbosity, Verbosity::Quiet);
    assert_eq!(short_big_s.queries, ["fast", "grep"]);

    let inst_all = search("search --installed").unwrap();
    assert!(inst_all.installed_only && inst_all.queries.is_empty());

    let w = why_cmd("why -v --json --root /mnt pcre2").unwrap();
    assert_eq!(w.target, "pcre2");
    assert!(w.json && w.verbosity == Verbosity::Verbose);
    assert_eq!(w.paths.root.as_deref(), Some("/mnt".as_ref()));

    let sh = show_cmd("show --color=always python:3.13").unwrap();
    assert_eq!(sh.target, "python:3.13");
    assert_eq!(sh.color, ColorChoice::Always);

    for (line, needle) in [
        ("search", "missing search query"),
        ("-s", "missing search query"),
        ("why", "missing package target"),
        ("show", "missing package target"),
        ("why -C pcre2", "intentionally omitted"),
        ("show --color=rainbow ripgrep", "expected y, n, auto"),
    ] {
        let err = parse_line(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
}

#[test]
fn help_and_version() {
    use crate::flag_spec::{
        BELONGS, COMPLETIONS, CONFIG, DEPS, DESELECT, DOCTOR, FETCH, FILES, FLAGS, HelpTopic,
        PRUNE, REPLAY, RESOLVE, SEARCH, SHOW, SUBCOMMANDS, SYNC, UPGRADE, USE, ValueKind, WEAVE,
        WHY, render_help,
    };

    assert_eq!(
        parse_line("--help").unwrap(),
        Command::Help(None, ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("-h").unwrap(),
        Command::Help(None, ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("--help --color=never").unwrap(),
        Command::Help(None, ColorChoice::Never)
    );
    assert_eq!(
        parse_line("--color=never --help").unwrap(),
        Command::Help(None, ColorChoice::Never)
    );
    assert_eq!(
        parse_line("--color never --help").unwrap(),
        Command::Help(None, ColorChoice::Never)
    );
    assert_eq!(
        parse_line("fetch -h").unwrap(),
        Command::Help(Some(HelpTopic::Fetch), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("fetch --color=never --help").unwrap(),
        Command::Help(Some(HelpTopic::Fetch), ColorChoice::Never)
    );
    assert_eq!(
        parse_line("resolve -h").unwrap(),
        Command::Help(Some(HelpTopic::Resolve), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("replay -h").unwrap(),
        Command::Help(Some(HelpTopic::Replay), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("replay --color=never --help").unwrap(),
        Command::Help(Some(HelpTopic::Replay), ColorChoice::Never)
    );
    assert_eq!(
        parse_line("weave -h").unwrap(),
        Command::Help(Some(HelpTopic::Weave), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("upgrade -h").unwrap(),
        Command::Help(Some(HelpTopic::Upgrade), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("upgrade --color=never --help").unwrap(),
        Command::Help(Some(HelpTopic::Upgrade), ColorChoice::Never)
    );
    assert_eq!(
        parse_line("upgrade --help --color=never").unwrap(),
        Command::Help(Some(HelpTopic::Upgrade), ColorChoice::Never)
    );
    assert_eq!(
        parse_line("prune -h").unwrap(),
        Command::Help(Some(HelpTopic::Prune), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("-c --help").unwrap(),
        Command::Help(Some(HelpTopic::Prune), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("search -h").unwrap(),
        Command::Help(Some(HelpTopic::Search), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("search --color=never --help").unwrap(),
        Command::Help(Some(HelpTopic::Search), ColorChoice::Never)
    );
    assert_eq!(
        parse_line("-s --help").unwrap(),
        Command::Help(Some(HelpTopic::Search), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("why -h").unwrap(),
        Command::Help(Some(HelpTopic::Why), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("show -h").unwrap(),
        Command::Help(Some(HelpTopic::Show), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("sync -h").unwrap(),
        Command::Help(Some(HelpTopic::Sync), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("sync --color=never --help").unwrap(),
        Command::Help(Some(HelpTopic::Sync), ColorChoice::Never)
    );
    assert_eq!(
        parse_line("completions -h").unwrap(),
        Command::Help(Some(HelpTopic::Completions), ColorChoice::Auto)
    );
    assert_eq!(
        parse_line("completions --color=never --help").unwrap(),
        Command::Help(Some(HelpTopic::Completions), ColorChoice::Never)
    );
    // `sniff_color_choice` picks up `--color=...` even on failing parse-error command lines.
    assert_eq!(
        sniff_color_choice(
            &["-pvuDN", "--color=never", "-C", "foo"]
                .into_iter()
                .map(OsString::from)
                .collect::<Vec<_>>()
        ),
        ColorChoice::Never
    );
    assert_eq!(
        sniff_color_choice(
            &["resolve", "--color", "n", "--bogus"]
                .into_iter()
                .map(OsString::from)
                .collect::<Vec<_>>()
        ),
        ColorChoice::Never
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

    // Compact top-level help lists all canonical subcommands & emerge shorthands.
    let top = render_help(None);
    let top_lines = top.lines().count();
    assert!(
        (22..=46).contains(&top_lines),
        "top-level help should stay compact, got {top_lines}:\n{top}"
    );
    for sub in SUBCOMMANDS {
        assert!(top.contains(sub.name), "top help missing {}", sub.name);
        let sub_help = render_help(Some(sub.topic));
        assert!(
            sub_help.contains(&format!("Usage: mortis {}", sub.usage)),
            "{}: {sub_help}",
            sub.name
        );
        assert!(
            sub_help.contains("Common options:"),
            "{}: missing Common options section",
            sub.name
        );
    }
    assert!(render_help(Some(HelpTopic::Weave)).contains("Advanced / Plumbing"));
    assert!(render_help(Some(HelpTopic::Fetch)).contains("--solver"));
    assert!(!render_help(Some(HelpTopic::Fetch)).contains("--merge"));
    assert!(render_help(Some(HelpTopic::Weave)).contains("--merge"));
    assert!(render_help(Some(HelpTopic::Weave)).contains("Merge backend [default: native]"));
    assert!(render_help(Some(HelpTopic::Upgrade)).contains("--merge"));
    assert!(render_help(Some(HelpTopic::Prune)).contains("--deselect"));
    for topic in [
        HelpTopic::Prune,
        HelpTopic::Weave,
        HelpTopic::Upgrade,
        HelpTopic::Resolve,
        HelpTopic::Fetch,
    ] {
        let help = render_help(Some(topic));
        let dd_line = help
            .lines()
            .find(|l| l.contains("--dynamic-deps=y|n"))
            .unwrap_or_else(|| panic!("{topic:?} help missing --dynamic-deps=y|n"));
        assert!(
            dd_line.contains("[default: y]"),
            "{topic:?} --dynamic-deps help must default to y: {dd_line}"
        );
    }
    assert!(render_help(Some(HelpTopic::Prune)).contains("--exclude"));
    assert!(top.contains("-pc / -ac"));
    assert!(top.contains("--deselect <atoms...>"));
    assert!(top.contains("--sync [repos...]"));
    assert!(top.contains("-f / -fuDN <targets>"));
    assert!(top.contains("-s / -S / -I <query>"));
    assert!(render_help(Some(HelpTopic::Deselect)).contains("Usage: mortis --deselect"));
    assert!(!render_help(Some(HelpTopic::Deselect)).contains("--merge"));
    assert!(!render_help(Some(HelpTopic::Resolve)).contains("--ask"));
    assert!(!render_help(Some(HelpTopic::Resolve)).contains("--merge"));
    assert!(render_help(Some(HelpTopic::Completions)).contains("fish"));

    // Drift-guard: every declared --long and -short flag in `flag_spec::FLAGS`
    // must be genuinely accepted by `args::parse` in every scope it declares.
    let dummy_value = |kind: ValueKind| -> Option<&'static str> {
        match kind {
            ValueKind::None
            | ValueKind::OptBoolYn
            | ValueKind::OptChoices(_)
            | ValueKind::OptNum => None,
            ValueKind::BoolYn => Some("y"),
            ValueKind::Choices(choices) => Some(choices[0].0),
            ValueKind::Dir => Some("/tmp"),
            ValueKind::File => Some("plan.json"),
            ValueKind::Num => Some("4"),
            ValueKind::Float => Some("2.5"),
            ValueKind::RepoOverride => Some("gentoo=/tmp/repo"),
            ValueKind::RepoName => Some("gentoo"),
            ValueKind::UseFlag => Some("ssl"),
            ValueKind::Atom => Some("app-misc/hello"),
            ValueKind::Text => Some("-interactive"),
        }
    };
    for &(scope, subcmd, needs_target) in &[
        (RESOLVE, "resolve", true),
        (REPLAY, "replay", true),
        (WEAVE, "weave", true),
        (UPGRADE, "upgrade", false),
        (PRUNE, "prune", false),
        (CONFIG, "config", true),
        (DESELECT, "--deselect", true),
        (FETCH, "fetch", true),
        (SYNC, "sync", false),
        (SEARCH, "search", true),
        (WHY, "why", true),
        (DEPS, "deps", true),
        (SHOW, "show", true),
        (FILES, "files", true),
        (BELONGS, "belongs", true),
        (USE, "use", true),
        (DOCTOR, "doctor", false),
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
                let mut argv = vec![OsString::from(subcmd)];
                if flag.long == "skipfirst" {
                    argv.push(OsString::from("--resume"));
                } else if flag.long == "raw-paths" {
                    argv.push(OsString::from("--dump-snapshot"));
                    argv.push(OsString::from("snap.json.zst"));
                }
                argv.push(OsString::from(&tok));
                if let Some(val) = dummy_value(flag.value_kind) {
                    argv.push(OsString::from(val));
                }
                if needs_target && !matches!(flag.long, "plan" | "resume" | "skipfirst") {
                    argv.push(OsString::from(if scope == CONFIG {
                        "app-misc/hello"
                    } else if scope == REPLAY {
                        "bundle.json.zst"
                    } else {
                        "@world"
                    }));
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

#[test]
fn v04_sync_autounmask_and_no_hooks_flags_parse_cleanly() {
    use crate::hook_exec::AutounmaskContinue;
    use crate::sync::DEFAULT_SYNC_JOBS;

    // `mortis sync` defaults and flags.
    let s0 = sync_cmd("sync").unwrap();
    assert!(s0.repos.is_empty() && s0.jobs == DEFAULT_SYNC_JOBS && !s0.dry_run && !s0.json);
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let sj =
        sync_cmd("sync -j -p --json --color=n --repo-override gentoo=/r gentoo overlay").unwrap();
    assert_eq!(sj.jobs, cpus);
    assert!(sj.dry_run && sj.json && sj.color == ColorChoice::Never);
    assert_eq!(sj.repos, ["gentoo", "overlay"]);
    assert_eq!(
        sj.paths.repo_overrides,
        [("gentoo".into(), PathBuf::from("/r"))]
    );
    assert_eq!(sync_cmd("sync -j 2").unwrap().jobs, 2);
    assert!(sync_cmd("sync -j 0").is_err());
    assert!(
        sync_cmd("sync -C gentoo")
            .unwrap_err()
            .contains("intentionally omitted")
    );

    // `upgrade --sync` is accepted on `upgrade` and rejected on `weave` / `resolve`.
    let upg = weave("upgrade --sync --autounmask-write --autounmask-continue=y --autounmask-license=n --no-hooks").unwrap();
    assert!(upg.sync && upg.no_hooks);
    assert!(upg.autounmask.write && !upg.autounmask.license);
    assert_eq!(upg.autounmask.continue_mode, AutounmaskContinue::Yes);
    assert!(
        upg.explicit.autounmask_write
            && upg.explicit.autounmask_continue
            && upg.explicit.autounmask_license
    );
    assert!(weave("weave --sync @world").is_err());
    assert!(resolve("resolve --sync @world").is_err());

    // Bare `--autounmask-continue` = Yes; default = Auto; top-level shorthand works.
    let top = weave("--autounmask-write=y --autounmask-continue --no-hooks app-misc/foo").unwrap();
    assert!(top.autounmask.write && top.no_hooks);
    assert_eq!(top.autounmask.continue_mode, AutounmaskContinue::Yes);
    let auto_c = weave("weave --autounmask-continue=auto @world").unwrap();
    assert_eq!(auto_c.autounmask.continue_mode, AutounmaskContinue::Auto);
    assert!(weave("weave --autounmask-continue=maybe @world").is_err());

    // Explicit `--ask` + `--json` remains CLI parse error even with `--autounmask-write`.
    assert!(
        weave("--autounmask-write -a --json app-misc/foo")
            .unwrap_err()
            .contains("--ask cannot be combined")
    );

    // `--no-hooks` across resolve, fetch, prune, deselect.
    assert!(resolve("resolve --no-hooks @world").unwrap().no_hooks);
    assert!(fetch("fetch --no-hooks @world").unwrap().no_hooks);
    assert!(fetch("fetch -uDN --no-hooks @world").unwrap().no_hooks);
    assert!(
        fetch("fetch --solver=portage --no-hooks @world")
            .unwrap()
            .no_hooks
    );
    assert!(prune("prune --no-hooks").unwrap().no_hooks);
    assert!(
        deselect("--deselect --no-hooks app-misc/foo")
            .unwrap()
            .no_hooks
    );
}

#[test]
fn verbose_conflicts_and_backtrack_flags_parse_validate_and_scope_strictly() {
    use crate::flag_spec::{HelpTopic, render_help};

    // Accepted across resolve, weave, upgrade, fetch, and top-level shorthands.
    let r = resolve("resolve --verbose-conflicts --backtrack=30 @world").unwrap();
    assert!(r.request.graph.verbose_conflicts && r.explicit.verbose_conflicts);
    assert_eq!(r.backtrack, Some(30));

    let r_sep = resolve("resolve --backtrack 0 @world").unwrap();
    assert!(!r_sep.request.graph.verbose_conflicts && !r_sep.explicit.verbose_conflicts);
    assert_eq!(r_sep.backtrack, Some(0));

    let w = weave("weave --verbose-conflicts --backtrack 30 @world").unwrap();
    assert!(w.request.graph.verbose_conflicts && w.explicit.verbose_conflicts);
    assert_eq!(w.backtrack, Some(30));

    let u = weave("upgrade --verbose-conflicts --backtrack=0").unwrap();
    assert!(u.request.graph.verbose_conflicts && u.explicit.verbose_conflicts);
    assert_eq!(u.backtrack, Some(0));

    let top = weave("-pvuDN --verbose-conflicts --backtrack 10 --backtrack=45 @world").unwrap();
    assert!(top.request.graph.verbose_conflicts && top.backtrack == Some(45));

    let f = fetch("fetch --verbose-conflicts --backtrack=30 @world").unwrap();
    let PlanInput::Native {
        request: fq,
        explicit: fe,
        backtrack: fb,
        ..
    } = f.plan
    else {
        panic!("expected native fetch plan");
    };
    assert!(fq.graph.verbose_conflicts && fe.verbose_conflicts && fb == Some(30));

    let f_short = fetch("-f --backtrack 12 --verbose-conflicts @world").unwrap();
    let PlanInput::Native {
        request: fsq,
        backtrack: fsb,
        ..
    } = f_short.plan
    else {
        panic!("expected native fetch plan");
    };
    assert!(fsq.graph.verbose_conflicts && fsb == Some(12));

    // `--solver=portage` forwards both flags verbatim to probe.py.
    let f_probe =
        fetch("fetch --solver=portage --verbose-conflicts --backtrack 30 @world").unwrap();
    assert_eq!(
        f_probe.plan,
        probe(&["--verbose-conflicts", "--backtrack", "30", "@world"])
    );

    // Invalid forms: pure boolean `--verbose-conflicts` rejects values; `--backtrack` requires non-negative int.
    for (line, needle) in [
        ("resolve --verbose-conflicts=y @world", "unexpected"),
        ("resolve --backtrack=abc @world", "non-negative integer"),
        ("resolve --backtrack abc @world", "non-negative integer"),
        ("resolve --backtrack=-1 @world", "non-negative integer"),
        ("resolve --backtrack -1 @world", "non-negative integer"),
        ("resolve --backtrack= @world", "non-negative integer"),
        ("weave --backtrack @world", "non-negative integer"),
        ("upgrade --backtrack=abc", "non-negative integer"),
        ("fetch --backtrack=abc @world", "non-negative integer"),
    ] {
        let err = parse_line(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }

    // Rejected on non-solver subcommands (sync, prune, deselect, query, doctor, completions).
    for bad in [
        "sync --verbose-conflicts",
        "sync --backtrack=30",
        "--sync --verbose-conflicts",
        "--sync --backtrack=30",
        "prune --verbose-conflicts",
        "prune --backtrack=30",
        "-pc --verbose-conflicts",
        "-pc --backtrack 30",
        "--deselect --verbose-conflicts app-misc/foo",
        "--deselect --backtrack=30 app-misc/foo",
        "search --verbose-conflicts foo",
        "search --backtrack=30 foo",
        "why --verbose-conflicts foo",
        "deps --backtrack=30 foo",
        "show --verbose-conflicts foo",
        "files --backtrack=30 foo",
        "belongs --verbose-conflicts /bin/sh",
        "use --backtrack=30 ssl",
        "doctor --verbose-conflicts",
        "completions --backtrack=30 bash",
    ] {
        assert!(parse_line(bad).is_err(), "{bad:?} should be rejected");
    }

    // Help text includes both flags on solver subcommands only.
    for topic in [
        HelpTopic::Resolve,
        HelpTopic::Weave,
        HelpTopic::Upgrade,
        HelpTopic::Fetch,
    ] {
        let h = render_help(Some(topic));
        assert!(h.contains("--verbose-conflicts"), "{topic:?}: {h}");
        assert!(h.contains("--backtrack=<N>"), "{topic:?}: {h}");
    }
    for topic in [HelpTopic::Sync, HelpTopic::Prune, HelpTopic::Search] {
        let h = render_help(Some(topic));
        assert!(!h.contains("--verbose-conflicts"), "{topic:?}: {h}");
        assert!(!h.contains("--backtrack"), "{topic:?}: {h}");
    }
}

#[test]
fn raw_paths_requires_dump_snapshot() {
    for bad in [
        "resolve --raw-paths @world",
        "prune --raw-paths",
        "prune -p --raw-paths",
        "-pc --raw-paths",
    ] {
        let err = parse_line(bad).unwrap_err();
        assert!(
            err.contains("--raw-paths requires --dump-snapshot"),
            "{bad:?}: unexpected error: {err}"
        );
    }

    let ok_res = resolve("resolve --raw-paths --dump-snapshot /tmp/out.zst @world").unwrap();
    assert_eq!(ok_res.dump_snapshot, Some(PathBuf::from("/tmp/out.zst")));
    assert!(ok_res.raw_paths);

    let ok_prune = prune("prune --raw-paths --dump-snapshot=/tmp/dep.zst").unwrap();
    assert_eq!(ok_prune.dump_snapshot, Some(PathBuf::from("/tmp/dep.zst")));
    assert!(ok_prune.raw_paths);
}
