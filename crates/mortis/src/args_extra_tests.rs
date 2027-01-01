//! Unit tests for `args_extra` (query subcommands, top-level search/sync/fetch
//! shortcuts, and repeatable filter-atom flags).

use std::ffi::OsString;
use std::path::PathBuf;

use crate::args::{Command, Output, PlanInput, SearchScope, Verbosity, parse};
use crate::flag_spec::HelpTopic;
use crate::output::ColorChoice;

fn parse_tokens(tokens: &[&str]) -> Result<Command, String> {
    parse(tokens.iter().map(OsString::from)).map_err(|e| e.to_string())
}

fn parse_line(line: &str) -> Result<Command, String> {
    parse(line.split_whitespace().map(OsString::from)).map_err(|e| e.to_string())
}

#[test]
fn files_belongs_use_and_doctor_subcommands_parse_cleanly() {
    let Command::Files(f) =
        parse_line("files -v --json --root /mnt --config-root /cr --color=n ripgrep").unwrap()
    else {
        panic!("expected Files");
    };
    assert_eq!(f.target, "ripgrep");
    assert!(f.json && f.verbosity == Verbosity::Verbose && f.color == ColorChoice::Never);
    assert_eq!(f.paths.root.as_deref(), Some("/mnt".as_ref()));
    assert_eq!(f.paths.config_root.as_deref(), Some("/cr".as_ref()));

    let Command::Belongs(b) = parse_line("belongs -q --root /mnt /usr/bin/rg /usr/bin/fd").unwrap()
    else {
        panic!("expected Belongs");
    };
    assert_eq!(b.queries, ["/usr/bin/rg", "/usr/bin/fd"]);
    assert_eq!(b.verbosity, Verbosity::Quiet);
    assert_eq!(b.paths.root.as_deref(), Some("/mnt".as_ref()));

    let Command::Use(u) = parse_line("use --json --repo-override gentoo=/r wayland").unwrap()
    else {
        panic!("expected Use");
    };
    assert_eq!(u.flag, "wayland");
    assert!(u.json);
    assert_eq!(
        u.paths.repo_overrides,
        [("gentoo".into(), PathBuf::from("/r"))]
    );

    let Command::Doctor(d) =
        parse_line("doctor -v --json --ignore-default-opts --repo-override ov=/ov").unwrap()
    else {
        panic!("expected Doctor");
    };
    assert!(d.json && d.verbosity == Verbosity::Verbose && d.explicit.ignore_default_opts);
    assert_eq!(
        d.paths.repo_overrides,
        [("ov".into(), PathBuf::from("/ov"))]
    );

    for (line, topic) in [
        ("files -h", HelpTopic::Files),
        ("belongs --help", HelpTopic::Belongs),
        ("use -h", HelpTopic::Use),
        ("doctor --help", HelpTopic::Doctor),
    ] {
        assert_eq!(
            parse_line(line).unwrap(),
            Command::Help(Some(topic), ColorChoice::Auto)
        );
    }

    for (line, needle) in [
        ("files", "missing package target"),
        ("files a b", "unexpected"),
        ("files --repo-override g=/r ripgrep", "repo-override"),
        ("files -C ripgrep", "intentionally omitted"),
        ("belongs", "missing file path query"),
        ("belongs --repo-override g=/r /bin/sh", "repo-override"),
        ("use", "missing USE flag name"),
        ("use a b", "unexpected"),
        ("doctor extra", "unexpected"),
        ("doctor -C", "intentionally omitted"),
    ] {
        let err = parse_line(line).unwrap_err();
        assert!(err.contains(needle), "{line:?}: {err}");
    }
}

#[test]
fn search_filters_and_top_level_search_triggers_route_accurately() {
    let Command::Search(s) =
        parse_line("search -I -u -r overlay --overlay --world -U wayland -e --compact ripgrep")
            .unwrap()
    else {
        panic!("expected Search");
    };
    assert_eq!(s.scope, SearchScope::NameAndDesc);
    assert!(
        s.installed_only && s.upgradable && s.overlay_only && s.world_only && s.exact && s.compact
    );
    assert_eq!(s.repo.as_deref(), Some("overlay"));
    assert_eq!(s.use_flag.as_deref(), Some("wayland"));
    assert_eq!(s.queries, ["ripgrep"]);

    // `--upgradable` implicitly sets `installed_only = true` and allows empty queries.
    let Command::Search(upg) = parse_line("search --upgradable").unwrap() else {
        panic!("expected Search");
    };
    assert!(upg.upgradable && upg.installed_only && upg.queries.is_empty());

    // Every filter permits empty queries; non-filter modifiers alone do not.
    for ok_line in [
        "search -I",
        "search -u",
        "search -r gentoo",
        "search --overlay",
        "search --world",
        "search -U ssl",
        "-I",
        "-Iu",
        "--installed",
        "--upgradable",
        "--overlay",
        "--repo gentoo",
        "--repo=gentoo",
    ] {
        let Command::Search(sa) = parse_line(ok_line).unwrap() else {
            panic!("expected Search for {ok_line:?}");
        };
        assert!(sa.queries.is_empty(), "{ok_line:?}: {sa:?}");
    }
    assert!(
        parse_line("search --exact")
            .unwrap_err()
            .contains("missing search query")
    );
    assert!(
        parse_line("search --compact")
            .unwrap_err()
            .contains("missing search query")
    );
    assert!(
        parse_tokens(&["search", "--repo", ""])
            .unwrap_err()
            .contains("non-empty repository name")
    );
    assert!(
        parse_tokens(&["search", "--use", ""])
            .unwrap_err()
            .contains("non-empty USE flag name")
    );

    // Top-level scope selection: `-S` -> NameAndDesc, `-s`/`-I`/`--installed` -> NameOnly,
    // `--upgradable`/`--overlay`/`--repo` -> NameAndDesc.
    let Command::Search(ti) = parse_line("-I gcc").unwrap() else {
        panic!("expected Search");
    };
    assert!(ti.installed_only && ti.scope == SearchScope::NameOnly && ti.queries == ["gcc"]);

    let Command::Search(til) = parse_line("--installed gcc").unwrap() else {
        panic!("expected Search");
    };
    assert!(til.installed_only && til.scope == SearchScope::NameOnly);

    let Command::Search(tis) = parse_line("-I -S gcc").unwrap() else {
        panic!("expected Search");
    };
    assert!(tis.installed_only && tis.scope == SearchScope::NameAndDesc);

    let Command::Search(trepo) = parse_line("--repo=overlay rust").unwrap() else {
        panic!("expected Search");
    };
    assert_eq!(trepo.repo.as_deref(), Some("overlay"));
    assert_eq!(trepo.scope, SearchScope::NameAndDesc);
    assert_eq!(trepo.queries, ["rust"]);

    // `--repo-override` MUST NEVER trigger search mode, nor `-u`/`-U`/`-e`.
    for weave_line in [
        "--repo-override gentoo=/tmp/g -pv @world",
        "--repo-override=gentoo=/tmp/g -pv @world",
        "-u @world",
        "-U @world",
        "-e @world",
        "--config-root /tmp/--repo -pv @world",
    ] {
        assert!(
            matches!(parse_line(weave_line).unwrap(), Command::Weave(_)),
            "expected Weave for {weave_line:?}"
        );
    }
}

#[test]
fn top_level_sync_and_fetchonly_shortcuts_route_with_strict_precedence() {
    let Command::Sync(s1) = parse_line("--sync").unwrap() else {
        panic!("expected Sync");
    };
    assert!(s1.repos.is_empty() && !s1.dry_run && !s1.json);

    let Command::Sync(s2) = parse_line("--sync -p -v -j 2 --json gentoo").unwrap() else {
        panic!("expected Sync");
    };
    assert!(s2.dry_run && s2.json && s2.jobs == 2 && s2.verbosity == Verbosity::Verbose);
    assert_eq!(s2.repos, ["gentoo"]);
    assert_eq!(
        parse_line("--sync --help").unwrap(),
        Command::Help(Some(HelpTopic::Sync), ColorChoice::Auto)
    );

    // `--sync` with weave-only flags must NOT route to `sync` (falls through to weave error).
    for mixed in [
        "--sync -uDN @world",
        "--sync -a @world",
        "--sync -y @world",
        "--sync -g @world",
        "--sync --autounmask-write @world",
        "--sync -l 4.0 @world",
    ] {
        assert!(parse_line(mixed).is_err(), "{mixed:?} should fail on weave");
    }
    assert!(matches!(
        parse_line("--config-root /tmp/--sync -pv @world").unwrap(),
        Command::Weave(_)
    ));

    // `-f` / `--fetchonly` / `-fuDN` route to `fetch` (native solver).
    let Command::Fetch(f1) = parse_line("-fuDN @world").unwrap() else {
        panic!("expected Fetch");
    };
    let PlanInput::Native { request: r1, .. } = f1.plan else {
        panic!("expected Native fetch plan");
    };
    assert!(r1.upgrade.update && r1.upgrade.deep && r1.upgrade.newuse && r1.targets == ["@world"]);

    let Command::Fetch(f2) = parse_line("-f -j4 -p --exclude dev-lang/rust -uDN @world").unwrap()
    else {
        panic!("expected Fetch");
    };
    assert!(f2.dry_run && f2.jobs == 4);
    let PlanInput::Native { request: r2, .. } = f2.plan else {
        panic!("expected Native fetch plan");
    };
    assert!(
        r2.upgrade.update
            && r2.upgrade.deep
            && r2.upgrade.newuse
            && r2.selection.exclude == ["dev-lang/rust"]
    );

    let Command::Fetch(f3) = parse_line("-fuDNj6 --json --dry-run @world").unwrap() else {
        panic!("expected Fetch");
    };
    assert!(f3.dry_run && f3.jobs == 6 && f3.output == Output::Json);

    let Command::Fetch(f4) = parse_line("--fetchonly -g @world").unwrap() else {
        panic!("expected Fetch");
    };
    let PlanInput::Native { request: r4, .. } = f4.plan else {
        panic!("expected Native fetch plan");
    };
    assert!(r4.binpkg.getbinpkg && r4.binpkg.usepkg);

    assert_eq!(
        parse_line("-f --help").unwrap(),
        Command::Help(Some(HelpTopic::Fetch), ColorChoice::Auto)
    );
    // `-c` takes priority over `-f` / `--sync`, and `-j` value tails never trigger `-f`.
    assert!(matches!(
        parse_line("--config-root /tmp/-f -pv @world").unwrap(),
        Command::Weave(_)
    ));
    assert!(parse_line("weave -f @world").is_err());
    assert!(parse_line("resolve -f @world").is_err());
}

#[test]
fn exclude_include_and_live_filter_flags_parse_across_solver_commands() {
    let Command::Resolve(r) = parse_tokens(&[
        "resolve",
        "--exclude",
        "dev-lang/rust sys-kernel/gentoo-sources",
        "--exclude=app-misc/foo",
        "--usepkg-exclude",
        "sys-apps/*",
        "--usepkg-include",
        "dev-libs/bar",
        "--getbinpkg-exclude",
        "net-misc/curl",
        "--getbinpkg-include",
        "dev-util/*",
        "--usepkg-exclude-live=y",
        "@world",
    ])
    .unwrap() else {
        panic!("expected Resolve");
    };
    assert_eq!(
        r.request.selection.exclude,
        ["dev-lang/rust", "sys-kernel/gentoo-sources", "app-misc/foo"]
    );
    assert_eq!(r.request.selection.usepkg_exclude, ["sys-apps/*"]);
    assert_eq!(r.request.selection.usepkg_include, ["dev-libs/bar"]);
    assert_eq!(r.request.selection.getbinpkg_exclude, ["net-misc/curl"]);
    assert_eq!(r.request.selection.getbinpkg_include, ["dev-util/*"]);
    assert_eq!(r.request.selection.usepkg_exclude_live, Some(true));
    assert!(r.explicit.usepkg_exclude_live);

    // Bare `--usepkg-exclude-live` defaults to `true`; `=n` sets `false`.
    let Command::Weave(w) =
        parse_line("upgrade --exclude dev-lang/rust --usepkg-exclude-live --getbinpkg-exclude foo")
            .unwrap()
    else {
        panic!("expected Weave");
    };
    assert_eq!(w.request.selection.exclude, ["dev-lang/rust"]);
    assert_eq!(w.request.selection.getbinpkg_exclude, ["foo"]);
    assert_eq!(w.request.selection.usepkg_exclude_live, Some(true));

    let Command::Weave(wn) = parse_line("weave --usepkg-exclude-live=n @world").unwrap() else {
        panic!("expected Weave");
    };
    assert_eq!(wn.request.selection.usepkg_exclude_live, Some(false));

    // `fetch` merges pre-emerge_args and post-emerge_args filters in order.
    let Command::Fetch(f) = parse_line(
        "fetch --exclude first/a --usepkg-exclude-live=n -uDN --exclude second/b --usepkg-include inc/c @world",
    )
    .unwrap() else {
        panic!("expected Fetch");
    };
    let PlanInput::Native {
        request: freq,
        explicit: fexp,
        ..
    } = f.plan
    else {
        panic!("expected Native fetch");
    };
    assert_eq!(freq.selection.exclude, ["first/a", "second/b"]);
    assert_eq!(freq.selection.usepkg_include, ["inc/c"]);
    assert_eq!(freq.selection.usepkg_exclude_live, Some(false));
    assert!(fexp.usepkg_exclude_live);

    // Non-empty atom validation and `--plan` conflict rejection.
    for (argv, needle) in [
        (
            vec!["resolve", "--exclude", "", "@world"],
            "non-empty package atom",
        ),
        (
            vec!["resolve", "--exclude", "   ", "@world"],
            "non-empty package atom",
        ),
        (
            vec!["weave", "--usepkg-exclude", "", "@world"],
            "non-empty package atom",
        ),
        (
            vec!["weave", "--usepkg-include", "", "@world"],
            "non-empty package atom",
        ),
        (
            vec!["fetch", "--getbinpkg-exclude", "", "@world"],
            "non-empty package atom",
        ),
        (
            vec!["fetch", "--getbinpkg-include", "", "@world"],
            "non-empty package atom",
        ),
        (
            vec!["resolve", "--usepkg-exclude-live=maybe", "@world"],
            "expected y or n",
        ),
        (
            vec!["fetch", "--exclude", "foo", "--plan", "x.json"],
            "cannot be combined",
        ),
    ] {
        let err = parse_tokens(&argv).unwrap_err();
        assert!(err.contains(needle), "{argv:?}: {err}");
    }
}
