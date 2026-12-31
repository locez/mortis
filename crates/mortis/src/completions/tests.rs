use std::fs;

use super::*;

fn vec_s(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn values(items: &[Candidate]) -> Vec<&str> {
    items.iter().map(|c| c.value.as_str()).collect()
}

#[test]
fn scripts_contain_expected_shell_hooks() {
    assert!(script(Shell::Fish).contains("mortis __complete fish"));
    assert!(script(Shell::Fish).contains(" -f -k -a "));
    assert!(script(Shell::Fish).contains("test \"$tokens[2]\" = belongs"));
    assert!(script(Shell::Zsh).starts_with("#compdef mortis"));
    assert!(script(Shell::Zsh).contains("mortis __complete zsh"));
    assert!(script(Shell::Zsh).contains("compadd -U -Q -V mortis-prefix"));
    assert!(script(Shell::Zsh).contains("compadd -U -Q -V mortis "));
    assert!(script(Shell::Zsh).contains("if [[ \"${funcstack[1]}\" == \"_mortis\" ]]"));
    assert!(script(Shell::Zsh).contains("\"${words[2]}\" == \"belongs\""));
    assert!(script(Shell::Bash).contains("complete -F _mortis mortis"));
    assert!(script(Shell::Bash).contains("mortis __complete bash"));
    assert!(script(Shell::Bash).contains("[[ \"$prev\" == \"=\""));
    assert!(script(Shell::Bash).contains("\"${COMP_WORDS[1]}\" == \"belongs\""));
    assert!(script(Shell::Bash).contains("prefix_matches"));
    assert!(script(Shell::Bash).contains("bare_pkg_matches"));
}

#[test]
fn completes_subcommands_flags_option_values_and_shells() {
    let root = complete_words(&vec_s(&["mortis", ""]), None, None);
    let root_vals = values(&root);
    for sub in [
        "upgrade",
        "weave",
        "prune",
        "resolve",
        "replay",
        "fetch",
        "sync",
        "search",
        "why",
        "show",
        "files",
        "belongs",
        "use",
        "doctor",
        "completions",
    ] {
        assert!(root_vals.contains(&sub), "{root_vals:?}");
    }

    // New flags: -y/--yes, --color=, -s/-S/--search/--searchdesc/--installed.
    let top_yes = complete_words(&vec_s(&["mortis", "--y"]), None, None);
    assert_eq!(values(&top_yes), ["--yes"]);
    let top_s = complete_words(&vec_s(&["mortis", "-s"]), None, None);
    assert_eq!(values(&top_s), ["-s"]);
    let top_big_s = complete_words(&vec_s(&["mortis", "-S"]), None, None);
    assert_eq!(values(&top_big_s), ["-S"]);
    let color_inline = complete_words(&vec_s(&["mortis", "show", "--color="]), None, None);
    assert_eq!(
        values(&color_inline),
        [
            "--color=auto",
            "--color=y",
            "--color=n",
            "--color=always",
            "--color=never"
        ]
    );
    let color_bash = complete_words(&vec_s(&["mortis", "why", "--color", "=", "a"]), None, None);
    assert_eq!(values(&color_bash), ["auto", "always"]);
    let search_inst = complete_words(&vec_s(&["mortis", "search", "--ins"]), None, None);
    assert_eq!(values(&search_inst), ["--installed"]);

    // Context-aware flags: fetch gets --solver=, weave gets --ask/--merge=, prune gets --deselect/--exclude.
    let fetch_f = complete_words(&vec_s(&["mortis", "fetch", "--s"]), None, None);
    assert!(values(&fetch_f).contains(&"--solver="), "{fetch_f:?}");
    let weave_f = complete_words(&vec_s(&["mortis", "weave", "--a"]), None, None);
    assert!(values(&weave_f).contains(&"--ask"), "{weave_f:?}");
    let weave_m = complete_words(&vec_s(&["mortis", "weave", "--m"]), None, None);
    assert_eq!(values(&weave_m), ["--merge="]);
    let prune_f = complete_words(&vec_s(&["mortis", "prune", "--d"]), None, None);
    assert!(values(&prune_f).contains(&"--depclean"), "{prune_f:?}");
    assert!(values(&prune_f).contains(&"--deselect"), "{prune_f:?}");
    assert!(values(&prune_f).contains(&"--dynamic-deps="), "{prune_f:?}");
    assert!(values(&prune_f).contains(&"--dry-run"), "{prune_f:?}");
    let dd_inline = complete_words(&vec_s(&["mortis", "prune", "--dynamic-deps="]), None, None);
    assert_eq!(values(&dd_inline), ["--dynamic-deps=y", "--dynamic-deps=n"]);
    let dd_sep = complete_words(
        &vec_s(&["mortis", "prune", "--dynamic-deps", ""]),
        None,
        None,
    );
    assert_eq!(values(&dd_sep), ["y", "n"]);
    let dd_bash = complete_words(
        &vec_s(&["mortis", "prune", "--dynamic-deps", "=", "n"]),
        None,
        None,
    );
    assert_eq!(values(&dd_bash), ["n"]);
    let weave_dd = complete_words(&vec_s(&["mortis", "weave", "--dyn"]), None, None);
    assert_eq!(values(&weave_dd), ["--dynamic-deps="]);
    let res_dd = complete_words(
        &vec_s(&["mortis", "resolve", "--dynamic-deps="]),
        None,
        None,
    );
    assert_eq!(values(&res_dd), ["--dynamic-deps=y", "--dynamic-deps=n"]);
    let res_rb = complete_words(
        &vec_s(&["mortis", "resolve", "--rebuilt-binaries="]),
        None,
        None,
    );
    assert_eq!(
        values(&res_rb),
        ["--rebuilt-binaries=y", "--rebuilt-binaries=n"]
    );
    let res_bcd = complete_words(
        &vec_s(&["mortis", "weave", "--binpkg-changed-deps="]),
        None,
        None,
    );
    assert_eq!(
        values(&res_bcd),
        ["--binpkg-changed-deps=y", "--binpkg-changed-deps=n"]
    );
    let res_ask = complete_words(&vec_s(&["mortis", "resolve", "--ask"]), None, None);
    assert!(res_ask.is_empty(), "{res_ask:?}");
    let res_dump = complete_words(&vec_s(&["mortis", "resolve", "--dump"]), None, None);
    assert_eq!(values(&res_dump), ["--dump-snapshot"]);
    let prune_dump = complete_words(&vec_s(&["mortis", "prune", "--dump"]), None, None);
    assert_eq!(values(&prune_dump), ["--dump-snapshot"]);
    let replay_flags = complete_words(&vec_s(&["mortis", "replay", "--"]), None, None);
    let rvals = values(&replay_flags);
    assert!(
        rvals.contains(&"--json")
            && rvals.contains(&"--tree")
            && rvals.contains(&"--verbose-conflicts")
            && !rvals.contains(&"--root")
            && !rvals.contains(&"--config-root"),
        "{rvals:?}"
    );
    let res_a = complete_words(&vec_s(&["mortis", "resolve", "--a"]), None, None);
    assert!(
        values(&res_a).contains(&"--accept-properties")
            && values(&res_a).contains(&"--accept-restrict")
            && values(&res_a).contains(&"--autounmask-keep-masks")
            && !values(&res_a).contains(&"--ask")
            && !values(&res_a).contains(&"--autounmask-write"),
        "{res_a:?}"
    );
    let res_m = complete_words(&vec_s(&["mortis", "resolve", "--m"]), None, None);
    assert!(res_m.is_empty(), "{res_m:?}");
    let fetch_m = complete_words(&vec_s(&["mortis", "fetch", "--m"]), None, None);
    assert!(fetch_m.is_empty(), "{fetch_m:?}");

    // Top-level emerge shorthand completes weave + depclean flags.
    let top_f = complete_words(&vec_s(&["mortis", "--lo"]), None, None);
    assert!(values(&top_f).contains(&"--load-average"), "{top_f:?}");
    let top_dep = complete_words(&vec_s(&["mortis", "--dep"]), None, None);
    assert_eq!(values(&top_dep), ["--depclean"]);

    // Option values: --solver, --merge, --with-bdeps=, completions <shell>, and path deferral.
    let solver_v = complete_words(&vec_s(&["mortis", "fetch", "--solver", ""]), None, None);
    assert_eq!(values(&solver_v), ["native", "portage"]);
    let merge_v = complete_words(&vec_s(&["mortis", "weave", "--merge", ""]), None, None);
    assert_eq!(values(&merge_v), ["native", "portage"]);
    let merge_inline = complete_words(&vec_s(&["mortis", "upgrade", "--merge="]), None, None);
    assert_eq!(values(&merge_inline), ["--merge=native", "--merge=portage"]);
    let inline_v = complete_words(&vec_s(&["mortis", "weave", "--with-bdeps="]), None, None);
    assert_eq!(values(&inline_v), ["--with-bdeps=y", "--with-bdeps=n"]);
    // Bash COMP_WORDBREAKS splits `--opt=val` into `[..., "--opt", "=", "val"]`.
    let bash_eq = complete_words(
        &vec_s(&["mortis", "fetch", "--solver", "=", "n"]),
        None,
        None,
    );
    assert_eq!(values(&bash_eq), ["native"]);
    let bash_merge = complete_words(
        &vec_s(&["mortis", "weave", "--merge", "=", "p"]),
        None,
        None,
    );
    assert_eq!(values(&bash_merge), ["portage"]);
    let bash_yn = complete_words(
        &vec_s(&["mortis", "weave", "--with-bdeps", "=", ""]),
        None,
        None,
    );
    assert_eq!(values(&bash_yn), ["y", "n"]);
    let bash_dir = complete_words(
        &vec_s(&["mortis", "weave", "--config-root", "=", "/t"]),
        None,
        None,
    );
    assert!(bash_dir.is_empty());
    let shells = complete_words(&vec_s(&["mortis", "completions", ""]), None, None);
    assert_eq!(values(&shells), ["bash", "fish", "zsh"]);
    let path_def = complete_words(
        &vec_s(&["mortis", "weave", "--config-root", ""]),
        None,
        None,
    );
    assert!(path_def.is_empty());

    // Formatting: bash omits descriptions, fish/zsh include tab-separated descriptions.
    let bash_out = format_candidates(Shell::Bash, &shells);
    assert_eq!(bash_out, "bash\nfish\nzsh\n");
    let fish_out = format_candidates(Shell::Fish, &shells);
    assert!(fish_out.contains("fish\tFish shell completion script\n"));
}

#[test]
fn completes_fuzzy_repo_atoms_sets_and_vdb_prune_targets() {
    let dir = std::env::temp_dir().join(format!("mortis-comp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let sets_dir = dir.join("etc/portage/sets");
    let repos_dir = dir.join("etc/portage/repos.conf");
    let repo_a = dir.join("repos/gentoo");
    let repo_b = dir.join("repos/overlay");
    let vdb = dir.join("var/db/pkg");
    fs::create_dir_all(&sets_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::write(sets_dir.join("desktop"), "app-misc/foo\n").unwrap();
    fs::write(sets_dir.join(".hidden"), "ignored\n").unwrap();
    fs::write(
        repos_dir.join("repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[overlay]\nlocation = {}\n",
            repo_a.display(),
            repo_b.display()
        ),
    )
    .unwrap();
    for p in [
        repo_a.join("app-i18n/librime"),
        repo_a.join("app-i18n/fcitx-rime"),
        repo_a.join("app-i18n/opencc"),
        repo_a.join("app-portage/mortis-bin"),
        repo_a.join("sys-apps/ripgrep"),
        repo_a.join("www-client/firefox-bin"),
        repo_a.join("virtual/editor"),
        repo_a.join("metadata/md5-cache"),
        repo_a.join("profiles/default"),
        repo_b.join("app-i18n/librime-lua"),
        repo_b.join("dev-util/magpie-bin"),
        repo_b.join("dev-util/rime"),
        vdb.join("dev-util/magpie-bin-0.1.6465"),
        vdb.join("dev-build/autoconf-2.72-r7"),
        vdb.join("dev-build/autoconf-2.73-r2"),
        vdb.join("sys-apps/ripgrep-14.1.1"),
        vdb.join("sys-libs/libstdc++-v3-3.3.6-r2"),
        vdb.join("dev-util/-MERGING-transient-1.0"),
    ] {
        fs::create_dir_all(p).unwrap();
    }

    // @sets include built-ins + custom sets under --config-root (no hidden dotfiles).
    let sets = complete_words(
        &vec_s(&[
            "mortis",
            "weave",
            "--config-root",
            dir.to_str().unwrap(),
            "@",
        ]),
        None,
        Some(&dir),
    );
    let svals = values(&sets);
    assert!(
        svals.contains(&"@world") && svals.contains(&"@desktop"),
        "{svals:?}"
    );
    assert!(!svals.contains(&"@.hidden"), "{svals:?}");

    // Empty query returns fast sorted category list (skipping metadata/profiles).
    let cats = complete_words(&vec_s(&["mortis", "weave", ""]), Some(&dir), Some(&dir));
    assert_eq!(
        values(&cats),
        [
            "app-i18n/",
            "app-portage/",
            "dev-util/",
            "sys-apps/",
            "virtual/",
            "www-client/"
        ]
    );

    // 5-tier ranking on bare query `rime`:
    // Tier 0 exact `dev-util/rime` -> Tier 2 segment `app-i18n/fcitx-rime`
    // -> Tier 3 substring `app-i18n/librime`, `app-i18n/librime-lua`.
    let rime = complete_words(&vec_s(&["mortis", "weave", "rime"]), Some(&dir), Some(&dir));
    assert_eq!(
        values(&rime),
        [
            "dev-util/rime",
            "app-i18n/fcitx-rime",
            "app-i18n/librime",
            "app-i18n/librime-lua"
        ]
    );

    // Tier 3 substring (`grep` -> `sys-apps/ripgrep`, tagged `[installed]`).
    let grep = complete_words(&vec_s(&["mortis", "weave", "grep"]), Some(&dir), Some(&dir));
    assert_eq!(values(&grep), ["sys-apps/ripgrep"]);
    assert_eq!(grep[0].desc, "gentoo [installed]");

    // Tier 4 subsequence (`ffx` -> `www-client/firefox-bin`, `mbin` -> `mortis-bin`/`magpie-bin`).
    let ffx = complete_words(&vec_s(&["mortis", "weave", "ffx"]), Some(&dir), Some(&dir));
    assert_eq!(values(&ffx), ["www-client/firefox-bin"]);
    let mbin = complete_words(&vec_s(&["mortis", "weave", "mbin"]), Some(&dir), Some(&dir));
    assert!(
        values(&mbin).contains(&"app-portage/mortis-bin"),
        "{mbin:?}"
    );
    assert!(values(&mbin).contains(&"dev-util/magpie-bin"), "{mbin:?}");

    // Exact category + substring (`dev-util/pie`) and leading operator (`>=app-i18n/lib`).
    let pie = complete_words(
        &vec_s(&["mortis", "weave", "dev-util/pie"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&pie), ["dev-util/magpie-bin"]);
    assert_eq!(pie[0].desc, "overlay [installed]");
    let op_pkgs = complete_words(
        &vec_s(&["mortis", "resolve", ">=app-i18n/lib"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(
        values(&op_pkgs),
        [">=app-i18n/librime", ">=app-i18n/librime-lua"]
    );

    // Partial category (`app-p/mort`, `util/mag`).
    let part1 = complete_words(
        &vec_s(&["mortis", "weave", "app-p/mort"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&part1), ["app-portage/mortis-bin"]);
    let part2 = complete_words(
        &vec_s(&["mortis", "weave", "util/mag"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&part2), ["dev-util/magpie-bin"]);

    // VDB-only `prune` & `-ac` / `-pc` completion (empty -> all installed, skips `-MERGING-`).
    let prune_all = complete_words(&vec_s(&["mortis", "prune", ""]), Some(&dir), Some(&dir));
    assert_eq!(
        values(&prune_all),
        [
            "dev-build/autoconf",
            "dev-util/magpie-bin",
            "sys-apps/ripgrep",
            "sys-libs/libstdc++-v3"
        ]
    );
    for words in [
        vec_s(&["mortis", "config", ""]),
        vec_s(&["mortis", "-av", "--config", ""]),
    ] {
        let config = complete_words(&words, Some(&dir), Some(&dir));
        assert_eq!(values(&config), values(&prune_all));
    }
    assert_eq!(prune_all[0].desc, "installed: 2.72-r7, 2.73-r2");
    assert_eq!(prune_all[3].desc, "installed: 3.3.6-r2");

    // Top-level `-ac` / `-pc` dispatches to VDB-only completion + `--exclude` completes VDB atoms.
    let ac_mag = complete_words(&vec_s(&["mortis", "-ac", "mag"]), Some(&dir), Some(&dir));
    assert_eq!(values(&ac_mag), ["dev-util/magpie-bin"]);
    let pc_part = complete_words(
        &vec_s(&["mortis", "-pc", "util/pie"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&pc_part), ["dev-util/magpie-bin"]);
    let excl = complete_words(
        &vec_s(&["mortis", "prune", "--exclude", "rip"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&excl), ["sys-apps/ripgrep"]);
    let excl_eq = complete_words(
        &vec_s(&["mortis", "prune", "--exclude=rip"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&excl_eq), ["--exclude=sys-apps/ripgrep"]);

    // `why` completes strictly VDB-only (never uninstalled repo packages like opencc).
    let why_all = complete_words(&vec_s(&["mortis", "why", ""]), Some(&dir), Some(&dir));
    assert_eq!(
        values(&why_all),
        [
            "dev-build/autoconf",
            "dev-util/magpie-bin",
            "sys-apps/ripgrep",
            "sys-libs/libstdc++-v3"
        ]
    );
    let why_uninst = complete_words(&vec_s(&["mortis", "why", "opencc"]), Some(&dir), Some(&dir));
    assert!(why_uninst.is_empty(), "{why_uninst:?}");

    // `show` and `upgrade` prioritize VDB-installed packages ahead of uninstalled peers in same tier.
    // Both `app-portage/mortis-bin` (uninstalled) and `dev-util/magpie-bin` (installed) match `bin` at tier 2.
    let show_bin = complete_words(&vec_s(&["mortis", "show", "bin"]), Some(&dir), Some(&dir));
    assert_eq!(values(&show_bin)[0], "dev-util/magpie-bin");
    let upg_bin = complete_words(
        &vec_s(&["mortis", "upgrade", "bin"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&upg_bin)[0], "dev-util/magpie-bin");

    // `search --installed` completes VDB-only, while `-s` completes repo packages.
    let search_inst = complete_words(
        &vec_s(&["mortis", "search", "--installed", "opencc"]),
        Some(&dir),
        Some(&dir),
    );
    assert!(search_inst.is_empty(), "{search_inst:?}");
    let search_repo = complete_words(&vec_s(&["mortis", "-s", "opencc"]), Some(&dir), Some(&dir));
    assert_eq!(values(&search_repo), ["app-i18n/opencc"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn completes_slots_versions_and_world_deselect_atoms() {
    let dir = std::env::temp_dir().join(format!("mortis-comp-spec-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let repos_dir = dir.join("etc/portage/repos.conf");
    let repo_a = dir.join("repos/gentoo");
    let repo_b = dir.join("repos/overlay");
    let vdb = dir.join("var/db/pkg");
    let world_dir = dir.join("var/lib/portage");
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&world_dir).unwrap();
    fs::write(
        repos_dir.join("repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[overlay]\nlocation = {}\n",
            repo_a.display(),
            repo_b.display()
        ),
    )
    .unwrap();

    // Repo A: md5-cache for autoconf (2.72-r7 slot 2.72, 2.73-r2 slot 2.73) and zlib (1.3.1 slot 0/1)
    // plus ebuild-only fallback for dev-libs/foo (1.0_rc1, 1.0, 1.0_p1).
    let ac_dir = repo_a.join("dev-build/autoconf");
    let ac_cache = repo_a.join("metadata/md5-cache/dev-build");
    let zl_dir = repo_a.join("sys-libs/zlib");
    let zl_cache = repo_a.join("metadata/md5-cache/sys-libs");
    let foo_dir = repo_a.join("dev-libs/foo");
    let mag_dir = repo_b.join("dev-util/magpie-bin");
    for d in [&ac_dir, &ac_cache, &zl_dir, &zl_cache, &foo_dir, &mag_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(ac_dir.join("autoconf-2.72-r7.ebuild"), "SLOT=\"2.72\"\n").unwrap();
    fs::write(ac_dir.join("autoconf-2.73-r2.ebuild"), "SLOT=\"2.73\"\n").unwrap();
    fs::write(ac_cache.join("autoconf-2.72-r7"), "EAPI=8\nSLOT=2.72\n").unwrap();
    fs::write(ac_cache.join("autoconf-2.73-r2"), "EAPI=8\nSLOT=2.73\n").unwrap();
    fs::write(zl_dir.join("zlib-1.3.1.ebuild"), "SLOT=\"0/1\"\n").unwrap();
    fs::write(zl_cache.join("zlib-1.3.1"), "EAPI=8\nSLOT=0/1\n").unwrap();
    fs::write(foo_dir.join("foo-1.0_rc1.ebuild"), "SLOT='1'\n").unwrap();
    fs::write(foo_dir.join("foo-1.0.ebuild"), "SLOT=\"2/2\"\n").unwrap();
    fs::write(foo_dir.join("foo-1.0_p1.ebuild"), "SLOT=2/3\n").unwrap();
    fs::write(mag_dir.join("magpie-bin-0.1.6465.ebuild"), "SLOT=\"0\"\n").unwrap();
    fs::write(mag_dir.join("magpie-bin-0.2.0.ebuild"), "SLOT=\"0\"\n").unwrap();

    // VDB entries (autoconf 2.72-r7 installed, magpie-bin 0.1.6465 installed, zlib 1.3.1 slot 0/1).
    for (cat, pf, slot) in [
        ("dev-build", "autoconf-2.72-r7", "2.72"),
        ("dev-util", "magpie-bin-0.1.6465", "0"),
        ("sys-libs", "zlib-1.3.1", "0/1"),
    ] {
        let p = vdb.join(cat).join(pf);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("SLOT"), format!("{slot}\n")).unwrap();
    }

    // @world contains only a subset of packages.
    fs::write(
        world_dir.join("world"),
        "dev-util/magpie-bin\ndev-build/autoconf:2.72\nsys-apps/ripgrep\n",
    )
    .unwrap();

    // 1. Slot completion on VDB (`prune` / `-ac`) and repos (`weave`).
    let vdb_slots = complete_words(
        &vec_s(&["mortis", "prune", "dev-build/autoconf:"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&vdb_slots), ["dev-build/autoconf:2.72"]);
    assert_eq!(vdb_slots[0].desc, "installed: 2.72-r7");

    let repo_slots = complete_words(
        &vec_s(&["mortis", "weave", "dev-build/autoconf:2."]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(
        values(&repo_slots),
        ["dev-build/autoconf:2.73", "dev-build/autoconf:2.72"]
    );
    assert!(repo_slots[1].desc.contains("[installed]"), "{repo_slots:?}");

    // Ebuild SLOT= fallback (no md5-cache for dev-libs/foo): main slots on `:`, subslots on `:2/`.
    let ebuild_slots = complete_words(
        &vec_s(&["mortis", "weave", "dev-libs/foo:"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&ebuild_slots), ["dev-libs/foo:2", "dev-libs/foo:1"]);
    let ebuild_subslots = complete_words(
        &vec_s(&["mortis", "weave", "dev-libs/foo:2/"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(
        values(&ebuild_subslots),
        ["dev-libs/foo:2/3", "dev-libs/foo:2/2"]
    );

    // Subslot prefix `sys-libs/zlib:0/`.
    let subslot = complete_words(
        &vec_s(&["mortis", "weave", "sys-libs/zlib:0/"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&subslot), ["sys-libs/zlib:0/1"]);

    // 2. Version completion sorted newest PMS version first (VDB and repos).
    let repo_vers = complete_words(
        &vec_s(&["mortis", "weave", "=dev-libs/foo-"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(
        values(&repo_vers),
        [
            "=dev-libs/foo-1.0_p1",
            "=dev-libs/foo-1.0",
            "=dev-libs/foo-1.0_rc1"
        ]
    );

    let ac_vers = complete_words(
        &vec_s(&["mortis", "weave", ">=dev-build/autoconf-2.7"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(
        values(&ac_vers),
        [
            ">=dev-build/autoconf-2.73-r2",
            ">=dev-build/autoconf-2.72-r7"
        ]
    );
    assert!(ac_vers[1].desc.contains("[installed]"), "{ac_vers:?}");

    let vdb_vers = complete_words(
        &vec_s(&["mortis", "-ac", "=dev-util/magpie-bin-"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&vdb_vers), ["=dev-util/magpie-bin-0.1.6465"]);

    // Disambiguation: `dev-util/magpie-` still completes package name, while `dev-util/magpie-bin-` completes versions.
    let pkg_dash = complete_words(
        &vec_s(&["mortis", "weave", "dev-util/magpie-"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&pkg_dash), ["dev-util/magpie-bin"]);
    let ver_dash = complete_words(
        &vec_s(&["mortis", "weave", "dev-util/magpie-bin-"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(
        values(&ver_dash),
        ["dev-util/magpie-bin-0.2.0", "dev-util/magpie-bin-0.1.6465"]
    );

    // 3. Standalone `--deselect` completes ONLY `@world` atoms (and top-level `-a --des` completes `--deselect`).
    let top_des = complete_words(&vec_s(&["mortis", "-a", "--des"]), None, None);
    assert_eq!(values(&top_des), ["--deselect"]);

    let world_all = complete_words(
        &vec_s(&["mortis", "--deselect", ""]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(
        values(&world_all),
        [
            "dev-build/autoconf:2.72",
            "dev-util/magpie-bin",
            "sys-apps/ripgrep"
        ]
    );
    assert_eq!(world_all[0].desc, "@world");

    let world_mag = complete_words(
        &vec_s(&["mortis", "-a", "--deselect", "mag"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&world_mag), ["dev-util/magpie-bin"]);

    let world_part = complete_words(
        &vec_s(&["mortis", "--deselect", "util/mag"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&world_part), ["dev-util/magpie-bin"]);

    // Packages NOT in @world (like sys-libs/zlib) are NOT offered by `--deselect`.
    let world_miss = complete_words(
        &vec_s(&["mortis", "--deselect", "zlib"]),
        Some(&dir),
        Some(&dir),
    );
    assert!(world_miss.is_empty(), "{world_miss:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn completes_configured_sets_skips_multiset_and_keeps_deselect_clean() {
    let dir = std::env::temp_dir().join(format!("mortis-comp-sets-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let global_sets = dir.join("usr/share/portage/config/sets");
    let etc_portage = dir.join("etc/portage");
    let user_sets = etc_portage.join("sets");
    let world_dir = dir.join("var/lib/portage");
    for d in [&global_sets, &user_sets, &world_dir] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        global_sets.join("portage.conf"),
        concat!(
            "[DEFAULT]\n",
            "world-candidate = False\n\n",
            "[usersets]\n",
            "class = portage.sets.files.StaticFileSet\n",
            "multiset = true\n",
            "directory = %(PORTAGE_CONFIGROOT)setc/portage/sets\n\n",
            "[module-rebuild]\n",
            "class = portage.sets.dbapi.OwnerSet\n",
            "files = /lib/modules\n\n",
            "[live-rebuild]\n",
            "class = portage.sets.dbapi.VariableSet\n",
            "variable = PROPERTIES\n",
            "includes = live\n\n",
            "[golang-rebuild]\n",
            "class = portage.sets.dbapi.VariableSet\n",
            "variable = BDEPEND\n",
            "includes = dev-lang/go\n\n",
            "[rust-rebuild]\n",
            "class = portage.sets.dbapi.VariableSet\n",
            "variable = BDEPEND\n",
            "includes = dev-lang/rust dev-lang/rust-bin\n",
        ),
    )
    .unwrap();
    fs::write(
        global_sets.join("smart-live-rebuild.conf"),
        "[smart-live-rebuild]\nclass = smartliverebuild.sets.SmartLiveRebuildSet\n",
    )
    .unwrap();
    fs::write(
        etc_portage.join("sets.conf"),
        concat!(
            "[custom-multi]\n",
            "class = custom.MultiSet\n",
            "multiset = yes\n\n",
            "[my-plugin]\n",
            "class = vendor.plugins.MyCustomSet\n",
        ),
    )
    .unwrap();
    fs::write(user_sets.join("desktop"), "app-misc/foo\n").unwrap();
    fs::write(user_sets.join(".hidden"), "app-misc/ignored\n").unwrap();
    fs::write(world_dir.join("world"), "app-misc/foo\n").unwrap();

    let all_sets = complete_words(&vec_s(&["mortis", "weave", "@"]), Some(&dir), Some(&dir));
    let svals = values(&all_sets);
    for want in [
        "@world",
        "@selected-packages",
        "@selected-sets",
        "@module-rebuild",
        "@live-rebuild",
        "@golang-rebuild",
        "@rust-rebuild",
        "@smart-live-rebuild",
        "@my-plugin",
        "@desktop",
    ] {
        assert!(svals.contains(&want), "missing {want} in {svals:?}");
    }
    assert!(!svals.contains(&"@usersets"), "{svals:?}");
    assert!(!svals.contains(&"@custom-multi"), "{svals:?}");
    assert!(!svals.contains(&"@DEFAULT"), "{svals:?}");
    assert!(!svals.contains(&"@.hidden"), "{svals:?}");

    let mod_hits = complete_words(&vec_s(&["mortis", "weave", "@mod"]), Some(&dir), Some(&dir));
    assert_eq!(values(&mod_hits), ["@module-rebuild"]);
    assert!(mod_hits[0].desc.contains("/lib/modules"), "{mod_hits:?}");

    let smart_hits = complete_words(
        &vec_s(&["mortis", "weave", "@smart"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&smart_hits), ["@smart-live-rebuild"]);
    assert!(smart_hits[0].desc.contains("VCS"), "{smart_hits:?}");

    let plugin_hits = complete_words(&vec_s(&["mortis", "weave", "@my-"]), Some(&dir), Some(&dir));
    assert_eq!(values(&plugin_hits), ["@my-plugin"]);
    assert_eq!(plugin_hits[0].desc, "vendor.plugins.MyCustomSet");

    // `--deselect @` stays clean (`@world`-only, never polluted by dynamic sets).
    let des_sets = complete_words(
        &vec_s(&["mortis", "--deselect", "@"]),
        Some(&dir),
        Some(&dir),
    );
    assert!(des_sets.is_empty(), "{des_sets:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn completes_sync_repos_and_v04_flags() {
    let dir = std::env::temp_dir().join(format!("mortis-comp-sync-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let repos_dir = dir.join("etc/portage/repos.conf");
    fs::create_dir_all(&repos_dir).unwrap();
    fs::write(
        repos_dir.join("repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n\
             [gentoo]\nlocation = {0}/repos/gentoo\nsync-type = rsync\n\
             [myoverlay]\nlocation = {0}/repos/myoverlay\nsync-type = git\n",
            dir.display()
        ),
    )
    .unwrap();

    // Dynamic repo completion respects `--config-root` on command line.
    let all = complete_words(
        &vec_s(&["mortis", "sync", "--config-root", dir.to_str().unwrap(), ""]),
        None,
        None,
    );
    assert_eq!(values(&all), ["gentoo", "myoverlay"]);
    assert!(all[0].desc.contains("rsync"), "{all:?}");
    assert!(all[1].desc.contains("git"), "{all:?}");

    let pfx = complete_words(&vec_s(&["mortis", "sync", "my"]), Some(&dir), Some(&dir));
    assert_eq!(values(&pfx), ["myoverlay"]);

    // `mortis sync @` does NOT offer `@world`.
    assert!(complete_words(&vec_s(&["mortis", "sync", "@"]), Some(&dir), Some(&dir)).is_empty());

    // New v0.4.0 flags complete in their exact scopes.
    let upg_sync = complete_words(&vec_s(&["mortis", "upgrade", "--sy"]), None, None);
    assert_eq!(values(&upg_sync), ["--sync"]);
    assert!(complete_words(&vec_s(&["mortis", "weave", "--sy"]), None, None).is_empty());

    let au_flags = complete_words(&vec_s(&["mortis", "weave", "--autounmask"]), None, None);
    assert_eq!(
        values(&au_flags),
        [
            "--autounmask",
            "--autounmask-backtrack",
            "--autounmask-continue",
            "--autounmask-keep-keywords",
            "--autounmask-keep-masks",
            "--autounmask-license",
            "--autounmask-only",
            "--autounmask-unrestricted-atoms",
            "--autounmask-use",
            "--autounmask-write"
        ]
    );
    let au_cont = complete_words(
        &vec_s(&["mortis", "weave", "--autounmask-continue="]),
        None,
        None,
    );
    assert_eq!(
        values(&au_cont),
        [
            "--autounmask-continue=y",
            "--autounmask-continue=n",
            "--autounmask-continue=auto"
        ]
    );
    let nh = complete_words(&vec_s(&["mortis", "resolve", "--no-h"]), None, None);
    assert_eq!(values(&nh), ["--no-hooks"]);
    assert!(complete_words(&vec_s(&["mortis", "sync", "--no-h"]), None, None).is_empty());

    // Top-level `--sync` completes configured repo names just like `mortis sync`.
    let top_sync = complete_words(&vec_s(&["mortis", "--sync", ""]), Some(&dir), Some(&dir));
    assert_eq!(values(&top_sync), ["gentoo", "myoverlay"]);
    let top_sync_flag = complete_words(&vec_s(&["mortis", "--sy"]), None, None);
    assert_eq!(values(&top_sync_flag), ["--sync"]);

    // Configured repo names complete for `search --repo`/`-r` and top-level `--repo`/`--repo=`.
    for argv in [
        vec_s(&["mortis", "search", "--repo", ""]),
        vec_s(&["mortis", "search", "-r", ""]),
        vec_s(&["mortis", "search", "--repo", "=", ""]),
        vec_s(&["mortis", "--repo", ""]),
    ] {
        let hits = complete_words(&argv, Some(&dir), Some(&dir));
        assert_eq!(values(&hits), ["gentoo", "myoverlay"], "{argv:?}");
    }
    let repo_eq = complete_words(&vec_s(&["mortis", "--repo=my"]), Some(&dir), Some(&dir));
    assert_eq!(values(&repo_eq), ["--repo=myoverlay"]);
    let search_repo_eq = complete_words(
        &vec_s(&["mortis", "search", "--repo=g"]),
        Some(&dir),
        Some(&dir),
    );
    assert_eq!(values(&search_repo_eq), ["--repo=gentoo"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn completes_new_subcommands_triggers_vdb_and_filter_atoms() {
    let dir = std::env::temp_dir().join(format!("mortis-comp-stage2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let repos_dir = dir.join("etc/portage/repos.conf");
    let repo_a = dir.join("repos/gentoo");
    let vdb = dir.join("var/db/pkg");
    fs::create_dir_all(&repos_dir).unwrap();
    fs::write(
        repos_dir.join("repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
            repo_a.display()
        ),
    )
    .unwrap();
    for p in [
        repo_a.join("sys-apps/ripgrep"),
        repo_a.join("app-i18n/opencc"),
        vdb.join("sys-apps/ripgrep-14.1.1"),
    ] {
        fs::create_dir_all(p).unwrap();
    }

    // `files` and top-level `-I` / `--upgradable` complete VDB-only (never uninstalled opencc).
    for argv in [
        vec_s(&["mortis", "files", ""]),
        vec_s(&["mortis", "-I", ""]),
        vec_s(&["mortis", "-Iu", ""]),
        vec_s(&["mortis", "--upgradable", ""]),
        vec_s(&["mortis", "search", "-I", ""]),
        vec_s(&["mortis", "search", "-u", ""]),
    ] {
        let hits = complete_words(&argv, Some(&dir), Some(&dir));
        assert_eq!(values(&hits), ["sys-apps/ripgrep"], "{argv:?}");
    }

    // `belongs`, `use`, `doctor` never emit package atoms or `@sets`; flags still complete.
    for sub in ["belongs", "use", "doctor"] {
        assert!(
            complete_words(&vec_s(&["mortis", sub, ""]), Some(&dir), Some(&dir)).is_empty(),
            "{sub} should not emit package atoms"
        );
        assert!(
            complete_words(&vec_s(&["mortis", sub, "@"]), Some(&dir), Some(&dir)).is_empty(),
            "{sub} should not emit @sets"
        );
    }
    assert!(
        complete_words(&vec_s(&["mortis", "belongs", "--repo-o"]), None, None).is_empty(),
        "belongs is VDB-only (no --repo-override)"
    );
    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "use", "--repo-o"]),
            None,
            None
        )),
        ["--repo-override"]
    );
    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "doctor", "--repo-o"]),
            None,
            None
        )),
        ["--repo-override"]
    );

    // Top-level triggers `-f`, `-I`, `--upgradable`, `--overlay`, `--repo` complete at root.
    assert_eq!(
        values(&complete_words(&vec_s(&["mortis", "-f"]), None, None)),
        ["-f"]
    );
    assert_eq!(
        values(&complete_words(&vec_s(&["mortis", "--fetch"]), None, None)),
        ["--fetch-jobs", "--fetchonly"]
    );
    assert_eq!(
        values(&complete_words(&vec_s(&["mortis", "-I"]), None, None)),
        ["-I"]
    );
    assert_eq!(
        values(&complete_words(&vec_s(&["mortis", "--upg"]), None, None)),
        ["--upgradable"]
    );
    assert_eq!(
        values(&complete_words(&vec_s(&["mortis", "--ov"]), None, None)),
        ["--overlay"]
    );
    assert_eq!(
        values(&complete_words(&vec_s(&["mortis", "--rep"]), None, None)),
        ["--repo", "--repo-override"]
    );

    // Exclude/include atom completions work across weave, resolve, fetch, and `-f`.
    for flag in [
        "--exclude",
        "--usepkg-exclude",
        "--usepkg-include",
        "--getbinpkg-exclude",
        "--getbinpkg-include",
    ] {
        for base in [
            vec!["mortis", "weave", flag, "open"],
            vec!["mortis", "resolve", flag, "open"],
            vec!["mortis", "fetch", flag, "open"],
            vec!["mortis", "-f", flag, "open"],
            vec!["mortis", "weave", flag, "=", "open"],
        ] {
            let hits = complete_words(&vec_s(&base), Some(&dir), Some(&dir));
            assert_eq!(values(&hits), ["app-i18n/opencc"], "{base:?}");
        }
        let inline = format!("{flag}=open");
        let hits = complete_words(
            &vec_s(&["mortis", "weave", &inline]),
            Some(&dir),
            Some(&dir),
        );
        assert_eq!(values(&hits), [format!("{flag}=app-i18n/opencc").as_str()]);
    }
    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "weave", "--usepkg-exclude-live="]),
            None,
            None,
        )),
        ["--usepkg-exclude-live=y", "--usepkg-exclude-live=n"]
    );

    // `--verbose-conflicts` and `--backtrack` complete on solver commands & root across bash/zsh/fish.
    for argv_pfx in [
        vec!["mortis"],
        vec!["mortis", "resolve"],
        vec!["mortis", "weave"],
        vec!["mortis", "upgrade"],
        vec!["mortis", "fetch"],
    ] {
        let mut vc_words = argv_pfx.clone();
        vc_words.push("--verbose-c");
        let vc = complete_words(&vec_s(&vc_words), None, None);
        assert_eq!(values(&vc), ["--verbose-conflicts"], "{argv_pfx:?}");
        assert_eq!(format_candidates(Shell::Bash, &vc), "--verbose-conflicts\n");
        assert!(format_candidates(Shell::Zsh, &vc).starts_with("--verbose-conflicts\t"));
        assert!(format_candidates(Shell::Fish, &vc).starts_with("--verbose-conflicts\t"));

        let mut bt_words = argv_pfx.clone();
        bt_words.push("--back");
        let bt = complete_words(&vec_s(&bt_words), None, None);
        assert_eq!(values(&bt), ["--backtrack"], "{argv_pfx:?}");
        assert_eq!(format_candidates(Shell::Bash, &bt), "--backtrack\n");
        assert!(format_candidates(Shell::Zsh, &bt).starts_with("--backtrack\t"));
        assert!(format_candidates(Shell::Fish, &bt).starts_with("--backtrack\t"));
    }

    // Excluded from non-solver commands; `--backtrack` value defers while `--verbose-conflicts` falls through.
    for sub in ["sync", "prune", "search"] {
        assert!(complete_words(&vec_s(&["mortis", sub, "--verbose-c"]), None, None).is_empty());
        assert!(complete_words(&vec_s(&["mortis", sub, "--back"]), None, None).is_empty());
    }
    assert!(
        complete_words(
            &vec_s(&["mortis", "weave", "--backtrack", ""]),
            Some(&dir),
            Some(&dir)
        )
        .is_empty()
    );
    assert!(
        complete_words(
            &vec_s(&["mortis", "weave", "--backtrack="]),
            Some(&dir),
            Some(&dir)
        )
        .is_empty()
    );
    assert!(
        complete_words(
            &vec_s(&["mortis", "weave", "--backtrack", "=", ""]),
            Some(&dir),
            Some(&dir)
        )
        .is_empty()
    );
    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "weave", "--verbose-conflicts", "open"]),
            Some(&dir),
            Some(&dir),
        )),
        ["app-i18n/opencc"]
    );
    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "weave", "--backtrack", "30", "open"]),
            Some(&dir),
            Some(&dir),
        )),
        ["app-i18n/opencc"]
    );

    let _ = fs::remove_dir_all(&dir);
}
