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
    assert!(script(Shell::Zsh).starts_with("#compdef mortis"));
    assert!(script(Shell::Zsh).contains("mortis __complete zsh"));
    assert!(script(Shell::Zsh).contains("compadd -U -Q -V mortis-prefix"));
    assert!(script(Shell::Zsh).contains("compadd -U -Q -V mortis "));
    assert!(script(Shell::Zsh).contains("if [[ \"${funcstack[1]}\" == \"_mortis\" ]]"));
    assert!(script(Shell::Bash).contains("complete -F _mortis mortis"));
    assert!(script(Shell::Bash).contains("mortis __complete bash"));
    assert!(script(Shell::Bash).contains("[[ \"$prev\" == \"=\""));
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
        "fetch",
        "completions",
    ] {
        assert!(root_vals.contains(&sub), "{root_vals:?}");
    }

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
    let res_f = complete_words(&vec_s(&["mortis", "resolve", "--a"]), None, None);
    assert!(res_f.is_empty(), "{res_f:?}");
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

    let _ = fs::remove_dir_all(&dir);
}
