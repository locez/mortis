//! End-to-end tests for CLI ergonomics: `EMERGE_DEFAULT_OPTS` inheritance +
//! CLI override + `--ask` suppression + `--ignore-default-opts`, default-native
//! `mortis fetch`, `mortis upgrade`, and top-level `mortis -pvuDN` shorthand.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use mortis_plan::{DepcleanPlan, ExecReport, FetchManifest, ResolvePlan};

const BIN: &str = env!("CARGO_BIN_EXE_mortis");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mortis-erg-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn setup_fixture(tag: &str, default_opts: &str, world: &[&str]) -> TempDir {
    let tmp = TempDir::new(tag);
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portage");
    copy_tree(&src, &tmp.0);
    let _ = fs::remove_file(tmp.0.join("etc/portage/mirrors"));
    fs::write(
        tmp.0.join("etc/portage/make.conf"),
        format!(
            "DISTDIR=\"{}/distfiles\"\nPKGDIR=\"{}/binpkgs\"\nGENTOO_MIRRORS=\"\"\nEMERGE_DEFAULT_OPTS=\"{default_opts}\"\n",
            tmp.0.display(),
            tmp.0.display()
        ),
    )
    .unwrap();
    let repos_conf = tmp.0.join("etc/portage/repos.conf");
    fs::create_dir_all(&repos_conf).unwrap();
    fs::write(
        repos_conf.join("test.conf"),
        format!(
            "[DEFAULT]\nmain-repo = test\n[test]\nlocation = {}/repo\n",
            tmp.0.display()
        ),
    )
    .unwrap();
    fs::create_dir_all(tmp.0.join("var/db/pkg")).unwrap();
    fs::create_dir_all(tmp.0.join("var/lib/portage")).unwrap();
    fs::write(
        tmp.0.join("var/lib/portage/world"),
        format!("{}\n", world.join("\n")),
    )
    .unwrap();
    tmp
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env_remove("EMERGE_DEFAULT_OPTS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

#[test]
fn emerge_default_opts_inheritance_suppression_and_ignore() {
    let tmp = setup_fixture(
        "default-opts",
        "--jobs 4 --load-average=28.0 --ask --verbose --backtrack 30",
        &["dev-libs/delta"],
    );
    let root = tmp.0.to_str().unwrap();
    let repo_ov = format!("test={}/repo", tmp.0.display());

    // 1. Plain `weave` inherits `--ask` from make.conf (refuses non-TTY stdin!).
    let inherited_ask = run(&[
        "weave",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "dev-libs/delta",
    ]);
    assert_eq!(inherited_ask.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&inherited_ask.stderr).contains("interactive terminal"),
        "stderr: {}",
        String::from_utf8_lossy(&inherited_ask.stderr)
    );

    // 2. `--dry-run`, `-p`, `--json`, and `--ndjson` automatically suppress inherited `--ask`.
    for flag in ["--dry-run", "-p"] {
        let out = run(&[
            "weave",
            flag,
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delta",
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let json_dry = run(&[
        "weave",
        "--dry-run",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "dev-libs/delta",
    ]);
    assert_eq!(
        json_dry.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&json_dry.stderr)
    );
    let report = ExecReport::from_json(std::str::from_utf8(&json_dry.stdout).unwrap()).unwrap();
    assert_eq!(report.summary.planned, 1);

    // 3. `resolve` ignores weave-only `--ask`/`--jobs`/`--load-average` cleanly.
    let res = run(&[
        "resolve",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "dev-libs/delta",
    ]);
    assert_eq!(res.status.code(), Some(0));
    let plan = ResolvePlan::from_json(std::str::from_utf8(&res.stdout).unwrap()).unwrap();
    assert_eq!(plan.actions[0].cpv, "dev-libs/delta-1.0");

    // 4. Solver flags in `EMERGE_DEFAULT_OPTS` (`--usepkgonly`) are inherited,
    //    overridden by explicit `--usepkgonly=n`, and disabled by `--ignore-default-opts`.
    let bin_only = setup_fixture("binonly", "--usepkgonly --ask", &["dev-libs/delta"]);
    let broot = bin_only.0.to_str().unwrap();
    let brepo = format!("test={}/repo", bin_only.0.display());
    // No binpkg exists for delta -> inherited --usepkgonly yields UNSAT (exit 1).
    let unsat = run(&[
        "resolve",
        "--json",
        "--config-root",
        broot,
        "--root",
        broot,
        "--repo-override",
        &brepo,
        "dev-libs/delta",
    ]);
    assert_eq!(unsat.status.code(), Some(1));
    // Explicit CLI `--usepkgonly=n` overrides EMERGE_DEFAULT_OPTS -> resolves ebuild (exit 0).
    let override_ok = run(&[
        "resolve",
        "--json",
        "--usepkgonly=n",
        "--config-root",
        broot,
        "--root",
        broot,
        "--repo-override",
        &brepo,
        "dev-libs/delta",
    ]);
    assert_eq!(override_ok.status.code(), Some(0));
    // `--ignore-default-opts` disables EMERGE_DEFAULT_OPTS completely -> resolves ebuild (exit 0).
    let ignore_ok = run(&[
        "resolve",
        "--json",
        "--ignore-default-opts",
        "--config-root",
        broot,
        "--root",
        broot,
        "--repo-override",
        &brepo,
        "dev-libs/delta",
    ]);
    assert_eq!(ignore_ok.status.code(), Some(0));

    // 5. Explicit `--usepkg=n` clears inherited `-G` (`getbinpkgonly`) so ebuild resolves (exit 0),
    //    and explicit `--getbinpkg=n` also clears inherited `-G`.
    let big_g = setup_fixture("bigg", "-G --ask", &["dev-libs/delta"]);
    let groot = big_g.0.to_str().unwrap();
    let grepo = format!("test={}/repo", big_g.0.display());
    for flag in ["--usepkg=n", "--getbinpkg=n"] {
        let cleared = run(&[
            "resolve",
            "--json",
            flag,
            "--config-root",
            groot,
            "--root",
            groot,
            "--repo-override",
            &grepo,
            "dev-libs/delta",
        ]);
        assert_eq!(
            cleared.status.code(),
            Some(0),
            "{flag} failed to clear inherited -G: {}",
            String::from_utf8_lossy(&cleared.stderr)
        );
    }

    // 6. `--color=y` forces ANSI even when piped; `--color=n` suppresses ANSI.
    let forced_color = run(&[
        "resolve",
        "--color=y",
        "--ignore-default-opts",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "dev-libs/delta",
    ]);
    assert_eq!(forced_color.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&forced_color.stdout).contains('\x1b'),
        "expected ANSI under --color=y"
    );
    let no_color = run(&[
        "resolve",
        "--color=n",
        "--ignore-default-opts",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "dev-libs/delta",
    ]);
    assert_eq!(no_color.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&no_color.stdout).contains('\x1b'));

    // 7. `CLICOLOR_FORCE=1` enables color on piped stdout under Auto; `NO_COLOR=1` and `TERM=dumb` override it.
    let clicolor = Command::new(BIN)
        .args([
            "resolve",
            "--ignore-default-opts",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delta",
        ])
        .env_remove("EMERGE_DEFAULT_OPTS")
        .env_remove("NO_COLOR")
        .env("TERM", "xterm-256color")
        .env("CLICOLOR_FORCE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(clicolor.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&clicolor.stdout).contains('\x1b'),
        "expected ANSI under CLICOLOR_FORCE=1"
    );

    let clicolor_blocked = Command::new(BIN)
        .args([
            "resolve",
            "--ignore-default-opts",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delta",
        ])
        .env_remove("EMERGE_DEFAULT_OPTS")
        .env("TERM", "xterm-256color")
        .env("NO_COLOR", "1")
        .env("CLICOLOR_FORCE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(clicolor_blocked.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&clicolor_blocked.stdout).contains('\x1b'));

    let dumb_blocked = Command::new(BIN)
        .args([
            "resolve",
            "--ignore-default-opts",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delta",
        ])
        .env_remove("EMERGE_DEFAULT_OPTS")
        .env_remove("NO_COLOR")
        .env("TERM", "dumb")
        .env("CLICOLOR_FORCE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(dumb_blocked.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&dumb_blocked.stdout).contains('\x1b'));

    // 8. Q2 verbosity: Normal concise timing, `-v` full timing breakdown, `-q` omits timing.
    let norm = run(&[
        "resolve",
        "--ignore-default-opts",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "dev-libs/delta",
    ]);
    let norm_out = String::from_utf8_lossy(&norm.stdout);
    assert!(norm_out.contains("Resolved in "), "{norm_out}");
    assert!(!norm_out.contains("(load:"), "{norm_out}");

    let verb = run(&[
        "resolve",
        "-v",
        "--ignore-default-opts",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "dev-libs/delta",
    ]);
    let verb_out = String::from_utf8_lossy(&verb.stdout);
    assert!(verb_out.contains("(load:"), "{verb_out}");

    let quiet = run(&[
        "resolve",
        "-q",
        "--ignore-default-opts",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "dev-libs/delta",
    ]);
    let quiet_out = String::from_utf8_lossy(&quiet.stdout);
    assert!(!quiet_out.contains("Resolved in "), "{quiet_out}");
}

#[test]
fn upgrade_shorthand_top_level_emerge_dispatch_and_default_native_fetch() {
    let tmp = setup_fixture(
        "shorthands",
        "--jobs 4 --ask --verbose",
        &["dev-libs/delta"],
    );
    let root = tmp.0.to_str().unwrap();
    let repo_ov = format!("test={}/repo", tmp.0.display());

    // 1. `mortis upgrade -p` defaults to `-uDN @world` and suppresses inherited `--ask`.
    let upg = run(&[
        "upgrade",
        "-p",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
    ]);
    assert_eq!(
        upg.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&upg.stderr)
    );
    let upg_out = String::from_utf8_lossy(&upg.stdout);
    let upg_err = String::from_utf8_lossy(&upg.stderr);
    assert!(upg_out.contains("dev-libs/delta-1.0"), "{upg_out}");
    assert!(!upg_err.contains("Execution plan (dry-run:"), "{upg_err}");

    // 1b. Both explicit `--merge=native` (default) and `--merge=portage` fallback work.
    for backend in ["native", "portage"] {
        let flag = format!("--merge={backend}");
        let merge_dry = run(&[
            "weave",
            &flag,
            "--dry-run",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delta",
        ]);
        assert_eq!(
            merge_dry.status.code(),
            Some(0),
            "{backend} stderr: {}",
            String::from_utf8_lossy(&merge_dry.stderr)
        );
        let merge_rep =
            ExecReport::from_json(std::str::from_utf8(&merge_dry.stdout).unwrap()).unwrap();
        assert_eq!(merge_rep.summary.planned, 1);
    }
    assert_eq!(
        run(&["weave", "--merge=bogus", "@world"]).status.code(),
        Some(2)
    );

    // 2. Top-level emerge muscle memory: `mortis -pvuDN @world`.
    let mm = run(&[
        "-pvuDN",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "@world",
    ]);
    assert_eq!(
        mm.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&mm.stderr)
    );
    let mm_out = String::from_utf8_lossy(&mm.stdout);
    let mm_err = String::from_utf8_lossy(&mm.stderr);
    assert!(mm_out.contains("dev-libs/delta-1.0"), "{mm_out}");
    assert!(!mm_err.contains("Execution plan (dry-run:"), "{mm_err}");

    // 3. Default `mortis fetch` uses native solver directly without `--native` or `--`.
    let fetch = run(&[
        "fetch",
        "--emit-plan",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "-uDN",
        "@world",
    ]);
    assert_eq!(
        fetch.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&fetch.stderr)
    );
    let manifest = FetchManifest::from_json(std::str::from_utf8(&fetch.stdout).unwrap()).unwrap();
    assert_eq!(manifest.schema_version, 1);
}

#[test]
fn shell_completions_scripts_and_dynamic_engine() {
    for (shell, marker) in [
        ("fish", "mortis __complete fish"),
        ("zsh", "#compdef mortis"),
        ("bash", "complete -F _mortis mortis"),
    ] {
        let out = run(&["completions", shell]);
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(marker), "{shell}: {text}");
    }
    assert_eq!(run(&["completions", "tcsh"]).status.code(), Some(2));

    let tmp = setup_fixture("comp-e2e", "", &["dev-libs/delta"]);
    let sets_dir = tmp.0.join("etc/portage/sets");
    fs::create_dir_all(&sets_dir).unwrap();
    fs::write(sets_dir.join("workstation"), "dev-libs/delta\n").unwrap();
    let root = tmp.0.to_str().unwrap();

    // Dynamic @sets completion honors --config-root and includes custom sets.
    let sets = run(&[
        "__complete",
        "fish",
        "mortis",
        "weave",
        "--config-root",
        root,
        "@",
    ]);
    assert_eq!(sets.status.code(), Some(0));
    let sets_text = String::from_utf8_lossy(&sets.stdout);
    assert!(sets_text.contains("@world\t"), "{sets_text}");
    assert!(sets_text.contains("@workstation\t"), "{sets_text}");

    // Dynamic cat/pkg completion resolves categories and packages from repos.conf.
    let cats = run(&[
        "__complete",
        "bash",
        "mortis",
        "weave",
        "--config-root",
        root,
        "app-",
    ]);
    assert_eq!(cats.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&cats.stdout), "app-misc/\n");

    let pkgs = run(&[
        "__complete",
        "fish",
        "mortis",
        "resolve",
        "--config-root",
        root,
        "dev-libs/del",
    ]);
    assert_eq!(pkgs.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&pkgs.stdout),
        "dev-libs/delta\ttest\n"
    );

    // Bare package fuzzy completion (`del` -> `dev-libs/delta`) in Fish & Bash.
    let fuzzy = run(&[
        "__complete",
        "bash",
        "mortis",
        "weave",
        "--config-root",
        root,
        "del",
    ]);
    assert_eq!(fuzzy.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&fuzzy.stdout), "dev-libs/delta\n");

    // Bash `COMP_WORDBREAKS` splits `--solver=n` into `["--solver", "=", "n"]`.
    let bash_eq = run(&[
        "__complete",
        "bash",
        "mortis",
        "fetch",
        "--solver",
        "=",
        "n",
    ]);
    assert_eq!(bash_eq.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&bash_eq.stdout), "native\n");

    let bash_merge = run(&["__complete", "bash", "mortis", "weave", "--merge", "=", "n"]);
    assert_eq!(bash_merge.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&bash_merge.stdout), "native\n");

    // Per-subcommand `--help` renders focused help generated from `flag_spec`.
    for (sub, needle) in [
        ("upgrade", "Usage: mortis upgrade"),
        ("weave", "Usage: mortis weave"),
        ("prune", "Usage: mortis prune"),
        ("resolve", "Usage: mortis resolve"),
        ("fetch", "Usage: mortis fetch"),
        ("search", "Usage: mortis search"),
        ("why", "Usage: mortis why"),
        ("show", "Usage: mortis show"),
        ("completions", "Usage: mortis completions"),
    ] {
        let out = run(&[sub, "--help"]);
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(needle), "{sub}: {text}");
    }
}

#[test]
fn bash_completion_filters_non_prefix_fuzzy_matches() {
    let tmp = TempDir::new("bash-completion");
    let repo = tmp.0.join("repo");
    let repos_conf = tmp.0.join("etc/portage/repos.conf");
    fs::create_dir_all(&repos_conf).unwrap();
    for pkg in ["mortis", "mortis-bin", "emlop", "gemato", "unique-target"] {
        fs::create_dir_all(repo.join("app-portage").join(pkg)).unwrap();
    }
    // Cross-category duplicate bare name to exercise order-preserving dedup.
    fs::create_dir_all(repo.join("app-misc/mortis")).unwrap();
    fs::write(
        repos_conf.join("test.conf"),
        format!(
            "[DEFAULT]\nmain-repo = test\n[test]\nlocation = {}\n",
            repo.display()
        ),
    )
    .unwrap();
    let root = tmp.0.to_str().unwrap();

    let complete = |cur: &str| -> Vec<String> {
        let script = r#"
set -u
source <(mortis completions bash)
COMP_WORDS=("$@")
COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 ))
_mortis
for reply in "${COMPREPLY[@]}"; do
    printf '%s\n' "$reply"
done
"#;
        let bin_dir = Path::new(BIN).parent().unwrap();
        let path = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new("bash")
            .arg("-c")
            .arg(script)
            .arg("bash")
            .args(["mortis", "-av1", cur])
            .env("PATH", path)
            .env("PORTAGE_CONFIGROOT", root)
            .env("ROOT", root)
            .env_remove("EMERGE_DEFAULT_OPTS")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect()
    };

    assert_eq!(
        complete("app-portage/mo"),
        vec!["app-portage/mortis", "app-portage/mortis-bin"]
    );
    assert_eq!(complete("mort"), vec!["mortis", "mortis-bin"]);
    assert_eq!(
        complete("app-portage/u-t"),
        vec!["app-portage/unique-target"]
    );
    // Empty `cur` lists category prefixes without empty bare-name artifacts under `set -u`.
    assert_eq!(complete(""), vec!["app-misc/", "app-portage/"]);
    // Multiple non-prefix fuzzy matches return empty COMPREPLY instead of wiping input.
    assert!(complete("app-portage/o").is_empty());
    assert!(complete("o").is_empty());
}

#[test]
fn prune_depclean_unmerge_refusal_and_vdb_completion_end_to_end() {
    let tmp = setup_fixture("prune-e2e", "--ask", &["app-misc/kept"]);
    let vdb = tmp.0.join("var/db/pkg");
    for (cat, pf, rdep) in [
        ("app-misc", "kept-1.0", "dev-libs/needed\n"),
        ("dev-libs", "needed-1.0", "\n"),
        ("dev-util", "orphan-2.0", "\n"),
    ] {
        let dir = vdb.join(cat).join(pf);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SLOT"), "0\n").unwrap();
        fs::write(dir.join("EAPI"), "8\n").unwrap();
        fs::write(dir.join("RDEPEND"), rdep).unwrap();
        fs::write(dir.join("repository"), "test\n").unwrap();
    }
    let root = tmp.0.to_str().unwrap();

    // 1. `-pc --json` previews orphan removal and suppresses inherited `--ask`.
    let pc = run(&["-pc", "--json", "--config-root", root, "--root", root]);
    assert_eq!(
        pc.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&pc.stderr)
    );
    let plan = DepcleanPlan::from_json(std::str::from_utf8(&pc.stdout).unwrap()).unwrap();
    assert_eq!(plan.remove.len(), 1);
    assert_eq!(plan.remove[0].cpv, "dev-util/orphan-2.0");

    // 2. Live targeted removal of protected dependency exits 1 with `pulled in by:`.
    let blocked = run(&[
        "prune",
        "--ignore-default-opts",
        "--config-root",
        root,
        "--root",
        root,
        "dev-libs/needed",
    ]);
    assert_eq!(blocked.status.code(), Some(1));
    let out = String::from_utf8_lossy(&blocked.stdout);
    assert!(out.contains("pulled in by:"), "{out}");
    assert!(out.contains("app-misc/kept-1.0"), "{out}");

    // 3. `-C` / `--unmerge` is intentionally refused with exit 2.
    let refused = run(&["-C", "dev-libs/needed"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("intentionally omitted"),
        "stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );

    // 4. `-ac` triggers VDB-only completion honoring `--root`.
    let vdb_comp = run(&[
        "__complete",
        "fish",
        "mortis",
        "-ac",
        "--root",
        root,
        "orph",
    ]);
    assert_eq!(vdb_comp.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&vdb_comp.stdout),
        "dev-util/orphan\tinstalled: 2.0\n"
    );

    // 5. Slot & version completion via `__complete` honoring `--root`.
    let slot_comp = run(&[
        "__complete",
        "bash",
        "mortis",
        "prune",
        "--root",
        root,
        "dev-util/orphan:",
    ]);
    assert_eq!(slot_comp.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&slot_comp.stdout),
        "dev-util/orphan:0\n"
    );

    let ver_comp = run(&[
        "__complete",
        "bash",
        "mortis",
        "prune",
        "--root",
        root,
        "=dev-util/orphan-",
    ]);
    assert_eq!(ver_comp.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&ver_comp.stdout),
        "=dev-util/orphan-2.0\n"
    );
}

#[test]
fn standalone_deselect_preview_live_mutation_completion_and_permission_preflight() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = setup_fixture(
        "deselect-e2e",
        "--ask",
        &["dev-libs/delta", "app-misc/kept"],
    );
    let root = tmp.0.to_str().unwrap();
    let repo_ov = format!("test={}/repo", tmp.0.display());

    // 1. `--deselect -p --json` previews matched @world atoms, warns on unmatched, suppresses `--ask`.
    let prev = run(&[
        "--deselect",
        "-p",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "delta",
        "app-misc/missing",
    ]);
    assert_eq!(
        prev.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prev.stderr)
    );
    let prev_json: serde_json::Value = serde_json::from_slice(&prev.stdout).unwrap();
    assert_eq!(prev_json["dry_run"], true);
    assert_eq!(
        prev_json["deselected"],
        serde_json::json!(["dev-libs/delta"])
    );
    assert_eq!(
        prev_json["warnings"],
        serde_json::json!(["target 'app-misc/missing' is not in @world"])
    );
    // Preview did not touch @world.
    let world_before = fs::read_to_string(tmp.0.join("var/lib/portage/world")).unwrap();
    assert!(world_before.contains("dev-libs/delta"), "{world_before}");

    // 2. `--deselect` completion offers only `@world` atoms.
    let des_comp = run(&[
        "__complete",
        "fish",
        "mortis",
        "--deselect",
        "--root",
        root,
        "del",
    ]);
    assert_eq!(des_comp.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&des_comp.stdout),
        "dev-libs/delta\t@world\n"
    );

    // 3. Live `--deselect=y` with `-y` (bypasses EMERGE_DEFAULT_OPTS="--ask") removes matched atom.
    let live = run(&[
        "--deselect=y",
        "-y",
        "--config-root",
        root,
        "--root",
        root,
        "delta",
    ]);
    assert_eq!(
        live.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&live.stderr)
    );
    let live_out = String::from_utf8_lossy(&live.stdout);
    assert!(
        live_out.contains(">>> deselected dev-libs/delta from @world"),
        "{live_out}"
    );
    let world_after = fs::read_to_string(tmp.0.join("var/lib/portage/world")).unwrap();
    assert!(!world_after.contains("dev-libs/delta"), "{world_after}");
    assert!(world_after.contains("app-misc/kept"), "{world_after}");

    // 4. Upfront write-permission preflight fails fast BEFORE `--ask` when target is read-only
    //    (skip only if running as root where DAC read-only bits are bypassed).
    let ro_vdb = tmp.0.join("var/db/pkg");
    let ro_world = tmp.0.join("var/lib/portage/world");
    let ro_portage = tmp.0.join("var/lib/portage");
    fs::set_permissions(&ro_vdb, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&ro_world, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&ro_portage, fs::Permissions::from_mode(0o555)).unwrap();
    let is_unwritable = fs::OpenOptions::new().append(true).open(&ro_world).is_err();

    if is_unwritable {
        let w_ro = run(&[
            "weave",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delta",
        ]);
        assert_eq!(w_ro.status.code(), Some(1));
        let w_err = String::from_utf8_lossy(&w_ro.stderr);
        assert!(w_err.contains("insufficient permissions"), "{w_err}");
        assert!(!w_err.contains("interactive terminal"), "{w_err}");

        let p_ro = run(&["prune", "--config-root", root, "--root", root]);
        assert_eq!(p_ro.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&p_ro.stderr).contains("insufficient permissions"),
            "stderr: {}",
            String::from_utf8_lossy(&p_ro.stderr)
        );

        let d_ro = run(&[
            "--deselect",
            "--config-root",
            root,
            "--root",
            root,
            "app-misc/kept",
        ]);
        assert_eq!(d_ro.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&d_ro.stderr).contains("insufficient permissions"),
            "stderr: {}",
            String::from_utf8_lossy(&d_ro.stderr)
        );

        // `-p` preview still succeeds cleanly on read-only root.
        let p_ok = run(&[
            "weave",
            "-p",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delta",
        ]);
        assert_eq!(p_ok.status.code(), Some(0));
    }

    // Restore permissions so TempDir Drop can clean up.
    let _ = fs::set_permissions(&ro_portage, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&ro_world, fs::Permissions::from_mode(0o644));
    let _ = fs::set_permissions(&ro_vdb, fs::Permissions::from_mode(0o755));
}

#[test]
fn color_never_and_no_color_emit_zero_ansi_on_help_and_parse_errors() {
    // `CLICOLOR_FORCE=1` simulates an ANSI-capable terminal even over pipes so any
    // forgotten `ColorChoice::Auto` or ignored `--color=never` leaks `\x1b` immediately.
    let run_forced_tty = |args: &[&str], no_color: Option<&str>| {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .env_remove("EMERGE_DEFAULT_OPTS")
            .env("TERM", "xterm-256color")
            .env("CLICOLOR_FORCE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match no_color {
            Some(v) => {
                cmd.env("NO_COLOR", v);
            }
            None => {
                cmd.env_remove("NO_COLOR");
            }
        }
        cmd.output().unwrap()
    };

    // Help forms with `--color=never` (before and after `--help`, top-level and subcommands).
    for (args, expected_usage) in [
        (&["--help", "--color=never"][..], "Usage: mortis <command>"),
        (&["--color=never", "--help"][..], "Usage: mortis <command>"),
        (
            &["--color", "never", "--help"][..],
            "Usage: mortis <command>",
        ),
        (
            &["upgrade", "--color=never", "--help"][..],
            "Usage: mortis upgrade",
        ),
        (
            &["search", "--color=never", "--help"][..],
            "Usage: mortis search",
        ),
        (
            &["completions", "--color=never", "--help"][..],
            "Usage: mortis completions",
        ),
    ] {
        let out = run_forced_tty(args, None);
        assert_eq!(out.status.code(), Some(0), "args={args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stdout.contains(expected_usage), "args={args:?}:\n{stdout}");
        assert!(
            !stdout.contains('\x1b'),
            "ANSI leak on stdout for {args:?}: {stdout:?}"
        );
        assert!(
            !stderr.contains('\x1b'),
            "ANSI leak on stderr for {args:?}: {stderr:?}"
        );
    }

    // `NO_COLOR=1` overrides `CLICOLOR_FORCE=1` on `--help` and parse errors.
    let nc_help = run_forced_tty(&["--help"], Some("1"));
    assert_eq!(nc_help.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&nc_help.stdout).contains('\x1b'));

    // Parse error with earlier `--color=never` emits ZERO ANSI escapes.
    let parse_err = run_forced_tty(&["-pvuDN", "--color=never", "-C", "foo"], None);
    assert_eq!(parse_err.status.code(), Some(2));
    let err_txt = String::from_utf8_lossy(&parse_err.stderr);
    assert!(err_txt.starts_with("error: "), "{err_txt:?}");
    assert!(
        !err_txt.contains('\x1b'),
        "ANSI leak on parse error: {err_txt:?}"
    );

    let nc_err = run_forced_tty(&["-C", "foo"], Some("1"));
    assert_eq!(nc_err.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&nc_err.stderr).contains('\x1b'));
}
