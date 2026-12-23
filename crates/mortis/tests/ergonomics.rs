//! End-to-end tests for CLI ergonomics: `EMERGE_DEFAULT_OPTS` inheritance +
//! CLI override + `--ask` suppression + `--ignore-default-opts`, default-native
//! `mortis fetch`, `mortis upgrade`, and top-level `mortis -pvuDN` shorthand.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use mortis_plan::{ExecReport, FetchManifest, ResolvePlan};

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
    assert!(upg_out.contains("dev-libs/delta-1.0"), "{upg_out}");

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
    assert!(mm_out.contains("dev-libs/delta-1.0"), "{mm_out}");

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
    assert_eq!(String::from_utf8_lossy(&pkgs.stdout), "dev-libs/delta\n");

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
        ("resolve", "Usage: mortis resolve"),
        ("fetch", "Usage: mortis fetch"),
        ("completions", "Usage: mortis completions"),
    ] {
        let out = run(&[sub, "--help"]);
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(needle), "{sub}: {text}");
    }
}
