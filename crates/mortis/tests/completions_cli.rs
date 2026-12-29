//! End-to-end integration tests for `mortis completions <shell>` scripts and
//! the dynamic `mortis __complete` engine (including real `bash` execution).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_mortis");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mortis-comp-{}-{tag}", std::process::id()));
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

fn setup_fixture(tag: &str, world: &[&str]) -> TempDir {
    let tmp = TempDir::new(tag);
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portage");
    copy_tree(&src, &tmp.0);
    let _ = fs::remove_file(tmp.0.join("etc/portage/mirrors"));
    fs::write(
        tmp.0.join("etc/portage/make.conf"),
        format!(
            "DISTDIR=\"{}/distfiles\"\nPKGDIR=\"{}/binpkgs\"\nGENTOO_MIRRORS=\"\"\n",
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
    let mut cmd = Command::new(BIN);
    common::scrub_portage_env(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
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

    let tmp = setup_fixture("comp-e2e", &["dev-libs/delta"]);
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
        let mut bash_cmd = Command::new("bash");
        common::scrub_portage_env(&mut bash_cmd);
        let out = bash_cmd
            .arg("-c")
            .arg(script)
            .arg("bash")
            .args(["mortis", "-av1", cur])
            .env("PATH", path)
            .env("PORTAGE_CONFIGROOT", root)
            .env("ROOT", root)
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
