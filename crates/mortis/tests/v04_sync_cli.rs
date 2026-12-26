//! Black-box end-to-end CLI integration tests for `mortis sync`,
//! `mortis upgrade --sync`, `/etc/portage/repo.postsync.d/*`, and dynamic
//! repository name completions (`mortis __complete <shell> sync ...`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_mortis");

struct SyncCliFixture {
    dir: PathBuf,
}

impl SyncCliFixture {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-v04-sync-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/portage/repos.conf")).unwrap();
        fs::create_dir_all(dir.join("var/db/pkg")).unwrap();
        fs::create_dir_all(dir.join("var/lib/portage")).unwrap();
        Self { dir }
    }

    fn root_str(&self) -> &str {
        self.dir.to_str().unwrap()
    }

    fn init_bare_git_repo(&self, name: &str) -> (String, PathBuf) {
        let bare = self.dir.join("upstream").join(format!("{name}.git"));
        let work = self.dir.join("work").join(name);
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&work).unwrap();

        run_git(&bare, &["init", "--bare", "-b", "main"]);
        run_git(&work, &["init", "-b", "main"]);
        run_git(&work, &["config", "user.name", "Mortis Test"]);
        run_git(&work, &["config", "user.email", "test@example.invalid"]);
        run_git(&work, &["config", "commit.gpgsign", "false"]);

        fs::create_dir_all(work.join("metadata/md5-cache/app-misc")).unwrap();
        fs::create_dir_all(work.join("profiles")).unwrap();
        fs::write(work.join("metadata/layout.conf"), "masters =\n").unwrap();
        fs::write(work.join("profiles/repo_name"), format!("{name}\n")).unwrap();
        fs::write(work.join("profiles/arch.list"), "amd64\n").unwrap();
        fs::write(work.join("profiles/categories"), "app-misc\n").unwrap();
        fs::write(work.join("profiles/license_groups"), "FREE MIT\n").unwrap();
        fs::write(
            work.join("metadata/md5-cache/app-misc/ok-1.0"),
            "DEFINED_PHASES=-\nEAPI=8\nIUSE=\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND=\nSLOT=0\n_md5_=00000000000000000000000000000000\n",
        )
        .unwrap();

        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "initial"]);
        let uri = format!("file://{}", bare.display());
        run_git(&work, &["remote", "add", "origin", &uri]);
        run_git(&work, &["push", "-u", "origin", "main"]);
        (uri, work)
    }

    fn commit_and_push(&self, work: &Path, rel: &str, content: &str, msg: &str) {
        let path = work.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, content).unwrap();
        run_git(work, &["add", rel]);
        run_git(work, &["commit", "-m", msg]);
        run_git(work, &["push", "origin", "main"]);
    }

    fn write_repos_conf(&self, body: &str) {
        fs::write(self.dir.join("etc/portage/repos.conf/test.conf"), body).unwrap();
    }

    fn init_profile(&self) {
        let profile = self.dir.join("etc/portage/make.profile");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join("eapi"), "8\n").unwrap();
        fs::write(
            profile.join("make.defaults"),
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\n",
        )
        .unwrap();
        fs::write(
            self.dir.join("etc/portage/make.conf"),
            "ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\n",
        )
        .unwrap();
    }

    fn write_postsync(&self, name: &str, body: &str) {
        let dir = self.dir.join("etc/portage/repo.postsync.d");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .args(args)
            .env_remove("EMERGE_DEFAULT_OPTS")
            .env_remove("MORTIS_NO_HOOKS")
            .env_remove("PORTAGE_CONFIGROOT")
            .env_remove("ROOT")
            .env("CLICOLOR_FORCE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("mortis binary failed to execute")
    }
}

impl Drop for SyncCliFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("git failed to spawn");
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sync_dry_run_parallel_git_explicit_repo_postsync_and_color_never() {
    let fx = SyncCliFixture::new("git");
    let (uri_a, work_a) = fx.init_bare_git_repo("alpha");
    let (uri_b, _) = fx.init_bare_git_repo("beta");
    let (uri_m, _) = fx.init_bare_git_repo("manual");
    let loc_a = fx.dir.join("repos/alpha");
    let loc_b = fx.dir.join("repos/beta");
    let loc_m = fx.dir.join("repos/manual");

    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = alpha\n\n\
         [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri_a}\nclone-depth = 0\nsync-depth = 0\n\n\
         [beta]\nlocation = {}\nsync-type = git\nsync-uri = {uri_b}\nclone-depth = 1\nsync-depth = 1\n\n\
         [manual]\nlocation = {}\nsync-type = git\nsync-uri = {uri_m}\nauto-sync = no\n",
        loc_a.display(),
        loc_b.display(),
        loc_m.display(),
    ));

    // Plant an intentionally broken hooks.d manifest to prove `mortis sync` NEVER reads `hooks.d/`.
    let hooks_dir = fx.dir.join("etc/mortis/hooks.d");
    fs::create_dir_all(&hooks_dir).unwrap();
    fs::write(hooks_dir.join("10-broken.conf"), "[hook]\nname = broken\n").unwrap();

    let postsync_log = fx.dir.join("postsync.log");
    fx.write_postsync(
        "10-log",
        &format!(
            "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$1\" \"$2\" \"$3\" >> '{}'\n",
            postsync_log.display()
        ),
    );

    // 1. `--dry-run --json` plans alpha & beta without mutating disk or invoking postsync.
    let dry_json = fx.run(&[
        "sync",
        "--dry-run",
        "--json",
        "--config-root",
        fx.root_str(),
        "--root",
        fx.root_str(),
    ]);
    assert_eq!(
        dry_json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry_json.stderr)
    );
    let dry_doc: Value = serde_json::from_slice(&dry_json.stdout).unwrap();
    assert_eq!(dry_doc["dry_run"], true);
    assert_eq!(dry_doc["repos"].as_array().unwrap().len(), 2);
    assert_eq!(dry_doc["repos"][0]["repo"], "alpha");
    assert_eq!(dry_doc["repos"][0]["status"], "dry_run");
    assert_eq!(dry_doc["repos"][1]["repo"], "beta");
    assert!(!loc_a.exists() && !loc_b.exists() && !postsync_log.exists());

    // 2. Human `-p --color=never` emits ZERO ANSI escapes even with `CLICOLOR_FORCE=1`.
    let dry_plain = fx.run(&[
        "sync",
        "-p",
        "--color=never",
        "--config-root",
        fx.root_str(),
        "--root",
        fx.root_str(),
    ]);
    assert_eq!(dry_plain.status.code(), Some(0));
    let stderr_plain = String::from_utf8_lossy(&dry_plain.stderr);
    assert!(
        !stderr_plain.contains('\x1b'),
        "leaked ANSI under --color=never:\n{stderr_plain:?}"
    );
    assert!(
        stderr_plain.contains("alpha") && stderr_plain.contains("beta"),
        "{stderr_plain}"
    );

    // 3. Live parallel `-j 2 --json`: clones alpha & beta, runs repo.postsync.d, skips manual.
    let live = fx.run(&[
        "sync",
        "-j",
        "2",
        "--json",
        "--color=never",
        "--config-root",
        fx.root_str(),
        "--root",
        fx.root_str(),
    ]);
    assert_eq!(
        live.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&live.stderr)
    );
    let rep1: Value = serde_json::from_slice(&live.stdout).unwrap();
    assert_eq!(rep1["dry_run"], false);
    assert_eq!(rep1["repos"][0]["repo"], "alpha");
    assert_eq!(rep1["repos"][0]["status"], "updated");
    assert_eq!(rep1["repos"][1]["repo"], "beta");
    assert_eq!(rep1["repos"][1]["status"], "updated");
    assert!(!loc_m.exists());
    let ps_txt = fs::read_to_string(&postsync_log).unwrap();
    assert!(
        ps_txt.contains(&format!("alpha|{uri_a}|{}", loc_a.display())),
        "{ps_txt}"
    );
    assert!(
        ps_txt.contains(&format!("beta|{uri_b}|{}", loc_b.display())),
        "{ps_txt}"
    );

    // 4. Push commit to alpha and sync ONLY explicit `alpha` repo.
    fx.commit_and_push(&work_a, "app-misc/new.txt", "hello\n", "add file");
    let one = fx.run(&[
        "sync",
        "--json",
        "--config-root",
        fx.root_str(),
        "--root",
        fx.root_str(),
        "alpha",
    ]);
    assert_eq!(one.status.code(), Some(0));
    let rep_a: Value = serde_json::from_slice(&one.stdout).unwrap();
    assert_eq!(rep_a["repos"].as_array().unwrap().len(), 1);
    assert_eq!(rep_a["repos"][0]["repo"], "alpha");
    assert_eq!(rep_a["repos"][0]["status"], "updated");
    assert_eq!(
        fs::read_to_string(loc_a.join("app-misc/new.txt")).unwrap(),
        "hello\n"
    );

    // 5. Explicit `manual` syncs even with `auto-sync = no`.
    let man = fx.run(&[
        "sync",
        "--json",
        "--config-root",
        fx.root_str(),
        "--root",
        fx.root_str(),
        "manual",
    ]);
    assert_eq!(man.status.code(), Some(0));
    let rep_m: Value = serde_json::from_slice(&man.stdout).unwrap();
    assert_eq!(rep_m["repos"][0]["repo"], "manual");
    assert_eq!(rep_m["repos"][0]["status"], "updated");
    assert!(loc_m.join(".git").is_dir());
}

#[test]
fn upgrade_sync_pretend_and_dynamic_fish_repo_completions() {
    let fx = SyncCliFixture::new("upg-comp");
    let (uri_a, _) = fx.init_bare_git_repo("alpha");
    let (uri_b, _) = fx.init_bare_git_repo("beta");
    let loc_a = fx.dir.join("repos/alpha");
    let loc_b = fx.dir.join("repos/beta");

    fx.init_profile();
    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = alpha\n\n\
         [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri_a}\n\n\
         [beta]\nlocation = {}\nsync-type = git\nsync-uri = {uri_b}\n",
        loc_a.display(),
        loc_b.display(),
    ));
    fs::write(fx.dir.join("var/lib/portage/world"), "app-misc/ok\n").unwrap();

    // Sync once so alpha exists for `upgrade --sync -p` resolution.
    let init_sync = fx.run(&[
        "sync",
        "--config-root",
        fx.root_str(),
        "--root",
        fx.root_str(),
    ]);
    assert_eq!(init_sync.status.code(), Some(0));

    // 1. `mortis upgrade --sync -p --color=never` runs dry-run sync then pretend resolution.
    let upg_p = fx.run(&[
        "upgrade",
        "--sync",
        "-p",
        "--color=never",
        "--config-root",
        fx.root_str(),
        "--root",
        fx.root_str(),
    ]);
    assert_eq!(
        upg_p.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&upg_p.stderr)
    );
    let upg_stdout = String::from_utf8_lossy(&upg_p.stdout);
    let upg_stderr = String::from_utf8_lossy(&upg_p.stderr);
    assert!(!upg_stdout.contains('\x1b') && !upg_stderr.contains('\x1b'));
    assert!(upg_stderr.contains("dry-run"), "{upg_stderr}");
    assert!(upg_stdout.contains("app-misc/ok-1.0"), "{upg_stdout}");

    // 2. `mortis upgrade --sync -p --json` emits strictly ONE `ResolvePlan` JSON on stdout
    //    (sync summary stays strictly on stderr!).
    let upg_json = fx.run(&[
        "upgrade",
        "--sync",
        "-p",
        "--json",
        "--config-root",
        fx.root_str(),
        "--root",
        fx.root_str(),
    ]);
    assert_eq!(upg_json.status.code(), Some(0));
    let plan: Value = serde_json::from_slice(&upg_json.stdout).unwrap_or_else(|e| {
        panic!(
            "upgrade --sync -p --json must emit strictly one JSON doc ({e}):\n{}",
            String::from_utf8_lossy(&upg_json.stdout)
        )
    });
    assert_eq!(plan["status"], "resolved");
    assert_eq!(plan["actions"][0]["cpv"], "app-misc/ok-1.0");

    // 3. Dynamic fish completion: `mortis __complete fish sync --config-root <dir> ""`
    //    returns configured repo names with `sync-type` / `location` descriptions.
    let comp = fx.run(&[
        "__complete",
        "fish",
        "sync",
        "--config-root",
        fx.root_str(),
        "",
    ]);
    assert_eq!(comp.status.code(), Some(0));
    let comp_out = String::from_utf8_lossy(&comp.stdout);
    assert!(
        comp_out.contains(&format!("alpha\tgit ({})", loc_a.display())),
        "{comp_out}"
    );
    assert!(
        comp_out.contains(&format!("beta\tgit ({})", loc_b.display())),
        "{comp_out}"
    );
}
