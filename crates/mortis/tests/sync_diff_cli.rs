//! Black-box CLI integration tests for post-sync package catalog diffing
//! (`mortis sync`, `mortis sync -v`, `mortis sync -q`, `mortis sync --json`,
//! `mortis upgrade --sync`, and ANSI/color gating).

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::{CliFixture, parse_single_json};

struct SyncDiffHarness {
    fx: CliFixture,
    work_dir: PathBuf,
    pkgdir: PathBuf,
}

impl SyncDiffHarness {
    fn new(tag: &str) -> Self {
        let fx = CliFixture::bare_sync(tag);
        let (uri, work_dir) = fx.init_bare_git_repo("alpha");
        let loc = fx.dir.join("repos/alpha");
        let pkgdir = fx.dir.join("binpkgs");
        fs::create_dir_all(&pkgdir).unwrap();

        fx.init_profile("");
        fs::write(
            fx.dir.join("etc/portage/make.conf"),
            format!(
                "ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\nPKGDIR=\"{}\"\n",
                pkgdir.display()
            ),
        )
        .unwrap();
        fx.write_repos_conf(&format!(
            "[DEFAULT]\nmain-repo = alpha\n\n\
             [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = no\n",
            loc.display(),
        ));

        let harness = Self {
            fx,
            work_dir,
            pkgdir,
        };
        harness.seed_initial_catalog();
        harness
    }

    fn seed_initial_catalog(&self) {
        for (cat, pf, slot, kw) in [
            ("dev-lang", "python-3.12.8", "3.12", "amd64"),
            ("sys-apps", "ripgrep-15.1.0", "0", "amd64"),
            ("dev-libs", "openssl-3.3.2", "0/3", "amd64"),
            ("app-misc", "old-pkg-1.0.0", "0", "amd64"),
        ] {
            self.write_upstream_md5(cat, pf, slot, kw);
            self.write_vdb(cat, pf, slot, "alpha");
        }
        self.commit_and_push("seed installed catalog");

        self.fx
            .write_world("dev-lang/python:3.12\nsys-apps/ripgrep\n");
        fs::write(
            self.fx.dir.join("etc/portage/package.mask"),
            "=dev-libs/openssl-9.0.0\n",
        )
        .unwrap();
        fs::write(
            self.pkgdir.join("Packages"),
            "REPO: alpha\n\nCPV: sys-apps/ripgrep-15.2.0\nSLOT: 0\n",
        )
        .unwrap();
    }

    fn write_upstream_md5(&self, cat: &str, pf: &str, slot: &str, keywords: &str) {
        common::ensure_repo_category(&self.work_dir, cat);
        let dir = self.work_dir.join("metadata/md5-cache").join(cat);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(pf),
            format!(
                "DEFINED_PHASES=-\nEAPI=8\nIUSE=\nKEYWORDS={keywords}\nLICENSE=MIT\n\
                 RDEPEND=\nSLOT={slot}\nDESCRIPTION=Pkg {pf}\n\
                 _md5_=00000000000000000000000000000000\n"
            ),
        )
        .unwrap();
    }

    fn delete_upstream_md5(&self, cat: &str, pf: &str) {
        let p = self.work_dir.join("metadata/md5-cache").join(cat).join(pf);
        fs::remove_file(p).unwrap();
    }

    fn write_vdb(&self, cat: &str, pf: &str, slot: &str, repo: &str) {
        let dir = self.fx.dir.join("var/db/pkg").join(cat).join(pf);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("EAPI"), "8\n").unwrap();
        fs::write(dir.join("SLOT"), format!("{slot}\n")).unwrap();
        fs::write(dir.join("repository"), format!("{repo}\n")).unwrap();
        fs::write(dir.join("COUNTER"), "1\n").unwrap();
    }

    fn commit_and_push(&self, msg: &str) {
        git_ok(&self.work_dir, &["add", "-A"]);
        git_ok(&self.work_dir, &["commit", "-m", msg]);
        git_ok(&self.work_dir, &["push", "origin", "main"]);
    }

    fn push_standard_delta(&self) {
        self.write_upstream_md5("dev-lang", "python-3.12.9", "3.12", "amd64");
        self.write_upstream_md5("sys-apps", "ripgrep-15.2.0", "0", "amd64");
        self.write_upstream_md5("sys-apps", "ripgrep-16.0.0", "0", "~amd64");
        self.write_upstream_md5("dev-libs", "openssl-3.3.3", "0/3.3", "amd64");
        self.write_upstream_md5("dev-libs", "openssl-9.0.0", "0/9", "amd64");
        self.write_upstream_md5("app-misc", "new-pkg-1.0.0", "0", "amd64");
        self.delete_upstream_md5("app-misc", "old-pkg-1.0.0");
        self.commit_and_push("upgrade world/dep, add new-pkg, delete old-pkg");
    }
}

fn git_ok(cwd: &Path, args: &[&str]) {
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
fn sync_diff_lifecycle_human_verbose_quiet_json_and_up_to_date() {
    let h = SyncDiffHarness::new("lifecycle");

    // 1. First-ever sync builds initial snapshot cache; NO fake `+N new` diff spam.
    let first = h.fx.run_rooted("sync", &["--color=never"], &[]);
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_err = String::from_utf8_lossy(&first.stderr);
    assert!(!first_err.contains('\x1b'), "{first_err:?}");
    assert!(
        !first_err.contains("Changes since last sync:"),
        "first sync must not emit fake diff:\n{first_err}"
    );
    assert!(
        !first_err.contains("new package"),
        "first sync must not report fake added packages:\n{first_err}"
    );
    assert!(
        first_err.contains("initial snapshot cached"),
        "expected dim baseline note on first sync:\n{first_err}"
    );

    // 2. Push upstream upgrades + new package + removed installed package,
    //    then verify Normal human output.
    h.push_standard_delta();
    let second = h.fx.run_rooted("sync", &["--color=never"], &[]);
    assert_eq!(
        second.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let err2 = String::from_utf8_lossy(&second.stderr);
    assert!(!err2.contains('\x1b'), "ANSI leak:\n{err2:?}");
    assert!(err2.contains("Changes since last sync:"), "{err2}");
    assert!(
        err2.contains("Upgradable (3 installed, 2 @world):"),
        "{err2}"
    );
    assert!(
        err2.contains("* dev-lang/python:3.12")
            && err2.contains("3.12.8 -> 3.12.9")
            && err2.contains("[@world]"),
        "{err2}"
    );
    assert!(
        err2.contains("* sys-apps/ripgrep")
            && err2.contains("15.1.0 -> 15.2.0")
            && err2.contains("[bin]  [@world]"),
        "{err2}"
    );
    assert!(
        err2.contains("dev-libs/openssl") && err2.contains("3.3.2 -> 3.3.3"),
        "{err2}"
    );
    // Unaccepted `~amd64` (16.0.0) and hard-masked (9.0.0) must NOT be suggested.
    assert!(!err2.contains("16.0.0"), "{err2}");
    assert!(!err2.contains("9.0.0"), "{err2}");
    // `@world` entries must be sorted ahead of non-`@world` entries.
    assert!(
        err2.find("sys-apps/ripgrep").unwrap() < err2.find("dev-libs/openssl").unwrap(),
        "@world packages must precede non-world packages:\n{err2}"
    );
    assert!(
        err2.contains("Removed while installed (1):")
            && err2.contains("! app-misc/old-pkg")
            && err2.contains("1.0.0::alpha  (no longer in any repo)"),
        "{err2}"
    );
    assert!(
        err2.contains(
            "Tree delta: +1 new package, -1 removed, 3 updated  (run `mortis sync -v` for full list)"
        ),
        "{err2}"
    );
    assert!(
        !err2.contains("Added (1):"),
        "normal mode should not dump full Added list:\n{err2}"
    );

    // 3. Third sync with no upstream changes: `up-to-date`, NO noisy diff block!
    let third = h.fx.run_rooted("sync", &["--color=never"], &[]);
    assert_eq!(third.status.code(), Some(0));
    let err3 = String::from_utf8_lossy(&third.stderr);
    assert!(err3.contains("up-to-date"), "{err3}");
    assert!(
        !err3.contains("Changes since last sync:"),
        "up-to-date sync must not print diff block:\n{err3}"
    );
    let third_json = h.fx.run_rooted("sync", &["--json"], &[]);
    assert_eq!(third_json.status.code(), Some(0));
    let doc3 = parse_single_json(&third_json.stdout);
    assert_eq!(doc3["repos"][0]["status"], "up_to_date");
    assert!(
        doc3.get("diff").is_none(),
        "up-to-date sync must omit diff in JSON: {doc3}"
    );

    // 4. Verbose `-v` renders full `Added` and `Removed` lists without `-v` hint.
    h.write_upstream_md5("app-misc", "fresh-1.0.0", "0", "amd64");
    h.delete_upstream_md5("app-misc", "new-pkg-1.0.0");
    h.commit_and_push("add fresh, remove new-pkg");
    let verbose = h.fx.run_rooted("sync", &["-v", "--color=never"], &[]);
    assert_eq!(verbose.status.code(), Some(0));
    let err_v = String::from_utf8_lossy(&verbose.stderr);
    assert!(!err_v.contains('\x1b'));
    assert!(
        err_v.contains("Tree delta: +1 new package, -1 removed"),
        "{err_v}"
    );
    assert!(
        !err_v.contains("run `mortis sync -v`"),
        "-v must omit the -v hint:\n{err_v}"
    );
    assert!(
        err_v.contains("Added (1):\n    + app-misc/fresh"),
        "{err_v}"
    );
    assert!(
        err_v.contains("Removed (1):\n    - app-misc/new-pkg"),
        "{err_v}"
    );

    // 5. `-q` suppresses diff block in human mode.
    h.write_upstream_md5("app-misc", "fresh-1.1.0", "0", "amd64");
    h.commit_and_push("bump fresh to 1.1.0");
    let quiet = h.fx.run_rooted("sync", &["-q", "--color=never"], &[]);
    assert_eq!(quiet.status.code(), Some(0));
    let err_q = String::from_utf8_lossy(&quiet.stderr);
    assert!(
        !err_q.contains("Changes since last sync:"),
        "-q must suppress human diff:\n{err_q}"
    );

    // 6. `-q --json` STILL captures baseline and populates `diff` in JSON!
    h.write_upstream_md5("app-misc", "fresh-1.2.0", "0", "amd64");
    h.commit_and_push("bump fresh to 1.2.0");
    let q_json = h.fx.run_rooted("sync", &["-q", "--json"], &[]);
    assert_eq!(q_json.status.code(), Some(0));
    let q_doc = parse_single_json(&q_json.stdout);
    assert_eq!(
        q_doc["diff"]["updated_cpns"],
        serde_json::json!(["app-misc/fresh"])
    );
}

#[test]
fn sync_diff_json_contract_and_ansi_color_gating() {
    let h = SyncDiffHarness::new("json-ansi");

    // First sync under `--json` omits `diff` (`None`).
    let first_json = h.fx.run_rooted("sync", &["--json"], &[]);
    assert_eq!(first_json.status.code(), Some(0));
    let doc1 = parse_single_json(&first_json.stdout);
    assert_eq!(doc1["repos"][0]["status"], "updated");
    assert!(
        doc1.get("diff").is_none(),
        "first sync JSON must omit diff: {doc1}"
    );

    // Second sync under `--json` populates the full structured `SyncDiffSummary`.
    h.push_standard_delta();
    let second_json = h.fx.run_rooted("sync", &["--json"], &[]);
    assert_eq!(second_json.status.code(), Some(0));
    let doc2 = parse_single_json(&second_json.stdout);
    let diff = &doc2["diff"];
    assert_eq!(diff["added_cpns"], serde_json::json!(["app-misc/new-pkg"]));
    assert_eq!(
        diff["removed_cpns"],
        serde_json::json!(["app-misc/old-pkg"])
    );
    assert_eq!(
        diff["updated_cpns"],
        serde_json::json!(["dev-lang/python", "dev-libs/openssl", "sys-apps/ripgrep"])
    );
    assert_eq!(
        diff["removed_installed"],
        serde_json::json!([{
            "cpn": "app-misc/old-pkg",
            "version": "1.0.0",
            "slot": "0",
            "repo": "alpha"
        }])
    );
    let upg = diff["upgradable"].as_array().unwrap();
    assert_eq!(upg.len(), 3);
    assert_eq!(upg[0]["cpn"], "dev-lang/python");
    assert_eq!(upg[0]["slot"], "3.12");
    assert_eq!(upg[0]["installed_version"], "3.12.8");
    assert_eq!(upg[0]["available_version"], "3.12.9");
    assert_eq!(upg[0]["in_world"], true);
    assert_eq!(upg[0]["has_binpkg"], false);
    assert_eq!(upg[1]["cpn"], "sys-apps/ripgrep");
    assert_eq!(upg[1]["has_binpkg"], true);
    assert_eq!(upg[1]["in_world"], true);
    assert_eq!(upg[2]["cpn"], "dev-libs/openssl");
    assert_eq!(upg[2]["slot"], "0/3");
    assert_eq!(upg[2]["in_world"], false);

    // Verify ZERO ANSI escapes under `--color=never`, `NO_COLOR=1`, and `TERM=dumb`,
    // and verify ANSI escapes DO appear under `--color=always`.
    struct AnsiCase<'a> {
        label: &'a str,
        args: &'a [&'a str],
        envs: &'a [(&'a str, &'a str)],
        expect_ansi: bool,
    }
    let env_cases = [
        AnsiCase {
            label: "color-never",
            args: &["--color=never"],
            envs: &[("CLICOLOR_FORCE", "1")],
            expect_ansi: false,
        },
        AnsiCase {
            label: "no-color-env",
            args: &[],
            envs: &[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")],
            expect_ansi: false,
        },
        AnsiCase {
            label: "term-dumb",
            args: &[],
            envs: &[("TERM", "dumb"), ("CLICOLOR_FORCE", "1")],
            expect_ansi: false,
        },
        AnsiCase {
            label: "color-always",
            args: &["--color=always"],
            envs: &[],
            expect_ansi: true,
        },
    ];

    for (idx, case) in env_cases.iter().enumerate() {
        h.write_upstream_md5("app-misc", &format!("ansi-check-{idx}.0"), "0", "amd64");
        h.commit_and_push(&format!("ansi check {}", case.label));
        let out = h.fx.run_rooted("sync", case.args, case.envs);
        assert_eq!(out.status.code(), Some(0), "case {} failed", case.label);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Changes since last sync:"),
            "case {} missing diff:\n{stderr}",
            case.label
        );
        assert_eq!(
            stderr.contains('\x1b'),
            case.expect_ansi,
            "case {} unexpected ANSI state:\n{stderr:?}",
            case.label
        );
    }
}

#[test]
fn upgrade_sync_emits_diff_on_stderr_and_preserves_json_stdout_purity() {
    let h = SyncDiffHarness::new("upgrade-sync");
    // Align `@world` with an already-up-to-date installed package (`app-misc/ok-1.0`)
    // so `mortis upgrade --sync` performs a real sync and resolves with 0 actions.
    h.write_vdb("app-misc", "ok-1.0", "0", "alpha");
    h.fx.write_world("app-misc/ok\n");

    // First sync builds the baseline snapshot.
    assert_eq!(h.fx.run_rooted("sync", &[], &[]).status.code(), Some(0));

    // Commit a new package upstream so the next sync has a concrete catalog diff.
    h.write_upstream_md5("app-misc", "extra-1.0", "0", "amd64");
    h.commit_and_push("add extra package");

    // 1. Pretend (`-p`) runs `--dry-run` sync -> NO diff computed or printed.
    let pretend =
        h.fx.run_rooted("upgrade", &["--sync", "-p", "--color=never"], &[]);
    assert_eq!(
        pretend.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&pretend.stderr)
    );
    let pretend_err = String::from_utf8_lossy(&pretend.stderr);
    assert!(pretend_err.contains("dry-run"), "{pretend_err}");
    assert!(
        !pretend_err.contains("Changes since last sync:"),
        "{pretend_err}"
    );

    // 2. Real `mortis upgrade --sync --json --color=never`:
    //    - stdout is strictly ONE valid `ExecReport` JSON (0 items, no SyncReport leak)
    //    - stderr carries the sync summary + `Changes since last sync:` diff with zero ANSI!
    let live_json =
        h.fx.run_rooted("upgrade", &["--sync", "--json", "--color=never"], &[]);
    assert_eq!(
        live_json.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&live_json.stderr)
    );
    let exec_doc = parse_single_json(&live_json.stdout);
    assert_eq!(exec_doc["schema_version"], 1);
    assert_eq!(exec_doc["dry_run"], false);
    assert!(
        exec_doc["items"].as_array().is_some_and(Vec::is_empty),
        "expected empty ExecReport items: {exec_doc}"
    );
    assert!(
        exec_doc.get("repos").is_none(),
        "SyncReport must never leak into upgrade --json stdout: {exec_doc}"
    );
    let live_err = String::from_utf8_lossy(&live_json.stderr);
    assert!(!live_err.contains('\x1b'), "{live_err:?}");
    assert!(
        live_err.contains("Changes since last sync:")
            && live_err.contains("Tree delta: +1 new package"),
        "expected post-sync diff on stderr for upgrade --sync:\n{live_err}"
    );

    // 3. Real `mortis upgrade --sync --color=never` (human mode) also emits the diff on stderr.
    h.write_upstream_md5("app-misc", "extra-2.0", "0", "amd64");
    h.commit_and_push("bump extra package");
    let live_human =
        h.fx.run_rooted("upgrade", &["--sync", "--color=never"], &[]);
    assert_eq!(
        live_human.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&live_human.stderr)
    );
    let human_err = String::from_utf8_lossy(&live_human.stderr);
    assert!(!human_err.contains('\x1b'), "{human_err:?}");
    assert!(
        human_err.contains("Changes since last sync:")
            && human_err.contains("Tree delta: 1 updated"),
        "expected post-sync diff on stderr for human upgrade --sync:\n{human_err}"
    );
}
