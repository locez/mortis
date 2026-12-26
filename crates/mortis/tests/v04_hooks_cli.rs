//! Black-box end-to-end CLI integration tests for v0.4.0 lifecycle hooks,
//! cold-start recovery, idempotent `EMERGE_DEFAULT_OPTS` replay, `--no-hooks` /
//! `MORTIS_NO_HOOKS=1`, `post-deselect` single-doc `--json` purity,
//! fail-closed `config-writer`, and built-in `zz-mortis` `--autounmask-write`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_mortis");

struct HookCliFixture {
    dir: PathBuf,
    repo_dir: PathBuf,
}

impl HookCliFixture {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-v04-hooks-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo_dir = dir.join("repo");
        let fx = Self { dir, repo_dir };
        fx.init_repo();
        fx.init_portage_config("");
        fx
    }

    fn cold_start(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-v04-cold-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("var/db/pkg")).unwrap();
        fs::create_dir_all(dir.join("var/lib/portage")).unwrap();
        let repo_dir = dir.join("repo");
        let fx = Self { dir, repo_dir };
        fx.init_repo();
        fx
    }

    fn init_repo(&self) {
        fs::create_dir_all(self.repo_dir.join("metadata/md5-cache")).unwrap();
        fs::create_dir_all(self.repo_dir.join("profiles")).unwrap();
        fs::write(self.repo_dir.join("metadata/layout.conf"), "masters =\n").unwrap();
        fs::write(self.repo_dir.join("profiles/repo_name"), "test\n").unwrap();
        fs::write(self.repo_dir.join("profiles/arch.list"), "amd64\n").unwrap();
        fs::write(
            self.repo_dir.join("profiles/categories"),
            "app-misc\ndev-libs\n",
        )
        .unwrap();
        fs::write(
            self.repo_dir.join("profiles/license_groups"),
            "FREE MIT GPL-2\nEULA PROPRIETARY\n",
        )
        .unwrap();
    }

    fn init_portage_config(&self, emerge_default_opts: &str) {
        let profile = self.dir.join("etc/portage/make.profile");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join("eapi"), "8\n").unwrap();
        fs::write(
            profile.join("make.defaults"),
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\nUSE=\"\"\n",
        )
        .unwrap();
        self.write_make_conf(emerge_default_opts);
        let repos_conf = self.dir.join("etc/portage/repos.conf");
        fs::create_dir_all(&repos_conf).unwrap();
        fs::write(
            repos_conf.join("test.conf"),
            format!(
                "[DEFAULT]\nmain-repo = test\n\n[test]\nlocation = {}\n",
                self.repo_dir.display()
            ),
        )
        .unwrap();
        fs::create_dir_all(self.dir.join("var/db/pkg")).unwrap();
        fs::create_dir_all(self.dir.join("var/lib/portage")).unwrap();
    }

    fn write_make_conf(&self, emerge_default_opts: &str) {
        let mut text = String::from("ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\n");
        if !emerge_default_opts.is_empty() {
            text.push_str(&format!("EMERGE_DEFAULT_OPTS=\"{emerge_default_opts}\"\n"));
        }
        fs::create_dir_all(self.dir.join("etc/portage")).unwrap();
        fs::write(self.dir.join("etc/portage/make.conf"), text).unwrap();
    }

    fn add_pkg(
        &self,
        cat: &str,
        pf: &str,
        keywords: &str,
        license: &str,
        iuse: &str,
        rdepend: &str,
    ) {
        let dir = self.repo_dir.join("metadata/md5-cache").join(cat);
        fs::create_dir_all(&dir).unwrap();
        let content = format!(
            "DEFINED_PHASES=-\nEAPI=8\nIUSE={iuse}\nKEYWORDS={keywords}\nLICENSE={license}\nRDEPEND={rdepend}\nSLOT=0\n_md5_=00000000000000000000000000000000\n"
        );
        fs::write(dir.join(pf), content).unwrap();
    }

    fn write_world(&self, content: &str) {
        let dir = self.dir.join("var/lib/portage");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("world"), content).unwrap();
    }

    fn write_script(&self, rel: &str, body: &str) -> PathBuf {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn write_hook_conf(&self, filename: &str, body: &str) -> PathBuf {
        let dir = self.dir.join("etc/mortis/hooks.d");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(filename);
        fs::write(&path, body).unwrap();
        path
    }

    fn root_str(&self) -> &str {
        self.dir.to_str().unwrap()
    }

    fn run(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .env_remove("EMERGE_DEFAULT_OPTS")
            .env_remove("MORTIS_NO_HOOKS")
            .env_remove("PORTAGE_CONFIGROOT")
            .env_remove("ROOT")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("mortis binary failed to execute")
    }

    fn run_rooted(&self, subcmd: &str, rest: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let root = self.root_str();
        let mut argv = Vec::with_capacity(rest.len() + 5);
        argv.push(subcmd);
        argv.extend_from_slice(&["--config-root", root, "--root", root]);
        argv.extend_from_slice(rest);
        self.run(&argv, extra_env)
    }
}

impl Drop for HookCliFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn parse_single_json(stdout: &[u8]) -> Value {
    let text = String::from_utf8_lossy(stdout);
    serde_json::from_str::<Value>(text.trim()).unwrap_or_else(|e| {
        panic!("expected strictly ONE valid JSON document, got error {e}:\n{text}")
    })
}

#[test]
fn pre_resolve_cold_start_recovery_repairs_missing_portage_config() {
    let fx = HookCliFixture::cold_start("recovery");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");
    let log_file = fx.dir.join("hook-req.json");
    let env_file = fx.dir.join("hook-env.txt");
    let script = fx.write_script(
        "bin/bootstrap-hook",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             cat > '{log}'\n\
             printf 'NAME=%s\\nEVENT=%s\\nSCHEMA=%s\\nNO_HOOKS=%s\\nCMD=%s\\n' \
               \"$MORTIS_HOOK_NAME\" \"$MORTIS_HOOK_EVENT\" \"$MORTIS_HOOK_SCHEMA\" \
               \"$MORTIS_NO_HOOKS\" \"$MORTIS_COMMAND\" > '{env}'\n\
             mkdir -p '{root}/etc/portage/make.profile' '{root}/etc/portage/repos.conf'\n\
             printf '8\\n' > '{root}/etc/portage/make.profile/eapi'\n\
             printf 'ARCH=\"amd64\"\\nACCEPT_KEYWORDS=\"amd64\"\\nACCEPT_LICENSE=\"@FREE\"\\n' > '{root}/etc/portage/make.profile/make.defaults'\n\
             printf 'ACCEPT_KEYWORDS=\"amd64\"\\nACCEPT_LICENSE=\"@FREE\"\\n' > '{root}/etc/portage/make.conf'\n\
             printf '[DEFAULT]\\nmain-repo = test\\n\\n[test]\\nlocation = {repo}\\n' > '{root}/etc/portage/repos.conf/test.conf'\n\
             printf '{{\"ok\":true,\"changed\":true,\"message\":\"bootstrapped\"}}\\n'\n",
            log = log_file.display(),
            env = env_file.display(),
            root = fx.dir.display(),
            repo = fx.repo_dir.display(),
        ),
    );
    fx.write_hook_conf(
        "10-bootstrap.conf",
        &format!(
            "[hook]\nname = bootstrap\nevents = pre-resolve\ncommand = {}\n",
            script.display()
        ),
    );

    // `/etc/portage/make.profile` does not exist yet!
    assert!(!fx.dir.join("etc/portage/make.profile").exists());

    let out = fx.run_rooted("resolve", &["--json", "app-misc/ok"], &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "cold-start recovery failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let plan = parse_single_json(&out.stdout);
    assert_eq!(plan["status"], "resolved");
    assert_eq!(plan["actions"][0]["cpv"], "app-misc/ok-1.0");

    let req: Value = serde_json::from_str(&fs::read_to_string(&log_file).unwrap()).unwrap();
    assert_eq!(req["schema_version"], 1);
    assert_eq!(req["event"], "pre-resolve");
    assert_eq!(req["command"], "resolve");
    assert_eq!(req["read_only"], true);
    assert_eq!(req["targets"], json!(["app-misc/ok"]));

    let env_txt = fs::read_to_string(&env_file).unwrap();
    assert!(env_txt.contains("NAME=bootstrap"), "{env_txt}");
    assert!(env_txt.contains("EVENT=pre-resolve"), "{env_txt}");
    assert!(env_txt.contains("SCHEMA=1"), "{env_txt}");
    assert!(env_txt.contains("NO_HOOKS=1"), "{env_txt}");
    assert!(env_txt.contains("CMD=resolve"), "{env_txt}");
}

#[test]
fn pre_resolve_idempotent_emerge_default_opts_replay_resets_removed_flags() {
    let fx = HookCliFixture::new("replay");
    fx.add_pkg("app-misc", "kw-1.0", "~amd64", "MIT", "", "");
    // Initial make.conf enables --verbose and --autounmask-write=y.
    fx.write_make_conf("--verbose --autounmask-write=y");

    let script = fx.write_script(
        "bin/strip-defaults",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             cat >/dev/null\n\
             printf 'ACCEPT_KEYWORDS=\"amd64\"\\nACCEPT_LICENSE=\"@FREE\"\\nEMERGE_DEFAULT_OPTS=\"\"\\n' > '{root}/etc/portage/make.conf'\n\
             printf '{{\"ok\":true,\"changed\":true}}\\n'\n",
            root = fx.dir.display(),
        ),
    );
    fx.write_hook_conf(
        "10-strip.conf",
        &format!(
            "[hook]\nname = strip-defaults\nevents = pre-resolve\ncommand = {}\n",
            script.display()
        ),
    );

    let out = fx.run_rooted("weave", &["--color=never", "app-misc/kw"], &[]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    // `--autounmask-write=y` was removed by pre-resolve -> must NOT leak and must NOT write zz-mortis.
    assert!(
        !fx.dir
            .join("etc/portage/package.accept_keywords/zz-mortis")
            .exists(),
        "leaked --autounmask-write=y across reload! stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("pass --autounmask-write to apply"),
        "expected autounmask hint after flag reset:\n{stderr}"
    );
    // `--verbose` was also removed -> timing line must be normal (`Resolved in N ms`), not `(load: ...)`.
    assert!(
        !stderr.contains("(load:"),
        "leaked --verbose across reload:\n{stderr}"
    );
}

#[test]
fn pre_resolve_watch_stamp_clean_skip_and_read_only_behavior() {
    let fx = HookCliFixture::new("watch");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");
    let watched = fx.dir.join("watched.conf");
    let count_file = fx.dir.join("invocations.log");
    fs::write(&watched, "v1\n").unwrap();

    // Hook with watch + auto-managed stamp: returns changed=false on read-only first,
    // then changed=true when `CHANGE_MODE=1` to advance the auto-managed stamp.
    let script = fx.write_script(
        "bin/watch-hook",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             cat >> '{log}'\n\
             if [ \"${{TEST_CHANGED:-0}}\" = \"1\" ]; then\n\
               printf '{{\"ok\":true,\"changed\":true}}\\n'\n\
             else\n\
               printf '{{\"ok\":true,\"changed\":false}}\\n'\n\
             fi\n",
            log = count_file.display(),
        ),
    );
    fx.write_hook_conf(
        "10-watch.conf",
        &format!(
            "[hook]\nname = watch-hook\nevents = pre-resolve\ncommand = {}\nwatch = {}\n",
            script.display(),
            watched.display(),
        ),
    );

    // 1. `-p` sends read_only: true; changed: false leaves auto-managed stamp unwritten.
    let r1 = fx.run_rooted("weave", &["-p", "app-misc/ok"], &[]);
    assert_eq!(r1.status.code(), Some(0));
    let log1 = fs::read_to_string(&count_file).unwrap();
    let req1: Value = serde_json::from_str(log1.lines().next().unwrap()).unwrap();
    assert_eq!(req1["read_only"], true);
    assert_eq!(req1["command"], "weave");
    let auto_stamp = fx.dir.join("var/cache/mortis/hooks/watch-hook.stamp");
    assert!(
        !auto_stamp.exists(),
        "read_only + changed:false must not create auto stamp"
    );

    // 2. When changed=true, auto-managed stamp IS created.
    let r2 = fx.run_rooted("resolve", &["app-misc/ok"], &[("TEST_CHANGED", "1")]);
    assert_eq!(r2.status.code(), Some(0));
    assert!(auto_stamp.is_file(), "auto stamp should be created");
    assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 2);

    // 3. Clean fast-path: watched file unchanged -> hook MUST be skipped!
    let r3 = fx.run_rooted("resolve", &["app-misc/ok"], &[]);
    assert_eq!(r3.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(&count_file).unwrap().lines().count(),
        2,
        "clean watch/stamp fast-path must skip spawning hook"
    );

    // 4. Touching watched file advances mtime -> hook runs again.
    thread::sleep(Duration::from_millis(25));
    fs::write(&watched, "v2\n").unwrap();
    let r4 = fx.run_rooted("resolve", &["app-misc/ok"], &[]);
    assert_eq!(r4.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 3);
}

#[test]
fn no_hooks_opt_outs_and_excluded_commands_skip_hooks() {
    let fx = HookCliFixture::new("optout");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");
    let script = fx.write_script(
        "bin/fail-hook",
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"ok\":false,\"message\":\"forced abort\"}\\n'\n",
    );
    fx.write_hook_conf(
        "10-fail.conf",
        &format!(
            "[hook]\nname = fail-hook\nevents = pre-resolve\ncommand = {}\non_error = abort\n",
            script.display()
        ),
    );

    // Without opt-out: `resolve --json` aborts with exit 1 and single JSON error object.
    let fail = fx.run_rooted("resolve", &["--json", "app-misc/ok"], &[]);
    assert_eq!(fail.status.code(), Some(1));
    let err_doc = parse_single_json(&fail.stdout);
    assert!(
        err_doc["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("forced abort")),
        "{err_doc}"
    );

    // `--no-hooks` bypasses hooks cleanly.
    assert_eq!(
        fx.run_rooted("resolve", &["--no-hooks", "app-misc/ok"], &[])
            .status
            .code(),
        Some(0)
    );

    // `MORTIS_NO_HOOKS=1` bypasses hooks cleanly.
    assert_eq!(
        fx.run_rooted("resolve", &["app-misc/ok"], &[("MORTIS_NO_HOOKS", "1")])
            .status
            .code(),
        Some(0)
    );

    // Excluded commands (`search`, `show`, `completions`, `__complete`, `fetch --plan`) never invoke hooks.
    let plan_path = fx.dir.join("empty-plan.json");
    fs::write(
        &plan_path,
        json!({
            "schema_version": 1,
            "settings": { "distdir": fx.dir.join("d"), "pkgdir": fx.dir.join("p"), "mirrors": [] },
            "distfiles": [],
            "binpkgs": []
        })
        .to_string(),
    )
    .unwrap();
    let plan_str = plan_path.to_str().unwrap();
    for (sub, rest) in [
        ("search", vec!["ok"]),
        ("show", vec!["app-misc/ok"]),
        ("fetch", vec!["--dry-run", "--plan", plan_str]),
    ] {
        let res = fx.run_rooted(sub, &rest, &[]);
        assert_eq!(
            res.status.code(),
            Some(0),
            "excluded cmd {sub} {rest:?} unexpectedly failed:\n{}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
    for raw in [
        vec!["completions", "fish"],
        vec![
            "__complete",
            "fish",
            "weave",
            "--config-root",
            fx.root_str(),
            "",
        ],
    ] {
        let res = fx.run(&raw, &[]);
        assert_eq!(res.status.code(), Some(0), "excluded cmd {raw:?} failed");
    }
}

#[test]
fn post_deselect_e2e_and_abort_preserves_single_json_document() {
    let fx = HookCliFixture::new("deselect");
    fx.write_world("app-misc/ok\ndev-libs/keep\n");
    let log_a = fx.dir.join("a.json");
    let log_b = fx.dir.join("b.json");

    let script_a = fx.write_script(
        "bin/deselect-abort",
        &format!(
            "#!/bin/sh\ncat > '{}'\nprintf '{{\"ok\":false,\"message\":\"post-deselect audit failed\"}}\\n'\n",
            log_a.display()
        ),
    );
    let script_b = fx.write_script(
        "bin/deselect-after",
        &format!(
            "#!/bin/sh\ncat > '{}'\nprintf '{{\"ok\":true}}\\n'\n",
            log_b.display()
        ),
    );
    fx.write_hook_conf(
        "10-abort.conf",
        &format!(
            "[hook]\nname = abort-hook\nevents = post-deselect\ncommand = {}\non_error = abort\n",
            script_a.display()
        ),
    );
    fx.write_hook_conf(
        "20-after.conf",
        &format!(
            "[hook]\nname = after-hook\nevents = post-deselect\ncommand = {}\non_error = warn\n",
            script_b.display()
        ),
    );

    // 1. Dry-run `--deselect -p` MUST NOT invoke `post-deselect`.
    let dry = fx.run_rooted("--deselect", &["-p", "--json", "app-misc/ok"], &[]);
    assert_eq!(dry.status.code(), Some(0));
    assert!(!log_a.exists() && !log_b.exists());

    // 2. Live `--deselect --json`: edits @world, emits strictly ONE valid JSON doc on stdout,
    //    runs BOTH post-deselect hooks in order, logs error to stderr, and exits 1.
    let live = fx.run_rooted("--deselect", &["--json", "app-misc/ok"], &[]);
    assert_eq!(live.status.code(), Some(1));
    let doc = parse_single_json(&live.stdout);
    assert_eq!(doc["dry_run"], false);
    assert_eq!(doc["deselected"], json!(["app-misc/ok"]));

    let stderr = String::from_utf8_lossy(&live.stderr);
    assert!(
        stderr.contains("post-deselect audit failed"),
        "expected hook diagnostic on stderr:\n{stderr}"
    );
    assert_eq!(
        fs::read_to_string(fx.dir.join("var/lib/portage/world")).unwrap(),
        "dev-libs/keep\n"
    );

    // Both hooks received exact `post-deselect` payload.
    for path in [&log_a, &log_b] {
        let req: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(req["schema_version"], 1);
        assert_eq!(req["event"], "post-deselect");
        assert_eq!(req["command"], "deselect");
        assert_eq!(req["deselected"], json!(["app-misc/ok"]));
    }

    // 3. Broken manifest fails closed BEFORE mutating `@world` on live `--deselect`.
    fx.write_hook_conf(
        "05-broken.conf",
        "[hook]\nname = broken\nevents = post-deselect\n",
    );
    let blocked = fx.run_rooted("--deselect", &["dev-libs/keep"], &[]);
    assert_eq!(blocked.status.code(), Some(1));
    assert_eq!(
        fs::read_to_string(fx.dir.join("var/lib/portage/world")).unwrap(),
        "dev-libs/keep\n",
        "broken manifest must fail closed BEFORE editing @world"
    );
}

#[test]
fn config_writer_fail_closed_never_falls_back_to_zz_mortis() {
    let fx = HookCliFixture::new("cw-failclosed");
    fx.add_pkg("app-misc", "kw-1.0", "~amd64", "MIT", "", "");
    let req_log = fx.dir.join("cw-req.json");

    let fail_script = fx.write_script(
        "bin/cw-fail",
        &format!(
            "#!/bin/sh\ncat > '{}'\nprintf '{{\"ok\":false,\"message\":\"policy rejected\"}}\\n'\n",
            req_log.display()
        ),
    );
    fx.write_hook_conf(
        "10-writer.conf",
        &format!(
            "[hook]\nname = custom-writer\nevents = config-writer\ncommand = {}\n",
            fail_script.display()
        ),
    );

    let out = fx.run_rooted(
        "weave",
        &["--autounmask-write", "--json", "app-misc/kw"],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    let zz_path = fx.dir.join("etc/portage/package.accept_keywords/zz-mortis");
    assert!(
        !zz_path.exists(),
        "failing config-writer MUST NEVER fall back to built-in zz-mortis"
    );
    let err_doc = parse_single_json(&out.stdout);
    assert!(
        err_doc["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("policy rejected")),
        "{err_doc}"
    );
    let req: Value = serde_json::from_str(&fs::read_to_string(&req_log).unwrap()).unwrap();
    assert_eq!(req["event"], "config-writer");
    assert_eq!(req["changes"][0]["kind"], "keyword");
    assert_eq!(req["changes"][0]["atom"], "=app-misc/kw-1.0");
    assert_eq!(req["changes"][0]["keyword"], "~amd64");

    // Broken manifest also fails closed before writing zz-mortis.
    fx.write_hook_conf(
        "05-broken.conf",
        "[hook]\nname = bad\nevents = config-writer\n",
    );
    let broken = fx.run_rooted("weave", &["--autounmask-write", "app-misc/kw"], &[]);
    assert_eq!(broken.status.code(), Some(1));
    assert!(!zz_path.exists());
}

#[test]
fn builtin_zz_mortis_autounmask_write_continue_n_json_and_continue_y_non_tty() {
    // 1. Built-in zz-mortis with `--autounmask-write --autounmask-continue=n --json`
    //    writes zz-mortis and emits strictly ONE ResolvePlan JSON with `autounmask_applied: true`.
    let fx1 = HookCliFixture::new("zz-cont-n");
    fx1.add_pkg("app-misc", "kw-1.0", "~amd64", "MIT", "", "");

    // Read-only `-p --autounmask-write` MUST NOT write zz-mortis.
    let pretend = fx1.run_rooted("weave", &["-p", "--autounmask-write", "app-misc/kw"], &[]);
    assert_eq!(pretend.status.code(), Some(1));
    let zz1 = fx1
        .dir
        .join("etc/portage/package.accept_keywords/zz-mortis");
    assert!(!zz1.exists(), "-p must never write zz-mortis");

    // Explicit `--ask` + `--json` remains CLI parse error exit 2.
    let bad_cli = fx1.run_rooted("--autounmask-write", &["-a", "--json", "app-misc/kw"], &[]);
    assert_eq!(bad_cli.status.code(), Some(2));

    // `--ask` on non-TTY fails BEFORE writing anything.
    let non_tty_ask = fx1.run_rooted("weave", &["--autounmask-write", "-a", "app-misc/kw"], &[]);
    assert_eq!(non_tty_ask.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&non_tty_ask.stderr)
            .contains("--ask requires an interactive terminal")
    );
    assert!(!zz1.exists(), "non-TTY --ask must not write zz-mortis");

    // Live `--autounmask-write --autounmask-continue=n --json` (also verifying inherited
    // `EMERGE_DEFAULT_OPTS="--ask"` is suppressed under `--json`).
    fx1.write_make_conf("--ask");
    let stop_json = fx1.run_rooted(
        "weave",
        &[
            "--autounmask-write",
            "--autounmask-continue=n",
            "--json",
            "app-misc/kw",
        ],
        &[],
    );
    assert_eq!(stop_json.status.code(), Some(1));
    let doc = parse_single_json(&stop_json.stdout);
    assert_eq!(doc["autounmask_applied"], true);
    assert_eq!(doc["applied_changes"][0]["kind"], "keyword");
    assert_eq!(doc["applied_changes"][0]["atom"], "=app-misc/kw-1.0");
    assert_eq!(doc["applied_changes"][0]["keyword"], "~amd64");
    assert_eq!(
        fs::read_to_string(&zz1).unwrap().trim(),
        "=app-misc/kw-1.0 ~amd64"
    );

    // 2. Non-TTY `--autounmask-write --autounmask-continue=y --ndjson` automatically
    //    continues across multiple rounds (round 1 unmasks top -> reloads warm index ->
    //    round 2 discovers transitive dep -> writes both to zz-mortis -> stops cleanly on
    //    missing leaf while preserving cumulative `applied_changes` in final `unsat` event).
    let fx2 = HookCliFixture::new("zz-cont-y");
    fx2.add_pkg("app-misc", "top-1.0", "~amd64", "MIT", "", "dev-libs/mid");
    fx2.add_pkg(
        "dev-libs",
        "mid-1.0",
        "~amd64",
        "MIT",
        "",
        "dev-libs/nonexistent",
    );
    let cont = fx2.run_rooted(
        "weave",
        &[
            "--autounmask-write",
            "--autounmask-continue=y",
            "--ndjson",
            "app-misc/top",
        ],
        &[],
    );
    assert_eq!(cont.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&cont.stdout);
    let events: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad ndjson line {l}: {e}")))
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "autounmask_applied" && e["continued"] == true),
        "expected continued autounmask_applied NDJSON event:\n{stdout}"
    );
    let last = events.last().expect("final unsat event");
    assert_eq!(last["event"], "unsat");
    assert_eq!(last["plan"]["autounmask_applied"], true);
    let applied = last["plan"]["applied_changes"].as_array().unwrap();
    assert!(
        applied.iter().any(|c| c["atom"] == "=app-misc/top-1.0"),
        "expected cumulative applied_changes:\n{stdout}"
    );
    let zz2 = fx2
        .dir
        .join("etc/portage/package.accept_keywords/zz-mortis");
    assert!(
        fs::read_to_string(&zz2)
            .unwrap()
            .contains("=app-misc/top-1.0 ~amd64")
    );
}

#[test]
fn live_prune_fires_post_prune_with_canonical_targets_and_single_json_purity() {
    let fx = HookCliFixture::new("post-prune");
    // Install a minimal VDB package (`DEFINED_PHASES=-`, empty `CONTENTS`) and add it to `@world`.
    let vdb_pkg = fx.dir.join("var/db/pkg/app-misc/orphan-1.0");
    fs::create_dir_all(&vdb_pkg).unwrap();
    fs::write(vdb_pkg.join("SLOT"), "0\n").unwrap();
    fs::write(vdb_pkg.join("EAPI"), "8\n").unwrap();
    fs::write(vdb_pkg.join("DEFINED_PHASES"), "-\n").unwrap();
    fs::write(vdb_pkg.join("CONTENTS"), "").unwrap();
    fs::write(vdb_pkg.join("repository"), "test\n").unwrap();
    fx.write_world("app-misc/orphan\n");

    let pre_log = fx.dir.join("pre-prune.json");
    let post_log = fx.dir.join("post-prune.json");
    let pre_script = fx.write_script(
        "bin/pre-prune",
        &format!(
            "#!/bin/sh\ncat > '{}'\nprintf '{{\"ok\":true,\"changed\":false}}\\n'\n",
            pre_log.display()
        ),
    );
    let post_script = fx.write_script(
        "bin/post-prune",
        &format!(
            "#!/bin/sh\ncat > '{}'\nprintf '{{\"ok\":false,\"message\":\"post-prune failed\"}}\\n'\n",
            post_log.display()
        ),
    );
    fx.write_hook_conf(
        "10-pre.conf",
        &format!(
            "[hook]\nname = pre-prune\nevents = pre-resolve\ncommand = {}\n",
            pre_script.display()
        ),
    );
    fx.write_hook_conf(
        "20-post.conf",
        &format!(
            "[hook]\nname = post-prune\nevents = post-prune\ncommand = {}\non_error = abort\n",
            post_script.display()
        ),
    );

    // Target by bare name `orphan`: must canonicalize to `app-misc/orphan` in `post-prune`,
    // unmerge via native backend, deselect from `@world`, emit strictly ONE JSON doc on stdout,
    // and exit 1 due to `post-prune` `on_error = abort`.
    let out = fx.run_rooted("prune", &["--json", "orphan"], &[]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = parse_single_json(&out.stdout);
    assert_eq!(doc["dry_run"], false);
    assert_eq!(doc["deselected_world"], json!(["app-misc/orphan"]));
    assert!(!vdb_pkg.exists(), "orphan VDB entry should be unmerged");
    assert_eq!(
        fs::read_to_string(fx.dir.join("var/lib/portage/world"))
            .unwrap()
            .trim(),
        ""
    );

    let pre_req: Value = serde_json::from_str(&fs::read_to_string(&pre_log).unwrap()).unwrap();
    assert_eq!(pre_req["event"], "pre-resolve");
    assert_eq!(pre_req["command"], "prune");
    assert_eq!(pre_req["read_only"], false);
    assert_eq!(pre_req["targets"], json!(["orphan"]));

    let post_req: Value = serde_json::from_str(&fs::read_to_string(&post_log).unwrap()).unwrap();
    assert_eq!(post_req["schema_version"], 1);
    assert_eq!(post_req["event"], "post-prune");
    assert_eq!(post_req["command"], "prune");
    assert_eq!(post_req["aborted"], false);
    assert_eq!(post_req["explicit_targets"], json!(["app-misc/orphan"]));
    assert_eq!(post_req["unmerged"], json!(["app-misc/orphan-1.0"]));
    assert_eq!(post_req["deselected"], json!(["app-misc/orphan"]));
    assert_eq!(post_req["failed"], json!([]));
}

#[test]
fn fetch_native_runs_pre_resolve_with_read_only_for_dry_run_and_emit_plan() {
    let fx = HookCliFixture::new("fetch-pre");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");
    let log = fx.dir.join("fetch-pre.log");
    let script = fx.write_script(
        "bin/fetch-pre",
        &format!(
            "#!/bin/sh\ncat >> '{}'\nprintf '{{\"ok\":true,\"changed\":false}}\\n'\n",
            log.display()
        ),
    );
    fx.write_hook_conf(
        "10-fetch.conf",
        &format!(
            "[hook]\nname = fetch-pre\nevents = pre-resolve\ncommand = {}\n",
            script.display()
        ),
    );

    let emit = fx.run_rooted("fetch", &["--emit-plan", "app-misc/ok"], &[]);
    assert_eq!(
        emit.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&emit.stderr)
    );
    let _manifest = parse_single_json(&emit.stdout);

    let req: Value = serde_json::from_str(
        fs::read_to_string(&log)
            .unwrap()
            .lines()
            .next()
            .expect("pre-resolve recorded"),
    )
    .unwrap();
    assert_eq!(req["event"], "pre-resolve");
    assert_eq!(req["command"], "fetch");
    assert_eq!(req["read_only"], true);
    assert_eq!(req["targets"], json!(["app-misc/ok"]));
}
