//! Black-box end-to-end CLI integration tests for v0.4.0 lifecycle hooks,
//! cold-start recovery, idempotent `EMERGE_DEFAULT_OPTS` replay, `--no-hooks` /
//! `MORTIS_NO_HOOKS=1`, `post-deselect` / `post-prune` single-doc `--json`
//! purity, fail-closed `config-writer`, and built-in `zz-mortis`
//! `--autounmask-write` CLI wiring.

mod common;

use std::fs;

use serde_json::{Value, json};

use common::{CliFixture, parse_single_json};

#[test]
fn pre_resolve_cold_start_recovery_repairs_missing_portage_config() {
    let fx = CliFixture::cold_start("recovery");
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
    let fx = CliFixture::with_portage("v04-hooks", "replay");
    fx.add_pkg("app-misc", "kw-1.0", "~amd64", "MIT", "", "");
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
    assert!(
        !stderr.contains("(load:"),
        "leaked --verbose across reload:\n{stderr}"
    );
}

#[test]
fn pre_resolve_pretend_sets_read_only_and_honors_watch_clean_skip() {
    let fx = CliFixture::with_portage("v04-hooks", "watch");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");
    let watched = fx.dir.join("watched.conf");
    let count_file = fx.dir.join("invocations.log");
    fs::write(&watched, "v1\n").unwrap();

    let script = fx.write_script(
        "bin/watch-hook",
        &format!(
            "#!/bin/sh\nset -eu\ncat >> '{}'\nprintf '{{\"ok\":true,\"changed\":true}}\\n'\n",
            count_file.display(),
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

    // `weave -p` sends `read_only: true`, creates auto-stamp on `changed: true`,
    // and the immediately following `resolve` hits the clean watch fast-path.
    assert_eq!(
        fx.run_rooted("weave", &["-p", "app-misc/ok"], &[])
            .status
            .code(),
        Some(0)
    );
    let log1 = fs::read_to_string(&count_file).unwrap();
    let req1: Value = serde_json::from_str(log1.lines().next().unwrap()).unwrap();
    assert_eq!(req1["read_only"], true);
    assert_eq!(req1["command"], "weave");

    assert_eq!(
        fx.run_rooted("resolve", &["app-misc/ok"], &[])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        fs::read_to_string(&count_file).unwrap().lines().count(),
        1,
        "clean watch/stamp fast-path must skip spawning hook"
    );
}

#[test]
fn no_hooks_opt_outs_and_excluded_commands_skip_hooks() {
    let fx = CliFixture::with_portage("v04-hooks", "optout");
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

    // `--no-hooks` and `MORTIS_NO_HOOKS=1` bypass hooks cleanly.
    assert_eq!(
        fx.run_rooted("resolve", &["--no-hooks", "app-misc/ok"], &[])
            .status
            .code(),
        Some(0)
    );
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
        assert_eq!(fx.run(&raw, &[]).status.code(), Some(0));
    }
}

#[test]
fn post_deselect_e2e_and_abort_preserves_single_json_document() {
    let fx = CliFixture::with_portage("v04-hooks", "deselect");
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
    assert!(
        String::from_utf8_lossy(&live.stderr).contains("post-deselect audit failed"),
        "{}",
        String::from_utf8_lossy(&live.stderr)
    );
    assert_eq!(
        fs::read_to_string(fx.dir.join("var/lib/portage/world")).unwrap(),
        "dev-libs/keep\n"
    );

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
fn config_writer_fail_closed_cli_smoke() {
    let fx = CliFixture::with_portage("v04-hooks", "cw-failclosed");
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
}

#[test]
fn autounmask_write_and_continue_cli_smoke() {
    // 1. `--autounmask-write --autounmask-continue=n --json` (with inherited
    //    `EMERGE_DEFAULT_OPTS="--ask"` suppressed under `--json`) writes zz-mortis
    //    and emits strictly ONE ResolvePlan JSON with `autounmask_applied: true`.
    let fx1 = CliFixture::with_portage("v04-hooks", "zz-cont-n");
    fx1.add_pkg("app-misc", "kw-1.0", "~amd64", "MIT", "", "");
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
    assert_eq!(doc["applied_changes"][0]["atom"], "=app-misc/kw-1.0");
    assert_eq!(
        fs::read_to_string(
            fx1.dir
                .join("etc/portage/package.accept_keywords/zz-mortis")
        )
        .unwrap()
        .trim(),
        "=app-misc/kw-1.0 ~amd64"
    );

    // 2. `--autounmask-write --autounmask-continue=y --ndjson` streams `autounmask_applied`
    //    and reloads config across rounds via the CLI binary.
    let fx2 = CliFixture::with_portage("v04-hooks", "zz-cont-y");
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
        "{stdout}"
    );
    let last = events.last().expect("final unsat event");
    assert_eq!(last["event"], "unsat");
    assert_eq!(last["plan"]["autounmask_applied"], true);
}

#[test]
fn live_prune_fires_post_prune_with_canonical_targets_and_single_json_purity() {
    let fx = CliFixture::with_portage("v04-hooks", "post-prune");
    let vdb_pkg = fx.add_vdb_pkg("app-misc", "orphan-1.0");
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
    let fx = CliFixture::with_portage("v04-hooks", "fetch-pre");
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

#[test]
fn cold_start_pre_resolve_wait_excluded_from_resolve_weave_and_prune_timings() {
    let fx = CliFixture::with_portage("v04-hooks", "cold-timing");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");
    fx.add_vdb_pkg("app-misc", "ok-1.0");
    fx.add_vdb_pkg("app-misc", "orphan-1.0");
    fx.write_world("app-misc/ok\n");
    let script = fx.write_script(
        "bin/slow-pre",
        "#!/bin/sh\ncat >/dev/null\nsleep 0.05\nprintf '{\"ok\":true,\"changed\":false}\\n'\n",
    );
    fx.write_hook_conf(
        "10-slow.conf",
        &format!(
            "[hook]\nname = slow-pre\nevents = pre-resolve\ncommand = {}\n",
            script.display()
        ),
    );

    let res_out = fx.run_rooted("resolve", &["--json", "app-misc/ok"], &[]);
    assert_eq!(
        res_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&res_out.stderr)
    );
    let res_doc = parse_single_json(&res_out.stdout);
    let res_load_ms = res_doc["stats"]["load_ms"].as_u64().unwrap();
    assert!(
        res_load_ms < 50,
        "resolve load_ms leaked pre-resolve wait: {res_load_ms} ms"
    );

    let weave_out = fx.run_rooted("weave", &["--pretend", "--json", "app-misc/ok"], &[]);
    assert_eq!(
        weave_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&weave_out.stderr)
    );
    let weave_doc = parse_single_json(&weave_out.stdout);
    let weave_load_ms = weave_doc["stats"]["load_ms"].as_u64().unwrap();
    assert!(
        weave_load_ms < 50,
        "weave load_ms leaked cold-start wait: {weave_load_ms} ms"
    );

    let prune_out = fx.run_rooted("prune", &["--dry-run", "--json"], &[]);
    assert_eq!(
        prune_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&prune_out.stderr)
    );
    let prune_doc = parse_single_json(&prune_out.stdout);
    let prune_elapsed_ms = prune_doc["elapsed_ms"].as_u64().unwrap();
    assert!(
        prune_elapsed_ms < 50,
        "prune elapsed_ms leaked cold-start wait: {prune_elapsed_ms} ms"
    );
}

#[test]
fn e3_03_cli_hook_scrubs_bash_env_bash_func_and_aligns_roots() {
    let fx = CliFixture::with_portage("v04-hooks", "e3-03-env");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");

    let evil_env = fx.dir.join("evil-bash-env.sh");
    let pwn_marker = fx.dir.join("pwned");
    fs::write(&evil_env, format!("touch '{}'\n", pwn_marker.display())).unwrap();
    let capture_log = fx.dir.join("hook-env.txt");
    let hook = fx.write_script(
        "bin/check-env.bash",
        &format!(
            "#!/bin/bash\n\
             cat >/dev/null\n\
             FUNC_STATE=$(type -t evil_fn 2>/dev/null || echo unset)\n\
             printf '%s|%s|%s|%s\\n' \"${{BASH_ENV:-unset}}\" \"$FUNC_STATE\" \"$ROOT\" \"$PORTAGE_CONFIGROOT\" > '{}'\n\
             printf '{{\"ok\":true,\"changed\":false}}\\n'\n",
            capture_log.display()
        ),
    );
    fx.write_hook_conf(
        "10-env.conf",
        &format!(
            "[hook]\nname = env-check\nevents = pre-resolve\ncommand = {}\n",
            hook.display()
        ),
    );

    let out = fx.run_rooted(
        "resolve",
        &["--json", "app-misc/ok"],
        &[
            ("BASH_ENV", evil_env.to_str().unwrap()),
            ("BASH_FUNC_evil_fn%%", "() { touch /tmp/should-not-run; }"),
            ("ROOT", "/wrong-ambient-root"),
            ("PORTAGE_CONFIGROOT", "/wrong-ambient-cr"),
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!pwn_marker.exists(), "BASH_ENV executed in hook!");
    let captured = fs::read_to_string(&capture_log).unwrap();
    assert_eq!(
        captured.trim(),
        format!("unset|unset|{}|{}", fx.root_str(), fx.root_str())
    );
}

#[test]
fn par9_make_conf_root_propagates_and_refreshes_across_lifecycle_hooks() {
    let fx = CliFixture::with_portage("v04-hooks", "par9-makeconf-root");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");
    fx.add_pkg("app-misc", "kw-1.0", "~amd64", "MIT", "", "");

    let stage1 = fx.dir.join("stage-root-1");
    let stage2 = fx.dir.join("stage-root-2");
    for stage in [&stage1, &stage2] {
        fs::create_dir_all(stage.join("var/db/pkg/app-misc/orphan-1.0")).unwrap();
        let vdb = stage.join("var/db/pkg/app-misc/orphan-1.0");
        fs::write(vdb.join("SLOT"), "0\n").unwrap();
        fs::write(vdb.join("EAPI"), "8\n").unwrap();
        fs::write(vdb.join("DEFINED_PHASES"), "-\n").unwrap();
        fs::write(vdb.join("CONTENTS"), "").unwrap();
        fs::write(vdb.join("repository"), "test\n").unwrap();
        fs::create_dir_all(stage.join("var/lib/portage")).unwrap();
        fs::write(stage.join("var/lib/portage/world"), "app-misc/orphan\n").unwrap();
    }

    // Configure ROOT strictly in make.conf (no --root CLI flag, no ROOT env var).
    fs::write(
        fx.dir.join("etc/portage/make.conf"),
        format!(
            "ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\nROOT=\"{}\"\n",
            stage1.display()
        ),
    )
    .unwrap();

    let pre_log = fx.dir.join("pre.json");
    let pre_env = fx.dir.join("pre.env");
    let cw_log = fx.dir.join("cw.json");
    let cw_env = fx.dir.join("cw.env");
    let post_log = fx.dir.join("post.json");
    let post_env = fx.dir.join("post.env");

    let pre_script = fx.write_script(
        "bin/pre-root",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             cat > '{log}'\n\
             printf '%s|%s\\n' \"$MORTIS_ROOT\" \"$ROOT\" > '{env}'\n\
             printf '{{\"ok\":true,\"changed\":false}}\\n'\n",
            log = pre_log.display(),
            env = pre_env.display(),
        ),
    );
    let cw_script = fx.write_script(
        "bin/cw-root",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             cat > '{log}'\n\
             printf '%s|%s\\n' \"$MORTIS_ROOT\" \"$ROOT\" > '{env}'\n\
             printf '{{\"ok\":false,\"message\":\"stop after capture\"}}\\n'\n",
            log = cw_log.display(),
            env = cw_env.display(),
        ),
    );
    let post_script = fx.write_script(
        "bin/post-root",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             cat > '{log}'\n\
             printf '%s|%s\\n' \"$MORTIS_ROOT\" \"$ROOT\" > '{env}'\n\
             printf '{{\"ok\":true}}\\n'\n",
            log = post_log.display(),
            env = post_env.display(),
        ),
    );
    fx.write_hook_conf(
        "10-root-check.conf",
        &format!(
            "[hook]\nname = pre-check\nevents = pre-resolve\ncommand = {}\n",
            pre_script.display()
        ),
    );
    fx.write_hook_conf(
        "20-cw-check.conf",
        &format!(
            "[hook]\nname = cw-check\nevents = config-writer\ncommand = {}\n",
            cw_script.display()
        ),
    );
    fx.write_hook_conf(
        "30-post-check.conf",
        &format!(
            "[hook]\nname = post-check\nevents = post-prune\ncommand = {}\n",
            post_script.display()
        ),
    );

    let cfg_str = fx.root_str();
    let s1_str = stage1.to_str().unwrap();
    let s2_str = stage2.to_str().unwrap();

    // 1. `resolve --config-root <cfg>` (no --root): `pre-resolve` receives `make.conf` ROOT (`stage1`).
    let res = fx.run(
        &["resolve", "--config-root", cfg_str, "--json", "app-misc/ok"],
        &[],
    );
    assert_eq!(
        res.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&res.stderr)
    );
    let pre_req: Value = serde_json::from_str(&fs::read_to_string(&pre_log).unwrap()).unwrap();
    assert_eq!(pre_req["root"], s1_str);
    assert_eq!(
        fs::read_to_string(&pre_env).unwrap().trim(),
        format!("{s1_str}|{s1_str}")
    );

    // 2. `weave --config-root <cfg> --autounmask-write` (no --root): BOTH `pre-resolve` and
    //    `config-writer` receive `make.conf` ROOT (`stage1`).
    let wv = fx.run(
        &[
            "weave",
            "--config-root",
            cfg_str,
            "--autounmask-write",
            "--json",
            "app-misc/kw",
        ],
        &[],
    );
    assert_eq!(wv.status.code(), Some(1));
    let cw_req: Value = serde_json::from_str(&fs::read_to_string(&cw_log).unwrap()).unwrap();
    assert_eq!(cw_req["root"], s1_str);
    assert_eq!(
        fs::read_to_string(&cw_env).unwrap().trim(),
        format!("{s1_str}|{s1_str}")
    );

    // 3. When `pre-resolve` rewrites `make.conf` `ROOT` from `stage1` -> `stage2` and returns
    //    `changed: true`, `HookContext.root` MUST refresh from `reloaded.root` so `post-prune`
    //    receives `stage2` (while `pre-resolve` saw `stage1`).
    fx.write_script(
        "bin/pre-root",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             cat > '{log}'\n\
             printf '%s|%s\\n' \"$MORTIS_ROOT\" \"$ROOT\" > '{env}'\n\
             printf 'ACCEPT_KEYWORDS=\"amd64\"\\nACCEPT_LICENSE=\"@FREE\"\\nROOT=\"{s2}\"\\n' > '{mc}'\n\
             printf '{{\"ok\":true,\"changed\":true}}\\n'\n",
            log = pre_log.display(),
            env = pre_env.display(),
            s2 = s2_str,
            mc = fx.dir.join("etc/portage/make.conf").display(),
        ),
    );

    let pr = fx.run(
        &["prune", "--config-root", cfg_str, "--json", "orphan"],
        &[],
    );
    assert_eq!(
        pr.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&pr.stdout),
        String::from_utf8_lossy(&pr.stderr)
    );
    let pre_pr_req: Value = serde_json::from_str(&fs::read_to_string(&pre_log).unwrap()).unwrap();
    assert_eq!(pre_pr_req["root"], s1_str);
    let post_pr_req: Value = serde_json::from_str(&fs::read_to_string(&post_log).unwrap()).unwrap();
    assert_eq!(
        post_pr_req["root"], s2_str,
        "post-prune must receive refreshed reloaded.root after pre-resolve changed make.conf ROOT"
    );
    assert_eq!(
        fs::read_to_string(&post_env).unwrap().trim(),
        format!("{s2_str}|{s2_str}")
    );
    // Verify prune actually unmerged from stage2 (leaving stage1 intact).
    assert!(!stage2.join("var/db/pkg/app-misc/orphan-1.0").exists());
    assert!(stage1.join("var/db/pkg/app-misc/orphan-1.0").exists());
}
