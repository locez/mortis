//! Black-box end-to-end CLI integration tests for `mortis sync`,
//! `mortis upgrade --sync`, `/etc/portage/repo.postsync.d/*`,
//! `/etc/portage/postsync.d/*`, non-root write preflight, and dynamic
//! repository name completions (`mortis __complete <shell> sync ...`).

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::{CliFixture, parse_single_json};

#[test]
fn sync_cli_smoke_dry_run_json_color_never_postsync_and_explicit_repo() {
    let fx = CliFixture::bare_sync("git");
    let (uri_a, _) = fx.init_bare_git_repo("alpha");
    let (uri_m, _) = fx.init_bare_git_repo("manual");
    let loc_a = fx.dir.join("repos/alpha");
    let loc_m = fx.dir.join("repos/manual");

    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = alpha\n\n\
         [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri_a}\n\n\
         [manual]\nlocation = {}\nsync-type = git\nsync-uri = {uri_m}\nauto-sync = no\n",
        loc_a.display(),
        loc_m.display(),
    ));

    // Plant an intentionally broken hooks.d manifest to prove `mortis sync` NEVER reads `hooks.d/`.
    fx.write_hook_conf("10-broken.conf", "[hook]\nname = broken\n");

    let postsync_log = fx.dir.join("postsync.log");
    fx.write_postsync(
        "10-log",
        &format!(
            "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$1\" \"$2\" \"$3\" >> '{}'\n",
            postsync_log.display()
        ),
    );
    let force_color = [("CLICOLOR_FORCE", "1")];

    // 1. `--dry-run --json` plans `alpha` without mutating disk or invoking postsync.
    let dry_json = fx.run_rooted("sync", &["--dry-run", "--json"], &force_color);
    assert_eq!(
        dry_json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry_json.stderr)
    );
    let dry_doc = parse_single_json(&dry_json.stdout);
    assert_eq!(dry_doc["dry_run"], true);
    assert_eq!(dry_doc["repos"].as_array().unwrap().len(), 1);
    assert_eq!(dry_doc["repos"][0]["repo"], "alpha");
    assert_eq!(dry_doc["repos"][0]["status"], "dry_run");
    assert!(!loc_a.exists() && !loc_m.exists() && !postsync_log.exists());

    // 2. Human `-p --color=never` emits ZERO ANSI escapes even with `CLICOLOR_FORCE=1`.
    let dry_plain = fx.run_rooted("sync", &["-p", "--color=never"], &force_color);
    assert_eq!(dry_plain.status.code(), Some(0));
    let stderr_plain = String::from_utf8_lossy(&dry_plain.stderr);
    assert!(
        !stderr_plain.contains('\x1b'),
        "leaked ANSI under --color=never:\n{stderr_plain:?}"
    );
    assert!(stderr_plain.contains("alpha"), "{stderr_plain}");

    // 3. Live `--json`: clones `alpha`, runs `repo.postsync.d`, skips `manual`.
    let live = fx.run_rooted("sync", &["--json", "--color=never"], &force_color);
    assert_eq!(
        live.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&live.stderr)
    );
    let rep1 = parse_single_json(&live.stdout);
    assert_eq!(rep1["dry_run"], false);
    assert_eq!(rep1["repos"][0]["repo"], "alpha");
    assert_eq!(rep1["repos"][0]["status"], "updated");
    assert!(!loc_m.exists());
    let ps_txt = fs::read_to_string(&postsync_log).unwrap();
    assert!(
        ps_txt.contains(&format!("alpha|{uri_a}|{}", loc_a.display())),
        "{ps_txt}"
    );

    // 4. Explicit CLI repo target `manual` syncs even with `auto-sync = no`.
    let man = fx.run_rooted("sync", &["--json", "manual"], &force_color);
    assert_eq!(man.status.code(), Some(0));
    let rep_m = parse_single_json(&man.stdout);
    assert_eq!(rep_m["repos"][0]["repo"], "manual");
    assert_eq!(rep_m["repos"][0]["status"], "updated");
    assert!(loc_m.join(".git").is_dir());
}

#[test]
fn upgrade_sync_pretend_and_dynamic_fish_repo_completions() {
    let fx = CliFixture::bare_sync("upg-comp");
    let (uri_a, _) = fx.init_bare_git_repo("alpha");
    let (uri_b, _) = fx.init_bare_git_repo("beta");
    let loc_a = fx.dir.join("repos/alpha");
    let loc_b = fx.dir.join("repos/beta");

    fx.init_profile("");
    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = alpha\n\n\
         [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri_a}\n\n\
         [beta]\nlocation = {}\nsync-type = git\nsync-uri = {uri_b}\n",
        loc_a.display(),
        loc_b.display(),
    ));
    fx.write_world("app-misc/ok\n");

    // Sync once so alpha exists for `upgrade --sync -p` resolution.
    assert_eq!(fx.run_rooted("sync", &[], &[]).status.code(), Some(0));

    // 1. `mortis upgrade --sync -p --color=never` runs dry-run sync then pretend resolution.
    let upg_p = fx.run_rooted(
        "upgrade",
        &["--sync", "-p", "--color=never"],
        &[("CLICOLOR_FORCE", "1")],
    );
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
    let upg_json = fx.run_rooted("upgrade", &["--sync", "-p", "--json"], &[]);
    assert_eq!(upg_json.status.code(), Some(0));
    let plan = parse_single_json(&upg_json.stdout);
    assert_eq!(plan["status"], "resolved");
    assert_eq!(plan["actions"][0]["cpv"], "app-misc/ok-1.0");

    // 3. Dynamic fish completion: `mortis __complete fish sync --config-root <dir> ""`
    //    returns configured repo names with `sync-type` / `location` descriptions.
    let comp = fx.run(
        &[
            "__complete",
            "fish",
            "sync",
            "--config-root",
            fx.root_str(),
            "",
        ],
        &[],
    );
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

#[test]
fn sync_cli_global_postsync_json_purity_and_non_root_preflight() {
    let fx = CliFixture::bare_sync("postsync-preflight");
    let (uri_a, _) = fx.init_bare_git_repo("alpha");
    let (uri_b, _) = fx.init_bare_git_repo("beta");
    let loc_a = fx.dir.join("repos/alpha");
    let loc_b = fx.dir.join("repos/beta");
    let global_log = fx.dir.join("global-postsync.log");

    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = alpha\n\n\
         [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri_a}\n\n\
         [beta]\nlocation = {}\nsync-type = git\nsync-uri = {uri_b}\n",
        loc_a.display(),
        loc_b.display(),
    ));
    fx.write_script(
        "etc/portage/postsync.d/10-global",
        &format!(
            "#!/bin/sh\necho 'noisy stdout must never leak into json'\nprintf 'ran|argc=%s\\n' \"$#\" >> '{}'\n",
            global_log.display()
        ),
    );

    // 1. `--json` (even with `-v`) keeps stdout strictly ONE valid SyncReport with
    //    empty `warnings` when postsync.d succeeds, while human `-v` prints hook stdout
    //    cleanly after the repo lines WITHOUT `!!!`.
    let ok_json = fx.run_rooted("sync", &["-v", "--json", "--color=never"], &[]);
    assert_eq!(
        ok_json.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&ok_json.stderr)
    );
    let doc = parse_single_json(&ok_json.stdout);
    assert_eq!(doc["repos"].as_array().unwrap().len(), 2);
    assert!(
        doc["warnings"].as_array().is_none_or(Vec::is_empty),
        "succeeded postsync.d stdout must not pollute JSON warnings: {doc}"
    );
    assert_eq!(
        fs::read_to_string(&global_log).unwrap().trim(),
        "ran|argc=0",
        "global postsync.d must run once with 0 args"
    );

    let ok_verbose = fx.run_rooted("sync", &["-v", "--color=never"], &[]);
    assert_eq!(ok_verbose.status.code(), Some(0));
    let verbose_err = String::from_utf8_lossy(&ok_verbose.stderr);
    assert!(
        verbose_err.contains("postsync.d/10-global: noisy stdout must never leak into json"),
        "{verbose_err}"
    );
    assert!(
        !verbose_err.contains("!!!"),
        "succeeded postsync.d output under -v must not use '!!!':\n{verbose_err}"
    );
    assert!(
        verbose_err.rfind(">>> ").unwrap()
            < verbose_err
                .find("postsync.d/10-global: noisy stdout must never leak into json")
                .unwrap(),
        "global postsync.d note should appear after repo lines:\n{verbose_err}"
    );

    // 2. Failing global postsync.d exits 1, prints with `!!!` under `-v`, and appears
    //    in `--json` `SyncReport.warnings` while keeping stdout a single valid SyncReport.
    fx.write_script(
        "etc/portage/postsync.d/90-fail",
        "#!/bin/sh\necho 'global boom' >&2\nexit 3\n",
    );
    let fail_verbose = fx.run_rooted("sync", &["-v", "--color=never"], &[]);
    assert_eq!(fail_verbose.status.code(), Some(1));
    let fail_v_err = String::from_utf8_lossy(&fail_verbose.stderr);
    assert!(
        fail_v_err.contains("!!! postsync.d/90-fail failed"),
        "{fail_v_err}"
    );
    let fail_json = fx.run_rooted("sync", &["--json", "--color=never"], &[]);
    assert_eq!(fail_json.status.code(), Some(1));
    let fail_doc = parse_single_json(&fail_json.stdout);
    assert!(
        fail_doc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("postsync.d/90-fail")),
        "{fail_doc}"
    );
    assert!(
        String::from_utf8_lossy(&fail_json.stderr).contains("postsync.d/90-fail"),
        "{}",
        String::from_utf8_lossy(&fail_json.stderr)
    );

    // 3. Non-root unwritable repo fails preflight with exit 1 on non-TTY before spawning git.
    if !mortis_store::sys::safe_fs::is_effective_root() {
        let ro_parent = fx.dir.join("ro-parent");
        fs::create_dir_all(&ro_parent).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();
        fx.write_repos_conf(&format!(
            "[DEFAULT]\nmain-repo = ro\n\n\
             [ro]\nlocation = {}\nsync-type = git\nsync-uri = {uri_a}\n",
            ro_parent.join("repo").display(),
        ));

        let blocked = fx.run_rooted("sync", &["--color=never"], &[]);
        let blocked_json = fx.run_rooted("sync", &["--json", "--color=never"], &[]);
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(blocked.status.code(), Some(1));
        let blocked_err = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            blocked_err.contains("insufficient permissions to modify")
                && blocked_err.contains("--dry-run"),
            "{blocked_err}"
        );
        assert_eq!(blocked_json.status.code(), Some(1));
        let err_doc = parse_single_json(&blocked_json.stdout);
        assert!(
            err_doc["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("insufficient permissions to modify"),
            "{err_doc}"
        );
    }
}

#[test]
fn upgrade_sync_failure_emits_machine_error_for_json_and_ndjson_only() {
    let fx = CliFixture::bare_sync("upg-sync-fail");
    fx.init_profile("");
    let missing_remote = fx.dir.join("does-not-exist.git");
    let loc = fx.dir.join("repos/broken");
    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = broken\n\n\
         [broken]\nlocation = {}\nsync-type = git\nsync-uri = file://{}\n",
        loc.display(),
        missing_remote.display(),
    ));

    // 1. `--json`: exit 1 with single machine-readable JSON error on stdout.
    let fail_json = fx.run_rooted("upgrade", &["--sync", "--json", "--color=never"], &[]);
    assert_eq!(fail_json.status.code(), Some(1));
    let doc = parse_single_json(&fail_json.stdout);
    assert_eq!(doc["error"]["message"], "repository sync failed");

    // 2. `--ndjson`: exit 1 with single-line JSON error on stdout.
    let fail_ndjson = fx.run_rooted("upgrade", &["--sync", "--ndjson", "--color=never"], &[]);
    assert_eq!(fail_ndjson.status.code(), Some(1));
    let nd_doc = parse_single_json(&fail_ndjson.stdout);
    assert_eq!(nd_doc["error"]["message"], "repository sync failed");

    // 3. Human mode: exit 1, empty stdout, NO duplicate `error: repository sync failed` on stderr.
    let fail_human = fx.run_rooted("upgrade", &["--sync", "--color=never"], &[]);
    assert_eq!(fail_human.status.code(), Some(1));
    assert!(
        fail_human.stdout.is_empty(),
        "unexpected human stdout: {}",
        String::from_utf8_lossy(&fail_human.stdout)
    );
    let human_err = String::from_utf8_lossy(&fail_human.stderr);
    assert!(
        !human_err.contains("error: repository sync failed"),
        "human mode must not emit duplicate error line:\n{human_err}"
    );
}
