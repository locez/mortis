//! End-to-end hardening regression tests for `mortis` CLI, hooks signal
//! restoration, `--deselect` `@world_sets` exclusion, `doctor` VDB remnants +
//! `EPREFIX` parity, and `--resume` edge cases.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use mortis_exec::mtimedb::{MtimeDb, ResumeEntry, ResumeList, ResumePkgType};
use mortis_plan::DepcleanPlan;

use common::{BIN, CliFixture, parse_single_json};

fn write_vdb_pkg(eroot: &Path, cat: &str, pf: &str) {
    let dir = eroot.join("var/db/pkg").join(cat).join(pf);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("EAPI"), "8\n").unwrap();
    fs::write(dir.join("SLOT"), "0\n").unwrap();
    fs::write(dir.join("repository"), "test\n").unwrap();
    fs::write(dir.join("RDEPEND"), "\n").unwrap();
}

#[test]
fn deselect_excludes_world_sets_atoms_from_preview_and_live() {
    let fx = CliFixture::with_portage("hardening", "deselect-wsets");
    fx.write_world("app-misc/direct\n");
    let sets_dir = fx.dir.join("etc/portage/sets");
    fs::create_dir_all(&sets_dir).unwrap();
    fs::write(sets_dir.join("custom"), "dev-libs/from-set\n").unwrap();
    fs::write(fx.dir.join("var/lib/portage/world_sets"), "@custom\n").unwrap();

    // Preview must NOT claim `dev-libs/from-set` would be deselected from `@world`.
    let out = fx.run_rooted(
        "--deselect",
        &["-p", "--json", "dev-libs/from-set", "app-misc/direct"],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = parse_single_json(&out.stdout);
    assert_eq!(doc["deselected"], serde_json::json!(["app-misc/direct"]));
    let warnings = doc["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("dev-libs/from-set")),
        "expected not-in-@world warning for world_sets member: {doc}"
    );
}

#[test]
fn doctor_detects_stale_vdb_remnants_and_honors_eprefix_across_doctor_and_prune() {
    let fx = CliFixture::with_portage("hardening", "doctor-eprefix");
    fx.add_pkg("app-misc", "kept-1.0", "amd64", "MIT", "", "");
    fx.add_pkg("dev-libs", "orphan-1.0", "amd64", "MIT", "", "");

    let eprefix = "/opt/prefix";
    let eroot = fx.dir.join("opt/prefix");
    write_vdb_pkg(&eroot, "app-misc", "kept-1.0");
    write_vdb_pkg(&eroot, "dev-libs", "orphan-1.0");
    fs::create_dir_all(eroot.join("var/lib/portage")).unwrap();
    fs::write(eroot.join("var/lib/portage/world"), "app-misc/kept\n").unwrap();

    // Create stale VDB crash remnants under `<eroot>/var/db/pkg/app-misc/`.
    let merging = eroot.join("var/db/pkg/app-misc/-MERGING-broken-1.0");
    let old_dir = eroot.join("var/db/pkg/app-misc/.mortis-old-interrupted-2.0");
    fs::create_dir_all(&merging).unwrap();
    fs::create_dir_all(&old_dir).unwrap();

    // Also place a CONFIG_PROTECT update under `<eroot>/etc`.
    fs::create_dir_all(eroot.join("etc")).unwrap();
    fs::write(eroot.join("etc/._cfg0000_eprefix.conf"), "x=1\n").unwrap();

    let env = [("EPREFIX", eprefix)];
    let doc_out = fx.run_rooted("doctor", &["--json"], &env);
    assert_eq!(
        doc_out.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc = parse_single_json(&doc_out.stdout);
    assert_eq!(doc["world_missing"], serde_json::json!([]));
    let remnants = doc["vdb_remnants"].as_array().unwrap();
    assert_eq!(remnants.len(), 2, "{doc}");
    assert!(
        remnants
            .iter()
            .any(|v| v.as_str().unwrap().ends_with("-MERGING-broken-1.0"))
    );
    assert!(
        remnants
            .iter()
            .any(|v| v.as_str().unwrap().ends_with(".mortis-old-interrupted-2.0"))
    );
    assert_eq!(doc["config_protect"].as_array().unwrap().len(), 1, "{doc}");

    // Quiet mode prints `vdb-remnant:` lines cleanly.
    let quiet_out = fx.run_rooted("doctor", &["-q"], &env);
    assert_eq!(quiet_out.status.code(), Some(1));
    let quiet_txt = String::from_utf8_lossy(&quiet_out.stdout);
    assert!(quiet_txt.contains("vdb-remnant:"), "{quiet_txt}");

    // `mortis prune -p --json` honors `EPREFIX` and finds `dev-libs/orphan-1.0`.
    let prune_out = fx.run_rooted("prune", &["-p", "--json"], &env);
    assert_eq!(
        prune_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&prune_out.stderr)
    );
    let plan = DepcleanPlan::from_json(std::str::from_utf8(&prune_out.stdout).unwrap()).unwrap();
    assert_eq!(plan.remove.len(), 1);
    assert_eq!(plan.remove[0].cpv, "dev-libs/orphan-1.0");
}

#[test]
fn resume_empty_plan_clears_mtimedb_skipfirst_ask_guards_backup_and_autounmask_works() {
    let fx = CliFixture::with_portage("hardening", "resume-fixes");
    fx.add_pkg("app-misc", "done-1.0", "amd64", "MIT", "", "");
    fx.add_pkg("app-misc", "testing-1.0", "~amd64", "MIT", "", "");
    write_vdb_pkg(&fx.dir, "app-misc", "done-1.0");

    let norm = MtimeDb::normalize_root_str(&fx.dir);

    // 1. `upgrade --sync --resume` is rejected at parse time with exit 2.
    let bad = fx.run(&["upgrade", "--sync", "--resume"], &[]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("--sync cannot be combined with --resume")
    );

    // 2. `--resume --skipfirst --ask` on non-TTY when skipping empties the list
    //    fails BEFORE destroying `resume_backup`.
    let mut db_backup = MtimeDb::default();
    db_backup.resume_backup = Some(ResumeList {
        mergelist: vec![ResumeEntry {
            pkg_type: ResumePkgType::Ebuild,
            root: norm.clone(),
            cpv: "app-misc/done-1.0".into(),
            action: "merge".into(),
        }],
        favorites: vec!["app-misc/done".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    });
    db_backup.save(&fx.dir).unwrap();

    let ask_fail = fx.run_rooted("weave", &["--resume", "--skipfirst", "--ask"], &[]);
    assert_eq!(ask_fail.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&ask_fail.stderr).contains("interactive terminal"),
        "stderr={}",
        String::from_utf8_lossy(&ask_fail.stderr)
    );
    let intact = MtimeDb::load(&fx.dir).unwrap();
    assert!(
        intact.resume_backup.is_some(),
        "resume_backup must survive declined/failed --ask"
    );

    // 3. Resuming when `--noreplace` (or already-satisfied empty plan) resolves to
    //    0 actions clears stale `mtimedb["resume"]` on live runs.
    //    Use `--exclude` so the resumed target resolves to 0 actions cleanly.
    let mut db_empty = MtimeDb::default();
    db_empty.begin_resume(ResumeList {
        mergelist: vec![ResumeEntry {
            pkg_type: ResumePkgType::Ebuild,
            root: norm.clone(),
            cpv: "app-misc/done-1.0".into(),
            action: "merge".into(),
        }],
        favorites: vec!["app-misc/done".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    });
    db_empty.save(&fx.dir).unwrap();

    let empty_res = fx.run_rooted(
        "weave",
        &["--resume", "--exclude=app-misc/done", "--json"],
        &[],
    );
    assert_eq!(
        empty_res.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&empty_res.stdout),
        String::from_utf8_lossy(&empty_res.stderr)
    );
    assert!(
        MtimeDb::load(&fx.dir).unwrap().resume.is_none(),
        "live empty resume plan must clear mtimedb['resume']"
    );

    // 4. `--resume --autounmask-write` invokes `resolve_with_autounmask`, writing
    //    `zz-mortis` for a `~amd64`-keyworded resumed package instead of silently UNSATing.
    let mut db_au = MtimeDb::default();
    db_au.begin_resume(ResumeList {
        mergelist: vec![ResumeEntry {
            pkg_type: ResumePkgType::Ebuild,
            root: norm,
            cpv: "app-misc/testing-1.0".into(),
            action: "merge".into(),
        }],
        favorites: vec!["app-misc/testing".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    });
    db_au.save(&fx.dir).unwrap();

    let au_res = fx.run_rooted(
        "weave",
        &["--resume", "--autounmask-write", "--autounmask-continue=n"],
        &[],
    );
    assert_eq!(
        au_res.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&au_res.stdout),
        String::from_utf8_lossy(&au_res.stderr)
    );
    let zz = fx.dir.join("etc/portage/package.accept_keywords/zz-mortis");
    assert!(
        zz.exists(),
        "expected --resume --autounmask-write to create zz-mortis; stderr={}",
        String::from_utf8_lossy(&au_res.stderr)
    );
    let zz_txt = fs::read_to_string(&zz).unwrap();
    assert!(zz_txt.contains("app-misc/testing-1.0 ~amd64"), "{zz_txt}");
}

#[test]
fn post_pre_resolve_hook_sigint_cleanly_interrupts_ask_prompt() {
    let fx = CliFixture::with_portage("hardening", "post-hook-sigint");
    fx.add_pkg("app-misc", "hello-1.0", "amd64", "MIT", "", "");

    let hook_script = fx.write_script(
        "hooks/pre_ok.sh",
        "#!/bin/sh\nprintf '{\"ok\":true,\"changed\":false}\\n'\n",
    );
    fx.write_hook_conf(
        "10-pre.conf",
        &format!(
            "[hook]\nname = pre-ok\nevents = pre-resolve\ncommand = {}\n",
            hook_script.display()
        ),
    );

    // Spawn `mortis weave -a` inside a real PTY so `prompt::confirm_plan` blocks
    // waiting on stdin AFTER `pre-resolve` has executed, then send SIGINT and
    // verify `mortis` terminates promptly with code 130 (or SIGINT).
    let py = r#"
import os, pty, select, signal, subprocess, sys, time

bin_path, root = sys.argv[1], sys.argv[2]
master, slave = pty.openpty()
env = dict(os.environ)
env.pop("EMERGE_DEFAULT_OPTS", None)
env.pop("MORTIS_NO_HOOKS", None)
proc = subprocess.Popen(
    [bin_path, "weave", "-a", "--config-root", root, "--root", root, "app-misc/hello"],
    stdin=slave,
    stdout=slave,
    stderr=slave,
    env=env,
    close_fds=True,
)
os.close(slave)

buf = b""
deadline = time.monotonic() + 10.0
saw_prompt = False
while time.monotonic() < deadline:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if b"Would you like to merge these packages?" in buf:
            saw_prompt = True
            break

if not saw_prompt:
    proc.kill()
    proc.wait()
    os.close(master)
    sys.stderr.write(f"never saw ask prompt; output={buf!r}\n")
    sys.exit(2)

proc.send_signal(signal.SIGINT)
try:
    rc = proc.wait(timeout=3.0)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.wait()
    os.close(master)
    sys.stderr.write("SIGINT was swallowed after pre-resolve hook (timed out waiting for exit)\n")
    sys.exit(3)

os.close(master)
if rc not in (130, -signal.SIGINT):
    sys.stderr.write(f"unexpected exit code {rc}; output={buf!r}\n")
    sys.exit(4)
"#;

    let mut py_cmd = Command::new("python3");
    common::scrub_portage_env(&mut py_cmd);
    let out = py_cmd
        .args(["-c", py, BIN, fx.root_str()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("python3 failed to run");
    assert_eq!(
        out.status.code(),
        Some(0),
        "PTY SIGINT test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn verbose_conflicts_expands_cli_output_and_backtrack_notice_respects_quiet_color_and_default_opts()
{
    let fx = CliFixture::with_portage("hardening", "compat-flags");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");
    fx.add_pkg(
        "dev-libs",
        "masked-2.0",
        "~amd64 ~arm64",
        "MIT",
        "ssl debug",
        "",
    );
    fx.add_pkg("dev-libs", "masked-1.0", "amd64", "PROPRIETARY", "ssl", "");
    fx.add_pkg(
        "app-misc",
        "needs-masked-1.0",
        "amd64",
        "MIT",
        "",
        "dev-libs/masked",
    );
    fx.write_world("app-misc/ok\n");

    // 1. `--verbose-conflicts` expands UNSAT conflict details on stderr (and via EMERGE_DEFAULT_OPTS).
    let norm = fx.run_rooted("resolve", &["--color=never", "app-misc/needs-masked"], &[]);
    assert_eq!(norm.status.code(), Some(1));
    let norm_err = String::from_utf8_lossy(&norm.stderr);
    assert!(
        !norm_err.contains("Detailed conflict candidates:"),
        "{norm_err}"
    );

    let vc = fx.run_rooted(
        "resolve",
        &[
            "--color=never",
            "--verbose-conflicts",
            "app-misc/needs-masked",
        ],
        &[],
    );
    assert_eq!(vc.status.code(), Some(1));
    let vc_err = String::from_utf8_lossy(&vc.stderr);
    assert!(
        vc_err.contains("Detailed conflict candidates:")
            && vc_err.contains("dev-libs/masked-2.0:0::test")
            && vc_err.contains("~arm64")
            && vc_err.contains("dev-libs/masked-1.0:0::test")
            && vc_err.contains("PROPRIETARY"),
        "{vc_err}"
    );

    // Inherited `--verbose-conflicts` from EMERGE_DEFAULT_OPTS expands conflict output;
    // `--ignore-default-opts` suppresses it.
    let env_vc = fx.run_rooted(
        "resolve",
        &["--color=never", "app-misc/needs-masked"],
        &[("EMERGE_DEFAULT_OPTS", "--verbose-conflicts --backtrack=30")],
    );
    assert_eq!(env_vc.status.code(), Some(1));
    let env_vc_err = String::from_utf8_lossy(&env_vc.stderr);
    assert!(
        env_vc_err.contains("Detailed conflict candidates:"),
        "{env_vc_err}"
    );
    assert!(
        !env_vc_err.contains("--backtrack="),
        "EMERGE_DEFAULT_OPTS --backtrack must stay silent:\n{env_vc_err}"
    );

    let env_ign = fx.run_rooted(
        "resolve",
        &[
            "--color=never",
            "--ignore-default-opts",
            "app-misc/needs-masked",
        ],
        &[("EMERGE_DEFAULT_OPTS", "--verbose-conflicts --backtrack 30")],
    );
    assert_eq!(env_ign.status.code(), Some(1));
    let env_ign_err = String::from_utf8_lossy(&env_ign.stderr);
    assert!(
        !env_ign_err.contains("Detailed conflict candidates:")
            && !env_ign_err.contains("--backtrack="),
        "{env_ign_err}"
    );

    // 2. Explicit CLI `--backtrack=30` succeeds, emits ONE notice on stderr (respecting --color),
    //    and keeps `--json` stdout strictly valid single-document JSON.
    for (sub, extra) in [
        (
            "resolve",
            vec!["--backtrack=30", "--color=never", "app-misc/ok"],
        ),
        (
            "weave",
            vec!["-p", "--backtrack", "30", "--color=never", "app-misc/ok"],
        ),
        ("upgrade", vec!["-p", "--backtrack=30", "--color=never"]),
        (
            "fetch",
            vec![
                "--dry-run",
                "--backtrack=30",
                "--color=never",
                "app-misc/ok",
            ],
        ),
    ] {
        let out = fx.run_rooted(sub, &extra, &[]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{sub} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            stderr.matches("--backtrack=30 is ignored").count(),
            1,
            "{sub} stderr={stderr}"
        );
        assert!(stderr.contains("CDCL SAT solver"), "{sub} stderr={stderr}");
        assert!(!stderr.contains('\x1b'), "{sub} stderr={stderr}");
        assert!(!stdout.contains("--backtrack="), "{sub} stdout={stdout}");
    }

    // `--color=always` styles the note prefix on stderr; `--json` stdout stays pure JSON.
    let bt_json = fx.run_rooted(
        "resolve",
        &["--backtrack=30", "--color=always", "--json", "app-misc/ok"],
        &[],
    );
    assert_eq!(bt_json.status.code(), Some(0));
    let doc = parse_single_json(&bt_json.stdout);
    assert_eq!(doc["status"], "resolved");
    let bt_json_err = String::from_utf8_lossy(&bt_json.stderr);
    assert!(
        bt_json_err.contains("\x1b[36;1mnote:\x1b[0m --backtrack=30 is ignored"),
        "{bt_json_err}"
    );

    // 3. `-q` / `--quiet` suppresses the CLI `--backtrack` notice completely.
    let quiet = fx.run_rooted(
        "resolve",
        &["-q", "--backtrack=30", "--color=never", "app-misc/ok"],
        &[],
    );
    assert_eq!(quiet.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&quiet.stderr).contains("--backtrack="),
        "quiet mode must suppress backtrack notice: {}",
        String::from_utf8_lossy(&quiet.stderr)
    );

    // 4. `EMERGE_DEFAULT_OPTS="--backtrack=30"` / `"--backtrack 30"` stays completely silent on success.
    for raw in ["--backtrack=30", "--backtrack 30"] {
        let env_bt = fx.run_rooted(
            "resolve",
            &["--color=never", "app-misc/ok"],
            &[("EMERGE_DEFAULT_OPTS", raw)],
        );
        assert_eq!(env_bt.status.code(), Some(0));
        assert!(
            !String::from_utf8_lossy(&env_bt.stderr).contains("--backtrack="),
            "EMERGE_DEFAULT_OPTS={raw:?} must stay silent: {}",
            String::from_utf8_lossy(&env_bt.stderr)
        );
    }

    // 5. Invalid CLI `--backtrack=abc` exits with code 2 (usage error).
    let bad = fx.run_rooted("resolve", &["--backtrack=abc", "app-misc/ok"], &[]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("non-negative integer"),
        "stderr={}",
        String::from_utf8_lossy(&bad.stderr)
    );
}

#[test]
fn deselect_confines_symlinks_inside_root_and_protects_host_files() {
    use std::os::unix::fs::symlink;

    let fx = CliFixture::with_portage("hardening", "deselect-jail");
    let host_dir = fx.dir.with_file_name(format!(
        "{}-host-outside",
        fx.dir.file_name().unwrap().to_string_lossy()
    ));
    let _ = fs::remove_dir_all(&host_dir);
    fs::create_dir_all(&host_dir).unwrap();

    let host_world = host_dir.join("world");
    let host_sets = host_dir.join("world_sets");
    fs::write(&host_world, "app-misc/escape\napp-misc/stay\n").unwrap();
    fs::write(&host_sets, "@escape-set\n").unwrap();

    let var_portage = fx.dir.join("var/lib/portage");
    symlink(&host_world, var_portage.join("world")).unwrap();
    symlink(&host_sets, var_portage.join("world_sets")).unwrap();

    let esc = fx.run_rooted("--deselect", &["app-misc/escape"], &[]);
    assert_eq!(
        esc.status.code(),
        Some(1),
        "expected confined failure on escaping symlink; stdout={} stderr={}",
        String::from_utf8_lossy(&esc.stdout),
        String::from_utf8_lossy(&esc.stderr)
    );
    assert_eq!(
        fs::read_to_string(&host_world).unwrap(),
        "app-misc/escape\napp-misc/stay\n",
        "host file outside ROOT must remain untouched"
    );

    let esc_set = fx.run_rooted("--deselect", &["@escape-set"], &[]);
    assert_eq!(esc_set.status.code(), Some(1));
    assert_eq!(
        fs::read_to_string(&host_sets).unwrap(),
        "@escape-set\n",
        "host world_sets outside ROOT must remain untouched"
    );

    // Symlink pointing to a file INSIDE ROOT works end-to-end.
    fs::remove_file(var_portage.join("world")).unwrap();
    let dots = fx.dir.join("etc/dots");
    fs::create_dir_all(&dots).unwrap();
    let inner_world = dots.join("world");
    fs::write(
        &inner_world,
        "# kept comment\napp-misc/drop\napp-misc/keep\n",
    )
    .unwrap();
    symlink("../../../etc/dots/world", var_portage.join("world")).unwrap();
    let ok = fx.run_rooted("--deselect", &["--json", "app-misc/drop"], &[]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let doc = parse_single_json(&ok.stdout);
    assert_eq!(doc["deselected"], serde_json::json!(["app-misc/drop"]));
    assert_eq!(
        fs::read_to_string(&inner_world).unwrap(),
        "# kept comment\napp-misc/keep\n"
    );

    let _ = fs::remove_dir_all(&host_dir);
}

#[test]
fn empty_plan_ask_fail_fast_custom_set_post_weave_and_json_purity() {
    let fx = CliFixture::with_portage("hardening", "empty-plan-c03");
    fx.add_pkg("app-misc", "done-1.0", "amd64", "MIT", "", "");
    write_vdb_pkg(&fx.dir, "app-misc", "done-1.0");
    let sets_dir = fx.dir.join("etc/portage/sets");
    fs::create_dir_all(&sets_dir).unwrap();
    fs::write(sets_dir.join("mytools"), "app-misc/done\n").unwrap();

    // 1. `-an` on non-TTY fails fast BEFORE mutating `@world`.
    let an_fail = fx.run_rooted("weave", &["-an", "app-misc/done"], &[]);
    assert_eq!(an_fail.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&an_fail.stderr).contains("interactive terminal"),
        "stderr={}",
        String::from_utf8_lossy(&an_fail.stderr)
    );
    assert!(!fx.dir.join("var/lib/portage/world").exists());

    // 2. `--resume -a` empty plan on non-TTY fails fast BEFORE clearing `mtimedb["resume"]`.
    let norm = MtimeDb::normalize_root_str(&fx.dir);
    let mut db = MtimeDb::default();
    db.begin_resume(ResumeList {
        mergelist: vec![ResumeEntry {
            pkg_type: ResumePkgType::Ebuild,
            root: norm,
            cpv: "app-misc/done-1.0".into(),
            action: "merge".into(),
        }],
        favorites: vec!["@world".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    });
    db.save(&fx.dir).unwrap();
    let res_fail = fx.run_rooted("weave", &["--resume", "-a", "--exclude=app-misc/done"], &[]);
    assert_eq!(res_fail.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&res_fail.stderr).contains("interactive terminal"),
        "stderr={}",
        String::from_utf8_lossy(&res_fail.stderr)
    );
    assert!(
        MtimeDb::load(&fx.dir).unwrap().resume.is_some(),
        "--resume -a non-TTY fail-fast must keep mtimedb['resume'] intact"
    );

    // 3. Live `-n --json` with `@mytools` and an aborting `post-weave` hook:
    //    - records `@mytools` into `world_sets`
    //    - invokes `post-weave` with `recorded_world: ["@mytools"]`
    //    - emits strictly ONE valid ExecReport JSON doc on stdout (zero second error doc)
    //    - exits 1 due to `on_error = abort`
    let hook_seen = fx.dir.join("hook_seen.json");
    let abort_hook = fx.write_script(
        "hooks/post_abort.py",
        &format!(
            "#!/usr/bin/env python3\nimport json, sys\nreq = json.loads(sys.stdin.read())\n\
             open({:?}, 'w').write(json.dumps(req))\n\
             print(json.dumps({{'ok': False, 'message': 'post-weave abort check'}}))\n",
            hook_seen.display().to_string()
        ),
    );
    fx.write_hook_conf(
        "10-post.conf",
        &format!(
            "[hook]\nname = post-abort\nevents = post-weave\non_error = abort\ncommand = {}\n",
            abort_hook.display()
        ),
    );

    let json_run = fx.run_rooted("weave", &["-n", "--json", "@mytools"], &[]);
    assert_eq!(
        json_run.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&json_run.stdout),
        String::from_utf8_lossy(&json_run.stderr)
    );
    let doc = parse_single_json(&json_run.stdout);
    assert_eq!(doc["recorded_world"], serde_json::json!(["@mytools"]));
    let req: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&hook_seen).unwrap()).unwrap();
    assert_eq!(req["event"], "post-weave");
    assert_eq!(req["recorded_world"], serde_json::json!(["@mytools"]));
    assert_eq!(req["merged"], serde_json::json!([]));

    // 4. Under `--ndjson`, `finish` is emitted first followed by `hook_error`.
    let ndjson_run = fx.run_rooted("weave", &["-n", "--ndjson", "app-misc/done"], &[]);
    assert_eq!(ndjson_run.status.code(), Some(1));
    let events: Vec<serde_json::Value> = String::from_utf8_lossy(&ndjson_run.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid NDJSON line"))
        .collect();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["event"], "report");
    assert_eq!(
        events[0]["report"]["recorded_world"],
        serde_json::json!(["app-misc/done"])
    );
    assert_eq!(events[1]["event"], "hook_error");
    assert_eq!(events[1]["hook"], "post-abort");
}

#[test]
fn config_preserves_emerge_arguments_and_status_and_rejects_pretend() {
    let fx = CliFixture::with_portage("hardening", "config");
    fx.write_script(
        "bin/emerge",
        r#"#!/bin/sh
test "$PWD" = / || exit 98
test -z "$PYTHONPATH$EPYTHON$PYTHONSAFEPATH$BASH_FUNC_test" || exit 99
test "$PYTHONNOUSERSITE:${PYTHONDONTWRITEBYTECODE-__UNSET__}" = "1:__UNSET__" || exit 97
test "$ROOT:$SYSROOT" = /:/ || exit 96
printf '%s\n' "$@"
exit 37
"#,
    );
    let run = |args: &[&str]| {
        Command::new(BIN)
            .env_clear()
            .env("PATH", fx.dir.join("bin"))
            .env("PYTHONPATH", "/ignored")
            .env("PYTHONSAFEPATH", "1")
            .env("BASH_FUNC_test", "ignored")
            .env("EPYTHON", "ignored")
            .env("SYSROOT", "/cross")
            .env("ROOT", "/tmp/..")
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&[
        "-av",
        "--config",
        "--ignore-default-opts",
        "=app-misc/demo-1",
    ]);
    assert_eq!(out.status.code(), Some(37));
    assert_eq!(
        out.stdout,
        b"--config\n--ask=y\n--verbose=y\n--ignore-default-opts\n=app-misc/demo-1\n"
    );
    let out = run(&["config", "--pretend", "demo"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--pretend"));
}

#[test]
fn config_uses_prefix_and_absolute_path_outside_virtualenv_and_normalizes_roots() {
    let fx = CliFixture::with_portage("hardening", "config-path");
    for name in ["emerge", "relative/emerge", "venv/bin/emerge"] {
        fx.write_script(name, "#!/bin/sh\nexit 88\n");
    }
    let mut cmd = Command::new(BIN);
    cmd.current_dir(&fx.dir)
        .env_clear()
        .env("VIRTUAL_ENV", fx.dir.join("venv"))
        .env(
            "PATH",
            format!(
                ":.:relative:{}/venv/bin:{}/bin",
                fx.dir.display(),
                fx.dir.display()
            ),
        )
        .env("ROOT", "old")
        .env("PORTAGE_CONFIGROOT", "settings")
        .env("SYSROOT", "/cross")
        .arg("config");
    let missing = cmd.arg("demo").output().unwrap();
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("cannot execute emerge"));
    fx.write_script(
        "bin/emerge",
        "#!/bin/sh\necho \"$ROOT $PORTAGE_CONFIGROOT $SYSROOT\"\n",
    );
    let ambient = cmd.output().unwrap();
    let dir = fx.dir.display();
    assert_eq!(
        String::from_utf8(ambient.stdout).unwrap(),
        format!("{dir}/old {dir}/settings /cross\n")
    );
    fx.write_script(
        "prefix/usr/bin/emerge",
        r#"#!/bin/sh
echo "$ROOT $PORTAGE_CONFIGROOT $SYSROOT"
echo "$@"
"#,
    );
    cmd.env("PORTAGE_OVERRIDE_EPREFIX", fx.dir.join("prefix"))
        .args(["--root", "/", "--config-root", "./cfg", "-a", "-y"]);
    let explicit = cmd.output().unwrap();
    assert_eq!(
        String::from_utf8(explicit.stdout).unwrap(),
        format!("/ {dir}/cfg /\n--config --root / --config-root {dir}/cfg --ask=y --ask=n demo\n")
    );
    let last_ask = cmd.arg("-a").output().unwrap();
    assert!(
        String::from_utf8(last_ask.stdout)
            .unwrap()
            .ends_with("--ask=n --ask=y demo\n")
    );
}
