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

    let out = Command::new("python3")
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
