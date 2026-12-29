//! End-to-end CLI tests against the compiled `mortis` binary using static
//! plan fixtures and a tiny in-process HTTP server (zero external network).

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use mortis_plan::{
    ExecItemOutcome, ExecReport, FetchManifest, FetchReport, Outcome, ResolvePlan, ResolveStatus,
};
use serde_json::{Value, json};

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_mortis");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mortis-e2e-{}-{tag}", std::process::id()));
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

/// Minimal single-threaded HTTP/1.1 fixture server on 127.0.0.1:0.
struct Server {
    base: String,
    stop: Arc<AtomicBool>,
    addr: std::net::SocketAddr,
    thread: Option<thread::JoinHandle<()>>,
}

impl Server {
    fn start(routes: HashMap<String, Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if flag.load(Ordering::Relaxed) {
                    break;
                }
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req = String::new();
                if reader.read_line(&mut req).is_err() {
                    continue;
                }
                let path = req.split_whitespace().nth(1).unwrap_or("");
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let mut stream = stream;
                match routes.get(path) {
                    Some(body) => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(body);
                    }
                    None => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
            }
        });
        Self {
            base: format!("http://{addr}"),
            stop,
            addr,
            thread: Some(thread),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn run(args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(BIN);
    common::scrub_portage_env(&mut cmd);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn plan_json(dir: &Path, distfiles: Value) -> String {
    json!({
        "schema_version": 1,
        "settings": { "distdir": dir, "pkgdir": dir.join("pkg"), "mirrors": [] },
        "distfiles": distfiles,
        "binpkgs": []
    })
    .to_string()
}

#[test]
fn help_version_and_usage_errors() {
    let help = run(&["--help"], None);
    assert_eq!(help.status.code(), Some(0));
    let usage = String::from_utf8_lossy(&help.stdout);
    assert!(usage.contains("Usage: mortis <command>"), "{usage}");
    for sub in [
        "upgrade",
        "weave",
        "prune",
        "resolve",
        "fetch",
        "search",
        "why",
        "show",
        "completions",
    ] {
        assert!(usage.contains(sub), "missing {sub} in:\n{usage}");
    }

    // Bare `mortis` prints concise top-level help to stderr and exits 2.
    let bare = run(&[], None);
    assert_eq!(bare.status.code(), Some(2));
    assert!(bare.stdout.is_empty());
    let bare_err = String::from_utf8_lossy(&bare.stderr);
    assert!(bare_err.contains("Usage: mortis <command>"), "{bare_err}");

    // Smart typo and target hints on unknown bare arguments.
    let typo = run(&["upgarde"], None);
    assert_eq!(typo.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&typo.stderr).contains("did you mean 'upgrade'?"),
        "{}",
        String::from_utf8_lossy(&typo.stderr)
    );
    let target_hint = run(&["@world"], None);
    assert_eq!(target_hint.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&target_hint.stderr)
            .contains("did you mean 'mortis weave @world'?"),
        "{}",
        String::from_utf8_lossy(&target_hint.stderr)
    );

    let ver = run(&["--version"], None);
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("mortis "));

    let bad_fetch = run(&["fetch"], None);
    assert_eq!(bad_fetch.status.code(), Some(2));

    let bad_resolve = run(&["resolve"], None);
    assert_eq!(bad_resolve.status.code(), Some(2));

    let bad_mix = run(&["fetch", "--native", "--plan", "x.json"], None);
    assert_eq!(bad_mix.status.code(), Some(2));

    let bad_native_usage = run(&["fetch", "--native", "--", "--bogus-flag", "@world"], None);
    assert_eq!(bad_native_usage.status.code(), Some(2));

    let bad_repo_ov = run(
        &[
            "fetch",
            "--solver=portage",
            "--repo-override",
            "gentoo=/r",
            "@world",
        ],
        None,
    );
    assert_eq!(bad_repo_ov.status.code(), Some(2));
}

#[test]
fn plan_file_emit_plan_and_restricted_exit_code() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/plans/complete.json");
    let emitted = run(
        &["fetch", "--plan", fixture.to_str().unwrap(), "--emit-plan"],
        None,
    );
    assert_eq!(emitted.status.code(), Some(0));
    let m = FetchManifest::from_json(std::str::from_utf8(&emitted.stdout).unwrap()).unwrap();
    assert_eq!(m.distfiles.len(), 2);

    // RESTRICT=fetch missing file -> exit 3.
    let tmp = TempDir::new("restricted");
    let plan = plan_json(
        &tmp.0,
        json!([{
            "filename": "manual.zip",
            "size": 5,
            "digests": {"SHA512": "00".repeat(64)},
            "uris": [],
            "restrict": {"fetch": true, "mirror": true, "primaryuri": false},
            "owners": ["app-misc/manual-1"]
        }]),
    );
    let out = run(
        &["fetch", "--plan", "-", "--dry-run", "--json"],
        Some(plan.as_bytes()),
    );
    assert_eq!(out.status.code(), Some(3));
    let report: FetchReport = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report.items[0].outcome, Outcome::Restricted);
}

#[test]
fn fetch_verify_ndjson_present_and_invalid_exit_code() {
    let payload = b"hello mortis distfile\n";
    // Precomputed SHA512 of `b"hello mortis distfile\n"`.
    let sha512 = mortis_store::digest::HashAlgo::Sha512.hex_digest(payload);
    let mut routes = HashMap::new();
    routes.insert("/ok.tar.gz".into(), payload.to_vec());
    routes.insert("/bad.tar.gz".into(), b"corrupted".to_vec());
    let server = Server::start(routes);

    let tmp = TempDir::new("fetch");
    let ok_plan = plan_json(
        &tmp.0,
        json!([{
            "filename": "ok.tar.gz",
            "size": payload.len(),
            "digests": {"SHA512": sha512},
            "uris": [format!("{}/ok.tar.gz", server.base)],
            "owners": ["app-misc/ok-1"]
        }]),
    );

    // 1. Real download with --ndjson -> exit 0, file landed with exact bytes.
    let first = run(
        &["fetch", "--plan", "-", "--ndjson"],
        Some(ok_plan.as_bytes()),
    );
    assert_eq!(
        first.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(fs::read(tmp.0.join("ok.tar.gz")).unwrap(), payload);
    let lines: Vec<Value> = String::from_utf8(first.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(lines.iter().any(|v| v["event"] == "queued"));
    assert_eq!(lines.last().unwrap()["event"], "report");
    assert_eq!(
        lines.last().unwrap()["report"]["items"][0]["outcome"],
        "fetched"
    );

    // 2. Second run -> present, 0 bytes transferred, exit 0.
    let second = run(
        &["fetch", "--plan", "-", "--json"],
        Some(ok_plan.as_bytes()),
    );
    assert_eq!(second.status.code(), Some(0));
    let report: FetchReport = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(
        (report.items[0].outcome, report.items[0].bytes),
        (Outcome::Present, 0)
    );

    // 3. Digest mismatch -> exit 4, no corrupt file left at destination.
    let bad_plan = plan_json(
        &tmp.0,
        json!([{
            "filename": "bad.tar.gz",
            "size": payload.len(),
            "digests": {"SHA512": sha512},
            "uris": [format!("{}/bad.tar.gz", server.base)],
            "owners": ["app-misc/bad-1"]
        }]),
    );
    let bad = run(
        &["fetch", "--plan", "-", "--json"],
        Some(bad_plan.as_bytes()),
    );
    assert_eq!(bad.status.code(), Some(4));
    let report: FetchReport = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(report.items[0].outcome, Outcome::Invalid);
    assert!(!tmp.0.join("bad.tar.gz").exists());

    // 4. `--distdir` overrides the manifest's settings.distdir.
    let override_dir = TempDir::new("distdir-override");
    let overridden = run(
        &[
            "fetch",
            "--plan",
            "-",
            "--distdir",
            override_dir.0.to_str().unwrap(),
            "--json",
        ],
        Some(ok_plan.as_bytes()),
    );
    assert_eq!(overridden.status.code(), Some(0));
    let report: FetchReport = serde_json::from_slice(&overridden.stdout).unwrap();
    assert_eq!(report.items[0].outcome, Outcome::Fetched);
    assert_eq!(report.items[0].path, override_dir.0.join("ok.tar.gz"));
    assert_eq!(fs::read(override_dir.0.join("ok.tar.gz")).unwrap(), payload);
}

#[test]
fn json_mode_emits_structured_error_on_failure() {
    let out = run(
        &[
            "fetch",
            "--plan",
            "/nonexistent/mortis-missing.json",
            "--json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let msg = doc["error"]["message"].as_str().unwrap();
    assert!(msg.contains("mortis-missing.json"), "{doc}");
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

/// Builds a self-contained Portage tree in a temp dir (no host config/VDB).
fn setup_native_fixture(tag: &str, extra_src_uri: Option<(&str, &[u8])>) -> TempDir {
    let tmp = TempDir::new(tag);
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portage");
    copy_tree(&src, &tmp.0);
    // Remove remote mirrors so dry-run/native tests stay 100% offline.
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
    if let Some((url, body)) = extra_src_uri {
        let pkg = tmp.0.join("repo/dev-libs/delta");
        let b2 = mortis_store::digest::HashAlgo::Blake2b.hex_digest(body);
        let s5 = mortis_store::digest::HashAlgo::Sha512.hex_digest(body);
        fs::write(
            pkg.join("Manifest"),
            format!(
                "DIST delta-1.0.tar.gz {} BLAKE2B {b2} SHA512 {s5}\n",
                body.len()
            ),
        )
        .unwrap();
        let ebuild = format!("EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\nSRC_URI=\"{url}\"\n");
        fs::write(pkg.join("delta-1.0.ebuild"), &ebuild).unwrap();
        let md5 = mortis_store::digest::HashAlgo::Md5.hex_digest(ebuild.as_bytes());
        fs::write(
            tmp.0.join("repo/metadata/md5-cache/dev-libs/delta-1.0"),
            format!(
                "DEFINED_PHASES=-\nEAPI=8\nKEYWORDS=amd64\nSLOT=0\nSRC_URI={url}\n_md5_={md5}\n"
            ),
        )
        .unwrap();
    }
    tmp
}

#[test]
fn native_resolve_and_unsat_end_to_end() {
    let tmp = setup_native_fixture("resolve", None);
    let root = tmp.0.to_str().unwrap();
    let repo_ov = format!("test={}/repo", tmp.0.display());

    // Human -pv output for app-misc/alpha (pulls beta, gamma, live).
    let human = run(
        &[
            "resolve",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "app-misc/alpha",
        ],
        None,
    );
    assert_eq!(
        human.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        stdout.contains("[ebuild  N   ] app-misc/alpha-1.0"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Total: 4 packages (4 new; 4 ebuild)"),
        "{stdout}"
    );
    assert!(stdout.contains("Resolved in "), "{stdout}");

    // JSON output round-trips ResolvePlan and orders deps before alpha.
    let json_out = run(
        &[
            "resolve",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "--json",
            "app-misc/alpha",
        ],
        None,
    );
    assert_eq!(json_out.status.code(), Some(0));
    let plan = ResolvePlan::from_json(std::str::from_utf8(&json_out.stdout).unwrap()).unwrap();
    assert!(plan.is_resolved());
    assert_eq!(plan.actions.len(), 4);
    assert_eq!(plan.actions.last().unwrap().cpv, "app-misc/alpha-1.0");

    // UNSAT returns exit 1 with structured conflict in --json and human stderr.
    let unsat_human = run(
        &[
            "resolve",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "app-misc/nope",
        ],
        None,
    );
    assert_eq!(unsat_human.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&unsat_human.stderr).contains("!!! [missing]"),
        "stderr: {}",
        String::from_utf8_lossy(&unsat_human.stderr)
    );

    let unsat_json = run(
        &[
            "resolve",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "--json",
            "app-misc/nope",
        ],
        None,
    );
    assert_eq!(unsat_json.status.code(), Some(1));
    let unsat = ResolvePlan::from_json(std::str::from_utf8(&unsat_json.stdout).unwrap()).unwrap();
    assert_eq!(unsat.status, ResolveStatus::Unsat);
    assert!(unsat.conflict.is_some());

    // PORTAGE_CONFIGROOT and ROOT env vars work when CLI flags are omitted.
    let mut env_cmd = Command::new(BIN);
    common::scrub_portage_env(&mut env_cmd);
    let env_run = env_cmd
        .args(["resolve", "--json", "dev-libs/delta"])
        .env("PORTAGE_CONFIGROOT", root)
        .env("ROOT", root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(
        env_run.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&env_run.stderr)
    );
    let env_plan = ResolvePlan::from_json(std::str::from_utf8(&env_run.stdout).unwrap()).unwrap();
    assert_eq!(env_plan.actions.len(), 1);
    assert_eq!(env_plan.actions[0].cpv, "dev-libs/delta-1.0");
}

#[test]
fn native_fetch_emit_plan_restricted_and_real_download() {
    let payload = b"native solver end-to-end payload\n";
    let mut routes = HashMap::new();
    routes.insert("/delta-1.0.tar.gz".into(), payload.to_vec());
    let server = Server::start(routes);
    let url = format!("{}/delta-1.0.tar.gz", server.base);

    let tmp = setup_native_fixture("native-fetch", Some((&url, payload)));
    let root = tmp.0.to_str().unwrap();
    let repo_ov = format!("test={}/repo", tmp.0.display());

    // 1. Default `mortis fetch` uses native solver directly (no `--native` or `--`).
    let emitted = run(
        &[
            "fetch",
            "--emit-plan",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "-1",
            "dev-libs/delta",
        ],
        None,
    );
    assert_eq!(
        emitted.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&emitted.stderr)
    );
    let m = FetchManifest::from_json(std::str::from_utf8(&emitted.stdout).unwrap()).unwrap();
    assert_eq!(m.distfiles.len(), 1);
    assert_eq!(m.distfiles[0].filename, "delta-1.0.tar.gz");
    assert_eq!(m.distfiles[0].uris, [url]);

    // 2. `mortis fetch -p` / `--pretend` MUST never download files (reports Planned).
    let pretend_dir = TempDir::new("native-pretend-distdir");
    let pretend_fetch = run(
        &[
            "fetch",
            "-p",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "--distdir",
            pretend_dir.0.to_str().unwrap(),
            "--json",
            "-1",
            "dev-libs/delta",
        ],
        None,
    );
    assert_eq!(
        pretend_fetch.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&pretend_fetch.stderr)
    );
    let pretend_report: FetchReport = serde_json::from_slice(&pretend_fetch.stdout).unwrap();
    assert_eq!(pretend_report.items[0].outcome, Outcome::Planned);
    assert!(
        !pretend_dir.0.join("delta-1.0.tar.gz").exists(),
        "fetch -p must never download distfiles"
    );

    // 3. Full pure-Rust solve -> download -> verify into temp --distdir.
    let distdir = TempDir::new("native-distdir");
    let fetched = run(
        &[
            "fetch",
            "--solver=native",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "--distdir",
            distdir.0.to_str().unwrap(),
            "--json",
            "--",
            "-1",
            "dev-libs/delta",
        ],
        None,
    );
    assert_eq!(
        fetched.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&fetched.stderr)
    );
    let report: FetchReport = serde_json::from_slice(&fetched.stdout).unwrap();
    assert_eq!(report.items[0].outcome, Outcome::Fetched);
    assert_eq!(
        fs::read(distdir.0.join("delta-1.0.tar.gz")).unwrap(),
        payload
    );

    // 3. RESTRICT=fetch missing distfile via `--native --dry-run` -> exit 3.
    let restricted = run(
        &[
            "fetch",
            "--native",
            "--dry-run",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "--json",
            "--",
            "app-misc/alpha",
        ],
        None,
    );
    assert_eq!(restricted.status.code(), Some(3));
    let report: FetchReport = serde_json::from_slice(&restricted.stdout).unwrap();
    assert!(
        report
            .items
            .iter()
            .any(|i| i.name == "beta-2.0.zip" && i.outcome == Outcome::Restricted)
    );

    // 4. `mortis fetch` UNSAT routes through `resolve_out::format_conflict` (hints preserved).
    let fetch_unsat = run(
        &[
            "fetch",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delt",
        ],
        None,
    );
    assert_eq!(fetch_unsat.status.code(), Some(1));
    let unsat_err = String::from_utf8_lossy(&fetch_unsat.stderr);
    assert!(unsat_err.contains("!!! [missing]"), "{unsat_err}");
    assert!(
        unsat_err.contains("did you mean:") && unsat_err.contains("dev-libs/delta"),
        "{unsat_err}"
    );
}

#[test]
fn weave_dry_run_human_json_ndjson_unsat_and_ask_guard() {
    let tmp = setup_native_fixture("weave-dry", None);
    let root = tmp.0.to_str().unwrap();
    let repo_ov = format!("test={}/repo", tmp.0.display());
    let run_w = |extra: &[&str], target: &str| {
        let mut args = vec!["weave"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&[
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            target,
        ]);
        run(&args, None)
    };

    // 1. Q5: Human dry-run renders ONE unified preview on stdout (no duplicate list on stderr).
    let human = run_w(&["--dry-run"], "app-misc/alpha");
    assert_eq!(
        human.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let stdout = String::from_utf8_lossy(&human.stdout);
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        stdout.contains("[ebuild  N   ] app-misc/alpha-1.0"),
        "{stdout}"
    );
    assert_eq!(
        stdout.matches("app-misc/alpha-1.0").count(),
        1,
        "unified dry-run must print each package only once:\n{stdout}"
    );
    assert!(
        stdout.contains("mortis weave (dry-run): 4 actions planned, 0 merge-wait barriers"),
        "{stdout}"
    );
    assert!(!stdout.contains("[barrier]"), "{stdout}");
    assert!(
        stderr.is_empty(),
        "dry-run must not duplicate package list on stderr: {stderr}"
    );

    // 1b. `-p` / `--pretend` renders clean resolve preview without the dry-run barrier summary,
    //     and `-p --json` emits the ResolvePlan JSON directly.
    let pretend_human = run_w(&["-p"], "app-misc/alpha");
    assert_eq!(pretend_human.status.code(), Some(0));
    let p_out = String::from_utf8_lossy(&pretend_human.stdout);
    let p_err = String::from_utf8_lossy(&pretend_human.stderr);
    assert!(
        p_out.contains("[ebuild  N   ] app-misc/alpha-1.0"),
        "{p_out}"
    );
    assert!(!p_out.contains("(dry-run):"), "{p_out}");
    assert!(p_err.is_empty(), "{p_err}");
    let pretend_json = run_w(&["-p", "--json"], "app-misc/alpha");
    assert_eq!(pretend_json.status.code(), Some(0));
    let p_plan =
        ResolvePlan::from_json(std::str::from_utf8(&pretend_json.stdout).unwrap()).unwrap();
    assert_eq!(p_plan.actions.len(), 4);

    // 2. JSON dry-run emits valid ExecReport with Planned items and barriers.
    let json_out = run_w(&["--dry-run", "--json"], "app-misc/alpha");
    assert_eq!(json_out.status.code(), Some(0));
    let report = ExecReport::from_json(std::str::from_utf8(&json_out.stdout).unwrap()).unwrap();
    assert!(report.dry_run && report.is_success());
    assert_eq!(report.summary.planned, 4);
    assert!(
        report
            .items
            .iter()
            .all(|i| i.outcome == ExecItemOutcome::Planned)
    );
    // Ordinary non-system/non-toolchain deps (beta/gamma/live) must not trigger
    // global merge-wait drain barriers.
    assert!(report.items.iter().all(|i| !i.barrier));

    // 3. NDJSON dry-run streams events ending with the final report event.
    let ndjson_out = run_w(&["--dry-run", "--ndjson"], "app-misc/alpha");
    assert_eq!(ndjson_out.status.code(), Some(0));
    let lines: Vec<Value> = String::from_utf8(ndjson_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.last().unwrap()["event"], "report");
    assert_eq!(lines.last().unwrap()["report"]["summary"]["planned"], 4);

    // 4. UNSAT under weave exits 1 with structured JSON ResolvePlan.
    let unsat = run_w(&["--dry-run", "--json"], "app-misc/nope");
    assert_eq!(unsat.status.code(), Some(1));
    let plan = ResolvePlan::from_json(std::str::from_utf8(&unsat.stdout).unwrap()).unwrap();
    assert_eq!(plan.status, ResolveStatus::Unsat);

    // 4b. UNSAT under weave --ndjson emits a single valid NDJSON line.
    let unsat_nd = run_w(&["--dry-run", "--ndjson"], "app-misc/nope");
    assert_eq!(unsat_nd.status.code(), Some(1));
    let nd_text = String::from_utf8(unsat_nd.stdout).unwrap();
    let nd_lines: Vec<&str> = nd_text.lines().collect();
    assert_eq!(nd_lines.len(), 1, "expected 1 NDJSON line: {nd_text}");
    let nd_val: Value = serde_json::from_str(nd_lines[0]).unwrap();
    assert_eq!(nd_val["event"], "unsat");
    assert_eq!(nd_val["plan"]["status"], "unsat");

    // 5. `--ask` refuses to proceed without an interactive TTY.
    let non_tty = run_w(&["--ask"], "app-misc/alpha");
    assert_eq!(non_tty.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&non_tty.stderr).contains("interactive terminal"),
        "stderr: {}",
        String::from_utf8_lossy(&non_tty.stderr)
    );
}
