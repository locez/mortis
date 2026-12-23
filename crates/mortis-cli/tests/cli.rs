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

use mortis_plan::{FetchManifest, FetchReport, Outcome};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_mortis");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mortis-cli-{}-{tag}", std::process::id()));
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
    assert!(usage.contains("Usage: mortis resolve"), "{usage}");
    assert!(usage.contains("mortis fetch"), "{usage}");

    let ver = run(&["--version"], None);
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("mortis "));

    let bad_fetch = run(&["fetch"], None);
    assert_eq!(bad_fetch.status.code(), Some(2));

    let bad_resolve = run(&["resolve"], None);
    assert_eq!(bad_resolve.status.code(), Some(2));

    let bad_mix = run(&["fetch", "--native", "--plan", "x.json"], None);
    assert_eq!(bad_mix.status.code(), Some(2));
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
