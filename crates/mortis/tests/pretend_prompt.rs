//! Real-PTY end-to-end tests for the classic Gentoo `emerge` non-root
//! interactive `--pretend` fallback prompt across `weave`/`upgrade`, `prune`,
//! and standalone `--deselect`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_mortis");

const PTY_HARNESS: &str = r#"
import errno, json, os, pty, select, subprocess, sys, termios, time

mode = sys.argv[1]
replies = json.loads(sys.argv[2])
cmd = sys.argv[3:]

master, slave = pty.openpty()
attrs = termios.tcgetattr(slave)
attrs[1] &= ~termios.ONLCR
attrs[3] &= ~termios.ECHO
termios.tcsetattr(slave, termios.TCSANOW, attrs)

if mode == "all":
    proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
elif mode == "stdin_only":
    proc = subprocess.Popen(cmd, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
elif mode == "stderr_only":
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=slave, close_fds=True)
else:
    raise ValueError(mode)

os.close(slave)

if mode == "stdin_only":
    out, err = proc.communicate(timeout=15)
    os.close(master)
    sys.stdout.buffer.write(out)
    sys.stderr.buffer.write(err)
    sys.exit(proc.returncode)

buf = bytearray()
reply_idx = 0
prompts_seen = 0
deadline = time.monotonic() + 15.0

while time.monotonic() < deadline:
    r, _, _ = select.select([master], [], [], 0.05)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError as e:
            if e.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        buf.extend(chunk)
        # Count prompts observed on PTY (works with both ANSI and plain styling).
        count = buf.count(b"Would you like to add --pretend to options?")
        while count > prompts_seen and reply_idx < len(replies):
            prompts_seen += 1
            item = replies[reply_idx]
            reply_idx += 1
            if item is None:
                os.write(master, b"\x04")
            else:
                os.write(master, item.encode("utf-8"))
    elif proc.poll() is not None:
        # Drain any trailing bytes before exiting.
        while True:
            r2, _, _ = select.select([master], [], [], 0.02)
            if not r2:
                break
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
        break
else:
    proc.kill()
    proc.wait()
    os.close(master)
    sys.stderr.write("PTY harness timed out\n")
    sys.exit(124)

os.close(master)
rc = proc.wait(timeout=5)
if mode == "stderr_only":
    out = proc.stdout.read()
    sys.stdout.buffer.write(out)
    sys.stderr.buffer.write(buf)
else:
    sys.stdout.buffer.write(buf)
sys.exit(rc)
"#;

struct ReadOnlyFixture {
    dir: PathBuf,
    is_unwritable: bool,
}

impl ReadOnlyFixture {
    fn new(tag: &str, default_opts: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("mortis-pretend-pty-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portage");
        copy_tree(&src, &dir);
        let _ = fs::remove_file(dir.join("etc/portage/mirrors"));
        fs::write(
            dir.join("etc/portage/make.conf"),
            format!(
                "DISTDIR=\"{0}/distfiles\"\nPKGDIR=\"{0}/binpkgs\"\nGENTOO_MIRRORS=\"\"\nEMERGE_DEFAULT_OPTS=\"{default_opts}\"\n",
                dir.display()
            ),
        )
        .unwrap();
        let repos_conf = dir.join("etc/portage/repos.conf");
        fs::create_dir_all(&repos_conf).unwrap();
        fs::write(
            repos_conf.join("test.conf"),
            format!(
                "[DEFAULT]\nmain-repo = test\n[test]\nlocation = {}/repo\n",
                dir.display()
            ),
        )
        .unwrap();

        let vdb = dir.join("var/db/pkg");
        for (cat, pf, rdep) in [
            ("app-misc", "kept-1.0", "dev-libs/needed\n"),
            ("dev-libs", "needed-1.0", "\n"),
            ("dev-util", "orphan-2.0", "\n"),
        ] {
            let pdir = vdb.join(cat).join(pf);
            fs::create_dir_all(&pdir).unwrap();
            fs::write(pdir.join("SLOT"), "0\n").unwrap();
            fs::write(pdir.join("EAPI"), "8\n").unwrap();
            fs::write(pdir.join("RDEPEND"), rdep).unwrap();
            fs::write(pdir.join("repository"), "test\n").unwrap();
        }
        let portage_lib = dir.join("var/lib/portage");
        fs::create_dir_all(&portage_lib).unwrap();
        let world = portage_lib.join("world");
        fs::write(&world, "app-misc/kept\ndev-libs/delta\n").unwrap();

        // Lock down VDB and @world read-only to simulate non-root execution.
        fs::set_permissions(&vdb, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&world, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&portage_lib, fs::Permissions::from_mode(0o555)).unwrap();
        let is_unwritable = fs::OpenOptions::new().append(true).open(&world).is_err();

        Self { dir, is_unwritable }
    }

    fn root_str(&self) -> &str {
        self.dir.to_str().unwrap()
    }

    fn repo_override(&self) -> String {
        format!("test={}/repo", self.dir.display())
    }
}

impl Drop for ReadOnlyFixture {
    fn drop(&mut self) {
        let _ = fs::set_permissions(
            self.dir.join("var/lib/portage"),
            fs::Permissions::from_mode(0o755),
        );
        let _ = fs::set_permissions(
            self.dir.join("var/lib/portage/world"),
            fs::Permissions::from_mode(0o644),
        );
        let _ = fs::set_permissions(
            self.dir.join("var/db/pkg"),
            fs::Permissions::from_mode(0o755),
        );
        let _ = fs::remove_dir_all(&self.dir);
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

struct PtyResult {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_pty(
    mode: &str,
    replies: &[Option<&str>],
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> PtyResult {
    let replies_json = serde_json::to_string(replies).unwrap();
    let mut cmd = Command::new("python3");
    cmd.arg("-c")
        .arg(PTY_HARNESS)
        .arg(mode)
        .arg(&replies_json)
        .arg(BIN)
        .args(args)
        .env_remove("EMERGE_DEFAULT_OPTS")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("TERM", "xterm-256color")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("python3 PTY harness failed to spawn");
    PtyResult {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn has_python3() -> bool {
    Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn interactive_tty_yes_and_enter_fall_back_to_pretend_across_all_mutating_commands() {
    if !has_python3() {
        return;
    }
    let fx = ReadOnlyFixture::new("yes", "--ask");
    if !fx.is_unwritable {
        return;
    }
    let root = fx.root_str();
    let repo_ov = fx.repo_override();

    // 1. `mortis weave` + `y` falls back to pretend preview and exits 0.
    let w = run_pty(
        "all",
        &[Some("y\n")],
        &[
            "weave",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delta",
        ],
        &[],
    );
    assert_eq!(w.code, 0, "weave output:\n{}", w.stdout);
    assert!(
        w.stdout
            .contains("This action requires superuser access..."),
        "{}",
        w.stdout
    );
    assert!(
        w.stdout
            .contains("Would you like to add --pretend to options?"),
        "{}",
        w.stdout
    );
    assert!(w.stdout.contains("dev-libs/delta-1.0"), "{}", w.stdout);
    assert!(
        !w.stdout.contains("Would you like to merge these packages?"),
        "pretend fallback must not prompt --ask a second time:\n{}",
        w.stdout
    );
    // Default TTY color styles [Yes/No] with ANSI green/red.
    assert!(w.stdout.contains("\x1b[32;1mYes\x1b[0m"), "{}", w.stdout);
    assert!(w.stdout.contains("\x1b[31;1mNo\x1b[0m"), "{}", w.stdout);

    // 2. Classic `mortis -a <pkg>` shorthand (matching `emerge -a fish`) + invalid input + Enter.
    let a = run_pty(
        "all",
        &[Some("maybe\n"), Some("\n")],
        &[
            "-a",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
            "dev-libs/delta",
        ],
        &[],
    );
    assert_eq!(a.code, 0, "-a output:\n{}", a.stdout);
    assert!(
        a.stdout.contains("response 'maybe' not understood"),
        "{}",
        a.stdout
    );
    assert!(a.stdout.contains("dev-libs/delta-1.0"), "{}", a.stdout);

    // 3. `mortis upgrade` + empty Enter falls back to pretend preview and exits 0.
    let u = run_pty(
        "all",
        &[Some("\n")],
        &[
            "upgrade",
            "--ignore-default-opts",
            "--config-root",
            root,
            "--root",
            root,
            "--repo-override",
            &repo_ov,
        ],
        &[],
    );
    assert_eq!(u.code, 0, "upgrade output:\n{}", u.stdout);
    assert!(
        u.stdout
            .contains("This action requires superuser access..."),
        "{}",
        u.stdout
    );
    assert!(u.stdout.contains("dev-libs/delta-1.0"), "{}", u.stdout);

    // 4. `mortis prune` + `y` falls back to `prune -p` preview without touching VDB.
    let p = run_pty(
        "all",
        &[Some("y\n")],
        &["prune", "--config-root", root, "--root", root],
        &[],
    );
    assert_eq!(p.code, 0, "prune output:\n{}", p.stdout);
    assert!(
        p.stdout
            .contains("This action requires superuser access..."),
        "{}",
        p.stdout
    );
    assert!(p.stdout.contains("dev-util/orphan-2.0"), "{}", p.stdout);
    assert!(fx.dir.join("var/db/pkg/dev-util/orphan-2.0").exists());

    // 5. Standalone `mortis --deselect` + Enter falls back to `--deselect -p` preview.
    let d = run_pty(
        "all",
        &[Some("\n")],
        &["--deselect", "--config-root", root, "--root", root, "delta"],
        &[],
    );
    assert_eq!(d.code, 0, "deselect output:\n{}", d.stdout);
    assert!(
        d.stdout
            .contains("This action requires superuser access..."),
        "{}",
        d.stdout
    );
    assert!(d.stdout.contains("dev-libs/delta"), "{}", d.stdout);
    let world_after = fs::read_to_string(fx.dir.join("var/lib/portage/world")).unwrap();
    assert!(world_after.contains("dev-libs/delta"), "{world_after}");
}

#[test]
fn interactive_tty_no_and_eof_abort_cleanly_with_exit_1() {
    if !has_python3() {
        return;
    }
    let fx = ReadOnlyFixture::new("no", "");
    if !fx.is_unwritable {
        return;
    }
    let root = fx.root_str();
    let repo_ov = fx.repo_override();

    for (label, replies, args) in [
        (
            "weave-no",
            vec![Some("n\n")],
            vec![
                "weave",
                "--config-root",
                root,
                "--root",
                root,
                "--repo-override",
                &repo_ov,
                "dev-libs/delta",
            ],
        ),
        (
            "weave-eof",
            vec![None],
            vec![
                "weave",
                "--config-root",
                root,
                "--root",
                root,
                "--repo-override",
                &repo_ov,
                "dev-libs/delta",
            ],
        ),
        (
            "prune-no",
            vec![Some("no\n")],
            vec!["prune", "--config-root", root, "--root", root],
        ),
        (
            "deselect-no",
            vec![Some("n\n")],
            vec!["--deselect", "--config-root", root, "--root", root, "delta"],
        ),
    ] {
        let res = run_pty("all", &replies, &args, &[]);
        assert_eq!(res.code, 1, "{label} output:\n{}", res.stdout);
        assert!(
            res.stdout
                .contains("This action requires superuser access..."),
            "{label}: {}",
            res.stdout
        );
        assert!(res.stdout.contains("Quitting."), "{label}: {}", res.stdout);
        assert!(
            !res.stdout.contains("insufficient permissions"),
            "{label}: {}",
            res.stdout
        );
    }
}

#[test]
fn color_never_no_color_and_dumb_term_emit_zero_ansi_on_real_tty() {
    if !has_python3() {
        return;
    }
    let fx = ReadOnlyFixture::new("nocolor", "");
    if !fx.is_unwritable {
        return;
    }
    let root = fx.root_str();
    let repo_ov = fx.repo_override();

    let cases = [
        (
            "color-never",
            vec![
                "weave",
                "--color=never",
                "--config-root",
                root,
                "--root",
                root,
                "--repo-override",
                &repo_ov,
                "dev-libs/delta",
            ],
            vec![("CLICOLOR_FORCE", "1")],
        ),
        (
            "no-color-env",
            vec![
                "weave",
                "--config-root",
                root,
                "--root",
                root,
                "--repo-override",
                &repo_ov,
                "dev-libs/delta",
            ],
            vec![("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")],
        ),
        (
            "term-dumb",
            vec!["prune", "--config-root", root, "--root", root],
            vec![("TERM", "dumb"), ("CLICOLOR_FORCE", "1")],
        ),
    ];

    for (label, args, env) in &cases {
        let res = run_pty("all", &[Some("y\n")], args, env);
        assert_eq!(res.code, 0, "{label} output:\n{}", res.stdout);
        assert!(
            res.stdout
                .contains("This action requires superuser access...\nWould you like to add --pretend to options? [Yes/No] "),
            "{label} exact plain prompt missing:\n{:?}",
            res.stdout
        );
        assert!(
            !res.stdout.contains('\x1b'),
            "{label} leaked ANSI escape:\n{:?}",
            res.stdout
        );
    }
}

#[test]
fn explicit_yes_ask_n_json_ndjson_and_half_tty_fail_fast_without_prompting() {
    if !has_python3() {
        return;
    }
    let fx = ReadOnlyFixture::new("suppress", "--ask");
    if !fx.is_unwritable {
        return;
    }
    let root = fx.root_str();
    let repo_ov = fx.repo_override();

    // Even on a full interactive PTY, -y / --yes / --ask=n / --json / --ndjson fail fast.
    let suppress_cases: &[(&str, Vec<&str>)] = &[
        (
            "weave-y",
            vec![
                "weave",
                "-y",
                "--config-root",
                root,
                "--root",
                root,
                "--repo-override",
                &repo_ov,
                "dev-libs/delta",
            ],
        ),
        (
            "weave-ask-n",
            vec![
                "weave",
                "--ask=n",
                "--config-root",
                root,
                "--root",
                root,
                "--repo-override",
                &repo_ov,
                "dev-libs/delta",
            ],
        ),
        (
            "weave-json",
            vec![
                "weave",
                "--json",
                "--config-root",
                root,
                "--root",
                root,
                "--repo-override",
                &repo_ov,
                "dev-libs/delta",
            ],
        ),
        (
            "weave-ndjson",
            vec![
                "weave",
                "--ndjson",
                "--config-root",
                root,
                "--root",
                root,
                "--repo-override",
                &repo_ov,
                "dev-libs/delta",
            ],
        ),
        (
            "prune-y",
            vec!["prune", "-y", "--config-root", root, "--root", root],
        ),
        (
            "prune-json",
            vec!["prune", "--json", "--config-root", root, "--root", root],
        ),
        (
            "deselect-yes",
            vec![
                "--deselect",
                "--yes",
                "--config-root",
                root,
                "--root",
                root,
                "delta",
            ],
        ),
        (
            "deselect-json",
            vec![
                "--deselect",
                "--json",
                "--config-root",
                root,
                "--root",
                root,
                "delta",
            ],
        ),
    ];

    for (label, args) in suppress_cases {
        let res = run_pty("all", &[Some("y\n")], args, &[]);
        assert_eq!(res.code, 1, "{label} output:\n{}", res.stdout);
        assert!(
            res.stdout.contains("insufficient permissions"),
            "{label}: {}",
            res.stdout
        );
        assert!(
            !res.stdout.contains("Would you like to add --pretend"),
            "{label} must not prompt:\n{}",
            res.stdout
        );
    }

    // Half-TTY: stdin TTY with piped stderr, and piped stdin with stderr TTY both fail fast.
    let base = &[
        "weave",
        "--config-root",
        root,
        "--root",
        root,
        "--repo-override",
        &repo_ov,
        "dev-libs/delta",
    ];
    for mode in ["stdin_only", "stderr_only"] {
        let res = run_pty(mode, &[Some("y\n")], base, &[]);
        assert_eq!(res.code, 1, "{mode} stderr:\n{}", res.stderr);
        assert!(
            res.stderr.contains("insufficient permissions"),
            "{mode}: {}",
            res.stderr
        );
        assert!(
            !res.stderr.contains("Would you like to add --pretend"),
            "{mode}: {}",
            res.stderr
        );
    }
}
