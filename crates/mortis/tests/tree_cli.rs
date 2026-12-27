//! End-to-end CLI integration tests for `-t` / `--tree` plan tree view across
//! `mortis resolve`, `mortis weave` (`-p`, `--dry-run`, `-a`), `mortis upgrade`,
//! top-level `mortis -pvuDNt`, `EMERGE_DEFAULT_OPTS="--tree"`, `--tree=n` /
//! `--ignore-default-opts` overrides, and `--color=never` / `NO_COLOR=1`.

mod common;

use std::process::{Command, Stdio};

use common::{BIN, CliFixture, parse_single_json};

const ASK_PTY_HARNESS: &str = r#"
import errno, json, os, pty, select, subprocess, sys, termios, time

replies = json.loads(sys.argv[1])
cmd = sys.argv[2:]

master, slave = pty.openpty()
attrs = termios.tcgetattr(slave)
attrs[1] &= ~termios.ONLCR
attrs[3] &= ~termios.ECHO
termios.tcsetattr(slave, termios.TCSANOW, attrs)

proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)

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
        count = buf.count(b"Would you like to merge these packages?")
        while count > prompts_seen and reply_idx < len(replies):
            prompts_seen += 1
            os.write(master, replies[reply_idx].encode("utf-8"))
            reply_idx += 1
    elif proc.poll() is not None:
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
sys.stdout.buffer.write(buf)
sys.exit(rc)
"#;

fn make_tree_fixture(tag: &str, default_opts: &str) -> CliFixture {
    let fx = CliFixture::with_portage("tree-cli", tag);
    if !default_opts.is_empty() {
        fx.write_make_conf(default_opts);
    }
    fx.add_pkg(
        "app-misc",
        "app-1.0",
        "amd64",
        "MIT",
        "+ssl foo",
        "dev-libs/mid dev-libs/side",
    );
    fx.add_pkg(
        "dev-libs",
        "mid-1.0",
        "amd64",
        "MIT",
        "zlib",
        "dev-libs/base",
    );
    fx.add_pkg("dev-libs", "side-1.0", "amd64", "MIT", "", "dev-libs/base");
    fx.add_pkg("dev-libs", "base-1.0", "amd64", "MIT", "+pic", "");
    fx.write_world("app-misc/app\n");
    fx
}

fn assert_tree_structure(stdout: &str, label: &str) {
    assert!(
        stdout.contains("[ebuild  N   ] app-misc/app-1.0:0::test"),
        "{label}: missing root app:\n{stdout}"
    );
    assert!(
        stdout.contains("├─ dev-libs/mid-1.0:0::test")
            || stdout.contains("├─ dev-libs/side-1.0:0::test"),
        "{label}: missing tree branch connector:\n{stdout}"
    );
    assert!(
        stdout.contains("└─ dev-libs/base-1.0:0::test"),
        "{label}: missing nested leaf:\n{stdout}"
    );
    assert!(
        stdout.contains("[already shown]"),
        "{label}: missing diamond dedup marker:\n{stdout}"
    );
    assert!(
        stdout.contains("Total: 4 packages (4 new; 4 ebuild)"),
        "{label}: missing Total summary:\n{stdout}"
    );
}

fn assert_flat_structure(stdout: &str, label: &str) {
    assert!(
        !stdout.contains("├─ ") && !stdout.contains("└─ ") && !stdout.contains("[already shown]"),
        "{label}: flat output must not contain tree connectors:\n{stdout}"
    );
    let base_pos = stdout
        .find("dev-libs/base-1.0:0::test")
        .unwrap_or_else(|| panic!("{label}: missing base:\n{stdout}"));
    let app_pos = stdout
        .find("app-misc/app-1.0:0::test")
        .unwrap_or_else(|| panic!("{label}: missing app:\n{stdout}"));
    assert!(
        base_pos < app_pos,
        "{label}: flat output must be bottom-up topological order:\n{stdout}"
    );
}

#[test]
fn resolve_tree_flags_verbosity_and_json_unchanged() {
    let fx = make_tree_fixture("resolve", "");

    // `mortis resolve -t`
    let tree_normal = fx.run_rooted("resolve", &["-t", "app-misc/app"], &[]);
    assert!(tree_normal.status.success());
    let normal_out = String::from_utf8_lossy(&tree_normal.stdout);
    assert_tree_structure(&normal_out, "resolve -t");
    assert!(normal_out.contains("(RDEPEND)"), "{normal_out}");
    assert!(normal_out.contains("Resolved in "), "{normal_out}");
    assert!(!normal_out.contains("load: "), "{normal_out}");

    // `mortis resolve -ptv` (verbose USE flags + detailed timing)
    let tree_verbose = fx.run_rooted("resolve", &["-ptv", "app-misc/app"], &[]);
    assert!(tree_verbose.status.success());
    let verbose_out = String::from_utf8_lossy(&tree_verbose.stdout);
    assert_tree_structure(&verbose_out, "resolve -ptv");
    assert!(verbose_out.contains("USE=\"ssl -foo\""), "{verbose_out}");
    assert!(verbose_out.contains("USE=\"pic\""), "{verbose_out}");
    assert!(verbose_out.contains("load: "), "{verbose_out}");

    // `mortis resolve -qt` (quiet: no USE flags, no edge tags, no timing)
    let tree_quiet = fx.run_rooted("resolve", &["-qt", "app-misc/app"], &[]);
    assert!(tree_quiet.status.success());
    let quiet_out = String::from_utf8_lossy(&tree_quiet.stdout);
    assert_tree_structure(&quiet_out, "resolve -qt");
    assert!(!quiet_out.contains("USE="), "{quiet_out}");
    assert!(!quiet_out.contains("(RDEPEND)"), "{quiet_out}");
    assert!(!quiet_out.contains("Resolved in "), "{quiet_out}");

    // `--json` output stays structurally identical with and without `-t`.
    let flat_json = fx.run_rooted("resolve", &["--json", "app-misc/app"], &[]);
    let tree_json = fx.run_rooted("resolve", &["-t", "--json", "app-misc/app"], &[]);
    assert!(flat_json.status.success() && tree_json.status.success());
    let mut flat_doc = parse_single_json(&flat_json.stdout);
    let mut tree_doc = parse_single_json(&tree_json.stdout);
    flat_doc["stats"] = serde_json::Value::Null;
    tree_doc["stats"] = serde_json::Value::Null;
    assert_eq!(flat_doc, tree_doc, "-t must not alter --json output");
}

#[test]
fn weave_upgrade_top_level_and_dry_run_render_tree() {
    let fx = make_tree_fixture("weave-upgrade", "");
    let root = fx.root_str();

    // `mortis weave -pt`
    let weave_pt = fx.run_rooted("weave", &["-pt", "app-misc/app"], &[]);
    assert!(weave_pt.status.success());
    assert_tree_structure(&String::from_utf8_lossy(&weave_pt.stdout), "weave -pt");

    // Top-level emerge shorthand `mortis -pvuDNt`
    let top_level = fx.run(
        &[
            "-pvuDNt",
            "--config-root",
            root,
            "--root",
            root,
            "app-misc/app",
        ],
        &[],
    );
    assert!(
        top_level.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&top_level.stderr)
    );
    let top_out = String::from_utf8_lossy(&top_level.stdout);
    assert_tree_structure(&top_out, "mortis -pvuDNt");
    assert!(top_out.contains("USE=\"ssl -foo\""), "{top_out}");

    // `mortis upgrade -pt` (defaults to `@world`)
    let upgrade_pt = fx.run_rooted("upgrade", &["-pt"], &[]);
    assert!(upgrade_pt.status.success());
    assert_tree_structure(&String::from_utf8_lossy(&upgrade_pt.stdout), "upgrade -pt");

    // `mortis weave --dry-run -t`
    let dry_run = fx.run_rooted("weave", &["--dry-run", "-t", "app-misc/app"], &[]);
    assert!(dry_run.status.success());
    let dry_out = String::from_utf8_lossy(&dry_run.stdout);
    assert_tree_structure(&dry_out, "weave --dry-run -t");
    assert!(
        dry_out.contains("mortis weave (dry-run): 4 actions planned"),
        "{dry_out}"
    );
}

#[test]
fn emerge_default_opts_tree_activation_and_overrides() {
    let fx = make_tree_fixture("default-opts", "");
    let root = fx.root_str();
    let env_tree = &[("EMERGE_DEFAULT_OPTS", "--tree")];

    // Env `EMERGE_DEFAULT_OPTS="--tree"` activates tree on resolve, weave -p, upgrade -p.
    let res = fx.run_rooted("resolve", &["app-misc/app"], env_tree);
    assert!(res.status.success());
    assert_tree_structure(
        &String::from_utf8_lossy(&res.stdout),
        "resolve EMERGE_DEFAULT_OPTS=--tree",
    );

    let weave = fx.run_rooted("weave", &["-p", "app-misc/app"], env_tree);
    assert!(weave.status.success());
    assert_tree_structure(
        &String::from_utf8_lossy(&weave.stdout),
        "weave -p EMERGE_DEFAULT_OPTS=--tree",
    );

    let upg = fx.run_rooted("upgrade", &["-p"], env_tree);
    assert!(upg.status.success());
    assert_tree_structure(
        &String::from_utf8_lossy(&upg.stdout),
        "upgrade -p EMERGE_DEFAULT_OPTS=--tree",
    );

    // Explicit `--tree=n` overrides `EMERGE_DEFAULT_OPTS="--tree"` back to flat view.
    let res_no_tree = fx.run_rooted("resolve", &["--tree=n", "app-misc/app"], env_tree);
    assert!(res_no_tree.status.success());
    assert_flat_structure(
        &String::from_utf8_lossy(&res_no_tree.stdout),
        "resolve --tree=n",
    );

    let top_no_tree = fx.run(
        &[
            "-p",
            "--tree=n",
            "--config-root",
            root,
            "--root",
            root,
            "app-misc/app",
        ],
        env_tree,
    );
    assert!(top_no_tree.status.success());
    assert_flat_structure(
        &String::from_utf8_lossy(&top_no_tree.stdout),
        "mortis -p --tree=n",
    );

    // `--ignore-default-opts` overrides make.conf `EMERGE_DEFAULT_OPTS="-t"` back to flat view.
    fx.write_make_conf("-t");
    let make_conf_tree = fx.run_rooted("resolve", &["app-misc/app"], &[]);
    assert!(make_conf_tree.status.success());
    assert_tree_structure(
        &String::from_utf8_lossy(&make_conf_tree.stdout),
        "make.conf -t",
    );

    let ignored = fx.run_rooted("resolve", &["--ignore-default-opts", "app-misc/app"], &[]);
    assert!(ignored.status.success());
    assert_flat_structure(
        &String::from_utf8_lossy(&ignored.stdout),
        "--ignore-default-opts",
    );
}

#[test]
fn tree_color_never_and_no_color_emit_zero_ansi() {
    let fx = make_tree_fixture("color", "");
    let root = fx.root_str();

    // `--color=never` overrides `CLICOLOR_FORCE=1`.
    let color_never = fx.run_rooted(
        "resolve",
        &["-t", "--color=never", "app-misc/app"],
        &[("CLICOLOR_FORCE", "1")],
    );
    assert!(color_never.status.success());
    let never_out = String::from_utf8_lossy(&color_never.stdout);
    assert_tree_structure(&never_out, "resolve -t --color=never");
    assert!(!never_out.contains('\x1b'), "leaked ANSI:\n{never_out:?}");

    // `NO_COLOR=1` overrides `CLICOLOR_FORCE=1` on top-level `mortis -ptv`.
    let no_color = fx.run(
        &[
            "-ptv",
            "--config-root",
            root,
            "--root",
            root,
            "app-misc/app",
        ],
        &[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")],
    );
    assert!(no_color.status.success());
    let no_color_out = String::from_utf8_lossy(&no_color.stdout);
    assert_tree_structure(&no_color_out, "mortis -ptv NO_COLOR=1");
    assert!(
        !no_color_out.contains('\x1b'),
        "leaked ANSI:\n{no_color_out:?}"
    );

    // Sanity check: `--color=always` emits ANSI styling.
    let always = fx.run_rooted("resolve", &["-t", "--color=always", "app-misc/app"], &[]);
    assert!(always.status.success());
    assert!(
        String::from_utf8_lossy(&always.stdout).contains("\x1b["),
        "expected ANSI styling under --color=always"
    );
}

#[test]
fn ask_tree_pty_starts_in_tree_mode_and_toggles_t_and_v() {
    let has_python3 = Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_python3 {
        return;
    }

    let fx = make_tree_fixture("ask-pty", "");
    let root = fx.root_str();
    let replies = serde_json::to_string(&["v\n", "t\n", "t\n", "n\n"]).unwrap();
    let out = Command::new("python3")
        .arg("-c")
        .arg(ASK_PTY_HARNESS)
        .arg(&replies)
        .arg(BIN)
        .args([
            "-at",
            "--color=never",
            "--config-root",
            root,
            "--root",
            root,
            "app-misc/app",
        ])
        .env_remove("EMERGE_DEFAULT_OPTS")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("TERM", "xterm-256color")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("python3 PTY harness failed");
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "PTY output:\n{text}");
    assert!(!text.contains('\x1b'), "leaked ANSI:\n{text:?}");
    assert!(text.contains("Quitting."), "{text}");

    let sections: Vec<&str> = text
        .split("Would you like to merge these packages? [Yes/No] ")
        .collect();
    assert_eq!(
        sections.len(),
        5,
        "expected 4 prompts (initial, v, t, t -> n):\n{text}"
    );
    // 0: Initial `-at` preview starts in tree Normal mode.
    assert_tree_structure(sections[0], "initial -at");
    assert!(!sections[0].contains("USE=\"ssl -foo\""), "{}", sections[0]);
    // 1: After `v`: stays in tree mode, switches to Verbose USE flags.
    assert_tree_structure(sections[1], "after v");
    assert!(sections[1].contains("USE=\"ssl -foo\""), "{}", sections[1]);
    // 2: After `t`: switches to flat mode (still Verbose USE flags).
    assert_flat_structure(sections[2], "after t (flat)");
    assert!(sections[2].contains("USE=\"ssl -foo\""), "{}", sections[2]);
    // 3: After second `t`: switches back to tree mode (still Verbose USE flags).
    assert_tree_structure(sections[3], "after second t (tree)");
    assert!(sections[3].contains("USE=\"ssl -foo\""), "{}", sections[3]);
}
