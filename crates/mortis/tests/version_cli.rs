//! Black-box CLI integration tests for `mortis --version` and `-V` ensuring
//! non-TTY streams, `--color=never`, `NO_COLOR`, and `TERM=dumb` always emit
//! exact plain `mortis <version>\n` with zero ANSI escapes.

use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_mortis");
const EXPECTED_PLAIN: &str = concat!("mortis ", env!("CARGO_PKG_VERSION"), "\n");

fn run_version(args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("TERM")
        .env_remove("COLUMNS")
        .env_remove("EMERGE_DEFAULT_OPTS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("mortis binary failed to execute")
}

type EnvPair<'a> = (&'a str, &'a str);

#[test]
fn non_tty_version_invocations_emit_exact_plain_version_without_ansi() {
    let cases: &[(&[&str], &[EnvPair<'_>])] = &[
        (&["--version"], &[("TERM", "xterm-256color")]),
        (&["-V"], &[("TERM", "xterm-256color")]),
        (
            &["--version", "--color=always"],
            &[("TERM", "xterm-256color")],
        ),
        (
            &["--color=always", "--version"],
            &[("TERM", "xterm-256color")],
        ),
        (
            &["--color", "always", "--version"],
            &[("TERM", "xterm-256color")],
        ),
        (
            &["--color=never", "--version"],
            &[("TERM", "xterm-256color")],
        ),
        (&["--version", "--color=n"], &[("TERM", "xterm-256color")]),
        (&["-V", "--color=never"], &[("TERM", "xterm-256color")]),
        (
            &["--version"],
            &[("TERM", "xterm-256color"), ("NO_COLOR", "1")],
        ),
        (&["--version"], &[("TERM", "dumb")]),
        (
            &["--version"],
            &[("TERM", "xterm-256color"), ("CLICOLOR_FORCE", "1")],
        ),
    ];

    for &(args, env) in cases {
        let out = run_version(args, env);
        assert_eq!(
            out.status.code(),
            Some(0),
            "args={args:?} env={env:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("valid utf-8 stdout");
        assert_eq!(
            stdout, EXPECTED_PLAIN,
            "args={args:?} env={env:?} got {stdout:?}"
        );
        assert!(
            !stdout.contains('\x1b'),
            "unexpected ANSI escape for args={args:?} env={env:?}: {stdout:?}"
        );
        assert!(
            out.stderr.is_empty(),
            "unexpected stderr for args={args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn version_rejects_invalid_color_flag() {
    for args in [
        &["--color=bogus", "--version"][..],
        &["--version", "--color=bogus"][..],
        &["-V", "--color", "bogus"][..],
    ] {
        let out = run_version(args, &[]);
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("invalid value for --color"),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
