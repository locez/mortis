//! End-to-end CLI tests for `mortis files`, `mortis belongs`, and `mortis use`.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_mortis");
const SAMPLE_MD5: &str = "0123456789abcdef0123456789abcdef";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("mortis-files-use-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn root_str(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_with_env(args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env_remove("EMERGE_DEFAULT_OPTS")
        .env_remove("USE")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("TERM")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn run(args: &[&str]) -> Output {
    run_with_env(args, &[])
}

fn write_vdb_pkg(root: &Path, cat: &str, pf: &str, slot: &str, repo: &str, contents: &str) {
    let dir = root.join("var/db/pkg").join(cat).join(pf);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("EAPI"), "8\n").unwrap();
    fs::write(dir.join("SLOT"), format!("{slot}\n")).unwrap();
    fs::write(dir.join("repository"), format!("{repo}\n")).unwrap();
    fs::write(dir.join("CONTENTS"), contents).unwrap();
}

fn setup_fixture(tag: &str) -> TempDir {
    let tmp = TempDir::new(tag);

    // Merged-usr layout under the custom root (`/bin -> usr/bin`).
    fs::create_dir_all(tmp.0.join("usr/bin")).unwrap();
    symlink("usr/bin", tmp.0.join("bin")).unwrap();

    // Profile + make.conf.
    let profile = tmp.0.join("etc/portage/make.profile");
    fs::create_dir_all(&profile).unwrap();
    fs::write(profile.join("eapi"), "8\n").unwrap();
    fs::write(
        profile.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nUSE=\"ssl X\"\nUSE_EXPAND=\"VIDEO_CARDS\"\n",
    )
    .unwrap();
    fs::write(profile.join("use.force"), "forced_demo\n").unwrap();
    fs::write(profile.join("use.mask"), "masked_demo\n").unwrap();
    fs::write(
        tmp.0.join("etc/portage/make.conf"),
        "USE=\"wayland -X\"\nVIDEO_CARDS=\"amdgpu\"\n",
    )
    .unwrap();

    // Repositories with use.desc, use.local.desc, and profiles/desc/*.desc.
    let gentoo = tmp.0.join("repos/gentoo");
    let locez = tmp.0.join("repos/locez");
    fs::create_dir_all(gentoo.join("profiles/desc")).unwrap();
    fs::write(gentoo.join("profiles/repo_name"), "gentoo\n").unwrap();
    fs::write(
        gentoo.join("profiles/use.desc"),
        concat!(
            "# Global USE flags\n",
            "wayland - Enable dev-libs/wayland backend\n",
            "ssl - Add support for SSL/TLS\n",
            "gnutls - Enable TLS via net-libs/gnutls\n",
            "X - Add support for X11\n",
            "debug - Enable extra debug codepaths\n",
            "forced_demo - Profile-forced demo flag\n",
            "masked_demo - Profile-masked demo flag\n",
        ),
    )
    .unwrap();
    fs::write(
        gentoo.join("profiles/desc/video_cards.desc"),
        concat!(
            "amdgpu - VIDEO_CARDS setting to build driver for amdgpu GPUs\n",
            "intel - VIDEO_CARDS setting to build driver for intel GPUs\n",
        ),
    )
    .unwrap();

    let mut local_desc = String::from(concat!(
        "dev-libs/openssl:asm - Hand-written assembly crypto\n",
        "media-libs/mesa:wayland - Mesa Wayland EGL platform\n",
    ));
    for i in 1..=23 {
        local_desc.push_str(&format!(
            "app-misc/pkg{i:02}:biglocal - Local biglocal description {i}\n"
        ));
    }
    fs::write(gentoo.join("profiles/use.local.desc"), local_desc).unwrap();

    fs::create_dir_all(locez.join("profiles")).unwrap();
    fs::write(locez.join("profiles/repo_name"), "locez\n").unwrap();

    let repos_conf = tmp.0.join("etc/portage/repos.conf");
    fs::create_dir_all(&repos_conf).unwrap();
    fs::write(
        repos_conf.join("repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[locez]\nlocation = {}\n",
            gentoo.display(),
            locez.display(),
        ),
    )
    .unwrap();

    // Installed VDB packages with CONTENTS.
    write_vdb_pkg(
        &tmp.0,
        "sys-apps",
        "ripgrep-14.1.1",
        "0",
        "gentoo",
        &format!(
            concat!(
                "dir /usr/bin\n",
                "obj /usr/bin/rg {md5} 1700000001\n",
                "sym /usr/share/man/man1/rg.1 -> rg-14.1.gz 1700000002\n",
            ),
            md5 = SAMPLE_MD5
        ),
    );
    write_vdb_pkg(
        &tmp.0,
        "dev-util",
        "helper-1.0",
        "0",
        "gentoo",
        &format!("obj /usr/libexec/rg {SAMPLE_MD5} 1700000003\n"),
    );
    write_vdb_pkg(
        &tmp.0,
        "dev-lang",
        "python-3.12.8",
        "3.12",
        "gentoo",
        &format!(
            "obj /usr/bin/python3.12 {SAMPLE_MD5} 1700000010\nsym /usr/bin/python3 -> python3.12 1700000011\n"
        ),
    );
    write_vdb_pkg(
        &tmp.0,
        "dev-lang",
        "python-3.13.2",
        "3.13",
        "gentoo",
        &format!("obj /usr/bin/python3.13 {SAMPLE_MD5} 1700000012\n"),
    );
    write_vdb_pkg(
        &tmp.0,
        "dev-haskell",
        "dbus-1.3.0",
        "0",
        "gentoo",
        &format!("obj /usr/lib64/libhdbus.so {SAMPLE_MD5} 1700000020\n"),
    );
    write_vdb_pkg(
        &tmp.0,
        "sys-apps",
        "dbus-1.15.8",
        "0",
        "locez",
        &format!("obj /usr/bin/dbus-daemon {SAMPLE_MD5} 1700000021\n"),
    );

    tmp
}

#[test]
fn files_supports_exact_cpv_cpn_bare_multislot_slot_all_modes_and_errors() {
    let tmp = setup_fixture("files");
    // Delete repos completely to prove `mortis files` is strictly VDB-only.
    fs::remove_dir_all(tmp.0.join("repos")).unwrap();
    let root = tmp.root_str();

    // 1. Bare package name (normal mode).
    let bare = run(&["files", "--config-root", root, "--root", root, "ripgrep"]);
    assert_eq!(
        bare.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&bare.stderr)
    );
    let bare_out = String::from_utf8_lossy(&bare.stdout);
    assert!(
        bare_out.contains("*  sys-apps/ripgrep-14.1.1  (1 file, 1 dir, 1 symlink)"),
        "{bare_out}"
    );
    assert!(bare_out.contains("/usr/bin/\n"), "{bare_out}");
    assert!(bare_out.contains("/usr/bin/rg\n"), "{bare_out}");
    assert!(
        bare_out.contains("/usr/share/man/man1/rg.1 -> rg-14.1.gz\n"),
        "{bare_out}"
    );

    // 2. Exact `=cat/pkg-ver` with `-v` verbose tagged lines.
    let verbose = run(&[
        "files",
        "-v",
        "--config-root",
        root,
        "--root",
        root,
        "=sys-apps/ripgrep-14.1.1",
    ]);
    assert_eq!(verbose.status.code(), Some(0));
    let verb_out = String::from_utf8_lossy(&verbose.stdout);
    assert!(verb_out.contains("dir  /usr/bin\n"), "{verb_out}");
    assert!(
        verb_out.contains(&format!("obj  /usr/bin/rg  [{SAMPLE_MD5}]\n")),
        "{verb_out}"
    );
    assert!(
        verb_out.contains("sym  /usr/share/man/man1/rg.1 -> rg-14.1.gz\n"),
        "{verb_out}"
    );

    // 3. `cat/pkg` with `-q` quiet bare paths.
    let quiet = run(&[
        "files",
        "-q",
        "--config-root",
        root,
        "--root",
        root,
        "sys-apps/ripgrep",
    ]);
    assert_eq!(quiet.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&quiet.stdout),
        "/usr/bin\n/usr/bin/rg\n/usr/share/man/man1/rg.1\n"
    );

    // 4. Multi-slot `cat/pkg` lists every installed CPV; `:slot` filters precisely.
    let multi = run(&[
        "files",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "dev-lang/python",
    ]);
    assert_eq!(multi.status.code(), Some(0));
    let mdoc: Value = serde_json::from_slice(&multi.stdout).unwrap();
    assert_eq!(mdoc["target"], "dev-lang/python");
    assert!(mdoc["elapsed_ms"].as_u64().is_some());
    let pkgs = mdoc["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 2);
    assert_eq!(pkgs[0]["cpv"], "dev-lang/python-3.12.8");
    assert_eq!(pkgs[0]["count"], 2);
    assert_eq!(pkgs[0]["entries"][1]["kind"], "sym");
    assert_eq!(pkgs[0]["entries"][1]["target"], "python3.12");
    assert_eq!(pkgs[1]["cpv"], "dev-lang/python-3.13.2");

    let slot_only = run(&[
        "files",
        "-q",
        "--config-root",
        root,
        "--root",
        root,
        "dev-lang/python:3.12",
    ]);
    assert_eq!(slot_only.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&slot_only.stdout),
        "/usr/bin/python3.12\n/usr/bin/python3\n"
    );

    // 5. Ambiguous bare name lists matching installed CPNs; `::repo` disambiguates.
    let ambig = run(&["files", "--config-root", root, "--root", root, "dbus"]);
    assert_eq!(ambig.status.code(), Some(1));
    let ambig_err = String::from_utf8_lossy(&ambig.stderr);
    assert!(ambig_err.contains("dev-haskell/dbus"), "{ambig_err}");
    assert!(ambig_err.contains("sys-apps/dbus"), "{ambig_err}");

    let disambig = run(&[
        "files",
        "-q",
        "--config-root",
        root,
        "--root",
        root,
        "dbus::locez",
    ]);
    assert_eq!(disambig.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&disambig.stdout),
        "/usr/bin/dbus-daemon\n"
    );

    // 6. Missing package returns exit 1 with fuzzy `did you mean:` hint.
    let miss = run(&["files", "--config-root", root, "--root", root, "ripgrp"]);
    assert_eq!(miss.status.code(), Some(1));
    let miss_err = String::from_utf8_lossy(&miss.stderr);
    assert!(miss_err.contains("did you mean:"), "{miss_err}");
    assert!(miss_err.contains("sys-apps/ripgrep"), "{miss_err}");

    // Missing `=` prefix on versioned atom gives direct hint.
    let no_eq = run(&[
        "files",
        "--config-root",
        root,
        "--root",
        root,
        "sys-apps/ripgrep-14.1.1",
    ]);
    assert_eq!(no_eq.status.code(), Some(1));
    let no_eq_err = String::from_utf8_lossy(&no_eq.stderr);
    assert!(
        no_eq_err.contains("=sys-apps/ripgrep-14.1.1"),
        "{no_eq_err}"
    );
}

#[test]
fn belongs_resolves_abs_merged_usr_basenames_symlinks_multi_query_and_json() {
    let tmp = setup_fixture("belongs");
    // Delete repos completely to prove `mortis belongs` is strictly VDB-only.
    fs::remove_dir_all(tmp.0.join("repos")).unwrap();
    let root = tmp.root_str();

    // 1. Absolute path + merged-usr `/bin/rg` matching `/usr/bin/rg` + symlink.
    let out = run(&[
        "belongs",
        "--config-root",
        root,
        "--root",
        root,
        "/usr/bin/rg",
        "/bin/rg",
        "/usr/bin/python3",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("sys-apps/ripgrep-14.1.1  /usr/bin/rg\n"),
        "{text}"
    );
    assert!(
        text.contains("dev-lang/python-3.12.8  /usr/bin/python3 -> python3.12\n"),
        "{text}"
    );

    // 2. Bare basename `rg` matches both `dev-util/helper-1.0` and `sys-apps/ripgrep-14.1.1`.
    let base = run(&["belongs", "-v", "--config-root", root, "--root", root, "rg"]);
    assert_eq!(base.status.code(), Some(0));
    let base_out = String::from_utf8_lossy(&base.stdout);
    assert!(
        base_out.contains("dev-util/helper-1.0  obj  /usr/libexec/rg\n"),
        "{base_out}"
    );
    assert!(
        base_out.contains("sys-apps/ripgrep-14.1.1  obj  /usr/bin/rg\n"),
        "{base_out}"
    );
    assert!(
        base_out.contains("Found 2 matches across 1 query in "),
        "{base_out}"
    );

    // 3. `-q` prints unique owning CPVs one per line.
    let quiet = run(&[
        "belongs",
        "-q",
        "--config-root",
        root,
        "--root",
        root,
        "/usr/bin/rg",
        "/bin/rg",
    ]);
    assert_eq!(quiet.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&quiet.stdout),
        "sys-apps/ripgrep-14.1.1\n"
    );

    // 4. Unowned file in normal mode prints clear message and exits 1.
    let unowned = run(&[
        "belongs",
        "--config-root",
        root,
        "--root",
        root,
        "/usr/bin/rg",
        "/does/not/exist",
    ]);
    assert_eq!(unowned.status.code(), Some(1));
    let unowned_out = String::from_utf8_lossy(&unowned.stdout);
    assert!(
        unowned_out.contains("sys-apps/ripgrep-14.1.1  /usr/bin/rg\n"),
        "{unowned_out}"
    );
    assert!(
        unowned_out.contains("No installed package owns '/does/not/exist'."),
        "{unowned_out}"
    );

    // 5. `--json` with unowned query exits 1 AND keeps stdout 100% single-document pure JSON!
    let json_miss = run(&[
        "belongs",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "/usr/bin/python3",
        "/unowned/path",
    ]);
    assert_eq!(json_miss.status.code(), Some(1));
    assert!(
        json_miss.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&json_miss.stderr)
    );
    let doc: Value = serde_json::from_slice(&json_miss.stdout)
        .expect("stdout must be a single valid JSON document even on exit 1");
    assert!(doc["elapsed_ms"].as_u64().is_some());
    assert_eq!(doc["queries"].as_array().unwrap().len(), 2);
    assert_eq!(
        doc["queries"][0]["matches"][0]["cpv"],
        "dev-lang/python-3.12.8"
    );
    assert_eq!(doc["queries"][0]["matches"][0]["kind"], "sym");
    assert_eq!(doc["queries"][0]["matches"][0]["target"], "python3.12");
    assert_eq!(doc["queries"][1]["query"], "/unowned/path");
    assert_eq!(doc["queries"][1]["matches"].as_array().unwrap().len(), 0);
}

#[test]
fn use_describes_global_expand_local_status_truncation_and_unknown_flag() {
    let tmp = setup_fixture("use");
    let root = tmp.root_str();

    // 1. Global + local flag with leading `+` stripped and make.conf enabled status.
    let wayland = run(&["use", "--config-root", root, "--root", root, "+wayland"]);
    assert_eq!(
        wayland.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&wayland.stderr)
    );
    let w_out = String::from_utf8_lossy(&wayland.stdout);
    assert!(w_out.contains("*  wayland\n"), "{w_out}");
    assert!(
        w_out.contains("Global USE:  enabled (make.conf)\n"),
        "{w_out}"
    );
    assert!(
        w_out.contains("Global:      Enable dev-libs/wayland backend\n"),
        "{w_out}"
    );
    assert!(w_out.contains("media-libs/mesa"), "{w_out}");
    assert!(w_out.contains("Mesa Wayland EGL platform"), "{w_out}");

    // Leading `-` (after `--`) is also stripped cleanly, and profile defaults/force/mask/not-set report accurately.
    let minus = run(&[
        "use",
        "-q",
        "--config-root",
        root,
        "--root",
        root,
        "--",
        "-wayland",
    ]);
    assert_eq!(minus.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&minus.stdout),
        "Enable dev-libs/wayland backend\n"
    );

    for (flag, expected_status) in [
        ("ssl", "enabled (profile defaults)"),
        ("X", "disabled (make.conf)"),
        ("forced_demo", "forced (profile use.force)"),
        ("masked_demo", "masked (profile use.mask)"),
        ("debug", "not set"),
    ] {
        let out = run(&["use", "--config-root", root, "--root", root, flag]);
        assert_eq!(out.status.code(), Some(0), "flag={flag}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected_status),
            "flag={flag} expected {expected_status:?} in:\n{stdout}"
        );
    }

    // 2. USE_EXPAND flag (`profiles/desc/video_cards.desc`) with `VIDEO_CARDS="amdgpu"`.
    let expand = run(&[
        "use",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "video_cards_amdgpu",
    ]);
    assert_eq!(expand.status.code(), Some(0));
    let edoc: Value = serde_json::from_slice(&expand.stdout).unwrap();
    assert_eq!(edoc["flag"], "video_cards_amdgpu");
    assert_eq!(edoc["found"], true);
    assert!(edoc["global"].is_null());
    assert_eq!(edoc["expand"]["var"], "VIDEO_CARDS");
    assert!(
        edoc["expand"]["description"]
            .as_str()
            .unwrap()
            .contains("amdgpu GPUs")
    );
    assert_eq!(edoc["global_status"]["state"], "enabled");
    assert_eq!(edoc["global_status"]["source"], "make.conf");

    // 3. Local-only flag (`asm`) in normal and `-q` modes.
    let local_q = run(&["use", "-q", "--config-root", root, "--root", root, "asm"]);
    assert_eq!(local_q.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&local_q.stdout),
        "Hand-written assembly crypto\n"
    );

    // 4. Local truncation (> 20 packages) in normal mode vs all entries under `-v`.
    let big_norm = run(&["use", "--config-root", root, "--root", root, "biglocal"]);
    assert_eq!(big_norm.status.code(), Some(0));
    let bn_out = String::from_utf8_lossy(&big_norm.stdout);
    assert!(bn_out.contains("app-misc/pkg20"), "{bn_out}");
    assert!(!bn_out.contains("app-misc/pkg21"), "{bn_out}");
    assert!(
        bn_out.contains("... and 3 more (use -v to show all)"),
        "{bn_out}"
    );

    let big_verb = run(&[
        "use",
        "-v",
        "--config-root",
        root,
        "--root",
        root,
        "biglocal",
    ]);
    assert_eq!(big_verb.status.code(), Some(0));
    let bv_out = String::from_utf8_lossy(&big_verb.stdout);
    assert!(bv_out.contains("app-misc/pkg23"), "{bv_out}");
    assert!(!bv_out.contains("use -v to show all"), "{bv_out}");

    // 5. Unknown flag returns exit 1 with related-flag hints and pure JSON.
    let unk = run(&["use", "--config-root", root, "--root", root, "gpu"]);
    assert_eq!(unk.status.code(), Some(1));
    let unk_out = String::from_utf8_lossy(&unk.stdout);
    assert!(
        unk_out.contains("No description found for USE flag 'gpu'."),
        "{unk_out}"
    );
    assert!(unk_out.contains("Related flags:"), "{unk_out}");
    assert!(unk_out.contains("video_cards_amdgpu"), "{unk_out}");

    let unk_q = run(&["use", "-q", "--config-root", root, "--root", root, "gpu"]);
    assert_eq!(unk_q.status.code(), Some(1));
    assert!(unk_q.stdout.is_empty());

    let unk_json = run(&[
        "use",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "gpu",
    ]);
    assert_eq!(unk_json.status.code(), Some(1));
    assert!(
        unk_json.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&unk_json.stderr)
    );
    let udoc: Value = serde_json::from_slice(&unk_json.stdout)
        .expect("stdout must be a single valid JSON document on exit 1");
    assert_eq!(udoc["flag"], "gpu");
    assert_eq!(udoc["found"], false);
    assert!(udoc["global"].is_null());
    assert!(udoc["expand"].is_null());
    assert!(
        udoc["suggestions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["flag"] == "video_cards_amdgpu"),
        "{udoc}"
    );
}

#[test]
fn color_never_and_no_color_env_emit_zero_ansi_escapes() {
    let tmp = setup_fixture("color");
    let root = tmp.root_str();

    let cases: &[(&[&str], i32)] = &[
        (
            &["files", "--config-root", root, "--root", root, "ripgrep"],
            0,
        ),
        (
            &["files", "--config-root", root, "--root", root, "ripgrp"],
            1,
        ),
        (
            &[
                "belongs",
                "-v",
                "--config-root",
                root,
                "--root",
                root,
                "/usr/bin/python3",
                "/missing/file",
            ],
            1,
        ),
        (
            &["use", "--config-root", root, "--root", root, "wayland"],
            0,
        ),
        (&["use", "--config-root", root, "--root", root, "gpu"], 1),
    ];

    for &(base_args, expected_code) in cases {
        // Explicit `--color=never` overrides `CLICOLOR_FORCE=1`.
        let mut never_args = vec![base_args[0], "--color=never"];
        never_args.extend_from_slice(&base_args[1..]);
        let out_never = run_with_env(&never_args, &[("CLICOLOR_FORCE", "1")]);
        assert_eq!(out_never.status.code(), Some(expected_code));
        assert!(
            !out_never.stdout.contains(&0x1b) && !out_never.stderr.contains(&0x1b),
            "ANSI leaked under --color=never for {never_args:?}"
        );

        // `NO_COLOR=1` under default `--color=auto` overrides `CLICOLOR_FORCE=1`.
        let out_nocolor = run_with_env(base_args, &[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")]);
        assert_eq!(out_nocolor.status.code(), Some(expected_code));
        assert!(
            !out_nocolor.stdout.contains(&0x1b) && !out_nocolor.stderr.contains(&0x1b),
            "ANSI leaked under NO_COLOR=1 for {base_args:?}"
        );

        // Sanity check: `--color=always` DOES emit ANSI SGR codes.
        let mut always_args = vec![base_args[0], "--color=always"];
        always_args.extend_from_slice(&base_args[1..]);
        let out_always = run_with_env(&always_args, &[]);
        assert_eq!(out_always.status.code(), Some(expected_code));
        assert!(
            out_always.stdout.contains(&0x1b) || out_always.stderr.contains(&0x1b),
            "expected ANSI under --color=always for {always_args:?}"
        );
    }
}

#[test]
fn belongs_resolves_prefix_eroot_and_merged_usr_aliases() {
    let tmp = TempDir::new("prefix-belongs");
    let root = tmp.0.join("sys");
    let eroot = root.join("opt/gentoo");
    fs::create_dir_all(eroot.join("usr/bin")).unwrap();
    symlink("usr/bin", eroot.join("bin")).unwrap();
    let profile = eroot.join("etc/portage/make.profile");
    fs::create_dir_all(&profile).unwrap();
    fs::write(profile.join("eapi"), "8\n").unwrap();
    fs::write(
        profile.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    )
    .unwrap();
    write_vdb_pkg(
        &eroot,
        "sys-apps",
        "ripgrep-14.1.1",
        "0",
        "gentoo",
        &format!("obj /opt/gentoo/usr/bin/rg {SAMPLE_MD5} 1700000001\n"),
    );

    let root_str = root.to_str().unwrap();
    let cfg_str = eroot.to_str().unwrap();
    for query in [
        "/opt/gentoo/usr/bin/rg",
        "/usr/bin/rg",
        "/opt/gentoo/bin/rg",
        "rg",
    ] {
        let out = run_with_env(
            &[
                "belongs",
                "-q",
                "--config-root",
                cfg_str,
                "--root",
                root_str,
                query,
            ],
            &[("PORTAGE_OVERRIDE_EPREFIX", "/opt/gentoo")],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "query={query} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "sys-apps/ripgrep-14.1.1\n",
            "query={query}"
        );
    }
}
