//! End-to-end black-box CLI integration tests for `mortis doctor`.

mod common;

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use common::{CliFixture, parse_single_json};

fn write_vdb(root: &Path, cat: &str, pf: &str, slot: &str, repo: &str, iuse: &str, kw: &str) {
    let dir = root.join("var/db/pkg").join(cat).join(pf);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("EAPI"), "8\n").unwrap();
    fs::write(dir.join("SLOT"), format!("{slot}\n")).unwrap();
    fs::write(dir.join("repository"), format!("{repo}\n")).unwrap();
    if !iuse.is_empty() {
        fs::write(dir.join("IUSE"), format!("{iuse}\n")).unwrap();
    }
    if !kw.is_empty() {
        fs::write(dir.join("KEYWORDS"), format!("{kw}\n")).unwrap();
    }
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn add_repo_pkg_slot(fx: &CliFixture, cat: &str, pf: &str, slot: &str, keywords: &str, iuse: &str) {
    common::ensure_repo_category(&fx.repo_dir, cat);
    let dir = fx.repo_dir.join("metadata/md5-cache").join(cat);
    fs::create_dir_all(&dir).unwrap();
    let content = format!(
        "DEFINED_PHASES=-\nEAPI=8\nIUSE={iuse}\nKEYWORDS={keywords}\nLICENSE=MIT\nRDEPEND=\nSLOT={slot}\n_md5_=00000000000000000000000000000000\n"
    );
    fs::write(dir.join(pf), content).unwrap();
}

/// Populates the shared base packages and legitimate Portage rules used by both
/// healthy and unhealthy fixtures so false-positive guards are always active.
fn populate_base_healthy_system(fx: &CliFixture) {
    write_file(
        &fx.dir,
        "etc/portage/make.conf",
        "ACCEPT_KEYWORDS=\"amd64\"\n\
         ACCEPT_LICENSE=\"@FREE\"\n\
         CONFIG_PROTECT=\"/etc\"\n\
         CONFIG_PROTECT_MASK=\"/etc/env.d\"\n",
    );

    // Repo packages covering stable, testing, live 9999, masked, slotted, and USE_EXPAND.
    fx.add_pkg(
        "sys-apps",
        "stable-pkg-1.0",
        "amd64",
        "MIT",
        "+ssl debug",
        "",
    );
    fx.add_pkg(
        "app-misc",
        "testing-pkg-2.0",
        "~amd64",
        "MIT",
        "wayland",
        "",
    );
    fx.add_pkg(
        "sys-apps",
        "stable-with-live-1.0",
        "amd64",
        "MIT",
        "ssl",
        "",
    );
    fx.add_pkg("sys-apps", "stable-with-live-9999", "", "MIT", "ssl", "");
    fx.add_pkg("dev-libs", "hard-masked-1.0", "amd64", "MIT", "", "");
    fx.add_pkg("dev-libs", "not-masked-1.0", "amd64", "MIT", "", "");
    fx.add_pkg(
        "app-misc",
        "with-flags-1.0",
        "amd64",
        "MIT",
        "+ssl debug python_targets_python3_13",
        "",
    );
    add_repo_pkg_slot(fx, "dev-lang", "python-3.13.1", "3.13/3.13", "amd64", "ssl");

    // Repository package.mask for dev-libs/hard-masked.
    write_file(
        &fx.repo_dir,
        "profiles/package.mask",
        "# Masked upstream\n=dev-libs/hard-masked-1.0\n",
    );

    // Legitimate /etc/portage/package.* rules that MUST NEVER be false-flagged:
    // - wildcard globs (*/*, app-misc/*)
    // - genuinely needed ~amd64 and ** rules
    // - genuinely needed package.unmask for repo-masked pkg
    // - valid plain + negative + USE_EXPAND: colon syntax flags
    // - preventive package.mask for existing package
    write_file(
        &fx.dir,
        "etc/portage/package.accept_keywords/needed",
        "# Wildcards must be skipped cleanly\n\
         */*::nonexistent ~amd64\n\
         app-misc/* ~amd64\n\
         app-misc/testing-pkg ~amd64\n\
         =sys-apps/stable-with-live-9999 **\n\
         sys-apps/stable-pkg -~amd64\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.unmask/needed",
        "=dev-libs/hard-masked-1.0\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.use/valid",
        "*/* ssl\n\
         app-misc/* -debug\n\
         app-misc/with-flags ssl -debug PYTHON_TARGETS: python3_13\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.mask/preventive",
        ">=sys-apps/stable-pkg-9.0\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.license/valid",
        "sys-apps/stable-pkg MIT\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/env/no-lto.conf",
        "CFLAGS=\"${CFLAGS} -fno-lto\"\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.env/valid",
        "sys-apps/stable-pkg no-lto.conf\n",
    );

    // Installed VDB packages matching @world and every explicit per-package rule.
    for (cat, pf, slot, iuse, kw) in [
        ("sys-apps", "stable-pkg-1.0", "0", "+ssl debug", "amd64"),
        ("app-misc", "testing-pkg-2.0", "0", "wayland", "~amd64"),
        ("sys-apps", "stable-with-live-9999", "0", "ssl", ""),
        ("dev-libs", "hard-masked-1.0", "0", "", "amd64"),
        (
            "app-misc",
            "with-flags-1.0",
            "0",
            "+ssl debug python_targets_python3_13",
            "amd64",
        ),
        ("dev-lang", "python-3.13.1", "3.13/3.13", "ssl", "amd64"),
    ] {
        write_vdb(&fx.dir, cat, pf, slot, "test", iuse, kw);
    }
    fx.write_world("sys-apps/stable-pkg\ndev-lang/python:3.13\n");
}

#[test]
fn healthy_system_exits_zero_in_human_quiet_and_json_modes() {
    let fx = CliFixture::with_portage("doctor", "healthy");
    populate_base_healthy_system(&fx);

    // 1. Human mode with --color=never -> exit 0, healthy banner, zero ANSI.
    let human = fx.run_rooted("doctor", &["--color=never"], &[]);
    assert_eq!(human.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&human.stdout);
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        stdout.contains("System healthy: no issues found (checked in "),
        "unexpected stdout:\n{stdout}"
    );
    assert!(
        !stdout.contains('\x1b'),
        "ANSI leaked on stdout: {stdout:?}"
    );
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");

    // 2. Quiet mode -> exit 0, zero bytes on stdout.
    let quiet = fx.run_rooted("doctor", &["-q"], &[]);
    assert_eq!(quiet.status.code(), Some(0));
    assert!(
        quiet.stdout.is_empty(),
        "quiet healthy run must print nothing, got: {:?}",
        String::from_utf8_lossy(&quiet.stdout)
    );

    // 3. JSON mode -> exit 0, single clean JSON document, zero stderr.
    let json_out = fx.run_rooted("doctor", &["--json"], &[]);
    assert_eq!(json_out.status.code(), Some(0));
    assert!(
        json_out.stderr.is_empty(),
        "unexpected stderr in --json mode: {:?}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let doc = parse_single_json(&json_out.stdout);
    assert_eq!(doc["healthy"], true);
    assert_eq!(doc["issue_count"], 0);
    assert!(doc["elapsed_ms"].is_u64());
    assert!(
        doc.get("skipped_checks").is_none(),
        "healthy JSON without skipped checks must omit skipped_checks: {doc}"
    );
    for field in [
        "obsolete_rules",
        "orphan_packages",
        "stale_installed",
        "world_missing",
        "preserved_libs",
        "config_protect",
    ] {
        assert_eq!(
            doc[field].as_array().unwrap().len(),
            0,
            "{field} should be empty"
        );
    }
}

#[test]
fn doctor_detects_all_five_check_categories_with_zero_false_positives() {
    let fx = CliFixture::with_portage("doctor", "unhealthy");
    populate_base_healthy_system(&fx);

    // Check 1A: dead package.use rule for nonexistent app-misc/deleted.
    write_file(
        &fx.dir,
        "etc/portage/package.use/dead",
        "# comment line\napp-misc/deleted foo bar\n",
    );

    // Check 1B: redundant package.accept_keywords/zz-mortis for already-stable pkg,
    // plus redundant ~amd64 on a pkg whose only other version is live 9999 (which ~amd64 cannot unlock),
    // plus a dead version-pinned rule (=0.1), plus legacy package.keywords entry.
    write_file(
        &fx.dir,
        "etc/portage/package.accept_keywords/zz-mortis",
        "sys-apps/stable-pkg ~amd64\n\
         sys-apps/stable-with-live ~amd64\n\
         =sys-apps/stable-pkg-0.1 ~amd64\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.keywords",
        "=sys-apps/stable-pkg-1.0 ~amd64\n",
    );

    // Check 1C: redundant package.unmask for unmasked package.
    write_file(
        &fx.dir,
        "etc/portage/package.unmask/redundant",
        "dev-libs/not-masked\n",
    );

    // Check 1D: stale USE flags (plain + colon-expanded) alongside valid flags.
    write_file(
        &fx.dir,
        "etc/portage/package.use/stale",
        "app-misc/with-flags ssl obsolete_flag PYTHON_TARGETS: python3_13 python3_9\n",
    );

    // Check 2: installed orphan package absent from all configured repos.
    write_vdb(
        &fx.dir,
        "dev-util",
        "orphan-1.0",
        "0",
        "removed-overlay",
        "",
        "amd64",
    );

    // Check 3: uninstalled @world entries (missing package + missing slot).
    fx.write_world(
        "sys-apps/stable-pkg\n\
         dev-lang/python:3.13\n\
         app-misc/uninstalled-world\n\
         dev-lang/python:3.12\n",
    );

    // Check 4: pending @preserved-rebuild (live .so + SONAME symlink + already-deleted .so).
    write_file(&fx.dir, "usr/lib64/libold.so.1.0", "elf");
    symlink("libold.so.1.0", fx.dir.join("usr/lib64/libold.so.1")).unwrap();
    write_file(
        &fx.dir,
        "var/lib/portage/preserved_libs_registry",
        r#"{"dev-libs/oldlib:0": ["dev-libs/oldlib-1.0", "42", ["/usr/lib64/libold.so.1", "/usr/lib64/libold.so.1.0", "/usr/lib64/libdeleted.so.9"]]}"#,
    );

    // Check 5: 12 pending CONFIG_PROTECT updates + masked & invalid files that must be ignored.
    for i in 0..12 {
        write_file(&fx.dir, &format!("etc/._cfg00{i:02}_cfg{i:02}.conf"), "new");
    }
    write_file(&fx.dir, "etc/env.d/._cfg0000_99masked", "masked");
    write_file(&fx.dir, "etc/._cfgabcd_invalid.conf", "bad digits");

    // --- Verify --json output & exit code 1 with zero stderr ---
    let json_out = fx.run_rooted("doctor", &["--json"], &[]);
    assert_eq!(json_out.status.code(), Some(1));
    assert!(
        json_out.stderr.is_empty(),
        "exit 1 in --json mode must emit zero stderr, got: {:?}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let doc = parse_single_json(&json_out.stdout);
    assert_eq!(doc["healthy"], false);

    let obs = doc["obsolete_rules"].as_array().unwrap();
    // Exact 7 expected obsolete rules (zero false positives on needed/valid/wildcard rules!):
    // 1. package.accept_keywords/zz-mortis:1 sys-apps/stable-pkg (redundant_accept_keywords, zz_mortis=true)
    // 2. package.accept_keywords/zz-mortis:2 sys-apps/stable-with-live (redundant_accept_keywords, zz_mortis=true)
    // 3. package.accept_keywords/zz-mortis:3 =sys-apps/stable-pkg-0.1 (no_matching_version, zz_mortis=true)
    // 4. package.keywords:1 =sys-apps/stable-pkg-1.0 (redundant_accept_keywords)
    // 5. package.use/dead:2 app-misc/deleted (missing_package)
    // 6. package.use/stale:1 app-misc/with-flags (stale_use_flag: obsolete_flag, python_targets_python3_9)
    // 7. package.unmask/redundant:1 dev-libs/not-masked (redundant_unmask)
    assert_eq!(obs.len(), 7, "unexpected obsolete_rules: {obs:#?}");

    assert!(obs.iter().any(|r| {
        r["kind"] == "no_matching_version"
            && r["atom"] == "=sys-apps/stable-pkg-0.1"
            && r["zz_mortis"] == true
            && r["line"] == 3
    }));

    assert!(obs.iter().any(|r| {
        r["kind"] == "missing_package" && r["atom"] == "app-misc/deleted" && r["line"] == 2
    }));
    assert!(obs.iter().any(|r| {
        r["kind"] == "redundant_accept_keywords"
            && r["atom"] == "sys-apps/stable-pkg"
            && r["zz_mortis"] == true
            && r["line"] == 1
    }));
    assert!(obs.iter().any(|r| {
        r["kind"] == "redundant_accept_keywords"
            && r["atom"] == "sys-apps/stable-with-live"
            && r["zz_mortis"] == true
            && r["line"] == 2
    }));
    assert!(obs.iter().any(|r| {
        r["kind"] == "redundant_accept_keywords"
            && r["category"] == "package.keywords"
            && r["atom"] == "=sys-apps/stable-pkg-1.0"
    }));
    assert!(
        obs.iter()
            .any(|r| { r["kind"] == "redundant_unmask" && r["atom"] == "dev-libs/not-masked" })
    );
    let stale_rule = obs
        .iter()
        .find(|r| r["kind"] == "stale_use_flag" && r["atom"] == "app-misc/with-flags")
        .expect("missing stale_use_flag finding");
    let stale_flags: Vec<&str> = stale_rule["stale_flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        stale_flags,
        vec!["obsolete_flag", "python_targets_python3_9"]
    );

    // Verify false-positive guards NEVER appeared in obsolete_rules.
    for kept in [
        "app-misc/testing-pkg",
        "=sys-apps/stable-with-live-9999",
        "=dev-libs/hard-masked-1.0",
        ">=sys-apps/stable-pkg-9.0",
        "*/*",
        "app-misc/*",
    ] {
        assert!(
            !obs.iter().any(|r| r["atom"] == kept),
            "false positive on {kept}: {obs:#?}"
        );
    }

    // Check 2: orphan_packages.
    let orphans = doc["orphan_packages"].as_array().unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0]["cpv"], "dev-util/orphan-1.0");
    assert_eq!(orphans[0]["slot"], "0");
    assert_eq!(orphans[0]["repo"], "removed-overlay");

    // Check 3: world_missing.
    let world_missing: Vec<&str> = doc["world_missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        world_missing,
        vec!["app-misc/uninstalled-world", "dev-lang/python:3.12"]
    );

    // Check 4: preserved_libs (live file + SONAME symlink retained, deleted file pruned).
    let plibs = doc["preserved_libs"].as_array().unwrap();
    assert_eq!(plibs.len(), 1);
    assert_eq!(plibs[0]["cpv"], "dev-libs/oldlib-1.0");
    assert_eq!(
        plibs[0]["paths"],
        serde_json::json!(["/usr/lib64/libold.so.1", "/usr/lib64/libold.so.1.0"])
    );

    // Check 5: config_protect (strictly 12 valid files; masked/invalid excluded).
    let cfg_protect = doc["config_protect"].as_array().unwrap();
    assert_eq!(
        cfg_protect.len(),
        12,
        "unexpected cfg_protect: {cfg_protect:#?}"
    );
    assert!(cfg_protect.iter().all(|p| {
        let s = p.as_str().unwrap();
        !s.contains("99masked") && !s.contains("invalid")
    }));

    // issue_count == 7 + 1 + 2 + 1 + 12 = 23.
    assert_eq!(doc["issue_count"], 23);

    // --- Verify Normal human output (caps CONFIG_PROTECT at 10) ---
    let normal = fx.run_rooted("doctor", &["--color=never"], &[]);
    assert_eq!(normal.status.code(), Some(1));
    let normal_out = String::from_utf8_lossy(&normal.stdout);
    assert!(!normal_out.contains('\x1b'));
    assert!(normal_out.contains("Obsolete / redundant /etc/portage rules (7):"));
    assert!(normal_out.contains("[zz-mortis]"));
    assert!(normal_out.contains("Installed orphan packages (1):"));
    assert!(normal_out.contains("dev-util/orphan-1.0:0::removed-overlay"));
    assert!(normal_out.contains("Uninstalled @world entries (2):"));
    assert!(normal_out.contains("Pending @preserved-rebuild (1):"));
    assert!(normal_out.contains("mortis weave @preserved-rebuild"));
    assert!(normal_out.contains("Pending CONFIG_PROTECT updates (12):"));
    assert!(normal_out.contains("... and 2 more (use -v to show all)"));
    assert!(!normal_out.contains("._cfg0011_cfg11.conf"));
    assert!(normal_out.contains("dispatch-conf"));

    // --- Verify -v output shows ALL 12 CONFIG_PROTECT files ---
    let verbose = fx.run_rooted("doctor", &["-v", "--color=never"], &[]);
    assert_eq!(verbose.status.code(), Some(1));
    let verbose_out = String::from_utf8_lossy(&verbose.stdout);
    assert!(!verbose_out.contains('\x1b'));
    assert!(verbose_out.contains("._cfg0011_cfg11.conf"));
    assert!(!verbose_out.contains("use -v to show all"));

    // --- Verify -q output prints strictly 1 concise line per finding ---
    let quiet = fx.run_rooted("doctor", &["-q"], &[]);
    assert_eq!(quiet.status.code(), Some(1));
    let quiet_out = String::from_utf8_lossy(&quiet.stdout);
    assert!(!quiet_out.contains('\x1b'));
    assert_eq!(quiet_out.lines().count(), 23, "quiet output:\n{quiet_out}");
}

#[test]
fn color_controls_and_emerge_default_opts_are_honored() {
    let fx = CliFixture::with_portage("doctor", "color-opts");
    populate_base_healthy_system(&fx);
    write_file(&fx.dir, "etc/._cfg0000_foo.conf", "new");

    // NO_COLOR=1 and TERM=dumb suppress ANSI even with CLICOLOR_FORCE=1.
    for env_pair in [
        [("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")].as_slice(),
        [("TERM", "dumb"), ("CLICOLOR_FORCE", "1")].as_slice(),
    ] {
        let out = fx.run_rooted("doctor", &[], env_pair);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains('\x1b'),
            "ANSI leaked under {env_pair:?}"
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains('\x1b'),
            "ANSI leaked on stderr under {env_pair:?}"
        );
    }

    // --color=always emits ANSI SGR escapes on stdout.
    let colored = fx.run_rooted("doctor", &["--color=always"], &[]);
    assert_eq!(colored.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&colored.stdout).contains('\x1b'));

    // EMERGE_DEFAULT_OPTS="--quiet" applies unless --ignore-default-opts is passed.
    let via_default = fx.run_rooted("doctor", &[], &[("EMERGE_DEFAULT_OPTS", "--quiet")]);
    assert_eq!(via_default.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&via_default.stdout).lines().count(),
        1
    );

    let ignored = fx.run_rooted(
        "doctor",
        &["--ignore-default-opts", "--color=never"],
        &[("EMERGE_DEFAULT_OPTS", "--quiet")],
    );
    assert_eq!(ignored.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&ignored.stdout).contains("Pending CONFIG_PROTECT updates (1):")
    );
}

#[test]
fn unreadable_preserved_libs_registry_reports_calm_skipped_note_instead_of_warning() {
    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    let fx = CliFixture::with_portage("doctor", "preserved-perm");
    populate_base_healthy_system(&fx);

    write_file(
        &fx.dir,
        "var/lib/portage/preserved_libs_registry",
        r#"{"dev-libs/foo:0": ["dev-libs/foo-1.0", "42", ["/usr/lib64/libfoo.so.1"]]}"#,
    );
    let registry = fx.dir.join("var/lib/portage/preserved_libs_registry");
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore = RestoreMode(registry.clone());

    // Skip when running as root (euid == 0) where mode 000 does not fail with EACCES.
    let is_denied = matches!(
        fs::read_to_string(&registry),
        Err(ref e) if e.kind() == ErrorKind::PermissionDenied
    );
    if !is_denied {
        return;
    }

    let expected_note = "note: skipped @preserved-rebuild check (requires root or 'portage' group)";

    // 1. Skipped check + --color=never: no `!!!` banner, calm incomplete summary + note, exit 1.
    let human = fx.run_rooted("doctor", &["--color=never"], &[]);
    assert_eq!(human.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&human.stdout);
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        !stdout.contains("!!!"),
        "unexpected warning banner:\n{stdout}"
    );
    assert!(
        !stdout.contains('\x1b'),
        "ANSI leaked on stdout: {stdout:?}"
    );
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "expected summary + note lines:\n{stdout}");
    assert!(
        lines[0]
            .starts_with("* Audit incomplete: no issues found in completed checks (checked in "),
        "unexpected summary line: {}",
        lines[0]
    );
    assert_eq!(lines[1], expected_note);

    // 2. NO_COLOR=1 (with CLICOLOR_FORCE=1): zero ANSI escapes and calm note preserved.
    let no_color = fx.run_rooted("doctor", &[], &[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")]);
    assert_eq!(no_color.status.code(), Some(1));
    let nc_out = String::from_utf8_lossy(&no_color.stdout);
    assert!(!nc_out.contains("!!!"), "unexpected warning:\n{nc_out}");
    assert!(nc_out.contains(expected_note), "missing note:\n{nc_out}");
    assert!(
        !nc_out.contains('\x1b'),
        "ANSI leaked under NO_COLOR=1: {nc_out:?}"
    );
    assert!(no_color.stderr.is_empty());

    // 3. --color=always paints the note with dim SGR (`2`).
    let colored = fx.run_rooted("doctor", &["--color=always"], &[]);
    assert_eq!(colored.status.code(), Some(1));
    let col_out = String::from_utf8_lossy(&colored.stdout);
    assert!(!col_out.contains("!!!"), "unexpected warning:\n{col_out}");
    assert!(
        col_out.contains(&format!("\x1b[2m{expected_note}\x1b[0m")),
        "expected dim-painted note:\n{col_out:?}"
    );

    // 4. -q reports the skipped check cleanly and exits 1.
    let quiet = fx.run_rooted("doctor", &["-q"], &[]);
    assert_eq!(quiet.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&quiet.stdout),
        "skipped: preserved_libs (requires root or 'portage' group)\n"
    );

    // 5. --json emits valid single-doc JSON with healthy=false, skipped_checks, and zero stderr.
    let json_out = fx.run_rooted("doctor", &["--json"], &[]);
    assert_eq!(json_out.status.code(), Some(1));
    assert!(json_out.stderr.is_empty());
    let doc = parse_single_json(&json_out.stdout);
    assert_eq!(doc["healthy"], false);
    assert_eq!(doc["issue_count"], 0);
    assert_eq!(
        doc["skipped_checks"],
        serde_json::json!([{
            "check": "preserved_libs",
            "reason": "requires root or 'portage' group",
        }])
    );

    // 6. Unhealthy system: note appears after summary line in Normal & -v, skipped line in -q.
    write_file(&fx.dir, "etc/._cfg0000_foo.conf", "new");
    for flag_set in [&["--color=never"][..], &["-v", "--color=never"][..]] {
        let out = fx.run_rooted("doctor", flag_set, &[]);
        assert_eq!(out.status.code(), Some(1));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("!!!"), "unexpected warning:\n{text}");
        assert!(!text.contains('\x1b'), "ANSI leaked: {text:?}");
        let sum_pos = text
            .find("Found 1 issue across 1 check in ")
            .expect("missing summary line");
        let note_pos = text.find(expected_note).expect("missing skipped note");
        assert!(sum_pos < note_pos, "note must follow summary:\n{text}");
    }

    let quiet_unhealthy = fx.run_rooted("doctor", &["-q"], &[]);
    assert_eq!(quiet_unhealthy.status.code(), Some(1));
    let q_text = String::from_utf8_lossy(&quiet_unhealthy.stdout);
    assert!(q_text.contains("config-protect:"));
    assert!(q_text.contains("skipped: preserved_libs"));
    assert_eq!(q_text.lines().count(), 2, "quiet output:\n{q_text}");
}

#[test]
fn doctor_caps_list_sections_at_25_in_normal_and_shows_all_in_verbose_quiet_json() {
    let fx = CliFixture::with_portage("doctor", "section-caps");
    populate_base_healthy_system(&fx);

    // 27 obsolete rules (missing packages in package.use/dead)
    let dead_rules: String = (0..27)
        .map(|i| format!("app-misc/dead{i:02} foo\n"))
        .collect();
    write_file(&fx.dir, "etc/portage/package.use/dead", &dead_rules);

    // 26 orphan packages in VDB absent from repo
    for i in 0..26 {
        write_vdb(
            &fx.dir,
            "dev-util",
            &format!("orphan{i:02}-1.0"),
            "0",
            "old-overlay",
            "",
            "amd64",
        );
    }

    // 28 uninstalled @world entries (plus the 2 valid installed entries)
    let mut world = String::from("sys-apps/stable-pkg\ndev-lang/python:3.13\n");
    for i in 0..28 {
        world.push_str(&format!("app-misc/missingworld{i:02}\n"));
    }
    fx.write_world(&world);

    // 26 live @preserved-rebuild entries
    let mut reg_entries = Vec::new();
    for i in 0..26 {
        let rel = format!("usr/lib64/libpres{i:02}.so.1");
        write_file(&fx.dir, &rel, "elf");
        reg_entries.push(format!(
            r#""dev-libs/pres{i:02}:0": ["dev-libs/pres{i:02}-1.0", "1", ["/{rel}"]]"#
        ));
    }
    write_file(
        &fx.dir,
        "var/lib/portage/preserved_libs_registry",
        &format!("{{{}}}", reg_entries.join(",")),
    );

    let total = 27 + 26 + 28 + 26;

    // Normal mode caps each section at 25 with `... and N more (use -v to show all)`.
    let normal = fx.run_rooted("doctor", &["--color=never"], &[]);
    assert_eq!(normal.status.code(), Some(1));
    let n_out = String::from_utf8_lossy(&normal.stdout);
    assert!(!n_out.contains('\x1b'));
    assert!(
        n_out.contains("Obsolete / redundant /etc/portage rules (27):"),
        "{n_out}"
    );
    assert!(n_out.contains("Installed orphan packages (26):"), "{n_out}");
    assert!(
        n_out.contains("Uninstalled @world entries (28):"),
        "{n_out}"
    );
    assert!(
        n_out.contains("Pending @preserved-rebuild (26):"),
        "{n_out}"
    );
    assert!(
        n_out.contains("... and 2 more (use -v to show all)"),
        "{n_out}"
    );
    assert!(
        n_out.contains("... and 1 more (use -v to show all)"),
        "{n_out}"
    );
    assert!(
        n_out.contains("... and 3 more (use -v to show all)"),
        "{n_out}"
    );
    for hidden in [
        "app-misc/dead26",
        "dev-util/orphan25-1.0",
        "app-misc/missingworld27",
        "dev-libs/pres25-1.0",
    ] {
        assert!(
            !n_out.contains(hidden),
            "Normal mode leaked {hidden}:\n{n_out}"
        );
    }

    // Verbose mode (`-v`) displays every finding in every section.
    let verbose = fx.run_rooted("doctor", &["-v", "--color=never"], &[]);
    assert_eq!(verbose.status.code(), Some(1));
    let v_out = String::from_utf8_lossy(&verbose.stdout);
    assert!(!v_out.contains("use -v to show all"), "{v_out}");
    for item in [
        "app-misc/dead26",
        "dev-util/orphan25-1.0",
        "app-misc/missingworld27",
        "dev-libs/pres25-1.0",
    ] {
        assert!(v_out.contains(item), "-v missed {item}:\n{v_out}");
    }

    // Quiet mode (`-q`) outputs all findings without truncation.
    let quiet = fx.run_rooted("doctor", &["-q"], &[]);
    assert_eq!(quiet.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&quiet.stdout).lines().count(),
        total
    );

    // JSON mode (`--json`) outputs all findings without truncation.
    let json_out = fx.run_rooted("doctor", &["--json"], &[]);
    assert_eq!(json_out.status.code(), Some(1));
    let doc = parse_single_json(&json_out.stdout);
    assert_eq!(doc["issue_count"], total);
    assert_eq!(doc["obsolete_rules"].as_array().unwrap().len(), 27);
    assert_eq!(doc["orphan_packages"].as_array().unwrap().len(), 26);
    assert_eq!(doc["stale_installed"].as_array().unwrap().len(), 0);
    assert_eq!(doc["world_missing"].as_array().unwrap().len(), 28);
    assert_eq!(doc["preserved_libs"].as_array().unwrap().len(), 26);
}

#[test]
fn doctor_detects_uninstalled_rules_license_env_and_stale_installed() {
    let fx = CliFixture::with_portage("doctor", "enhance");
    populate_base_healthy_system(&fx);

    // Repo-present packages for uninstalled-rule, slot-mismatch, and stale-installed checks.
    fx.add_pkg("app-misc", "not-installed-1.0", "~amd64", "MIT", "ssl", "");
    add_repo_pkg_slot(
        &fx,
        "dev-lang",
        "python-3.12.1",
        "3.12/3.12",
        "amd64",
        "ssl",
    );
    add_repo_pkg_slot(
        &fx,
        "net-im",
        "telegram-desktop-bin-7.5.4",
        "0",
        "amd64",
        "",
    );
    add_repo_pkg_slot(
        &fx,
        "net-im",
        "telegram-desktop-bin-7.5.5",
        "0",
        "~amd64",
        "",
    );
    add_repo_pkg_slot(&fx, "dev-util", "grok-cli-2.0.16", "2", "amd64", "");
    add_repo_pkg_slot(&fx, "dev-libs", "now-masked-1.0", "0", "amd64", "");
    add_repo_pkg_slot(&fx, "dev-libs", "now-masked-1.1", "0", "amd64", "");

    // Wildcards and package.mask for uninstalled packages MUST produce zero findings.
    write_file(
        &fx.dir,
        "etc/portage/package.accept_keywords/extra",
        "*/*::overlay ~amd64\n\
         app-misc/not-installed ~amd64\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.mask/uninstalled",
        "app-misc/not-installed\n\
         =dev-libs/now-masked-1.0\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.use/uninstalled",
        "app-misc/not-installed ssl\n\
         dev-lang/python:3.12 ssl\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.license/zz-mortis",
        "app-misc/not-installed MIT\n\
         app-misc/ghost-lic MIT\n",
    );
    write_file(
        &fx.dir,
        "etc/portage/package.env/extra",
        "app-misc/not-installed no-lto.conf\n\
         sys-apps/stable-pkg missing.conf\n\
         app-misc/not-installed missing2.conf\n\
         */* wildcard-missing.conf\n\
         =sys-apps/stable-pkg-0.1 no-lto.conf\n",
    );

    // Installed VDB entries: version_removed (with visible upgrade vs no visible slot match),
    // currently masked, plus an orphan (must appear ONLY in orphan_packages).
    for (cat, pf, repo, kw) in [
        ("net-im", "telegram-desktop-bin-7.5.3", "gentoo", "amd64"),
        ("dev-util", "grok-cli-2.0.15", "locez", "~amd64"),
        ("dev-libs", "now-masked-1.0", "test", "amd64"),
        ("dev-util", "gone-orphan-1.0", "old", "amd64"),
    ] {
        write_vdb(&fx.dir, cat, pf, "0", repo, "", kw);
    }

    let json_out = fx.run_rooted("doctor", &["--json"], &[]);
    assert_eq!(json_out.status.code(), Some(1));
    assert!(json_out.stderr.is_empty());
    let doc = parse_single_json(&json_out.stdout);
    assert_eq!(doc["healthy"], false);

    let obs = doc["obsolete_rules"].as_array().unwrap();
    // 5 uninstalled_package (accept_keywords, use, use:slot, license[zz-mortis], env)
    // + 1 missing_package (package.license ghost-lic)
    // + 3 missing_env_file (missing.conf, missing2.conf without double-report, wildcard-missing.conf)
    // + 1 no_matching_version (package.env =stable-pkg-0.1) = 10 rules.
    assert_eq!(obs.len(), 10, "unexpected obsolete_rules: {obs:#?}");
    for (cat, atom) in [
        ("package.accept_keywords", "app-misc/not-installed"),
        ("package.use", "app-misc/not-installed"),
        ("package.use", "dev-lang/python:3.12"),
        ("package.license", "app-misc/not-installed"),
        ("package.env", "app-misc/not-installed"),
    ] {
        assert!(
            obs.iter().any(|r| r["kind"] == "uninstalled_package"
                && r["category"] == cat
                && r["atom"] == atom),
            "missing uninstalled_package for {cat} {atom}: {obs:#?}"
        );
    }
    assert!(obs.iter().any(|r| r["kind"] == "missing_package"
        && r["category"] == "package.license"
        && r["atom"] == "app-misc/ghost-lic"
        && r["zz_mortis"] == true));
    assert!(obs.iter().any(|r| r["kind"] == "no_matching_version"
        && r["category"] == "package.env"
        && r["atom"] == "=sys-apps/stable-pkg-0.1"));
    for (atom, env_tok) in [
        ("sys-apps/stable-pkg", "missing.conf"),
        ("app-misc/not-installed", "missing2.conf"),
        ("*/*", "wildcard-missing.conf"),
    ] {
        let want_reason = format!("env file '/etc/portage/env/{env_tok}' does not exist");
        assert!(
            obs.iter().any(|r| r["kind"] == "missing_env_file"
                && r["category"] == "package.env"
                && r["atom"] == atom
                && r["reason"] == want_reason),
            "missing missing_env_file for {atom} {env_tok}: {obs:#?}"
        );
    }
    // Zero false positives on wildcard, package.mask for uninstalled pkg, or valid package.env.
    assert!(!obs.iter().any(|r| r["atom"] == "*/*::overlay"));
    assert!(!obs.iter().any(|r| r["category"] == "package.mask"));
    assert!(
        !obs.iter()
            .any(|r| r["category"] == "package.env"
                && r["file"].as_str().unwrap().ends_with("valid"))
    );

    // Orphan stays strictly in orphan_packages, not stale_installed.
    let orphans = doc["orphan_packages"].as_array().unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0]["cpv"], "dev-util/gone-orphan-1.0");

    // Stale installed: 3 exact findings.
    let stale = doc["stale_installed"].as_array().unwrap();
    assert_eq!(stale.len(), 3, "unexpected stale_installed: {stale:#?}");
    assert!(!stale.iter().any(|s| s["cpv"] == "dev-util/gone-orphan-1.0"));

    let tg = stale
        .iter()
        .find(|s| s["cpv"] == "net-im/telegram-desktop-bin-7.5.3")
        .expect("missing telegram stale_installed");
    assert_eq!(tg["reason"], "version_removed");
    assert_eq!(tg["latest_available"], "7.5.4");
    assert_eq!(
        tg["detail"],
        "installed version no longer in repos (latest visible: 7.5.4)"
    );

    let grok = stale
        .iter()
        .find(|s| s["cpv"] == "dev-util/grok-cli-2.0.15")
        .expect("missing grok-cli stale_installed");
    assert_eq!(grok["reason"], "version_removed");
    assert!(grok["latest_available"].is_null());
    assert_eq!(grok["detail"], "installed version no longer in repos");

    let masked = stale
        .iter()
        .find(|s| s["cpv"] == "dev-libs/now-masked-1.0")
        .expect("missing masked stale_installed");
    assert_eq!(masked["reason"], "masked");
    assert_eq!(masked["latest_available"], "1.1");
    assert!(
        masked["detail"]
            .as_str()
            .unwrap()
            .contains("=dev-libs/now-masked-1.0")
    );

    assert_eq!(doc["issue_count"], 14);

    let human = fx.run_rooted("doctor", &["--color=never"], &[]);
    assert_eq!(human.status.code(), Some(1));
    let h_out = String::from_utf8_lossy(&human.stdout);
    assert!(
        h_out.contains(">>> Installed versions removed from repos or masked (3):"),
        "{h_out}"
    );
    assert!(h_out.contains("net-im/telegram-desktop-bin-7.5.3:0::gentoo"));
    assert!(h_out.contains("env file '/etc/portage/env/missing.conf' does not exist"));

    let quiet = fx.run_rooted("doctor", &["-q"], &[]);
    assert_eq!(quiet.status.code(), Some(1));
    let q_out = String::from_utf8_lossy(&quiet.stdout);
    assert_eq!(q_out.lines().count(), 14, "quiet output:\n{q_out}");
    assert!(q_out.contains(
        "stale: net-im/telegram-desktop-bin-7.5.3:0 (installed version no longer in repos (latest visible: 7.5.4))"
    ));
}

#[test]
fn doctor_handles_line_continuations_negated_unmask_world_sets_and_unreadable_warnings() {
    let fx = CliFixture::with_portage("doctor", "o11-hardening");
    populate_base_healthy_system(&fx);

    // 1. Backslash logical line continuation in package.use: starting line is line 2,
    //    continuation line 3 supplies the flags (including one stale flag), NOT treated as a new atom!
    write_file(
        &fx.dir,
        "etc/portage/package.use/continued",
        "# header\napp-misc/with-flags \\\n  ssl \\\n  bogus_continued_flag\n",
    );

    // 2. Negated `-atom` in package.unmask must NEVER trigger RedundantUnmask
    //    or UninstalledPackage.
    write_file(
        &fx.dir,
        "etc/portage/package.unmask/remask",
        "-dev-libs/not-masked\n",
    );

    // 3. world_sets: `@my-set` defines an installed pkg + a missing pkg, and
    //    `@ghost-set` is undefined.
    write_file(
        &fx.dir,
        "etc/portage/sets/my-set",
        "sys-apps/stable-pkg\napp-misc/from-set-missing\n",
    );
    write_file(
        &fx.dir,
        "var/lib/portage/world_sets",
        "@my-set\n@ghost-set\n",
    );

    // 4. ROOT-escaping preserved_libs_registry symlink (pointing to valid JSON
    //    outside ROOT so config loading succeeds while X-01 ROOT confinement
    //    rejects it) emits a warning in JSON & `-q` and marks the report unhealthy.
    let outside_reg = std::env::temp_dir().join(format!(
        "mortis-doctor-outside-reg-{}.json",
        std::process::id()
    ));
    fs::write(&outside_reg, "{}\n").unwrap();
    let reg_path = fx.dir.join("var/lib/portage/preserved_libs_registry");
    let _ = fs::remove_file(&reg_path);
    symlink(&outside_reg, &reg_path).unwrap();

    let json_out = fx.run_rooted("doctor", &["--json"], &[]);
    assert_eq!(json_out.status.code(), Some(1));
    let doc = parse_single_json(&json_out.stdout);
    assert_eq!(doc["healthy"], false);

    let obs = doc["obsolete_rules"].as_array().unwrap();
    assert_eq!(obs.len(), 1, "unexpected obsolete_rules: {obs:#?}");
    assert_eq!(obs[0]["kind"], "stale_use_flag");
    assert_eq!(obs[0]["atom"], "app-misc/with-flags");
    assert_eq!(obs[0]["line"], 2);
    assert_eq!(
        obs[0]["stale_flags"],
        serde_json::json!(["bogus_continued_flag"])
    );

    let wm: Vec<&str> = doc["world_missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(wm, vec!["app-misc/from-set-missing", "@ghost-set"]);

    let warns = doc["warnings"].as_array().unwrap();
    assert!(
        !warns.is_empty(),
        "expected registry confinement warning: {doc}"
    );

    let quiet = fx.run_rooted("doctor", &["-q"], &[]);
    assert_eq!(quiet.status.code(), Some(1));
    let q_out = String::from_utf8_lossy(&quiet.stdout);
    assert!(
        q_out.contains("warning:"),
        "quiet output missed warnings:\n{q_out}"
    );
    assert!(
        q_out.contains("world: @ghost-set (not installed)"),
        "{q_out}"
    );

    let _ = fs::remove_file(&outside_reg);
}
