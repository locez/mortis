//! Real-binary black-box CLI regression tests for Round 2 fixes:
//! - `AU-1`: full `--autounmask*` parsing & safety-guard enforcement in CLI and
//!   `EMERGE_DEFAULT_OPTS` (including `--autounmask-only` and
//!   `--autounmask-unrestricted-atoms`)
//! - `AU-2`: Gentoo Prefix `ARCH="amd64"` + `ACCEPT_KEYWORDS="amd64-linux"`
//!   autounmasking `~amd64-linux` instead of `**`
//! - `PROP-1`: `--accept-properties` and `--accept-restrict` CLI overriding
//!   `make.conf`
//! - `CLI-USE-1`: `mortis use --json` isolating unrelated overlay
//!   `profiles/use.{mask,force}`, honoring `*/*` `package.use`, and restricting
//!   USE wildcards to `_*`-only.

mod common;

use std::fs;
use std::process::Command;

use common::{BIN, CliFixture, parse_single_json, scrub_portage_env};

fn run_raw(fx: &CliFixture, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(BIN);
    scrub_portage_env(&mut cmd);
    cmd.args(args)
        .arg("--config-root")
        .arg(&fx.dir)
        .arg("--root")
        .arg(&fx.dir);
    cmd.output().expect("spawn mortis")
}

#[test]
fn au1_emerge_default_opts_safety_guards_prevent_zz_mortis_writes_and_honor_cli_overrides() {
    let fx = CliFixture::with_portage("round2-au1", "guards");
    fx.add_pkg("app-misc", "ok-1.0", "amd64", "MIT", "", "");
    fx.add_pkg("app-misc", "masked-1.0", "amd64", "MIT", "", "");
    fx.add_pkg("app-misc", "live-9999", "", "MIT", "", "");
    fx.add_pkg("app-misc", "testing-1.0", "~amd64", "MIT", "", "");
    fx.add_pkg("dev-libs", "dep-1.0", "amd64", "MIT", "feat", "");
    fx.add_pkg(
        "app-misc",
        "needuse-1.0",
        "amd64",
        "MIT",
        "",
        "dev-libs/dep[feat]",
    );
    fs::write(fx.dir.join("etc/portage/package.mask"), "app-misc/masked\n").unwrap();
    fx.write_make_conf(
        "--autounmask-write=y --autounmask-keep-masks=y --autounmask-keep-keywords=y --autounmask-use=n",
    );

    // 1. All 4 targets MUST be blocked by the EMERGE_DEFAULT_OPTS safety guards
    //    and MUST NOT write any zz-mortis file.
    for target in [
        "app-misc/masked",
        "app-misc/live",
        "app-misc/testing",
        "app-misc/needuse",
    ] {
        let out = fx.run_rooted("weave", &["--json", "--autounmask-continue=n", target], &[]);
        assert_eq!(out.status.code(), Some(1), "{target}");
        let doc = parse_single_json(&out.stdout);
        assert_eq!(doc["status"], "unsat", "{target}: {doc}");
        assert!(
            !doc["autounmask_applied"].as_bool().unwrap_or(false),
            "{target}: {doc}"
        );
        assert!(
            doc["conflict"]["config_changes"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "{target}: {doc}"
        );
    }
    for sub in [
        "package.unmask/zz-mortis",
        "package.accept_keywords/zz-mortis",
        "package.use/zz-mortis",
        "package.license/zz-mortis",
    ] {
        assert!(
            !fx.dir.join("etc/portage").join(sub).exists(),
            "safety guards bypassed: {sub} was written"
        );
    }

    // 2. `--autounmask-only` on an already-resolvable package exits 0 without
    //    building, merging, or modifying `@world` / `mtimedb`.
    let only_ok = fx.run_rooted(
        "weave",
        &["--autounmask-only", "--json", "app-misc/ok"],
        &[],
    );
    assert_eq!(
        only_ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&only_ok.stderr)
    );
    let only_doc = parse_single_json(&only_ok.stdout);
    assert_eq!(only_doc["status"], "resolved");
    assert!(!fx.dir.join("var/db/pkg/app-misc/ok-1.0").exists());
    assert!(!fx.dir.join("var/lib/portage/world").exists());

    // 3. Explicit CLI `--autounmask-keep-keywords=n --autounmask-unrestricted-atoms=y
    //    --autounmask-only` overrides EMERGE_DEFAULT_OPTS, writes `>=app-misc/testing-1.0 ~amd64`,
    //    does NOT merge anything, and exits 0 (matching Portage `_emerge/actions.py:337-340`).
    let unres = fx.run_rooted(
        "weave",
        &[
            "--json",
            "--autounmask-keep-keywords=n",
            "--autounmask-unrestricted-atoms=y",
            "--autounmask-only=y",
            "--autounmask-continue=n",
            "app-misc/testing",
        ],
        &[],
    );
    assert_eq!(
        unres.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&unres.stderr)
    );
    let unres_doc = parse_single_json(&unres.stdout);
    assert_eq!(unres_doc["autounmask_applied"], true, "{unres_doc}");
    let applied = unres_doc["applied_changes"]
        .as_array()
        .expect("applied_changes array");
    assert_eq!(applied.len(), 1, "{unres_doc}");
    assert_eq!(applied[0]["kind"], "keyword", "{unres_doc}");
    assert_eq!(applied[0]["atom"], ">=app-misc/testing-1.0", "{unres_doc}");
    assert_eq!(applied[0]["keyword"], "~amd64", "{unres_doc}");
    assert_eq!(
        fs::read_to_string(fx.dir.join("etc/portage/package.accept_keywords/zz-mortis"))
            .unwrap()
            .trim(),
        ">=app-misc/testing-1.0 ~amd64"
    );
    assert!(!fx.dir.join("var/db/pkg/app-misc/testing-1.0").exists());

    // 4. `--autounmask=n --autounmask-write=y --autounmask-continue=y` writes nothing
    //    and emits Portage's disabled-continue warning on stderr.
    let disabled = fx.run_rooted(
        "weave",
        &[
            "--autounmask=n",
            "--autounmask-write=y",
            "--autounmask-continue=y",
            "--autounmask-keep-masks=n",
            "app-misc/masked",
        ],
        &[],
    );
    assert_eq!(disabled.status.code(), Some(1));
    assert!(!fx.dir.join("etc/portage/package.unmask/zz-mortis").exists());
    let stderr = String::from_utf8_lossy(&disabled.stderr);
    assert!(
        stderr.contains("--autounmask-continue has been disabled by --autounmask=n"),
        "expected Portage warning, got:\n{stderr}"
    );
}

#[test]
fn au2_prefix_resolve_proposes_tilde_prefix_arch_not_double_star() {
    let fx = CliFixture::with_portage("round2-au2", "prefix");
    let prof = fx.dir.join("etc/portage/make.profile");
    fs::write(
        prof.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64-linux\"\nACCEPT_LICENSE=\"@FREE\"\n",
    )
    .unwrap();
    fs::write(
        fx.dir.join("etc/portage/make.conf"),
        "ACCEPT_LICENSE=\"@FREE\"\n",
    )
    .unwrap();
    fx.add_pkg("app-misc", "pref-1.0", "~amd64-linux", "MIT", "", "");

    let out = fx.run_rooted("resolve", &["--json", "app-misc/pref"], &[]);
    assert_eq!(out.status.code(), Some(1));
    let doc = parse_single_json(&out.stdout);
    let changes = doc["conflict"]["config_changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1, "{doc}");
    assert_eq!(changes[0]["kind"], "keyword");
    assert_eq!(changes[0]["atom"], "=app-misc/pref-1.0");
    assert_eq!(changes[0]["keyword"], "~amd64-linux");
}

#[test]
fn prop1_cli_accept_properties_and_accept_restrict_override_make_conf() {
    let fx = CliFixture::with_portage("round2-prop1", "overrides");
    fs::write(
        fx.dir.join("etc/portage/make.conf"),
        "ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\nACCEPT_PROPERTIES=\"*\"\nACCEPT_RESTRICT=\"*\"\n",
    )
    .unwrap();
    let cache = fx.repo_dir.join("metadata/md5-cache/app-misc");
    fs::create_dir_all(&cache).unwrap();
    fs::write(
        cache.join("inter-1.0"),
        "DEFINED_PHASES=-\nEAPI=8\nKEYWORDS=amd64\nLICENSE=MIT\nPROPERTIES=interactive\nSLOT=0\n_md5_=00000000000000000000000000000000\n",
    )
    .unwrap();
    fs::write(
        cache.join("manual-1.0"),
        "DEFINED_PHASES=-\nEAPI=8\nKEYWORDS=amd64\nLICENSE=MIT\nRESTRICT=fetch\nSLOT=0\n_md5_=00000000000000000000000000000000\n",
    )
    .unwrap();

    // Baseline resolves under make.conf `*`.
    let ok_p = fx.run_rooted("resolve", &["--json", "app-misc/inter"], &[]);
    assert_eq!(ok_p.status.code(), Some(0));
    let ok_r = fx.run_rooted("resolve", &["--json", "app-misc/manual"], &[]);
    assert_eq!(ok_r.status.code(), Some(0));

    // CLI `--accept-properties=-interactive` and `--accept-restrict=-fetch` override make.conf.
    let mask_p = fx.run_rooted(
        "resolve",
        &[
            "--json",
            "--accept-properties=-interactive",
            "app-misc/inter",
        ],
        &[],
    );
    assert_eq!(mask_p.status.code(), Some(1));
    assert_eq!(parse_single_json(&mask_p.stdout)["status"], "unsat");

    let mask_r = fx.run_rooted(
        "resolve",
        &["--json", "--accept-restrict=-fetch", "app-misc/manual"],
        &[],
    );
    assert_eq!(mask_r.status.code(), Some(1));
    assert_eq!(parse_single_json(&mask_r.stdout)["status"], "unsat");

    // Top-level shorthand with space-separated `-interactive` (contains `c`) must NOT route to prune.
    let top_p = run_raw(
        &fx,
        &[
            "-p",
            "--json",
            "--accept-properties",
            "-interactive",
            "app-misc/inter",
        ],
    );
    assert_eq!(
        top_p.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&top_p.stdout),
        String::from_utf8_lossy(&top_p.stderr)
    );
    assert_eq!(parse_single_json(&top_p.stdout)["status"], "unsat");

    // Reverse override: make.conf `-*` overridden by CLI `--accept-properties=interactive`.
    fs::write(
        fx.dir.join("etc/portage/make.conf"),
        "ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\nACCEPT_PROPERTIES=\"-*\"\nACCEPT_RESTRICT=\"-*\"\n",
    )
    .unwrap();
    let allow_p = fx.run_rooted(
        "resolve",
        &[
            "--json",
            "--accept-properties=interactive",
            "app-misc/inter",
        ],
        &[],
    );
    assert_eq!(allow_p.status.code(), Some(0));
    let allow_r = fx.run_rooted(
        "resolve",
        &["--json", "--accept-restrict=fetch", "app-misc/manual"],
        &[],
    );
    assert_eq!(allow_r.status.code(), Some(0));
}

#[test]
fn cli_use_1_global_status_isolates_overlay_includes_star_package_use_and_underscore_wildcards() {
    let fx = CliFixture::with_portage("round2-use1", "global");

    // Add an unrelated overlay whose `profiles/use.{mask,force}` must NOT leak globally.
    let ov_dir = fx.dir.join("otherov");
    fs::create_dir_all(ov_dir.join("profiles")).unwrap();
    fs::create_dir_all(ov_dir.join("metadata")).unwrap();
    fs::write(ov_dir.join("metadata/layout.conf"), "masters = test\n").unwrap();
    fs::write(ov_dir.join("profiles/repo_name"), "otherov\n").unwrap();
    fs::write(ov_dir.join("profiles/use.mask"), "ovflag\n").unwrap();
    fs::write(ov_dir.join("profiles/use.force"), "ovforce\n").unwrap();
    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = test\n\n[test]\nlocation = {}\n\n[otherov]\nlocation = {}\n",
        fx.repo_dir.display(),
        ov_dir.display()
    ));

    // Active profile masks `profmask`, declares USE_EXPAND, and documents all test flags.
    let prof = fx.dir.join("etc/portage/make.profile");
    fs::write(prof.join("use.mask"), "profmask\n").unwrap();
    fs::write(
        prof.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nUSE_EXPAND=\"VIDEO_CARDS\"\n",
    )
    .unwrap();
    fs::write(
        fx.repo_dir.join("profiles/use.desc"),
        "ovflag - Overlay flag\novforce - Overlay forced flag\nprofmask - Profile masked\n\
         starflag - Global package.use flag\npkgonly - Per-package only\n\
         foobar - Non-underscore prefix target\nbar_baz - Underscore prefix target\n",
    )
    .unwrap();
    fs::create_dir_all(fx.repo_dir.join("profiles/desc")).unwrap();
    fs::write(
        fx.repo_dir.join("profiles/desc/video_cards.desc"),
        "amdgpu - AMD GPU\n",
    )
    .unwrap();
    fs::write(
        fx.dir.join("etc/portage/make.conf"),
        "ACCEPT_KEYWORDS=\"amd64\"\nUSE=\"foo* bar_*\"\n",
    )
    .unwrap();
    fs::write(
        fx.dir.join("etc/portage/package.use"),
        "*/* starflag\n*/* VIDEO_CARDS: amdgpu\napp-misc/other pkgonly\n",
    )
    .unwrap();

    let query = |flag: &str| {
        let out = fx.run_rooted("use", &["--json", flag], &[]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "mortis use --json {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        parse_single_json(&out.stdout)
    };

    assert_eq!(query("ovflag")["global_status"]["state"], "not_set");
    assert_eq!(query("ovforce")["global_status"]["state"], "not_set");
    assert_eq!(query("profmask")["global_status"]["state"], "masked");
    assert_eq!(
        query("profmask")["global_status"]["source"],
        "profile use.mask"
    );
    assert_eq!(query("starflag")["global_status"]["state"], "enabled");
    assert!(matches!(
        query("starflag")["global_status"]["source"].as_str(),
        Some("package.use" | "make.conf")
    ));
    assert_eq!(
        query("video_cards_amdgpu")["global_status"]["state"],
        "enabled"
    );
    assert_eq!(query("pkgonly")["global_status"]["state"], "not_set");
    assert_eq!(query("foobar")["global_status"]["state"], "not_set");
    assert_eq!(query("bar_baz")["global_status"]["state"], "enabled");
}
