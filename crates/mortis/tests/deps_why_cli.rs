//! End-to-end CLI binary tests for:
//! - `mortis why -a` / `--all` (full-repository reverse-dependency lookup)
//! - `mortis why` default strictly VDB-only behavior (without repositories)
//! - `mortis deps` (forward dependency tree with `--depth`, `--with-bdeps`,
//!   `-v`, `-q`, `--json`, diamond `[already shown]`, and `[cycle]`)
//! - `--color=never` / `NO_COLOR=1` / `TERM=dumb` zero-ANSI guarantees.

mod common;

use std::fs;
use std::path::Path;

use common::{CliFixture, parse_single_json};

struct RepoPkgSpec<'a> {
    cat: &'a str,
    pf: &'a str,
    slot: &'a str,
    keywords: &'a str,
    rdepend: &'a str,
    depend: &'a str,
    bdepend: &'a str,
}

impl<'a> RepoPkgSpec<'a> {
    fn new(cat: &'a str, pf: &'a str) -> Self {
        Self {
            cat,
            pf,
            slot: "0",
            keywords: "amd64",
            rdepend: "",
            depend: "",
            bdepend: "",
        }
    }
}

fn write_repo_pkg(repo_dir: &Path, spec: &RepoPkgSpec<'_>) {
    let dir = repo_dir.join("metadata/md5-cache").join(spec.cat);
    fs::create_dir_all(&dir).unwrap();
    let content = format!(
        "BDEPEND={}\nDEFINED_PHASES=-\nDEPEND={}\nEAPI=8\nIUSE=\nKEYWORDS={}\nLICENSE=MIT\nRDEPEND={}\nSLOT={}\n_md5_=00000000000000000000000000000000\n",
        spec.bdepend, spec.depend, spec.keywords, spec.rdepend, spec.slot
    );
    fs::write(dir.join(spec.pf), content).unwrap();
}

fn write_vdb_pkg(
    root: &Path,
    cat: &str,
    pf: &str,
    slot: &str,
    repo: &str,
    rdepend: &str,
    desc: &str,
) {
    let dir = root.join("var/db/pkg").join(cat).join(pf);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("EAPI"), "8\n").unwrap();
    fs::write(dir.join("SLOT"), format!("{slot}\n")).unwrap();
    fs::write(dir.join("repository"), format!("{repo}\n")).unwrap();
    fs::write(dir.join("RDEPEND"), format!("{rdepend}\n")).unwrap();
    fs::write(dir.join("DESCRIPTION"), format!("{desc}\n")).unwrap();
    fs::write(dir.join("USE"), "\n").unwrap();
    fs::write(dir.join("IUSE"), "\n").unwrap();
}

/// Builds a two-repo (`test` main + `overlay`) fixture populated for both
/// `mortis why -a` and `mortis deps` end-to-end scenarios.
fn setup_rich_fixture(tag: &str) -> CliFixture {
    let fx = CliFixture::with_portage("deps-why", tag);
    let overlay = fx.dir.join("overlay");
    fs::create_dir_all(overlay.join("metadata/md5-cache")).unwrap();
    fs::create_dir_all(overlay.join("profiles")).unwrap();
    fs::write(overlay.join("metadata/layout.conf"), "masters = test\n").unwrap();
    fs::write(overlay.join("profiles/repo_name"), "overlay\n").unwrap();

    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = test\n\n[test]\nlocation = {}\n\n[overlay]\nlocation = {}\n",
        fx.repo_dir.display(),
        overlay.display()
    ));

    // --- `why -a` packages ---
    write_repo_pkg(&fx.repo_dir, &RepoPkgSpec::new("dev-libs", "pcre2-10.45"));
    write_vdb_pkg(
        &fx.dir,
        "dev-libs",
        "pcre2-10.45",
        "0/3",
        "test",
        "",
        "Perl-compatible regular expressions",
    );
    write_repo_pkg(&fx.repo_dir, &RepoPkgSpec::new("dev-libs", "lonely-1.0"));

    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec {
            rdepend: ">=dev-libs/pcre2-10.40",
            depend: ">=dev-libs/pcre2-10.40",
            ..RepoPkgSpec::new("sys-apps", "ripgrep-14.1.0")
        },
    );
    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec {
            rdepend: ">=dev-libs/pcre2-10.40",
            bdepend: "test? ( dev-libs/pcre2 )",
            ..RepoPkgSpec::new("sys-apps", "ripgrep-14.1.1")
        },
    );
    write_vdb_pkg(
        &fx.dir,
        "sys-apps",
        "ripgrep-14.1.1",
        "0",
        "test",
        ">=dev-libs/pcre2-10.40",
        "Fast line-oriented search tool",
    );
    write_repo_pkg(
        &overlay,
        &RepoPkgSpec {
            rdepend: "ssl? ( !minimal? ( >=dev-libs/pcre2-10.42 ) )",
            ..RepoPkgSpec::new("net-misc", "curl-8.10.0")
        },
    );

    // --- `deps` packages (diamond, slot, overlay, ||, ~arch, masked, unresolved, bdep, cycle) ---
    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec {
            rdepend: "dev-libs/branch-a dev-libs/branch-b \
                      || ( dev-libs/alt-uninst dev-libs/alt-inst ) \
                      dev-libs/testing-dep dev-libs/masked-dep dev-libs/missing-dep",
            bdepend: "dev-build/cmake",
            ..RepoPkgSpec::new("app-misc", "root-1.0")
        },
    );
    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec {
            slot: "0/2",
            rdepend: "dev-libs/shared",
            ..RepoPkgSpec::new("dev-libs", "branch-a-1.0")
        },
    );
    write_vdb_pkg(
        &fx.dir,
        "dev-libs",
        "branch-a-1.0",
        "0/2",
        "test",
        "dev-libs/shared",
        "Branch A",
    );
    write_repo_pkg(
        &overlay,
        &RepoPkgSpec {
            rdepend: "dev-libs/shared",
            ..RepoPkgSpec::new("dev-libs", "branch-b-1.0")
        },
    );
    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec {
            rdepend: "dev-libs/deep-leaf",
            ..RepoPkgSpec::new("dev-libs", "shared-1.0")
        },
    );
    write_vdb_pkg(
        &fx.dir,
        "dev-libs",
        "shared-1.0",
        "0",
        "test",
        "dev-libs/deep-leaf",
        "Shared lib",
    );
    write_repo_pkg(&fx.repo_dir, &RepoPkgSpec::new("dev-libs", "deep-leaf-1.0"));
    write_vdb_pkg(
        &fx.dir,
        "dev-libs",
        "deep-leaf-1.0",
        "0",
        "test",
        "",
        "Deep leaf",
    );

    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec::new("dev-libs", "alt-uninst-1.0"),
    );
    write_repo_pkg(&fx.repo_dir, &RepoPkgSpec::new("dev-libs", "alt-inst-1.0"));
    write_vdb_pkg(
        &fx.dir,
        "dev-libs",
        "alt-inst-1.0",
        "0",
        "test",
        "",
        "Installed alternative",
    );

    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec {
            keywords: "~amd64",
            ..RepoPkgSpec::new("dev-libs", "testing-dep-2.0")
        },
    );
    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec::new("dev-libs", "masked-dep-1.0"),
    );
    fs::write(
        fx.dir.join("etc/portage/package.mask"),
        "=dev-libs/masked-dep-1.0\n",
    )
    .unwrap();

    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec {
            rdepend: "dev-libs/cmake-helper",
            ..RepoPkgSpec::new("dev-build", "cmake-3.30.0")
        },
    );
    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec::new("dev-libs", "cmake-helper-1.0"),
    );

    // 2-node dependency cycle
    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec {
            rdepend: "app-misc/cyc-b",
            ..RepoPkgSpec::new("app-misc", "cyc-a-1.0")
        },
    );
    write_repo_pkg(
        &fx.repo_dir,
        &RepoPkgSpec {
            rdepend: "app-misc/cyc-a",
            ..RepoPkgSpec::new("app-misc", "cyc-b-1.0")
        },
    );

    fx
}

#[test]
fn why_all_modes_installed_uninstalled_use_conds_bare_and_fuzzy_hint() {
    let fx = setup_rich_fixture("why-all");

    // Normal mode with bare package name.
    let out = fx.run_rooted("why", &["-a", "pcre2"], &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("*  dev-libs/pcre2 [installed 10.45]"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "  [ ] net-misc/curl-8.10.0::overlay (RDEPEND: ssl? !minimal? >=dev-libs/pcre2-10.42)"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "  [I] sys-apps/ripgrep-14.1.1 (RDEPEND/DEPEND: >=dev-libs/pcre2-10.40; BDEPEND: test? dev-libs/pcre2)"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("Found 2 reverse dependencies (1 installed) in "),
        "{stdout}"
    );

    // Verbose mode (`--all -v`) expands every edge and prints matching version counts.
    let out_v = fx.run_rooted("why", &["--all", "-v", "dev-libs/pcre2"], &[]);
    assert!(out_v.status.success());
    let stdout_v = String::from_utf8_lossy(&out_v.stdout);
    assert!(
        stdout_v.contains("  [ ] net-misc/curl-8.10.0::overlay (1 matching version)"),
        "{stdout_v}"
    );
    assert!(
        stdout_v.contains("      RDEPEND: ssl? !minimal? >=dev-libs/pcre2-10.42"),
        "{stdout_v}"
    );
    assert!(
        stdout_v.contains("  [I] sys-apps/ripgrep-14.1.1 (2 matching versions)"),
        "{stdout_v}"
    );
    assert!(
        stdout_v.contains("      RDEPEND: >=dev-libs/pcre2-10.40"),
        "{stdout_v}"
    );
    assert!(
        stdout_v.contains("      DEPEND: >=dev-libs/pcre2-10.40"),
        "{stdout_v}"
    );
    assert!(
        stdout_v.contains("      BDEPEND: test? dev-libs/pcre2"),
        "{stdout_v}"
    );

    // Quiet mode (`-q`) prints sorted dependent CPNs only (no headers or footer).
    let out_q = fx.run_rooted("why", &["-a", "-q", "pcre2"], &[]);
    assert!(out_q.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_q.stdout),
        "net-misc/curl\nsys-apps/ripgrep\n"
    );

    // JSON mode (`--json`) emits pretty-printed `WhyAllReport`.
    let out_json = fx.run_rooted("why", &["-a", "--json", "pcre2"], &[]);
    assert!(out_json.status.success());
    let doc = parse_single_json(&out_json.stdout);
    assert_eq!(doc["target"], "pcre2");
    assert_eq!(doc["target_cpn"], "dev-libs/pcre2");
    assert_eq!(doc["installed_versions"][0], "dev-libs/pcre2-10.45");
    let deps = doc["dependents"].as_array().expect("dependents array");
    assert_eq!(deps.len(), 2);
    assert_eq!(deps[0]["cpn"], "net-misc/curl");
    assert_eq!(deps[0]["installed"], false);
    assert_eq!(deps[0]["edges"][0]["use_conditions"][0], "ssl?");
    assert_eq!(deps[0]["edges"][0]["use_conditions"][1], "!minimal?");
    assert_eq!(deps[1]["cpn"], "sys-apps/ripgrep");
    assert_eq!(deps[1]["installed"], true);
    assert_eq!(deps[1]["matching_versions"], 2);

    // Package with zero reverse dependencies and not installed.
    let out_empty = fx.run_rooted("why", &["-a", "lonely"], &[]);
    assert!(out_empty.status.success());
    let stdout_empty = String::from_utf8_lossy(&out_empty.stdout);
    assert!(
        stdout_empty.contains("*  dev-libs/lonely [not installed]"),
        "{stdout_empty}"
    );
    assert!(
        stdout_empty.contains("No packages in configured repositories depend on dev-libs/lonely."),
        "{stdout_empty}"
    );
    let out_empty_q = fx.run_rooted("why", &["-a", "-q", "lonely"], &[]);
    assert!(out_empty_q.status.success());
    assert!(out_empty_q.stdout.is_empty());

    // Missing package returns exit 1 with fuzzy "did you mean" hint.
    let out_miss = fx.run_rooted("why", &["-a", "pcre"], &[]);
    assert_eq!(out_miss.status.code(), Some(1));
    let stderr_miss = String::from_utf8_lossy(&out_miss.stderr);
    assert!(stderr_miss.contains("did you mean:"), "{stderr_miss}");
    assert!(stderr_miss.contains("dev-libs/pcre2"), "{stderr_miss}");
}

#[test]
fn why_default_vdb_only_succeeds_without_any_repositories() {
    let fx = CliFixture::with_portage("why-vdb-only", "no-repos");
    // Remove repos and repos.conf entirely to prove default `mortis why`
    // works strictly against VDB without any configured repository.
    fs::remove_dir_all(&fx.repo_dir).unwrap();
    fs::remove_dir_all(fx.dir.join("etc/portage/repos.conf")).unwrap();

    write_vdb_pkg(
        &fx.dir,
        "dev-libs",
        "pcre2-10.45",
        "0/3",
        "gentoo",
        "",
        "Perl-compatible regular expressions",
    );
    write_vdb_pkg(
        &fx.dir,
        "sys-apps",
        "ripgrep-14.1.1",
        "0",
        "gentoo",
        ">=dev-libs/pcre2-10.40",
        "Fast grep",
    );
    fx.write_world("sys-apps/ripgrep\n");

    let out = fx.run_rooted("why", &["pcre2"], &[]);
    assert!(
        out.status.success(),
        "default `mortis why` must not require repos; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("dev-libs/pcre2-10.45"), "{stdout}");
    assert!(
        stdout.contains("required by sys-apps/ripgrep-14.1.1"),
        "{stdout}"
    );
    assert!(stdout.contains("@selected"), "{stdout}");
    assert!(stdout.contains("(VDB-only)"), "{stdout}");

    let out_q = fx.run_rooted("why", &["-q", "pcre2"], &[]);
    assert!(out_q.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_q.stdout),
        "dev-libs/pcre2-10.45 <- sys-apps/ripgrep-14.1.1 <- @selected\n"
    );
}

#[test]
fn deps_tree_renders_normal_depth_bdeps_verbose_quiet_json_diamond_and_cycle() {
    let fx = setup_rich_fixture("deps");

    // Normal mode (bare package name) renders indented tree with all status badges & tags.
    let out = fx.run_rooted("deps", &["root"], &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("[ ] app-misc/root-1.0\n"), "{stdout}");
    assert!(
        stdout.contains("├── [I] dev-libs/branch-a-1.0:0/2\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("│   └── [I] dev-libs/shared-1.0\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("│       └── [I] dev-libs/deep-leaf-1.0\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("├── [ ] dev-libs/branch-b-1.0::overlay\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("│   └── [I] dev-libs/shared-1.0 [already shown]\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("├── [I] dev-libs/alt-inst-1.0 [||]\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("├── [ ] dev-libs/testing-dep-2.0 (~)\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("├── [ ] dev-libs/masked-dep-1.0 [M]\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("└── [?] dev-libs/missing-dep\n"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("dev-build/cmake"),
        "BDEPEND must be excluded by default:\n{stdout}"
    );
    assert!(
        stdout.contains("9 unique packages (4 installed) in "),
        "{stdout}"
    );

    // `--depth 1` truncates grandchildren and marks branches with `[...]`.
    let out_d1 = fx.run_rooted("deps", &["--depth", "1", "root"], &[]);
    assert!(out_d1.status.success());
    let stdout_d1 = String::from_utf8_lossy(&out_d1.stdout);
    assert!(
        stdout_d1.contains("├── [I] dev-libs/branch-a-1.0:0/2 [...]\n"),
        "{stdout_d1}"
    );
    assert!(
        stdout_d1.contains("├── [ ] dev-libs/branch-b-1.0::overlay [...]\n"),
        "{stdout_d1}"
    );
    assert!(!stdout_d1.contains("dev-libs/shared"), "{stdout_d1}");

    // `--with-bdeps -v` includes BDEPEND + transitive children and annotates dep classes + atoms.
    let out_bv = fx.run_rooted("deps", &["--with-bdeps", "-v", "app-misc/root"], &[]);
    assert!(out_bv.status.success());
    let stdout_bv = String::from_utf8_lossy(&out_bv.stdout);
    assert!(
        stdout_bv.contains("└── [ ] dev-build/cmake-3.30.0 [BDEPEND] (dev-build/cmake)\n"),
        "{stdout_bv}"
    );
    assert!(
        stdout_bv
            .contains("    └── [ ] dev-libs/cmake-helper-1.0 [RDEPEND] (dev-libs/cmake-helper)\n"),
        "{stdout_bv}"
    );
    assert!(
        stdout_bv.contains("[I] dev-libs/branch-a-1.0:0/2 [RDEPEND] (dev-libs/branch-a)"),
        "{stdout_bv}"
    );

    // `-q` outputs sorted deduplicated `flat_cpns` one per line.
    let out_q = fx.run_rooted("deps", &["-q", "root"], &[]);
    assert!(out_q.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_q.stdout),
        [
            "app-misc/root",
            "dev-libs/alt-inst",
            "dev-libs/branch-a",
            "dev-libs/branch-b",
            "dev-libs/deep-leaf",
            "dev-libs/masked-dep",
            "dev-libs/missing-dep",
            "dev-libs/shared",
            "dev-libs/testing-dep",
        ]
        .join("\n")
            + "\n"
    );

    // `--json` emits valid `DepsTreeReport`.
    let out_json = fx.run_rooted("deps", &["--json", "root"], &[]);
    assert!(out_json.status.success());
    let doc = parse_single_json(&out_json.stdout);
    assert_eq!(doc["target"], "root");
    assert_eq!(doc["root"]["cpn"], "app-misc/root");
    assert_eq!(doc["total_unique"], 9);
    assert_eq!(doc["installed_unique"], 4);
    assert_eq!(doc["flat_cpns"].as_array().unwrap().len(), 9);

    // Cyclic dependencies terminate cleanly with `[cycle]`.
    let out_cyc = fx.run_rooted("deps", &["cyc-a"], &[]);
    assert!(out_cyc.status.success());
    let stdout_cyc = String::from_utf8_lossy(&out_cyc.stdout);
    assert!(
        stdout_cyc.contains("[ ] app-misc/cyc-a-1.0\n"),
        "{stdout_cyc}"
    );
    assert!(
        stdout_cyc.contains("└── [ ] app-misc/cyc-b-1.0\n"),
        "{stdout_cyc}"
    );
    assert!(
        stdout_cyc.contains("    └── [ ] app-misc/cyc-a-1.0 [cycle]\n"),
        "{stdout_cyc}"
    );

    // Unknown package returns exit 1 with fuzzy hint.
    let out_miss = fx.run_rooted("deps", &["rot"], &[]);
    assert_eq!(out_miss.status.code(), Some(1));
    let stderr_miss = String::from_utf8_lossy(&out_miss.stderr);
    assert!(stderr_miss.contains("did you mean:"), "{stderr_miss}");
    assert!(stderr_miss.contains("app-misc/root"), "{stderr_miss}");
}

#[test]
fn why_all_and_deps_emit_zero_ansi_under_color_never_no_color_and_term_dumb() {
    let fx = setup_rich_fixture("ansi");

    type DisableCase<'a> = (&'a str, &'a [&'a str], &'a [(&'a str, &'a str)]);
    let disable_cases: &[DisableCase<'_>] = &[
        (
            "color-never",
            &["--color=never"],
            &[("CLICOLOR_FORCE", "1")],
        ),
        (
            "no-color",
            &[],
            &[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")],
        ),
        (
            "term-dumb",
            &[],
            &[("TERM", "dumb"), ("CLICOLOR_FORCE", "1")],
        ),
    ];

    for &(label, extra_args, extra_env) in disable_cases {
        let mut why_args = vec!["-a", "-v", "pcre2"];
        why_args.extend_from_slice(extra_args);
        let why_out = fx.run_rooted("why", &why_args, extra_env);
        assert!(why_out.status.success(), "{label} why -a failed");
        assert!(
            !String::from_utf8_lossy(&why_out.stdout).contains('\x1b'),
            "{label} why -a stdout leaked ANSI"
        );
        assert!(
            !String::from_utf8_lossy(&why_out.stderr).contains('\x1b'),
            "{label} why -a stderr leaked ANSI"
        );

        let mut deps_args = vec!["-v", "--with-bdeps", "root"];
        deps_args.extend_from_slice(extra_args);
        let deps_out = fx.run_rooted("deps", &deps_args, extra_env);
        assert!(deps_out.status.success(), "{label} deps failed");
        assert!(
            !String::from_utf8_lossy(&deps_out.stdout).contains('\x1b'),
            "{label} deps stdout leaked ANSI"
        );
        assert!(
            !String::from_utf8_lossy(&deps_out.stderr).contains('\x1b'),
            "{label} deps stderr leaked ANSI"
        );
    }

    // Sanity check: `--color=always` genuinely emits ANSI escape sequences.
    let why_color = fx.run_rooted("why", &["-a", "--color=always", "pcre2"], &[]);
    assert!(why_color.status.success());
    assert!(String::from_utf8_lossy(&why_color.stdout).contains("\x1b["));

    let deps_color = fx.run_rooted("deps", &["--color=always", "root"], &[]);
    assert!(deps_color.status.success());
    assert!(String::from_utf8_lossy(&deps_color.stdout).contains("\x1b["));
}
