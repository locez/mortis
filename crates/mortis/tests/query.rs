//! End-to-end tests for pure-Rust read-only query subcommands:
//! `mortis search` (`-s` / `-S`), `mortis why` (strictly VDB-only), and
//! `mortis show` (VDB + repos + binpkgs + `UseEvaluator`, no SAT solve).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_mortis");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mortis-query-{}-{tag}", std::process::id()));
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

fn run_with_cache(args: &[&str], no_repo_cache: bool) -> Output {
    let mut cmd = Command::new(BIN);
    common::scrub_portage_env(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if no_repo_cache {
        cmd.env("MORTIS_NO_REPO_CACHE", "1");
    } else {
        cmd.env_remove("MORTIS_NO_REPO_CACHE");
    }
    cmd.output().unwrap()
}

fn run(args: &[&str]) -> Output {
    run_with_cache(args, false)
}

struct CachePkg<'a> {
    cat: &'a str,
    pf: &'a str,
    slot: &'a str,
    keywords: &'a str,
    iuse: &'a str,
    desc: &'a str,
    homepage: &'a str,
    license: &'a str,
}

fn write_md5_cache(repo: &Path, pkg: &CachePkg<'_>) {
    let dir = repo.join("metadata/md5-cache").join(pkg.cat);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(pkg.pf),
        format!(
            "DEFINED_PHASES=-\nDESCRIPTION={}\nEAPI=8\nHOMEPAGE={}\nIUSE={}\nKEYWORDS={}\nLICENSE={}\nSLOT={}\n_md5_=00000000000000000000000000000000\n",
            pkg.desc, pkg.homepage, pkg.iuse, pkg.keywords, pkg.license, pkg.slot
        ),
    )
    .unwrap();
}

struct VdbSpec<'a> {
    cat: &'a str,
    pf: &'a str,
    slot: &'a str,
    repo: &'a str,
    rdepend: &'a str,
    desc: &'a str,
    size: u64,
}

fn write_vdb_pkg(root: &Path, pkg: &VdbSpec<'_>) {
    let dir = root.join("var/db/pkg").join(pkg.cat).join(pkg.pf);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("SLOT"), format!("{}\n", pkg.slot)).unwrap();
    fs::write(dir.join("EAPI"), "8\n").unwrap();
    fs::write(dir.join("RDEPEND"), format!("{}\n", pkg.rdepend)).unwrap();
    fs::write(dir.join("repository"), format!("{}\n", pkg.repo)).unwrap();
    fs::write(dir.join("DESCRIPTION"), format!("{}\n", pkg.desc)).unwrap();
    fs::write(dir.join("SIZE"), format!("{}\n", pkg.size)).unwrap();
}

fn setup_query_fixture(tag: &str) -> TempDir {
    let tmp = TempDir::new(tag);
    let profile = tmp.0.join("etc/portage/make.profile");
    fs::create_dir_all(&profile).unwrap();
    fs::write(profile.join("eapi"), "8\n").unwrap();
    fs::write(
        profile.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nUSE=\"pcre2\"\n",
    )
    .unwrap();
    fs::write(
        tmp.0.join("etc/portage/make.conf"),
        format!(
            "DISTDIR=\"{}/distfiles\"\nPKGDIR=\"{}/binpkgs\"\n",
            tmp.0.display(),
            tmp.0.display()
        ),
    )
    .unwrap();

    let repo_main = tmp.0.join("repos/gentoo");
    let repo_ov = tmp.0.join("repos/locez");
    fs::create_dir_all(repo_main.join("profiles")).unwrap();
    fs::write(repo_main.join("profiles/repo_name"), "gentoo\n").unwrap();
    fs::create_dir_all(repo_ov.join("profiles")).unwrap();
    fs::write(repo_ov.join("profiles/repo_name"), "locez\n").unwrap();

    let repos_conf = tmp.0.join("etc/portage/repos.conf");
    fs::create_dir_all(&repos_conf).unwrap();
    fs::write(
        repos_conf.join("repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[locez]\nlocation = {}\n",
            repo_main.display(),
            repo_ov.display()
        ),
    )
    .unwrap();

    write_md5_cache(
        &repo_main,
        &CachePkg {
            cat: "sys-apps",
            pf: "ripgrep-14.1.1",
            slot: "0",
            keywords: "alpha amd64 arm arm64 ppc64 riscv x86",
            iuse: "+pcre2 debug",
            desc: "Search tool combining ag usability with grep speed",
            homepage: "https://github.com/BurntSushi/ripgrep",
            license: "MIT Unlicense",
        },
    );
    write_md5_cache(
        &repo_main,
        &CachePkg {
            cat: "sys-apps",
            pf: "ripgrep-14.2.0",
            slot: "0",
            keywords: "~alpha ~amd64 ~arm64 ~riscv",
            iuse: "+pcre2 debug",
            desc: "Search tool combining ag usability with grep speed",
            homepage: "https://github.com/BurntSushi/ripgrep",
            license: "MIT Unlicense",
        },
    );
    write_md5_cache(
        &repo_main,
        &CachePkg {
            cat: "dev-haskell",
            pf: "dbus-1.3.0",
            slot: "0",
            keywords: "amd64",
            iuse: "",
            desc: "Haskell D-Bus client library",
            homepage: "https://example.invalid/hdbus",
            license: "GPL-3",
        },
    );
    write_md5_cache(
        &repo_main,
        &CachePkg {
            cat: "sys-apps",
            pf: "dbus-1.15.8",
            slot: "0",
            keywords: "amd64",
            iuse: "",
            desc: "D-Bus message bus system",
            homepage: "https://example.invalid/dbus",
            license: "GPL-2",
        },
    );
    write_md5_cache(
        &repo_main,
        &CachePkg {
            cat: "dev-libs",
            pf: "libpcre2-10.45",
            slot: "0/3",
            keywords: "amd64",
            iuse: "+jit static-libs",
            desc: "Perl-compatible regular expression library",
            homepage: "https://pcre.org",
            license: "BSD",
        },
    );
    write_md5_cache(
        &repo_ov,
        &CachePkg {
            cat: "app-portage",
            pf: "mortis-bin-0.2.1",
            slot: "0",
            keywords: "amd64",
            iuse: "",
            desc: "Fast grep-like Portage frontend",
            homepage: "https://github.com/locez/mortis",
            license: "MIT",
        },
    );

    // Local $PKGDIR/Packages with a binpkg for sys-apps/ripgrep-14.1.1.
    let pkgdir = tmp.0.join("binpkgs");
    fs::create_dir_all(&pkgdir).unwrap();
    fs::write(
        pkgdir.join("Packages"),
        "PACKAGES: 1\nTIMESTAMP: 1700000000\n\nCPV: sys-apps/ripgrep-14.1.1\nREPO: gentoo\nSLOT: 0\nEAPI: 8\nSIZE: 2097152\nUSE: pcre2\nPATH: sys-apps/ripgrep/ripgrep-14.1.1-1.gpkg.tar\nBUILD_ID: 1\n\n",
    )
    .unwrap();

    // VDB: ripgrep (in @world) -> libpcre2, plus orphan pkg not in @world.
    write_vdb_pkg(
        &tmp.0,
        &VdbSpec {
            cat: "sys-apps",
            pf: "ripgrep-14.1.1",
            slot: "0",
            repo: "gentoo",
            rdepend: "dev-libs/libpcre2:=",
            desc: "Search tool combining ag usability with grep speed",
            size: 4 * 1024 * 1024,
        },
    );
    write_vdb_pkg(
        &tmp.0,
        &VdbSpec {
            cat: "dev-libs",
            pf: "libpcre2-10.45",
            slot: "0/3",
            repo: "gentoo",
            rdepend: "",
            desc: "Perl-compatible regular expression library",
            size: 1024 * 1024,
        },
    );
    write_vdb_pkg(
        &tmp.0,
        &VdbSpec {
            cat: "dev-util",
            pf: "orphan-1.0",
            slot: "0",
            repo: "gentoo",
            rdepend: "",
            desc: "Unreferenced package",
            size: 512 * 1024,
        },
    );
    fs::create_dir_all(tmp.0.join("var/lib/portage")).unwrap();
    fs::write(tmp.0.join("var/lib/portage/world"), "sys-apps/ripgrep\n").unwrap();

    tmp
}

#[test]
fn search_ranks_name_before_description_supports_shorthands_badges_and_json() {
    let tmp = setup_query_fixture("search");
    let root = tmp.0.to_str().unwrap();

    // `mortis search grep` matches 2 packages (< 5 -> auto-expanded detailed cards):
    // ripgrep by name FIRST, then mortis-bin by description SECOND.
    let out = run(&["search", "--config-root", root, "--root", root, "grep"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let rip_pos = text.find("sys-apps/ripgrep").expect("ripgrep missing");
    let mort_pos = text
        .find("app-portage/mortis-bin::locez")
        .expect("mortis-bin missing");
    assert!(
        rip_pos < mort_pos,
        "name match must precede description match:\n{text}"
    );
    assert!(text.contains("[@world]"), "{text}");
    assert!(text.contains("Installed:    14.1.1:0::gentoo"), "{text}");
    assert!(text.contains("slot 0: *14.1.1 [bin]  ~14.2.0"), "{text}");
    assert!(text.contains("Search tool combining ag"), "{text}");

    // `--compact` keeps the concise 2-line layout with `[installed X]` and `[bin]`.
    let compact = run(&[
        "search",
        "--compact",
        "--config-root",
        root,
        "--root",
        root,
        "grep",
    ]);
    assert_eq!(compact.status.code(), Some(0));
    let compact_text = String::from_utf8_lossy(&compact.stdout);
    assert!(
        compact_text.contains("[installed 14.1.1]"),
        "{compact_text}"
    );
    assert!(compact_text.contains("[bin]"), "{compact_text}");
    assert!(
        compact_text.contains("Search tool combining ag"),
        "{compact_text}"
    );

    // `-s` matches names only (excludes description-only hit `mortis-bin`), while `-S` includes it.
    let name_only = run(&["-s", "-q", "--config-root", root, "--root", root, "grep"]);
    assert_eq!(name_only.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&name_only.stdout),
        "sys-apps/ripgrep\n"
    );

    let with_desc = run(&["-S", "-q", "--config-root", root, "--root", root, "grep"]);
    assert_eq!(with_desc.status.code(), Some(0));
    let lines: Vec<&str> = std::str::from_utf8(&with_desc.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines, ["sys-apps/ripgrep", "app-portage/mortis-bin"]);

    // `--installed` restricts strictly to VDB entries and `--json` emits valid structured JSON.
    let inst_json = run(&[
        "search",
        "--installed",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "expression",
    ]);
    assert_eq!(inst_json.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&inst_json.stdout).unwrap();
    assert_eq!(doc["count"], 1);
    assert_eq!(doc["results"][0]["cpn"], "dev-libs/libpcre2");
}

#[test]
fn why_traces_vdb_only_reverse_deps_orphans_and_suggestions() {
    let tmp = setup_query_fixture("why");
    let root = tmp.0.to_str().unwrap();

    // Remove repository directories completely to prove `mortis why` NEVER calls `load_repos()`.
    fs::remove_dir_all(tmp.0.join("repos")).unwrap();

    let dep = run(&[
        "why",
        "-v",
        "--config-root",
        root,
        "--root",
        root,
        "libpcre2",
    ]);
    assert_eq!(
        dep.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dep.stderr)
    );
    let text = String::from_utf8_lossy(&dep.stdout);
    assert!(text.contains("dev-libs/libpcre2-10.45:0::gentoo"), "{text}");
    assert!(
        text.contains("required by sys-apps/ripgrep-14.1.1"),
        "{text}"
    );
    assert!(text.contains("[RDEPEND]"), "{text}");
    assert!(text.contains("@selected (sys-apps/ripgrep)"), "{text}");

    // Unreferenced package explains it is removable via `mortis prune`.
    let orphan = run(&["why", "--config-root", root, "--root", root, "orphan"]);
    assert_eq!(orphan.status.code(), Some(0));
    let orphan_out = String::from_utf8_lossy(&orphan.stdout);
    assert!(orphan_out.contains("mortis prune"), "{orphan_out}");

    // `--json` serializes WhyReport cleanly.
    let why_json = run(&[
        "why",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "ripgrep",
    ]);
    assert_eq!(why_json.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&why_json.stdout).unwrap();
    assert_eq!(doc["targets"][0]["cpv"], "sys-apps/ripgrep-14.1.1");
    assert_eq!(doc["targets"][0]["protected"], true);

    // Missing target exits 1 with fuzzy `"did you mean"` suggestion.
    let miss = run(&["why", "--config-root", root, "--root", root, "ripgrp"]);
    assert_eq!(miss.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&miss.stderr).contains("sys-apps/ripgrep"),
        "stderr: {}",
        String::from_utf8_lossy(&miss.stderr)
    );
}

#[test]
fn show_renders_package_card_use_colors_binpkgs_qualifiers_and_suggestions() {
    let tmp = setup_query_fixture("show");
    let root = tmp.0.to_str().unwrap();

    // Bare name with `--color=y` verifies Gentoo USE palette (red=enabled, blue=disabled),
    // versions, visibility badge `~`, installed size, and binpkg provenance.
    let out = run(&[
        "show",
        "--color=y",
        "--config-root",
        root,
        "--root",
        root,
        "ripgrep",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("sys-apps/ripgrep"), "{text}");
    assert!(
        text.contains("https://github.com/BurntSushi/ripgrep"),
        "{text}"
    );
    assert!(text.contains("MIT Unlicense"), "{text}");
    assert!(text.contains("4.0 MiB"), "{text}");
    assert!(text.contains("14.2.0"), "{text}");
    assert!(text.contains("[bin: local]"), "{text}");
    assert!(text.contains("\x1b[31;1mpcre2\x1b[0m"), "{text}");
    assert!(text.contains("\x1b[34;1m-debug\x1b[0m"), "{text}");

    // `=cpv` and `pkg::repo` qualifiers filter precisely; `--json` returns structured card.
    let pinned = run(&[
        "show",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "=sys-apps/ripgrep-14.1.1",
    ]);
    assert_eq!(pinned.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&pinned.stdout).unwrap();
    assert_eq!(doc["cpn"], "sys-apps/ripgrep");
    assert_eq!(doc["available"].as_array().unwrap().len(), 1);
    assert_eq!(doc["available"][0]["version"], "14.1.1");
    assert_eq!(doc["binpkgs"].as_array().unwrap().len(), 1);

    let by_repo = run(&[
        "show",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "mortis-bin::locez",
    ]);
    assert_eq!(by_repo.status.code(), Some(0));
    let rdoc: Value = serde_json::from_slice(&by_repo.stdout).unwrap();
    assert_eq!(rdoc["cpn"], "app-portage/mortis-bin");

    // Missing target exits 1 with fuzzy `"did you mean"` suggestion.
    let miss = run(&[
        "show",
        "--config-root",
        root,
        "--root",
        root,
        "sys-apps/ripgrp",
    ]);
    assert_eq!(miss.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&miss.stderr).contains("sys-apps/ripgrep"),
        "stderr: {}",
        String::from_utf8_lossy(&miss.stderr)
    );

    // Normal mode compacts keywords to host-relevant badges (`stable` / `~amd64`),
    // while `-v` displays the full raw multi-arch `KEYWORDS` string.
    let plain = run(&[
        "show",
        "--color=never",
        "--config-root",
        root,
        "--root",
        root,
        "ripgrep",
    ]);
    assert_eq!(plain.status.code(), Some(0));
    let plain_out = String::from_utf8_lossy(&plain.stdout);
    assert!(plain_out.contains("(stable)"), "{plain_out}");
    assert!(plain_out.contains("(~amd64)"), "{plain_out}");
    assert!(!plain_out.contains("ppc64"), "{plain_out}");
    assert!(!plain_out.contains('\x1b'), "{plain_out:?}");

    let verbose = run(&[
        "show",
        "-v",
        "--color=never",
        "--config-root",
        root,
        "--root",
        root,
        "ripgrep",
    ]);
    assert_eq!(verbose.status.code(), Some(0));
    let verb_out = String::from_utf8_lossy(&verbose.stdout);
    assert!(
        verb_out.contains("(alpha amd64 arm arm64 ppc64 riscv x86)"),
        "{verb_out}"
    );
    assert!(
        verb_out.contains("(~alpha ~amd64 ~arm64 ~riscv)"),
        "{verb_out}"
    );

    // Ambiguous target strips the raw `"plan source failed:"` wrapper prefix.
    let ambig = run(&[
        "show",
        "--color=never",
        "--config-root",
        root,
        "--root",
        root,
        "dbus",
    ]);
    assert_eq!(ambig.status.code(), Some(1));
    let ambig_err = String::from_utf8_lossy(&ambig.stderr);
    assert!(
        ambig_err.starts_with("error: ambiguous target 'dbus'"),
        "unexpected prefix: {ambig_err}"
    );
    assert!(!ambig_err.contains("plan source failed:"), "{ambig_err}");
}

#[test]
fn snapshot_matches_no_repo_cache_for_search_and_show() {
    let tmp = setup_query_fixture("snapshot-parity");
    // Add an uncached overlay (no `metadata/md5-cache`) to verify overlay
    // parity across both `search` and `show` alongside cached snapshot repos.
    let overlay = tmp.0.join("repos/uncached-ov");
    fs::create_dir_all(overlay.join("profiles")).unwrap();
    fs::write(overlay.join("profiles/repo_name"), "uncached-ov\n").unwrap();
    let ebuild_dir = overlay.join("app-misc/uncached-tool");
    fs::create_dir_all(&ebuild_dir).unwrap();
    fs::write(
        ebuild_dir.join("uncached-tool-1.0.ebuild"),
        "EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\n",
    )
    .unwrap();
    let repos_conf_path = tmp.0.join("etc/portage/repos.conf/repos.conf");
    let mut repos_conf = fs::read_to_string(&repos_conf_path).unwrap();
    repos_conf.push_str(&format!(
        "[uncached-ov]\nlocation = {}\n",
        overlay.display()
    ));
    fs::write(&repos_conf_path, repos_conf).unwrap();

    let root = tmp.0.to_str().unwrap();

    // 0. Read-only queries (`search` and `show`) MUST NOT create `repo-index-*.bin` on read.
    let cache_dir = tmp.0.join("var/cache/mortis");
    let cold_search = run_with_cache(
        &[
            "search",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            "grep",
        ],
        false,
    );
    assert_eq!(cold_search.status.code(), Some(0));
    let cold_show = run_with_cache(
        &[
            "show",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            "sys-apps/ripgrep",
        ],
        false,
    );
    assert_eq!(cold_show.status.code(), Some(0));
    let existing_bins: Vec<PathBuf> = fs::read_dir(&cache_dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    assert!(
        existing_bins.is_empty(),
        "read-only search/show must not write repo snapshots: {existing_bins:?}"
    );

    // Explicitly warm the repository snapshots in Phase 0 for both `md5-cache` repositories.
    let cfg = mortis_store::config::PortageConfig::load(&mortis_store::config::LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    })
    .unwrap();
    let warmed = mortis_store::cache::warm_repo_cache(&cfg).unwrap();

    if !mortis_store::sys::safe_fs::is_effective_root() {
        assert_eq!(warmed, 2, "expected 2 warmed repo snapshots");
        let mut snaps: Vec<PathBuf> = fs::read_dir(&cache_dir)
            .expect("snapshot cache dir should exist")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        snaps.sort();
        assert_eq!(snaps.len(), 2, "expected 2 repo snapshots: {snaps:?}");
        for snap in &snaps {
            let hdr = fs::read(snap).unwrap();
            assert!(
                hdr.starts_with(b"MRTS\x02\x00\x00\x00"),
                "unexpected snapshot header: {snap:?}"
            );
        }
    }

    let norm_search_json = |raw: &[u8]| -> Vec<u8> {
        let mut doc: Value = serde_json::from_slice(raw).unwrap();
        assert!(doc["elapsed_ms"].as_u64().is_some());
        doc["elapsed_ms"] = Value::from(0);
        serde_json::to_vec_pretty(&doc).unwrap()
    };

    // 1. `mortis search --json` and `-q` parity (hot-summary snapshot hit vs `MORTIS_NO_REPO_CACHE=1`).
    for query in ["grep", "uncached", "nonexistent-xyz"] {
        let args = [
            "search",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            query,
        ];
        let cached = run_with_cache(&args, false);
        let bypass = run_with_cache(&args, true);
        assert_eq!(cached.status.code(), Some(0));
        assert_eq!(cached.status.code(), bypass.status.code());
        assert_eq!(cached.stderr, bypass.stderr);
        assert_eq!(
            norm_search_json(&cached.stdout),
            norm_search_json(&bypass.stdout),
            "search --json mismatch for query {query:?}"
        );

        let q_args = ["search", "-q", "--config-root", root, "--root", root, query];
        let q_cached = run_with_cache(&q_args, false);
        let q_bypass = run_with_cache(&q_args, true);
        assert_eq!(q_cached.status.code(), q_bypass.status.code());
        assert_eq!(q_cached.stdout, q_bypass.stdout);
        assert_eq!(q_cached.stderr, q_bypass.stderr);
    }

    // 2. `mortis show --json` exact byte-for-byte parity across exact `cat/pkg`,
    //    versioned `=cat/pkg-ver`, bare `pkg`, `pkg::repo`, `pkg:slot/subslot`,
    //    uncached overlay, ambiguous bare name, and qualified/bare typo suggestions.
    let show_cases: &[(&str, i32, Option<&str>)] = &[
        ("sys-apps/ripgrep", 0, None),
        ("=sys-apps/ripgrep-14.1.1", 0, None),
        ("ripgrep", 0, None),
        ("mortis-bin::locez", 0, None),
        ("libpcre2:0/3", 0, None),
        ("uncached-tool", 0, None),
        ("sys-apps/ripgrp", 1, Some("sys-apps/ripgrep")),
        ("app-portage/mortis-bn", 1, Some("app-portage/mortis-bin")),
        ("mortis-bn", 1, Some("app-portage/mortis-bin")),
        ("uncached-tol", 1, Some("app-misc/uncached-tool")),
        ("dbus", 1, Some("ambiguous target 'dbus'")),
    ];
    for &(target, want_code, want_err_substr) in show_cases {
        let args = [
            "show",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            target,
        ];
        let cached = run_with_cache(&args, false);
        let bypass = run_with_cache(&args, true);
        assert_eq!(
            cached.status.code(),
            Some(want_code),
            "target={target:?} stderr={}",
            String::from_utf8_lossy(&cached.stderr)
        );
        assert_eq!(
            cached.status.code(),
            bypass.status.code(),
            "target={target:?}"
        );
        assert_eq!(
            cached.stdout, bypass.stdout,
            "stdout mismatch for {target:?}"
        );
        assert_eq!(
            cached.stderr, bypass.stderr,
            "stderr mismatch for {target:?}"
        );
        if let Some(needle) = want_err_substr {
            let err = String::from_utf8_lossy(&cached.stderr);
            assert!(
                err.contains(needle),
                "expected {needle:?} in stderr:\n{err}"
            );
        }
    }
}

#[test]
fn search_filter_first_handles_format1_vdb_fallbacks_merging_and_visibility() {
    use std::os::unix::fs::MetadataExt;

    let tmp = setup_query_fixture("filter-first");
    let repo_main = tmp.0.join("repos/gentoo");

    // 1. Package with visible v1.0 (non-matching desc) and ~amd64 v2.0 (matching desc):
    //    Stage 1 pre-filter sees v2.0, Stage 2 selects best_repo=v1.0 and MUST reject!
    write_md5_cache(
        &repo_main,
        &CachePkg {
            cat: "app-misc",
            pf: "masked-desc-1.0",
            slot: "0",
            keywords: "amd64",
            iuse: "",
            desc: "Plain boring utility",
            homepage: "https://example.invalid/md",
            license: "MIT",
        },
    );
    write_md5_cache(
        &repo_main,
        &CachePkg {
            cat: "app-misc",
            pf: "masked-desc-2.0",
            slot: "0",
            keywords: "~amd64",
            iuse: "",
            desc: "Quantum hyperwidget engine",
            homepage: "https://example.invalid/md",
            license: "MIT",
        },
    );

    // 2. Repo entry with EMPTY description whose installed VDB has a matching description
    //    (verifies lazy VDB fallback when repo description is empty).
    write_md5_cache(
        &repo_main,
        &CachePkg {
            cat: "app-misc",
            pf: "empty-repo-desc-1.0",
            slot: "0",
            keywords: "amd64",
            iuse: "",
            desc: "",
            homepage: "https://example.invalid/erd",
            license: "MIT",
        },
    );
    write_vdb_pkg(
        &tmp.0,
        &VdbSpec {
            cat: "app-misc",
            pf: "empty-repo-desc-1.0",
            slot: "0",
            repo: "gentoo",
            rdepend: "",
            desc: "Fallback VDB quantum needle",
            size: 1024,
        },
    );

    // 3. VDB-only package using Portage 3.0.83 `#format=1` consolidated `metadata`,
    //    plus a `-MERGING-*` directory that must be ignored.
    let f1_dir = tmp.0.join("var/db/pkg/app-misc/format1-only-1.0");
    fs::create_dir_all(&f1_dir).unwrap();
    fs::write(f1_dir.join("DESCRIPTION"), "stale legacy desc\n").unwrap();
    fs::write(f1_dir.join("repository"), "stale-repo\n").unwrap();
    let meta_path = f1_dir.join("metadata");
    fs::write(
        &meta_path,
        "#format=1\nrepository=custom-ov\nDESCRIPTION=Consolidated format1 sapphire\n",
    )
    .unwrap();
    let st = fs::metadata(&f1_dir).unwrap();
    let mtime_ns = i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec());
    let mut meta = fs::read_to_string(&meta_path).unwrap();
    meta.push_str(&format!("#dir_mtime={mtime_ns}\n"));
    fs::write(&meta_path, meta).unwrap();

    fs::create_dir_all(tmp.0.join("var/db/pkg/app-misc/-MERGING-sapphire-1.0")).unwrap();

    let root = tmp.0.to_str().unwrap();

    // Masked/unkeyworded v2.0 description must NOT match when v1.0 is best_repo.
    let no_hit = run(&[
        "search",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "hyperwidget",
    ]);
    assert_eq!(no_hit.status.code(), Some(0));
    let no_doc: Value = serde_json::from_slice(&no_hit.stdout).unwrap();
    assert_eq!(no_doc["count"], 0);

    // Empty repo description falls back to VDB description.
    let fb_hit = run(&[
        "search",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "quantum",
        "needle",
    ]);
    assert_eq!(fb_hit.status.code(), Some(0));
    let fb_doc: Value = serde_json::from_slice(&fb_hit.stdout).unwrap();
    assert_eq!(fb_doc["count"], 1);
    assert_eq!(fb_doc["results"][0]["cpn"], "app-misc/empty-repo-desc");

    // `#format=1` VDB-only entry matches by description and reports consolidated repo,
    // while `-MERGING-sapphire-1.0` is excluded.
    for extra in [&[][..], &["--installed"][..]] {
        let mut args = vec!["search", "--json", "--config-root", root, "--root", root];
        args.extend_from_slice(extra);
        args.push("sapphire");
        let out = run(&args);
        assert_eq!(out.status.code(), Some(0));
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["count"], 1, "args={args:?} doc={doc}");
        assert_eq!(doc["results"][0]["cpn"], "app-misc/format1-only");
        assert_eq!(doc["results"][0]["repo"], "custom-ov");
        assert_eq!(
            doc["results"][0]["description"],
            "Consolidated format1 sapphire"
        );
    }

    // Empty query with `--installed` lists all installed packages without `-MERGING-*`.
    let all_inst = run(&[
        "search",
        "--installed",
        "-q",
        "--config-root",
        root,
        "--root",
        root,
    ]);
    assert_eq!(all_inst.status.code(), Some(0));
    let inst_lines: Vec<&str> = std::str::from_utf8(&all_inst.stdout)
        .unwrap()
        .lines()
        .collect();
    assert!(inst_lines.contains(&"app-misc/format1-only"));
    assert!(!inst_lines.iter().any(|l| l.contains("MERGING")));

    // O-17: `mortis show --json` computes real `in_world` membership.
    fs::write(
        tmp.0.join("var/lib/portage/world"),
        "app-misc/format1-only\n",
    )
    .unwrap();
    let in_w = run(&[
        "show",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "app-misc/format1-only",
    ]);
    assert_eq!(in_w.status.code(), Some(0));
    let in_w_doc: Value = serde_json::from_slice(&in_w.stdout).unwrap();
    assert_eq!(in_w_doc["in_world"], true, "{in_w_doc}");

    let not_w = run(&[
        "show",
        "--json",
        "--config-root",
        root,
        "--root",
        root,
        "app-misc/empty-repo-desc",
    ]);
    assert_eq!(not_w.status.code(), Some(0));
    let not_w_doc: Value = serde_json::from_slice(&not_w.stdout).unwrap();
    assert_eq!(not_w_doc["in_world"], false, "{not_w_doc}");
}
