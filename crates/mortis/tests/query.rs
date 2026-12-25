//! End-to-end tests for pure-Rust read-only query subcommands:
//! `mortis search` (`-s` / `-S`), `mortis why` (strictly VDB-only), and
//! `mortis show` (VDB + repos + binpkgs + `UseEvaluator`, no SAT solve).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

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

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env_remove("EMERGE_DEFAULT_OPTS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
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

    // `mortis search grep` matches ripgrep by name FIRST, then mortis-bin by description SECOND.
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
    assert!(text.contains("[installed 14.1.1]"), "{text}");
    assert!(text.contains("[bin]"), "{text}");
    assert!(text.contains("Search tool combining ag"), "{text}");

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
