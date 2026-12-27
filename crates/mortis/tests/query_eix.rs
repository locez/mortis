//! Integration tests for eix-class `mortis search` (`< 5` auto-expand cards,
//! compact multi-slot layout, all filters `-I`/`-u`/`-r`/`--overlay`/`--world`/
//! `-U`/`-e`/`--compact`, ANSI color gating, JSON schema) and `mortis show -v`
//! USE flag descriptions from `UseDescIndex`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_mortis");

struct EixFixture(PathBuf);

impl EixFixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mortis-eix-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fx = Self(dir);
        fx.populate();
        fx
    }

    fn root(&self) -> &str {
        self.0.to_str().unwrap()
    }

    fn run(&self, extra: &[&str]) -> Output {
        self.run_env(extra, &[])
    }

    fn run_env(&self, extra: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(BIN);
        let mut args: Vec<&str> = Vec::with_capacity(extra.len() + 4);
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--config-root", self.root(), "--root", self.root()]);
        cmd.args(&args)
            .env_remove("EMERGE_DEFAULT_OPTS")
            .env_remove("NO_COLOR")
            .env_remove("CLICOLOR_FORCE")
            .env_remove("MORTIS_NO_REPO_CACHE")
            .env("TERM", "xterm-256color")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    fn populate(&self) {
        let root = &self.0;
        let profile = root.join("etc/portage/make.profile");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join("eapi"), "8\n").unwrap();
        fs::write(
            profile.join("make.defaults"),
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nUSE=\"pcre2 wayland ssl\"\nUSE_EXPAND=\"PYTHON_TARGETS\"\nPYTHON_TARGETS=\"python3_12\"\n",
        )
        .unwrap();
        fs::write(
            profile.join("package.use.mask"),
            "media-libs/uninstalled-tool debug\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/portage/make.conf"),
            format!(
                "DISTDIR=\"{}/distfiles\"\nPKGDIR=\"{}/binpkgs\"\n",
                root.display(),
                root.display()
            ),
        )
        .unwrap();
        fs::write(
            root.join("etc/portage/package.mask"),
            "=dev-lang/python-3.13.9999\n",
        )
        .unwrap();

        let repo_main = root.join("repos/gentoo");
        let repo_ov = root.join("repos/locez");
        fs::create_dir_all(repo_main.join("profiles/desc")).unwrap();
        fs::write(repo_main.join("profiles/repo_name"), "gentoo\n").unwrap();
        fs::write(
            repo_main.join("profiles/use.desc"),
            "debug - Enable extra debug codepaths\npcre2 - Global PCRE2 support\nwayland - Enable dev-libs/wayland backend\n",
        )
        .unwrap();
        fs::write(
            repo_main.join("profiles/use.local.desc"),
            "sys-apps/ripgrep:pcre2 - Use dev-libs/libpcre2 for regex matching\n",
        )
        .unwrap();
        fs::write(
            repo_main.join("profiles/desc/python_targets.desc"),
            "python3_12 - Build with Python 3.12\npython3_13 - Build with Python 3.13\n",
        )
        .unwrap();

        fs::create_dir_all(repo_ov.join("profiles")).unwrap();
        fs::write(repo_ov.join("profiles/repo_name"), "locez\n").unwrap();

        let repos_conf = root.join("etc/portage/repos.conf");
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

        // 1. sys-apps/ripgrep: installed 14.1.1, upgradable to 15.2.0 [bin], ~15.3.0, [M]9999.
        for (pf, kws) in [
            ("ripgrep-14.1.1", "alpha amd64 arm64"),
            ("ripgrep-15.2.0", "alpha amd64 arm64"),
            ("ripgrep-15.3.0", "~amd64 ~arm64"),
            ("ripgrep-9999", ""),
        ] {
            write_cache(
                &repo_main,
                "sys-apps",
                pf,
                "0",
                kws,
                "+pcre2 debug",
                "Line-oriented recursive search tool",
                "https://github.com/BurntSushi/ripgrep",
                "MIT Unlicense",
            );
        }
        write_vdb(
            root,
            "sys-apps",
            "ripgrep-14.1.1",
            "0",
            "gentoo",
            "+pcre2 debug",
            "pcre2",
            "Line-oriented recursive search tool",
            4 * 1024 * 1024,
        );

        // 2. dev-lang/python: multi-slot 3.12 (upgradable + binpkg) and 3.13 (latest + ~testing + masked).
        for (pf, slot, kws) in [
            ("python-3.12.8", "3.12/3.12", "amd64"),
            ("python-3.12.9", "3.12/3.12", "amd64"),
            ("python-3.13.2", "3.13/3.13", "amd64"),
            ("python-3.13.3", "3.13/3.13", "~amd64"),
            ("python-3.13.9999", "3.13/3.13", "amd64"),
        ] {
            write_cache(
                &repo_main,
                "dev-lang",
                pf,
                slot,
                kws,
                "+ssl +gdbm debug",
                "Interpreted interactive object-oriented programming language",
                "https://www.python.org/",
                "PSF-2",
            );
        }
        write_vdb(
            root,
            "dev-lang",
            "python-3.12.8",
            "3.12/3.12",
            "gentoo",
            "+ssl +gdbm debug",
            "ssl gdbm",
            "Interpreted interactive object-oriented programming language",
            90 * 1024 * 1024,
        );
        write_vdb(
            root,
            "dev-lang",
            "python-3.13.2",
            "3.13/3.13",
            "gentoo",
            "+ssl -gdbm debug",
            "ssl",
            "Interpreted interactive object-oriented programming language",
            95 * 1024 * 1024,
        );

        // 3. app-portage/mortis-bin: installed from overlay `locez`, included via `@world_sets`.
        write_cache(
            &repo_ov,
            "app-portage",
            "mortis-bin-0.2.1",
            "0",
            "amd64",
            "+zstd",
            "Fast Rust Portage frontend",
            "https://github.com/locez/mortis",
            "MIT",
        );
        write_vdb(
            root,
            "app-portage",
            "mortis-bin-0.2.1",
            "0",
            "locez",
            "+zstd",
            "zstd",
            "Fast Rust Portage frontend",
            3 * 1024 * 1024,
        );

        // 4. dev-util/dual-pkg: in BOTH gentoo & locez, installed from gentoo (NOT locez!).
        for repo in [&repo_main, &repo_ov] {
            write_cache(
                repo,
                "dev-util",
                "dual-pkg-1.0",
                "0",
                "amd64",
                "doc",
                "Dual-repo package",
                "https://example.invalid/dual",
                "Apache-2.0",
            );
        }
        write_vdb(
            root,
            "dev-util",
            "dual-pkg-1.0",
            "0",
            "gentoo",
            "doc",
            "",
            "Dual-repo package",
            1024 * 1024,
        );

        // 5. media-libs/uninstalled-tool: uninstalled overlay pkg with USE_EXPAND + masked USE.
        write_cache(
            &repo_ov,
            "media-libs",
            "uninstalled-tool-2.0",
            "0",
            "amd64",
            "+wayland debug python_targets_python3_12 python_targets_python3_13",
            "Overlay graphics tool",
            "https://example.invalid/utool",
            "BSD-2",
        );

        // 6. Five widget-* packages to test `>= 5` auto-compact vs `-v` detailed expansion.
        for suffix in ["a", "b", "c", "d", "e"] {
            write_cache(
                &repo_main,
                "app-misc",
                &format!("widget-{suffix}-1.0"),
                "0",
                "amd64",
                "doc",
                "Reusable desktop widget component",
                "https://example.invalid/widget",
                "MIT",
            );
        }

        // Local binpkgs for ripgrep-15.2.0 and python-3.12.9.
        let pkgdir = root.join("binpkgs");
        fs::create_dir_all(&pkgdir).unwrap();
        fs::write(
            pkgdir.join("Packages"),
            concat!(
                "PACKAGES: 2\nTIMESTAMP: 1700000000\n\n",
                "CPV: sys-apps/ripgrep-15.2.0\nREPO: gentoo\nSLOT: 0\nEAPI: 8\nSIZE: 2097152\nUSE: pcre2\nPATH: sys-apps/ripgrep/ripgrep-15.2.0-1.gpkg.tar\nBUILD_ID: 1\n\n",
                "CPV: dev-lang/python-3.12.9\nREPO: gentoo\nSLOT: 3.12/3.12\nEAPI: 8\nSIZE: 10485760\nUSE: ssl gdbm\nPATH: dev-lang/python/python-3.12.9-1.gpkg.tar\nBUILD_ID: 1\n\n",
            ),
        )
        .unwrap();

        // @world: ripgrep + python:3.12 in `world`, plus `@mytools` set containing mortis-bin.
        fs::create_dir_all(root.join("var/lib/portage")).unwrap();
        fs::write(
            root.join("var/lib/portage/world"),
            "sys-apps/ripgrep\ndev-lang/python:3.12\n",
        )
        .unwrap();
        fs::write(root.join("var/lib/portage/world_sets"), "@mytools\n").unwrap();
        fs::create_dir_all(root.join("etc/portage/sets")).unwrap();
        fs::write(
            root.join("etc/portage/sets/mytools"),
            "app-portage/mortis-bin\n",
        )
        .unwrap();
    }
}

impl Drop for EixFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[allow(clippy::too_many_arguments)]
fn write_cache(
    repo: &Path,
    cat: &str,
    pf: &str,
    slot: &str,
    keywords: &str,
    iuse: &str,
    desc: &str,
    homepage: &str,
    license: &str,
) {
    let dir = repo.join("metadata/md5-cache").join(cat);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(pf),
        format!(
            "DEFINED_PHASES=-\nDESCRIPTION={desc}\nEAPI=8\nHOMEPAGE={homepage}\nIUSE={iuse}\nKEYWORDS={keywords}\nLICENSE={license}\nSLOT={slot}\n_md5_=00000000000000000000000000000000\n"
        ),
    )
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn write_vdb(
    root: &Path,
    cat: &str,
    pf: &str,
    slot: &str,
    repo: &str,
    iuse: &str,
    use_enabled: &str,
    desc: &str,
    size: u64,
) {
    let dir = root.join("var/db/pkg").join(cat).join(pf);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("SLOT"), format!("{slot}\n")).unwrap();
    fs::write(dir.join("EAPI"), "8\n").unwrap();
    fs::write(dir.join("repository"), format!("{repo}\n")).unwrap();
    fs::write(dir.join("IUSE"), format!("{iuse}\n")).unwrap();
    fs::write(dir.join("USE"), format!("{use_enabled}\n")).unwrap();
    fs::write(dir.join("DESCRIPTION"), format!("{desc}\n")).unwrap();
    fs::write(dir.join("SIZE"), format!("{size}\n")).unwrap();
}

fn stdout_lines(out: &Output) -> Vec<String> {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn search_filters_installed_upgradable_repo_overlay_world_use_and_exact_glob() {
    let fx = EixFixture::new("filters");

    // 1. `-I` (fast path, empty query) lists all 4 installed packages alphabetically.
    assert_eq!(
        stdout_lines(&fx.run(&["-I", "-q"])),
        [
            "app-portage/mortis-bin",
            "dev-lang/python",
            "dev-util/dual-pkg",
            "sys-apps/ripgrep",
        ]
    );

    // 2. `-Iu` / `--upgradable` finds ONLY python (slot 3.12 -> 3.12.9) and ripgrep (14.1.1 -> 15.2.0).
    //    `mortis-bin` and `dual-pkg` are up-to-date; ~testing & masked python-3.13.* are ignored.
    assert_eq!(
        stdout_lines(&fx.run(&["-Iu", "-q"])),
        ["dev-lang/python", "sys-apps/ripgrep"]
    );
    let up_compact = fx.run(&["-Iu", "--compact", "--color=never"]);
    assert_eq!(up_compact.status.code(), Some(0));
    let up_text = String::from_utf8_lossy(&up_compact.stdout);
    assert!(
        up_text.contains("installed: 3.12.8:3.12 -> 3.12.9 [bin], 3.13.2:3.13 (latest)"),
        "{up_text}"
    );
    assert!(
        up_text.contains("*  sys-apps/ripgrep  14.1.1 -> 15.2.0 [bin]"),
        "{up_text}"
    );

    // 3. `-I --repo locez` matches ONLY packages installed from `locez` (excludes `dual-pkg`,
    //    which is installed from `gentoo` even though `locez` also carries it!).
    assert_eq!(
        stdout_lines(&fx.run(&["-I", "--repo", "locez", "-q"])),
        ["app-portage/mortis-bin"]
    );
    //    Non-`-I` `--repo locez` matches ALL 3 packages available in `locez`.
    assert_eq!(
        stdout_lines(&fx.run(&["search", "--repo", "locez", "-q"])),
        [
            "app-portage/mortis-bin",
            "dev-util/dual-pkg",
            "media-libs/uninstalled-tool",
        ]
    );

    // 4. `--overlay` (both installed-only and repo-wide) excludes main repo `gentoo`.
    assert_eq!(
        stdout_lines(&fx.run(&["-I", "--overlay", "-q"])),
        ["app-portage/mortis-bin"]
    );
    assert_eq!(
        stdout_lines(&fx.run(&["search", "--overlay", "-q"])),
        [
            "app-portage/mortis-bin",
            "dev-util/dual-pkg",
            "media-libs/uninstalled-tool",
        ]
    );

    // 5. `--world` matches `@selected` (`world` + expanded `world_sets` `@mytools`).
    assert_eq!(
        stdout_lines(&fx.run(&["search", "--world", "-q"])),
        [
            "app-portage/mortis-bin",
            "dev-lang/python",
            "sys-apps/ripgrep",
        ]
    );

    // 6. `--use` / `-U` strips `+`/`-` from IUSE (matches both enabled and disabled flags)
    //    and works both repo-wide (full snapshot decode) and with `-I`.
    assert_eq!(
        stdout_lines(&fx.run(&["search", "--use", "pcre2", "-q"])),
        ["sys-apps/ripgrep"]
    );
    assert_eq!(
        stdout_lines(&fx.run(&["search", "-U", "wayland", "-q"])),
        ["media-libs/uninstalled-tool"]
    );
    assert_eq!(
        stdout_lines(&fx.run(&["search", "-I", "--use", "debug", "-q"])),
        ["dev-lang/python", "sys-apps/ripgrep"]
    );
    //    Verify cached snapshot parity with `--use` (cold chunk decode!).
    let use_cached = fx.run(&["search", "--use", "zstd", "-q"]);
    let use_bypass = fx.run_env(
        &["search", "--use", "zstd", "-q"],
        &[("MORTIS_NO_REPO_CACHE", "1")],
    );
    assert_eq!(stdout_lines(&use_cached), ["app-portage/mortis-bin"]);
    assert_eq!(use_cached.stdout, use_bypass.stdout);

    // 7. `-e` / `--exact` matches exact pn or cat/pn + case-insensitive `*`/`?` globs,
    //    rejecting substring/fuzzy/description matches.
    assert_eq!(
        stdout_lines(&fx.run(&["search", "-e", "-q", "RIPGREP"])),
        ["sys-apps/ripgrep"]
    );
    assert!(stdout_lines(&fx.run(&["search", "-e", "-q", "rip"])).is_empty());
    assert!(stdout_lines(&fx.run(&["search", "-e", "-q", "recursive"])).is_empty());
    assert_eq!(
        stdout_lines(&fx.run(&["search", "-e", "-q", "widget-?"])),
        [
            "app-misc/widget-a",
            "app-misc/widget-b",
            "app-misc/widget-c",
            "app-misc/widget-d",
            "app-misc/widget-e",
        ]
    );
    assert_eq!(
        stdout_lines(&fx.run(&["search", "-e", "-q", "dev-*/py*"])),
        ["dev-lang/python"]
    );
}

#[test]
fn search_auto_expand_vs_compact_multislot_cards_colors_and_json() {
    let fx = EixFixture::new("cards");

    // 1. `< 5` hits (1 hit: `python`) auto-expands into multi-slot detailed card!
    let py = fx.run(&["search", "--color=never", "-e", "python"]);
    assert_eq!(py.status.code(), Some(0));
    let py_text = String::from_utf8_lossy(&py.stdout);
    for needle in [
        "*  dev-lang/python  [@world]\n",
        "Description:  Interpreted interactive object-oriented programming language\n",
        "Homepage:     https://www.python.org/\n",
        "License:      PSF-2\n",
        "Installed:    3.12.8:3.12/3.12::gentoo  (90.0 MiB)\n",
        "USE: gdbm ssl -debug\n",
        "3.13.2:3.13/3.13::gentoo  (95.0 MiB)\n",
        "USE: ssl -debug -gdbm\n",
        "Available:    slot 3.12: *3.12.8  3.12.9 [bin]\n",
        "slot 3.13: *3.13.2  ~3.13.3  [M]3.13.9999\n",
    ] {
        assert!(
            py_text.contains(needle),
            "missing {needle:?} in:\n{py_text}"
        );
    }
    assert!(!py_text.contains("Effective USE:"), "{py_text}");
    assert!(!py_text.contains("(use -v for slots & USE)"), "{py_text}");
    assert!(!py_text.contains('\x1b'));

    // 2. Uninstalled overlay package auto-expands with `::locez` and `Effective USE:` (incl. masked `(-debug)`).
    let uninst = fx.run(&["search", "--color=always", "-e", "uninstalled-tool"]);
    assert_eq!(uninst.status.code(), Some(0));
    let uninst_ansi = String::from_utf8_lossy(&uninst.stdout);
    assert!(
        uninst_ansi.contains("media-libs/uninstalled-tool"),
        "{uninst_ansi}"
    );
    assert!(uninst_ansi.contains("::locez"), "{uninst_ansi}");
    assert!(uninst_ansi.contains("Effective USE:"), "{uninst_ansi}");
    assert!(
        uninst_ansi.contains("\x1b[31;1mwayland\x1b[0m"),
        "{uninst_ansi}"
    );
    assert!(
        uninst_ansi.contains("\x1b[34;1m(-debug)\x1b[0m"),
        "{uninst_ansi}"
    );
    assert!(
        uninst_ansi.contains("\x1b[1mPYTHON_TARGETS:\x1b[0m"),
        "{uninst_ansi}"
    );
    assert!(
        uninst_ansi.contains("\x1b[31;1mpython3_12\x1b[0m"),
        "{uninst_ansi}"
    );
    assert!(
        uninst_ansi.contains("\x1b[34;1m-python3_13\x1b[0m"),
        "{uninst_ansi}"
    );
    assert!(!uninst_ansi.contains("python_targets_"), "{uninst_ansi}");

    //    `NO_COLOR=1` and `TERM=dumb` emit zero ANSI escapes.
    for env_pair in [("NO_COLOR", "1"), ("TERM", "dumb")] {
        let plain = fx.run_env(&["search", "-e", "ripgrep"], &[env_pair]);
        assert_eq!(plain.status.code(), Some(0));
        assert!(
            !plain.stdout.contains(&0x1b),
            "unexpected ANSI under {env_pair:?}"
        );
    }

    // 3. `>= 5` hits (`widget`) stays compact with `(use -v for slots & USE)` footer,
    //    while `-v` expands all 5 hits into full cards!
    let five_compact = fx.run(&["search", "--color=never", "widget"]);
    assert_eq!(five_compact.status.code(), Some(0));
    let fc_text = String::from_utf8_lossy(&five_compact.stdout);
    assert!(fc_text.contains("(use -v for slots & USE)"), "{fc_text}");
    assert!(!fc_text.contains("Homepage:"), "{fc_text}");

    let five_verbose = fx.run(&["search", "-v", "--color=never", "widget"]);
    assert_eq!(five_verbose.status.code(), Some(0));
    let fv_text = String::from_utf8_lossy(&five_verbose.stdout);
    assert!(
        fv_text.contains("Homepage:     https://example.invalid/widget"),
        "{fv_text}"
    );
    assert!(fv_text.contains("Effective USE: -doc"), "{fv_text}");
    assert!(!fv_text.contains("(use -v for slots & USE)"), "{fv_text}");

    // 4. `-I ripgrep` (fast VDB path + targeted hydration) expands full card with available versions!
    let inst_rip = fx.run(&["-I", "--color=never", "ripgrep"]);
    assert_eq!(inst_rip.status.code(), Some(0));
    let ir_text = String::from_utf8_lossy(&inst_rip.stdout);
    assert!(
        ir_text.contains("*  sys-apps/ripgrep  [@world]"),
        "{ir_text}"
    );
    assert!(
        ir_text.contains("Installed:    14.1.1:0::gentoo  (4.0 MiB)"),
        "{ir_text}"
    );
    assert!(ir_text.contains("USE: pcre2 -debug"), "{ir_text}");
    assert!(
        ir_text.contains("Available:    slot 0: *14.1.1  15.2.0 [bin]  ~15.3.0  [M]9999"),
        "{ir_text}"
    );

    // 5. `--json` preserves backwards-compatible fields AND includes additive `upgradable`,
    //    `in_world`, `slots`, `installed_details`, `use_flags`.
    let js = fx.run(&["search", "--json", "-e", "python"]);
    assert_eq!(js.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&js.stdout).unwrap();
    assert_eq!(doc["count"], 1);
    let r = &doc["results"][0];
    assert_eq!(r["cpn"], "dev-lang/python");
    assert_eq!(r["upgradable"], true);
    assert_eq!(r["in_world"], true);
    assert_eq!(r["slots"].as_array().unwrap().len(), 2);
    assert_eq!(r["slots"][0]["slot"], "3.12");
    assert_eq!(r["slots"][0]["installed"], "3.12.8");
    assert_eq!(r["slots"][0]["available"], "3.12.9");
    assert_eq!(r["slots"][0]["upgradable"], true);
    assert_eq!(r["slots"][0]["binpkg"], true);
    assert_eq!(r["slots"][1]["slot"], "3.13");
    assert_eq!(r["slots"][1]["upgradable"], false);
    assert_eq!(r["installed_details"].as_array().unwrap().len(), 2);
    assert!(!r["use_flags"].as_array().unwrap().is_empty());
}

#[test]
fn show_verbose_displays_aligned_use_descriptions_and_json_includes_them() {
    let fx = EixFixture::new("show-desc");

    // Normal `show` stays compact (no USE flag descriptions).
    let normal = fx.run(&["show", "--color=never", "ripgrep"]);
    assert_eq!(normal.status.code(), Some(0));
    let norm_text = String::from_utf8_lossy(&normal.stdout);
    assert!(
        norm_text.contains("USE:          pcre2 -debug"),
        "{norm_text}"
    );
    assert!(!norm_text.contains("regex matching"), "{norm_text}");

    // `show -v` renders local `use.local.desc` override (over global `use.desc`) and global `use.desc` aligned!
    let verb_rip = fx.run(&["show", "-v", "--color=never", "ripgrep"]);
    assert_eq!(verb_rip.status.code(), Some(0));
    let vr_text = String::from_utf8_lossy(&verb_rip.stdout);
    assert!(
        vr_text.contains("    pcre2   Use dev-libs/libpcre2 for regex matching\n"),
        "expected package-local override description:\n{vr_text}"
    );
    assert!(
        vr_text.contains("    -debug  Enable extra debug codepaths\n"),
        "expected global use.desc description:\n{vr_text}"
    );

    // `show -v` also displays `profiles/desc/*.desc` descriptions for `USE_EXPAND` groups (`PYTHON_TARGETS`)!
    let verb_utool = fx.run(&["show", "-v", "--color=never", "uninstalled-tool"]);
    assert_eq!(verb_utool.status.code(), Some(0));
    let vu_text = String::from_utf8_lossy(&verb_utool.stdout);
    assert!(
        vu_text.contains("    wayland   Enable dev-libs/wayland backend\n"),
        "{vu_text}"
    );
    assert!(
        vu_text.contains("    (-debug)  Enable extra debug codepaths\n"),
        "{vu_text}"
    );
    assert!(vu_text.contains("  PYTHON_TARGETS:\n"), "{vu_text}");
    assert!(
        vu_text.contains("    python3_12   Build with Python 3.12\n"),
        "{vu_text}"
    );
    assert!(
        vu_text.contains("    -python3_13  Build with Python 3.13\n"),
        "{vu_text}"
    );

    // `show --json` includes additive `"description"` on USE flags.
    let js = fx.run(&["show", "--json", "ripgrep"]);
    assert_eq!(js.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&js.stdout).unwrap();
    let flags = doc["use_flags"].as_array().unwrap();
    let pcre2 = flags.iter().find(|f| f["name"] == "pcre2").unwrap();
    assert_eq!(
        pcre2["description"],
        "Use dev-libs/libpcre2 for regex matching"
    );
    let debug = flags.iter().find(|f| f["name"] == "debug").unwrap();
    assert_eq!(debug["description"], "Enable extra debug codepaths");
}

#[test]
fn search_detailed_card_natural_slot_order_and_use_expand_grouping() {
    let fx = EixFixture::new("card-ux");
    let root = &fx.0;
    let repo_main = root.join("repos/gentoo");

    // Enable both visible (`PYTHON_TARGETS`) and hidden (`ABI_MIPS`) USE_EXPAND vars.
    fs::write(
        root.join("etc/portage/make.profile/make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nUSE=\"pcre2 wayland ssl\"\nUSE_EXPAND=\"PYTHON_TARGETS ABI_MIPS\"\nUSE_EXPAND_HIDDEN=\"ABI_MIPS\"\nPYTHON_TARGETS=\"python3_12\"\n",
    )
    .unwrap();

    // Add slots 3.8, 3.9, 3.10, and 3.13t to `dev-lang/python` so ASCII sorting
    // would wrongly place `3.10` / `3.13t` before `3.8` and `3.9`.
    for (pf, slot, kws) in [
        ("python-3.8.20", "3.8/3.8", "amd64"),
        ("python-3.9.20", "3.9/3.9", "amd64"),
        ("python-3.10.16", "3.10/3.10", "amd64"),
        ("python-3.13.2_p1", "3.13t/3.13t", "~amd64"),
    ] {
        write_cache(
            &repo_main,
            "dev-lang",
            pf,
            slot,
            kws,
            "+ssl +gdbm debug",
            "Interpreted interactive object-oriented programming language",
            "https://www.python.org/",
            "PSF-2",
        );
    }
    write_vdb(
        root,
        "dev-lang",
        "python-3.9.20",
        "3.9/3.9",
        "gentoo",
        "+ssl +gdbm debug",
        "ssl",
        "Interpreted interactive object-oriented programming language",
        85 * 1024 * 1024,
    );

    // Add an installed package carrying plain USE + `PYTHON_TARGETS` + hidden `ABI_MIPS`.
    write_cache(
        &repo_main,
        "dev-python",
        "demo-1.0",
        "0",
        "amd64",
        "+ssl debug python_targets_python3_12 python_targets_python3_13 abi_mips_n32",
        "Python demo package",
        "https://example.invalid/demo",
        "MIT",
    );
    write_vdb(
        root,
        "dev-python",
        "demo-1.0",
        "0",
        "gentoo",
        "+ssl debug python_targets_python3_12 python_targets_python3_13 abi_mips_n32",
        "ssl python_targets_python3_12 abi_mips_n32",
        "Python demo package",
        2 * 1024 * 1024,
    );

    // 1. Natural slot sorting in `mortis -I -e python` detailed card (`3.8 < 3.9 < 3.10 < 3.12 < 3.13 < 3.13t`).
    let py = fx.run_env(&["-I", "-e", "python"], &[("NO_COLOR", "1")]);
    assert_eq!(py.status.code(), Some(0));
    assert!(
        !py.stdout.contains(&0x1b),
        "unexpected ANSI under NO_COLOR=1"
    );
    let py_text = String::from_utf8_lossy(&py.stdout);
    let slot_lines: Vec<&str> = py_text.lines().filter(|l| l.contains("slot ")).collect();
    assert_eq!(
        slot_lines,
        [
            "     Available:    slot 3.8: 3.8.20",
            "                   slot 3.9: *3.9.20",
            "                   slot 3.10: 3.10.16",
            "                   slot 3.12: *3.12.8  3.12.9 [bin]",
            "                   slot 3.13: *3.13.2  ~3.13.3  [M]3.13.9999",
            "                   slot 3.13t: ~3.13.2_p1",
        ],
        "unexpected slot order:\n{py_text}"
    );
    let py_compact = fx.run_env(&["-I", "-e", "--compact", "python"], &[("NO_COLOR", "1")]);
    assert_eq!(py_compact.status.code(), Some(0));
    let py_compact_text = String::from_utf8_lossy(&py_compact.stdout);
    assert!(
        py_compact_text.contains("installed: 3.9.20:3.9, 3.12.8:3.12, 3.13.2:3.13"),
        "{py_compact_text}"
    );

    // 2. Installed `mortis -I demo` groups `PYTHON_TARGETS:`, hides `ABI_MIPS:` in Normal mode,
    //    and emits zero ANSI under `NO_COLOR=1`.
    let demo_norm = fx.run_env(&["-I", "demo"], &[("NO_COLOR", "1")]);
    assert_eq!(demo_norm.status.code(), Some(0));
    assert!(
        !demo_norm.stdout.contains(&0x1b),
        "unexpected ANSI under NO_COLOR=1"
    );
    let dn_text = String::from_utf8_lossy(&demo_norm.stdout);
    assert!(
        dn_text.contains(
            "                   USE: ssl -debug\n                   PYTHON_TARGETS: python3_12 -python3_13\n"
        ),
        "{dn_text}"
    );
    assert!(!dn_text.contains("python_targets_"), "{dn_text}");
    assert!(!dn_text.contains("ABI_MIPS:"), "{dn_text}");
    assert!(!dn_text.contains("abi_mips_"), "{dn_text}");

    // 3. Verbose `mortis -I -v demo` reveals `USE_EXPAND_HIDDEN` (`ABI_MIPS:`).
    let demo_verb = fx.run_env(&["-I", "-v", "demo"], &[("NO_COLOR", "1")]);
    assert_eq!(demo_verb.status.code(), Some(0));
    assert!(!demo_verb.stdout.contains(&0x1b));
    let dv_text = String::from_utf8_lossy(&demo_verb.stdout);
    assert!(
        dv_text.contains("                   ABI_MIPS: n32\n"),
        "{dv_text}"
    );
    assert!(
        dv_text.contains("                   PYTHON_TARGETS: python3_12 -python3_13\n"),
        "{dv_text}"
    );

    // 4. Uninstalled `Effective USE:` also groups `PYTHON_TARGETS:` cleanly under `NO_COLOR=1`.
    let uninst = fx.run_env(&["search", "-e", "uninstalled-tool"], &[("NO_COLOR", "1")]);
    assert_eq!(uninst.status.code(), Some(0));
    assert!(!uninst.stdout.contains(&0x1b));
    let u_text = String::from_utf8_lossy(&uninst.stdout);
    assert!(
        u_text.contains(
            "     Effective USE: wayland (-debug)\n                   PYTHON_TARGETS: python3_12 -python3_13\n"
        ),
        "{u_text}"
    );
    assert!(!u_text.contains("python_targets_"), "{u_text}");
}
