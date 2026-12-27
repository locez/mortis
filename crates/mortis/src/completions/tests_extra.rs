//! Additional completion tests for `deps`, `why -a`/`--all`, `-t`/`--tree`,
//! and `--resume`/`--skipfirst`.

use std::fs;
use std::path::PathBuf;

use super::*;

struct TempPortage(PathBuf);

impl TempPortage {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("mortis-comp-extra-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let repos_dir = dir.join("etc/portage/repos.conf");
        let repo = dir.join("repos/gentoo");
        let vdb = dir.join("var/db/pkg");
        fs::create_dir_all(&repos_dir).unwrap();
        fs::write(
            repos_dir.join("repos.conf"),
            format!(
                "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
                repo.display()
            ),
        )
        .unwrap();
        for p in [
            repo.join("sys-apps/ripgrep"),
            repo.join("app-i18n/opencc"),
            repo.join("dev-util/rip"),
            vdb.join("sys-apps/ripgrep-14.1.1"),
        ] {
            fs::create_dir_all(p).unwrap();
        }
        Self(dir)
    }
}

impl Drop for TempPortage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn vec_s(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn values(items: &[Candidate]) -> Vec<&str> {
    items.iter().map(|c| c.value.as_str()).collect()
}

#[test]
fn completes_deps_subcommand_flags_and_repo_vdb_atoms() {
    let tmp = TempPortage::new("deps");
    let dir = &tmp.0;

    // `deps` appears in top-level subcommands.
    let root_d = complete_words(&vec_s(&["mortis", "d"]), None, None);
    assert!(values(&root_d).contains(&"deps"), "{root_d:?}");

    // `deps` flags: `-d`/`--depth`, `--with-bdeps[=y|n]`, `--repo-override`.
    let deps_d = complete_words(&vec_s(&["mortis", "deps", "--de"]), None, None);
    assert_eq!(values(&deps_d), ["--depth"]);
    let deps_short_d = complete_words(&vec_s(&["mortis", "deps", "-d"]), None, None);
    assert_eq!(values(&deps_short_d), ["-d"]);
    let deps_wb = complete_words(&vec_s(&["mortis", "deps", "--with"]), None, None);
    assert_eq!(values(&deps_wb), ["--with-bdeps"]);
    let deps_wb_eq = complete_words(&vec_s(&["mortis", "deps", "--with-bdeps="]), None, None);
    assert_eq!(values(&deps_wb_eq), ["--with-bdeps=y", "--with-bdeps=n"]);
    let deps_wb_bash = complete_words(
        &vec_s(&["mortis", "deps", "--with-bdeps", "=", ""]),
        None,
        None,
    );
    assert_eq!(values(&deps_wb_bash), ["y", "n"]);
    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "deps", "--repo-o"]),
            None,
            None
        )),
        ["--repo-override"]
    );

    // `-d` / `--depth` value position defers (does not suggest package atoms).
    assert!(complete_words(&vec_s(&["mortis", "deps", "-d", ""]), Some(dir), Some(dir)).is_empty());
    assert!(
        complete_words(
            &vec_s(&["mortis", "deps", "--depth", ""]),
            Some(dir),
            Some(dir)
        )
        .is_empty()
    );
    assert!(
        complete_words(
            &vec_s(&["mortis", "deps", "--depth="]),
            Some(dir),
            Some(dir)
        )
        .is_empty()
    );

    // Positional atoms complete repo + VDB like `show` (including after bare `--with-bdeps` or `-d 2`).
    for argv in [
        vec_s(&["mortis", "deps", "open"]),
        vec_s(&["mortis", "deps", "--with-bdeps", "open"]),
        vec_s(&["mortis", "deps", "-d", "2", "open"]),
    ] {
        let hits = complete_words(&argv, Some(dir), Some(dir));
        assert_eq!(values(&hits), ["app-i18n/opencc"], "{argv:?}");
    }
    let rip = complete_words(&vec_s(&["mortis", "deps", "ripgrep"]), Some(dir), Some(dir));
    assert_eq!(values(&rip), ["sys-apps/ripgrep"]);
    assert!(rip[0].desc.contains("[installed]"), "{rip:?}");

    // `deps` does not complete `@sets`.
    assert!(complete_words(&vec_s(&["mortis", "deps", "@"]), Some(dir), Some(dir)).is_empty());
}

#[test]
fn completes_why_all_flag_and_conditional_atom_scope() {
    let tmp = TempPortage::new("why-all");
    let dir = &tmp.0;

    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "why", "--a"]),
            None,
            None
        )),
        ["--all"]
    );
    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "why", "-a"]),
            None,
            None
        )),
        ["-a"]
    );
    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "why", "--repo-o"]),
            None,
            None
        )),
        ["--repo-override"]
    );

    // Without `-a`/`--all`, `why` stays strictly VDB-only (uninstalled `opencc` absent).
    assert!(complete_words(&vec_s(&["mortis", "why", "open"]), Some(dir), Some(dir)).is_empty());
    assert!(
        complete_words(
            &vec_s(&["mortis", "why", "--root", "/tmp/-a", "open"]),
            Some(dir),
            Some(dir),
        )
        .is_empty()
    );

    // With `-a`, `--all`, or clustered `-va`, `why` completes repo + VDB atoms.
    for argv in [
        vec_s(&["mortis", "why", "-a", "open"]),
        vec_s(&["mortis", "why", "--all", "open"]),
        vec_s(&["mortis", "why", "-va", "open"]),
    ] {
        let hits = complete_words(&argv, Some(dir), Some(dir));
        assert_eq!(values(&hits), ["app-i18n/opencc"], "{argv:?}");
    }
    let inst = complete_words(
        &vec_s(&["mortis", "why", "-a", "ripgrep"]),
        Some(dir),
        Some(dir),
    );
    assert_eq!(values(&inst), ["sys-apps/ripgrep"]);
    assert!(inst[0].desc.contains("[installed]"), "{inst:?}");
}

#[test]
fn completes_tree_resume_and_skipfirst_flags_and_scopes() {
    let tmp = TempPortage::new("tree-resume");
    let dir = &tmp.0;

    // `-t` / `--tree[=y|n]` completes on `resolve`, `weave`, `upgrade`, and top-level root.
    for sub in ["resolve", "weave", "upgrade"] {
        assert_eq!(
            values(&complete_words(
                &vec_s(&["mortis", sub, "--tr"]),
                None,
                None
            )),
            ["--tree"],
            "{sub}"
        );
        assert_eq!(
            values(&complete_words(&vec_s(&["mortis", sub, "-t"]), None, None)),
            ["-t"],
            "{sub}"
        );
        assert_eq!(
            values(&complete_words(
                &vec_s(&["mortis", sub, "--tree="]),
                None,
                None
            )),
            ["--tree=y", "--tree=n"],
            "{sub}"
        );
        assert_eq!(
            values(&complete_words(
                &vec_s(&["mortis", sub, "--tree", "=", ""]),
                None,
                None
            )),
            ["y", "n"],
            "{sub}"
        );
    }
    assert_eq!(
        values(&complete_words(&vec_s(&["mortis", "--tr"]), None, None)),
        ["--tree"]
    );
    assert_eq!(
        values(&complete_words(&vec_s(&["mortis", "-t"]), None, None)),
        ["-t"]
    );
    assert!(complete_words(&vec_s(&["mortis", "fetch", "--tr"]), None, None).is_empty());
    assert!(complete_words(&vec_s(&["mortis", "prune", "--tr"]), None, None).is_empty());

    // Bare `--tree` falls through to target completion.
    let after_tree = complete_words(
        &vec_s(&["mortis", "weave", "--tree", "open"]),
        Some(dir),
        Some(dir),
    );
    assert_eq!(values(&after_tree), ["app-i18n/opencc"]);

    // `--resume` and `--skipfirst` complete on `weave`, `upgrade`, and top-level root only.
    for argv_pfx in [
        vec!["mortis"],
        vec!["mortis", "weave"],
        vec!["mortis", "upgrade"],
    ] {
        let mut res_v = argv_pfx.clone();
        res_v.push("--res");
        assert_eq!(
            values(&complete_words(&vec_s(&res_v), None, None)),
            ["--resume"]
        );
        let mut sk_v = argv_pfx.clone();
        sk_v.push("--skip");
        assert_eq!(
            values(&complete_words(&vec_s(&sk_v), None, None)),
            ["--skipfirst"]
        );
    }
    assert!(complete_words(&vec_s(&["mortis", "resolve", "--res"]), None, None).is_empty());
    assert!(complete_words(&vec_s(&["mortis", "resolve", "--skip"]), None, None).is_empty());
    assert!(complete_words(&vec_s(&["mortis", "fetch", "--res"]), None, None).is_empty());

    // After `--resume`, flags still complete, but package atoms and `@sets` are suppressed.
    assert_eq!(
        values(&complete_words(
            &vec_s(&["mortis", "--resume", "--sk"]),
            None,
            None
        )),
        ["--skipfirst"]
    );
    for argv in [
        vec_s(&["mortis", "--resume", ""]),
        vec_s(&["mortis", "--resume", "open"]),
        vec_s(&["mortis", "weave", "--resume", "open"]),
        vec_s(&["mortis", "upgrade", "--resume", "@"]),
    ] {
        assert!(
            complete_words(&argv, Some(dir), Some(dir)).is_empty(),
            "expected no targets after --resume: {argv:?}"
        );
    }

    // `--root /tmp/--resume` does NOT suppress targets (neither top-level nor under `weave`).
    for argv in [
        vec_s(&["mortis", "--root", "/tmp/--resume", "open"]),
        vec_s(&["mortis", "weave", "--root", "/tmp/--resume", "open"]),
    ] {
        let hits = complete_words(&argv, Some(dir), Some(dir));
        assert_eq!(values(&hits), ["app-i18n/opencc"], "{argv:?}");
    }
}
