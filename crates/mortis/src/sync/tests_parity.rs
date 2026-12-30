//! Wave-1 parity and hardening regression tests covering `CFG-1`, `CFG-10`,
//! `CFG-11`, and `CFG-16` in `crates/mortis/src/sync/**`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mortis_plan::RepoSyncStatus;
use mortis_store::cache::{load_repos_cached_summary, warm_repo_snapshot};
use mortis_store::config::{LoadOptions, PortageConfig};
use mortis_store::digest::HashAlgo;

use super::diff::capture_pre_sync_baseline;
use super::engine::{SyncRunOutcome, execute_sync};
use super::proc::{ActiveProcessRegistry, SyncCtx, ToolEnv};
use super::rsync::analyze_rsync_excludes;
use super::tests::{SyncFixture, run_git_ok};

fn prepend_path_dir(dir: &Path) -> OsString {
    let mut entries = vec![dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        entries.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(entries).unwrap()
}

fn write_mock_rsync_and_gemato(
    fx: &SyncFixture,
    dir_rel: &str,
    argv_log: Option<&Path>,
) -> PathBuf {
    let dir = fx.path(dir_rel);
    let log_line = argv_log.map_or_else(String::new, |p| {
        format!("printf '%s\\n' \"$*\" >> '{}'\n", p.display())
    });
    fx.write_script(
        &format!("{dir_rel}/rsync"),
        &format!(
            "#!/bin/sh\n\
             {log_line}\
             for arg in \"$@\"; do dest=\"$arg\"; done\n\
             mkdir -p \"$dest\"\n\
             echo 'VERIFIED-NEW' > \"${{dest}}Manifest\"\n\
             echo 'Number of created files: 1'\n\
             echo 'Number of deleted files: 0'\n\
             echo 'Number of regular files transferred: 1'\n"
        ),
        true,
    );
    fx.write_script(&format!("{dir_rel}/gemato"), "#!/bin/sh\nexit 0\n", true);
    dir
}

#[test]
fn rsync_exclude_analysis_classifies_safe_and_unsafe_rules() {
    let base = analyze_rsync_excludes(&[]);
    assert!(!base.unsafe_to_stage);
    assert_eq!(
        base.preserve_roots,
        vec![
            PathBuf::from("distfiles"),
            PathBuf::from("local"),
            PathBuf::from("packages"),
        ]
    );

    let anchored = analyze_rsync_excludes(&[
        "--bwlimit=500".into(),
        "--exclude=/custom-dir".into(),
        "--exclude".into(),
        "/nested/keep/".into(),
        "--exclude=!".into(),
    ]);
    assert!(!anchored.unsafe_to_stage);
    assert!(
        anchored
            .preserve_roots
            .contains(&PathBuf::from("custom-dir"))
    );
    assert!(
        anchored
            .preserve_roots
            .contains(&PathBuf::from("nested/keep"))
    );

    for bad in [
        vec!["--exclude=*.local".into()],
        vec!["--exclude=relative/dir".into()],
        vec!["--exclude=/glob-*".into()],
        vec!["--exclude=/../escape".into()],
        vec!["--exclude-from=/tmp/ex".into()],
        vec!["--filter=- *.tmp".into()],
        vec!["-f".into(), "- *.tmp".into()],
        vec!["-F".into()],
    ] {
        let plan = analyze_rsync_excludes(&bad);
        assert!(
            plan.unsafe_to_stage,
            "expected unsafe_to_stage for {bad:?}, got {plan:?}"
        );
    }
}

#[test]
fn staged_direct_rsync_preserves_excludes_and_refuses_staging_on_glob_excludes() {
    let fx = SyncFixture::new("rsync-excludes");
    let key_file = fx.path("key.asc");
    fs::write(&key_file, "dummy-key\n").unwrap();
    let mock_bin = write_mock_rsync_and_gemato(&fx, "mock-bin", None);

    // 1. Verified staged swap preserves default (`distfiles`, `local`, `packages`)
    //    AND anchored `--exclude=/custom-keep` entries across `renameat2` / fallback swap.
    let loc = fx.path("repos/gentoo");
    for (rel, body) in [
        ("Manifest", "OLD-MANIFEST\n"),
        ("distfiles/src.tar.xz", "tarball-bytes"),
        ("local/notes.txt", "keep-local"),
        ("packages/app.gpkg.tar", "binpkg-bytes"),
        ("custom-keep/sub/data.bin", "custom-bytes"),
    ] {
        let p = loc.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, body).unwrap();
    }

    fx.write_repos_conf(
        "gentoo.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n\
             [gentoo]\nlocation = {}\nsync-type = rsync\n\
             sync-uri = rsync://mirror.invalid/gentoo\n\
             volatile = no\n\
             sync-rsync-verify-metamanifest = yes\n\
             sync-openpgp-key-path = {}\n\
             sync-rsync-extra-opts = --exclude=/custom-keep\n",
            loc.display(),
            key_file.display(),
        ),
    );

    let SyncRunOutcome::Completed { report: r1, .. } = execute_sync(
        &fx.sync_opts(),
        false,
        Some(mock_bin.clone().into_os_string()),
    )
    .unwrap() else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");
    assert_eq!(r1.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(
        fs::read_to_string(loc.join("Manifest")).unwrap(),
        "VERIFIED-NEW\n"
    );
    assert_eq!(
        fs::read_to_string(loc.join("distfiles/src.tar.xz")).unwrap(),
        "tarball-bytes"
    );
    assert_eq!(
        fs::read_to_string(loc.join("local/notes.txt")).unwrap(),
        "keep-local"
    );
    assert_eq!(
        fs::read_to_string(loc.join("packages/app.gpkg.tar")).unwrap(),
        "binpkg-bytes"
    );
    assert_eq!(
        fs::read_to_string(loc.join("custom-keep/sub/data.bin")).unwrap(),
        "custom-bytes"
    );

    // 2. Unanchored glob `--exclude=*.keep` refuses staging so arbitrary matched files
    //    are never wiped by a staging directory swap.
    fs::write(loc.join("user.keep"), "must-survive").unwrap();
    fx.write_repos_conf(
        "gentoo.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n\
             [gentoo]\nlocation = {}\nsync-type = rsync\n\
             sync-uri = rsync://mirror.invalid/gentoo\n\
             volatile = no\n\
             sync-rsync-verify-metamanifest = yes\n\
             sync-openpgp-key-path = {}\n\
             sync-rsync-extra-opts = --exclude=*.keep\n",
            loc.display(),
            key_file.display(),
        ),
    );

    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, Some(mock_bin.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    assert_eq!(
        fs::read_to_string(loc.join("user.keep")).unwrap(),
        "must-survive"
    );
}

#[test]
fn direct_rsync_honors_effective_volatile_for_delete_flag() {
    let fx = SyncFixture::new("rsync-volatile");
    let loc = fx.path("repos/overlay");
    fs::create_dir_all(&loc).unwrap();
    let argv_log = fx.path("rsync-argv.log");
    let mock_bin = write_mock_rsync_and_gemato(&fx, "mock-bin", Some(&argv_log));

    // Unset `volatile` outside `/var/db/repos` defaults to `volatile = true` -> NO `--delete`.
    fx.write_repos_conf(
        "overlay.conf",
        &format!(
            "[DEFAULT]\nmain-repo = overlay\n\n\
             [overlay]\nlocation = {}\nsync-type = rsync\n\
             sync-uri = rsync://mirror.invalid/overlay\n\
             sync-rsync-verify-metamanifest = no\n",
            loc.display(),
        ),
    );
    let SyncRunOutcome::Completed { report: r1, .. } = execute_sync(
        &fx.sync_opts(),
        false,
        Some(mock_bin.clone().into_os_string()),
    )
    .unwrap() else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");
    let args_unset = fs::read_to_string(&argv_log).unwrap();
    assert!(
        !args_unset.contains("--delete"),
        "unset volatile outside /var/db/repos must omit --delete: {args_unset}"
    );

    // Explicit `volatile = no` enables `--delete`.
    let _ = fs::remove_file(&argv_log);
    fx.write_repos_conf(
        "overlay.conf",
        &format!(
            "[DEFAULT]\nmain-repo = overlay\n\n\
             [overlay]\nlocation = {}\nsync-type = rsync\n\
             sync-uri = rsync://mirror.invalid/overlay\n\
             volatile = no\n\
             sync-rsync-verify-metamanifest = no\n",
            loc.display(),
        ),
    );
    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, Some(mock_bin.into_os_string())).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    let args_nonvol = fs::read_to_string(&argv_log).unwrap();
    assert!(
        args_nonvol.contains("--delete"),
        "explicit volatile = no must pass --delete: {args_nonvol}"
    );
}

#[test]
fn git_clone_into_preexisting_empty_dir_and_dirty_non_volatile_reports_updated() {
    let fx = SyncFixture::new("git-empty-and-dirty");
    let (uri, _, _) = fx.init_bare_git_repo("managed");
    let loc = fx.path("repos/managed");
    fs::create_dir_all(&loc).unwrap();

    fx.write_repos_conf(
        "managed.conf",
        &format!(
            "[DEFAULT]\nmain-repo = managed\n\n\
             [managed]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = no\n",
            loc.display(),
        ),
    );

    // 1. Cloning into a pre-existing empty directory succeeds cleanly.
    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");
    assert_eq!(r1.repos[0].status, RepoSyncStatus::Updated);
    assert!(loc.join(".git").is_dir());

    // 2. Clean re-sync with matching tip is UpToDate.
    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r2.repos[0].status, RepoSyncStatus::UpToDate);

    // 3. Dirtying a `!volatile` tree without advancing upstream resets the tree
    //    AND reports `Updated` (not `UpToDate`, per CFG-16).
    let tracked = loc.join("profiles/repo_name");
    let orig = fs::read_to_string(&tracked).unwrap();
    fs::write(&tracked, "corrupted-local-edit\n").unwrap();
    fs::write(loc.join("untracked-junk.txt"), "junk\n").unwrap();

    let SyncRunOutcome::Completed { report: r3, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r3.is_success(), "{r3:?}");
    assert_eq!(r3.repos[0].status, RepoSyncStatus::Updated);
    assert_eq!(fs::read_to_string(&tracked).unwrap(), orig);
    assert!(!loc.join("untracked-junk.txt").exists());
}

#[test]
fn hooks_only_on_change_post_hook_snapshot_warm_and_mixed_emaint_no_double_postsync() {
    let fx = SyncFixture::new("hooks-snapshot-mixed");
    let (uri, _, work) = fx.init_bare_git_repo("alpha");
    let loc = fx.path("repos/alpha");
    let repo_hook_log = fx.path("repo-hook.log");
    let global_hook_log = fx.path("global-hook.log");

    // `repo.postsync.d` creates a new md5-cache entry AFTER git sync finishes.
    // Snapshot warming MUST happen after this hook so the snapshot captures `hookgen-1.0`.
    fx.write_script(
        "etc/portage/repo.postsync.d/10-gen-cache",
        &format!(
            "#!/bin/sh\n\
             echo \"$1\" >> '{}'\n\
             mkdir -p \"$3/metadata/md5-cache/app-misc\"\n\
             printf 'EAPI=8\\nSLOT=0\\nKEYWORDS=amd64\\nDESCRIPTION=from-hook\\n_md5_=00000000000000000000000000000000\\n' > \"$3/metadata/md5-cache/app-misc/hookgen-1.0\"\n",
            repo_hook_log.display(),
        ),
        true,
    );
    fx.write_script(
        "etc/portage/postsync.d/10-global",
        &format!(
            "#!/bin/sh\necho global >> '{}'\n",
            global_hook_log.display()
        ),
        true,
    );

    fx.write_repos_conf(
        "alpha.conf",
        &format!(
            "[DEFAULT]\nmain-repo = alpha\n\n\
             [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = yes\nclone-depth = 0\n\
             sync-hooks-only-on-change = yes\n",
            loc.display(),
        ),
    );

    // 1. Initial sync (Updated): both hooks run once, and warmed snapshot includes `hookgen-1.0`.
    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");
    assert_eq!(
        fs::read_to_string(&repo_hook_log).unwrap().lines().count(),
        1
    );
    assert_eq!(
        fs::read_to_string(&global_hook_log)
            .unwrap()
            .lines()
            .count(),
        1
    );

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: fx.root.clone(),
        root: fx.root.clone(),
        repo_overrides: Vec::new(),
        env_overrides: BTreeMap::new(),
    })
    .unwrap();
    let cached = load_repos_cached_summary(&cfg).expect("snapshot should be warmed");
    assert!(
        cached
            .packages
            .iter()
            .any(|p| p.cpv.to_string() == "app-misc/hookgen-1.0"),
        "warmed snapshot must include md5-cache generated by repo.postsync.d: {:?}",
        cached.packages
    );

    // 2. Second sync (UpToDate) with `sync-hooks-only-on-change = yes`: neither hook runs again.
    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&fx.sync_opts(), false, None).unwrap()
    else {
        panic!("expected Completed");
    };
    assert_eq!(r2.repos[0].status, RepoSyncStatus::UpToDate);
    assert_eq!(
        fs::read_to_string(&repo_hook_log).unwrap().lines().count(),
        1
    );
    assert_eq!(
        fs::read_to_string(&global_hook_log)
            .unwrap()
            .lines()
            .count(),
        1
    );

    // 3. Mixed `emaint` (`webrsync`) + native `git` run: `emaint` already executes
    //    global `postsync.d`, so `mortis` must NOT run `postsync.d` a second time.
    let _ = fs::remove_file(&global_hook_log);
    fs::write(work.join("bump.txt"), "v2\n").unwrap();
    run_git_ok(&work, &["add", "bump.txt"]);
    run_git_ok(&work, &["commit", "-m", "bump"]);
    run_git_ok(&work, &["push", "origin", "main"]);

    let mock_bin = fx.path("mock-mixed-bin");
    fx.write_script(
        "mock-mixed-bin/emaint",
        &format!(
            "#!/bin/sh\necho from-emaint >> '{}'\necho 'Sync complete'\nexit 0\n",
            global_hook_log.display(),
        ),
        true,
    );
    fx.write_repos_conf(
        "alpha.conf",
        &format!(
            "[DEFAULT]\nmain-repo = alpha\n\n\
             [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
             volatile = yes\nclone-depth = 0\n\n\
             [web]\nlocation = {}\nsync-type = webrsync\n",
            loc.display(),
            fx.path("repos/web").display(),
        ),
    );
    let SyncRunOutcome::Completed { report: r3, .. } =
        execute_sync(&fx.sync_opts(), false, Some(prepend_path_dir(&mock_bin))).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r3.is_success(), "{r3:?}");
    let global_lines: Vec<String> = fs::read_to_string(&global_hook_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        global_lines,
        vec!["from-emaint".to_owned()],
        "mortis must not run global postsync.d a second time when emaint already ran it"
    );
}

#[test]
fn sync_ctx_propagates_eprefix_and_baseline_reads_prefixed_edb_dep() {
    let fx = SyncFixture::new("eprefix-prop");
    let eprefix = "/opt/gentoo";

    // 1. Child process receives EPREFIX from SyncCtx.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let got_eprefix = rt.block_on(async {
        let ctx = SyncCtx {
            config_root: fx.root.clone(),
            root: fx.root.clone(),
            eprefix: eprefix.to_owned(),
            proxy_envs: Vec::new(),
            procs: Arc::new(ActiveProcessRegistry::new()),
            path_override: None,
            command_timeout: None,
        };
        let args: Vec<OsString> = vec!["-c".into(), "printf '%s' \"$EPREFIX\"".into()];
        let out = ctx
            .run_command("/bin/sh", &args, &[], None, ToolEnv::Hook)
            .await
            .unwrap();
        assert!(out.success);
        out.stdout
    });
    assert_eq!(got_eprefix, eprefix);

    // 2. `capture_pre_sync_baseline` sets `pre_config.eprefix` so overlay cache
    //    stored under `<ROOT>/<EPREFIX>/var/cache/edb/dep` is discovered alongside
    //    a warmed main repository snapshot.
    let main_loc = fx.path("repos/main");
    let main_cache = main_loc.join("metadata/md5-cache/app-misc");
    fs::create_dir_all(&main_cache).unwrap();
    fs::write(
        main_cache.join("base-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=base\n_md5_=00000000000000000000000000000000\n",
    )
    .unwrap();

    let overlay_loc = fx.path("repos/overlay");
    let ebuild_dir = overlay_loc.join("app-misc/prefixed");
    fs::create_dir_all(&ebuild_dir).unwrap();
    let ebuild_body = b"EAPI=8\nSLOT=0\n";
    fs::write(ebuild_dir.join("prefixed-1.0.ebuild"), ebuild_body).unwrap();
    let ebuild_md5 = HashAlgo::Md5.hex_digest(ebuild_body);

    let edb_cache = fx
        .path("opt/gentoo/var/cache/edb/dep")
        .join(overlay_loc.strip_prefix("/").unwrap())
        .join("app-misc");
    fs::create_dir_all(&edb_cache).unwrap();
    fs::write(
        edb_cache.join("prefixed-1.0"),
        format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=overlay-prefixed\n_md5_={ebuild_md5}\n"
        ),
    )
    .unwrap();

    fx.write_repos_conf(
        "overlay.conf",
        &format!(
            "[DEFAULT]\nmain-repo = main\n\n\
             [main]\nlocation = {}\n\n\
             [overlay]\nlocation = {}\n",
            main_loc.display(),
            overlay_loc.display(),
        ),
    );
    let load_opts = LoadOptions {
        config_root: fx.root.clone(),
        root: fx.root.clone(),
        repo_overrides: Vec::new(),
        env_overrides: BTreeMap::new(),
    };
    let configured = PortageConfig::load(&load_opts).unwrap().repos;
    let main_repo = configured.iter().find(|r| r.name == "main").unwrap();
    warm_repo_snapshot(&fx.root, main_repo).unwrap();

    // Without EPREFIX, the prefixed overlay edb/dep cache is missed.
    let unprefixed = capture_pre_sync_baseline(&load_opts, "", &configured)
        .expect("baseline with warmed main repo should load");
    assert!(
        !unprefixed
            .packages
            .iter()
            .any(|p| p.cpv.to_string() == "app-misc/prefixed-1.0"),
        "without EPREFIX, prefixed edb/dep cache should not be loaded"
    );

    // With EPREFIX propagated, `prefixed-1.0` IS loaded from `<ROOT>/<EPREFIX>/var/cache/edb/dep`.
    let baseline = capture_pre_sync_baseline(&load_opts, eprefix, &configured)
        .expect("prefixed baseline should load");
    assert!(
        baseline
            .packages
            .iter()
            .any(|p| p.cpv.to_string() == "app-misc/prefixed-1.0"),
        "expected overlay package from EPREFIX edb/dep cache: {:?}",
        baseline.packages
    );
}

#[test]
fn par8_mixed_emaint_and_native_sync_runs_global_postsync_after_all_repos_and_serializes_emaint() {
    let fx = SyncFixture::new("par8-mixed-global");
    let (uri, _, work) = fx.init_bare_git_repo("overlay");
    let loc_git = fx.path("repos/overlay");
    let loc_web1 = fx.path("repos/web1");
    let loc_web2 = fx.path("repos/web2");
    let timeline = fx.path("timeline.log");
    let repo_hook_done = fx.path("git-repo-hook.done");
    let emaint_lock = fx.path("emaint-active.lockdir");

    // 1. Slow native `repo.postsync.d` (80 ms) writes `git-repo-hook.done` and logs to `timeline`.
    //    Fast mock `emaint` runs `postsync.d` and checks that BOTH the native git repo's
    //    synced file AND its `repo.postsync.d` marker ALREADY EXIST before `emaint` runs!
    fx.write_script(
        "etc/portage/repo.postsync.d/10-slow-native",
        &format!(
            "#!/bin/sh\n/bin/sleep 0.08\necho done > '{}'\necho \"repo-hook:$1\" >> '{}'\n",
            repo_hook_done.display(),
            timeline.display(),
        ),
        true,
    );
    fx.write_script(
        "etc/portage/postsync.d/10-global",
        &format!(
            "#!/bin/sh\necho 'mortis-global' >> '{}'\n",
            timeline.display()
        ),
        true,
    );

    let mock_bin = fx.path("mock-bin");
    fx.write_script(
        "mock-bin/emaint",
        &format!(
            "#!/bin/sh\n\
             if ! mkdir '{ld}' 2>/dev/null; then\n\
               echo 'EMAINT_CONCURRENT_OVERLAP' >&2\n\
               exit 99\n\
             fi\n\
             /bin/sleep 0.04\n\
             if [ -f '{git_file}' ] && [ -f '{hook_done}' ]; then\n\
               echo \"emaint-global:$3:native-ready\" >> '{tl}'\n\
             else\n\
               echo \"emaint-global:$3:PREMATURE\" >> '{tl}'\n\
             fi\n\
             rmdir '{ld}'\n\
             echo 'Sync complete'\n",
            ld = emaint_lock.display(),
            git_file = loc_git.join("profiles/repo_name").display(),
            hook_done = repo_hook_done.display(),
            tl = timeline.display(),
        ),
        true,
    );

    // Put `web1` and `web2` BEFORE `overlay` in repos.conf and use `-j 4` to prove
    // scheduling finishes native `overlay` BEFORE spawning serialized `emaint` repos.
    fx.write_repos_conf(
        "mixed.conf",
        &format!(
            "[DEFAULT]\nmain-repo = web1\n\n\
             [web1]\nlocation = {}\nsync-type = webrsync\n\n\
             [web2]\nlocation = {}\nsync-type = webrsync\n\n\
             [overlay]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n",
            loc_web1.display(),
            loc_web2.display(),
            loc_git.display(),
        ),
    );
    let mut opts = fx.sync_opts();
    opts.jobs = 4;
    let SyncRunOutcome::Completed { report: r1, .. } =
        execute_sync(&opts, false, Some(prepend_path_dir(&mock_bin))).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r1.is_success(), "{r1:?}");
    let repo_order: Vec<&str> = r1.repos.iter().map(|r| r.repo.as_str()).collect();
    assert_eq!(repo_order, vec!["web1", "overlay", "web2"]);
    let events: Vec<String> = fs::read_to_string(&timeline)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        events,
        vec![
            "repo-hook:overlay".to_owned(),
            "emaint-global:web1:native-ready".to_owned(),
            "emaint-global:web2:native-ready".to_owned(),
        ],
        "native repo + repo.postsync.d must finish before emaint runs global postsync.d"
    );

    // 2. When `emaint` skips global hooks (`sync-hooks-only-on-change = yes` + UpToDate)
    //    or fails while native `overlay` updates, mortis MUST run global `postsync.d` once
    //    after all repos finish.
    let _ = fs::remove_file(&timeline);
    fx.commit_and_push(&work, "updated.txt", "v2\n", "v2");
    fx.write_script(
        "mock-bin/emaint",
        "#!/bin/sh\necho 'Already up to date.'\nexit 0\n",
        true,
    );
    fx.write_repos_conf(
        "mixed.conf",
        &format!(
            "[DEFAULT]\nmain-repo = web1\n\n\
             [web1]\nlocation = {}\nsync-type = webrsync\nsync-hooks-only-on-change = yes\n\n\
             [overlay]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n",
            loc_web1.display(),
            loc_git.display(),
        ),
    );
    let SyncRunOutcome::Completed { report: r2, .. } =
        execute_sync(&opts, false, Some(prepend_path_dir(&mock_bin))).unwrap()
    else {
        panic!("expected Completed");
    };
    assert!(r2.is_success(), "{r2:?}");
    let events2: Vec<String> = fs::read_to_string(&timeline)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        events2,
        vec!["repo-hook:overlay".to_owned(), "mortis-global".to_owned()],
        "global postsync.d must run when emaint skipped hooks on unchanged repo"
    );
}
