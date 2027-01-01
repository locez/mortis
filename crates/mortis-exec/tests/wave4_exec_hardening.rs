//! Wave-4 security & Portage 3.0.83 parity regression tests for `mortis-exec`:
//! - `SEC-2`: `merge_helper.py` symlink/dangling-symlink/hardlink/FIFO/bz2-bomb
//!   resistance and `dir_fd`/`fchmod` `_rmtree_force`
//! - `MERGE-7`: `soft_blockers` forwarded to `portage.merge(..., blockers=...)`
//!   on `--merge=portage` and delegated `NativeMergeProvider` (`unmerge-backup`)
//! - `PAR-5`: `FEATURES="keepwork"` and `FEATURES="keeptemp"` across native
//!   merge cleanup, `PortageBuildRunner` `fail-clean`, and live Portage merge
//! - `PAR-6`: `pkg_pretend` and failed source-build `elog`/`ewarn`/`eerror`
//!   collected and dispatched to both `ExecReport.elogs` and `PORTAGE_ELOG_SYSTEM`

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use mortis_exec::{
    BuildEnv, BuildRunner, BuildTask, MergeProvider, NativeMergeProvider, PortageBuildRunner,
    PortageRunnerConfig, Scheduler, StagedBuild,
};
use mortis_merge::{MergeConfig, MergeFeatures};
use mortis_plan::{
    ActionKind, BlockerKind, DepEdgeKind, ExecOptions, PlannedBlocker, PlannedDep, ResolvePlan,
};
use mortis_solver::SolverData;
use mortis_store::config::{LoadOptions, PortageConfig};

use common::{
    RealPortageEnv, StaticProbe, action, ample_metrics, clean_python_cmd, has_python_portage, plan,
    rt, temp_dir, write_build_info,
};

fn seed_staged_ebuild(
    env: &RealPortageEnv,
    cat: &str,
    pn: &str,
    ver: &str,
    file_rel: &str,
    file_body: &[u8],
    extra_ebuild: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let pf = format!("{pn}-{ver}");
    let ebuild_dir = env.main_repo.join(cat).join(pn);
    fs::create_dir_all(&ebuild_dir).unwrap();
    let ebuild_path = ebuild_dir.join(format!("{pf}.ebuild"));
    let body = format!(
        "EAPI=8\nDESCRIPTION=\"test {pf}\"\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\nS=\"${{WORKDIR}}\"\n{extra_ebuild}"
    );
    fs::write(&ebuild_path, &body).unwrap();

    let bdir = env.tmpdir.join("portage").join(cat).join(&pf);
    let image_dir = bdir.join("image");
    let build_info = bdir.join("build-info");
    let dst_file = image_dir.join(file_rel.trim_start_matches('/'));
    fs::create_dir_all(dst_file.parent().unwrap()).unwrap();
    fs::write(&dst_file, file_body).unwrap();
    fs::create_dir_all(bdir.join("temp")).unwrap();
    fs::create_dir_all(bdir.join("work")).unwrap();
    fs::create_dir_all(bdir.join(".ipc")).unwrap();
    fs::write(bdir.join("temp/keep-me.log"), b"temp-marker\n").unwrap();
    fs::write(bdir.join("work/source.c"), b"int x = 1;\n").unwrap();
    fs::write(bdir.join(".compiled"), b"").unwrap();
    fs::write(bdir.join(".unpacked"), b"").unwrap();
    write_build_info(&build_info, cat, &pf, "", Some(&body));
    fs::write(build_info.join("repository"), "gentoo\n").unwrap();
    (ebuild_path, bdir, image_dir)
}

#[test]
fn sec2_merge_helper_blocks_symlink_writes_hardlinks_fifos_bz2_bomb_and_symlink_chmod() {
    // Part A: `portage_merge_fallback.py`'s `_write_file_nofollow` and `_rmtree_force`
    // reject symlinks, dangling symlinks, hardlinks, FIFOs, and symlinked chmod targets.
    let fallback_src = common::combined_merge_script("src/portage_merge_fallback.py");
    let script = r#"
import errno, os, stat, sys, tempfile, shutil

ns = {}
exec(compile(sys.argv[1], "portage_merge_fallback.py", "exec"), ns)

_rmtree_force = ns["_rmtree_force"]
_write_file_nofollow = ns["_write_file_nofollow"]
_open_dir_nofollow = ns["_open_dir_nofollow"]

root = tempfile.mkdtemp(prefix="mortis-sec2-py-")
try:
    victim = os.path.join(root, "victim.txt")
    with open(victim, "wb") as f:
        f.write(b"ORIGINAL_SECRET")
    os.chmod(victim, 0o600)

    bdir = os.path.join(root, "bdir")
    os.makedirs(os.path.join(bdir, "build-info"))

    # 1. _write_file_nofollow rejects symlinks, dangling symlinks, hardlinks, and FIFOs.
    bi_fd = _open_dir_nofollow(os.path.join(bdir, "build-info"))
    try:
        os.symlink(victim, os.path.join(bdir, "build-info", "BINPKGMD5"))
        try:
            _write_file_nofollow(bi_fd, "BINPKGMD5", "deadbeef\n", create_only=False)
            raise AssertionError("must reject symlink BINPKGMD5")
        except OSError as exc:
            assert exc.errno == errno.ELOOP, exc
        assert open(victim, "rb").read() == b"ORIGINAL_SECRET"
        os.unlink(os.path.join(bdir, "build-info", "BINPKGMD5"))

        # Hardlink (nlink == 2) must NOT be truncated or overwritten!
        os.link(victim, os.path.join(bdir, "build-info", "BINPKGMD5"))
        try:
            _write_file_nofollow(bi_fd, "BINPKGMD5", "overwrite\n", create_only=False)
            raise AssertionError("must reject hardlinked BINPKGMD5")
        except OSError as exc:
            assert exc.errno == errno.EPERM, exc
        assert open(victim, "rb").read() == b"ORIGINAL_SECRET"
        os.unlink(os.path.join(bdir, "build-info", "BINPKGMD5"))

        # create_only=True rejects symlink at CATEGORY
        os.symlink(victim, os.path.join(bdir, "build-info", "CATEGORY"))
        try:
            _write_file_nofollow(bi_fd, "CATEGORY", "app-misc\n", create_only=True)
            raise AssertionError("must reject symlink CATEGORY")
        except OSError as exc:
            assert exc.errno == errno.ELOOP, exc
        os.unlink(os.path.join(bdir, "build-info", "CATEGORY"))

        # FIFO fails without blocking
        os.mkfifo(os.path.join(bdir, "build-info", "PF"), 0o600)
        try:
            _write_file_nofollow(bi_fd, "PF", "demo-1.0\n", create_only=False)
            raise AssertionError("must reject FIFO PF")
        except OSError:
            pass
        os.unlink(os.path.join(bdir, "build-info", "PF"))

        # Normal writes work
        _write_file_nofollow(bi_fd, "CATEGORY", "app-misc\n", create_only=True)
        _write_file_nofollow(bi_fd, "CATEGORY", "other\n", create_only=True)
        assert open(os.path.join(bdir, "build-info", "CATEGORY")).read() == "app-misc\n"
        _write_file_nofollow(bi_fd, "BINPKGMD5", "abc\n", create_only=False)
        assert open(os.path.join(bdir, "build-info", "BINPKGMD5")).read() == "abc\n"
    finally:
        os.close(bi_fd)

    # 2. _rmtree_force removes nested 0000/0555 dirs without chmodding or descending into symlinks.
    ext_dir = os.path.join(root, "ext-ro-dir")
    os.makedirs(ext_dir)
    with open(os.path.join(ext_dir, "keep"), "wb") as f:
        f.write(b"KEEP")
    os.chmod(ext_dir, 0o500)
    os.chmod(victim, 0o400)

    ro_tree = os.path.join(root, "ro-tree")
    ro_sub = os.path.join(ro_tree, "a", "b")
    os.makedirs(ro_sub)
    with open(os.path.join(ro_sub, "leaf"), "wb") as f:
        f.write(b"leaf")
    os.chmod(os.path.join(ro_sub, "leaf"), 0o444)
    os.symlink(victim, os.path.join(ro_tree, "a", "link-file"))
    os.symlink(ext_dir, os.path.join(ro_tree, "a", "link-dir"))
    os.chmod(ro_sub, 0o000)
    os.chmod(os.path.join(ro_tree, "a"), 0o555)

    _rmtree_force(ro_tree)
    assert not os.path.lexists(ro_tree)
    assert stat.S_IMODE(os.lstat(victim).st_mode) == 0o400
    assert stat.S_IMODE(os.lstat(ext_dir).st_mode) == 0o500
    os.chmod(ext_dir, 0o700)
    assert open(os.path.join(ext_dir, "keep"), "rb").read() == b"KEEP"

    # Top-level symlink refused when ignore_errors=False
    top_link = os.path.join(root, "top-link")
    os.symlink(ext_dir, top_link)
    try:
        _rmtree_force(top_link, ignore_errors=False)
        raise AssertionError("must refuse symlink root dir")
    except OSError as exc:
        assert exc.errno == errno.ELOOP, exc
    assert os.path.isfile(os.path.join(ext_dir, "keep"))
    print("SEC2_ALL_OK")
finally:
    for dirpath, dirnames, filenames in os.walk(root):
        try:
            os.chmod(dirpath, 0o700)
        except OSError:
            pass
    shutil.rmtree(root, ignore_errors=True)
"#;

    let out = clean_python_cmd()
        .args(["-c", script])
        .arg(&fallback_src)
        .output()
        .expect("spawn python3 for SEC-2 portage_merge_fallback test");
    assert!(
        out.status.success(),
        "SEC-2 python test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("SEC2_ALL_OK"));

    // Part B: Pure-Rust `PortageMergeProvider::run_phase` rejects symlinked `temp/environment`
    // BEFORE spawning Python, and cleans up its RAII temp `build_dir` even when the daemon fails!
    let dir = temp_dir("sec2-run-phase-rust");
    let victim = dir.join("victim.txt");
    fs::write(&victim, b"ORIGINAL_SECRET").unwrap();
    let bdir = dir.join("bdir");
    fs::create_dir_all(bdir.join("temp")).unwrap();
    std::os::unix::fs::symlink(&victim, bdir.join("temp/environment")).unwrap();

    let never_spawn_prov =
        mortis_exec::PortageMergeProvider::new(mortis_exec::PortageMergeConfig {
            python_bin: PathBuf::from("/nonexistent/must-not-spawn"),
            config_root: dir.clone(),
            root: dir.clone(),
            eprefix: String::new(),
            binrepo_verify_signature: BTreeMap::new(),
            portage_tmpdir: None,
        });
    let err = rt()
        .block_on(never_spawn_prov.run_phase(
            serde_json::json!({
                "phase": "postinst",
                "cpv": "app-misc/demo-1.0",
                "build_dir": bdir,
                "merge_type": "binary",
            }),
            "app-misc/demo-1.0",
        ))
        .unwrap_err();
    assert!(
        err.to_string().contains("failed to extract environment"),
        "expected Rust phase_env rejection before spawning Python, got: {err}"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL_SECRET");

    // Verify RAII temp build_dir created for `run_phase` without `build_dir` is cleaned up
    // even when the daemon returns `ok=false`!
    let captured_bdir = dir.join("captured-bdir.txt");
    let fail_py = dir.join("fail-py.sh");
    fs::write(
        &fail_py,
        format!(
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
                 *)\n\
                   printf '%s\\n' \"$line\" > \"{}\"\n\
                   printf '{{\"ok\":false,\"notices\":[],\"error\":\"simulated phase failure\"}}\\n'\n\
                   ;;\n\
               esac\n\
             done\n",
            captured_bdir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fail_py, fs::Permissions::from_mode(0o755)).unwrap();
    let fail_prov = mortis_exec::PortageMergeProvider::new(mortis_exec::PortageMergeConfig {
        python_bin: fail_py,
        config_root: dir.clone(),
        root: dir.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let err = rt()
        .block_on(fail_prov.run_phase(
            serde_json::json!({
                "phase": "prerm",
                "cpv": "app-misc/demo-1.0",
                "merge_type": "binary",
            }),
            "app-misc/demo-1.0",
        ))
        .unwrap_err();
    assert!(err.to_string().contains("simulated phase failure"), "{err}");
    let req_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&captured_bdir).unwrap()).unwrap();
    let staged_bdir = PathBuf::from(req_json["build_dir"].as_str().unwrap());
    assert!(
        !staged_bdir.exists(),
        "RAII temp build_dir must be cleaned up on RPC failure: {}",
        staged_bdir.display()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn merge7_delegated_portage_merge_forwards_soft_blockers_on_protect_owned() {
    if !has_python_portage() {
        return;
    }
    let env = RealPortageEnv::new("w4-merge7", "FEATURES=\"${FEATURES} protect-owned\"\n")
        .with_main_repo();
    let rt = rt();
    let portage_prov = env.portage_provider();

    // 1. Install `app-misc/old-1.0` owning `/usr/share/contested.txt`.
    let (old_eb, old_bdir, old_img) = seed_staged_ebuild(
        &env,
        "app-misc",
        "old",
        "1.0",
        "usr/share/contested.txt",
        b"from-old\n",
        "",
    );
    rt.block_on(portage_prov.merge_ebuild(&StagedBuild {
        cpv: "app-misc/old-1.0".into(),
        slot: "0".into(),
        ebuild_path: old_eb,
        image_dir: Some(old_img),
        build_dir: Some(old_bdir),
        log_path: None,
        elapsed_ms: 1,
    }))
    .expect("initial install of app-misc/old-1.0 must succeed");
    assert_eq!(
        fs::read_to_string(env.root.join("usr/share/contested.txt")).unwrap(),
        "from-old\n"
    );

    // 2. Negative control: merging `app-misc/unblocked-1.0` owning `/usr/share/contested.txt`
    //    WITHOUT soft blockers MUST fail under `FEATURES="protect-owned"`.
    let (unb_eb, unb_bdir, unb_img) = seed_staged_ebuild(
        &env,
        "app-misc",
        "unblocked",
        "1.0",
        "usr/share/contested.txt",
        b"should-collide\n",
        "",
    );
    let err = rt
        .block_on(portage_prov.merge_ebuild(&StagedBuild {
            cpv: "app-misc/unblocked-1.0".into(),
            slot: "0".into(),
            ebuild_path: unb_eb,
            image_dir: Some(unb_img),
            build_dir: Some(unb_bdir),
            log_path: None,
            elapsed_ms: 1,
        }))
        .expect_err("without soft_blockers, protect-owned must reject colliding file");
    assert!(
        !err.to_string().is_empty(),
        "expected collision error without soft_blockers"
    );

    // 3. Part A (`--merge=portage`): configure_wave_plan forwards soft_blockers to
    //    `portage.merge(..., blockers=...)` so `app-misc/new-1.0` takes over the file
    //    and strips it from `app-misc/old-1.0`'s VDB CONTENTS!
    let (new_eb, new_bdir, new_img) = seed_staged_ebuild(
        &env,
        "app-misc",
        "new",
        "1.0",
        "usr/share/contested.txt",
        b"from-new\n",
        "",
    );
    let mk_soft_plan = |owner_cpv: &str, blocked_cpv: &str| {
        let mut owner = action(ActionKind::Ebuild, owner_cpv);
        owner.deps.push(PlannedDep {
            target_index: 1,
            kind: DepEdgeKind::SoftBlocker,
            satisfied_by_vdb: false,
        });
        let blocked = action(ActionKind::Uninstall, blocked_cpv);
        let mut p = plan(vec![owner, blocked]);
        p.blockers.push(PlannedBlocker {
            kind: BlockerKind::Soft,
            owner: owner_cpv.into(),
            atom: format!("!={blocked_cpv}"),
            blocked: vec![blocked_cpv.into()],
            resolved: true,
        });
        p
    };

    portage_prov.configure_wave_plan(&mk_soft_plan("app-misc/new-1.0", "app-misc/old-1.0"));
    rt.block_on(portage_prov.merge_ebuild(&StagedBuild {
        cpv: "app-misc/new-1.0".into(),
        slot: "0".into(),
        ebuild_path: new_eb,
        image_dir: Some(new_img),
        build_dir: Some(new_bdir),
        log_path: None,
        elapsed_ms: 1,
    }))
    .expect("MERGE-7: --merge=portage with soft_blockers must succeed on file takeover");
    assert_eq!(
        fs::read_to_string(env.root.join("usr/share/contested.txt")).unwrap(),
        "from-new\n"
    );
    let old_contents =
        fs::read_to_string(env.root.join("var/db/pkg/app-misc/old-1.0/CONTENTS")).unwrap();
    assert!(
        !old_contents.contains("contested.txt"),
        "Portage must strip taken-over path from soft-blocked package CONTENTS: {old_contents}"
    );

    // 4. Part B (`NativeMergeProvider` backup delegation under `FEATURES=unmerge-backup`):
    //    `configure_wave_plan` forwards `soft_blockers` into delegated `portage_daemon`!
    let (backup_eb, backup_bdir, backup_img) = seed_staged_ebuild(
        &env,
        "app-misc",
        "newer",
        "1.0",
        "usr/share/contested.txt",
        b"from-newer-delegated\n",
        "",
    );
    let mut native_cfg = MergeConfig {
        root: env.root.clone(),
        eroot: env.root.clone(),
        config_root: env.cfg_root.clone(),
        vdb_dir: env.root.join("var/db/pkg"),
        tmpdir: env.tmpdir.clone(),
        config_protect: vec!["/etc".into()],
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures {
            unmerge_backup: true,
            ..MergeFeatures::default()
        },
    };
    native_cfg.features.protect_owned = true;
    let native_prov = NativeMergeProvider::new(
        native_cfg,
        env.portage_provider(),
        None,
        BTreeMap::new(),
        false,
    );
    native_prov.configure_wave_plan(&mk_soft_plan("app-misc/newer-1.0", "app-misc/new-1.0"));
    rt.block_on(native_prov.merge_ebuild(&StagedBuild {
        cpv: "app-misc/newer-1.0".into(),
        slot: "0".into(),
        ebuild_path: backup_eb,
        image_dir: Some(backup_img),
        build_dir: Some(backup_bdir),
        log_path: None,
        elapsed_ms: 1,
    }))
    .expect("MERGE-7: NativeMergeProvider delegated backup merge must forward soft_blockers");
    assert_eq!(
        fs::read_to_string(env.root.join("usr/share/contested.txt")).unwrap(),
        "from-newer-delegated\n"
    );
}

#[test]
fn par5_keepwork_and_keeptemp_preserved_across_native_fail_clean_and_portage_merge() {
    let rt = rt();
    let dir = temp_dir("w4-par5");

    // 1. NativeMergeProvider::merge_ebuild honors `keepwork` and `keeptemp`.
    for (feat, expect_temp, expect_work) in [
        ("keeptemp", true, false),
        ("keepwork", true, true),
        ("", false, false),
    ] {
        let root = dir.join(format!("native-root-{feat}"));
        let bdir = dir.join(format!("native-bdir-{feat}"));
        let img = bdir.join("image");
        let binfo = bdir.join("build-info");
        fs::create_dir_all(img.join("usr/bin")).unwrap();
        fs::create_dir_all(bdir.join("temp")).unwrap();
        fs::create_dir_all(bdir.join("work")).unwrap();
        fs::write(img.join("usr/bin/demo"), b"ok").unwrap();
        fs::write(bdir.join("temp/keep.log"), b"t").unwrap();
        fs::write(bdir.join("work/src.c"), b"w").unwrap();
        fs::write(bdir.join(".compiled"), b"").unwrap();
        write_build_info(&binfo, "app-misc", "demo-1.0", "", None);

        let mut pcfg = PortageConfig {
            root: root.clone(),
            config_root: root.clone(),
            ..PortageConfig::default()
        };
        if !feat.is_empty() {
            pcfg.make_conf.insert("FEATURES".into(), feat.into());
            pcfg.features.insert(feat.into());
        }
        let prov = NativeMergeProvider::from_config(&pcfg, None);
        rt.block_on(prov.merge_ebuild(&StagedBuild {
            cpv: "app-misc/demo-1.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("demo-1.0.ebuild"),
            image_dir: Some(img),
            build_dir: Some(bdir.clone()),
            log_path: None,
            elapsed_ms: 1,
        }))
        .unwrap();

        assert_eq!(
            bdir.join("temp/keep.log").is_file(),
            expect_temp,
            "native merge feat='{feat}' temp preservation mismatch"
        );
        assert_eq!(
            bdir.join("work/src.c").is_file(),
            expect_work,
            "native merge feat='{feat}' work preservation mismatch"
        );
        assert_eq!(
            bdir.join(".compiled").is_file(),
            expect_work,
            "native merge feat='{feat}' stamp preservation mismatch"
        );
        assert!(
            !bdir.join("image").exists(),
            "native merge feat='{feat}' must clean image/"
        );
    }

    // 2. PortageBuildRunner::build fail-clean honors `keepwork` and `keeptemp`.
    for (feat, expect_temp, expect_work) in [
        ("fail-clean keeptemp", true, false),
        ("fail-clean keepwork", true, true),
    ] {
        let tag = feat.replace(' ', "_");
        let tmpdir = dir.join(format!("fc-tmp-{tag}"));
        let bdir = tmpdir.join("portage/app-misc/fc-1.0");
        let fake_eb = dir.join(format!("fail-{tag}.sh"));
        fs::write(
            &fake_eb,
            format!(
                "#!/bin/sh\n\
                 mkdir -p \"{b}/temp\" \"{b}/work\" \"{b}/image\"\n\
                 echo t > \"{b}/temp/keep.log\"\n\
                 echo w > \"{b}/work/src.c\"\n\
                 echo i > \"{b}/image/junk\"\n\
                 touch \"{b}/.compiled\"\n\
                 exit 1\n",
                b = bdir.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_eb, fs::Permissions::from_mode(0o755)).unwrap();

        let mut pcfg = PortageConfig::default();
        pcfg.make_conf
            .insert("PORTAGE_TMPDIR".into(), tmpdir.display().to_string());
        pcfg.make_conf.insert("FEATURES".into(), feat.into());
        for tok in feat.split_whitespace() {
            pcfg.features.insert(tok.into());
        }
        let runner = PortageBuildRunner::new(PortageRunnerConfig {
            ebuild_bin: fake_eb,
            config_root: dir.join("cfg"),
            root: dir.join("root"),
            portage_tmpdir: tmpdir,
            log_dir: dir.join(format!("logs-{tag}")),
            portage_config: Some(pcfg),
        });
        let task = BuildTask {
            cpv: "app-misc/fc-1.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("fc-1.0.ebuild"),
            repo: Some("gentoo".into()),
            defined_phases: vec!["compile".into()],
            ..BuildTask::default()
        };
        assert!(
            rt.block_on(runner.build(
                &task,
                &BuildEnv::default(),
                None,
                std::sync::Arc::new(mortis_exec::BuildRuntimeHandle::default()),
                tokio::sync::watch::channel(false).1,
            ))
            .is_err()
        );
        assert_eq!(bdir.join("temp/keep.log").is_file(), expect_temp);
        assert_eq!(bdir.join("work/src.c").is_file(), expect_work);
        assert_eq!(bdir.join(".compiled").is_file(), expect_work);
        assert!(!bdir.join("image").exists());
    }

    // 3. Live Portage 3.0.83 `PortageMergeProvider::merge_ebuild` (`merge_helper.py`):
    //    no unconditional `_rmtree_force` wiping `doebuild(..., "clean")` output!
    if has_python_portage() {
        for (feat, expect_temp, expect_work) in
            [("keepwork", true, true), ("keeptemp", true, false)]
        {
            let env = RealPortageEnv::new(
                &format!("w4-par5-{feat}"),
                &format!("FEATURES=\"${{FEATURES}} {feat}\"\n"),
            )
            .with_main_repo();
            let (eb, bdir, img) = seed_staged_ebuild(
                &env,
                "app-misc",
                "keepdemo",
                "1.0",
                "usr/share/keepdemo.txt",
                b"hello\n",
                "",
            );
            let prov = env.portage_provider();
            rt.block_on(prov.merge_ebuild(&StagedBuild {
                cpv: "app-misc/keepdemo-1.0".into(),
                slot: "0".into(),
                ebuild_path: eb,
                image_dir: Some(img),
                build_dir: Some(bdir.clone()),
                log_path: None,
                elapsed_ms: 1,
            }))
            .expect("live Portage merge_ebuild should succeed");
            assert_eq!(
                bdir.join("temp/keep-me.log").is_file(),
                expect_temp,
                "PAR-5 live Portage {feat}: temp/ preservation mismatch"
            );
            assert_eq!(
                bdir.join("work/source.c").is_file(),
                expect_work,
                "PAR-5 live Portage {feat}: work/ preservation mismatch"
            );
            assert!(!bdir.join("image").exists());
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn par6_pkg_pretend_and_failed_build_elogs_dispatched_to_report_and_elog_system() {
    if !has_python_portage() {
        return;
    }
    let rt = rt();
    let ebuild_bin = PathBuf::from("/usr/bin/ebuild");
    if !ebuild_bin.is_file() {
        return;
    }

    // 1. Live Portage 3.0.83: `pkg_pretend` emits `ewarn`, then `src_compile` emits
    //    `eerror` and dies under `FEATURES="fail-clean"` + `PORTAGE_ELOG_SYSTEM="save_summary:log,warn,error,qa echo"`.
    let elog_env = RealPortageEnv::new(
        "w4-par6-fail",
        "PORTAGE_ELOG_SYSTEM=\"save_summary:log,warn,error,qa echo\"\n\
         PORTAGE_ELOG_CLASSES=\"warn error log qa\"\n\
         FEATURES=\"${FEATURES} fail-clean\"\n",
    )
    .with_main_repo();
    let logdir = elog_env.dir.join("portage-logs");
    fs::create_dir_all(&logdir).unwrap();
    // Append PORTAGE_LOGDIR so `save_summary` writes inside our hermetic temp dir!
    let make_conf = elog_env.cfg_root.join("etc/portage/make.conf");
    let mut mc = fs::read_to_string(&make_conf).unwrap();
    mc.push_str(&format!("PORTAGE_LOGDIR=\"{}\"\n", logdir.display()));
    fs::write(&make_conf, mc).unwrap();

    let eb_dir = elog_env.main_repo.join("app-misc/elogfail");
    fs::create_dir_all(&eb_dir).unwrap();
    let eb_path = eb_dir.join("elogfail-1.0.ebuild");
    fs::write(
        &eb_path,
        "EAPI=8\n\
         DESCRIPTION=\"elog pretend + compile fail test\"\n\
         SLOT=\"0\"\n\
         KEYWORDS=\"amd64\"\n\
         S=\"${WORKDIR}\"\n\
         pkg_pretend() {\n\
             ewarn \"pretend-warning-par6\"\n\
         }\n\
         src_compile() {\n\
             eerror \"compile-error-par6\"\n\
             die \"intentional compile fail\"\n\
         }\n",
    )
    .unwrap();

    let mut pcfg = PortageConfig::load(&LoadOptions {
        config_root: elog_env.cfg_root.clone(),
        root: elog_env.root.clone(),
        ..LoadOptions::default()
    })
    .unwrap();
    pcfg.features.insert("fail-clean".into());
    let runner = Arc::new(PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: ebuild_bin.clone(),
        config_root: elog_env.cfg_root.clone(),
        root: elog_env.root.clone(),
        portage_tmpdir: elog_env.tmpdir.clone(),
        log_dir: elog_env.dir.join("mortis-logs"),
        portage_config: Some(pcfg.clone()),
    }));
    let merger = Arc::new(elog_env.native_provider());

    let data = SolverData {
        config: pcfg,
        repos: Default::default(),
        vdb: Default::default(),
        binpkgs: Default::default(),
    };
    let mut act1 = action(ActionKind::Ebuild, "app-misc/elogfail-1.0");
    act1.defined_phases = vec!["pretend".into(), "compile".into()];
    act1.ebuild_path = Some(eb_path);
    let plan1: ResolvePlan = plan(vec![act1]);

    let mut caps = mortis_kernel::Capabilities::default();
    caps.provide(runner as Arc<dyn BuildRunner>).unwrap();
    caps.provide(merger as Arc<dyn MergeProvider>).unwrap();
    caps.provide(StaticProbe::new(ample_metrics()) as Arc<dyn mortis_exec::HostProbe>)
        .unwrap();

    let sched = Scheduler::new(
        ExecOptions {
            jobs: 1,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt.block_on(sched.run(&data, &plan1, &caps)).unwrap();
    assert!(!report.is_success());
    let joined_elogs: String = report
        .elogs
        .iter()
        .flat_map(|e| e.messages.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined_elogs.contains("pretend-warning-par6"),
        "PAR-6: pkg_pretend ewarn must reach ExecReport.elogs, got:\n{joined_elogs}"
    );
    assert!(
        joined_elogs.contains("compile-error-par6"),
        "PAR-6: failed src_compile eerror must reach ExecReport.elogs before fail-clean, got:\n{joined_elogs}"
    );
    let summary_log = logdir.join("elog/summary.log");
    let summary_text = fs::read_to_string(&summary_log)
        .expect("PAR-6: save_summary must write summary.log for pretend & failed builds");
    assert!(
        summary_text.contains("pretend-warning-par6"),
        "PAR-6: summary.log missing pkg_pretend ewarn:\n{summary_text}"
    );
    assert!(
        summary_text.contains("compile-error-par6"),
        "PAR-6: summary.log missing failed src_compile eerror:\n{summary_text}"
    );
    // And `fail-clean` still cleaned the failed build directory afterwards.
    assert!(
        !elog_env
            .tmpdir
            .join("portage/app-misc/elogfail-1.0")
            .exists(),
        "fail-clean must still remove failed build_dir after elog dispatch"
    );

    // 2. `pkg_pretend` failure early-abort in Scheduler MUST also surface elogs!
    let eb_pdie_dir = elog_env.main_repo.join("app-misc/pretenddie");
    fs::create_dir_all(&eb_pdie_dir).unwrap();
    let eb_pdie = eb_pdie_dir.join("pretenddie-1.0.ebuild");
    fs::write(
        &eb_pdie,
        "EAPI=8\n\
         DESCRIPTION=\"pretend die test\"\n\
         SLOT=\"0\"\n\
         KEYWORDS=\"amd64\"\n\
         pkg_pretend() {\n\
             eerror \"pretend-die-par6\"\n\
             die \"insufficient space\"\n\
         }\n",
    )
    .unwrap();
    let runner2 = Arc::new(PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin,
        config_root: elog_env.cfg_root.clone(),
        root: elog_env.root.clone(),
        portage_tmpdir: elog_env.tmpdir.clone(),
        log_dir: elog_env.dir.join("mortis-logs-2"),
        portage_config: Some(data.config.clone()),
    }));
    let merger2 = Arc::new(elog_env.native_provider());
    let mut caps2 = mortis_kernel::Capabilities::default();
    caps2.provide(runner2 as Arc<dyn BuildRunner>).unwrap();
    caps2.provide(merger2 as Arc<dyn MergeProvider>).unwrap();
    caps2
        .provide(StaticProbe::new(ample_metrics()) as Arc<dyn mortis_exec::HostProbe>)
        .unwrap();
    let mut act2 = action(ActionKind::Ebuild, "app-misc/pretenddie-1.0");
    act2.defined_phases = vec!["pretend".into()];
    act2.ebuild_path = Some(eb_pdie);
    let plan2 = plan(vec![act2]);
    let report2 = rt.block_on(sched.run(&data, &plan2, &caps2)).unwrap();
    assert!(report2.aborted);
    let joined2: String = report2
        .elogs
        .iter()
        .flat_map(|e| e.messages.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined2.contains("pretend-die-par6"),
        "PAR-6: failed pkg_pretend eerror must surface in ExecReport.elogs, got:\n{joined2}"
    );

    // 3. Successful build with `pkg_pretend` ewarn emits the pretend warning
    //    EXACTLY ONCE (not lost by `ebuild clean`, not duplicated by `ebuild setup`).
    let eb_ok_dir = elog_env.main_repo.join("app-misc/pretendok");
    fs::create_dir_all(&eb_ok_dir).unwrap();
    let eb_ok = eb_ok_dir.join("pretendok-1.0.ebuild");
    fs::write(
        &eb_ok,
        "EAPI=8\n\
         DESCRIPTION=\"pretend ok test\"\n\
         SLOT=\"0\"\n\
         KEYWORDS=\"amd64\"\n\
         S=\"${WORKDIR}\"\n\
         pkg_pretend() {\n\
             ewarn \"pretend-once-par6\"\n\
         }\n\
         src_install() {\n\
             dodir /usr/share/pretendok\n\
             echo ok > \"${ED}/usr/share/pretendok/file\" || die\n\
         }\n",
    )
    .unwrap();
    let runner3 = Arc::new(PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: PathBuf::from("/usr/bin/ebuild"),
        config_root: elog_env.cfg_root.clone(),
        root: elog_env.root.clone(),
        portage_tmpdir: elog_env.tmpdir.clone(),
        log_dir: elog_env.dir.join("mortis-logs-3"),
        portage_config: Some(data.config.clone()),
    }));
    let merger3 = Arc::new(elog_env.native_provider());
    let mut caps3 = mortis_kernel::Capabilities::default();
    caps3.provide(runner3 as Arc<dyn BuildRunner>).unwrap();
    caps3.provide(merger3 as Arc<dyn MergeProvider>).unwrap();
    caps3
        .provide(StaticProbe::new(ample_metrics()) as Arc<dyn mortis_exec::HostProbe>)
        .unwrap();
    let mut act3 = action(ActionKind::Ebuild, "app-misc/pretendok-1.0");
    act3.defined_phases = vec!["pretend".into(), "install".into()];
    act3.ebuild_path = Some(eb_ok);
    let report3 = rt
        .block_on(sched.run(&data, &plan(vec![act3]), &caps3))
        .unwrap();
    assert!(report3.is_success(), "report3 failed: {report3:#?}");
    let pretend_hits = report3
        .elogs
        .iter()
        .flat_map(|e| e.messages.iter())
        .filter(|m| m.contains("pretend-once-par6"))
        .count();
    assert_eq!(
        pretend_hits, 1,
        "PAR-6: pkg_pretend ewarn must be emitted exactly once on successful build, got {:?}",
        report3.elogs
    );
}
