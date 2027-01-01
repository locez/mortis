//! Wave-2 integration glue regression tests for `mortis-exec`:
//! - `FS-11`: End-to-end soft-blocker file takeover & post-`slotmove`/`move`
//!   replacement via `Scheduler` -> `MergeProvider::configure_wave_plan` ->
//!   `NativeMergeProvider` -> `MergeEngine::{with_soft_blockers,with_replacing_cpvs}`.
//! - `VDB-2`: `FEATURES=unmerge-backup` and `FEATURES=downgrade-backup`
//!   delegation to `PortageMergeProvider` (with fail-closed OpenPGP enforcement
//!   preserved prior to delegation, and pure-Rust non-downgrade upgrades).

mod common;

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use mortis_exec::{
    BinpkgMergeTask, MergeProvider, NativeMergeProvider, PortageMergeConfig, PortageMergeProvider,
    Scheduler, StagedBuild,
};
use mortis_plan::{ActionKind, BlockerKind, DepEdgeKind, ExecOptions, PlannedBlocker, PlannedDep};
use mortis_store::config::{PortageConfig, RepoUpdates};

use common::gpkg::{
    PkgItem, build_gpkg, local_binpkg_entry, make_caps, make_merge_config,
    make_no_python_native_provider, solver_data_with_binpkgs,
};
use common::{StaticProbe, TraceState, action, ample_metrics, plan, rt, temp_dir};

fn write_recording_daemon(path: &Path, log_path: &Path) {
    let script = format!(
        "#!/bin/sh\n\
         while IFS= read -r line; do\n\
           printf '%s\\n' \"$line\" >> \"{}\"\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
             *) printf '{{\"ok\":true,\"notices\":[]}}\\n' ;;\n\
           esac\n\
         done\n",
        log_path.display()
    );
    fs::write(path, script).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn fs11_scheduler_wires_soft_blockers_and_slotmove_move_replacing_cpvs() {
    let dir = temp_dir("fs11-glue");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgdir = dir.join("pkgs");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();
    fs::create_dir_all(&pkgdir).unwrap();

    // Seed pre-existing installed packages via zero-Python NativeMergeProvider:
    // 1) `app-misc/old-1.0` owns `/usr/bin/shared` + `/usr/bin/old-only`.
    // 2) `app-misc/slotted-1.0` (SLOT=0) owns `/usr/bin/slotted` + `/usr/bin/slotted-v1`.
    // 3) `dev-libs/oldcat-1.0` (SLOT=0) owns `/usr/bin/moved` + `/usr/bin/oldcat-only`.
    let old_pkg = build_gpkg(
        &pkgdir.join("app-misc/old/old-1.0.gpkg.tar"),
        "app-misc/old-1.0",
        "0",
        &[],
        &[
            PkgItem::File("usr/bin/shared", 0o755, b"from-old"),
            PkgItem::File("usr/bin/old-only", 0o755, b"old-only"),
        ],
    );
    let slot_old = build_gpkg(
        &pkgdir.join("app-misc/slotted/slotted-1.0.gpkg.tar"),
        "app-misc/slotted-1.0",
        "0",
        &[],
        &[
            PkgItem::File("usr/bin/slotted", 0o755, b"v1"),
            PkgItem::File("usr/bin/slotted-v1", 0o755, b"obsolete-v1"),
        ],
    );
    let move_old = build_gpkg(
        &pkgdir.join("dev-libs/oldcat/oldcat-1.0.gpkg.tar"),
        "dev-libs/oldcat-1.0",
        "0",
        &[],
        &[
            PkgItem::File("usr/bin/moved", 0o755, b"oldcat"),
            PkgItem::File("usr/bin/oldcat-only", 0o755, b"remove-me"),
        ],
    );

    let provider = make_no_python_native_provider(&root, &root, &tmpdir);
    let rt = rt();
    for (cpv, p) in [
        ("app-misc/old-1.0", &old_pkg),
        ("app-misc/slotted-1.0", &slot_old),
        ("dev-libs/oldcat-1.0", &move_old),
    ] {
        rt.block_on(provider.merge_binpkg(&BinpkgMergeTask {
            cpv: cpv.into(),
            slot: "0".into(),
            pkg_path: p.clone(),
            build_id: None,
            repo: None,
            binhost: None,
        }))
        .unwrap();
    }

    // Build replacement packages (under protect-owned!):
    // 1) `app-misc/new-1.0` takes over `/usr/bin/shared` from soft-blocked `app-misc/old-1.0`.
    // 2) `app-misc/slotted-2.0` (SLOT=1) replaces stale SLOT=0 `app-misc/slotted-1.0` (`slotmove`).
    // 3) `dev-libs/newcat-2.0` (SLOT=0) replaces renamed `dev-libs/oldcat-1.0` (`move`).
    let new_pkg = build_gpkg(
        &pkgdir.join("app-misc/new/new-1.0.gpkg.tar"),
        "app-misc/new-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/shared", 0o755, b"from-new")],
    );
    let slot_new = build_gpkg(
        &pkgdir.join("app-misc/slotted/slotted-2.0.gpkg.tar"),
        "app-misc/slotted-2.0",
        "1",
        &[],
        &[PkgItem::File("usr/bin/slotted", 0o755, b"v2")],
    );
    let move_new = build_gpkg(
        &pkgdir.join("dev-libs/newcat/newcat-2.0.gpkg.tar"),
        "dev-libs/newcat-2.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/moved", 0o755, b"newcat")],
    );

    let a_new = action(ActionKind::Binpkg, "app-misc/new-1.0");
    let mut a_uninst = action(ActionKind::Uninstall, "app-misc/old-1.0");
    a_uninst.deps.push(PlannedDep {
        target_index: 0,
        kind: DepEdgeKind::SoftBlocker,
        satisfied_by_vdb: false,
    });
    let mut a_slot = action(ActionKind::Binpkg, "app-misc/slotted-2.0");
    a_slot.slot = "1".into();
    a_slot.old_cpv = Some("app-misc/slotted-1.0".into());
    let mut a_move = action(ActionKind::Binpkg, "dev-libs/newcat-2.0");
    a_move.old_cpv = Some("dev-libs/oldcat-1.0".into());

    let mut rplan = plan(vec![a_new, a_uninst, a_slot, a_move]);
    rplan.blockers.push(PlannedBlocker {
        kind: BlockerKind::Soft,
        atom: "!app-misc/old".into(),
        owner: "app-misc/new-1.0".into(),
        blocked: vec!["app-misc/old-1.0".into()],
        resolved: true,
    });

    let data = solver_data_with_binpkgs(
        &root,
        &pkgdir,
        vec![
            local_binpkg_entry("app-misc/new-1.0", "0", new_pkg),
            local_binpkg_entry("app-misc/slotted-2.0", "1", slot_new),
            local_binpkg_entry("dev-libs/newcat-2.0", "0", move_new),
        ],
    );

    let trace = TraceState::new();
    let caps = make_caps(
        &trace,
        provider as Arc<dyn MergeProvider>,
        StaticProbe::new(ample_metrics()),
        Vec::new(),
        Vec::new(),
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt.block_on(sched.run(&data, &rplan, &caps)).unwrap();
    assert!(report.is_success(), "{report:?}");

    // 1. Soft blocker: `/usr/bin/shared` belongs to `new-1.0`, `old-1.0` and `/usr/bin/old-only` gone.
    assert_eq!(fs::read(root.join("usr/bin/shared")).unwrap(), b"from-new");
    assert!(!root.join("usr/bin/old-only").exists());
    assert!(!root.join("var/db/pkg/app-misc/old-1.0").exists());
    assert!(root.join("var/db/pkg/app-misc/new-1.0").is_dir());

    // 2. Post-`slotmove`: `slotted-2.0` (SLOT=1) cleanly replaced `slotted-1.0` (SLOT=0).
    assert_eq!(fs::read(root.join("usr/bin/slotted")).unwrap(), b"v2");
    assert!(!root.join("usr/bin/slotted-v1").exists());
    assert!(!root.join("var/db/pkg/app-misc/slotted-1.0").exists());
    assert!(root.join("var/db/pkg/app-misc/slotted-2.0").is_dir());

    // 3. Post-`move`: `newcat-2.0` cleanly replaced `oldcat-1.0`.
    assert_eq!(fs::read(root.join("usr/bin/moved")).unwrap(), b"newcat");
    assert!(!root.join("usr/bin/oldcat-only").exists());
    assert!(!root.join("var/db/pkg/dev-libs/oldcat-1.0").exists());
    assert!(root.join("var/db/pkg/dev-libs/newcat-2.0").is_dir());

    // 4. Standalone NativeMergeProvider::from_config with `profiles/updates` slotmove
    //    also replaces stale SLOT=0 VDB entries even without `configure_wave_plan`!
    let mut pcfg = PortageConfig {
        root: root.clone(),
        config_root: root.clone(),
        ..PortageConfig::default()
    };
    pcfg.vars.insert(
        "PORTAGE_TMPDIR".into(),
        tmpdir.to_string_lossy().into_owned(),
    );
    pcfg.features.insert("protect-owned".into());
    pcfg.features.insert("binpkg-docompress".into());
    pcfg.features.insert("binpkg-dostrip".into());
    pcfg.updates.entries = RepoUpdates::parse_str("slotmove app-misc/slotted 1 2\n");
    let slot_v3 = build_gpkg(
        &pkgdir.join("app-misc/slotted/slotted-3.0.gpkg.tar"),
        "app-misc/slotted-3.0",
        "2",
        &[],
        &[PkgItem::File("usr/bin/slotted", 0o755, b"v3")],
    );
    let standalone = NativeMergeProvider::from_config(&pcfg, None);
    rt.block_on(standalone.merge_binpkg(&BinpkgMergeTask {
        cpv: "app-misc/slotted-3.0".into(),
        slot: "2".into(),
        pkg_path: slot_v3,
        build_id: None,
        repo: None,
        binhost: None,
    }))
    .unwrap();
    assert_eq!(fs::read(root.join("usr/bin/slotted")).unwrap(), b"v3");
    assert!(!root.join("var/db/pkg/app-misc/slotted-2.0").exists());
    assert!(root.join("var/db/pkg/app-misc/slotted-3.0").is_dir());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vdb2_unmerge_backup_and_downgrade_backup_delegate_to_portage_daemon() {
    let dir = temp_dir("vdb2-backup");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgdir = dir.join("pkgs");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();
    fs::create_dir_all(&pkgdir).unwrap();

    let v1 = build_gpkg(
        &pkgdir.join("app-misc/demo/demo-1.0.gpkg.tar"),
        "app-misc/demo-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/demo", 0o755, b"v1")],
    );
    let v2 = build_gpkg(
        &pkgdir.join("app-misc/demo/demo-2.0.gpkg.tar"),
        "app-misc/demo-2.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/demo", 0o755, b"v2")],
    );

    let fake_py = dir.join("fake-daemon.sh");
    let log = dir.join("rpc.log");
    write_recording_daemon(&fake_py, &log);
    let make_daemon = || {
        PortageMergeProvider::new(PortageMergeConfig {
            python_bin: fake_py.clone(),
            config_root: root.clone(),
            root: root.clone(),
            eprefix: String::new(),
            binrepo_verify_signature: BTreeMap::new(),
            portage_tmpdir: None,
        })
    };

    let rt = rt();

    // 1. `downgrade-backup`: fresh install (1.0) and upgrade (1.0 -> 2.0) run
    //    purely in Rust without spawning the Portage daemon!
    let mut cfg_dg = make_merge_config(&root, &root, &tmpdir);
    cfg_dg.features.downgrade_backup = true;
    let no_spawn = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent/must-not-spawn-on-upgrade"),
        config_root: root.clone(),
        root: root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let prov_upgrade =
        NativeMergeProvider::new(cfg_dg.clone(), no_spawn, None, BTreeMap::new(), false);
    let task_v1 = BinpkgMergeTask {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        pkg_path: v1.clone(),
        build_id: None,
        repo: None,
        binhost: None,
    };
    let task_v2 = BinpkgMergeTask {
        cpv: "app-misc/demo-2.0".into(),
        slot: "0".into(),
        pkg_path: v2.clone(),
        build_id: None,
        repo: None,
        binhost: None,
    };
    assert!(
        rt.block_on(prov_upgrade.prepare_binpkg(&task_v1))
            .unwrap()
            .is_some()
    );
    rt.block_on(prov_upgrade.merge_binpkg(&task_v1)).unwrap();
    assert!(
        rt.block_on(prov_upgrade.prepare_binpkg(&task_v2))
            .unwrap()
            .is_some()
    );
    rt.block_on(prov_upgrade.merge_binpkg(&task_v2)).unwrap();
    assert_eq!(fs::read(root.join("usr/bin/demo")).unwrap(), b"v2");

    // 2. `downgrade-backup`: downgrading 2.0 -> 1.0 returns `None` from `prepare_binpkg`
    //    and delegates BOTH `merge_binpkg` and `merge_ebuild` to `portage_daemon`!
    let prov_dg = NativeMergeProvider::new(cfg_dg, make_daemon(), None, BTreeMap::new(), false);
    assert!(
        rt.block_on(prov_dg.prepare_binpkg(&task_v1))
            .unwrap()
            .is_none(),
        "downgrade-backup downgrade must skip parallel native staging"
    );
    rt.block_on(prov_dg.merge_binpkg(&task_v1)).unwrap();

    let build_dir = dir.join("work/demo-1.0");
    fs::create_dir_all(build_dir.join("image/usr/bin")).unwrap();
    fs::create_dir_all(build_dir.join("build-info")).unwrap();
    rt.block_on(prov_dg.merge_ebuild(&StagedBuild {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        ebuild_path: dir.join("demo-1.0.ebuild"),
        image_dir: Some(build_dir.join("image")),
        build_dir: Some(build_dir.clone()),
        log_path: None,
        elapsed_ms: 1,
    }))
    .unwrap();

    // 3. `unmerge-backup`: delegates `merge_binpkg`, `merge_ebuild`, AND `unmerge`,
    //    and skips `prepare_binpkg` — while still enforcing OpenPGP signature policy first!
    let mut cfg_ub = make_merge_config(&root, &root, &tmpdir);
    cfg_ub.features.unmerge_backup = true;
    let prov_ub =
        NativeMergeProvider::new(cfg_ub.clone(), make_daemon(), None, BTreeMap::new(), false);
    assert!(
        rt.block_on(prov_ub.prepare_binpkg(&task_v2))
            .unwrap()
            .is_none(),
        "unmerge-backup must skip parallel native staging"
    );
    rt.block_on(prov_ub.merge_binpkg(&task_v2)).unwrap();
    rt.block_on(prov_ub.unmerge("app-misc/demo-2.0", "test"))
        .unwrap();

    // Signature enforcement MUST reject unsigned binpkg BEFORE delegating to daemon!
    let prov_ub_sig = NativeMergeProvider::new(cfg_ub, make_daemon(), None, BTreeMap::new(), true);
    let sig_err = rt.block_on(prov_ub_sig.merge_binpkg(&task_v2)).unwrap_err();
    assert!(
        sig_err.to_string().contains("signature verification"),
        "unexpected error: {sig_err}"
    );

    let rpcs = fs::read_to_string(&log).unwrap();
    let cmds: Vec<&str> = rpcs.lines().collect();
    assert_eq!(cmds.len(), 4, "expected 4 delegated RPCs, got:\n{rpcs}");
    assert!(cmds[0].contains("\"cmd\":\"merge-binpkg\""), "{}", cmds[0]);
    assert!(cmds[1].contains("\"cmd\":\"merge-ebuild\""), "{}", cmds[1]);
    assert!(cmds[2].contains("\"cmd\":\"merge-binpkg\""), "{}", cmds[2]);
    assert!(cmds[3].contains("\"cmd\":\"unmerge\""), "{}", cmds[3]);

    let _ = fs::remove_dir_all(&dir);
}
