//! Wave-3 environment-variable hardening integration tests against live Portage
//! 3.0.83 (`merge_helper.py daemon` + `PortageMergeProvider`):
//! - `E1-02`/`E3-02`: isolated `-I -X utf8` + `cwd=/` + `PYTHON*` scrub blocks CWD `portage.py`/`json.py` & `PYTHONPATH`/`PYTHONWARNINGS=error`/`PYTHONIOENCODING=ascii`
//! - `E3-05`: ambient `REPLACING_VERSIONS`/`REPLACED_BY_VERSION` never leak into `run-phase`
//! - `E3-08`: ambient `SYSROOT=/nonexistent/cross` with `ROOT=/` never crashes with `InvalidLocation`
//! - `E3-09`: persistent daemon state hygiene (`env.d` reload, `vardb._clear_cache()`, `PORTDIR_OVERLAY` restore on `config_root` switch, orphaned `_msgbuffer` drain on failure)
//! - `E3-13`: `_cmd_merge_ebuild` custom `build_dir` IPC sync & `_set_replacing_versions` subslot stripping

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use mortis_exec::{MergeProvider, PortageMergeConfig, PortageMergeProvider, StagedBuild};

use common::{
    RealPortageEnv, clean_python_cmd, has_python_portage, init_portage_repo, rt, write_build_info,
};

#[test]
fn e1_02_e3_02_portage_merge_daemon_blocks_cwd_hijack_and_python_env_poisoning() {
    if !has_python_portage() {
        return;
    }
    let env = RealPortageEnv::new("w3-py-isolate", "");
    let poison_dir = env.dir.join("poison");
    fs::create_dir_all(&poison_dir).unwrap();
    fs::write(
        poison_dir.join("portage.py"),
        "raise SystemExit('HIJACKED_PORTAGE_PY')\n",
    )
    .unwrap();
    fs::write(
        poison_dir.join("json.py"),
        "raise SystemExit('HIJACKED_JSON_PY')\n",
    )
    .unwrap();

    // Wrapper injects poisoned PYTHONPATH, PYTHONWARNINGS=error, PYTHONIOENCODING=ascii,
    // and cd's into a dir containing malicious `portage.py` + `json.py` before exec'ing
    // python3 with the exact args (`-I -X utf8 -c ... daemon`) passed by MergeWorker::spawn!
    let wrapper = env.write_clean_python_wrapper(
        &env.dir.join("poison-py.sh"),
        &format!(
            "cd \"{}\"\n\
             export PYTHONPATH=\"{}\"\n\
             export PYTHONUSERBASE=\"{}\"\n\
             export PYTHONWARNINGS=error\n\
             export PYTHONIOENCODING=ascii\n",
            poison_dir.display(),
            poison_dir.display(),
            poison_dir.display(),
        ),
    );
    let prov = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: wrapper,
        config_root: env.cfg_root.clone(),
        root: env.root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
    });
    let fin = rt()
        .block_on(prov.finalize_wave(&[], &[]))
        .expect("daemon with -I -X utf8 must ignore CWD hijack & poisoned PYTHON* vars");
    assert!(fin.notices.is_empty());
}

#[test]
fn e3_05_e3_08_run_phase_blocks_ambient_replace_vars_and_sysroot_root_slash() {
    if !has_python_portage() {
        return;
    }
    let env = RealPortageEnv::new("w3-e305-e308", "").with_main_repo();

    // Inject leaked REPLACING_VERSIONS and REPLACED_BY_VERSION into daemon env.
    let wrapper = env.write_clean_python_wrapper(
        &env.dir.join("leaked-replace.sh"),
        "export REPLACING_VERSIONS='9.9.9-leaked'\n\
         export REPLACED_BY_VERSION='8.8.8-leaked'\n",
    );
    let prov = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: wrapper,
        config_root: env.cfg_root.clone(),
        root: env.root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
    });

    let dump_file = env.dir.join("phase-vars.log");
    let ebuild_body = format!(
        "EAPI=8\nDESCRIPTION=e305\nSLOT=0\n\
         pkg_setup() {{ printf 'setup|%s|%s\\n' \"${{REPLACING_VERSIONS-__UNSET__}}\" \"${{REPLACED_BY_VERSION-__UNSET__}}\" >> \"{}\"; }}\n\
         pkg_prerm() {{ printf 'prerm|%s|%s\\n' \"${{REPLACING_VERSIONS-__UNSET__}}\" \"${{REPLACED_BY_VERSION-__UNSET__}}\" >> \"{}\"; }}\n",
        dump_file.display(),
        dump_file.display(),
    );
    let vdb_dir = env.root.join("var/db/pkg/app-misc/leaktest-1.0");
    write_build_info(
        &vdb_dir,
        "app-misc",
        "leaktest-1.0",
        "setup prerm",
        Some(&ebuild_body),
    );
    let eb_path = vdb_dir.join("leaktest-1.0.ebuild");

    rt().block_on(async {
        prov.run_phase(
            serde_json::json!({
                "phase": "setup",
                "cpv": "app-misc/leaktest-1.0",
                "slot": "0",
                "ebuild_path": eb_path,
                "vdb_dir": vdb_dir,
                "merge_type": "binary",
                "replacing_versions": "",
                "replaced_by_version": null,
            }),
            "app-misc/leaktest-1.0",
        )
        .await
        .expect("fresh install setup must succeed");

        prov.run_phase(
            serde_json::json!({
                "phase": "prerm",
                "cpv": "app-misc/leaktest-1.0",
                "slot": "0",
                "ebuild_path": eb_path,
                "vdb_dir": vdb_dir,
                "merge_type": "binary",
                "replacing_versions": "",
                "replaced_by_version": null,
            }),
            "app-misc/leaktest-1.0",
        )
        .await
        .expect("standalone prerm must succeed");

        prov.finalize_wave(&[], &[]).await.unwrap();
    });

    let dumped = fs::read_to_string(&dump_file).unwrap();
    assert!(
        !dumped.contains("9.9.9-leaked") && !dumped.contains("8.8.8-leaked"),
        "ambient REPLACING_VERSIONS / REPLACED_BY_VERSION leaked into ebuild phase:\n{dumped}"
    );
    assert!(
        dumped.contains("setup||__UNSET__\n"),
        "install phase must clear REPLACING_VERSIONS and unset REPLACED_BY_VERSION:\n{dumped}"
    );
    assert!(
        dumped.contains("prerm|__UNSET__|\n"),
        "rm phase must unset REPLACING_VERSIONS and clear REPLACED_BY_VERSION:\n{dumped}"
    );

    // E3-08: merge_helper.py started with ROOT=/ and ambient SYSROOT=/mnt/cross-bad
    // MUST sanitize SYSROOT=/ instead of crashing with InvalidLocation!
    let helper_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/merge_helper.py");
    let out = clean_python_cmd()
        .env("ROOT", "/")
        .env("PORTAGE_CONFIGROOT", &env.cfg_root)
        .env("SYSROOT", "/mnt/cross-bad")
        .args([
            "-c",
            "import os, runpy, sys\n\
             ns = runpy.run_path(sys.argv[1], run_name='merge_helper')\n\
             ns['_sanitize_sysroot']()\n\
             import portage\n\
             assert portage.settings['ROOT'] == '/', portage.settings['ROOT']\n\
             assert portage.settings['SYSROOT'] == '/', portage.settings['SYSROOT']\n\
             print('E308_OK')\n",
        ])
        .arg(&helper_path)
        .output()
        .unwrap();
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("E308_OK"),
        "E3-08 SYSROOT sanitization failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn e3_09_and_e3_13_persistent_daemon_hygiene_custom_build_dir_and_subslot_replace() {
    if !has_python_portage() {
        return;
    }
    let env = RealPortageEnv::new("w3-e309-e313", "").with_main_repo();
    let helper_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/merge_helper.py");

    // 1. E3-09(a)(b)(c)(d) + E3-13(subslot) verified directly in a single live daemon session:
    //    (a) env.d reload updates CONFIG_PROTECT after _cmd_env_update & _cmd_finalize_wave
    //    (b) vardb._clear_cache() observes out-of-band VDB writes
    //    (c) _restore_initial_portdir_overlay prevents overlay leak across config_root switches
    //    (d) _drain_orphaned_elogs drains portage.elog.messages._msgbuffer on failure
    //    (e) _set_replacing_versions strips subslot (`0/3.13` -> `0`)
    let env2 = RealPortageEnv::new("w3-e309-root2", "").with_main_repo();
    let overlay_dir = env.dir.join("extra-overlay");
    init_portage_repo(&overlay_dir, "extra-ov", "gentoo");
    let ov_eb_dir = overlay_dir.join("app-misc/ovpkg");
    fs::create_dir_all(&ov_eb_dir).unwrap();
    let ov_eb = ov_eb_dir.join("ovpkg-1.0.ebuild");
    fs::write(&ov_eb, "EAPI=8\nDESCRIPTION=ov\nSLOT=0\n").unwrap();

    // Seed an installed package in slot `0/3.12` to test E3-13 subslot stripping (`0/3.13`).
    let vdb_old = env.root.join("var/db/pkg/app-misc/subdemo-1.0");
    write_build_info(&vdb_old, "app-misc", "subdemo-1.0", "-", None);
    fs::write(vdb_old.join("SLOT"), "0/3.12\n").unwrap();

    let py = r#"
import os, runpy, sys
helper_path, cfg1, root1, cfg2, root2, ov_eb, ov_root = sys.argv[1:8]
ns = runpy.run_path(helper_path, run_name="merge_helper")
ns["_apply_roots"]({"config_root": cfg1, "root": root1, "eprefix": ""})
portage = ns["_import_portage"]()

# E3-13(b): _set_replacing_versions strips subslot `0/3.13` -> matches installed `0/3.12`
vardb = portage.db[portage.settings["EROOT"]]["vartree"].dbapi
s = portage.config(clone=portage.settings)
s["EAPI"] = "8"
ns["_set_replacing_versions"](portage, s, vardb, "app-misc/subdemo-2.0", "0/3.13")
assert s.get("REPLACING_VERSIONS") == "1.0", f"subslot replace mismatch: {s.get('REPLACING_VERSIONS')!r}"

# E3-09(a): _cmd_env_update reloads portage.settings so new env.d CONFIG_PROTECT is visible!
envd = os.path.join(root1, "etc/env.d")
os.makedirs(envd, exist_ok=True)
with open(os.path.join(envd, "99mortistest"), "w", encoding="utf-8") as f:
    f.write('CONFIG_PROTECT="/opt/e309prot"\n')
ok, _, err = ns["_cmd_env_update"](portage, {})
assert ok and err is None, (ok, err)
assert "/opt/e309prot" in portage.settings.get("CONFIG_PROTECT", "").split(), portage.settings.get("CONFIG_PROTECT")

# E3-09(b): out-of-band VDB write behind warm daemon is visible after _clear_vardb_cache
assert not vardb.cpv_exists("app-misc/oob-1.0")
oob_dir = os.path.join(root1, "var/db/pkg/app-misc/oob-1.0")
os.makedirs(oob_dir, exist_ok=True)
for k, v in (("CATEGORY", "app-misc"), ("PF", "oob-1.0"), ("SLOT", "0"), ("EAPI", "8")):
    with open(os.path.join(oob_dir, k), "w", encoding="utf-8") as f:
        f.write(v + "\n")
ns["_clear_vardb_cache"](vardb)
assert vardb.cpv_exists("app-misc/oob-1.0"), "vardb cache stayed stale after _clear_vardb_cache"

# E3-09(d): orphaned elog _msgbuffer entry drained on failed _cmd_merge_ebuild
import portage.elog.messages as em
em.einfo("orphan-msg-should-be-drained", phase="setup", key="app-misc/ovpkg-1.0")
assert "app-misc/ovpkg-1.0" in em._msgbuffer
ok_fail, _, _ = ns["_cmd_merge_ebuild"](portage, {
    "cpv": "app-misc/ovpkg-1.0",
    "ebuild_path": ov_eb,
    "build_dir": "/nonexistent/missing-build-dir",
    "image_dir": "/nonexistent/missing-image-dir",
})
assert not ok_fail
assert "app-misc/ovpkg-1.0" not in em._msgbuffer, f"orphaned elog leaked: {em._msgbuffer}"

# E3-09(c): overlay injected into root1 must NOT leak into root2 after restore + reset
assert os.path.realpath(ov_root) in portage.portdb.porttrees
ns["_restore_initial_portdir_overlay"]()
ns["_apply_roots"]({"config_root": cfg2, "root": root2, "eprefix": ""})
portage._reset_legacy_globals()
assert os.path.realpath(ov_root) not in portage.portdb.porttrees, portage.portdb.porttrees
print("E309_ALL_OK")
"#;
    let out = clean_python_cmd()
        .args(["-c", py])
        .arg(&helper_path)
        .arg(&env.cfg_root)
        .arg(&env.root)
        .arg(&env2.cfg_root)
        .arg(&env2.root)
        .arg(&ov_eb)
        .arg(&overlay_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("E309_ALL_OK"),
        "E3-09/E3-13 daemon check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. E3-13(a): real `_cmd_merge_ebuild` with BOTH a custom `PORTAGE_TMPDIR`
    //    layout (`<alt>/portage/<cat>/<pf>`) and an arbitrary non-standard `build_dir`
    //    succeeds without IPC FIFO `FileNotFoundError`!
    let custom_eb_dir = env.main_repo.join("app-misc/custombd");
    fs::create_dir_all(&custom_eb_dir).unwrap();
    let custom_eb = custom_eb_dir.join("custombd-1.0.ebuild");
    let postinst_marker = env.dir.join("custombd-postinst.txt");
    fs::write(
        &custom_eb,
        format!(
            "EAPI=8\nDESCRIPTION=custom-build-dir\nSLOT=0\n\
             pkg_postinst() {{ echo OK >> \"{}\"; }}\n",
            postinst_marker.display()
        ),
    )
    .unwrap();
    let eb_txt = fs::read_to_string(&custom_eb).unwrap();
    let prov = env.portage_provider();
    let runtime = rt();
    for (label, custom_bdir) in [
        (
            "alt-tmpdir-layout",
            env.dir.join("alt-tmp/portage/app-misc/custombd-1.0"),
        ),
        ("arbitrary-dir", env.dir.join("alt-build/custombd-1.0")),
    ] {
        let custom_img = custom_bdir.join("image");
        let custom_binfo = custom_bdir.join("build-info");
        fs::create_dir_all(custom_img.join("usr/share/custombd")).unwrap();
        fs::write(
            custom_img.join("usr/share/custombd/file.txt"),
            format!("{label}\n"),
        )
        .unwrap();
        write_build_info(
            &custom_binfo,
            "app-misc",
            "custombd-1.0",
            "postinst",
            Some(&eb_txt),
        );
        fs::create_dir_all(custom_bdir.join("temp")).unwrap();

        runtime.block_on(async {
            prov.merge_ebuild(&StagedBuild {
                cpv: "app-misc/custombd-1.0".into(),
                slot: "0".into(),
                ebuild_path: custom_eb.clone(),
                image_dir: Some(custom_img),
                build_dir: Some(custom_bdir),
                log_path: None,
                elapsed_ms: 1,
            })
            .await
            .unwrap_or_else(|e| panic!("merge-ebuild ({label}) must succeed: {e}"));
        });
        assert_eq!(
            fs::read_to_string(env.root.join("usr/share/custombd/file.txt")).unwrap(),
            format!("{label}\n")
        );
    }
    runtime.block_on(prov.finalize_wave(&[], &[])).unwrap();
    let markers: Vec<_> = fs::read_to_string(&postinst_marker)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(markers, vec!["OK", "OK"]);
}
