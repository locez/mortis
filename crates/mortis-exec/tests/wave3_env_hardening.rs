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
        portage_tmpdir: None,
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
        portage_tmpdir: None,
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

    // E3-08: BOTH `merge_helper.py` AND `portage_merge_fallback.py` started with
    // ROOT=/ and ambient SYSROOT=/mnt/cross-bad MUST sanitize SYSROOT=/ instead
    // of crashing with InvalidLocation!
    for rel in ["src/merge_helper.py", "src/portage_merge_fallback.py"] {
        let helper_src = common::combined_merge_script(rel);
        let out = clean_python_cmd()
            .env("ROOT", "/")
            .env("PORTAGE_CONFIGROOT", &env.cfg_root)
            .env("SYSROOT", "/mnt/cross-bad")
            .args([
                "-c",
                "import os, sys\n\
                 ns = {'__name__': 'merge_helper'}\n\
                 exec(compile(sys.argv[1], '<merge>', 'exec'), ns)\n\
                 ns['_sanitize_sysroot']()\n\
                 import portage\n\
                 assert portage.settings['ROOT'] == '/', portage.settings['ROOT']\n\
                 assert portage.settings['SYSROOT'] == '/', portage.settings['SYSROOT']\n\
                 print('E308_OK')\n",
            ])
            .arg(&helper_src)
            .output()
            .unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("E308_OK"),
            "E3-08 SYSROOT sanitization failed for {rel}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn e3_09_and_e3_13_persistent_daemon_hygiene_custom_build_dir_and_subslot_replace() {
    if !has_python_portage() {
        return;
    }
    let env = RealPortageEnv::new("w3-e309-e313", "").with_main_repo();
    let helper_src = common::combined_merge_script("src/merge_helper.py");
    let fallback_src = common::combined_merge_script("src/portage_merge_fallback.py");

    // 1. E3-09(a)(b)(c)(d) + E3-13(subslot) verified directly across BOTH
    //    `merge_helper.py` (native bridge) and `portage_merge_fallback.py` (cold fallback):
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
import os, sys
helper_src, fallback_src, cfg1, root1, cfg2, root2, ov_eb, ov_root = sys.argv[1:9]
ns, fb = {"__name__": "merge_helper"}, {"__name__": "portage_merge_fallback"}
exec(compile(helper_src, "merge_helper.py", "exec"), ns)
exec(compile(fallback_src, "portage_merge_fallback.py", "exec"), fb)
ns["_apply_roots"]({"config_root": cfg1, "root": root1, "eprefix": ""})
portage = ns["_import_portage"]()

# E3-13(b): _set_replacing_versions (in fallback) strips subslot `0/3.13` -> matches installed `0/3.12`
vardb = portage.db[portage.settings["EROOT"]]["vartree"].dbapi
s = portage.config(clone=portage.settings)
s["EAPI"] = "8"
fb["_set_replacing_versions"](portage, s, vardb, "app-misc/subdemo-2.0", "0/3.13")
assert s.get("REPLACING_VERSIONS") == "1.0", f"subslot replace mismatch: {s.get('REPLACING_VERSIONS')!r}"

# E3-09(a): _cmd_env_update (in merge_helper) reloads portage.settings so new env.d CONFIG_PROTECT is visible!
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

# E3-09(d): orphaned elog _msgbuffer entry drained on failed _cmd_merge_ebuild (in fallback)
import portage.elog.messages as em
em.einfo("orphan-msg-should-be-drained", phase="setup", key="app-misc/ovpkg-1.0")
assert "app-misc/ovpkg-1.0" in em._msgbuffer
ok_fail, _, _ = fb["_cmd_merge_ebuild"](portage, {
    "cpv": "app-misc/ovpkg-1.0",
    "ebuild_path": ov_eb,
    "build_dir": "/nonexistent/missing-build-dir",
    "image_dir": "/nonexistent/missing-image-dir",
})
assert not ok_fail
assert "app-misc/ovpkg-1.0" not in em._msgbuffer, f"orphaned elog leaked: {em._msgbuffer}"

# E3-09(c): overlay injected into root1 must NOT leak into root2 after restore + reset
assert os.path.realpath(ov_root) in portage.portdb.porttrees
fb["_restore_initial_portdir_overlay"]()
fb["_apply_roots"]({"config_root": cfg2, "root": root2, "eprefix": ""})
portage._reset_legacy_globals()
assert os.path.realpath(ov_root) not in portage.portdb.porttrees, portage.portdb.porttrees
print("E309_ALL_OK")
"#;
    let out = clean_python_cmd()
        .args(["-c", py])
        .arg(&helper_src)
        .arg(&fallback_src)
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

#[test]
fn pythonsafepath_never_leaks_and_sibling_imports_work_while_hijacks_stay_blocked() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use mortis_exec::{BuildEnv, BuildRunner, BuildTask, PortageBuildRunner, PortageRunnerConfig};
    use mortis_store::config::PortageConfig;
    use mortis_store::sys::env_scrub::{ScrubProfile, scrub_command_env};

    if !has_python_portage() {
        return;
    }

    let env = RealPortageEnv::new("w3-sibling-import", "").with_main_repo();
    let py_bin = if Path::new("/usr/bin/python3").is_file() {
        "/usr/bin/python3"
    } else {
        "python3"
    };

    // Replicate the exact real-world glibc (`gen-as-const.py -> glibcextract`)
    // and mesa (`marshal_generated_c.py -> gl_XML`) sibling-module layout.
    let scripts_dir = env.dir.join("scripts");
    fs::create_dir_all(&scripts_dir).unwrap();
    fs::write(
        scripts_dir.join("glibcextract.py"),
        "TOKEN = 'GLIBC_EXTRACT_OK'\n",
    )
    .unwrap();
    let glibc_driver = scripts_dir.join("gen_as_const.py");
    fs::write(
        &glibc_driver,
        "import glibcextract\nprint(glibcextract.TOKEN)\n",
    )
    .unwrap();

    fs::write(scripts_dir.join("gl_XML.py"), "TOKEN = 'MESA_GLXML_OK'\n").unwrap();
    let mesa_driver = scripts_dir.join("marshal_generated_c.py");
    fs::write(&mesa_driver, "import gl_XML\nprint(gl_XML.TOKEN)\n").unwrap();

    // 1. Control check: confirm PYTHONSAFEPATH=1 actually reproduces the failure
    //    on this Python interpreter (Python 3.11+).
    let broken = Command::new(py_bin)
        .arg(&glibc_driver)
        .env("PYTHONSAFEPATH", "1")
        .output()
        .unwrap();
    assert!(
        !broken.status.success()
            && String::from_utf8_lossy(&broken.stderr).contains("No module named 'glibcextract'"),
        "control check failed: expected PYTHONSAFEPATH=1 to trigger ModuleNotFoundError:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&broken.stdout),
        String::from_utf8_lossy(&broken.stderr),
    );

    // 2. scrub_command_env(PortageSubprocess) scrubs ambient/staged PYTHONSAFEPATH=1 so
    //    sibling imports succeed, while still blocking PYTHONPATH and $HOME/.local
    //    user-site `.pth` hijacking via PYTHONNOUSERSITE=1!
    let poison_dir = env.dir.join("poison");
    fs::create_dir_all(&poison_dir).unwrap();
    fs::write(
        poison_dir.join("glibcextract.py"),
        "raise SystemExit('HIJACKED_PYTHONPATH')\n",
    )
    .unwrap();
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
    let py_ver = String::from_utf8(
        Command::new(py_bin)
            .args([
                "-c",
                "import sys; print(f'python{sys.version_info[0]}.{sys.version_info[1]}')",
            ])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let py_ver = py_ver.trim();
    let fake_home = env.dir.join("fake-home");
    let user_site = fake_home.join(format!(".local/lib/{py_ver}/site-packages"));
    fs::create_dir_all(&user_site).unwrap();
    fs::write(
        user_site.join("evil.pth"),
        "import sys; sys.exit('HIJACKED_USERSITE_PTH')\n",
    )
    .unwrap();

    let mut scrubbed_py = Command::new(py_bin);
    scrubbed_py
        .arg(&glibc_driver)
        .current_dir(&poison_dir)
        .env("HOME", &fake_home)
        .env("PYTHONPATH", &poison_dir)
        .env("PYTHONSAFEPATH", "1");
    scrub_command_env(&mut scrubbed_py, ScrubProfile::PortageSubprocess);
    let scrubbed_out = scrubbed_py.output().unwrap();
    assert!(
        scrubbed_out.status.success()
            && String::from_utf8_lossy(&scrubbed_out.stdout).trim() == "GLIBC_EXTRACT_OK",
        "scrub_command_env(PortageSubprocess) broke sibling import or allowed hijack:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&scrubbed_out.stdout),
        String::from_utf8_lossy(&scrubbed_out.stderr),
    );

    // 3. Real PortageMergeProvider (`merge_helper.py` daemon via `python3 -I -B -X utf8`):
    //    even when a wrapper injects PYTHONSAFEPATH=1 + poisoned CWD + poisoned PYTHONPATH
    //    before `exec python3 "$@"`, `-I` blocks CWD `portage.py`/`json.py` hijacking AND
    //    `merge_helper.py` pops `PYTHONSAFEPATH` so `doebuild` (`pkg_setup`) sibling import
    //    (`marshal_generated_c.py -> gl_XML`) succeeds!
    let phase_out = env.dir.join("mesa-phase.txt");
    let wrapper = env.write_clean_python_wrapper(
        &env.dir.join("safepath-poison-py.sh"),
        &format!(
            "cd \"{}\"\n\
             export PYTHONPATH=\"{}\"\n\
             export PYTHONSAFEPATH=1\n",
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
        portage_tmpdir: None,
    });
    let vdb_dir = env.root.join("var/db/pkg/app-misc/sibtest-1.0");
    let phase_eb = format!(
        "EAPI=8\nDESCRIPTION=sib\nSLOT=0\n\
         pkg_setup() {{ \"{py}\" \"{script}\" > \"{out}\" || die 'sibling import failed'; }}\n",
        py = py_bin,
        script = mesa_driver.display(),
        out = phase_out.display(),
    );
    write_build_info(
        &vdb_dir,
        "app-misc",
        "sibtest-1.0",
        "setup",
        Some(&phase_eb),
    );
    rt().block_on(async {
        prov.run_phase(
            serde_json::json!({
                "phase": "setup",
                "cpv": "app-misc/sibtest-1.0",
                "slot": "0",
                "ebuild_path": vdb_dir.join("sibtest-1.0.ebuild"),
                "vdb_dir": vdb_dir,
                "merge_type": "binary",
                "replacing_versions": "",
                "replaced_by_version": null,
            }),
            "app-misc/sibtest-1.0",
        )
        .await
        .expect("merge_helper run_phase must succeed on sibling Python import");
        prov.finalize_wave(&[], &[]).await.unwrap();
    });
    assert_eq!(
        fs::read_to_string(&phase_out).unwrap().trim(),
        "MESA_GLXML_OK"
    );

    // 4. Real PortageBuildRunner invoking live `/usr/bin/ebuild` (when available):
    //    verifies src_compile sibling import (`gen_as_const.py -> glibcextract`),
    //    `make.conf` `PYTHONDONTWRITEBYTECODE=""` override over profile `make.defaults`,
    //    and resistance to poisoned HOME user-site `.pth` + PYTHONPATH!
    let ebuild_path = Path::new("/usr/bin/ebuild");
    if !ebuild_path.is_file() {
        return;
    }
    let id_out = |flag: &str| {
        String::from_utf8(Command::new("id").arg(flag).output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_owned()
    };
    let uid = id_out("-u");
    let gid = id_out("-g");
    let uname = id_out("-un");
    let gname = id_out("-gn");
    let build_env = RealPortageEnv::new(
        "w3-ebuild-sib",
        &format!(
            "PYTHONDONTWRITEBYTECODE=\"\"\n\
             PORTAGE_USERNAME=\"{uname}\"\n\
             PORTAGE_GRPNAME=\"{gname}\"\n\
             PORTAGE_INST_UID=\"{uid}\"\n\
             PORTAGE_INST_GID=\"{gid}\"\n",
        ),
    )
    .with_main_repo();
    fs::write(
        build_env
            .cfg_root
            .join("etc/portage/make.profile/make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nPYTHONDONTWRITEBYTECODE=\"1\"\n",
    )
    .unwrap();

    let eb_dir = build_env.main_repo.join("app-misc/sibbuild");
    fs::create_dir_all(&eb_dir).unwrap();
    let eb_file = eb_dir.join("sibbuild-1.0.ebuild");
    let build_dump = build_env.dir.join("build-dump.txt");
    fs::write(
        &eb_file,
        format!(
            "EAPI=8\nDESCRIPTION=\"sibling import build\"\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\n\
             S=\"${{WORKDIR}}\"\n\
             src_compile() {{\n\
                 printf 'SAFEPATH=%s\\nBYTECODE=%s\\n' \"${{PYTHONSAFEPATH-__UNSET__}}\" \"${{PYTHONDONTWRITEBYTECODE-__UNSET__}}\" > \"{out}\"\n\
                 \"{py}\" \"{script}\" >> \"{out}\" || die 'sibling import failed'\n\
             }}\n",
            out = build_dump.display(),
            py = py_bin,
            script = glibc_driver.display(),
        ),
    )
    .unwrap();

    // Wrap live /usr/bin/ebuild to scrub outer cargo/ebuild test vars and inject
    // poisoned HOME user-site `.pth` (confirming PYTHONNOUSERSITE=1 from
    // scrub_command_env(PortageSubprocess) blocks it before /usr/bin/ebuild imports site!)
    // without touching PYTHONSAFEPATH or PYTHONDONTWRITEBYTECODE from mortis.
    let ebuild_wrapper = build_env.dir.join("wrap-ebuild.sh");
    fs::write(
        &ebuild_wrapper,
        format!(
            "#!/bin/sh\n\
             unset SANDBOX_ACTIVE SANDBOX_ON FEATURES\n\
             export HOME=\"{}\"\n\
             exec /usr/bin/ebuild \"$@\"\n",
            fake_home.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&ebuild_wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let runner = PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: ebuild_wrapper,
        config_root: build_env.cfg_root.clone(),
        root: build_env.root.clone(),
        portage_tmpdir: build_env.tmpdir.clone(),
        log_dir: build_env.dir.join("logs"),
        portage_config: Some(PortageConfig {
            config_root: build_env.cfg_root.clone(),
            root: build_env.root.clone(),
            ..PortageConfig::default()
        }),
    });
    let task = BuildTask {
        cpv: "app-misc/sibbuild-1.0".into(),
        slot: "0".into(),
        ebuild_path: eb_file,
        repo: Some("gentoo".into()),
        defined_phases: vec!["compile".into()],
        ..BuildTask::default()
    };
    let mut b_env = BuildEnv::default();
    b_env.env_vars.push(("PORTAGE_USERNAME".into(), uname));
    b_env.env_vars.push(("PORTAGE_GRPNAME".into(), gname));
    b_env.env_vars.push(("PORTAGE_INST_UID".into(), uid));
    b_env.env_vars.push(("PORTAGE_INST_GID".into(), gid));

    rt().block_on(runner.build(
        &task,
        &b_env,
        None,
        std::sync::Arc::new(mortis_exec::BuildRuntimeHandle::default()),
        tokio::sync::watch::channel(false).1,
    ))
    .expect("PortageBuildRunner with live /usr/bin/ebuild must succeed on sibling import");

    let dump_txt = fs::read_to_string(&build_dump).unwrap();
    assert!(
        dump_txt.contains("SAFEPATH=__UNSET__\n"),
        "PYTHONSAFEPATH leaked into ebuild src_compile:\n{dump_txt}"
    );
    if std::env::var_os("PYTHONDONTWRITEBYTECODE").is_none() {
        assert!(
            dump_txt.contains("BYTECODE=\n"),
            "make.conf PYTHONDONTWRITEBYTECODE=\"\" was overridden:\n{dump_txt}"
        );
    }
    assert!(
        dump_txt.contains("GLIBC_EXTRACT_OK\n"),
        "sibling-module import failed inside ebuild src_compile:\n{dump_txt}"
    );
}
