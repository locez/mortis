//! Wave-1 hardening regression tests for `mortis-exec`:
//! - `VDB-1`: XPAK/tbz2 OpenPGP signature bypass & `package.env` overrides
//! - `VDB-4`: `EPREFIX` path handling in `native_finalize` (no EPREFIX doubling)
//! - `VDB-5`: `#format=1` consolidated-only VDB `metadata` in `pkgdir_index` & `merge_helper.py`
//! - `VDB-7`: Mid-wave `env-update` & `ldconfig` flushing
//! - `VDB-8`: `FEATURES=packdebug` tarball preservation & `package.env` overrides
//! - `VDB-10`: Fail-closed `$PKGDIR/Packages`, clearsign preservation, `SHA1`, `Packages.gz` removal
//! - `VDB-11`: `world_sets` recording/deselecting & symlink-preserving updates
//! - `VDB-13`: Full `(cpv, slot, repo)` `package.env` on merge/unmerge; binpkg `pretend`/`instprep`/`BUILD_ID`
//! - `VDB-15`: `emerge.log` local time header & bare `-j`/`--jobs` stripping

mod common;

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use mortis_exec::admission::{parse_jobs_flag, strip_jobs_flag};
use mortis_exec::{
    BinpkgMergeTask, BuildEnv, BuildRunner, BuildTask, EmergeLog, MergeProvider, MergedSummary,
    NativeMergeProvider, PortageBuildRunner, PortageMergeConfig, PortageMergeProvider,
    PortageRunnerConfig, Scheduler, StagedBuild,
};
use mortis_plan::{ActionKind, ExecOptions, PreservedLib};
use mortis_store::config::PortageConfig;
use mortis_store::digest::HashAlgo;
use mortis_store::packages::parse_packages;

use common::gpkg::{
    DEMO_INFO_FILE, PkgItem, build_elf64_le, build_gpkg, local_binpkg_entry, make_caps,
    make_merge_config, make_no_python_native_provider, mock_finalize_provider,
    solver_data_with_binpkgs,
};
use common::{
    RealPortageEnv, StaticProbe, TraceState, action, ample_metrics, clean_python_cmd,
    has_python_portage, plan, rt, temp_dir,
};

fn write_exec_stub(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

fn write_fake_xpak(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut bytes = b"fake-tar-payload".to_vec();
    bytes.extend_from_slice(b"XPAKSTOP\x00\x00\x00\x00STOP");
    fs::write(path, bytes).unwrap();
}

fn write_consolidated_vdb(dir: &Path, kvs: &[(&str, &str)]) {
    fs::create_dir_all(dir).unwrap();
    let meta_path = dir.join("metadata");
    let mut body = String::from("#format=1\n");
    for (k, v) in kvs {
        body.push_str(k);
        body.push('=');
        body.push_str(v);
        body.push('\n');
    }
    fs::write(&meta_path, &body).unwrap();
    let st = fs::metadata(dir).unwrap();
    let mtime_ns = i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec());
    body.push_str(&format!("#dir_mtime={mtime_ns}\n"));
    fs::write(&meta_path, &body).unwrap();
}

fn binpkg_task(
    cpv: &str,
    pkg_path: PathBuf,
    build_id: Option<u64>,
    binhost: Option<&str>,
) -> BinpkgMergeTask {
    BinpkgMergeTask {
        cpv: cpv.to_owned(),
        slot: "0".into(),
        pkg_path,
        build_id,
        repo: None,
        binhost: binhost.map(str::to_owned),
    }
}

fn build_real_binpkg(
    fmt: &str,
    pkg_path: &Path,
    cpv: &str,
    defined_phases: &str,
    env_body: &str,
    payload_rel: &str,
    payload_body: &str,
) {
    let script = r#"
import bz2, os, sys, tarfile, tempfile, portage
fmt, pkg_path, cpv, phases, env_body, rel, body = sys.argv[1:8]
cat, pf = portage.catsplit(cpv)
os.makedirs(os.path.dirname(pkg_path), exist_ok=True)
with tempfile.TemporaryDirectory() as td:
    img = os.path.join(td, "img")
    os.makedirs(os.path.dirname(os.path.join(img, rel)), exist_ok=True)
    with open(os.path.join(img, rel), "w", encoding="utf-8") as f:
        f.write(body)
    meta = {
        "CATEGORY": f"{cat}\n".encode(),
        "PF": f"{pf}\n".encode(),
        "SLOT": b"0\n",
        "EAPI": b"8\n",
        "USE": b"amd64\n",
        "DEFINED_PHASES": f"{phases}\n".encode(),
        f"{pf}.ebuild": f"EAPI=8\nDESCRIPTION=test\nSLOT=0\n{env_body}\n".encode(),
        "environment.bz2": bz2.compress(
            f'CATEGORY="{cat}"\nPF="{pf}"\nSLOT="0"\nEAPI="8"\n{env_body}\n'.encode()
        ),
    }
    if fmt == "gpkg":
        settings = portage.config(clone=portage.settings)
        settings["BINPKG_COMPRESS"] = "gzip"
        portage.gpkg.gpkg(settings, cpv, pkg_path).compress(img, meta)
    else:
        binfo = os.path.join(td, "binfo")
        os.makedirs(binfo, exist_ok=True)
        for k, v in meta.items():
            with open(os.path.join(binfo, k), "wb") as f:
                f.write(v)
        with tarfile.open(pkg_path, "w:bz2") as tf:
            tf.add(os.path.join(img, rel), arcname=rel)
        portage.xpak.tbz2(pkg_path).recompose(binfo, cleanup=0)
"#;
    let out = clean_python_cmd()
        .args(["-c", script, fmt])
        .arg(pkg_path)
        .arg(cpv)
        .arg(defined_phases)
        .arg(env_body)
        .arg(payload_rel)
        .arg(payload_body)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "build_real_binpkg({fmt}) failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn vdb1_xpak_rejected_under_signature_policy_and_package_env_in_native_and_portage() {
    let dir = temp_dir("vdb1-xpak-sig");
    let root = dir.join("root");
    fs::create_dir_all(&root).unwrap();
    let tbz2 = dir.join("demo-1.0.tbz2");
    let disguised = dir.join("disguised-1.0.gpkg.tar");
    write_fake_xpak(&tbz2);
    write_fake_xpak(&disguised);

    let make_native = |cfg: &PortageConfig| -> NativeMergeProvider {
        let mut cfg_copy = cfg.clone();
        cfg_copy.root = root.clone();
        cfg_copy.config_root = root.clone();
        NativeMergeProvider::from_config(&cfg_copy, None)
    };

    let rt = rt();
    // 1. Global FEATURES=binpkg-request-signature rejects BOTH .tbz2 and disguised XPAKSTOP.
    let mut cfg_req = PortageConfig {
        root: root.clone(),
        config_root: root.clone(),
        ..PortageConfig::default()
    };
    cfg_req.features.insert("binpkg-request-signature".into());
    let p_req = make_native(&cfg_req);
    for pkg in [&tbz2, &disguised] {
        let err = rt
            .block_on(p_req.merge_binpkg(&binpkg_task(
                "app-misc/demo-1.0",
                pkg.clone(),
                None,
                Some("binhost"),
            )))
            .unwrap_err();
        assert!(
            err.to_string().contains("xpak/tbz2"),
            "expected xpak rejection for {}: {err}",
            pkg.display()
        );
    }

    // 2. binrepos.conf verify-signature = true rejects .tbz2.
    let mut cfg_repo = PortageConfig {
        root: root.clone(),
        config_root: root.clone(),
        ..PortageConfig::default()
    };
    cfg_repo.binrepos.push(mortis_store::config::BinrepoConfig {
        name: "signed-binhost".into(),
        sync_uri: "https://example.invalid/bin".into(),
        location: None,
        priority: 10,
        verify_signature: Some(true),
        frozen: false,
        ..Default::default()
    });
    let p_repo = make_native(&cfg_repo);
    let err = rt
        .block_on(p_repo.merge_binpkg(&binpkg_task(
            "app-misc/demo-1.0",
            tbz2.clone(),
            None,
            Some("signed-binhost"),
        )))
        .unwrap_err();
    assert!(err.to_string().contains("xpak/tbz2"), "{err}");

    // 3. Per-package /etc/portage/package.env FEATURES="binpkg-request-signature" rejects .tbz2!
    let mut cfg_penv = PortageConfig {
        root: root.clone(),
        config_root: root.clone(),
        ..PortageConfig::default()
    };
    cfg_penv
        .user_package_env
        .push(("app-misc/demo".into(), vec!["reqsig.conf".into()]));
    cfg_penv.env_files.insert(
        "reqsig.conf".into(),
        BTreeMap::from([("FEATURES".into(), "binpkg-request-signature".into())]),
    );
    let p_penv = make_native(&cfg_penv);
    let err = rt
        .block_on(p_penv.merge_binpkg(&binpkg_task("app-misc/demo-1.0", tbz2, None, None)))
        .unwrap_err();
    assert!(err.to_string().contains("xpak/tbz2"), "{err}");

    // 4. Real Portage merge_helper.py (--merge=portage) ALSO rejects real .tbz2 under
    //    (a) verify_signature=true and (b) per-package package.env FEATURES=binpkg-request-signature,
    //    without injecting into Packages.
    if has_python_portage() {
        let env = RealPortageEnv::new("vdb1-portage-xpak", "").with_main_repo();
        let pkgdir = env.dir.join("pkgs");
        let real_tbz2 = pkgdir.join("app-misc/xpakdemo-1.0.tbz2");
        build_real_binpkg(
            "xpak",
            &real_tbz2,
            "app-misc/xpakdemo-1.0",
            "-",
            "",
            "usr/bin/xpak",
            "hi\n",
        );

        // (a) verify_signature = Some(true)
        let prov_verify = PortageMergeProvider::new(PortageMergeConfig {
            python_bin: env.clean_python_bin(),
            config_root: env.cfg_root.clone(),
            root: env.root.clone(),
            eprefix: String::new(),
            binrepo_verify_signature: BTreeMap::from([("strict".into(), Some(true))]),
            portage_tmpdir: None,
        });
        let err = rt
            .block_on(prov_verify.merge_binpkg(&binpkg_task(
                "app-misc/xpakdemo-1.0",
                real_tbz2.clone(),
                None,
                Some("strict"),
            )))
            .unwrap_err();
        assert!(err.to_string().contains("xpak/tbz2"), "{err}");
        assert!(!env.root.join("usr/bin/xpak").exists());
        assert!(
            !pkgdir.join("Packages").exists(),
            "rejected xpak must not be injected into PKGDIR/Packages"
        );

        // (b) per-package package.env FEATURES="binpkg-request-signature"
        fs::create_dir_all(env.cfg_root.join("etc/portage/env")).unwrap();
        fs::write(
            env.cfg_root.join("etc/portage/env/reqsig.conf"),
            "FEATURES=\"binpkg-request-signature\"\n",
        )
        .unwrap();
        fs::write(
            env.cfg_root.join("etc/portage/package.env"),
            "app-misc/xpakdemo reqsig.conf\n",
        )
        .unwrap();
        let prov_penv = env.portage_provider();
        let err = rt
            .block_on(prov_penv.merge_binpkg(&binpkg_task(
                "app-misc/xpakdemo-1.0",
                real_tbz2,
                None,
                None,
            )))
            .unwrap_err();
        assert!(err.to_string().contains("xpak/tbz2"), "{err}");
        assert!(!env.root.join("usr/bin/xpak").exists());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vdb4_eprefix_preserved_libs_and_info_dirs_do_not_double_eprefix() {
    let dir = temp_dir("vdb4-eprefix");
    let root = dir.join("root");
    let eroot = root.join("opt/gentoo");
    let tmpdir = dir.join("tmp");
    fs::create_dir_all(eroot.join("usr/lib64")).unwrap();
    fs::create_dir_all(eroot.join("var/lib/portage")).unwrap();
    fs::create_dir_all(eroot.join("etc")).unwrap();
    fs::create_dir_all(eroot.join("usr/share/info")).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    // Gentoo Prefix profile.env carries EPREFIX-prefixed INFOPATH.
    fs::write(
        eroot.join("etc/profile.env"),
        "export INFOPATH='/opt/gentoo/usr/share/info'\n",
    )
    .unwrap();
    fs::write(eroot.join("usr/share/info/demo.info"), DEMO_INFO_FILE).unwrap();

    let mut cfg = make_merge_config(&root, &root, &tmpdir);
    cfg.eroot = eroot.clone();
    cfg.vdb_dir = eroot.join("var/db/pkg");
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent/must-not-spawn"),
        config_root: root.clone(),
        root: root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let provider = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false);

    // Stage a zero-hook merge touching usr/share/info so touched_info_dir is set too.
    let info_pkg = build_gpkg(
        &dir.join("pkgs/app-misc/prefinfo-1.0.gpkg.tar"),
        "app-misc/prefinfo-1.0",
        "0",
        &[("EPREFIX", "/opt/gentoo\n")],
        &[PkgItem::File(
            "opt/gentoo/usr/share/info/pref.info",
            0o644,
            DEMO_INFO_FILE,
        )],
    );
    let rt = rt();
    rt.block_on(provider.merge_binpkg(&BinpkgMergeTask {
        cpv: "app-misc/prefinfo-1.0".into(),
        slot: "0".into(),
        pkg_path: info_pkg,
        build_id: None,
        repo: None,
        binhost: None,
    }))
    .unwrap();

    // Seed preserved_libs_registry AFTER merge_binpkg (which prunes unreferenced libs)
    // so finalize_wave exercises `read_preserved_libs_for_root(&cfg.root, &cfg.eroot)`.
    let lib_bytes = build_elf64_le(3, Some("libpref.so.1"), &[]);
    fs::write(eroot.join("usr/lib64/libpref.so.1"), &lib_bytes).unwrap();
    fs::write(
        eroot.join("var/lib/portage/preserved_libs_registry"),
        "{\n  \"dev-libs/pref:0\": [\n    \"dev-libs/pref-1.0\",\n    \"1\",\n    [\n      \"/opt/gentoo/usr/lib64/libpref.so.1\"\n    ]\n  ]\n}\n",
    )
    .unwrap();

    let fin = rt
        .block_on(provider.finalize_wave(
            &[MergedSummary {
                cpv: "app-misc/prefinfo-1.0".into(),
                slot: "0".into(),
                record_world: true,
                world_atom: Some("app-misc/prefinfo".into()),
            }],
            &[],
        ))
        .unwrap();

    assert_eq!(
        fin.preserved_libs,
        vec![PreservedLib {
            cpv: "dev-libs/pref-1.0".into(),
            paths: vec!["/opt/gentoo/usr/lib64/libpref.so.1".into()],
        }],
        "EPREFIX must not be doubled when loading preserved_libs_registry"
    );
    assert_eq!(
        fs::read_to_string(eroot.join("var/lib/portage/world")).unwrap(),
        "app-misc/prefinfo\n"
    );
    if Path::new("/usr/bin/install-info").exists() {
        assert!(
            eroot.join("usr/share/info/dir").is_file(),
            "INFOPATH with EPREFIX must not double EPREFIX during info dir regen"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vdb5_and_vdb10_pkgdir_index_consolidated_metadata_sha1_gz_cleanup_and_fail_closed() {
    let dir = temp_dir("vdb5-vdb10");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgdir = dir.join("pkgs");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    let pkg1 = build_gpkg(
        &pkgdir.join("app-misc/idxone/idxone-1.0-2.gpkg.tar"),
        "app-misc/idxone-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/idxone", 0o755, b"#!/bin/sh\n")],
    );
    // Seed a stale Packages.gz to verify it is unlinked when Packages is rewritten.
    let gz_path = pkgdir.join("Packages.gz");
    fs::write(&gz_path, b"stale-gzip").unwrap();

    let mut cfg = make_merge_config(&root, &root, &tmpdir);
    cfg.eroot = root.clone();
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent"),
        config_root: root.clone(),
        root: root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let provider = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false)
        .with_pkgdir(&pkgdir)
        .with_chost(Some("x86_64-pc-linux-gnu".into()));

    let rt = rt();
    rt.block_on(provider.merge_binpkg(&BinpkgMergeTask {
        cpv: "app-misc/idxone-1.0".into(),
        slot: "0".into(),
        pkg_path: pkg1.clone(),
        build_id: Some(2),
        repo: Some("gentoo".into()),
        binhost: None,
    }))
    .unwrap();

    // VDB was written in consolidated `#format=1` metadata format by mortis-merge!
    let vdb_dir = root.join("var/db/pkg/app-misc/idxone-1.0");
    assert!(vdb_dir.join("metadata").is_file());
    assert!(
        !gz_path.exists(),
        "stale Packages.gz must be unlinked after writing Packages"
    );

    let index_path = pkgdir.join("Packages");
    let parsed = parse_packages(&fs::read_to_string(&index_path).unwrap()).unwrap();
    assert_eq!(parsed.packages.len(), 1);
    let stanza = &parsed.packages[0];
    let pkg_bytes = fs::read(&pkg1).unwrap();
    assert_eq!(
        stanza.get("SHA1").map(String::as_str),
        Some(HashAlgo::Sha1.hex_digest(&pkg_bytes).as_str()),
        "Packages stanza must include accurate SHA1 digest"
    );
    assert_eq!(
        stanza.get("MD5").map(String::as_str),
        Some(HashAlgo::Md5.hex_digest(&pkg_bytes).as_str())
    );
    assert_eq!(stanza.get("EAPI").map(String::as_str), Some("8"));
    assert_eq!(stanza.get("SLOT").map(String::as_str), Some("0"));

    // Fail closed 1: PGP-clearsigned Packages must NEVER be stripped or overwritten!
    let signed_content = concat!(
        "-----BEGIN PGP SIGNED MESSAGE-----\n",
        "Hash: SHA512\n\n",
        "VERSION: 0\n\n",
        "CPV: app-misc/existing-1.0\n",
        "SIZE: 10\n",
        "SHA1: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        "-----BEGIN PGP SIGNATURE-----\n",
        "fake-armored-signature\n",
        "-----END PGP SIGNATURE-----\n",
    );
    fs::write(&index_path, signed_content).unwrap();
    let pkg2 = build_gpkg(
        &pkgdir.join("app-misc/idxtwo/idxtwo-1.0-1.gpkg.tar"),
        "app-misc/idxtwo-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/idxtwo", 0o755, b"#!/bin/sh\n")],
    );
    rt.block_on(provider.merge_binpkg(&BinpkgMergeTask {
        cpv: "app-misc/idxtwo-1.0".into(),
        slot: "0".into(),
        pkg_path: pkg2.clone(),
        build_id: Some(1),
        repo: None,
        binhost: None,
    }))
    .unwrap();
    assert_eq!(
        fs::read_to_string(&index_path).unwrap(),
        signed_content,
        "PGP-clearsigned Packages must remain untouched"
    );

    // Fail closed 2: Corrupt non-empty Packages must NEVER be wiped!
    let corrupt_content = "corrupt garbage without key-value headers\n";
    fs::write(&index_path, corrupt_content).unwrap();
    let pkg3 = build_gpkg(
        &pkgdir.join("app-misc/idxthree/idxthree-1.0-1.gpkg.tar"),
        "app-misc/idxthree-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/idxthree", 0o755, b"#!/bin/sh\n")],
    );
    rt.block_on(provider.merge_binpkg(&BinpkgMergeTask {
        cpv: "app-misc/idxthree-1.0".into(),
        slot: "0".into(),
        pkg_path: pkg3,
        build_id: Some(1),
        repo: None,
        binhost: None,
    }))
    .unwrap();
    assert_eq!(
        fs::read_to_string(&index_path).unwrap(),
        corrupt_content,
        "corrupt Packages must not be wiped on parse error"
    );

    // VDB-5 (merge_helper.py): `_read_metadata_dir` reads consolidated-only `#format=1`
    // VDB dirs and falls back to individual files when `#dir_mtime` is stale.
    if has_python_portage() {
        let cons_dir = dir.join("cons-vdb/dev-lang/python-3.13.1");
        write_consolidated_vdb(
            &cons_dir,
            &[
                ("SLOT", "3.13/3.13"),
                ("EAPI", "8"),
                ("USE", "ssl"),
                ("repository", "myrepo"),
            ],
        );
        let helper_src = common::combined_merge_script("src/merge_helper.py");
        let py_script = r#"
import os, sys, portage
ns = {}
exec(compile(sys.argv[1], 'merge_helper.py', 'exec'), ns)
md = ns['_read_metadata_dir'](portage, sys.argv[2], 'dev-lang/python-3.13.1')
assert md['SLOT'] == '3.13/3.13', md
assert md['EAPI'] == '8', md
assert md['repository'] == 'myrepo', md
st = os.stat(sys.argv[2])
with open(os.path.join(sys.argv[2], 'SLOT'), 'w', encoding='utf-8') as f:
    f.write('99\n')
os.utime(sys.argv[2], ns=(st.st_atime_ns, st.st_mtime_ns + 5000))
md2 = ns['_read_metadata_dir'](portage, sys.argv[2], 'dev-lang/python-3.13.1')
assert md2['SLOT'] == '99', md2
assert md2['repository'] == '', md2
"#;
        let py = clean_python_cmd()
            .args(["-c", py_script])
            .arg(&helper_src)
            .arg(&cons_dir)
            .output()
            .unwrap();
        assert!(
            py.status.success(),
            "merge_helper.py _read_metadata_dir check failed: {}",
            String::from_utf8_lossy(&py.stderr)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vdb7_native_merge_flushes_env_update_and_ldconfig_mid_wave() {
    let dir = temp_dir("vdb7-midwave");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgs = dir.join("pkgs");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    // Part A: Shared-library merge runs HOST `/sbin/ldconfig -X -r <root>`
    // IMMEDIATELY during merge (BEFORE finalize_wave is called) with ZERO Python,
    // and NEVER executes the guest `<eroot>/sbin/ldconfig` binary (`VDB-7`, `SEC-5`).
    let guest_pwn_log = dir.join("guest-ldconfig-must-not-run.log");
    write_exec_stub(
        &root.join("sbin/ldconfig"),
        &format!(
            "#!/bin/sh\necho GUEST_RAN > \"{}\"\n",
            guest_pwn_log.display()
        ),
    );
    let lib_bytes = build_elf64_le(3, Some("libmid.so.1"), &[]);
    let p_lib = build_gpkg(
        &pkgs.join("dev-libs/midlib-1.0.gpkg.tar"),
        "dev-libs/midlib-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/lib64/libmid.so.1", 0o755, &lib_bytes)],
    );
    let pure_prov = make_no_python_native_provider(&root, &root, &tmpdir);
    let rt = rt();
    rt.block_on(pure_prov.merge_binpkg(&BinpkgMergeTask {
        cpv: "dev-libs/midlib-1.0".into(),
        slot: "0".into(),
        pkg_path: p_lib,
        build_id: None,
        repo: None,
        binhost: None,
    }))
    .unwrap();
    assert!(
        !guest_pwn_log.exists(),
        "SEC-5: guest <eroot>/sbin/ldconfig must NEVER be executed on host"
    );
    if Path::new("/sbin/ldconfig").is_file() {
        assert!(
            root.join("etc/ld.so.cache").is_file(),
            "host ldconfig must flush immediately on shared-lib merge before finalize_wave"
        );
    }

    // Part B: Merging `/etc/env.d/` flushes `env-update` immediately BEFORE the
    // second package in the same wave merges!
    let root2 = dir.join("root2");
    fs::create_dir_all(&root2).unwrap();
    let p_envd = build_gpkg(
        &pkgs.join("app-misc/env1-1.0.gpkg.tar"),
        "app-misc/env1-1.0",
        "0",
        &[],
        &[PkgItem::File(
            "etc/env.d/99midwave",
            0o644,
            b"LDPATH=\"/usr/lib64/custom\"\n",
        )],
    );
    let (mock_prov, daemon_log) = mock_finalize_provider(&dir, &root2, &tmpdir, "app-misc/env1");
    rt.block_on(mock_prov.merge_binpkg(&BinpkgMergeTask {
        cpv: "app-misc/env1-1.0".into(),
        slot: "0".into(),
        pkg_path: p_envd,
        build_id: None,
        repo: None,
        binhost: None,
    }))
    .unwrap();
    let mid_cmds: Vec<String> = fs::read_to_string(&daemon_log)
        .unwrap()
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["cmd"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        mid_cmds,
        vec!["env-update"],
        "env-update must flush immediately on env.d merge before finalize_wave"
    );
    rt.block_on(mock_prov.finalize_wave(&[], &[])).unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vdb8_packdebug_preserves_tarball_and_honors_package_env() {
    let dir = temp_dir("vdb8-packdebug");
    let tmpdir = dir.join("tmp");
    let pkgdir = dir.join("pkgs");
    fs::create_dir_all(&tmpdir).unwrap();
    fs::create_dir_all(&pkgdir).unwrap();

    let pkg_saw_debug = dir.join("pkg-saw-debug.txt");
    let fake_ebuild = dir.join("fake-ebuild.sh");
    let bdir = tmpdir.join("portage/app-misc/dbgdemo-1.0");
    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         BDIR=\"{}\"\n\
         IMG=\"$BDIR/image\"\n\
         BINFO=\"$BDIR/build-info\"\n\
         shift\n\
         for ph in \"$@\"; do\n\
           if [ \"$ph\" = \"install\" ]; then\n\
             mkdir -p \"$IMG/usr/bin\" \"$IMG/usr/lib/debug/usr/bin\" \"$IMG/usr/src/debug/dbgdemo\" \"$BINFO\" \"$BDIR/temp\"\n\
             printf 'bin' > \"$IMG/usr/bin/dbgdemo\"\n\
             printf 'dbg' > \"$IMG/usr/lib/debug/usr/bin/dbgdemo.debug\"\n\
             printf 'src' > \"$IMG/usr/src/debug/dbgdemo/main.c\"\n\
             printf '4\\n' > \"$BINFO/BUILD_ID\"\n\
           elif [ \"$ph\" = \"package\" ]; then\n\
             if [ -d \"$IMG/usr/lib/debug\" ] || [ -d \"$IMG/usr/src/debug\" ]; then\n\
               printf 'DEBUG_PRESENT\\n' > \"{}\"\n\
             else\n\
               printf 'DEBUG_MASKED\\n' > \"{}\"\n\
             fi\n\
           fi\n\
         done\n",
        bdir.display(),
        pkg_saw_debug.display(),
        pkg_saw_debug.display()
    );
    write_exec_stub(&fake_ebuild, &script);

    let run_case = |cfg: PortageConfig, label: &str| -> (StagedBuild, String) {
        let _ = fs::remove_dir_all(&bdir);
        let _ = fs::remove_file(&pkg_saw_debug);
        let runner = PortageBuildRunner::new(PortageRunnerConfig {
            ebuild_bin: fake_ebuild.clone(),
            config_root: dir.join("cfg"),
            root: dir.join("root"),
            portage_tmpdir: tmpdir.clone(),
            log_dir: dir.join(format!("logs-{label}")),
            portage_config: Some(cfg),
        });
        let task = BuildTask {
            cpv: "app-misc/dbgdemo-1.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("dbgdemo-1.0.ebuild"),
            repo: Some("gentoo".into()),
            defined_phases: vec!["install".into()],
            ..BuildTask::default()
        };
        let staged = rt()
            .block_on(runner.build(
                &task,
                &BuildEnv::default(),
                None,
                Arc::new(mortis_exec::BuildRuntimeHandle::default()),
                tokio::sync::watch::channel(false).1,
            ))
            .unwrap();
        let saw = fs::read_to_string(&pkg_saw_debug)
            .unwrap()
            .trim()
            .to_owned();
        (staged, saw)
    };

    let make_pd_cfg = |global_pd: bool, pkg_env_feat: Option<&str>| -> PortageConfig {
        let mut cfg = PortageConfig {
            pkgdir: pkgdir.clone(),
            ..PortageConfig::default()
        };
        cfg.vars.insert(
            "PORTAGE_TMPDIR".into(),
            tmpdir.to_string_lossy().into_owned(),
        );
        cfg.features.insert("buildpkg".into());
        if global_pd {
            cfg.features.insert("packdebug".into());
        }
        if let Some(feat) = pkg_env_feat {
            cfg.user_package_env
                .push(("app-misc/dbgdemo".into(), vec!["pd.conf".into()]));
            cfg.env_files.insert(
                "pd.conf".into(),
                BTreeMap::from([("FEATURES".into(), feat.into())]),
            );
        }
        cfg
    };

    // Case 1: Global FEATURES="buildpkg packdebug" -> binpkg excludes debug, image keeps
    // unmasked debug files AND generates `.tarball/app-misc/dbgdemo/dbgdemo-1.0-4-debug.tar.xz`!
    let (staged1, saw1) = run_case(make_pd_cfg(true, None), "global");
    assert_eq!(saw1, "DEBUG_MASKED");
    let img1 = staged1.image_dir.unwrap();
    assert!(img1.join("usr/lib/debug/usr/bin/dbgdemo.debug").is_file());
    assert!(img1.join("usr/src/debug/dbgdemo/main.c").is_file());
    let tarball = img1.join("usr/lib/debug/.tarball/app-misc/dbgdemo/dbgdemo-1.0-4-debug.tar.xz");
    assert!(tarball.is_file(), "packdebug .tarball must exist");
    let list = Command::new("tar")
        .env_remove("TAR_OPTIONS")
        .env_remove("XZ_OPT")
        .env_remove("XZ_DEFAULTS")
        .args(["-tJf"])
        .arg(&tarball)
        .output()
        .unwrap();
    assert!(list.status.success());
    let members = String::from_utf8_lossy(&list.stdout);
    assert!(
        members.contains("usr/lib/debug/usr/bin/dbgdemo.debug"),
        "{members}"
    );
    assert!(
        members.contains("usr/src/debug/dbgdemo/main.c"),
        "{members}"
    );

    // Case 2: Per-package package.env enables `packdebug` when global lacks it.
    let (staged2, saw2) = run_case(make_pd_cfg(false, Some("packdebug")), "penv-on");
    assert_eq!(saw2, "DEBUG_MASKED");
    assert!(
        staged2
            .image_dir
            .unwrap()
            .join("usr/lib/debug/.tarball/app-misc/dbgdemo/dbgdemo-1.0-4-debug.tar.xz")
            .is_file()
    );

    // Case 3: Per-package package.env `-packdebug` disables global `packdebug`.
    let (staged3, saw3) = run_case(make_pd_cfg(true, Some("-packdebug")), "penv-off");
    assert_eq!(saw3, "DEBUG_PRESENT");
    assert!(
        !staged3
            .image_dir
            .unwrap()
            .join("usr/lib/debug/.tarball")
            .exists()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vdb11_world_sets_recording_deselect_and_symlink_preservation() {
    let dir = temp_dir("vdb11-world-sets");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let pkgs = dir.join("pkgs");
    fs::create_dir_all(root.join("var/lib/portage")).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    // Symlink BOTH world and world_sets to ROOT-confined target files (testing
    // both an absolute in-root symlink and a relative in-root symlink).
    let linked_dir = root.join("etc/portage-linked");
    fs::create_dir_all(&linked_dir).unwrap();
    let real_world = linked_dir.join("linked-world");
    let real_world_sets = linked_dir.join("linked-world-sets");
    fs::write(&real_world, "sys-apps/existing\n").unwrap();
    fs::write(&real_world_sets, "@old-set\n").unwrap();
    let world_link = root.join("var/lib/portage/world");
    let sets_link = root.join("var/lib/portage/world_sets");
    symlink("/etc/portage-linked/linked-world", &world_link).unwrap();
    symlink("../../../etc/portage-linked/linked-world-sets", &sets_link).unwrap();

    let p_foo = build_gpkg(
        &pkgs.join("app-misc/foo-1.0.gpkg.tar"),
        "app-misc/foo-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/foo", 0o755, b"#!/bin/sh\n")],
    );
    let data = solver_data_with_binpkgs(
        &root,
        &tmpdir,
        vec![local_binpkg_entry("app-misc/foo-1.0", "0", p_foo)],
    );
    let provider = make_no_python_native_provider(&root, &root, &tmpdir);
    let trace = TraceState::new();
    let caps = make_caps(
        &trace,
        Arc::clone(&provider) as Arc<dyn MergeProvider>,
        StaticProbe::new(ample_metrics()),
        vec![
            "@world".into(),
            "@system".into(),
            "@preserved-rebuild".into(),
            "@my-tools".into(),
            "app-misc/foo".into(),
        ],
        Vec::new(),
    );
    let sched = Scheduler::new(ExecOptions::default(), Arc::new(AtomicBool::new(false)));
    let rep = rt()
        .block_on(sched.run(
            &data,
            &plan(vec![action(ActionKind::Binpkg, "app-misc/foo-1.0")]),
            &caps,
        ))
        .unwrap();
    assert!(rep.is_success());

    // Symlinks must be preserved (NOT replaced with regular files)!
    assert!(
        fs::symlink_metadata(&world_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        fs::symlink_metadata(&sets_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(&real_world).unwrap(),
        "app-misc/foo\nsys-apps/existing\n"
    );
    assert_eq!(
        fs::read_to_string(&real_world_sets).unwrap(),
        "@my-tools\n@old-set\n",
        "only user set @my-tools must be added to world_sets (never @world/@system/@preserved-rebuild)"
    );
    assert_eq!(rep.recorded_world, vec!["app-misc/foo", "@my-tools"]);

    // Deselecting `@old-set` removes it from `world_sets` while keeping the symlink intact!
    let des = rt()
        .block_on(provider.finalize_wave(&[], &["@old-set".to_owned()]))
        .unwrap();
    assert_eq!(des.deselected_world, vec!["@old-set"]);
    assert!(
        fs::symlink_metadata(&sets_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(&real_world_sets).unwrap(), "@my-tools\n");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vdb13_package_env_slot_repo_on_merge_unmerge_and_binpkg_pretend_instprep() {
    let dir = temp_dir("vdb13-penv-binpkg");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    fs::create_dir_all(root.join("etc/scoped")).unwrap();
    fs::write(root.join("etc/scoped/app.conf"), b"user-old\n").unwrap();
    fs::create_dir_all(&tmpdir).unwrap();

    // Configure package.env rule scoped strictly by BOTH `:2` slot AND `::myoverlay` repo!
    let mut cfg = PortageConfig {
        root: root.clone(),
        config_root: root.clone(),
        ..PortageConfig::default()
    };
    cfg.features.insert("binpkg-docompress".into());
    cfg.features.insert("binpkg-dostrip".into());
    cfg.vars.insert("CONFIG_PROTECT".into(), "/etc".into());
    cfg.vars.insert(
        "PORTAGE_TMPDIR".into(),
        tmpdir.to_string_lossy().into_owned(),
    );
    cfg.user_package_env.push((
        "app-misc/scoped:2::myoverlay".into(),
        vec!["scoped.conf".into()],
    ));
    cfg.env_files.insert(
        "scoped.conf".into(),
        BTreeMap::from([
            ("FEATURES".into(), "noclean".into()),
            ("CONFIG_PROTECT_MASK".into(), "/etc/scoped".into()),
        ]),
    );
    let provider = NativeMergeProvider::from_config(&cfg, None);

    // 1. merge_ebuild reads `repository` from build-info so `:2::myoverlay` matches!
    let build_dir = dir.join("work/scoped-1.0");
    let image_dir = build_dir.join("image");
    let build_info = build_dir.join("build-info");
    fs::create_dir_all(image_dir.join("etc/scoped")).unwrap();
    fs::create_dir_all(&build_info).unwrap();
    fs::write(image_dir.join("etc/scoped/app.conf"), b"pkg-new\n").unwrap();
    for (k, v) in [
        ("CATEGORY", "app-misc"),
        ("PF", "scoped-1.0"),
        ("SLOT", "2"),
        ("EAPI", "8"),
        ("repository", "myoverlay"),
        ("DEFINED_PHASES", "install"),
    ] {
        fs::write(build_info.join(k), format!("{v}\n")).unwrap();
    }

    let rt = rt();
    rt.block_on(provider.merge_ebuild(&StagedBuild {
        cpv: "app-misc/scoped-1.0".into(),
        slot: "2".into(),
        ebuild_path: dir.join("scoped-1.0.ebuild"),
        image_dir: Some(image_dir),
        build_dir: Some(build_dir.clone()),
        log_path: None,
        elapsed_ms: 1,
    }))
    .unwrap();
    assert!(
        build_dir.is_dir(),
        "package.env FEATURES=noclean scoped to ::myoverlay must preserve build_dir"
    );
    assert_eq!(
        fs::read(root.join("etc/scoped/app.conf")).unwrap(),
        b"pkg-new\n",
        "package.env CONFIG_PROTECT_MASK scoped to ::myoverlay must overwrite /etc/scoped/app.conf"
    );

    // 2. unmerge reads `(SLOT, repository)` from consolidated `#format=1` VDB metadata!
    // Replace individual VDB files with consolidated-only metadata and verify a
    // `:2::myoverlay` package.env CONFIG_PROTECT rule protects a modified file on unmerge.
    let vdb_dir = root.join("var/db/pkg/app-misc/scoped-1.0");
    for f in ["SLOT", "repository", "EAPI", "DEFINED_PHASES"] {
        let _ = fs::remove_file(vdb_dir.join(f));
    }
    write_consolidated_vdb(
        &vdb_dir,
        &[
            ("SLOT", "2"),
            ("repository", "myoverlay"),
            ("EAPI", "8"),
            ("DEFINED_PHASES", "install"),
        ],
    );
    // Modify /etc/scoped/app.conf so digest differs from VDB CONTENTS, then configure
    // package.env for `:2::myoverlay` with CONFIG_PROTECT="/etc/scoped" (clearing mask).
    fs::write(root.join("etc/scoped/app.conf"), b"modified-after-merge\n").unwrap();
    let mut unmerge_cfg = PortageConfig {
        root: root.clone(),
        config_root: root.clone(),
        ..PortageConfig::default()
    };
    unmerge_cfg
        .vars
        .insert("CONFIG_PROTECT".into(), "-*".into());
    unmerge_cfg.vars.insert(
        "PORTAGE_TMPDIR".into(),
        tmpdir.to_string_lossy().into_owned(),
    );
    unmerge_cfg.user_package_env.push((
        "app-misc/scoped:2::myoverlay".into(),
        vec!["keep.conf".into()],
    ));
    unmerge_cfg.env_files.insert(
        "keep.conf".into(),
        BTreeMap::from([("CONFIG_PROTECT".into(), "/etc/scoped".into())]),
    );
    let unmerge_prov = NativeMergeProvider::from_config(&unmerge_cfg, None);
    rt.block_on(unmerge_prov.unmerge("app-misc/scoped-1.0", "test"))
        .unwrap();
    assert_eq!(
        fs::read(root.join("etc/scoped/app.conf")).unwrap(),
        b"modified-after-merge\n",
        "unmerge must read (SLOT, repository) from consolidated VDB and apply package.env CONFIG_PROTECT"
    );

    // 3. Real Portage merge_helper.py:_cmd_merge_binpkg runs pkg_pretend (aborting before ROOT)
    //    and runs instprep when `-binpkg-docompress` is set, plus backfills BUILD_ID.
    if has_python_portage() {
        let env = RealPortageEnv::new(
            "vdb13-binpkg-phases",
            "FEATURES=\"-binpkg-request-signature -binpkg-docompress -binpkg-dostrip\"\n",
        )
        .with_main_repo();
        let prov = env.portage_provider();

        // Failing pkg_pretend MUST abort before unpacking/merging into ROOT!
        let bad_pkg = env.dir.join("pkgs/app-misc/pretendfail-1.0.gpkg.tar");
        build_real_binpkg(
            "gpkg",
            &bad_pkg,
            "app-misc/pretendfail-1.0",
            "pretend",
            "pkg_pretend() { die \"pretend blocked\"; }",
            "usr/bin/never-installed",
            "no\n",
        );
        let err = rt
            .block_on(prov.merge_binpkg(&binpkg_task(
                "app-misc/pretendfail-1.0",
                bad_pkg,
                Some(7),
                None,
            )))
            .unwrap_err();
        assert!(err.to_string().contains("pkg_pretend failed"), "{err}");
        assert!(!env.root.join("usr/bin/never-installed").exists());

        // Passing binpkg with `-binpkg-docompress -binpkg-dostrip` + `build_id: Some(42)`
        // runs instprep cleanly and records BUILD_ID=42 in VDB!
        let ok_pkg = build_gpkg(
            &env.dir.join("pkgs/app-misc/instprepok-1.0.gpkg.tar"),
            "app-misc/instprepok-1.0",
            "0",
            &[],
            &[PkgItem::File("usr/bin/instprepok", 0o755, b"#!/bin/sh\n")],
        );
        rt.block_on(prov.merge_binpkg(&binpkg_task(
            "app-misc/instprepok-1.0",
            ok_pkg,
            Some(42),
            None,
        )))
        .unwrap();
        assert!(env.root.join("usr/bin/instprepok").is_file());
        let bid = fs::read_to_string(env.root.join("var/db/pkg/app-misc/instprepok-1.0/BUILD_ID"))
            .unwrap_or_else(|_| {
                fs::read_to_string(env.root.join("var/db/pkg/app-misc/instprepok-1.0/metadata"))
                    .unwrap()
            });
        assert!(bid.contains("42"), "expected BUILD_ID 42 in VDB: {bid}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vdb15_emerge_log_local_time_and_bare_jobs_stripping() {
    // 1. Bare `-j`, `--jobs`, and `--jobs=` stripped cleanly and clear prior cap.
    assert_eq!(strip_jobs_flag("-j -l8"), "-l8");
    assert_eq!(strip_jobs_flag("--jobs -O"), "-O");
    assert_eq!(strip_jobs_flag("--jobs= -l4"), "-l4");
    assert_eq!(
        strip_jobs_flag("-j8 -j --load-average 4"),
        "--load-average 4"
    );
    assert_eq!(parse_jobs_flag("-j -l8"), None);
    assert_eq!(parse_jobs_flag("-j8 -j"), None);
    assert_eq!(parse_jobs_flag("-j8 --jobs"), None);
    assert_eq!(parse_jobs_flag("-j -j4"), Some(4));

    // 2. EmergeLog writes local time matching host `date -d @<ts> +"%b %d, %Y %T"`.
    let dir = temp_dir("vdb15-emerge-log");
    let log_path = dir.join("emerge.log");
    let log = EmergeLog::open(&log_path);
    log.log_wave_start("--jobs=1 app-misc/demo");
    let first_line = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_owned();
    let (ts_str, rest) = first_line.split_once(": Started emerge on: ").unwrap();
    if let Ok(out) = Command::new("date")
        .args(["-d", &format!("@{ts_str}"), "+%b %d, %Y %T"])
        .env("LC_ALL", "C")
        .output()
        && out.status.success()
    {
        assert_eq!(rest, String::from_utf8_lossy(&out.stdout).trim());
    }

    let _ = fs::remove_dir_all(&dir);
}
