//! Lifecycle hook hardening integration tests for `mortis-merge`:
//! - Non-fatal `prerm`/`postrm` failures during upgrade & standalone unmerge
//! - Shared `prerm -> postrm` temp dir (`mortis-unmerge/...`) & cleanup
//! - `pkg_postinst` VDB mutation refreshing consolidated `#dir_mtime`
//! - Same-FS `rename` preserving live `pkg_preinst` xattrs over PAX xattrs
//! - `INSTALL_MASK` (prefixes, globs, `-negation`, `nodoc|noman|noinfo`, collision avoidance)
//! - Zero-hook `FEATURES=sfperms` (`04755`, `02755`, `06755`, `0755`)
//! - `/etc/portage/bashrc` (`has_user_bashrc`) forcing hooks when `DEFINED_PHASES="-"`
//! - Binpkg `pkg_pretend` & `instprep` fatal abort before touching `/` or VDB

use std::collections::HashSet;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression as GzLevel;
use flate2::write::GzEncoder;
use mortis_merge::elf::{PreservedLibEntry, PreservedLibRegistry};
use mortis_merge::protect::ConfMem;
use mortis_merge::{
    BinpkgMergeInput, LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeFeatures,
    PhaseKind, PhaseRequest, StagedMergeInput,
};
use mortis_store::digest::HashAlgo;
use mortis_store::lock::LockGuard;
use mortis_store::vdb::load_vdb;

const TAR_BLOCK: usize = 512;
const USTAR_MAGIC: &[u8; 8] = b"ustar\x0000";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-hooks-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn in_base(base: &Path, tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = base.join(format!(
            "mortis-hooks-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        fn make_writable(p: &Path) {
            let _ = fs::set_permissions(p, Permissions::from_mode(0o755));
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    if e.file_type().is_ok_and(|t| t.is_dir()) {
                        make_writable(&e.path());
                    }
                }
            }
        }
        make_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_config(base: &Path) -> MergeConfig {
    let root = base.join("root");
    MergeConfig {
        root: root.clone(),
        eroot: root.clone(),
        config_root: base.join("cfg"),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: base.join("tmp"),
        config_protect: vec!["/etc".into()],
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: vec!["security.evm".into()],
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    }
}

type FinalizeEnvCb = Box<dyn Fn(&Path) + Send + Sync>;

struct FlexibleHook<F = fn(&PhaseRequest) -> Result<Vec<String>, MergeError>> {
    calls: Mutex<Vec<PhaseRequest>>,
    finalize_env_calls: Mutex<usize>,
    fail_on: HashSet<PhaseKind>,
    on_call: Option<F>,
    on_finalize_env: Option<FinalizeEnvCb>,
}

impl Default for FlexibleHook {
    fn default() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            finalize_env_calls: Mutex::new(0),
            fail_on: HashSet::new(),
            on_call: None,
            on_finalize_env: None,
        }
    }
}

impl FlexibleHook {
    fn failing(phases: impl IntoIterator<Item = PhaseKind>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            finalize_env_calls: Mutex::new(0),
            fail_on: phases.into_iter().collect(),
            on_call: None,
            on_finalize_env: None,
        }
    }
}

impl<F> FlexibleHook<F>
where
    F: Fn(&PhaseRequest) -> Result<Vec<String>, MergeError> + Send + Sync,
{
    fn with_cb(cb: F) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            finalize_env_calls: Mutex::new(0),
            fail_on: HashSet::new(),
            on_call: Some(cb),
            on_finalize_env: None,
        }
    }

    fn with_finalize_env_cb(mut self, cb: impl Fn(&Path) + Send + Sync + 'static) -> Self {
        self.on_finalize_env = Some(Box::new(cb));
        self
    }
}

impl<F> FlexibleHook<F> {
    fn calls(&self) -> Vec<PhaseRequest> {
        self.calls.lock().unwrap().clone()
    }

    fn finalize_env_calls(&self) -> usize {
        *self.finalize_env_calls.lock().unwrap()
    }
}

impl<F> LifecycleHook for FlexibleHook<F>
where
    F: Fn(&PhaseRequest) -> Result<Vec<String>, MergeError> + Send + Sync,
{
    fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
        self.calls.lock().unwrap().push(req.clone());
        if let Some(cb) = &self.on_call {
            return cb(req);
        }
        if self.fail_on.contains(&req.phase) {
            return Err(MergeError::Hook {
                phase: req.phase.as_str(),
                message: format!("simulated {} failure", req.phase.as_str()),
            });
        }
        Ok(Vec::new())
    }

    fn finalize_env(&self, root: &Path) -> Result<Vec<String>, MergeError> {
        *self.finalize_env_calls.lock().unwrap() += 1;
        if let Some(cb) = &self.on_finalize_env {
            cb(root);
        }
        Ok(Vec::new())
    }
}

fn stage_pkg(
    base: &Path,
    cpv: &str,
    phases: &str,
    files: &[(&str, u32, &[u8])],
) -> StagedMergeInput {
    static TAG: AtomicU64 = AtomicU64::new(0);
    let (cat, pf) = cpv.split_once('/').unwrap();
    let bdir = base.join(format!("stage-{}", TAG.fetch_add(1, Ordering::Relaxed)));
    let (img, bi) = (bdir.join("image"), bdir.join("build-info"));
    fs::create_dir_all(&img).unwrap();
    fs::create_dir_all(&bi).unwrap();
    for (rel, mode, data) in files {
        let p = img.join(rel.trim_start_matches('/'));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        fs::set_permissions(&p, Permissions::from_mode(*mode)).unwrap();
    }
    for (k, v) in [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", "0"),
        ("EAPI", "8"),
        ("DEFINED_PHASES", phases),
    ] {
        fs::write(bi.join(k), format!("{v}\n")).unwrap();
    }
    fs::write(bi.join(format!("{pf}.ebuild")), "EAPI=8\nSLOT=0\n").unwrap();
    let defined = phases
        .split_whitespace()
        .filter(|s| *s != "-")
        .map(str::to_owned)
        .collect();
    StagedMergeInput {
        cpv: cpv.to_owned(),
        slot: "0".into(),
        ebuild_path: Some(bi.join(format!("{pf}.ebuild"))),
        build_dir: bdir,
        image_dir: img,
        build_info_dir: bi,
        defined_phases: defined,
    }
}

#[derive(Default)]
struct TarBuilder(Vec<u8>);

impl TarBuilder {
    fn raw(&mut self, name: &str, typeflag: u8, mode: u32, data: &[u8]) {
        let mut hdr = [0u8; TAR_BLOCK];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000u64).as_bytes());
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..265].copy_from_slice(USTAR_MAGIC);
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        self.0.extend_from_slice(&hdr);
        self.0.extend_from_slice(data);
        let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
        self.0.resize(self.0.len() + pad, 0);
    }

    fn file(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.raw(name, b'0', mode, data);
    }

    fn dir(&mut self, name: &str, mode: u32) {
        self.raw(name, b'5', mode, b"");
    }

    fn pax(&mut self, pairs: &[(&str, &[u8])]) {
        let mut payload = Vec::new();
        for (key, val) in pairs {
            let body_len = key.len() + 1 + val.len() + 1;
            let mut total = body_len + 2;
            while format!("{total} ").len() + body_len != total {
                total = format!("{total} ").len() + body_len;
            }
            payload.extend_from_slice(format!("{total} {key}=").as_bytes());
            payload.extend_from_slice(val);
            payload.push(b'\n');
        }
        self.raw("PaxHeaders/0", b'x', 0o644, &payload);
    }

    fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        self.0
    }
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), GzLevel::fast());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

type GpkgFile<'a> = (&'a str, u32, &'a [u8], &'a [(&'a str, &'a [u8])]);

fn build_gpkg_with_pax(
    dest: &Path,
    cpv: &str,
    phases: &str,
    files: &[GpkgFile<'_>],
) -> BinpkgMergeInput {
    let (cat, pf) = cpv.split_once('/').unwrap();
    let mut meta = TarBuilder::default();
    meta.dir("metadata/", 0o755);
    for (k, v) in [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", "0"),
        ("EAPI", "8"),
        ("DEFINED_PHASES", phases),
    ] {
        meta.file(&format!("metadata/{k}"), 0o644, format!("{v}\n").as_bytes());
    }
    meta.file(&format!("metadata/{pf}.ebuild"), 0o644, b"EAPI=8\nSLOT=0\n");
    let meta_gz = gzip_bytes(&meta.finish());

    let mut img = TarBuilder::default();
    img.dir("image/", 0o755);
    let mut dirs = HashSet::new();
    for (rel, mode, data, pax) in files {
        let trimmed = rel.trim_start_matches('/');
        let mut cur = String::new();
        for comp in Path::new(trimmed)
            .parent()
            .into_iter()
            .flat_map(Path::components)
        {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(&comp.as_os_str().to_string_lossy());
            if dirs.insert(cur.clone()) {
                img.dir(&format!("image/{cur}/"), 0o755);
            }
        }
        if !pax.is_empty() {
            img.pax(pax);
        }
        img.file(&format!("image/{trimmed}"), *mode, data);
    }
    let img_gz = gzip_bytes(&img.finish());

    let manifest = format!(
        "DATA gpkg-1 0 SHA256 {}\nDATA metadata.tar.gz {} SHA256 {}\nDATA image.tar.gz {} SHA256 {}\n",
        HashAlgo::Sha256.hex_digest(b""),
        meta_gz.len(),
        HashAlgo::Sha256.hex_digest(&meta_gz),
        img_gz.len(),
        HashAlgo::Sha256.hex_digest(&img_gz),
    );
    let mut outer = TarBuilder::default();
    outer.file(&format!("{pf}/gpkg-1"), 0o644, b"");
    outer.file(&format!("{pf}/metadata.tar.gz"), 0o644, &meta_gz);
    outer.file(&format!("{pf}/image.tar.gz"), 0o644, &img_gz);
    outer.file(&format!("{pf}/Manifest"), 0o644, manifest.as_bytes());
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(dest, outer.finish()).unwrap();

    BinpkgMergeInput {
        cpv: cpv.to_owned(),
        slot: "0".into(),
        pkg_path: dest.to_path_buf(),
        build_id: Some(1),
        repo: Some("binhost".into()),
        defined_phases: Vec::new(),
    }
}

#[test]
fn nonfatal_prerm_and_postrm_during_upgrade_and_unmerge() {
    let tmp = TempDir::new("nonfatal-rm");
    let cfg = make_config(&tmp.0);
    let ok_hook = FlexibleHook::default();
    MergeEngine::new(&cfg, &ok_hook)
        .merge_staged(&stage_pkg(
            &tmp.0,
            "app-misc/nf-1.0",
            "prerm postrm",
            &[("/usr/bin/old-nf", 0o755, b"v1")],
        ))
        .unwrap();

    // Upgrade 1.0 -> 2.0 while BOTH old prerm and old postrm return errors.
    let fail_rm = FlexibleHook::failing([PhaseKind::Prerm, PhaseKind::Postrm]);
    let eng = MergeEngine::new(&cfg, &fail_rm);
    let res = eng
        .merge_staged(&stage_pkg(
            &tmp.0,
            "app-misc/nf-2.0",
            "prerm postrm",
            &[("/usr/bin/new-nf", 0o755, b"v2")],
        ))
        .unwrap();
    assert_eq!(res.unmerged_old_cpvs, vec!["app-misc/nf-1.0"]);
    assert!(
        res.notices
            .iter()
            .any(|n| n.contains("pkg_prerm warning for app-misc/nf-1.0"))
    );
    assert!(
        res.notices
            .iter()
            .any(|n| n.contains("pkg_postrm warning for app-misc/nf-1.0"))
    );
    assert!(!cfg.root.join("usr/bin/old-nf").exists());
    assert!(cfg.root.join("usr/bin/new-nf").is_file());
    assert!(!cfg.vdb_dir.join("app-misc/nf-1.0").exists());
    assert!(cfg.vdb_dir.join("app-misc/nf-2.0/metadata").is_file());

    // Standalone unmerge of 2.0 with BOTH prerm and postrm failing still finishes cleanly.
    let urep = eng.unmerge("app-misc/nf-2.0", "test").unwrap();
    assert_eq!(urep.removed_files, 1);
    assert!(!cfg.root.join("usr/bin/new-nf").exists());
    assert!(!cfg.vdb_dir.join("app-misc/nf-2.0").exists());
    assert!(
        urep.notices
            .iter()
            .any(|n| n.contains("pkg_prerm warning for app-misc/nf-2.0"))
    );
    assert!(
        urep.notices
            .iter()
            .any(|n| n.contains("pkg_postrm warning for app-misc/nf-2.0"))
    );
}

#[test]
fn shared_unmerge_build_dir_passed_to_prerm_and_postrm_and_cleaned_up() {
    let tmp = TempDir::new("shared-rm-dir");
    let cfg = make_config(&tmp.0);
    let hook = FlexibleHook::default();
    let eng = MergeEngine::new(&cfg, &hook);

    // Zero-hook package never allocates `<tmpdir>/mortis-unmerge`.
    eng.merge_staged(&stage_pkg(
        &tmp.0,
        "app-misc/quiet-1.0",
        "-",
        &[("/usr/bin/q", 0o755, b"1")],
    ))
    .unwrap();
    eng.unmerge("app-misc/quiet-1.0", "test").unwrap();
    assert!(!cfg.tmpdir.join("mortis-unmerge").exists());

    // Package with prerm+postrm shares ONE temp dir between Prerm and Postrm, then cleans up.
    let seen_handoff = Mutex::new(false);
    let handoff_hook = FlexibleHook::with_cb(|req: &PhaseRequest| {
        let bdir = req
            .build_dir
            .as_ref()
            .expect("prerm/postrm must receive shared build_dir");
        assert!(bdir.starts_with(bdir.parent().unwrap()));
        let marker = bdir.join("handoff.txt");
        match req.phase {
            PhaseKind::Prerm => fs::write(&marker, b"passed").unwrap(),
            PhaseKind::Postrm => {
                assert_eq!(fs::read(&marker).unwrap(), b"passed");
                *seen_handoff.lock().unwrap() = true;
            }
            _ => {}
        }
        Ok(Vec::new())
    });
    let eng2 = MergeEngine::new(&cfg, &handoff_hook);
    eng2.merge_staged(&stage_pkg(
        &tmp.0,
        "app-misc/rmshare-1.0",
        "prerm postrm",
        &[("/usr/bin/rs", 0o755, b"1")],
    ))
    .unwrap();
    eng2.merge_staged(&stage_pkg(
        &tmp.0,
        "app-misc/rmshare-2.0",
        "prerm postrm",
        &[("/usr/bin/rs", 0o755, b"2")],
    ))
    .unwrap();
    let calls = handoff_hook.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].phase, PhaseKind::Prerm);
    assert_eq!(calls[1].phase, PhaseKind::Postrm);
    assert_eq!(calls[0].build_dir, calls[1].build_dir);
    let shared_dir = calls[0].build_dir.as_ref().unwrap();
    let rel = shared_dir
        .strip_prefix(&cfg.tmpdir)
        .expect("unmerge build_dir must live under tmpdir");
    let top_name = rel
        .components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .unwrap_or("");
    assert!(
        top_name.starts_with("mortis-unmerge-"),
        "expected unique top-level mortis-unmerge-* dir, got {}",
        shared_dir.display()
    );
    assert!(
        !cfg.tmpdir.join(top_name).exists(),
        "unique mortis-unmerge-* tree must be cleaned up on drop"
    );
    assert!(*seen_handoff.lock().unwrap());
}

#[test]
fn postinst_vdb_mutation_refreshes_dir_mtime_in_metadata() {
    let tmp = TempDir::new("postinst-mtime");
    let cfg = make_config(&tmp.0);
    let hook = FlexibleHook::with_cb(|req: &PhaseRequest| {
        if req.phase == PhaseKind::Postinst {
            let vdb = req.vdb_dir.as_ref().unwrap();
            // Ensure filesystem coarse mtime tick advances before mutating VDB dir.
            std::thread::sleep(std::time::Duration::from_millis(20));
            fs::write(vdb.join("environment.bz2"), b"updated-env").unwrap();
        }
        Ok(Vec::new())
    });
    let eng = MergeEngine::new(&cfg, &hook);
    eng.merge_staged(&stage_pkg(
        &tmp.0,
        "app-misc/envmut-1.0",
        "postinst",
        &[("/usr/bin/em", 0o755, b"ok")],
    ))
    .unwrap();

    let vdb_dir = cfg.vdb_dir.join("app-misc/envmut-1.0");
    let dir_meta = fs::metadata(&vdb_dir).unwrap();
    let expected_ns =
        i128::from(dir_meta.mtime()) * 1_000_000_000 + i128::from(dir_meta.mtime_nsec());
    let metadata_txt = fs::read_to_string(vdb_dir.join("metadata")).unwrap();
    let recorded = metadata_txt
        .lines()
        .find_map(|l| l.strip_prefix("#dir_mtime="))
        .expect("consolidated metadata must contain #dir_mtime")
        .parse::<i128>()
        .unwrap();
    assert_eq!(
        recorded, expected_ns,
        "#dir_mtime must match post-postinst dir"
    );
    let idx = load_vdb(&cfg.root).unwrap();
    assert_eq!(idx.packages.len(), 1);
}

#[test]
fn same_fs_rename_preserves_live_preinst_xattrs_over_pax_archive_xattrs() {
    let py_xattr = |args: &[&str]| {
        Command::new("python3")
            .args(["-I", "-X", "utf8"])
            .args(args)
            .output()
            .expect("python3 available for xattr check")
    };
    let probe_xattr = |dir: &Path| -> bool {
        let p = dir.join(".xattr-probe");
        let _ = fs::write(&p, b"x");
        let ok = py_xattr(&[
            "-c",
            "import os, sys; os.setxattr(sys.argv[1], 'user.mortis.probe', b'1')",
            p.to_str().unwrap(),
        ])
        .status
        .success();
        let _ = fs::remove_file(&p);
        ok
    };

    let tmp_base = if probe_xattr(&std::env::temp_dir()) {
        std::env::temp_dir()
    } else if let Some(target_tmp) = std::env::var_os("CARGO_TARGET_TMPDIR").map(PathBuf::from)
        && target_tmp.is_dir()
        && probe_xattr(&target_tmp)
    {
        target_tmp
    } else {
        eprintln!("skipping xattr rename test: no user.* xattr-capable temp filesystem");
        return;
    };

    let tmp = TempDir::in_base(&tmp_base, "xattr-rename");
    let cfg = make_config(&tmp.0);
    let gpkg = build_gpkg_with_pax(
        &tmp.0.join("pkgs/app-misc/xcap-1.0-1.gpkg.tar"),
        "app-misc/xcap-1.0",
        "preinst",
        &[(
            "/usr/bin/tool",
            0o755,
            b"elf-bytes",
            &[
                ("SCHILY.xattr.user.fcaps", b"archive-stale"),
                ("SCHILY.xattr.user.paxonly", b"from-archive"),
            ],
        )],
    );

    let hook = FlexibleHook::with_cb(|req: &PhaseRequest| {
        if req.phase == PhaseKind::Preinst {
            let target = req.image_dir.as_ref().unwrap().join("usr/bin/tool");
            let status = Command::new("python3")
                    .args([
                        "-I",
                        "-X",
                        "utf8",
                        "-c",
                        "import os, sys; os.setxattr(sys.argv[1], 'user.fcaps', b'from-preinst'); os.setxattr(sys.argv[1], 'user.liveonly', b'live-val')",
                        target.to_str().unwrap(),
                    ])
                    .status()
                    .unwrap();
            assert!(status.success());
        }
        Ok(Vec::new())
    });
    MergeEngine::new(&cfg, &hook).merge_binpkg(&gpkg).unwrap();

    let merged = cfg.root.join("usr/bin/tool");
    let out = py_xattr(&[
        "-c",
        "import os, sys; p=sys.argv[1]; print(os.getxattr(p,'user.fcaps').decode(), os.getxattr(p,'user.liveonly').decode(), os.getxattr(p,'user.paxonly').decode())",
        merged.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "reading merged xattrs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "from-preinst live-val from-archive"
    );
}

#[test]
fn install_mask_prefixes_globs_negation_nodoc_and_collision_avoidance() {
    let tmp = TempDir::new("install-mask");
    let mut cfg = make_config(&tmp.0);
    cfg.install_mask = vec![
        "/usr/share/doc".into(),
        "-/usr/share/doc/keep".into(),
        "*.la".into(),
    ];
    let hook = FlexibleHook::default();
    let eng = MergeEngine::new(&cfg, &hook);

    // Pre-install owner of `/usr/share/doc/clash` so masking it avoids a collision!
    let mut base_cfg = make_config(&tmp.0);
    base_cfg.install_mask.clear();
    MergeEngine::new(&base_cfg, &hook)
        .merge_staged(&stage_pkg(
            &tmp.0,
            "app-misc/owner-1.0",
            "-",
            &[("/usr/share/doc/clash", 0o644, b"owned")],
        ))
        .unwrap();

    eng.merge_staged(&stage_pkg(
        &tmp.0,
        "app-misc/masked-1.0",
        "-",
        &[
            ("/usr/bin/app", 0o755, b"bin"),
            ("/usr/lib64/libfoo.la", 0o644, b"la"),
            ("/usr/share/doc/clash", 0o644, b"would-collide"),
            ("/usr/share/doc/drop/README", 0o644, b"drop"),
            ("/usr/share/doc/keep/NOTICE", 0o644, b"keep-me"),
        ],
    ))
    .unwrap();

    assert!(cfg.root.join("usr/bin/app").is_file());
    assert!(!cfg.root.join("usr/lib64/libfoo.la").exists());
    assert!(!cfg.root.join("usr/share/doc/drop").exists());
    assert_eq!(
        fs::read(cfg.root.join("usr/share/doc/keep/NOTICE")).unwrap(),
        b"keep-me"
    );
    assert_eq!(
        fs::read(cfg.root.join("usr/share/doc/clash")).unwrap(),
        b"owned"
    );

    // nodoc + noman + noinfo prunes all three trees and cleans empty `usr/share`.
    let tmp2 = TempDir::new("nodoc-share");
    let mut cfg2 = make_config(&tmp2.0);
    cfg2.features.nodoc = true;
    cfg2.features.noman = true;
    cfg2.features.noinfo = true;
    MergeEngine::new(&cfg2, &hook)
        .merge_staged(&stage_pkg(
            &tmp2.0,
            "app-misc/slim-1.0",
            "-",
            &[
                ("/usr/bin/slim", 0o755, b"ok"),
                ("/usr/share/doc/a/README", 0o644, b"d"),
                ("/usr/share/man/man1/slim.1", 0o644, b"m"),
                ("/usr/share/info/slim.info", 0o644, b"i"),
            ],
        ))
        .unwrap();
    assert!(cfg2.root.join("usr/bin/slim").is_file());
    assert!(!cfg2.root.join("usr/share").exists());
}

#[test]
fn sfperms_zero_hook_fast_path_masks_suid_and_sgid_bits() {
    let tmp = TempDir::new("sfperms");
    let mut cfg = make_config(&tmp.0);
    cfg.features.sfperms = true;
    let hook = FlexibleHook::default();
    MergeEngine::new(&cfg, &hook)
        .merge_staged(&stage_pkg(
            &tmp.0,
            "app-misc/suidpkg-1.0",
            "-",
            &[
                ("/usr/bin/suid", 0o4755, b"a"),
                ("/usr/bin/sgid", 0o2755, b"b"),
                ("/usr/bin/both", 0o6755, b"c"),
                ("/usr/bin/plain", 0o0755, b"d"),
            ],
        ))
        .unwrap();
    assert!(hook.calls().is_empty(), "sfperms must not require hooks");
    let mode_of = |rel: &str| fs::symlink_metadata(cfg.root.join(rel)).unwrap().mode() & 0o7777;
    assert_eq!(mode_of("usr/bin/suid"), 0o4711);
    assert_eq!(mode_of("usr/bin/sgid"), 0o2751);
    assert_eq!(mode_of("usr/bin/both"), 0o6751);
    assert_eq!(mode_of("usr/bin/plain"), 0o0755);
}

#[test]
fn user_bashrc_fires_all_lifecycle_hooks_even_with_empty_defined_phases() {
    let tmp = TempDir::new("bashrc");
    let mut cfg = make_config(&tmp.0);
    cfg.has_user_bashrc = true;
    let hook = FlexibleHook::default();
    let eng = MergeEngine::new(&cfg, &hook);

    eng.merge_staged(&stage_pkg(
        &tmp.0,
        "app-misc/brc-1.0",
        "-",
        &[("/usr/bin/brc", 0o755, b"1")],
    ))
    .unwrap();
    eng.merge_staged(&stage_pkg(
        &tmp.0,
        "app-misc/brc-2.0",
        "-",
        &[("/usr/bin/brc", 0o755, b"2")],
    ))
    .unwrap();
    eng.unmerge("app-misc/brc-2.0", "test").unwrap();

    let phases: Vec<PhaseKind> = hook.calls().iter().map(|c| c.phase).collect();
    assert_eq!(
        phases,
        vec![
            PhaseKind::Preinst,
            PhaseKind::Postinst,
            PhaseKind::Preinst,
            PhaseKind::Prerm,
            PhaseKind::Postrm,
            PhaseKind::Postinst,
            PhaseKind::Prerm,
            PhaseKind::Postrm,
        ]
    );
}

#[test]
fn binpkg_pretend_and_instprep_abort_before_touching_root_or_vdb() {
    // 1. Failing binpkg `pkg_pretend` aborts before Setup/Preinst, `/` or VDB.
    let tmp = TempDir::new("binpkg-pretend");
    let cfg = make_config(&tmp.0);
    let gpkg = build_gpkg_with_pax(
        &tmp.0.join("pkgs/app-misc/chk-1.0-1.gpkg.tar"),
        "app-misc/chk-1.0",
        "pretend setup preinst",
        &[("/usr/bin/chk", 0o755, b"bin", &[])],
    );
    let hook = FlexibleHook::failing([PhaseKind::Pretend]);
    let err = MergeEngine::new(&cfg, &hook)
        .merge_binpkg(&gpkg)
        .unwrap_err();
    assert!(matches!(
        err,
        MergeError::Hook {
            phase: "pretend",
            ..
        }
    ));
    assert_eq!(
        hook.calls().iter().map(|c| c.phase).collect::<Vec<_>>(),
        vec![PhaseKind::Pretend]
    );
    assert!(!cfg.root.join("usr/bin/chk").exists());
    assert!(!cfg.vdb_dir.join("app-misc/chk-1.0").exists());

    // 2. `needs_instprep` invokes `Instprep` strictly on binpkgs (NEVER on source
    //    builds, M-06) and aborts on failure before touching `/` or VDB.
    let tmp2 = TempDir::new("instprep");
    let mut cfg2 = make_config(&tmp2.0);
    cfg2.features.needs_instprep = true;
    let hook2 = FlexibleHook::failing([PhaseKind::Instprep]);
    // Source build with `needs_instprep = true` MUST NOT invoke `Instprep`!
    MergeEngine::new(&cfg2, &hook2)
        .merge_staged(&stage_pkg(
            &tmp2.0,
            "app-misc/srcbuild-1.0",
            "-",
            &[("/usr/bin/srcbuild", 0o755, b"src")],
        ))
        .unwrap();
    assert!(
        hook2.calls().is_empty(),
        "source build must never run Instprep, got: {:?}",
        hook2.calls()
    );
    assert!(cfg2.root.join("usr/bin/srcbuild").is_file());

    // Binpkg with `needs_instprep = true` runs `Instprep` and aborts before `/` or VDB.
    let gpkg2 = build_gpkg_with_pax(
        &tmp2.0.join("pkgs/app-misc/prep-1.0-1.gpkg.tar"),
        "app-misc/prep-1.0",
        "preinst",
        &[("/usr/bin/prep", 0o755, b"bin", &[])],
    );
    let err2 = MergeEngine::new(&cfg2, &hook2)
        .merge_binpkg(&gpkg2)
        .unwrap_err();
    assert!(matches!(
        err2,
        MergeError::Hook {
            phase: "instprep",
            ..
        }
    ));
    assert_eq!(
        hook2.calls().iter().map(|c| c.phase).collect::<Vec<_>>(),
        vec![PhaseKind::Instprep]
    );
    assert!(!cfg2.root.join("usr/bin/prep").exists());
    assert!(!cfg2.vdb_dir.join("app-misc/prep-1.0").exists());
}

#[test]
fn durable_tx_releases_all_locks_before_every_lifecycle_hook_on_merge_upgrade_and_unmerge() {
    let tmp = TempDir::new("durable-tx-hooks");
    let cfg = make_config(&tmp.0);
    let cm_path = cfg.eroot.join("var/lib/portage/config");
    let reg_path = cfg.eroot.join("var/lib/portage/preserved_libs_registry");
    ConfMem::store_standalone(&ConfMem::default(), &cm_path).unwrap();
    PreservedLibRegistry::store_standalone(&PreservedLibRegistry::default(), &reg_path).unwrap();

    let (cm_probe, reg_probe, vdb_probe) = (cm_path.clone(), reg_path.clone(), cfg.vdb_dir.clone());
    let (cm_env, reg_env, vdb_env) = (cm_path.clone(), reg_path.clone(), cfg.vdb_dir.clone());
    let hook = FlexibleHook::with_cb(move |req| {
        assert!(
            LockGuard::try_acquire_direct(&cm_probe).unwrap().is_some(),
            "confmem lock must be released during {:?}",
            req.phase
        );
        assert!(
            LockGuard::try_acquire_direct(&reg_probe).unwrap().is_some(),
            "preserved_libs_registry lock must be released during {:?}",
            req.phase
        );
        assert!(
            LockGuard::try_acquire(&vdb_probe).unwrap().is_some(),
            "vdb lock must be released during {:?}",
            req.phase
        );
        Ok(Vec::new())
    })
    .with_finalize_env_cb(move |_| {
        assert!(
            LockGuard::try_acquire_direct(&cm_env).unwrap().is_some(),
            "confmem lock must be released during finalize_env"
        );
        assert!(
            LockGuard::try_acquire_direct(&reg_env).unwrap().is_some(),
            "preserved_libs_registry lock must be released during finalize_env"
        );
        assert!(
            LockGuard::try_acquire(&vdb_env).unwrap().is_some(),
            "vdb lock must be released during finalize_env"
        );
    });

    // Seed an existing preserved library so touching `/etc/env.d/` triggers Step 9.5 `finalize_env`.
    fs::create_dir_all(cfg.root.join("usr/lib64")).unwrap();
    fs::write(cfg.root.join("usr/lib64/libseed.so.1"), b"stub").unwrap();
    let mut reg = PreservedLibRegistry::default();
    reg.register(
        "dev-libs/seed:0".into(),
        PreservedLibEntry {
            cpv: "dev-libs/seed-1.0".into(),
            counter: 1,
            paths: vec!["/usr/lib64/libseed.so.1".into()],
        },
    );
    PreservedLibRegistry::store_standalone(&reg, &reg_path).unwrap();

    let gpkg = build_gpkg_with_pax(
        &tmp.0.join("pkgs/app-misc/txpkg-1.0-1.gpkg.tar"),
        "app-misc/txpkg-1.0",
        "pretend setup preinst postinst prerm postrm",
        &[
            ("/etc/txpkg.conf", 0o644, b"v1\n", &[]),
            ("/etc/env.d/99txpkg", 0o644, b"TXPKG=1\n", &[]),
        ],
    );
    let eng = MergeEngine::new(&cfg, &hook);
    eng.merge_binpkg(&gpkg).unwrap();
    assert!(
        hook.finalize_env_calls() >= 1,
        "expected Step 9.5 finalize_env to run with all locks released"
    );

    // Modify config so upgrade exercises `ConfMem::commit_and_unlock`.
    fs::write(cfg.root.join("etc/txpkg.conf"), b"admin\n").unwrap();
    eng.merge_staged(&stage_pkg(
        &tmp.0,
        "app-misc/txpkg-2.0",
        "preinst postinst prerm postrm",
        &[("/etc/txpkg.conf", 0o644, b"v2\n")],
    ))
    .unwrap();
    assert!(!ConfMem::load(&cm_path).unwrap().entries.is_empty());

    eng.unmerge("app-misc/txpkg-2.0", "test").unwrap();

    let phases: Vec<PhaseKind> = hook.calls().iter().map(|c| c.phase).collect();
    assert_eq!(
        phases,
        vec![
            PhaseKind::Pretend,
            PhaseKind::Setup,
            PhaseKind::Preinst,
            PhaseKind::Postinst,
            PhaseKind::Preinst,
            PhaseKind::Prerm,
            PhaseKind::Postrm,
            PhaseKind::Postinst,
            PhaseKind::Prerm,
            PhaseKind::Postrm,
        ]
    );
}
