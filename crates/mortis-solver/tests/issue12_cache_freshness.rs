//! End-to-end regression tests for GitHub Issue #12:
//! locally edited `.ebuild` files in clean `metadata/md5-cache` repositories
//! (`::gentoo`) with warmed `repo-index-*.bin` snapshots, fresh
//! `/var/cache/edb/dep` overlays (even with mtime <= `timestamp.chk`),
//! Stage 1 + Stage 2 lazy `_md5_` hydration, and `depclean --dynamic-deps=y`.

mod common;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use common::{TempFsRoot, cpvs, req, setup_minimal_portage_root, write_file, write_vdb_pkg};
use mortis_plan::DepcleanRequest;
use mortis_pms::Cpn;
use mortis_solver::{Engine, SolverConfig};
use mortis_store::StoreError;
use mortis_store::cache::{
    EbuildHydrator, HydrateOutput, RepoPkg, UncachedEbuild, parse_md5_cache_entry, warm_repo_cache,
};
use mortis_store::config::PortageConfig;
use mortis_store::digest::HashAlgo;
use mortis_store::sys::safe_fs::is_effective_root;

fn set_mtime_secs(path: &Path, secs: u64) {
    let ts = UNIX_EPOCH + Duration::from_secs(secs);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(ts)
        .unwrap();
}

#[derive(Debug)]
struct MapHydrator {
    catalog: HashMap<String, RepoPkg>,
    batches: Mutex<Vec<Vec<String>>>,
}

impl MapHydrator {
    fn new(entries: Vec<RepoPkg>) -> Self {
        Self {
            catalog: entries
                .into_iter()
                .map(|p| (p.cpv.to_string(), p))
                .collect(),
            batches: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.batches.lock().unwrap().len()
    }

    fn hydrated_cpvs(&self) -> Vec<String> {
        self.batches
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect()
    }
}

impl EbuildHydrator for MapHydrator {
    fn hydrate(
        &self,
        _config: &PortageConfig,
        items: &[UncachedEbuild],
    ) -> Result<HydrateOutput, StoreError> {
        let cpvs: Vec<String> = items.iter().map(|i| i.cpv.to_string()).collect();
        self.batches.lock().unwrap().push(cpvs);
        let mut out = HydrateOutput::default();
        for item in items {
            if let Some(pkg) = self.catalog.get(&item.cpv.to_string()) {
                out.packages.push(pkg.clone());
            }
        }
        Ok(out)
    }
}

fn make_pkg(cpv: &str, slot: &str, rdepend: &str) -> RepoPkg {
    parse_md5_cache_entry(
        &cpv.parse().unwrap(),
        "gentoo",
        &format!("EAPI=8\nSLOT={slot}\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND={rdepend}\n"),
    )
    .unwrap()
}

struct Issue12Fixture {
    _tmp: TempFsRoot,
    cfg_root: PathBuf,
    repo_dir: PathBuf,
}

impl Issue12Fixture {
    fn new(tag: &str) -> Self {
        let tmp = TempFsRoot::new(tag);
        let cfg_root = tmp.path().join("cfg");
        let repo_dir = tmp.path().join("repo");
        setup_minimal_portage_root(&cfg_root, &repo_dir);
        write_file(
            &repo_dir.join("profiles/categories"),
            "app-misc\ndev-libs\nmedia-libs\nmedia-video\n",
        );
        write_file(
            &repo_dir.join("metadata/layout.conf"),
            "masters =\ncache-formats = md5-dict\nthin-manifests = true\n",
        );
        let ts_path = repo_dir.join("metadata/timestamp.chk");
        write_file(&ts_path, "Tue, 30 Dec 2026 09:00:00 +0000\n");
        set_mtime_secs(&ts_path, 1_750_000_500);

        let fx = Self {
            _tmp: tmp,
            cfg_root,
            repo_dir,
        };
        fx.write_pkg("media-video", "ffmpeg-8.1.4", "0/59.61.61", "");
        fx.write_pkg("media-video", "ffmpeg-9.1", "0/61.62.62", "");
        fx.write_pkg(
            "media-libs",
            "opencv-4.14.0",
            "0/414",
            "<media-video/ffmpeg-9:=",
        );
        fx.write_pkg("app-misc", "top-1.0", "0", "media-libs/opencv");

        // Installed VDB has ffmpeg-9.1 and opencv-4.14.0 (built against ffmpeg-9.1 subslot).
        write_vdb_pkg(&fx.cfg_root, "media-video", "ffmpeg-9.1", "0/61.62.62", "");
        write_vdb_pkg(
            &fx.cfg_root,
            "media-libs",
            "opencv-4.14.0",
            "0/414",
            "media-video/ffmpeg:0/61.62.62=",
        );
        write_file(
            &fx.cfg_root.join("var/lib/portage/world"),
            "media-libs/opencv\nmedia-video/ffmpeg\n",
        );
        fx
    }

    fn write_pkg(&self, cat: &str, pf: &str, slot: &str, rdepend: &str) {
        let pn = pf.rsplit_once('-').unwrap().0;
        let eb_path = self
            .repo_dir
            .join(cat)
            .join(pn)
            .join(format!("{pf}.ebuild"));
        let eb_body = format!(
            "EAPI=8\nSLOT=\"{slot}\"\nKEYWORDS=\"amd64\"\nLICENSE=\"MIT\"\nRDEPEND=\"{rdepend}\"\n"
        );
        write_file(&eb_path, &eb_body);
        let md5 = HashAlgo::Md5.hex_digest(eb_body.as_bytes());
        let cache = format!(
            "EAPI=8\nSLOT={slot}\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND={rdepend}\n_md5_={md5}\n"
        );
        write_file(
            &self.repo_dir.join("metadata/md5-cache").join(cat).join(pf),
            &cache,
        );
    }

    fn patch_opencv_ebuild(&self) -> String {
        let eb_path = self.repo_dir.join("media-libs/opencv/opencv-4.14.0.ebuild");
        let patched = "EAPI=8\nSLOT=\"0/414\"\nKEYWORDS=\"amd64\"\nLICENSE=\"MIT\"\nRDEPEND=\"media-video/ffmpeg:=\"\n";
        write_file(&eb_path, patched);
        HashAlgo::Md5.hex_digest(patched.as_bytes())
    }

    fn write_fresh_edb_dep(&self, cat: &str, pf: &str, slot: &str, rdepend: &str, md5_hex: &str) {
        let dep_path = self.cfg_root.join(format!(
            "var/cache/edb/dep/{}/{cat}/{pf}",
            self.repo_dir.to_string_lossy().trim_start_matches('/')
        ));
        write_file(
            &dep_path,
            &format!(
                "EAPI=8\nSLOT={slot}\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND={rdepend}\n_md5_={md5_hex}\n"
            ),
        );
        // Set EDB mtime strictly older than timestamp.chk (1_750_000_500) to prove
        // overlay is mtime-independent without invalidating the warmed snapshot.
        set_mtime_secs(&dep_path, 1_750_000_100);
    }

    fn solver_config(&self) -> SolverConfig {
        SolverConfig {
            config_root: self.cfg_root.clone(),
            root: self.cfg_root.clone(),
            ..Default::default()
        }
    }

    fn engine_with(&self, hydrator: Arc<MapHydrator>) -> Engine {
        Engine::new(self.solver_config())
            .with_host_env(false)
            .with_hydrator(hydrator)
    }

    fn world_req(&self) -> mortis_plan::ResolveRequest {
        let mut r = req(&["@world"]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        r.upgrade.newuse = true;
        r.graph.dynamic_deps = true;
        r
    }

    fn snapshot_files(&self) -> Vec<PathBuf> {
        let Ok(rd) = fs::read_dir(self.cfg_root.join("var/cache/mortis")) else {
            return Vec::new();
        };
        rd.flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("repo-index-") && n.ends_with(".bin"))
            })
            .collect()
    }
}

#[test]
fn issue12_world_upgrade_hydrates_locally_edited_ebuild_and_keeps_ffmpeg_9() {
    let fx = Issue12Fixture::new("i12-world");
    let opencv_cpn: Cpn = "media-libs/opencv".parse().unwrap();

    // 1. Warm `repo-index-*.bin` explicitly (since `load_repos*` is strictly
    //    read-only) before patching `.ebuild`, and prove the unpatched stale
    //    `<media-video/ffmpeg-9:=` would indeed force a downgrade to `ffmpeg-8.1.4`.
    let base_engine = Engine::new(fx.solver_config()).with_host_env(false);
    let base_cfg = base_engine.load_config().unwrap();
    if !is_effective_root() {
        assert_eq!(warm_repo_cache(&base_cfg).unwrap(), 1);
    }
    let (mut base_data, load_ms) = Engine::load_data_with_config(base_cfg).unwrap();
    let base_plan = base_engine.resolve_with_hydration(&mut base_data, &fx.world_req(), load_ms);
    assert!(base_plan.is_resolved(), "{:?}", base_plan.conflict);
    assert!(
        cpvs(&base_plan).contains(&"media-video/ffmpeg-8.1.4"),
        "control: unpatched <ffmpeg-9:= must trigger downgrade, got {:?}",
        cpvs(&base_plan)
    );
    if !is_effective_root() {
        assert_eq!(fx.snapshot_files().len(), 1, "snapshot must be warmed");
    }

    // 2. Patch ONLY `media-libs/opencv/opencv-4.14.0.ebuild` on disk (WITHOUT updating
    //    `metadata/md5-cache`, `timestamp.chk`, or `/var/cache/edb/dep`).
    let _ = fx.patch_opencv_ebuild();

    let hydrator = Arc::new(MapHydrator::new(vec![make_pkg(
        "media-libs/opencv-4.14.0",
        "0/414",
        "media-video/ffmpeg:=",
    )]));
    let engine = fx.engine_with(Arc::clone(&hydrator));
    let (mut data, load_ms) = engine.load_data().unwrap();
    let plan = engine.resolve_with_hydration(&mut data, &fx.world_req(), load_ms);

    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        !cpvs(&plan).contains(&"media-video/ffmpeg-8.1.4"),
        "locally patched opencv ebuild must keep ffmpeg-9.1, got {:?}",
        cpvs(&plan)
    );
    assert!(
        plan.actions.is_empty(),
        "already up-to-date system should need zero merges, got {:?}",
        cpvs(&plan)
    );
    assert_eq!(hydrator.calls(), 1);
    assert_eq!(hydrator.hydrated_cpvs(), ["media-libs/opencv-4.14.0"]);
    assert_eq!(
        data.repos.get(&opencv_cpn).count(),
        1,
        "stale opencv-4.14.0 must be replaced in place without duplicates"
    );
}

#[test]
fn issue12_fresh_edb_dep_older_than_timestamp_keeps_ffmpeg_9_with_zero_hydrator_calls() {
    let fx = Issue12Fixture::new("i12-edb");

    // Warm snapshot explicitly first so we also prove snapshot bytes remain pure `metadata/md5-cache`.
    let warmup = Engine::new(fx.solver_config()).with_host_env(false);
    let warmup_cfg = warmup.load_config().unwrap();
    if !is_effective_root() {
        assert_eq!(warm_repo_cache(&warmup_cfg).unwrap(), 1);
    }
    let _ = Engine::load_data_with_config(warmup_cfg).unwrap();
    let snap_before = (!is_effective_root()).then(|| fs::read(&fx.snapshot_files()[0]).unwrap());

    let patched_md5 = fx.patch_opencv_ebuild();
    fx.write_fresh_edb_dep(
        "media-libs",
        "opencv-4.14.0",
        "0/414",
        "media-video/ffmpeg:=",
        &patched_md5,
    );

    let hydrator = Arc::new(MapHydrator::new(vec![]));
    let engine = fx.engine_with(Arc::clone(&hydrator));
    let (mut data, load_ms) = engine.load_data().unwrap();
    let plan = engine.resolve_with_hydration(&mut data, &fx.world_req(), load_ms);

    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        plan.actions.is_empty(),
        "fresh /var/cache/edb/dep must keep ffmpeg-9.1, got {:?}",
        cpvs(&plan)
    );
    assert_eq!(
        hydrator.calls(),
        0,
        "fresh EDB cache must need 0 hydrator calls"
    );
    if let Some(before) = snap_before {
        let after = fs::read(&fx.snapshot_files()[0]).unwrap();
        assert_eq!(after, before, "repo-index-*.bin must stay pure md5-cache");
    }
}

#[test]
fn issue12_stage2_catches_deep_transitive_and_kept_vdb_edited_ebuilds() {
    // Part A: single-target install `app-misc/top` (no -uD) where transitive dep
    // `media-libs/opencv-4.14.0.ebuild` was locally edited on disk.
    let fx = Issue12Fixture::new("i12-stage2");
    let _ = fx.patch_opencv_ebuild();

    let hydrator = Arc::new(MapHydrator::new(vec![make_pkg(
        "media-libs/opencv-4.14.0",
        "0/414",
        "media-video/ffmpeg:=",
    )]));
    let engine = fx.engine_with(Arc::clone(&hydrator));
    let (mut data, load_ms) = engine.load_data().unwrap();
    let mut r_top = req(&["app-misc/top"]);
    r_top.graph.dynamic_deps = true;
    let plan_top = engine.resolve_with_hydration(&mut data, &r_top, load_ms);
    assert!(plan_top.is_resolved(), "{:?}", plan_top.conflict);
    assert_eq!(cpvs(&plan_top), ["app-misc/top-1.0"]);
    assert_eq!(hydrator.calls(), 1);
    assert_eq!(hydrator.hydrated_cpvs(), ["media-libs/opencv-4.14.0"]);

    // Part B: single-target reinstall `media-video/ffmpeg` (no -uD), where kept VDB
    // `media-libs/opencv-4.14.0` is NOT in targets and only inspected by `rdep_guard`
    // under `--dynamic-deps=y`.
    let hydrator_b = Arc::new(MapHydrator::new(vec![make_pkg(
        "media-libs/opencv-4.14.0",
        "0/414",
        "media-video/ffmpeg:=",
    )]));
    let engine_b = fx.engine_with(Arc::clone(&hydrator_b));
    let (mut data_b, load_ms_b) = engine_b.load_data().unwrap();
    let mut r_ff = req(&["media-video/ffmpeg"]);
    r_ff.graph.dynamic_deps = true;
    // Portage M1 (`depgraph.py:8667-8673`): same-version reinstall without explicit
    // USE change does not trigger `complete_if_new_use` via implicit `ARCH` flags;
    // enable `--complete-graph=y` so Part B intentionally exercises `rdep_guard`.
    r_ff.graph.complete_graph = Some(true);
    let plan_ff = engine_b.resolve_with_hydration(&mut data_b, &r_ff, load_ms_b);
    assert!(plan_ff.is_resolved(), "{:?}", plan_ff.conflict);
    assert_eq!(cpvs(&plan_ff), ["media-video/ffmpeg-9.1"]);
    assert_eq!(hydrator_b.calls(), 1);
    assert_eq!(hydrator_b.hydrated_cpvs(), ["media-libs/opencv-4.14.0"]);
}

#[test]
fn issue12_depclean_dynamic_deps_hydrates_locally_edited_fast_md5_ebuild() {
    let fx = Issue12Fixture::new("i12-depclean");
    fx.write_pkg("dev-libs", "old-1.0", "0", "");
    fx.write_pkg("dev-libs", "new-1.0", "0", "");
    fx.write_pkg("app-misc", "app-1.0", "0", "dev-libs/old");

    // Reset VDB & world cleanly for depclean scenario.
    let _ = fs::remove_dir_all(fx.cfg_root.join("var/db/pkg"));
    write_vdb_pkg(&fx.cfg_root, "dev-libs", "old-1.0", "0", "");
    write_vdb_pkg(&fx.cfg_root, "dev-libs", "new-1.0", "0", "");
    write_vdb_pkg(&fx.cfg_root, "app-misc", "app-1.0", "0", "dev-libs/old");
    write_file(&fx.cfg_root.join("var/lib/portage/world"), "app-misc/app\n");

    // Locally edit `app-misc/app/app-1.0.ebuild` to depend on `dev-libs/new` instead of
    // `dev-libs/old`, without updating `metadata/md5-cache` or `timestamp.chk`.
    write_file(
        &fx.repo_dir.join("app-misc/app/app-1.0.ebuild"),
        "EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\nLICENSE=\"MIT\"\nRDEPEND=\"dev-libs/new\"\n",
    );

    let hydrator = Arc::new(MapHydrator::new(vec![make_pkg(
        "app-misc/app-1.0",
        "0",
        "dev-libs/new",
    )]));
    let engine = fx.engine_with(Arc::clone(&hydrator));
    let plan = engine
        .depclean(&DepcleanRequest {
            dynamic_deps: true,
            ..DepcleanRequest::default()
        })
        .unwrap();

    let removed: Vec<&str> = plan.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(
        removed,
        ["dev-libs/old-1.0"],
        "depclean --dynamic-deps=y must drop old dep and keep patched dev-libs/new"
    );
    assert_eq!(hydrator.calls(), 1);
    assert_eq!(hydrator.hydrated_cpvs(), ["app-misc/app-1.0"]);
}

#[test]
fn issue12_real_portage_hydrator_end_to_end() {
    // Runs on hosts with live Portage installed (skips cleanly on non-Gentoo CI).
    let has_portage = Command::new("python3")
        .args(["-c", "import portage"])
        .status()
        .is_ok_and(|s| s.success());
    if !has_portage {
        return;
    }

    let fx = Issue12Fixture::new("i12-real-portage");
    // Warm snapshot first, then locally patch `opencv-4.14.0.ebuild` on disk.
    let engine = Engine::new(fx.solver_config()).with_host_env(false);
    let _ = engine.load_data().unwrap();
    let _ = fx.patch_opencv_ebuild();

    let (mut data, load_ms) = engine.load_data().unwrap();
    let plan = engine.resolve_with_hydration(&mut data, &fx.world_req(), load_ms);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        plan.actions.is_empty(),
        "real PortageHydrator must re-source patched opencv-4.14.0.ebuild and keep ffmpeg-9.1, got {:?} (warnings: {:?})",
        cpvs(&plan),
        plan.warnings
    );

    // Also verify real PortageHydrator in `depclean --dynamic-deps=y`.
    fx.write_pkg("dev-libs", "old-1.0", "0", "");
    fx.write_pkg("dev-libs", "new-1.0", "0", "");
    fx.write_pkg("app-misc", "app-1.0", "0", "dev-libs/old");
    let _ = fs::remove_dir_all(fx.cfg_root.join("var/db/pkg"));
    write_vdb_pkg(&fx.cfg_root, "dev-libs", "old-1.0", "0", "");
    write_vdb_pkg(&fx.cfg_root, "dev-libs", "new-1.0", "0", "");
    write_vdb_pkg(&fx.cfg_root, "app-misc", "app-1.0", "0", "dev-libs/old");
    write_file(&fx.cfg_root.join("var/lib/portage/world"), "app-misc/app\n");
    write_file(
        &fx.repo_dir.join("app-misc/app/app-1.0.ebuild"),
        "EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\nLICENSE=\"MIT\"\nRDEPEND=\"dev-libs/new\"\n",
    );
    let dc = engine
        .depclean(&DepcleanRequest {
            dynamic_deps: true,
            ..DepcleanRequest::default()
        })
        .unwrap();
    let removed: Vec<&str> = dc.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(removed, ["dev-libs/old-1.0"]);
}
