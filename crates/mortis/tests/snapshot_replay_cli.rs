//! End-to-end CLI tests for `--dump-snapshot`, `--raw-paths`, offline
//! `mortis replay`, fail-closed bundle sanitization, and read-only zero-cache
//! invariants.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::{ResolveRequest, SelectionPolicy, UpgradePolicy};
use mortis_solver::SolveIntent;
use mortis_store::cache::load_repos;
use mortis_store::config::{LoadOptions, PortageConfig};
use mortis_store::packages::BinpkgIndex;
use mortis_store::snapshot::{
    ResolveSnapshot, SnapshotSanitizeOptions, read_snapshot_bundle_json, write_snapshot_bundle,
};
use mortis_store::vdb::VdbIndex;
use serde_json::Value;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mortis")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mortis-replay-cli-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if self.0.exists() {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

struct ReplayFixture {
    root: PathBuf,
    repo: PathBuf,
}

impl ReplayFixture {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "mortis-replay-fx-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let repo = root.join("repos/gentoo");
        let prof = repo.join("profiles/default");
        fs::create_dir_all(&prof).unwrap();
        fs::write(repo.join("profiles/repo_name"), "gentoo\n").unwrap();
        fs::write(
            repo.join("profiles/categories"),
            "app-misc\ndev-libs\nsys-apps\n",
        )
        .unwrap();
        fs::write(prof.join("eapi"), "8\n").unwrap();
        fs::write(
            prof.join("make.defaults"),
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"*\"\nUSE=\"ssl\"\n",
        )
        .unwrap();

        let etc_p = root.join("etc/portage");
        fs::create_dir_all(etc_p.join("repos.conf")).unwrap();
        std::os::unix::fs::symlink(&prof, etc_p.join("make.profile")).unwrap();
        fs::write(
            etc_p.join("repos.conf/repos.conf"),
            format!(
                "[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = {}\n",
                repo.display()
            ),
        )
        .unwrap();
        fs::write(
            etc_p.join("make.conf"),
            "ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"*\"\nUSE=\"ssl\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("var/db/pkg")).unwrap();
        fs::create_dir_all(root.join("var/lib/portage")).unwrap();
        fs::write(root.join("var/lib/portage/world"), "").unwrap();

        Self { root, repo }
    }

    fn root_str(&self) -> &str {
        self.root.to_str().unwrap()
    }

    fn add_md5_pkg(
        &self,
        cat: &str,
        pf: &str,
        slot: &str,
        keywords: &str,
        iuse: &str,
        rdepend: &str,
    ) {
        let dir = self.repo.join("metadata/md5-cache").join(cat);
        fs::create_dir_all(&dir).unwrap();
        let mut body = format!(
            "EAPI=8\nSLOT={slot}\nKEYWORDS={keywords}\nLICENSE=MIT\nDESCRIPTION=Test package {cat}/{pf}\n"
        );
        if !iuse.is_empty() {
            body.push_str(&format!("IUSE={iuse}\n"));
        }
        if !rdepend.is_empty() {
            body.push_str(&format!("RDEPEND={rdepend}\n"));
        }
        fs::write(dir.join(pf), body).unwrap();
    }

    fn add_vdb_pkg(
        &self,
        cat: &str,
        pf: &str,
        slot: &str,
        iuse: &str,
        use_flags: &str,
        rdep: &str,
    ) {
        let dir = self.root.join("var/db/pkg").join(cat).join(pf);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("EAPI"), "8\n").unwrap();
        fs::write(dir.join("SLOT"), format!("{slot}\n")).unwrap();
        fs::write(dir.join("repository"), "gentoo\n").unwrap();
        fs::write(dir.join("LICENSE"), "MIT\n").unwrap();
        fs::write(dir.join("KEYWORDS"), "amd64\n").unwrap();
        fs::write(dir.join("IUSE"), format!("{iuse}\n")).unwrap();
        fs::write(dir.join("USE"), format!("{use_flags}\n")).unwrap();
        fs::write(dir.join("RDEPEND"), format!("{rdep}\n")).unwrap();
        fs::write(dir.join("CONTENTS"), "").unwrap();
    }

    fn write_world(&self, lines: &[&str]) {
        let mut content = lines.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        fs::write(self.root.join("var/lib/portage/world"), content).unwrap();
    }

    fn delete_fixture(&self) {
        fs::remove_dir_all(&self.root).unwrap();
        assert!(!self.root.exists(), "fixture directory must be deleted");
    }
}

impl Drop for ReplayFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_mortis(args: &[&str], extra_env: &[(&str, &str)], cwd: Option<&Path>) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env_remove("PORTAGE_CONFIGROOT")
        .env_remove("ROOT")
        .env_remove("EPREFIX")
        .env_remove("PORTAGE_OVERRIDE_EPREFIX")
        .env_remove("EMERGE_DEFAULT_OPTS")
        .env_remove("USE")
        .env_remove("FEATURES")
        .env_remove("MORTIS_NO_REPO_CACHE");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.output().expect("mortis binary must run")
}

fn canonical_actions(doc: &Value) -> Vec<Value> {
    doc["actions"]
        .as_array()
        .expect("actions array")
        .iter()
        .map(|a| {
            serde_json::json!({
                "cpv": a["cpv"],
                "kind": a["kind"],
                "change": a["change"],
                "slot": a["slot"],
                "repo": a["repo"],
                "old_cpv": a["old_cpv"],
                "old_repo": a["old_repo"],
                "use_flags": a["use_flags"],
                "deps": a["deps"],
            })
        })
        .collect()
}

#[test]
fn resolve_dump_snapshot_sanitizes_and_replays_identically_after_fixture_deletion() {
    let fx = ReplayFixture::new("resolve-roundtrip");
    let out_dir = TempDir::new("resolve-out");
    let ro_cwd = TempDir::new("ro-cwd");

    fx.add_md5_pkg("dev-libs", "libcore-1.2", "0/1", "amd64", "+ssl debug", "");
    fx.add_md5_pkg(
        "app-misc",
        "demo-2.0",
        "0",
        "amd64",
        "+ssl -gui",
        "ssl? ( >=dev-libs/libcore-1.0[ssl] )",
    );

    // Plant realistic credentials, proxy URLs, secret env vars, and a `.netrc`
    // to prove fail-closed sanitization strips all of them.
    let home_dir = TempDir::new("fake-home");
    fs::write(
        home_dir.path().join(".netrc"),
        "machine binhost.example.invalid login netrc_user password netrc_secret_val\n",
    )
    .unwrap();
    fs::write(
        fx.root.join("etc/portage/binrepos.conf"),
        "[corp-binhost]\nsync-uri = https://binhost_user_alice:s3cr3t@binhost.example.invalid/pkgs?token=topsecret123\n",
    )
    .unwrap();
    fs::write(
        fx.root.join("etc/portage/make.conf"),
        concat!(
            "ACCEPT_KEYWORDS=\"amd64\"\n",
            "ACCEPT_LICENSE=\"*\"\n",
            "USE=\"ssl\"\n",
            "GENTOO_MIRRORS=\"https://mirror_user_bob:mirrorpass@mirror.example.invalid/gentoo?api_key=leakme\"\n",
            "HTTP_PROXY=\"http://proxyuser:proxypass@proxy.example.invalid:3128\"\n",
            "AWS_SECRET_ACCESS_KEY=\"AKIA_SECRET_LEAK\"\n",
            "GITHUB_TOKEN=\"ghp_TOKEN_LEAK\"\n",
        ),
    )
    .unwrap();

    let snap_path = out_dir.path().join("resolve.json.zst");
    let raw_path = out_dir.path().join("resolve-raw.json.zst");
    let snap_str = snap_path.to_str().unwrap();
    let raw_str = raw_path.to_str().unwrap();
    let home_str = home_dir.path().to_str().unwrap();
    let secret_env = [
        ("HOME", home_str),
        ("AWS_SECRET_ACCESS_KEY", "AKIA_ENV_LEAK"),
        ("GITHUB_TOKEN", "ghp_ENV_LEAK"),
        (
            "HTTP_PROXY",
            "http://envuser:envpass@proxy.example.invalid:8080",
        ),
    ];

    let live = run_mortis(
        &[
            "resolve",
            "--no-hooks",
            "--json",
            "--dump-snapshot",
            snap_str,
            "--config-root",
            fx.root_str(),
            "--root",
            fx.root_str(),
            "app-misc/demo",
        ],
        &secret_env,
        None,
    );
    assert_eq!(
        live.status.code(),
        Some(0),
        "live resolve failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&live.stdout),
        String::from_utf8_lossy(&live.stderr)
    );
    assert!(
        String::from_utf8_lossy(&live.stderr).contains("snapshot:"),
        "expected snapshot notice on stderr, got: {}",
        String::from_utf8_lossy(&live.stderr)
    );
    let live_doc: Value = serde_json::from_slice(&live.stdout)
        .expect("stdout must remain clean JSON even with --dump-snapshot");
    assert_eq!(live_doc["status"], "resolved");

    // Verify read-only query invariant: zero files under `<config_root>/var/cache/mortis`.
    assert!(
        !fx.root.join("var/cache/mortis").exists(),
        "mortis resolve must not create var/cache/mortis"
    );

    // Also capture a `--raw-paths` bundle before deleting the fixture.
    let raw_live = run_mortis(
        &[
            "resolve",
            "--no-hooks",
            "--json",
            "--dump-snapshot",
            raw_str,
            "--raw-paths",
            "--config-root",
            fx.root_str(),
            "--root",
            fx.root_str(),
            "app-misc/demo",
        ],
        &secret_env,
        None,
    );
    assert_eq!(raw_live.status.code(), Some(0));

    // Decompress both bundles and verify fail-closed sanitization.
    let sanitized_json = String::from_utf8(read_snapshot_bundle_json(&snap_path).unwrap()).unwrap();
    let fx_path_str = fx.root_str().to_owned();
    for forbidden in [
        "binhost_user_alice",
        "s3cr3t",
        "topsecret123",
        "mirror_user_bob",
        "mirrorpass",
        "leakme",
        "proxyuser",
        "proxypass",
        "envuser",
        "envpass",
        "AKIA_SECRET_LEAK",
        "AKIA_ENV_LEAK",
        "ghp_TOKEN_LEAK",
        "ghp_ENV_LEAK",
        "netrc_user",
        "netrc_secret_val",
        fx_path_str.as_str(),
    ] {
        if let Some(pos) = sanitized_json.find(forbidden) {
            let start = pos.saturating_sub(60);
            let end = (pos + forbidden.len() + 60).min(sanitized_json.len());
            panic!(
                "sanitized snapshot leaked forbidden string {forbidden:?} at ...{}...",
                &sanitized_json[start..end]
            );
        }
    }

    let raw_json = String::from_utf8(read_snapshot_bundle_json(&raw_path).unwrap()).unwrap();
    assert!(
        raw_json.contains(&fx_path_str),
        "--raw-paths bundle should retain host fixture path"
    );
    for always_redacted in [
        "s3cr3t",
        "topsecret123",
        "AKIA_SECRET_LEAK",
        "ghp_TOKEN_LEAK",
        "proxypass",
        "netrc_secret_val",
    ] {
        assert!(
            !raw_json.contains(always_redacted),
            "--raw-paths bundle must still redact credential {always_redacted:?}"
        );
    }

    // DELETE the entire fixture directory so replay cannot possibly read it!
    fx.delete_fixture();

    // Run `mortis replay` from a read-only directory with hostile host env vars.
    fs::set_permissions(ro_cwd.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let hostile_env = [
        ("PORTAGE_CONFIGROOT", "/nonexistent/mortis-hostile-cfg"),
        ("ROOT", "/nonexistent/mortis-hostile-root"),
        ("EMERGE_DEFAULT_OPTS", "--bogus-unknown-flag-from-host"),
        ("HOME", "/nonexistent/mortis-hostile-home"),
    ];
    let replayed = run_mortis(
        &["replay", "--json", snap_str],
        &hostile_env,
        Some(ro_cwd.path()),
    );
    assert_eq!(
        replayed.status.code(),
        Some(0),
        "offline replay failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&replayed.stdout),
        String::from_utf8_lossy(&replayed.stderr)
    );
    let replay_doc: Value = serde_json::from_slice(&replayed.stdout).unwrap();
    assert_eq!(replay_doc["status"], "resolved");
    assert_eq!(
        canonical_actions(&replay_doc),
        canonical_actions(&live_doc),
        "offline replay actions must match live resolve identically"
    );
    assert_eq!(replay_doc["blockers"], live_doc["blockers"]);
    // Verify offline replay wrote zero files into read-only CWD and snapshot dir.
    assert_eq!(fs::read_dir(ro_cwd.path()).unwrap().count(), 0);

    // Human & `-t` tree rendering also succeed offline.
    let replayed_tree = run_mortis(
        &["replay", "-t", "-v", "--color=n", snap_str],
        &hostile_env,
        Some(ro_cwd.path()),
    );
    assert_eq!(replayed_tree.status.code(), Some(0));
    let tree_stdout = String::from_utf8_lossy(&replayed_tree.stdout);
    assert!(tree_stdout.contains("app-misc/demo-2.0"), "{tree_stdout}");
    assert!(
        tree_stdout.contains("dev-libs/libcore-1.2"),
        "{tree_stdout}"
    );
}

#[test]
fn resolve_dump_snapshot_and_replay_conflict_parity() {
    let fx = ReplayFixture::new("conflict");
    let out_dir = TempDir::new("conflict-out");
    fx.add_md5_pkg("app-misc", "masked-app-1.0", "0", "~amd64", "", "");

    let snap_path = out_dir.path().join("conflict.json.zst");
    let snap_str = snap_path.to_str().unwrap();

    let live = run_mortis(
        &[
            "resolve",
            "--no-hooks",
            "--json",
            "--dump-snapshot",
            snap_str,
            "--config-root",
            fx.root_str(),
            "--root",
            fx.root_str(),
            "app-misc/masked-app",
        ],
        &[],
        None,
    );
    assert_eq!(live.status.code(), Some(1));
    let live_doc: Value = serde_json::from_slice(&live.stdout).unwrap();
    assert_eq!(live_doc["status"], "unsat");

    fx.delete_fixture();

    let replayed = run_mortis(&["replay", "--json", snap_str], &[], None);
    assert_eq!(replayed.status.code(), Some(1));
    let replay_doc: Value = serde_json::from_slice(&replayed.stdout).unwrap();
    assert_eq!(replay_doc["status"], "unsat");
    assert_eq!(
        replay_doc["conflict"]["reason"],
        live_doc["conflict"]["reason"]
    );
    assert_eq!(
        replay_doc["conflict"]["summary"],
        live_doc["conflict"]["summary"]
    );
    assert_eq!(
        replay_doc["conflict"]["config_fixes"],
        live_doc["conflict"]["config_fixes"]
    );

    let human = run_mortis(
        &["replay", "--verbose-conflicts", "--color=n", snap_str],
        &[],
        None,
    );
    assert_eq!(human.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(stderr.contains("masked-app"), "{stderr}");
}

#[test]
fn prune_dump_snapshot_and_offline_replay_match_after_fixture_deletion() {
    let fx = ReplayFixture::new("prune-roundtrip");
    let out_dir = TempDir::new("prune-out");

    fx.add_md5_pkg("dev-libs", "kept-lib-1.0", "0", "amd64", "", "");
    fx.add_md5_pkg(
        "app-misc",
        "world-app-1.0",
        "0",
        "amd64",
        "",
        "dev-libs/kept-lib",
    );
    fx.add_md5_pkg("app-misc", "orphan-pkg-1.0", "0", "amd64", "", "");

    fx.add_vdb_pkg("dev-libs", "kept-lib-1.0", "0", "", "", "");
    fx.add_vdb_pkg(
        "app-misc",
        "world-app-1.0",
        "0",
        "",
        "",
        "dev-libs/kept-lib",
    );
    fx.add_vdb_pkg("app-misc", "orphan-pkg-1.0", "0", "", "", "");
    fx.write_world(&["app-misc/world-app"]);

    let snap_path = out_dir.path().join("depclean.json.zst");
    let snap_str = snap_path.to_str().unwrap();

    let live = run_mortis(
        &[
            "prune",
            "-p",
            "--no-hooks",
            "--json",
            "--dump-snapshot",
            snap_str,
            "--config-root",
            fx.root_str(),
            "--root",
            fx.root_str(),
        ],
        &[],
        None,
    );
    assert_eq!(
        live.status.code(),
        Some(0),
        "live prune failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&live.stdout),
        String::from_utf8_lossy(&live.stderr)
    );
    let live_doc: Value = serde_json::from_slice(&live.stdout).unwrap();

    fx.delete_fixture();

    let replayed = run_mortis(&["replay", "--json", snap_str], &[], None);
    assert_eq!(
        replayed.status.code(),
        Some(0),
        "offline prune replay failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&replayed.stdout),
        String::from_utf8_lossy(&replayed.stderr)
    );
    let replay_doc: Value = serde_json::from_slice(&replayed.stdout).unwrap();
    assert_eq!(replay_doc["remove"], live_doc["remove"]);
    assert_eq!(replay_doc["protected"], live_doc["protected"]);
    let remove_cpvs: Vec<&str> = replay_doc["remove"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["cpv"].as_str().unwrap())
        .collect();
    assert_eq!(remove_cpvs, ["app-misc/orphan-pkg-1.0"]);

    let human = run_mortis(&["replay", "--color=n", snap_str], &[], None);
    assert_eq!(human.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("app-misc/orphan-pkg"), "{stdout}");
}

#[test]
fn prune_dump_snapshot_matches_live_on_uncached_overlay_and_omits_unrelated_tree() {
    // Regression for MEDIUM #6: `mortis prune -p --dump-snapshot` must use
    // VDB-scoped repo loading with overlay hydration (matching live `prune -p`
    // under `--dynamic-deps=y`) and must NOT dump unrelated repo packages into
    // the snapshot bundle.
    let fx = ReplayFixture::new("prune-overlay-dyn");
    let out_dir = TempDir::new("prune-overlay-out");

    // Unrelated package in main tree that must NOT appear in the depclean bundle.
    fx.add_md5_pkg("app-misc", "unrelated-giant-tree-9.9", "0", "amd64", "", "");
    fx.add_md5_pkg("dev-libs", "old-dep-1.0", "0", "amd64", "", "");
    fx.add_md5_pkg("dev-libs", "live-dep-1.0", "0", "amd64", "", "");

    // Uncached overlay (no `metadata/md5-cache`) with an ebuild whose live
    // `RDEPEND` switches from `dev-libs/old-dep` to `dev-libs/live-dep`.
    let overlay = fx.root.join("repos/local-ov");
    fs::create_dir_all(overlay.join("profiles")).unwrap();
    fs::write(overlay.join("profiles/repo_name"), "local-ov\n").unwrap();
    let eb_dir = overlay.join("app-misc/ov-tool");
    fs::create_dir_all(&eb_dir).unwrap();
    let eb_path = eb_dir.join("ov-tool-1.0.ebuild");
    fs::write(
        &eb_path,
        "EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\nLICENSE=\"MIT\"\nRDEPEND=\"dev-libs/live-dep\"\n",
    )
    .unwrap();
    // Seed a fresh `/var/cache/edb/dep` entry matching the ebuild's exact mtime
    // so the test is hermetic even without external Portage Python, while still
    // exercising the uncached-overlay (no `metadata/md5-cache`) code path.
    let overlay_rel = overlay.to_string_lossy().trim_start_matches('/').to_owned();
    let dep_cache_dir = fx
        .root
        .join("var/cache/edb/dep")
        .join(&overlay_rel)
        .join("app-misc");
    fs::create_dir_all(&dep_cache_dir).unwrap();
    let eb_mtime = std::os::unix::fs::MetadataExt::mtime(&fs::metadata(&eb_path).unwrap());
    fs::write(
        dep_cache_dir.join("ov-tool-1.0"),
        format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND=dev-libs/live-dep\n_mtime_={eb_mtime}\n"
        ),
    )
    .unwrap();
    let repos_conf = fx.root.join("etc/portage/repos.conf/repos.conf");
    let mut rc = fs::read_to_string(&repos_conf).unwrap();
    rc.push_str(&format!("\n[local-ov]\nlocation = {}\n", overlay.display()));
    fs::write(&repos_conf, rc).unwrap();

    // VDB: `ov-tool-1.0` came from `local-ov` with stale RDEPEND `dev-libs/old-dep`.
    fx.add_vdb_pkg("app-misc", "ov-tool-1.0", "0", "", "", "dev-libs/old-dep");
    fs::write(
        fx.root.join("var/db/pkg/app-misc/ov-tool-1.0/repository"),
        "local-ov\n",
    )
    .unwrap();
    fx.add_vdb_pkg("dev-libs", "old-dep-1.0", "0", "", "", "");
    fx.add_vdb_pkg("dev-libs", "live-dep-1.0", "0", "", "", "");
    fx.write_world(&["app-misc/ov-tool"]);

    let dep_base = fx.root.join("var/cache/edb/dep");
    let env = [("PORTAGE_DEPCACHEDIR", dep_base.to_str().unwrap())];
    let snap_path = out_dir.path().join("depclean-ov.json.zst");
    let snap_str = snap_path.to_str().unwrap();

    let live_plain = run_mortis(
        &[
            "prune",
            "-p",
            "--no-hooks",
            "--json",
            "--config-root",
            fx.root_str(),
            "--root",
            fx.root_str(),
        ],
        &env,
        None,
    );
    assert_eq!(live_plain.status.code(), Some(0));
    let plain_doc: Value = serde_json::from_slice(&live_plain.stdout).unwrap();

    let live_dump = run_mortis(
        &[
            "prune",
            "-p",
            "--no-hooks",
            "--json",
            "--dump-snapshot",
            snap_str,
            "--config-root",
            fx.root_str(),
            "--root",
            fx.root_str(),
        ],
        &env,
        None,
    );
    assert_eq!(live_dump.status.code(), Some(0));
    let dump_doc: Value = serde_json::from_slice(&live_dump.stdout).unwrap();

    // Compactness check: unrelated main-tree package must not be in bundle JSON.
    let raw_json = String::from_utf8(read_snapshot_bundle_json(&snap_path).unwrap()).unwrap();
    assert!(
        !raw_json.contains("unrelated-giant-tree"),
        "depclean snapshot must not serialize unrelated repository packages"
    );

    fx.delete_fixture();

    let replayed = run_mortis(&["replay", "--json", snap_str], &[], None);
    assert_eq!(replayed.status.code(), Some(0));
    let replay_doc: Value = serde_json::from_slice(&replayed.stdout).unwrap();

    assert_eq!(dump_doc["remove"], plain_doc["remove"]);
    assert_eq!(replay_doc["remove"], plain_doc["remove"]);
    assert_eq!(replay_doc["protected"], plain_doc["protected"]);
    let remove_cpvs: Vec<&str> = replay_doc["remove"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["cpv"].as_str().unwrap())
        .collect();
    assert_eq!(remove_cpvs, ["dev-libs/old-dep-1.0"]);
}

#[test]
fn replay_reports_needs_hydration_cleanly_without_touching_host() {
    let fx = ReplayFixture::new("needs-hydration");
    let out_dir = TempDir::new("needs-hydration-out");
    let overlay = fx.root.join("repos/local-ov");
    fs::create_dir_all(overlay.join("profiles")).unwrap();
    fs::write(overlay.join("profiles/repo_name"), "local-ov\n").unwrap();
    let ebuild_dir = overlay.join("app-misc/overlay-only");
    fs::create_dir_all(&ebuild_dir).unwrap();
    fs::write(
        ebuild_dir.join("overlay-only-1.0.ebuild"),
        "EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\n",
    )
    .unwrap();
    let repos_conf = fx.root.join("etc/portage/repos.conf/repos.conf");
    let mut rc = fs::read_to_string(&repos_conf).unwrap();
    rc.push_str(&format!("\n[local-ov]\nlocation = {}\n", overlay.display()));
    fs::write(&repos_conf, rc).unwrap();

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: fx.root.clone(),
        root: fx.root.clone(),
        ..Default::default()
    })
    .unwrap();
    let repos = load_repos(&cfg).unwrap();
    assert_eq!(
        repos.uncached_len(),
        1,
        "expected 1 uncached overlay ebuild"
    );
    let snap = ResolveSnapshot::new(
        cfg,
        repos,
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );
    let intent = SolveIntent::Resolve(ResolveRequest {
        targets: vec!["app-misc/overlay-only".to_owned()],
        ..Default::default()
    });
    let bundle_path = out_dir.path().join("needs-hydration.json.zst");
    write_snapshot_bundle(
        &bundle_path,
        &snap,
        &intent,
        &SnapshotSanitizeOptions::default(),
    )
    .unwrap();
    fx.delete_fixture();
    let bundle_str = bundle_path.to_str().unwrap();

    let json_out = run_mortis(&["replay", "--json", bundle_str], &[], None);
    assert_eq!(json_out.status.code(), Some(1));
    let doc: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(doc["status"], "needs_hydration");
    assert_eq!(
        doc["needs_hydration"],
        serde_json::json!(["app-misc/overlay-only"])
    );

    let human_out = run_mortis(&["replay", "--color=n", bundle_str], &[], None);
    assert_eq!(human_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&human_out.stderr);
    assert!(stderr.contains("app-misc/overlay-only"), "{stderr}");
    assert!(stderr.contains("hydration"), "{stderr}");
}

#[test]
fn readonly_queries_never_write_repo_cache() {
    let fx = ReplayFixture::new("readonly-cache");
    fx.add_md5_pkg("sys-apps", "grep-3.11", "0", "amd64", "", "");
    fx.add_vdb_pkg("sys-apps", "grep-3.11", "0", "", "", "");
    fx.write_world(&["sys-apps/grep"]);

    let root = fx.root_str();
    let invocations: &[&[&str]] = &[
        &[
            "resolve",
            "--no-hooks",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            "sys-apps/grep",
        ],
        &[
            "search",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            "grep",
        ],
        &[
            "show",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            "sys-apps/grep",
        ],
        &[
            "why",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            "sys-apps/grep",
        ],
        &[
            "deps",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
            "sys-apps/grep",
        ],
        &[
            "prune",
            "-p",
            "--no-hooks",
            "--json",
            "--config-root",
            root,
            "--root",
            root,
        ],
    ];

    for args in invocations {
        let out = run_mortis(args, &[], None);
        assert_eq!(
            out.status.code(),
            Some(0),
            "read-only query {args:?} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let cache_dir = fx.root.join("var/cache/mortis");
    assert!(
        !cache_dir.exists(),
        "read-only queries must create ZERO files under var/cache/mortis"
    );
}

#[test]
fn replay_cross_root_broot_elf_depclean_and_conflict_filter_warnings() {
    use mortis_plan::{AutounmaskPolicy, BinpkgPolicy, DepcleanRequest, GraphPolicy};
    use mortis_store::elf::NeededEntry;
    use mortis_store::snapshot::{ElfLinkageSnapshot, PkgElfSnapshot};

    let out_dir = TempDir::new("cross-elf-replay");

    // 1. Direct `serde_json` round-trip of `SolveIntent` variants under
    //    `#[serde(tag = "kind")]` + `#[serde(flatten)]` (exercising integers,
    //    filter lists, optional booleans, and nested `AutounmaskPolicy`).
    let intent_r = SolveIntent::Resolve(ResolveRequest {
        targets: vec!["app-misc/demo".into(), "@world".into()],
        selection: SelectionPolicy {
            oneshot: true,
            selective: Some(false),
            noreplace: true,
            exclude: vec!["dev-lang/rust".into()],
            usepkg_exclude: vec!["sys-apps/*".into()],
            usepkg_include: vec!["dev-libs/foo".into()],
            getbinpkg_exclude: vec!["net-misc/curl".into()],
            getbinpkg_include: vec!["*/*".into()],
            buildpkg_exclude: vec!["sys-kernel/*".into()],
            usepkg_exclude_live: Some(true),
        },
        upgrade: UpgradePolicy {
            update: true,
            deep: true,
            deep_limit: Some(3),
            newuse: true,
            newrepo: true,
            changed_use: true,
            changed_deps: true,
            changed_slot: true,
            empty_tree: false,
            rebuild_if_new_slot: Some(false),
            ignore_built_slot_operator_deps: true,
        },
        binpkg: BinpkgPolicy {
            usepkg: true,
            getbinpkg: true,
            no_getbinpkg: false,
            usepkgonly: false,
            binpkg_respect_use: Some(true),
            rebuilt_binaries: Some(true),
            binpkg_changed_deps: Some(false),
            rebuilt_binaries_timestamp: Some(1_700_000_000),
            binpkg_respect_user_patches: Some(false),
        },
        graph: GraphPolicy {
            complete_graph: Some(true),
            with_bdeps: Some(true),
            with_bdeps_auto: Some(false),
            dynamic_deps: false,
            verbose_conflicts: true,
        },
        autounmask: AutounmaskPolicy {
            enabled: Some(true),
            keep_masks: Some(true),
            keep_keywords: Some(false),
            allow_use: Some(false),
            allow_license: Some(false),
            unrestricted_atoms: Some(true),
            backtrack: Some(true),
        },
    });
    let intent_d = SolveIntent::Depclean(DepcleanRequest {
        dynamic_deps: true,
        ..Default::default()
    });
    let intent_r_json = serde_json::to_string(&intent_r).unwrap();
    let intent_r_val: Value = serde_json::from_str(&intent_r_json).unwrap();
    assert_eq!(intent_r_val["kind"], "resolve");
    assert_eq!(intent_r_val["deep_limit"], 3);
    assert_eq!(intent_r_val["rebuilt_binaries_timestamp"], 1_700_000_000);
    assert_eq!(
        intent_r_val["exclude"],
        serde_json::json!(["dev-lang/rust"])
    );
    assert_eq!(
        intent_r_val["usepkg_exclude"],
        serde_json::json!(["sys-apps/*"])
    );
    assert_eq!(intent_r_val["autounmask"]["allow_license"], false);
    assert_eq!(
        serde_json::from_str::<SolveIntent>(&intent_r_json).unwrap(),
        intent_r
    );
    assert_eq!(
        serde_json::from_str::<SolveIntent>(&serde_json::to_string(&intent_d).unwrap()).unwrap(),
        intent_d
    );

    // 2. Cross-root + ELF `depclean` snapshot replay (host dirs deleted before replay).
    let fx = ReplayFixture::new("cross-elf");
    let broot_dir = fx.root.join("host-broot");
    let target_dir = fx.root.join("target-root");
    fs::create_dir_all(broot_dir.join("var/db/pkg")).unwrap();
    fs::create_dir_all(target_dir.join("var/db/pkg")).unwrap();
    fs::create_dir_all(target_dir.join("var/lib/portage")).unwrap();
    fs::write(
        target_dir.join("var/lib/portage/world"),
        "app-misc/elf-app\n",
    )
    .unwrap();
    for (cat, pf) in [
        ("app-misc", "elf-app-1.0"),
        ("dev-libs", "kept-elf-lib-1.0"),
        ("app-misc", "orphan-1.0"),
    ] {
        let dir = target_dir.join("var/db/pkg").join(cat).join(pf);
        fs::create_dir_all(&dir).unwrap();
        for (k, v) in [
            ("EAPI", "8\n"),
            ("SLOT", "0\n"),
            ("repository", "gentoo\n"),
            ("LICENSE", "MIT\n"),
            ("KEYWORDS", "amd64\n"),
            ("USE", "amd64\n"),
            ("CONTENTS", ""),
        ] {
            fs::write(dir.join(k), v).unwrap();
        }
    }
    let mut cfg = PortageConfig::load(&LoadOptions {
        config_root: fx.root.clone(),
        root: target_dir.clone(),
        ..Default::default()
    })
    .unwrap();
    cfg.broot = Some(broot_dir);
    cfg.features.remove("preserve-libs");
    let vdb = mortis_store::vdb::load_vdb(&cfg.eroot()).unwrap();
    let idx_of = |name: &str| {
        vdb.packages
            .iter()
            .position(|p| p.cpv.package == name)
            .unwrap()
    };
    let mut pkg_elfs = vec![PkgElfSnapshot::default(); vdb.packages.len()];
    pkg_elfs[idx_of("elf-app")]
        .needed_entries
        .push(NeededEntry {
            arch: "X86_64".into(),
            filename: "/usr/bin/elf-app".into(),
            soname: String::new(),
            runpaths: Vec::new(),
            needed: vec!["libkept.so.1".into()],
            multilib_category: Some("x86_64".into()),
        });
    pkg_elfs[idx_of("kept-elf-lib")]
        .needed_entries
        .push(NeededEntry {
            arch: "X86_64".into(),
            filename: "/usr/lib64/libkept.so.1".into(),
            soname: "libkept.so.1".into(),
            runpaths: Vec::new(),
            needed: Vec::new(),
            multilib_category: Some("x86_64".into()),
        });
    let mut dc_snap = ResolveSnapshot::new(
        cfg.clone(),
        mortis_store::cache::RepoIndex::default(),
        vdb,
        None,
        BinpkgIndex::default(),
    );
    dc_snap.elf_linkage = Some(ElfLinkageSnapshot {
        packages: pkg_elfs,
        default_lib_dirs: vec!["/usr/lib64".into()],
        canonical_dirs: Default::default(),
        preserved_libs: Vec::new(),
        preserved_obj_paths: Default::default(),
    });
    let dc_bundle = out_dir.path().join("cross-elf-dc.json.zst");
    write_snapshot_bundle(
        &dc_bundle,
        &dc_snap,
        &SolveIntent::Depclean(DepcleanRequest::default()),
        &SnapshotSanitizeOptions::default(),
    )
    .unwrap();

    // 3. Conflict replay preserves `warnings` (including `filter_warnings` from
    //    `ResolveOutcome::Conflict`).
    let mut conflict_cfg = cfg;
    conflict_cfg
        .warnings
        .push("snapshot-conflict-warning".into());
    let conflict_snap = ResolveSnapshot::new(
        conflict_cfg,
        mortis_store::cache::RepoIndex::default(),
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );
    let conflict_bundle = out_dir.path().join("conflict-warn.json.zst");
    write_snapshot_bundle(
        &conflict_bundle,
        &conflict_snap,
        &SolveIntent::Resolve(ResolveRequest {
            targets: vec!["app-misc/nonexistent".into()],
            selection: SelectionPolicy {
                usepkg_exclude: vec!["app-misc/foo".into()],
                usepkg_include: vec!["app-misc/foo".into()],
                ..Default::default()
            },
            ..Default::default()
        }),
        &SnapshotSanitizeOptions::default(),
    )
    .unwrap();

    fx.delete_fixture();

    let dc_out = run_mortis(
        &["replay", "--json", dc_bundle.to_str().unwrap()],
        &[],
        None,
    );
    assert_eq!(
        dc_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&dc_out.stderr)
    );
    let dc_doc: Value = serde_json::from_slice(&dc_out.stdout).unwrap();
    let removed: Vec<&str> = dc_doc["remove"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["cpv"].as_str().unwrap())
        .collect();
    assert_eq!(
        removed,
        ["app-misc/orphan-1.0"],
        "ELF replay must protect dev-libs/kept-elf-lib-1.0 and remove only orphan-1.0"
    );

    let c_out = run_mortis(
        &["replay", "--json", conflict_bundle.to_str().unwrap()],
        &[],
        None,
    );
    assert_eq!(c_out.status.code(), Some(1));
    let c_doc: Value = serde_json::from_slice(&c_out.stdout).unwrap();
    let c_warnings = c_doc["warnings"].as_array().unwrap();
    assert!(
        c_warnings
            .iter()
            .any(|w| w.as_str() == Some("snapshot-conflict-warning")),
        "conflict replay must preserve config warnings: {c_doc}"
    );
    assert!(
        c_warnings.iter().any(|w| {
            w.as_str()
                .is_some_and(|s| s.contains("--usepkg-exclude") && s.contains("--usepkg-include"))
        }),
        "conflict replay must preserve filter_warnings: {c_doc}"
    );
}

#[test]
fn replay_accepts_legacy_flat_resolve_request_with_autounmask_license() {
    let fx = ReplayFixture::new("legacy-v1-req");
    let out_dir = TempDir::new("legacy-v1-req-out");
    // Package requires a non-accepted proprietary license so we can verify
    // legacy top-level `"autounmask_license": false` inside the bundle JSON
    // is folded into `autounmask.allow_license` and withholds license changes.
    let md5_dir = fx.repo.join("metadata/md5-cache/app-misc");
    fs::create_dir_all(&md5_dir).unwrap();
    fs::write(
        md5_dir.join("eula-app-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=Proprietary-EULA\nDESCRIPTION=EULA test\n",
    )
    .unwrap();
    fs::write(
        fx.root.join("etc/portage/make.conf"),
        "ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"-* MIT\"\n",
    )
    .unwrap();

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: fx.root.clone(),
        root: fx.root.clone(),
        ..Default::default()
    })
    .unwrap();
    let repos = load_repos(&cfg).unwrap();
    let snap = ResolveSnapshot::new(
        cfg,
        repos,
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );
    // Construct a pre-Wave-4 internally-tagged `SolveIntent::Resolve` JSON
    // with flat `ResolveRequest` fields and legacy top-level `"autounmask_license": false`
    // (and NO nested `"autounmask"`).
    let legacy_intent = serde_json::json!({
        "kind": "resolve",
        "targets": ["app-misc/eula-app"],
        "update": true,
        "deep": false,
        "newuse": false,
        "changed_use": false,
        "with_bdeps": null,
        "noreplace": false,
        "changed_slot": false,
        "usepkg": false,
        "getbinpkg": false,
        "usepkgonly": false,
        "binpkg_respect_use": null,
        "oneshot": false,
        "empty_tree": false,
        "autounmask_license": false
    });
    let legacy_bundle = out_dir.path().join("legacy-v1.json.zst");
    write_snapshot_bundle(
        &legacy_bundle,
        &snap,
        &legacy_intent,
        &SnapshotSanitizeOptions::default(),
    )
    .unwrap();
    fx.delete_fixture();

    let replayed = run_mortis(
        &["replay", "--json", legacy_bundle.to_str().unwrap()],
        &[],
        None,
    );
    assert_eq!(
        replayed.status.code(),
        Some(1),
        "stderr={}",
        String::from_utf8_lossy(&replayed.stderr)
    );
    let doc: Value = serde_json::from_slice(&replayed.stdout).unwrap();
    assert_eq!(doc["status"], "unsat");
    assert_eq!(
        doc["conflict"]["withheld_license_conflict"], true,
        "legacy top-level autounmask_license=false must withhold license changes on offline replay: {doc}"
    );
    assert!(
        doc["conflict"]["config_changes"]
            .as_array()
            .is_none_or(|a| a.is_empty()),
        "withheld license change must not appear in config_changes: {doc}"
    );
}
