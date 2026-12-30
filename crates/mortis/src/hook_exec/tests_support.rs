//! Shared fixtures and helpers for `hook_exec` unit tests.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use mortis_plan::{HookEvent, HookOnError};
use mortis_solver::{Engine as SolverEngine, SolverConfig, SolverData};
use mortis_store::hooks::HookManifest;

use crate::output::Style;

use super::HookContext;

pub(super) const PLAIN: Style = Style::new(false);

pub(super) struct TempTestDir(PathBuf);

impl TempTestDir {
    pub(super) fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-hook-exec-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }

    pub(super) fn write_script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn make_manifest(
    name: &str,
    events: Vec<HookEvent>,
    command: Vec<String>,
    timeout: u64,
    on_error: Option<HookOnError>,
) -> HookManifest {
    HookManifest {
        path: PathBuf::from(format!("/etc/mortis/hooks.d/10-{name}.conf")),
        name: name.to_owned(),
        events,
        command,
        watch: Vec::new(),
        stamp: None,
        timeout,
        on_error,
    }
}

pub(super) fn wait_for_pid_file(path: &Path, max_wait: Duration) -> u32 {
    let start = Instant::now();
    while start.elapsed() < max_wait {
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            return pid;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for pid file {}", path.display());
}

fn process_alive(pid: u32) -> bool {
    let stat_path = PathBuf::from(format!("/proc/{pid}/stat"));
    match fs::read_to_string(&stat_path) {
        Ok(contents) => {
            let state = contents
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next());
            !matches!(state, Some("Z" | "X"))
        }
        Err(_) => false,
    }
}

pub(super) fn wait_until_dead(pid: u32, max_wait: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < max_wait {
        if !process_alive(pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    !process_alive(pid)
}

pub(super) fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Minimal synthetic Portage config + md5-cache repository builder for
/// deterministic warm-index multi-round `--autounmask-write` tests.
pub(super) struct SyntheticPortage {
    pub(super) tmp: TempTestDir,
    repo_dir: PathBuf,
}

impl SyntheticPortage {
    pub(super) fn new(tag: &str) -> Self {
        let tmp = TempTestDir::new(tag);
        let root = tmp.path();
        let profile = root.join("etc/portage/make.profile");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join("eapi"), "8\n").unwrap();
        fs::write(
            profile.join("make.defaults"),
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\nUSE=\"\"\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/portage/make.conf"),
            "ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("var/db/pkg")).unwrap();
        fs::create_dir_all(root.join("var/lib/portage")).unwrap();

        let repo_dir = root.join("repo");
        fs::create_dir_all(repo_dir.join("metadata/md5-cache")).unwrap();
        fs::create_dir_all(repo_dir.join("profiles")).unwrap();
        fs::write(repo_dir.join("metadata/layout.conf"), "masters =\n").unwrap();
        fs::write(repo_dir.join("profiles/repo_name"), "test\n").unwrap();
        fs::write(repo_dir.join("profiles/arch.list"), "amd64\n").unwrap();
        fs::write(repo_dir.join("profiles/categories"), "app-misc\ndev-libs\n").unwrap();
        fs::write(
            repo_dir.join("profiles/license_groups"),
            "FREE MIT GPL-2\nEULA PROPRIETARY\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("usr/share/portage/config")).unwrap();
        fs::write(
            root.join("usr/share/portage/config/repos.conf"),
            format!(
                "[DEFAULT]\nmain-repo = test\n\n[test]\nlocation = {}\n",
                repo_dir.display()
            ),
        )
        .unwrap();

        Self { tmp, repo_dir }
    }

    pub(super) fn root(&self) -> &Path {
        self.tmp.path()
    }

    pub(super) fn add_pkg(
        &self,
        cat: &str,
        pf: &str,
        keywords: &str,
        license: &str,
        iuse: &str,
        rdepend: &str,
    ) {
        let dir = self.repo_dir.join("metadata/md5-cache").join(cat);
        fs::create_dir_all(&dir).unwrap();
        let content = format!(
            "DEFINED_PHASES=-\nEAPI=8\nIUSE={iuse}\nKEYWORDS={keywords}\nLICENSE={license}\nRDEPEND={rdepend}\nSLOT=0\n_md5_=00000000000000000000000000000000\n"
        );
        fs::write(dir.join(pf), content).unwrap();
    }

    pub(super) fn mask_atom(&self, atom: &str) {
        let mask_file = self.repo_dir.join("profiles/package.mask");
        let mut cur = fs::read_to_string(&mask_file).unwrap_or_default();
        cur.push_str(atom);
        cur.push('\n');
        fs::write(mask_file, cur).unwrap();
    }

    pub(super) fn load_opts(&self) -> mortis_store::config::LoadOptions {
        mortis_store::config::LoadOptions {
            config_root: self.root().to_path_buf(),
            root: self.root().to_path_buf(),
            repo_overrides: vec![("test".into(), self.repo_dir.clone())],
            env_overrides: std::collections::BTreeMap::new(),
        }
    }

    pub(super) fn solver_and_data(&self) -> (SolverEngine, SolverData, HookContext) {
        let cfg = SolverConfig {
            config_root: self.root().to_path_buf(),
            root: self.root().to_path_buf(),
            repo_overrides: vec![("test".into(), self.repo_dir.clone())],
            ..Default::default()
        };
        let solver = SolverEngine::new(cfg).with_host_env(false);
        let portage_cfg = mortis_store::config::PortageConfig::load(&self.load_opts()).unwrap();
        let (data, _) = SolverEngine::load_data_with_config(portage_cfg).unwrap();
        let ctx =
            HookContext::with_cwd_and_sudo("weave", self.root(), self.root(), Path::new("/"), None);
        (solver, data, ctx)
    }
}
