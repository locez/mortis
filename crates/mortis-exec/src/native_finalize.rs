//! Pure-Rust wave-finalization fast path and per-wave touch tracking for
//! [`crate::NativeMergeProvider`].
//!
//! When a wave ran strictly in pure Rust (no Portage Python daemon spawned for
//! bash lifecycle hooks or legacy `.tbz2` fallback), no `/etc/env.d/` entry
//! was touched, and the target root is already initialized (`/etc/profile.env`
//! exists whenever `/etc/env.d` does), wave finalization completes 100% in Rust
//! with zero Python startup: Portage-exact `ldconfig` when shared libraries
//! changed, GNU info `dir` regeneration when `/usr/share/info` changed,
//! OFD-locked atomic `@world` updates, `preserved_libs_registry` summary, and
//! `CONFIG_PROTECT` `._cfgNNNN_*` scanning.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use mortis_merge::MergeConfig;
use mortis_merge::finalize::{
    find_cfg_updates, read_preserved_libs_summary, regen_info_dirs, update_world_locked,
};
use mortis_plan::PreservedLib;
use mortis_pms::Cpv;

use crate::seam::{ExecError, FinalizeOutcome, MergedSummary};

/// Atomically captured snapshot of per-wave flags returned by [`WaveFlags::take_all`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WaveFlagsSnapshot {
    pub(crate) daemon_started: bool,
    pub(crate) touched_env_d: bool,
    pub(crate) touched_shared_libs: bool,
    pub(crate) touched_info_dir: bool,
}

/// Per-wave atomic state shared across clones of [`crate::NativeMergeProvider`].
#[derive(Debug, Default)]
pub(crate) struct WaveFlags {
    daemon_started: AtomicBool,
    touched_env_d: AtomicBool,
    touched_shared_libs: AtomicBool,
    touched_info_dir: AtomicBool,
}

impl WaveFlags {
    /// Marks that the Portage Python daemon was invoked during this wave.
    pub(crate) fn mark_daemon_started(&self) {
        self.daemon_started.store(true, Ordering::Release);
    }

    /// Records wave-touch flags reported by a native merge or unmerge.
    pub(crate) fn record_touch(
        &self,
        touched_env_d: bool,
        touched_shared_libs: bool,
        touched_info_dir: bool,
    ) {
        if touched_env_d {
            self.touched_env_d.store(true, Ordering::Release);
        }
        if touched_shared_libs {
            self.touched_shared_libs.store(true, Ordering::Release);
        }
        if touched_info_dir {
            self.touched_info_dir.store(true, Ordering::Release);
        }
    }

    /// Atomically reads and resets all 4 per-wave flags so a reused provider
    /// always begins the next wave cleanly.
    pub(crate) fn take_all(&self) -> WaveFlagsSnapshot {
        WaveFlagsSnapshot {
            daemon_started: self.daemon_started.swap(false, Ordering::AcqRel),
            touched_env_d: self.touched_env_d.swap(false, Ordering::AcqRel),
            touched_shared_libs: self.touched_shared_libs.swap(false, Ordering::AcqRel),
            touched_info_dir: self.touched_info_dir.swap(false, Ordering::AcqRel),
        }
    }
}

/// Executes coalesced wave finalization purely in Rust (zero Python startup).
pub(crate) fn finalize_wave_pure_rust(
    cfg: &MergeConfig,
    chost: Option<&str>,
    touched_shared_libs: bool,
    touched_info_dir: bool,
    merged: &[MergedSummary],
    deselect: &[String],
) -> Result<FinalizeOutcome, ExecError> {
    if touched_shared_libs {
        run_ldconfig_best_effort(&cfg.root, &cfg.eroot, chost);
    }
    if touched_info_dir && !cfg.features.noinfo {
        regen_info_dirs(&cfg.eroot, &[]);
    }

    let record_atoms = build_record_atoms(merged);
    let world =
        update_world_locked(&cfg.eroot, &record_atoms, deselect).map_err(|e| ExecError::Merge {
            cpv: "wave".to_owned(),
            message: format!("failed to update @world: {e}"),
        })?;

    let preserved_libs: Vec<PreservedLib> = read_preserved_libs_summary(&cfg.eroot)
        .map_err(|e| ExecError::Merge {
            cpv: "wave".to_owned(),
            message: format!("failed to read preserved_libs_registry: {e}"),
        })?
        .into_iter()
        .map(|(cpv, paths)| PreservedLib { cpv, paths })
        .collect();

    let protected_files =
        find_cfg_updates(&cfg.eroot, &cfg.config_protect, &cfg.config_protect_mask);

    Ok(FinalizeOutcome {
        elogs: Vec::new(),
        protected_files,
        preserved_libs,
        world_notices: world.world_notices,
        recorded_world: world.recorded_world,
        deselected_world: world.deselected_world,
        notices: Vec::new(),
    })
}

/// Builds canonical `@world` record atoms matching `merge_helper.py`: uses
/// `item.world_atom` when non-empty, otherwise derives `category/package` via
/// `mortis_pms::Cpv`.
pub(crate) fn build_record_atoms(merged: &[MergedSummary]) -> Vec<String> {
    let mut atoms = Vec::new();
    for item in merged {
        if !item.record_world {
            continue;
        }
        let atom = item
            .world_atom
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                item.cpv
                    .parse::<Cpv>()
                    .map(|c| c.cp())
                    .unwrap_or_else(|_| item.cpv.trim().to_owned())
            });
        if !atom.is_empty() {
            atoms.push(atom);
        }
    }
    atoms
}

/// Runs `ldconfig -X` directly (matching Portage 3.0.83's
/// `portage/util/env_update.py::_env_update`) when shared libraries changed
/// during the wave:
/// - `ROOT == /`: invokes `/sbin/ldconfig -X` (falling back to `ldconfig` in `PATH`).
/// - `ROOT != /`: invokes `<bin> -X -r <root>` ONLY when `{chost}-ldconfig`
///   exists in `PATH` or `<eroot>/sbin/ldconfig` / `<eroot>/usr/sbin/ldconfig`
///   exists and is executable, skipping cleanly on glibc-less isolated roots so
///   no spurious `var/cache/ldconfig/aux-cache` is created.
fn run_ldconfig_best_effort(root: &Path, eroot: &Path, chost: Option<&str>) {
    let path_env = std::env::var_os("PATH");
    let Some(bin) = resolve_ldconfig_bin(root, eroot, chost, path_env.as_deref()) else {
        return;
    };
    let mut cmd = Command::new(&bin);
    cmd.arg("-X");
    if !is_root_slash(root) {
        cmd.arg("-r").arg(root);
    }
    cmd.current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for attempt in 0..5 {
        match cmd.status() {
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) && attempt < 4 => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => break,
        }
    }
}

fn resolve_ldconfig_bin(
    root: &Path,
    eroot: &Path,
    chost: Option<&str>,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    if is_root_slash(root) {
        let sbin = PathBuf::from("/sbin/ldconfig");
        if is_executable_file(&sbin) {
            return Some(sbin);
        }
        return find_executable_in_path("ldconfig", path_env);
    }

    if !root.join("etc").is_dir() {
        return None;
    }

    if let Some(chost) = chost.map(str::trim).filter(|s| !s.is_empty())
        && let Some(cross) = find_executable_in_path(&format!("{chost}-ldconfig"), path_env)
    {
        return Some(cross);
    }

    for rel in ["sbin/ldconfig", "usr/sbin/ldconfig"] {
        let cand = eroot.join(rel);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }

    None
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

fn find_executable_in_path(name: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    let path_env = path_env?;
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_root_slash(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::RootDir), None)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use std::sync::atomic::AtomicU64;

    fn mk_tmp(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-nfin-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_exec_stub(path: &Path, body: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn build_record_atoms_matches_merge_helper_canonicalization() {
        let merged = vec![
            MergedSummary {
                cpv: "app-misc/foo-1.0".into(),
                slot: "0".into(),
                record_world: true,
                world_atom: Some("  app-misc/foo  ".into()),
            },
            MergedSummary {
                cpv: "dev-lang/python-3.13.1".into(),
                slot: "3.13".into(),
                record_world: true,
                world_atom: Some("dev-lang/python:3.13".into()),
            },
            MergedSummary {
                cpv: "app-misc/fallback-1.2.3-r1".into(),
                slot: "0".into(),
                record_world: true,
                world_atom: None,
            },
            MergedSummary {
                cpv: "app-misc/blank-atom-2.0".into(),
                slot: "0".into(),
                record_world: true,
                world_atom: Some("   ".into()),
            },
            MergedSummary {
                cpv: "dev-libs/implicit-1.0".into(),
                slot: "0".into(),
                record_world: false,
                world_atom: Some("dev-libs/implicit".into()),
            },
        ];

        assert_eq!(
            build_record_atoms(&merged),
            vec![
                "app-misc/foo",
                "dev-lang/python:3.13",
                "app-misc/fallback",
                "app-misc/blank-atom",
            ]
        );
    }

    #[test]
    fn wave_flags_reset_cleanly_on_take_all() {
        let flags = WaveFlags::default();
        assert_eq!(flags.take_all(), WaveFlagsSnapshot::default());

        flags.mark_daemon_started();
        flags.record_touch(true, false, true);
        assert_eq!(
            flags.take_all(),
            WaveFlagsSnapshot {
                daemon_started: true,
                touched_env_d: true,
                touched_shared_libs: false,
                touched_info_dir: true,
            }
        );
        assert_eq!(flags.take_all(), WaveFlagsSnapshot::default());

        flags.record_touch(false, true, false);
        assert_eq!(
            flags.take_all(),
            WaveFlagsSnapshot {
                daemon_started: false,
                touched_env_d: false,
                touched_shared_libs: true,
                touched_info_dir: false,
            }
        );
        assert_eq!(flags.take_all(), WaveFlagsSnapshot::default());
    }

    #[test]
    fn is_root_slash_handles_root_and_isolated_paths() {
        assert!(is_root_slash(Path::new("/")));
        assert!(is_root_slash(Path::new("//")));
        assert!(!is_root_slash(Path::new("/tmp/root")));
        assert!(!is_root_slash(Path::new("relative")));
    }

    #[test]
    fn ldconfig_resolution_for_root_slash_uses_sbin_or_path_fallback() {
        let tmp = mk_tmp("ldcfg-slash");
        let fake_ldc = tmp.join("bin/ldconfig");
        write_exec_stub(&fake_ldc, "#!/bin/sh\nexit 0\n");

        let resolved = resolve_ldconfig_bin(
            Path::new("/"),
            Path::new("/"),
            None,
            Some(tmp.join("bin").as_os_str()),
        );
        if is_executable_file(Path::new("/sbin/ldconfig")) {
            assert_eq!(resolved, Some(PathBuf::from("/sbin/ldconfig")));
        } else {
            assert_eq!(resolved, Some(fake_ldc));
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ldconfig_skipped_for_non_slash_root_without_target_or_cross_binary() {
        let tmp = mk_tmp("ldcfg-skip");
        let root = tmp.join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/ld.so.conf"), b"/usr/lib64\n").unwrap();

        // Non-executable stub must still be ignored.
        fs::create_dir_all(root.join("sbin")).unwrap();
        fs::write(root.join("sbin/ldconfig"), b"not-exec").unwrap();
        fs::set_permissions(root.join("sbin/ldconfig"), Permissions::from_mode(0o644)).unwrap();

        assert_eq!(
            resolve_ldconfig_bin(
                &root,
                &root,
                Some("x86_64-pc-linux-gnu"),
                Some(OsStr::new(""))
            ),
            None
        );

        run_ldconfig_best_effort(&root, &root, None);
        assert!(
            !root.join("var/cache/ldconfig/aux-cache").exists(),
            "isolated glibc-less root must not get spurious aux-cache"
        );
        assert!(!root.join("etc/ld.so.cache").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ldconfig_runs_for_non_slash_root_with_target_sbin_usr_sbin_or_chost_binary() {
        let tmp = mk_tmp("ldcfg-present");
        let root = tmp.join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        let marker = tmp.join("args.txt");

        // 1. `<eroot>/sbin/ldconfig` present -> resolved and invoked with `-X -r <root>`.
        let target_sbin = root.join("sbin/ldconfig");
        write_exec_stub(
            &target_sbin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{}\"\n",
                marker.display()
            ),
        );
        assert_eq!(
            resolve_ldconfig_bin(&root, &root, None, Some(OsStr::new(""))),
            Some(target_sbin.clone())
        );
        run_ldconfig_best_effort(&root, &root, None);
        assert_eq!(
            fs::read_to_string(&marker).unwrap().trim(),
            format!("-X -r {}", root.display())
        );

        // 2. `<eroot>/usr/sbin/ldconfig` fallback when `sbin/ldconfig` is absent.
        fs::remove_file(&target_sbin).unwrap();
        let target_usr_sbin = root.join("usr/sbin/ldconfig");
        write_exec_stub(&target_usr_sbin, "#!/bin/sh\nexit 0\n");
        assert_eq!(
            resolve_ldconfig_bin(&root, &root, None, Some(OsStr::new(""))),
            Some(target_usr_sbin)
        );

        // 3. `{chost}-ldconfig` in PATH takes precedence for cross-compile roots.
        let cross_bin = tmp.join("cross/aarch64-unknown-linux-gnu-ldconfig");
        write_exec_stub(&cross_bin, "#!/bin/sh\nexit 0\n");
        assert_eq!(
            resolve_ldconfig_bin(
                &root,
                &root,
                Some("aarch64-unknown-linux-gnu"),
                Some(tmp.join("cross").as_os_str()),
            ),
            Some(cross_bin)
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
