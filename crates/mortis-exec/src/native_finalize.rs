//! Pure-Rust wave-finalization fast path and per-wave touch tracking for
//! [`crate::NativeMergeProvider`].
//!
//! When a wave ran strictly in pure Rust (no Portage Python daemon spawned for
//! bash lifecycle hooks or legacy `.tbz2` fallback) and no `/etc/env.d/` entry
//! was touched, wave finalization completes 100% in Rust with zero Python
//! startup: best-effort `ldconfig` when shared libraries changed, OFD-locked
//! atomic `@world` updates, `preserved_libs_registry` summary, and
//! `CONFIG_PROTECT` `._cfgNNNN_*` scanning.

use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use mortis_merge::MergeConfig;
use mortis_merge::finalize::{find_cfg_updates, read_preserved_libs_summary, update_world_locked};
use mortis_plan::PreservedLib;
use mortis_pms::Cpv;

use crate::seam::{ExecError, FinalizeOutcome, MergedSummary};

/// Per-wave atomic state shared across clones of [`crate::NativeMergeProvider`].
#[derive(Debug, Default)]
pub(crate) struct WaveFlags {
    daemon_started: AtomicBool,
    touched_env_d: AtomicBool,
    touched_shared_libs: AtomicBool,
}

impl WaveFlags {
    /// Marks that the Portage Python daemon was invoked during this wave.
    pub(crate) fn mark_daemon_started(&self) {
        self.daemon_started.store(true, Ordering::Release);
    }

    /// Records wave-touch flags reported by a native merge or unmerge.
    pub(crate) fn record_touch(&self, touched_env_d: bool, touched_shared_libs: bool) {
        if touched_env_d {
            self.touched_env_d.store(true, Ordering::Release);
        }
        if touched_shared_libs {
            self.touched_shared_libs.store(true, Ordering::Release);
        }
    }

    /// Atomically reads and resets all 3 per-wave flags so a reused provider
    /// always begins the next wave cleanly.
    pub(crate) fn take_all(&self) -> (bool, bool, bool) {
        let daemon = self.daemon_started.swap(false, Ordering::AcqRel);
        let env_d = self.touched_env_d.swap(false, Ordering::AcqRel);
        let shlibs = self.touched_shared_libs.swap(false, Ordering::AcqRel);
        (daemon, env_d, shlibs)
    }
}

/// Executes coalesced wave finalization purely in Rust (zero Python startup).
pub(crate) fn finalize_wave_pure_rust(
    cfg: &MergeConfig,
    touched_shared_libs: bool,
    merged: &[MergedSummary],
    deselect: &[String],
) -> Result<FinalizeOutcome, ExecError> {
    if touched_shared_libs {
        run_ldconfig_best_effort(&cfg.root);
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

/// Runs `ldconfig -X` directly (matching Portage `env_update`'s no-links cache
/// regeneration) when shared libraries changed during the wave. Best-effort and
/// non-fatal if `ldconfig` is absent or cannot write `/etc/ld.so.cache` in
/// unprivileged isolated roots.
fn run_ldconfig_best_effort(root: &Path) {
    let root_is_slash = is_root_slash(root);
    if !root_is_slash && !root.join("etc").is_dir() {
        return;
    }

    let invoke = |bin: &str| {
        let mut cmd = Command::new(bin);
        cmd.arg("-X");
        if !root_is_slash {
            cmd.arg("-r").arg(root);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };

    if let Err(err) = invoke("/sbin/ldconfig")
        && err.kind() == ErrorKind::NotFound
    {
        let _ = invoke("ldconfig");
    }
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
        assert_eq!(flags.take_all(), (false, false, false));

        flags.mark_daemon_started();
        flags.record_touch(true, false);
        assert_eq!(flags.take_all(), (true, true, false));
        assert_eq!(flags.take_all(), (false, false, false));

        flags.record_touch(false, true);
        assert_eq!(flags.take_all(), (false, false, true));
        assert_eq!(flags.take_all(), (false, false, false));
    }

    #[test]
    fn is_root_slash_handles_root_and_isolated_paths() {
        assert!(is_root_slash(Path::new("/")));
        assert!(is_root_slash(Path::new("//")));
        assert!(!is_root_slash(Path::new("/tmp/root")));
        assert!(!is_root_slash(Path::new("relative")));
    }
}
