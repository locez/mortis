//! Portage probe: the [`PlanSource`] provider that runs the embedded
//! `probe.py` against the installed Portage API (`python3`) to resolve
//! emerge arguments into a [`FetchManifest`], and that registers landed
//! PKGDIR binpkgs in `$PKGDIR/Packages` through `bintree.inject()`.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mortis_exec::portage_merge::scrub_portage_subprocess_env;
use mortis_plan::{FetchManifest, PlanError, PlanSource};
use mortis_store::hooks::is_effective_root;
use serde_json::Value;

use crate::hook_exec::scrub_subprocess_env;

/// The probe script (read-only Portage API client).
const SCRIPT: &str = include_str!("probe.py");

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

/// Applies canonical Portage + root subprocess environment scrubbing onto
/// `cmd` so Python, shell, and dynamic-linker hijack variables (`LD_*`,
/// `BASH_FUNC_*`, `BASH_ENV`, `ENV`, `IFS`, `CDPATH`, `SHELLOPTS`, `BASHOPTS`,
/// `PYTHON*`, `EPYTHON`, etc.) cannot leak into `probe.py` or child processes
/// spawned by Portage (`AGENTS.md` §2 / SEC-6).
fn scrub_probe_cmd_env(cmd: &mut Command, effective_root: bool) {
    scrub_portage_subprocess_env(cmd);
    scrub_subprocess_env(cmd, effective_root);
}

/// Resolves the system `python3` executable for embedded Portage helpers:
/// 1. `${EPREFIX}/usr/bin/python3` when `eprefix` is non-empty and executable.
/// 2. `/usr/bin/python3` when executable.
/// 3. `python3` in `path_env`, skipping empty segments and `${VIRTUAL_ENV}/bin`
///    so an active developer virtualenv cannot shadow system Portage Python.
/// 4. Fallback to `"python3"`.
pub(crate) fn resolve_system_python_with(
    eprefix: Option<&OsStr>,
    path_env: Option<&OsStr>,
    virtual_env: Option<&OsStr>,
    is_exec: impl Fn(&Path) -> bool,
) -> PathBuf {
    if let Some(pfx) = eprefix
        && !pfx.is_empty()
    {
        let pfx_trimmed = pfx.to_str().map_or(pfx, |s| OsStr::new(s.trim()));
        if !pfx_trimmed.is_empty() && pfx_trimmed != OsStr::new("/") {
            let candidate = Path::new(pfx_trimmed).join("usr/bin/python3");
            if is_exec(&candidate) {
                return candidate;
            }
        }
    }
    let usr_bin = Path::new("/usr/bin/python3");
    if is_exec(usr_bin) {
        return usr_bin.to_path_buf();
    }
    let venv_bin = virtual_env
        .filter(|v| !v.is_empty())
        .map(|v| Path::new(v).join("bin"));
    if let Some(path_env) = path_env {
        for dir in std::env::split_paths(path_env) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            if venv_bin.as_deref() == Some(dir.as_path()) {
                continue;
            }
            let candidate = dir.join("python3");
            if is_exec(&candidate) {
                return candidate;
            }
        }
    }
    PathBuf::from("python3")
}

/// Portage environment overrides shared by every probe invocation.
#[derive(Debug, Clone, Default)]
pub(crate) struct PortageEnv {
    /// `PORTAGE_CONFIGROOT`.
    pub(crate) config_root: Option<PathBuf>,
    /// `ROOT`.
    pub(crate) root: Option<PathBuf>,
    /// `DISTDIR`.
    pub(crate) distdir: Option<PathBuf>,
    /// `PKGDIR`.
    pub(crate) pkgdir: Option<PathBuf>,
    /// Extra environment (tests point `PORTAGE_OVERRIDE_EPREFIX` at fixtures).
    pub(crate) extra: Vec<(String, OsString)>,
    /// Test-only: scrub ambient outer Portage ebuild env vars before applying overrides.
    #[cfg(test)]
    pub(crate) scrub_outer_portage_env: bool,
}

impl PortageEnv {
    fn extra_last(&self, key: &str) -> Option<&OsStr> {
        self.extra
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_os_str())
    }

    fn effective_eprefix(&self, inherit_ambient: bool) -> Option<OsString> {
        if let Some(v) = self.extra_last("EPREFIX") {
            return (!v.is_empty()).then(|| v.to_os_string());
        }
        if let Some(v) = self
            .extra_last("PORTAGE_OVERRIDE_EPREFIX")
            .filter(|v| !v.is_empty())
        {
            return Some(v.to_os_string());
        }
        if inherit_ambient {
            if let Some(v) = std::env::var_os("EPREFIX") {
                return (!v.is_empty()).then_some(v);
            }
            if let Some(v) = std::env::var_os("PORTAGE_OVERRIDE_EPREFIX").filter(|v| !v.is_empty())
            {
                return Some(v);
            }
        }
        None
    }

    fn resolve_python(&self, inherit_ambient: bool) -> PathBuf {
        let eprefix = self.effective_eprefix(inherit_ambient);
        resolve_system_python_with(
            eprefix.as_deref(),
            std::env::var_os("PATH").as_deref(),
            std::env::var_os("VIRTUAL_ENV").as_deref(),
            is_executable_file,
        )
    }

    /// Builds the hardened `python3` subprocess command for `probe.py <mode> <args>`.
    fn build_command(&self, mode: &str, args: &[OsString], effective_root: bool) -> Command {
        #[cfg(test)]
        let inherit_ambient = !self.scrub_outer_portage_env;
        #[cfg(not(test))]
        let inherit_ambient = true;

        let python = self.resolve_python(inherit_ambient);
        let mut cmd = Command::new(&python);
        cmd.args(["-I", "-B", "-X", "utf8", "-c", SCRIPT])
            .arg(mode)
            .args(args)
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        #[cfg(test)]
        if self.scrub_outer_portage_env {
            tests::scrub_outer_portage_env(&mut cmd);
        }

        let non_empty_path = |v: Option<&OsStr>| -> Option<PathBuf> {
            let v = v?;
            let trimmed = v.to_str().map_or(v, |s| OsStr::new(s.trim()));
            (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
        };
        let eff_config_root = self
            .config_root
            .as_deref()
            .and_then(|p| non_empty_path(Some(p.as_os_str())))
            .or_else(|| non_empty_path(self.extra_last("PORTAGE_CONFIGROOT")))
            .or_else(|| non_empty_path(self.extra_last("PORTAGE_OVERRIDE_EPREFIX")))
            .or_else(|| {
                inherit_ambient
                    .then(|| non_empty_path(std::env::var_os("PORTAGE_CONFIGROOT").as_deref()))
                    .flatten()
            })
            .or_else(|| {
                inherit_ambient
                    .then(|| {
                        non_empty_path(std::env::var_os("PORTAGE_OVERRIDE_EPREFIX").as_deref())
                    })
                    .flatten()
            })
            .unwrap_or_else(|| PathBuf::from("/"));
        let eff_root = self
            .root
            .as_deref()
            .and_then(|p| non_empty_path(Some(p.as_os_str())))
            .or_else(|| non_empty_path(self.extra_last("ROOT")))
            .or_else(|| {
                inherit_ambient
                    .then(|| non_empty_path(std::env::var_os("ROOT").as_deref()))
                    .flatten()
            })
            .unwrap_or_else(|| PathBuf::from("/"));

        cmd.env("PORTAGE_CONFIGROOT", &eff_config_root);
        cmd.env("ROOT", &eff_root);
        let has_sysroot_arg = args
            .iter()
            .any(|a| a == "--sysroot" || a.to_str().is_some_and(|s| s.starts_with("--sysroot=")));
        if eff_root == Path::new("/") && !has_sysroot_arg && self.extra_last("SYSROOT").is_none() {
            cmd.env("SYSROOT", "/");
        }

        let overrides = [("DISTDIR", &self.distdir), ("PKGDIR", &self.pkgdir)];
        for (var, value) in overrides {
            if let Some(value) = value {
                cmd.env(var, value);
            }
        }
        cmd.envs(self.extra.iter().map(|(k, v)| (k, v)));
        scrub_probe_cmd_env(&mut cmd, effective_root);
        cmd
    }

    /// Runs `probe.py <mode> <args>` feeding `stdin`; returns its JSON stdout.
    fn run(&self, mode: &str, args: &[OsString], stdin: &[u8]) -> Result<Value, PlanError> {
        let source =
            |what: &str, e: &dyn std::fmt::Display| PlanError::Source(format!("{what}: {e}"));
        let mut cmd = self.build_command(mode, args, is_effective_root());
        let mut child = cmd.spawn().map_err(|e| source("cannot run python3", &e))?;
        // The probe reads stdin to EOF before writing stdout: no deadlock.
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(stdin)
                .map_err(|e| source("probe stdin", &e))?;
        }
        let out = child.wait_with_output().map_err(|e| source("probe", &e))?;
        let json: Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| source(&format!("probe ({}) printed no JSON", out.status), &e))?;
        match json.get("error") {
            Some(err) => Err(PlanError::Source(describe(err))),
            None if out.status.success() => Ok(json),
            None => Err(PlanError::Source(format!("probe failed ({})", out.status))),
        }
    }

    /// Registers binpkgs landed under PKGDIR in `$PKGDIR/Packages`, the
    /// way emerge does after its own fetch; forwards `emerge_args` so
    /// root/config-root flags passed there apply identically. Returns
    /// `(path, reason)` for each package Portage rejected.
    pub(crate) fn inject(
        &self,
        emerge_args: &[OsString],
        entries: &[(String, PathBuf)],
    ) -> Result<Vec<(PathBuf, String)>, PlanError> {
        let input: Vec<Value> = entries
            .iter()
            .map(|(cpv, path)| serde_json::json!({"cpv": cpv, "path": path}))
            .collect();
        let out = self.run(
            "inject",
            emerge_args,
            Value::from(input).to_string().as_bytes(),
        )?;
        let results = out["injected"].as_array().cloned().unwrap_or_default();
        Ok(results
            .into_iter()
            .filter(|r| r["ok"] != Value::Bool(true))
            .map(|r| {
                let path = PathBuf::from(r["path"].as_str().unwrap_or_default());
                (
                    path,
                    r["detail"].as_str().unwrap_or("rejected").trim().to_owned(),
                )
            })
            .collect())
    }
}

/// Renders the probe's structured `{"kind","message","detail"}` error.
fn describe(err: &Value) -> String {
    let field = |k: &str| err[k].as_str().unwrap_or_default().trim();
    let mut text = format!("portage {}: {}", field("kind"), field("message"));
    if !field("detail").is_empty() {
        text.push('\n');
        text.push_str(field("detail"));
    }
    text
}

/// Resolves emerge arguments through Portage.
#[derive(Debug, Clone)]
pub(crate) struct PortageProbe {
    /// Environment overrides.
    pub(crate) env: PortageEnv,
    /// emerge arguments (atoms, sets, `-uDN`, `-G`, ...).
    pub(crate) args: Vec<OsString>,
}

impl PlanSource for PortageProbe {
    fn load(&self) -> Result<FetchManifest, PlanError> {
        let json = self.env.run("plan", &self.args, b"")?;
        FetchManifest::from_json(&json.to_string())
    }
}

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
