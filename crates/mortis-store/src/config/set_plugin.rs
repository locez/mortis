//! On-demand Portage Python set plugin expander seam for external or
//! plugin-backed sets such as `@smart-live-rebuild` and `@security`.

use std::path::Path;
use std::process::{Command, Stdio};

use super::parse::JsonCursor;
use super::python::{apply_portage_root_env, python_helper_command};

/// Cordis seam for expanding plugin-backed Portage package sets on demand
/// (for example `@smart-live-rebuild` or `@security`).
///
/// Implementations are invoked strictly lazily when a caller queries a set
/// that cannot be evaluated purely from native VDB/config metadata.
pub trait SetPluginExpander: Send + Sync + std::fmt::Debug {
    /// Expands `set_name` (with or without leading `@`) against `config_root`
    /// (`PORTAGE_CONFIGROOT`) and `root` (`ROOT`), returning the expanded atom
    /// strings or a human-readable error message.
    fn expand_set(
        &self,
        config_root: &Path,
        root: &Path,
        set_name: &str,
    ) -> Result<Vec<String>, String>;

    /// Like [`Self::expand_set`], explicitly propagating Gentoo Prefix
    /// `eprefix` (`EPREFIX`) when non-empty.
    fn expand_set_in_prefix(
        &self,
        config_root: &Path,
        root: &Path,
        eprefix: &str,
        set_name: &str,
    ) -> Result<Vec<String>, String> {
        let _ = eprefix;
        self.expand_set(config_root, root, set_name)
    }
}

/// Production [`SetPluginExpander`] backed by an on-demand `python3`
/// invocation of Portage's `load_default_config(settings, trees).getSetAtoms`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PortageSetExpander;

/// Embedded Python runner. Duplicates fd 1 before redirecting fd 1 -> fd 2 so
/// any plugin progress chatter (e.g. `smart-live-rebuild` VCS checks) lands on
/// stderr while stdout carries strictly one clean JSON object.
const EXPAND_SET_PY: &str = r#"import json
import os
import sys

out_fd = os.dup(1)
os.dup2(2, 1)
out = os.fdopen(out_fd, "w", encoding="utf-8")


def emit(payload):
    out.write(json.dumps(payload, ensure_ascii=False))
    out.flush()


setconfig = None
set_name = sys.argv[1].lstrip("@") if len(sys.argv) > 1 else ""
try:
    if not set_name:
        raise ValueError("empty set name")
    import portage
    import portage.output

    portage._internal_caller = True
    portage.output.nocolor()
    try:
        from portage._sets import load_default_config
    except ImportError:
        from portage.sets import load_default_config

    settings = portage.settings
    trees = portage.db[settings["EROOT"]]
    setconfig = load_default_config(settings, trees)
    atoms = sorted(str(a) for a in setconfig.getSetAtoms(set_name))
    emit({"atoms": atoms})
except Exception as exc:
    msg = str(exc).strip()
    err = f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__
    if setconfig is not None and getattr(setconfig, "errors", None):
        relevant = [e for e in setconfig.errors if set_name in e]
        if relevant:
            detail = "; ".join(relevant)
            err = f"{err} ({detail})"
    emit({"error": err})
"#;

pub(crate) fn build_set_plugin_command(
    config_root: &Path,
    root: &Path,
    eprefix: Option<&str>,
    name: &str,
) -> Command {
    let mut cmd = python_helper_command(eprefix.unwrap_or(""));
    cmd.args(["-c", EXPAND_SET_PY, name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("PYTHON_COLORS", "0")
        .env("NO_COLOR", "1")
        .env("NOCOLOR", "true");
    apply_portage_root_env(&mut cmd, config_root, root, eprefix, None);
    cmd
}

impl PortageSetExpander {
    fn run_expand(
        config_root: &Path,
        root: &Path,
        eprefix: Option<&str>,
        set_name: &str,
    ) -> Result<Vec<String>, String> {
        let name = set_name.trim().trim_start_matches('@');
        if name.is_empty() {
            return Err("empty package set name".to_owned());
        }

        let mut cmd = build_set_plugin_command(config_root, root, eprefix, name);

        let output = cmd
            .output()
            .map_err(|e| format!("failed to run python3 for @{name}: {e}"))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        if !stdout.trim().is_empty() {
            let parsed = parse_plugin_json(&stdout);
            if output.status.success() || parsed.is_err() {
                return parsed;
            }
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        if detail.is_empty() {
            Err(format!(
                "portage set expander for @{name} exited with {}",
                output.status
            ))
        } else {
            Err(format!(
                "portage set expander for @{name} failed ({}): {detail}",
                output.status
            ))
        }
    }
}

impl SetPluginExpander for PortageSetExpander {
    fn expand_set(
        &self,
        config_root: &Path,
        root: &Path,
        set_name: &str,
    ) -> Result<Vec<String>, String> {
        Self::run_expand(config_root, root, None, set_name)
    }

    fn expand_set_in_prefix(
        &self,
        config_root: &Path,
        root: &Path,
        eprefix: &str,
        set_name: &str,
    ) -> Result<Vec<String>, String> {
        Self::run_expand(config_root, root, Some(eprefix), set_name)
    }
}

/// Parses `{"atoms": [...]}` or `{"error": "..."}` emitted by [`EXPAND_SET_PY`].
pub(super) fn parse_plugin_json(text: &str) -> Result<Vec<String>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("portage set expander produced empty output".to_owned());
    }
    let mut p = JsonCursor::new(trimmed, "portage set plugin");
    p.expect(b'{').map_err(|e| e.to_string())?;
    let key = p.string().map_err(|e| e.to_string())?;
    p.expect(b':').map_err(|e| e.to_string())?;
    let result = match key.as_str() {
        "atoms" => {
            p.expect(b'[').map_err(|e| e.to_string())?;
            let mut atoms = Vec::new();
            if !p.eat(b']') {
                loop {
                    atoms.push(p.string().map_err(|e| e.to_string())?);
                    if p.eat(b',') {
                        continue;
                    }
                    p.expect(b']').map_err(|e| e.to_string())?;
                    break;
                }
            }
            Ok(atoms)
        }
        "error" => {
            let msg = p.string().map_err(|e| e.to_string())?;
            Err(msg)
        }
        other => {
            return Err(format!("portage set plugin: unexpected JSON key '{other}'"));
        }
    };
    p.expect(b'}').map_err(|e| e.to_string())?;
    if !p.is_eof() {
        return Err("portage set plugin: trailing bytes after JSON object".to_owned());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct MockExpander(Result<Vec<String>, String>);

    impl SetPluginExpander for MockExpander {
        fn expand_set(
            &self,
            _config_root: &Path,
            _root: &Path,
            _set_name: &str,
        ) -> Result<Vec<String>, String> {
            self.0.clone()
        }
    }

    #[test]
    fn parses_atoms_and_error_json_payloads() {
        assert_eq!(
            parse_plugin_json(r#"{"atoms": ["app-misc/foo:0", "dev-libs/bar:2"]}"#).unwrap(),
            vec!["app-misc/foo:0", "dev-libs/bar:2"]
        );
        assert!(parse_plugin_json(r#"{"atoms": []}"#).unwrap().is_empty());
        assert_eq!(
            parse_plugin_json(r#"{"error": "PackageSetNotFound: \"smart-live-rebuild\""}"#)
                .unwrap_err(),
            "PackageSetNotFound: \"smart-live-rebuild\""
        );
    }

    #[test]
    fn rejects_malformed_or_unexpected_plugin_json() {
        assert!(parse_plugin_json("").is_err());
        assert!(parse_plugin_json(r#"{"unknown": []}"#).is_err());
        assert!(parse_plugin_json(r#"{"atoms": []} trailing"#).is_err());
        assert!(parse_plugin_json("not json").is_err());
    }

    #[test]
    fn short_circuits_empty_set_name_and_supports_mock_trait() {
        assert!(
            PortageSetExpander
                .expand_set(Path::new("/"), Path::new("/"), "  @  ")
                .is_err()
        );
        let mock: &dyn SetPluginExpander = &MockExpander(Ok(vec!["app-misc/live:0".into()]));
        assert_eq!(
            mock.expand_set(Path::new("/"), Path::new("/"), "smart-live-rebuild")
                .unwrap(),
            vec!["app-misc/live:0"]
        );
    }

    #[test]
    fn real_portage_set_expander_handles_known_and_unknown_sets() {
        let has_portage = python_helper_command("")
            .args(["-c", "import portage"])
            .env("PORTAGE_CONFIGROOT", "/")
            .env("ROOT", "/")
            .env("SYSROOT", "/")
            .env_remove("PORTAGE_OVERRIDE_EPREFIX")
            .env_remove("PORTAGE_REPOSITORIES")
            .env_remove("EPREFIX")
            .status()
            .is_ok_and(|s| s.success());
        if !has_portage {
            return;
        }

        // Known built-in set succeeds cleanly without ANSI escapes.
        // Scrub ambient PORTAGE_OVERRIDE_EPREFIX / PORTAGE_REPOSITORIES / EPREFIX
        // when running inside an ebuild src_test environment targeting host `/`.
        let run_clean = |set_name: &str| {
            let mut cmd = build_set_plugin_command(
                Path::new("/"),
                Path::new("/"),
                Some(""),
                set_name.trim_start_matches('@'),
            );
            cmd.env_remove("PORTAGE_OVERRIDE_EPREFIX")
                .env_remove("PORTAGE_REPOSITORIES")
                .env_remove("DISTDIR")
                .env_remove("PKGDIR")
                .env_remove("PORTAGE_TMPDIR");
            let out = cmd.output().unwrap();
            parse_plugin_json(&String::from_utf8_lossy(&out.stdout))
        };
        let atoms = run_clean("@live-rebuild").unwrap();
        for atom in &atoms {
            assert!(!atom.contains('\x1b'), "ANSI escape in atom: {atom:?}");
        }

        // Unknown set returns a clean PackageSetNotFound error without ANSI escapes.
        let err = run_clean("mortis-nonexistent-set-xyz").unwrap_err();
        assert!(err.contains("PackageSetNotFound"), "{err}");
        assert!(!err.contains('\x1b'), "ANSI escape in error: {err:?}");
    }
}
