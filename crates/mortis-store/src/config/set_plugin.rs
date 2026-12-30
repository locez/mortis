//! On-demand Portage Python set plugin expander seam for external or
//! plugin-backed sets such as `@smart-live-rebuild`, `@security`, and
//! `@rebuilt-binaries`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::PortageConfig;
use super::parse::{JsonCursor, is_host_portage_var};
use super::python::{apply_portage_root_env, python_helper_command};

/// Explicit roots, Gentoo Prefix, `--repo-override`, `env_overrides`, and
/// binpkg options forwarded to [`SetPluginExpander::expand_set_with_context`].
#[derive(Debug, Clone)]
pub struct SetExpandContext<'a> {
    /// Configuration root (`PORTAGE_CONFIGROOT`).
    pub config_root: &'a Path,
    /// Target filesystem root (`ROOT`).
    pub root: &'a Path,
    /// Gentoo Prefix offset (`EPREFIX`, empty when unprefixed).
    pub eprefix: &'a str,
    /// Explicit `--repo-override` (`repo_name -> location`) mappings.
    pub repo_overrides: &'a [(String, PathBuf)],
    /// Caller process-environment overrides (e.g. `USE`, `FEATURES`, `PKGDIR`,
    /// `PORTAGE_REPOSITORIES`, `PORTAGE_OVERRIDE_EPREFIX`).
    pub env_overrides: &'a BTreeMap<String, String>,
    /// Whether remote binhosts (`getbinpkgs=True`) should be included when
    /// lazily populating `bintree` for binpkg-dependent sets.
    pub getbinpkgs: bool,
}

impl<'a> SetExpandContext<'a> {
    /// Builds a context from a loaded [`PortageConfig`] (with empty
    /// `repo_overrides` and `getbinpkgs = false`; callers with CLI
    /// `--repo-override` or remote binpkg flags can set them on the returned
    /// struct).
    pub fn from_config(config: &'a PortageConfig) -> Self {
        static EMPTY_OVERRIDES: [(String, PathBuf); 0] = [];
        Self {
            config_root: &config.config_root,
            root: &config.root,
            eprefix: &config.eprefix,
            repo_overrides: &EMPTY_OVERRIDES,
            env_overrides: &config.env_overrides,
            getbinpkgs: false,
        }
    }
}

/// Cordis seam for expanding plugin-backed Portage package sets on demand
/// (for example `@smart-live-rebuild`, `@security`, or `@rebuilt-binaries`).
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

    /// Expands `set_name` using full [`SetExpandContext`] (roots, `EPREFIX`,
    /// `--repo-override`, `env_overrides`, and `getbinpkgs` flag for lazy
    /// `bintree.populate()`).
    fn expand_set_with_context(
        &self,
        ctx: &SetExpandContext<'_>,
        set_name: &str,
    ) -> Result<Vec<String>, String> {
        self.expand_set_in_prefix(ctx.config_root, ctx.root, ctx.eprefix, set_name)
    }
}

/// Production [`SetPluginExpander`] backed by an on-demand `python3`
/// invocation of Portage's `load_default_config(settings, trees).getSetAtoms`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PortageSetExpander;

/// Embedded Python runner. Duplicates fd 1 before redirecting fd 1 -> fd 2 so
/// any plugin progress chatter (e.g. `smart-live-rebuild` VCS checks) lands on
/// stderr while stdout carries strictly one clean JSON object.
///
/// Calls `trees["bintree"].populate(...)` STRICTLY lazily when the requested
/// set (or a referenced wrapper set) actually depends on `bintree` (such as
/// `@rebuilt-binaries`, `UnavailableSet(metadata-source=bintree)`, or
/// `CategorySet(repository=bintree)`), preserving zero-overhead speed for
/// non-binpkg sets.
const EXPAND_SET_PY: &str = r#"import configparser
import io
import json
import os
import sys

out_fd = os.dup(1)
os.dup2(2, 1)
out = os.fdopen(out_fd, "w", encoding="utf-8")


def emit(payload):
    out.write(json.dumps(payload, ensure_ascii=False))
    out.flush()


def _set_needs_bintree(sc, name, bindb, bintree, seen):
    if name in seen:
        return False
    seen.add(name)
    if name in ("rebuilt-binaries", "unavailable-binaries"):
        return True
    pset = sc.psets.get(name)
    if pset is None:
        return False
    if (
        getattr(pset, "_bindb", None) is bindb
        or getattr(pset, "_metadatadb", None) is bindb
        or getattr(pset, "_db", None) is bindb
        or getattr(pset, "_bintree", None) is bintree
    ):
        return True
    try:
        from portage._sets.base import DummyPackageSet
        from portage._sets.files import StaticFileSet
    except ImportError:
        return False
    if isinstance(pset, (DummyPackageSet, StaticFileSet)):
        for nonatom in pset.getNonAtoms():
            if nonatom.startswith("@") and _set_needs_bintree(
                sc, nonatom[1:], bindb, bintree, seen
            ):
                return True
    return False


setconfig = None
set_name = sys.argv[1].lstrip("@") if len(sys.argv) > 1 else ""
getbinpkgs = len(sys.argv) > 2 and sys.argv[2] == "1"
repo_overrides = json.loads(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] else []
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

    if repo_overrides:
        portdb = portage.db[portage.settings["EROOT"]]["porttree"].dbapi
        cp = configparser.ConfigParser(interpolation=None)
        cfg_str = portdb.repositories.config_string()
        if cfg_str.strip():
            cp.read_string(cfg_str)
        for repo_name, repo_loc in repo_overrides:
            if not cp.has_section(repo_name):
                cp.add_section(repo_name)
            cp[repo_name]["location"] = os.path.realpath(repo_loc)
        if not cp.defaults().get("main-repo") and cp.sections():
            cp["DEFAULT"]["main-repo"] = cp.sections()[0]
        buf = io.StringIO()
        cp.write(buf)
        os.environ["PORTAGE_REPOSITORIES"] = buf.getvalue()
        portage._reset_legacy_globals()

    settings = portage.settings
    trees = portage.db[settings["EROOT"]]
    setconfig = load_default_config(settings, trees)
    setconfig._parse()
    bintree = trees.get("bintree")
    if bintree is not None and _set_needs_bintree(
        setconfig, set_name, bintree.dbapi, bintree, set()
    ):
        bintree.populate(getbinpkgs=getbinpkgs)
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

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn encode_repo_overrides_json(overrides: &[(String, PathBuf)]) -> String {
    if overrides.is_empty() {
        return String::new();
    }
    let mut out = String::from("[");
    for (idx, (name, loc)) in overrides.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('[');
        push_json_str(&mut out, name);
        out.push(',');
        push_json_str(&mut out, &loc.to_string_lossy());
        out.push(']');
    }
    out.push(']');
    out
}

pub(crate) fn build_set_plugin_command(
    config_root: &Path,
    root: &Path,
    eprefix: Option<&str>,
    name: &str,
) -> Command {
    let mut cmd = python_helper_command(eprefix.unwrap_or(""));
    cmd.args(["-c", EXPAND_SET_PY, name, "0", ""])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("PYTHON_COLORS", "0")
        .env("NO_COLOR", "1")
        .env("NOCOLOR", "true");
    apply_portage_root_env(&mut cmd, config_root, root, eprefix, None);
    cmd
}

fn is_safe_plugin_env_var(key: &str) -> bool {
    if !is_host_portage_var(key) {
        return false;
    }
    const BLOCKED_PREFIXES: &[&str] = &["LD_", "PYTHON", "BASH_", "PERL", "RUBY"];
    const BLOCKED_EXACT: &[&str] = &[
        "PORTAGE_CONFIGROOT",
        "ROOT",
        "SYSROOT",
        "EPREFIX",
        "PORTAGE_OVERRIDE_EPREFIX",
        "PORTAGE_REPOSITORIES",
        "GCONV_PATH",
        "LOCPATH",
        "NLSPATH",
        "MALLOC_TRACE",
        "NODE_OPTIONS",
        "ENV",
        "IFS",
        "CDPATH",
        "SHELLOPTS",
        "BASHOPTS",
        "EPYTHON",
    ];
    !BLOCKED_EXACT.contains(&key) && !BLOCKED_PREFIXES.iter().any(|p| key.starts_with(p))
}

pub(crate) fn build_set_plugin_command_with_context(
    ctx: &SetExpandContext<'_>,
    name: &str,
) -> Command {
    let mut cmd = python_helper_command(ctx.eprefix);
    let getbinpkgs_arg = if ctx.getbinpkgs { "1" } else { "0" };
    let overrides_json = encode_repo_overrides_json(ctx.repo_overrides);
    cmd.args(["-c", EXPAND_SET_PY, name, getbinpkgs_arg, &overrides_json])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("PYTHON_COLORS", "0")
        .env("NO_COLOR", "1")
        .env("NOCOLOR", "true");

    for (k, v) in ctx.env_overrides {
        if is_safe_plugin_env_var(k) {
            cmd.env(k, v);
        }
    }

    let eprefix_opt = if !ctx.eprefix.is_empty() {
        Some(ctx.eprefix)
    } else if ctx.env_overrides.contains_key("EPREFIX") {
        Some("")
    } else {
        None
    };
    let explicit_sysroot = ctx.env_overrides.get("SYSROOT").map(String::as_str);
    apply_portage_root_env(
        &mut cmd,
        ctx.config_root,
        ctx.root,
        eprefix_opt,
        explicit_sysroot,
    );
    if eprefix_opt.is_none() {
        cmd.env_remove("EPREFIX");
    }
    if let Some(override_ep) = ctx
        .env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .filter(|v| !v.is_empty())
    {
        cmd.env("PORTAGE_OVERRIDE_EPREFIX", override_ep);
    } else {
        cmd.env_remove("PORTAGE_OVERRIDE_EPREFIX");
    }
    if let Some(repos_env) = ctx.env_overrides.get("PORTAGE_REPOSITORIES") {
        cmd.env("PORTAGE_REPOSITORIES", repos_env);
    } else {
        cmd.env_remove("PORTAGE_REPOSITORIES");
    }
    cmd
}

impl PortageSetExpander {
    fn execute_command(mut cmd: Command, name: &str) -> Result<Vec<String>, String> {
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
        let cmd = build_set_plugin_command(config_root, root, eprefix, name);
        Self::execute_command(cmd, name)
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

    fn expand_set_with_context(
        &self,
        ctx: &SetExpandContext<'_>,
        set_name: &str,
    ) -> Result<Vec<String>, String> {
        let name = set_name.trim().trim_start_matches('@');
        if name.is_empty() {
            return Err("empty package set name".to_owned());
        }
        let cmd = build_set_plugin_command_with_context(ctx, name);
        Self::execute_command(cmd, name)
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
    fn context_command_forwards_env_overrides_and_repo_overrides_safely() {
        let mut env = BTreeMap::new();
        env.insert("USE".into(), "ssl".into());
        env.insert("PKGDIR".into(), "/custom/pkgdir".into());
        env.insert("PYTHONPATH".into(), "/evil/py".into());
        env.insert("LD_PRELOAD".into(), "/evil.so".into());
        env.insert("PORTAGE_OVERRIDE_EPREFIX".into(), "/opt/pfx".into());
        let overrides = vec![("ov".into(), PathBuf::from("/tmp/ov\"path"))];
        let ctx = SetExpandContext {
            config_root: Path::new("/cfg"),
            root: Path::new("/tgt"),
            eprefix: "/opt/pfx",
            repo_overrides: &overrides,
            env_overrides: &env,
            getbinpkgs: true,
        };
        let cmd = build_set_plugin_command_with_context(&ctx, "rebuilt-binaries");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let tail = &args[args.len() - 3..];
        assert_eq!(tail[0], "rebuilt-binaries");
        assert_eq!(tail[1], "1");
        assert_eq!(tail[2], r#"[["ov","/tmp/ov\"path"]]"#);

        let envs: BTreeMap<String, Option<String>> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(envs.get("USE"), Some(&Some("ssl".into())));
        assert_eq!(envs.get("PKGDIR"), Some(&Some("/custom/pkgdir".into())));
        assert_eq!(envs.get("EPREFIX"), Some(&Some("/opt/pfx".into())));
        assert_eq!(
            envs.get("PORTAGE_OVERRIDE_EPREFIX"),
            Some(&Some("/opt/pfx".into()))
        );
        assert_eq!(envs.get("PYTHONPATH"), Some(&None));
        assert_ne!(envs.get("LD_PRELOAD"), Some(&Some("/evil.so".into())));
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

        let err = run_clean("mortis-nonexistent-set-xyz").unwrap_err();
        assert!(err.contains("PackageSetNotFound"), "{err}");
        assert!(!err.contains('\x1b'), "ANSI escape in error: {err:?}");
    }
}
