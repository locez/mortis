//! Cordis seam for lazily hydrating uncached or stale overlay ebuilds via
//! Portage's `portdb.aux_get` in a single batched subprocess.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use mortis_pms::Cpv;

use crate::StoreError;
use crate::config::PortageConfig;
use crate::config::python::{apply_portage_root_env, python_helper_command};

use super::{RepoPkg, UncachedEbuild, parse_md5_cache_entry};

/// Result of hydrating one batch of uncached or stale overlay ebuilds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HydrateOutput {
    /// Successfully hydrated ebuild metadata entries.
    pub packages: Vec<RepoPkg>,
    /// Non-fatal per-ebuild warnings encountered during hydration.
    pub warnings: Vec<String>,
}

/// Cordis seam for evaluating uncached or stale overlay `.ebuild` metadata.
pub trait EbuildHydrator: Send + Sync + std::fmt::Debug {
    /// Evaluates metadata for `items` and returns hydrated [`RepoPkg`] entries
    /// alongside any non-fatal per-ebuild warnings.
    fn hydrate(
        &self,
        config: &PortageConfig,
        items: &[UncachedEbuild],
    ) -> Result<HydrateOutput, StoreError>;
}

/// Production [`EbuildHydrator`] backed by a single batched Portage
/// `portdb.aux_get` invocation.
#[derive(Debug, Default, Clone, Copy)]
pub struct PortageHydrator;

const HYDRATE_PY: &str = r#"import asyncio
import atexit
import configparser
import io
import os
import shutil
import sys
import tempfile

out_fd = os.dup(1)
os.dup2(2, 1)
out = os.fdopen(out_fd, "w", encoding="utf-8")

KEYS = (
    "EAPI",
    "SLOT",
    "KEYWORDS",
    "IUSE",
    "DEPEND",
    "RDEPEND",
    "BDEPEND",
    "IDEPEND",
    "PDEPEND",
    "SRC_URI",
    "LICENSE",
    "DESCRIPTION",
    "HOMEPAGE",
    "REQUIRED_USE",
    "RESTRICT",
    "PROPERTIES",
    "DEFINED_PHASES",
)


def _clean(val):
    return str(val).replace("\x00", " ").replace("\r", " ").replace("\n", " ")


main_repo_hint = ""
desired_repos = {}
items = []
for raw_line in sys.stdin.read().splitlines():
    if not raw_line:
        continue
    if raw_line.startswith("@MAIN\t"):
        parts = raw_line.split("\t")
        if len(parts) == 2 and parts[1].strip():
            main_repo_hint = parts[1].strip()
        continue
    if raw_line.startswith("@REPO\t"):
        parts = raw_line.split("\t")
        if len(parts) == 5 and parts[1] and parts[2]:
            desired_repos[parts[1]] = (parts[2], parts[3], parts[4])
        continue
    parts = raw_line.split("\t")
    if len(parts) == 3:
        items.append((parts[0], parts[1], parts[2]))
        if parts[0] and parts[1] and parts[0] not in desired_repos:
            desired_repos[parts[0]] = (parts[1], "", "")

if not items:
    sys.exit(0)

import portage

portage._internal_caller = True
portdb = portage.db[portage.settings["EROOT"]]["porttree"].dbapi

need_reset = False
ptmp = portage.settings.get("PORTAGE_TMPDIR", "/var/tmp")
build_prefix = os.path.join(ptmp, "portage")
probe_dir = build_prefix if os.path.exists(build_prefix) else ptmp
if not os.access(probe_dir, os.W_OK | os.X_OK):
    tmp_fallback = tempfile.mkdtemp(prefix="mortis-hydrate-")
    atexit.register(shutil.rmtree, tmp_fallback, True)
    os.environ["PORTAGE_TMPDIR"] = tmp_fallback
    need_reset = True

# Merge any missing or overridden repositories (e.g. `--repo-override` or
# synthetic overlays) via `PORTAGE_REPOSITORIES` instead of deprecated
# `PORTDIR_OVERLAY`, preserving existing repo definitions from config_root.
repo_updates = []
for repo_name, (repo_loc, masters, eclass_overrides) in desired_repos.items():
    if not os.path.isdir(repo_loc):
        continue
    real_loc = os.path.realpath(repo_loc)
    cur_loc = portdb.treemap.get(repo_name)
    cur_real = os.path.realpath(cur_loc) if cur_loc else None
    cur_repo_obj = portdb.repositories[repo_name] if repo_name in portdb.repositories else None
    cur_ec_ov = (
        tuple(cur_repo_obj.eclass_overrides)
        if cur_repo_obj is not None and getattr(cur_repo_obj, "eclass_overrides", None)
        else ()
    )
    want_ec_ov = tuple(eclass_overrides.split()) if eclass_overrides else ()
    if cur_real != real_loc or (want_ec_ov and cur_ec_ov != want_ec_ov):
        repo_updates.append((repo_name, real_loc, masters, eclass_overrides))

if repo_updates:
    cp = configparser.ConfigParser(interpolation=None)
    cfg_str = portdb.repositories.config_string()
    if cfg_str.strip():
        cp.read_string(cfg_str)
    for repo_name, real_loc, masters, eclass_overrides in repo_updates:
        if not cp.has_section(repo_name):
            cp.add_section(repo_name)
        cp[repo_name]["location"] = real_loc
        if masters and not cp.has_option(repo_name, "masters"):
            cp[repo_name]["masters"] = masters
        if eclass_overrides:
            cp[repo_name]["eclass-overrides"] = eclass_overrides
    if not cp.defaults().get("main-repo"):
        fallback_main = main_repo_hint or (cp.sections()[0] if cp.sections() else "")
        if fallback_main:
            cp["DEFAULT"]["main-repo"] = fallback_main
    buf = io.StringIO()
    cp.write(buf)
    os.environ["PORTAGE_REPOSITORIES"] = buf.getvalue()
    need_reset = True

if need_reset:
    portage._reset_legacy_globals()
    portdb = portage.db[portage.settings["EROOT"]]["porttree"].dbapi

_repo_cache = {}


def _resolve_repo(repo_name, repo_loc):
    cached = _repo_cache.get((repo_name, repo_loc))
    if cached is not None:
        return cached
    real_loc = os.path.realpath(repo_loc)
    mapped = portdb.treemap.get(repo_name)
    if mapped and os.path.realpath(mapped) == real_loc:
        _repo_cache[(repo_name, repo_loc)] = repo_name
        return repo_name
    myrepo = None
    for cand in (real_loc, os.path.normpath(repo_loc)):
        try:
            myrepo = portdb.getRepositoryName(cand)
        except Exception:
            myrepo = None
        if myrepo:
            break
    if not myrepo:
        myrepo = repo_name
    _repo_cache[(repo_name, repo_loc)] = myrepo
    return myrepo


def _format_ok(repo_name, cpv, vals):
    body = "".join(f"{k}={_clean(v)}\n" for k, v in zip(KEYS, vals))
    return f"OK\t{repo_name}\t{cpv}\n{body}\x00"


def _format_err(repo_name, cpv, exc):
    msg = _clean(f"{type(exc).__name__}: {exc}")
    return f"ERR\t{repo_name}\t{cpv}\t{msg}\x00"


if len(items) > 1 and hasattr(portdb, "async_aux_get") and hasattr(portdb, "_event_loop"):
    loop = portdb._event_loop

    async def _run_batch():
        sem = asyncio.Semaphore(min(os.cpu_count() or 4, 8))

        async def _one(repo_name, repo_loc, cpv):
            async with sem:
                try:
                    myrepo = _resolve_repo(repo_name, repo_loc)
                    vals = await portdb.async_aux_get(cpv, KEYS, myrepo=myrepo, loop=loop)
                    return _format_ok(repo_name, cpv, vals)
                except Exception as exc:
                    return _format_err(repo_name, cpv, exc)

        return await asyncio.gather(*(_one(r, l, c) for r, l, c in items))

    for record in loop.run_until_complete(_run_batch()):
        out.write(record)
else:
    for repo_name, repo_loc, cpv in items:
        try:
            myrepo = _resolve_repo(repo_name, repo_loc)
            vals = portdb.aux_get(cpv, KEYS, myrepo=myrepo)
            out.write(_format_ok(repo_name, cpv, vals))
        except Exception as exc:
            out.write(_format_err(repo_name, cpv, exc))

out.flush()
"#;

fn reject_ipc_control(field: &str, value: &str) -> Result<(), StoreError> {
    if value
        .bytes()
        .any(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0))
    {
        return Err(StoreError::Parse {
            what: "portage hydrator".into(),
            line: None,
            reason: format!("forbidden control character in hydrator IPC {field}"),
        });
    }
    Ok(())
}

fn build_hydrate_payload(
    config: &PortageConfig,
    items: &[UncachedEbuild],
) -> Result<String, StoreError> {
    let mut payload = String::with_capacity(items.len() * 80 + config.repos.len() * 64);
    if !config.main_repo.is_empty() {
        reject_ipc_control("main_repo", &config.main_repo)?;
        payload.push_str("@MAIN\t");
        payload.push_str(&config.main_repo);
        payload.push('\n');
    }
    for repo in &config.repos {
        if repo.name.is_empty() || !repo.location.is_dir() {
            continue;
        }
        let loc = repo.location.to_string_lossy();
        reject_ipc_control("repo name", &repo.name)?;
        reject_ipc_control("repo location", &loc)?;
        for m in &repo.masters {
            reject_ipc_control("repo masters", m)?;
        }
        for e in &repo.eclass_overrides {
            reject_ipc_control("repo eclass_overrides", e)?;
        }
        payload.push_str("@REPO\t");
        payload.push_str(&repo.name);
        payload.push('\t');
        payload.push_str(&loc);
        payload.push('\t');
        payload.push_str(&repo.masters.join(" "));
        payload.push('\t');
        payload.push_str(&repo.eclass_overrides.join(" "));
        payload.push('\n');
    }
    for item in items {
        let loc = item.repo_location.to_string_lossy();
        reject_ipc_control("item repo", &item.repo)?;
        reject_ipc_control("item repo_location", &loc)?;
        let cpv_str = item.cpv.to_string();
        reject_ipc_control("item cpv", &cpv_str)?;
        payload.push_str(&item.repo);
        payload.push('\t');
        payload.push_str(&loc);
        payload.push('\t');
        payload.push_str(&cpv_str);
        payload.push('\n');
    }
    Ok(payload)
}

impl EbuildHydrator for PortageHydrator {
    fn hydrate(
        &self,
        config: &PortageConfig,
        items: &[UncachedEbuild],
    ) -> Result<HydrateOutput, StoreError> {
        if items.is_empty() {
            return Ok(HydrateOutput::default());
        }

        let payload = build_hydrate_payload(config, items)?;

        let mut cmd = build_hydrate_command(config);

        let mut child = cmd.spawn().map_err(|source| StoreError::Io {
            path: PathBuf::from("python3"),
            source,
        })?;
        let mut stdin = child.stdin.take();
        let output = std::thread::scope(|s| {
            let writer = s.spawn(move || {
                if let Some(mut handle) = stdin.take() {
                    let _ = handle.write_all(payload.as_bytes());
                }
            });
            let res = child.wait_with_output();
            let _ = writer.join();
            res
        })
        .map_err(|source| StoreError::Io {
            path: PathBuf::from("python3"),
            source,
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            return Err(StoreError::Parse {
                what: "portage hydrator".into(),
                line: None,
                reason: if detail.is_empty() {
                    format!("python3 exited with {}", output.status)
                } else {
                    format!("python3 exited with {}: {detail}", output.status)
                },
            });
        }

        parse_hydrate_output(&output.stdout)
    }
}

fn build_hydrate_command(config: &PortageConfig) -> Command {
    let mut cmd = python_helper_command(&config.eprefix);
    cmd.args(["-c", HYDRATE_PY])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let eprefix_opt = if !config.eprefix.is_empty() {
        Some(config.eprefix.as_str())
    } else if config.env_overrides.contains_key("EPREFIX") {
        Some("")
    } else {
        None
    };
    let explicit_sysroot = config.env_overrides.get("SYSROOT").map(String::as_str);
    apply_portage_root_env(
        &mut cmd,
        &config.config_root,
        &config.root,
        eprefix_opt,
        explicit_sysroot,
    );
    if eprefix_opt.is_none() {
        cmd.env_remove("EPREFIX");
    }
    // Only forward `PORTAGE_OVERRIDE_EPREFIX` when explicitly set in the caller
    // environment: unconditionally setting it from `config.eprefix` shifts
    // Portage's own host `EPREFIX` in `create_trees` and fails with
    // `DirectoryNotFound` when cross-installing into `ROOT` + `EPREFIX`.
    if let Some(override_ep) = config
        .env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .filter(|v| !v.is_empty())
    {
        cmd.env("PORTAGE_OVERRIDE_EPREFIX", override_ep);
    } else {
        cmd.env_remove("PORTAGE_OVERRIDE_EPREFIX");
    }
    if let Some(repos_env) = config.env_overrides.get("PORTAGE_REPOSITORIES") {
        cmd.env("PORTAGE_REPOSITORIES", repos_env);
    } else {
        cmd.env_remove("PORTAGE_REPOSITORIES");
    }
    if let Some(depcachedir) = config
        .env_overrides
        .get("PORTAGE_DEPCACHEDIR")
        .or_else(|| config.vars.get("PORTAGE_DEPCACHEDIR"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        cmd.env("PORTAGE_DEPCACHEDIR", depcachedir);
    }
    cmd
}

fn parse_hydrate_output(raw: &[u8]) -> Result<HydrateOutput, StoreError> {
    let mut out = HydrateOutput::default();
    for record in raw.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(record);
        if let Some(rest) = text.strip_prefix("OK\t") {
            let Some((header, body)) = rest.split_once('\n') else {
                out.warnings
                    .push("malformed hydrator OK record (missing metadata body)".into());
                continue;
            };
            let Some((repo, cpv_str)) = header.split_once('\t') else {
                out.warnings
                    .push(format!("malformed hydrator OK header: '{header}'"));
                continue;
            };
            let Ok(cpv) = cpv_str.parse::<Cpv>() else {
                out.warnings
                    .push(format!("hydrator returned invalid CPV '{cpv_str}'"));
                continue;
            };
            match parse_md5_cache_entry(&cpv, repo, body) {
                Ok(pkg) => out.packages.push(pkg),
                Err(reason) => out.warnings.push(format!(
                    "hydrating {cpv}::{repo} produced bad metadata: {reason}"
                )),
            }
        } else if let Some(rest) = text.strip_prefix("ERR\t") {
            let mut parts = rest.splitn(3, '\t');
            let repo = parts.next().unwrap_or("");
            let cpv = parts.next().unwrap_or("");
            let msg = parts.next().unwrap_or("unknown error");
            out.warnings
                .push(format!("hydrating {cpv}::{repo} failed: {msg}"));
        } else {
            return Err(StoreError::Parse {
                what: "portage hydrator".into(),
                line: None,
                reason: format!(
                    "unexpected record prefix: '{}'",
                    text.lines().next().unwrap_or("")
                ),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portage_hydrator_short_circuits_empty_batch() {
        let cfg = PortageConfig::default();
        let out = PortageHydrator.hydrate(&cfg, &[]).unwrap();
        assert!(out.packages.is_empty());
        assert!(out.warnings.is_empty());
    }

    #[test]
    fn parses_ok_and_err_nul_delimited_records() {
        let raw = concat!(
            "OK\tcustom-ov\tapp-portage/mortis-0.2.0\n",
            "EAPI=8\nSLOT=0/2\nKEYWORDS=~amd64\nIUSE=+native\n",
            "DESCRIPTION=Fast Portage frontend\nHOMEPAGE=https://github.com/locez/mortis\n",
            "RDEPEND=dev-libs/openssl\nDEFINED_PHASES=compile install\n\0",
            "ERR\tcustom-ov\tapp-misc/broken-1.0\tPortageKeyError: syntax error\0",
            "OK\tcustom-ov\tapp-misc/badslot-1.0\nSLOT=\x01bad\n\0",
        );
        let out = parse_hydrate_output(raw.as_bytes()).unwrap();
        assert_eq!(out.packages.len(), 1);
        let pkg = &out.packages[0];
        assert_eq!(pkg.repo, "custom-ov");
        assert_eq!(pkg.cpv.to_string(), "app-portage/mortis-0.2.0");
        assert_eq!(pkg.eapi, "8");
        assert_eq!(pkg.slot.slot, "0");
        assert_eq!(pkg.slot.subslot.as_deref(), Some("2"));
        assert_eq!(pkg.rdepend, "dev-libs/openssl");
        assert_eq!(pkg.description, "Fast Portage frontend");
        assert_eq!(pkg.homepage, "https://github.com/locez/mortis");
        assert_eq!(pkg.defined_phases, vec!["compile", "install"]);
        assert_eq!(out.warnings.len(), 2);
        assert!(out.warnings[0].contains("app-misc/broken-1.0::custom-ov"));
        assert!(out.warnings[0].contains("syntax error"));
        assert!(out.warnings[1].contains("bad metadata"));
    }

    #[test]
    fn rejects_unexpected_hydrator_record_prefix() {
        let err = parse_hydrate_output(b"GARBAGE\tfoo\0").unwrap_err();
        assert!(matches!(err, StoreError::Parse { .. }));
    }

    #[test]
    fn hydrate_command_only_forwards_explicit_portage_override_eprefix() {
        use std::ffi::OsStr;

        let envs = |cfg: &PortageConfig| -> std::collections::BTreeMap<String, Option<String>> {
            build_hydrate_command(cfg)
                .get_envs()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.map(|s| s.to_string_lossy().into_owned()),
                    )
                })
                .collect()
        };

        // Cross-installing with EPREFIX=/opt/gentoo (without PORTAGE_OVERRIDE_EPREFIX)
        // must pass EPREFIX and remove PORTAGE_OVERRIDE_EPREFIX.
        let mut cfg = PortageConfig {
            root: PathBuf::from("/tmp/pfx-root"),
            config_root: PathBuf::from("/tmp/pfx-cfg"),
            eprefix: "/opt/gentoo".into(),
            ..Default::default()
        };
        let env_map = envs(&cfg);
        assert_eq!(env_map.get("EPREFIX"), Some(&Some("/opt/gentoo".into())));
        assert_eq!(env_map.get("PORTAGE_OVERRIDE_EPREFIX"), Some(&None));
        assert_eq!(env_map.get("ROOT"), Some(&Some("/tmp/pfx-root".into())));

        // Explicit PORTAGE_OVERRIDE_EPREFIX and PORTAGE_DEPCACHEDIR in caller env_overrides ARE forwarded.
        cfg.env_overrides
            .insert("PORTAGE_OVERRIDE_EPREFIX".into(), "/custom/pfx".into());
        cfg.env_overrides
            .insert("PORTAGE_DEPCACHEDIR".into(), "/custom/depcache".into());
        let env_map = envs(&cfg);
        assert_eq!(env_map.get("EPREFIX"), Some(&Some("/opt/gentoo".into())));
        assert_eq!(
            env_map.get("PORTAGE_OVERRIDE_EPREFIX"),
            Some(&Some("/custom/pfx".into()))
        );
        assert_eq!(
            env_map.get("PORTAGE_DEPCACHEDIR"),
            Some(&Some("/custom/depcache".into()))
        );

        // Empty eprefix + absent override removes both, sets explicit `/` roots
        // and `SYSROOT=/`, runs `-I -B -X utf8`, and sets `current_dir("/")`.
        let empty = PortageConfig::default();
        let cmd = build_hydrate_command(&empty);
        let env_map = envs(&empty);
        assert_eq!(env_map.get("EPREFIX"), Some(&None));
        assert_eq!(env_map.get("PORTAGE_OVERRIDE_EPREFIX"), Some(&None));
        assert_eq!(env_map.get("PORTAGE_CONFIGROOT"), Some(&Some("/".into())));
        assert_eq!(env_map.get("ROOT"), Some(&Some("/".into())));
        assert_eq!(env_map.get("SYSROOT"), Some(&Some("/".into())));
        assert_eq!(cmd.get_current_dir(), Some(std::path::Path::new("/")));
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert_eq!(
            &args[..5],
            &[
                OsStr::new("-I"),
                OsStr::new("-B"),
                OsStr::new("-X"),
                OsStr::new("utf8"),
                OsStr::new("-c")
            ]
        );
    }

    #[test]
    fn hydrate_payload_rejects_control_char_ipc_injection() {
        use crate::config::RepoConfig;

        let existing_dir = std::env::temp_dir();
        let ok_item = UncachedEbuild {
            repo: "ov".into(),
            repo_location: existing_dir.clone(),
            cpv: "app-misc/foo-1.0".parse().unwrap(),
            ebuild_path: existing_dir.join("foo-1.0.ebuild"),
        };

        let make_repo =
            |name: &str, loc: PathBuf, masters: Vec<&str>, ec_ov: Vec<&str>| RepoConfig {
                name: name.into(),
                location: loc,
                masters: masters.into_iter().map(str::to_owned).collect(),
                eclass_overrides: ec_ov.into_iter().map(str::to_owned).collect(),
                ..Default::default()
            };

        // Tab, newline, and carriage return in repo name/location/masters/eclass_overrides/main_repo
        for bad in ["evil\t/tmp", "evil\n@REPO\tgentoo", "evil\r"] {
            let cfg_name = PortageConfig {
                repos: vec![make_repo(bad, existing_dir.clone(), vec![], vec![])],
                ..Default::default()
            };
            assert!(
                matches!(
                    build_hydrate_payload(&cfg_name, std::slice::from_ref(&ok_item)),
                    Err(StoreError::Parse { .. })
                ),
                "repo name {bad:?} must be rejected"
            );

            let cfg_masters = PortageConfig {
                repos: vec![make_repo("ov", existing_dir.clone(), vec![bad], vec![])],
                ..Default::default()
            };
            assert!(matches!(
                build_hydrate_payload(&cfg_masters, std::slice::from_ref(&ok_item)),
                Err(StoreError::Parse { .. })
            ));

            let cfg_ec = PortageConfig {
                repos: vec![make_repo("ov", existing_dir.clone(), vec![], vec![bad])],
                ..Default::default()
            };
            assert!(matches!(
                build_hydrate_payload(&cfg_ec, std::slice::from_ref(&ok_item)),
                Err(StoreError::Parse { .. })
            ));

            let cfg_main = PortageConfig {
                main_repo: bad.into(),
                ..Default::default()
            };
            assert!(matches!(
                build_hydrate_payload(&cfg_main, std::slice::from_ref(&ok_item)),
                Err(StoreError::Parse { .. })
            ));

            let bad_item_repo = UncachedEbuild {
                repo: bad.into(),
                ..ok_item.clone()
            };
            assert!(matches!(
                PortageHydrator.hydrate(&PortageConfig::default(), &[bad_item_repo]),
                Err(StoreError::Parse { .. })
            ));

            let bad_item_loc = UncachedEbuild {
                repo_location: PathBuf::from(format!("/tmp/{bad}")),
                ..ok_item.clone()
            };
            assert!(matches!(
                PortageHydrator.hydrate(&PortageConfig::default(), &[bad_item_loc]),
                Err(StoreError::Parse { .. })
            ));
        }

        // Real directory whose path contains a tab must also be rejected in @REPO location.
        let tab_dir = std::env::temp_dir().join(format!("mortis-tab\tdir-{}", std::process::id()));
        std::fs::create_dir_all(&tab_dir).unwrap();
        let cfg_loc = PortageConfig {
            repos: vec![make_repo("ov", tab_dir.clone(), vec![], vec![])],
            ..Default::default()
        };
        let res = build_hydrate_payload(&cfg_loc, &[ok_item]);
        let _ = std::fs::remove_dir_all(&tab_dir);
        assert!(matches!(res, Err(StoreError::Parse { .. })));
    }
}
