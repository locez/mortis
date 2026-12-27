//! Cordis seam for lazily hydrating uncached or stale overlay ebuilds via
//! Portage's `portdb.aux_get` in a single batched subprocess.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mortis_pms::Cpv;

use crate::StoreError;
use crate::config::PortageConfig;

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
import os
import shlex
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


items = []
for raw_line in sys.stdin.read().splitlines():
    if not raw_line:
        continue
    parts = raw_line.split("\t", 2)
    if len(parts) == 3:
        items.append((parts[0], parts[1], parts[2]))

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

known_trees = {os.path.realpath(t) for t in portdb.porttrees} | set(portdb.porttrees)
missing = []
for _, repo_loc, _ in items:
    real_loc = os.path.realpath(repo_loc)
    if real_loc not in known_trees and os.path.isdir(real_loc):
        missing.append(real_loc)
        known_trees.add(real_loc)

if missing:
    prev = portage.settings.get("PORTDIR_OVERLAY", "")
    extra = " ".join(shlex.quote(p) for p in missing)
    os.environ["PORTDIR_OVERLAY"] = f"{prev} {extra}".strip()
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

impl EbuildHydrator for PortageHydrator {
    fn hydrate(
        &self,
        config: &PortageConfig,
        items: &[UncachedEbuild],
    ) -> Result<HydrateOutput, StoreError> {
        if items.is_empty() {
            return Ok(HydrateOutput::default());
        }

        let mut payload = String::with_capacity(items.len() * 80);
        for item in items {
            let loc = item.repo_location.to_string_lossy();
            payload.push_str(&item.repo);
            payload.push('\t');
            payload.push_str(&loc);
            payload.push('\t');
            payload.push_str(&item.cpv.to_string());
            payload.push('\n');
        }

        let mut cmd = Command::new("python3");
        cmd.args(["-c", HYDRATE_PY])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !config.config_root.as_os_str().is_empty() && config.config_root != Path::new("/") {
            cmd.env("PORTAGE_CONFIGROOT", &config.config_root);
        }
        if !config.root.as_os_str().is_empty() && config.root != Path::new("/") {
            cmd.env("ROOT", &config.root);
        }
        if !config.eprefix.is_empty() {
            cmd.env("EPREFIX", &config.eprefix);
            cmd.env("PORTAGE_OVERRIDE_EPREFIX", &config.eprefix);
        }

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
}
