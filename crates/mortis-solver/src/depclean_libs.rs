//! ELF shared-library consumer protection (`depclean-lib-check`) matching
//! Portage 3.0.83 `_emerge/actions.py:1643-1780`.
//!
//! When `FEATURES` does not include `preserve-libs`, OR when a removal
//! candidate declares `RESTRICT="preserve-libs"`, scans on-disk VDB
//! `NEEDED.ELF.2` (falling back to `PROVIDES`/`REQUIRES`) and protects any
//! removal candidate that is the sole remaining provider of an `(abi, soname)`
//! needed by a kept installed package.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use mortis_store::config::PortageConfig;

use crate::depclean::{DepcleanCtx, RevSource};
use crate::model::{DepClass, eval_token_expr};

#[derive(Default)]
struct ElfLinkInfo {
    provides: BTreeSet<(String, String)>,
    needs: BTreeSet<(String, String)>,
}

/// Inspects `clean_set` for sole ELF library providers required by kept
/// installed packages, marking any such candidates kept in `ctx` and
/// returning `true` if at least one package was newly protected.
pub(crate) fn protect_elf_lib_consumers(
    config: &PortageConfig,
    ctx: &mut DepcleanCtx<'_>,
    clean_set: &HashSet<usize>,
    warnings: &mut Vec<String>,
) -> bool {
    if clean_set.is_empty() {
        return false;
    }

    let preserve_libs = config.features.contains("preserve-libs");
    let mut checked_candidates: Vec<usize> = clean_set
        .iter()
        .copied()
        .filter(|&idx| {
            !preserve_libs
                || eval_token_expr(&ctx.vdb_pkg(idx).restrict, ctx.enabled_use(idx))
                    .contains("preserve-libs")
        })
        .collect();
    if checked_candidates.is_empty() {
        return false;
    }

    let vdb_root = config.eroot().join("var/db/pkg");
    if !vdb_root.is_dir() {
        return false;
    }

    let n = ctx.vdb_len();
    let mut infos: Vec<ElfLinkInfo> = (0..n)
        .map(|idx| {
            let pkg = ctx.vdb_pkg(idx);
            let pkg_dir = vdb_root.join(&pkg.cpv.category).join(pkg.cpv.pf());
            read_pkg_elf_info(&pkg_dir)
        })
        .collect();

    // Map each `(abi, soname)` to all installed VDB indices providing it.
    let mut providers: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (idx, info) in infos.iter().enumerate() {
        for key in &info.provides {
            providers.entry(key.clone()).or_default().push(idx);
        }
    }
    if providers.is_empty() {
        return false;
    }

    // Map each `(abi, soname)` to kept installed consumers (`!clean_set`).
    let mut kept_consumers: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (idx, info) in infos.iter_mut().enumerate() {
        if !ctx.is_kept(idx) || clean_set.contains(&idx) {
            continue;
        }
        for key in &info.needs {
            kept_consumers.entry(key.clone()).or_default().push(idx);
        }
    }
    if kept_consumers.is_empty() {
        return false;
    }

    // Prefer protecting highest-version candidate first if multiple unkept
    // packages happen to provide the same needed SONAME.
    checked_candidates.sort_by(|&a, &b| {
        let pa = ctx.vdb_pkg(a);
        let pb = ctx.vdb_pkg(b);
        pb.cpv
            .version
            .cmp(&pa.cpv.version)
            .then_with(|| pb.counter.cmp(&pa.counter))
            .then_with(|| pa.cpv.cmp(&pb.cpv))
    });

    let mut protected_any = false;
    for cand_idx in checked_candidates {
        let mut needed_hits: Vec<(usize, String, String)> = Vec::new();
        for key in &infos[cand_idx].provides {
            let Some(consumers) = kept_consumers.get(key) else {
                continue;
            };
            let has_other_kept_provider = providers
                .get(key)
                .is_some_and(|ps| ps.iter().any(|&p| p != cand_idx && ctx.is_kept(p)));
            if has_other_kept_provider {
                continue;
            }
            for &consumer_idx in consumers {
                if consumer_idx != cand_idx {
                    needed_hits.push((consumer_idx, key.0.clone(), key.1.clone()));
                }
            }
        }
        if needed_hits.is_empty() {
            continue;
        }

        ctx.mark_kept(cand_idx);
        protected_any = true;
        let cand_cpv = ctx.vdb_pkg(cand_idx).cpv.to_string();
        let mut sonames = BTreeSet::new();
        let mut consumer_cpvs = BTreeSet::new();
        for (consumer_idx, abi, soname) in needed_hits {
            ctx.record_rdep(
                cand_idx,
                RevSource::Pkg {
                    idx: consumer_idx,
                    class: DepClass::Rdepend,
                },
                format!("needed-elf:{abi}:{soname}"),
            );
            sonames.insert(soname);
            consumer_cpvs.insert(ctx.vdb_pkg(consumer_idx).cpv.to_string());
        }
        warnings.push(format!(
            "depclean-lib-check: keeping {cand_cpv} because {} requires shared library {}",
            consumer_cpvs.into_iter().collect::<Vec<_>>().join(", "),
            sonames.into_iter().collect::<Vec<_>>().join(", "),
        ));
    }

    protected_any
}

fn read_pkg_elf_info(pkg_dir: &Path) -> ElfLinkInfo {
    let mut info = ElfLinkInfo::default();
    if let Ok(raw) = fs::read_to_string(pkg_dir.join("NEEDED.ELF.2")) {
        parse_needed_elf_2(&raw, &mut info);
        return info;
    }
    if let Ok(raw) = fs::read_to_string(pkg_dir.join("PROVIDES")) {
        parse_soname_map(&raw, &mut info.provides);
    }
    if let Ok(raw) = fs::read_to_string(pkg_dir.join("REQUIRES")) {
        parse_soname_map(&raw, &mut info.needs);
    }
    info
}

fn parse_needed_elf_2(raw: &str, info: &mut ElfLinkInfo) {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = trimmed.split(';').collect();
        if fields.len() < 5 {
            continue;
        }
        let abi = fields
            .get(5)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| normalize_elf_arch(fields[0]));
        if abi.is_empty() {
            continue;
        }
        let soname = fields[2].trim();
        if !soname.is_empty() {
            info.provides.insert((abi.clone(), soname.to_owned()));
        }
        for needed in fields[4].split(',') {
            let dep = needed.trim();
            if !dep.is_empty() {
                info.needs.insert((abi.clone(), dep.to_owned()));
            }
        }
    }
}

/// Normalizes legacy 5-field `NEEDED.ELF.2` column 0 (e.g.
/// `"ELF 64-bit LSB pie executable, x86-64"` and
/// `"ELF 64-bit LSB shared object, x86-64"`) to a consistent ABI key so
/// executables match shared libraries when `multilib_category` is omitted.
fn normalize_elf_arch(raw: &str) -> String {
    let s = raw.trim();
    let bits = if s.contains("64-bit") {
        "64"
    } else if s.contains("32-bit") {
        "32"
    } else {
        ""
    };
    if let Some((_, arch)) = s.rsplit_once(',') {
        let arch = arch.trim();
        if !bits.is_empty() && !arch.is_empty() {
            return format!("{bits}:{arch}");
        }
    }
    s.to_owned()
}

/// Parses Portage `PROVIDES` / `REQUIRES` lines of the form
/// `"x86_64: libfoo.so.1 libbar.so.2 x86_32: libfoo.so.1"`.
fn parse_soname_map(raw: &str, out: &mut BTreeSet<(String, String)>) {
    let mut cur_abi: Option<&str> = None;
    for tok in raw.split_whitespace() {
        if let Some(abi) = tok.strip_suffix(':') {
            if !abi.is_empty() {
                cur_abi = Some(abi);
            }
        } else if let Some(abi) = cur_abi {
            out.insert((abi.to_owned(), tok.to_owned()));
        }
    }
}
