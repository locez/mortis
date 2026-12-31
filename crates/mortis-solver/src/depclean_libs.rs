//! Pure Phase-1 ELF shared-library linkage checks over [`ElfLinkageSnapshot`]:
//!
//! 1. `depclean-lib-check` (Portage `_emerge/actions.py` `depclean` lib check):
//!    when `FEATURES` does not include `preserve-libs`, OR when a removal
//!    candidate declares `RESTRICT="preserve-libs"`, inspects pre-scanned
//!    [`ElfLinkageSnapshot`] entries and protects any sole provider needed by a
//!    kept installed package.
//! 2. `@preserved-rebuild` (Portage `PreservedLibraryConsumerSet` +
//!    `LinkageMapELF.findConsumers(lib, greedy=False)`): resolves installed VDB
//!    packages that link an unsatisfied preserved `(abi, soname)` purely from
//!    [`ElfLinkageSnapshot`] with zero disk I/O.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use mortis_store::config::PortageConfig;
use mortis_store::elf::{NeededEntry, normalize_elf_path};
use mortis_store::snapshot::ElfLinkageSnapshot;
use mortis_store::snapshot::elf::entry_abi;

use crate::depclean::{DepcleanCtx, RevSource};
use crate::model::{DepClass, eval_token_expr};

/// Inspects `clean_set` for sole ELF library providers required by kept
/// installed packages using purely `elf` ([`ElfLinkageSnapshot`], zero disk
/// I/O), marking any such candidates kept in `ctx` and returning `true` if at
/// least one package was newly protected.
pub(crate) fn protect_elf_lib_consumers(
    config: &PortageConfig,
    elf: Option<&ElfLinkageSnapshot>,
    ctx: &mut DepcleanCtx<'_>,
    clean_set: &HashSet<usize>,
    warnings: &mut Vec<String>,
) -> bool {
    if clean_set.is_empty() {
        return false;
    }
    let Some(elf) = elf else {
        return false;
    };
    let n = ctx.vdb_len();
    if elf.packages.len() != n {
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

    let defpaths: HashSet<String> = elf.default_lib_dirs.iter().cloned().collect();

    // Map each `(abi, soname)` to `(provider_idx, Option<canonical_dir>)`.
    // `Some(dir)` comes from `NEEDED.ELF.2`; `None` is legacy `PROVIDES` fallback.
    type LibKey = (String, String);
    type ProviderList = Vec<(usize, Option<String>)>;
    type ConsumerList = Vec<(usize, HashSet<String>)>;
    let mut providers: HashMap<LibKey, ProviderList> = HashMap::new();
    let mut pkg_provides: Vec<Vec<(String, String, Option<String>)>> = vec![Vec::new(); n];
    for (idx, info) in elf.packages.iter().enumerate() {
        if !info.needed_entries.is_empty() {
            let mut seen = HashSet::new();
            for entry in &info.needed_entries {
                if entry.soname.is_empty() {
                    continue;
                }
                let abi = entry_abi(entry);
                if abi.is_empty() {
                    continue;
                }
                let dir = elf.parent_canonical_dir(&entry.filename);
                if seen.insert((abi.clone(), entry.soname.clone(), dir.clone())) {
                    providers
                        .entry((abi.clone(), entry.soname.clone()))
                        .or_default()
                        .push((idx, Some(dir.clone())));
                    pkg_provides[idx].push((abi, entry.soname.clone(), Some(dir)));
                }
            }
        } else {
            for (abi, soname) in &info.fallback_provides {
                providers
                    .entry((abi.clone(), soname.clone()))
                    .or_default()
                    .push((idx, None));
                pkg_provides[idx].push((abi.clone(), soname.clone(), None));
            }
        }
    }
    if providers.is_empty() {
        return false;
    }

    // Map each `(abi, soname)` to kept installed consumers paired with each
    // consumer object's effective ELF search directory set.
    let mut kept_consumers: HashMap<LibKey, ConsumerList> = HashMap::new();
    for (idx, info) in elf.packages.iter().enumerate() {
        if !ctx.is_kept(idx) || clean_set.contains(&idx) {
            continue;
        }
        if !info.needed_entries.is_empty() {
            let mut same_pkg: HashMap<(String, String), Vec<String>> = HashMap::new();
            for e in &info.needed_entries {
                if !e.soname.is_empty() {
                    let abi = entry_abi(e);
                    if !abi.is_empty() {
                        same_pkg
                            .entry((abi, e.soname.clone()))
                            .or_default()
                            .push(elf.parent_canonical_dir(&e.filename));
                    }
                }
            }
            for obj in &info.needed_entries {
                if obj.needed.is_empty() {
                    continue;
                }
                let abi = entry_abi(obj);
                if abi.is_empty() {
                    continue;
                }
                let keys = consumer_search_keys(elf, obj, &defpaths, &same_pkg);
                for req in &obj.needed {
                    kept_consumers
                        .entry((abi.clone(), req.clone()))
                        .or_default()
                        .push((idx, keys.clone()));
                }
            }
        } else {
            for key in &info.fallback_needs {
                kept_consumers
                    .entry(key.clone())
                    .or_default()
                    .push((idx, defpaths.clone()));
            }
        }
    }
    if kept_consumers.is_empty() {
        return false;
    }

    // Prefer protecting highest-version candidate first if multiple unkept
    // packages provide the same needed SONAME.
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
        for (abi, soname, cand_dir_opt) in &pkg_provides[cand_idx] {
            let key = (abi.clone(), soname.clone());
            let Some(consumers) = kept_consumers.get(&key) else {
                continue;
            };
            for (consumer_idx, search_keys) in consumers {
                if *consumer_idx == cand_idx {
                    continue;
                }
                // Candidate must actually lie in this consumer's library search path.
                if let Some(cand_dir) = cand_dir_opt
                    && !search_keys.contains(cand_dir)
                {
                    continue;
                }
                // Only count another kept provider if IT is also reachable by this consumer.
                let has_other_kept_provider = providers.get(&key).is_some_and(|ps| {
                    ps.iter().any(|(p, p_dir_opt)| {
                        *p != cand_idx
                            && ctx.is_kept(*p)
                            && p_dir_opt.as_ref().is_none_or(|d| search_keys.contains(d))
                    })
                });
                if !has_other_kept_provider {
                    needed_hits.push((*consumer_idx, abi.clone(), soname.clone()));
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

/// Resolves installed VDB package indices that consume any preserved shared
/// library captured in `elf` ([`ElfLinkageSnapshot`], zero disk I/O), matching
/// Portage `PreservedLibraryConsumerSet.load` + `LinkageMapELF.findConsumers`.
pub(crate) fn preserved_rebuild_consumers(elf: Option<&ElfLinkageSnapshot>) -> Vec<usize> {
    let Some(elf) = elf else {
        return Vec::new();
    };
    if elf.preserved_libs.is_empty() || elf.packages.is_empty() {
        return Vec::new();
    }

    let mut target_dirs: HashMap<(String, String), HashSet<String>> = HashMap::new();
    for target in &elf.preserved_libs {
        target_dirs
            .entry((target.abi.clone(), target.soname.clone()))
            .or_default()
            .insert(elf.canonical_dir(&target.dir));
    }
    if target_dirs.is_empty() {
        return Vec::new();
    }

    // Index live (non-preserved) providers for `greedy=False` satisfaction checks.
    let mut live_providers: HashMap<(String, String), HashSet<String>> = HashMap::new();
    for pkg in &elf.packages {
        for obj in &pkg.needed_entries {
            if obj.soname.is_empty() || elf.is_preserved_obj(&obj.filename) {
                continue;
            }
            let abi = entry_abi(obj);
            if !abi.is_empty() {
                live_providers
                    .entry((abi, obj.soname.clone()))
                    .or_default()
                    .insert(elf.parent_canonical_dir(&obj.filename));
            }
        }
    }

    // Match non-preserved consumer ELF objects whose search paths include a
    // preserved provider directory and are NOT satisfied by a live provider.
    let defpaths: HashSet<String> = elf.default_lib_dirs.iter().cloned().collect();
    let mut matched = Vec::new();
    for (idx, pkg) in elf.packages.iter().enumerate() {
        if pkg.needed_entries.is_empty() {
            continue;
        }
        let mut same_pkg: HashMap<(String, String), Vec<String>> = HashMap::new();
        for e in &pkg.needed_entries {
            if !e.soname.is_empty() {
                let abi = entry_abi(e);
                if !abi.is_empty() {
                    same_pkg
                        .entry((abi, e.soname.clone()))
                        .or_default()
                        .push(elf.parent_canonical_dir(&e.filename));
                }
            }
        }

        let mut is_consumer = false;
        'pkg_objs: for obj in &pkg.needed_entries {
            if obj.needed.is_empty() || elf.is_preserved_obj(&obj.filename) {
                continue;
            }
            let abi = entry_abi(obj);
            if abi.is_empty() {
                continue;
            }
            let mut search_keys: Option<HashSet<String>> = None;
            for req in &obj.needed {
                let key = (abi.clone(), req.clone());
                let Some(plib_dirs) = target_dirs.get(&key) else {
                    continue;
                };
                let keys = search_keys
                    .get_or_insert_with(|| consumer_search_keys(elf, obj, &defpaths, &same_pkg));
                if !plib_dirs.iter().any(|d| keys.contains(d)) {
                    continue;
                }
                let satisfied_by_live = live_providers
                    .get(&key)
                    .is_some_and(|dirs| dirs.iter().any(|d| keys.contains(d)));
                if !satisfied_by_live {
                    is_consumer = true;
                    break 'pkg_objs;
                }
            }
        }
        if is_consumer {
            matched.push(idx);
        }
    }
    matched
}

fn consumer_search_keys(
    elf: &ElfLinkageSnapshot,
    entry: &NeededEntry,
    defpaths: &HashSet<String>,
    same_pkg: &HashMap<(String, String), Vec<String>>,
) -> HashSet<String> {
    let mut keys = defpaths.clone();
    let norm = normalize_elf_path(&entry.filename);
    let origin = Path::new(&norm)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_owned());

    for rp in &entry.runpaths {
        let s = rp.replace("${ORIGIN}", &origin).replace("$ORIGIN", &origin);
        let resolved = if s.starts_with('/') {
            normalize_elf_path(&s)
        } else {
            normalize_elf_path(&format!("{origin}/{s}"))
        };
        keys.insert(elf.canonical_dir(&resolved));
    }

    let abi = entry_abi(entry);
    for req in &entry.needed {
        if let Some(pdirs) = same_pkg.get(&(abi.clone(), req.clone())) {
            keys.extend(pdirs.iter().cloned());
        }
    }
    keys
}

#[cfg(test)]
#[path = "depclean_libs_tests.rs"]
mod tests;
